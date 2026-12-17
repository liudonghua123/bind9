/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * See the COPYRIGHT file distributed with this work for additional
 * information regarding copyright ownership.
 */

#include <stdint.h>

#include <ngtcp2/ngtcp2.h>

#include <isc/attributes.h>
#include <isc/buffer.h>
#include <isc/crypto.h>
#include <isc/hash.h>
#include <isc/hmac.h>
#include <isc/magic.h>
#include <isc/mem.h>
#include <isc/quic.h>
#include <isc/random.h>
#include <isc/safe.h>
#include <isc/sockaddr.h>
#include <isc/urcu.h>
#include <isc/util.h>

#include "quic_p.h"

/**
 * \brief
 * Maximum length of the serialized retry data fed into HMAC.
 *
 * The format is as following:
 * ```
 * uint8[5]	"B9rV1"
 * uint8	'T'
 * uint64	Current timestamp in big-endian nanoseconds
 * uint8	'D'
 * uint8	Length of the original DCID
 * uint8[]	Original DCID
 * uint8	'S'
 * uint8	Length of the retry SCID
 * uint8[]	Retry SCID
 * uint8	'V'
 * uint32	QUIC version number wire format in big-endian
 * uint8	'4' if the peer address is IPv4, '6' if IPv6
 * uint8[]	Peer address in native-endian of the server
 * uint8	'0'
 * ```
 */
#define RETRY_SERIALIZED_MAX_LENGTH 81

/**
 * \brief
 * Maximum length of the serialized normal data fed into HMAC.
 *
 * The format is as following:
 * ```
 * uint8[5]	"B9nV1"
 * uint64	Current timestamp in big-endian nanoseconds
 * uint8[16]	Random bytes
 * uint8	'4' if the peer address if IPv4, '6' if IPv6
 * uint8[]	Peer address in native-endian of the server
 * uint8	'0'
 * ```
 */
#define NORMAL_SERIALIZED_MAX_LENGTH 47

#define VALID_ROUTER(r) ISC_MAGIC_VALID(r, router_magic)

typedef struct cid_entry cid_entry_t;
typedef struct reset_entry_t reset_entry_t;

struct cid_entry {
	struct cds_lfht_node node;
	struct rcu_head rcu_head;
	isc_mem_t *mctx;
	isc_quic_conn_t *value;
	isc_tid_t tid;
	size_t length;
	uint8_t data[] ISC_ATTR_COUNTED_BY(length);
};

struct reset_entry_t {
	struct cds_lfht_node node;
	struct rcu_head rcu_head;
	isc_mem_t *mctx;
	isc_tid_t tid;
	isc_quic_conn_t *value;
	uint8_t token[ISC_QUIC_STATELESS_TOKEN_LENGTH];
};

struct isc_quic_router {
	uint32_t magic;
	isc_refcount_t references;
	isc_mem_t *mctx;
	size_t cidlen;
	struct cds_lfht *cid_ht;
	struct cds_lfht *reset_ht;
	uint8_t reset_key[ISC_SHA256_DIGESTLENGTH];
	uint8_t token_key[ISC_SHA256_DIGESTLENGTH];
};

constexpr uint32_t router_magic = ISC_MAGIC('Q', 'U', 'I', 'r');

/*
 * Header Form bit, set on Long header packets and clear on Short header
 * (1-RTT) packets (RFC9000, Section 17). ngtcp2 only exposes this in a
 * private header, so it is defined locally.
 */
constexpr uint8_t quic_long_header_bit = 0x80;
constexpr unsigned long ht_init_size = (1 << 4); /* Must be power of 2 */
constexpr unsigned long ht_min_size = (1 << 4);	 /* Must be power of 2 */

constexpr size_t normal_token_random_length = 16;

constexpr uint8_t retry_token_prefix = 'R';

constexpr uint8_t normal_token_prefix = 'N';

constexpr isc_nanosecs_t retry_token_lifetime = 10 * NGTCP2_SECONDS;

constexpr isc_nanosecs_t normal_token_lifetime = 7200 * NGTCP2_SECONDS;

static const uint8_t retry_token_personality[] = { 'B', '9', 'r', 'V', '1' };

static const uint8_t normal_token_personality[] = { 'B', '9', 'n', 'V', '1' };

STATIC_ASSERT(ISC_QUIC_CID_MIN_LENGTH == NGTCP2_MIN_CIDLEN,
	      "QUIC minimum CID length mismatches with the definition "
	      "inside ngtcp2");

STATIC_ASSERT(ISC_QUIC_CID_MAX_LENGTH == NGTCP2_MAX_CIDLEN,
	      "QUIC maximum CID length mismatches with the definition "
	      "inside ngtcp2");

STATIC_ASSERT(ISC_QUIC_STATELESS_TOKEN_LENGTH ==
		      NGTCP2_STATELESS_RESET_TOKENLEN,
	      "QUIC stateless token length mismatches with the definition "
	      "inside ngtcp2");

static int
cid_match(struct cds_lfht_node *node, const void *key) {
	cid_entry_t *entry = caa_container_of(node, cid_entry_t, node);
	const isc_constregion_t *data = key;
	return (entry->length == data->length) &&
	       (memcmp(entry->data, data->base, entry->length) == 0);
}

static void
cid_free(struct rcu_head *rcu_head) {
	cid_entry_t *entry = caa_container_of(rcu_head, cid_entry_t, rcu_head);
	isc_quic_conn_unref(entry->value);
	isc_mem_putanddetach(&entry->mctx, entry,
			     STRUCT_FLEX_SIZE(entry, data, entry->length));
}

static int
reset_match(struct cds_lfht_node *node, const void *key) {
	reset_entry_t *entry = caa_container_of(node, reset_entry_t, node);
	return isc_safe_memequal(entry->token, key,
				 ISC_QUIC_STATELESS_TOKEN_LENGTH);
}

static void
reset_free(struct rcu_head *rcu_head) {
	reset_entry_t *entry = caa_container_of(rcu_head, reset_entry_t,
						rcu_head);
	isc_quic_conn_unref(entry->value);
	isc_mem_putanddetach(&entry->mctx, entry, sizeof(*entry));
}

/**
 * \brief
 * Generate BIND specific retry token.
 *
 * The current format is as following:
 * ```
 * uint8[32]	HMAC
 * uint8	'T'
 * uint64	Creation time in big-endian nanoseconds
 * uint8	'D'
 * uint8	Length of the Original DCID
 * uint8[]	Original DCID
 */
static isc_result_t
derive_retry_token(const isc_quic_router_t *router, uint32_t ngversion,
		   ngtcp2_cid *retry_ngscid, isc_quic_cid_t *original_dcid,
		   isc_sockaddr_t *peer, isc_buffer_t *token) {
	unsigned int maclen;
	isc_region_t used;
	isc_buffer_t b;
	uint8_t serialized[RETRY_SERIALIZED_MAX_LENGTH];
	uint8_t mac[ISC_SHA256_DIGESTLENGTH];

	REQUIRE(VALID_ROUTER(router));

	isc_buffer_init(&b, serialized, sizeof(serialized));
	isc_buffer_putmem(&b, retry_token_personality,
			  sizeof(retry_token_personality));
	isc_buffer_putuint8(&b, 'T');
	isc_buffer_putuint64(&b, isc_time_monotonic());
	isc_buffer_putuint8(&b, 'D');
	isc_buffer_putuint8(&b, original_dcid->length);
	isc_buffer_putmem(&b, original_dcid->raw, original_dcid->length);
	isc_buffer_putuint8(&b, 'S');
	isc_buffer_putuint8(&b, retry_ngscid->datalen);
	isc_buffer_putmem(&b, retry_ngscid->data, retry_ngscid->datalen);

	isc_buffer_putuint8(&b, 'V');
	isc_buffer_putuint32(&b, ngversion);

	switch (peer->type.sa.sa_family) {
	case AF_INET:
		isc_buffer_putuint8(&b, '4');
		isc_buffer_putuint32(&b, peer->type.sin.sin_addr.s_addr);
		break;
	case AF_INET6:
		isc_buffer_putuint8(&b, '6');
		isc_buffer_putmem(&b, peer->type.sin6.sin6_addr.s6_addr,
				  sizeof(peer->type.sin6.sin6_addr.s6_addr));
		break;
	default:
		UNREACHABLE();
	}

	isc_buffer_putuint8(&b, '0');

	isc_buffer_usedregion(&b, &used);

	maclen = sizeof(mac);
	RETERR(isc_hmac(ISC_MD_SHA256, router->token_key,
			sizeof(router->token_key), used.base, used.length, mac,
			&maclen));
	INSIST(maclen == ISC_SHA256_DIGESTLENGTH);

	isc_buffer_putuint8(token, retry_token_prefix);
	isc_buffer_putmem(token, mac, maclen);
	isc_buffer_putmem(token, serialized + sizeof(retry_token_personality),
			  sizeof(uint8_t) + sizeof(isc_nanosecs_t) +
				  sizeof(uint8_t) + sizeof(uint8_t) +
				  original_dcid->length);

	return ISC_R_SUCCESS;
}

ISC_ATTR_ACCESS(read_only, 6, 7) static isc_result_t
verify_retry_token(const isc_quic_router_t *router, uint32_t ngversion,
		   isc_constregion_t retry_scid, isc_quic_cid_t *original_dcidp,
		   const isc_sockaddr_t *peer, const uint8_t *token,
		   size_t len) {
	isc_nanosecs_t expires_at;
	unsigned int maclen;
	isc_region_t used;
	isc_buffer_t b;
	uint8_t serialized[RETRY_SERIALIZED_MAX_LENGTH];
	uint8_t mac[ISC_SHA256_DIGESTLENGTH];
	uint8_t cidlen;

	INSIST(token != NULL && len >= ISC_QUIC_BIND_RETRY_TOKEN_MIN_LENGTH &&
	       len <= ISC_QUIC_BIND_RETRY_TOKEN_MAX_LENGTH);
	REQUIRE(retry_scid.base != NULL &&
		retry_scid.length >= ISC_QUIC_CID_MIN_LENGTH &&
		retry_scid.length <= ISC_QUIC_CID_MAX_LENGTH);
	REQUIRE(original_dcidp != NULL);

	original_dcidp->length = 0;

	INSIST(token != NULL && *token == retry_token_prefix);

	if (len < ISC_QUIC_BIND_RETRY_TOKEN_MIN_LENGTH ||
	    len > ISC_QUIC_BIND_RETRY_TOKEN_MAX_LENGTH)
	{
		return ISC_R_INVALIDPROTO;
	}

	isc_buffer_init(&b, serialized, sizeof(serialized));
	isc_buffer_putmem(&b, retry_token_personality,
			  sizeof(retry_token_personality));
	/*
	 * uint8	'T'
	 * uint64	Current timestamp in big-endian nanoseconds
	 * uint8	'D'
	 * uint8	Length of the original DCID
	 * uint8[]	Original DCID
	 */
	isc_buffer_putmem(
		&b,
		token + ISC_SHA256_DIGESTLENGTH + sizeof(retry_token_prefix),
		len - ISC_SHA256_DIGESTLENGTH - sizeof(retry_token_prefix));

	isc_buffer_putuint8(&b, 'S');
	isc_buffer_putuint8(&b, retry_scid.length);
	isc_buffer_putmem(&b, retry_scid.base, retry_scid.length);

	isc_buffer_putuint8(&b, 'V');
	isc_buffer_putuint32(&b, ngversion);

	switch (peer->type.sa.sa_family) {
	case AF_INET:
		isc_buffer_putuint8(&b, '4');
		isc_buffer_putuint32(&b, peer->type.sin.sin_addr.s_addr);
		break;
	case AF_INET6:
		isc_buffer_putuint8(&b, '6');
		isc_buffer_putmem(&b, peer->type.sin6.sin6_addr.s6_addr,
				  sizeof(peer->type.sin6.sin6_addr.s6_addr));
		break;
	default:
		UNREACHABLE();
	}

	isc_buffer_putuint8(&b, '0');

	isc_buffer_usedregion(&b, &used);

	maclen = sizeof(mac);
	RETERR(isc_hmac(ISC_MD_SHA256, router->token_key,
			sizeof(router->token_key), used.base, used.length, mac,
			&maclen));
	INSIST(maclen == ISC_SHA256_DIGESTLENGTH);

	if (!isc_safe_memequal(token + sizeof(retry_token_prefix), mac,
			       ISC_SHA256_DIGESTLENGTH))
	{
		return ISC_R_CRYPTOFAILURE;
	}

	isc_buffer_init(&b, UNCONST(token), len);
	isc_buffer_add(&b, len);
	isc_buffer_forward(&b, ISC_SHA256_DIGESTLENGTH +
				       sizeof(retry_token_prefix));

	if (isc_buffer_getuint8(&b) != 'T') {
		return ISC_R_INVALIDPROTO;
	}

	expires_at = isc_buffer_getuint64(&b);
	if (ckd_add(&expires_at, expires_at, retry_token_lifetime)) {
		return ISC_R_TIMEDOUT;
	}

	if (expires_at < isc_time_monotonic()) {
		return ISC_R_TIMEDOUT;
	}

	if (isc_buffer_getuint8(&b) != 'D') {
		return ISC_R_INVALIDPROTO;
	}

	cidlen = isc_buffer_getuint8(&b);
	if (cidlen < ISC_QUIC_CID_MIN_LENGTH ||
	    cidlen > ISC_QUIC_CID_MAX_LENGTH)
	{
		return ISC_R_INVALIDPROTO;
	}

	original_dcidp->length = cidlen;
	memmove(original_dcidp->raw, isc_buffer_current(&b), cidlen);

	return ISC_R_SUCCESS;
}

ISC_ATTR_ACCESS(read_only, 3, 4) static isc_result_t
verify_normal_token(const isc_quic_router_t *router, const isc_sockaddr_t *peer,
		    const uint8_t *token, size_t len) {
	isc_nanosecs_t expires_at;
	unsigned int maclen;
	isc_region_t used;
	isc_buffer_t b;
	uint8_t serialized[NORMAL_SERIALIZED_MAX_LENGTH];
	uint8_t mac[ISC_SHA256_DIGESTLENGTH];

	INSIST(token != NULL && *token == normal_token_prefix);

	if (len != ISC_QUIC_BIND_NORMAL_TOKEN_LENGTH) {
		return ISC_R_INVALIDPROTO;
	}

	isc_buffer_init(&b, serialized, sizeof(serialized));
	isc_buffer_putmem(&b, normal_token_personality,
			  sizeof(normal_token_personality));
	isc_buffer_putmem(
		&b,
		token + sizeof(normal_token_prefix) + ISC_SHA256_DIGESTLENGTH,
		len - sizeof(normal_token_prefix) - ISC_SHA256_DIGESTLENGTH);
	switch (peer->type.sa.sa_family) {
	case AF_INET:
		isc_buffer_putuint8(&b, '4');
		isc_buffer_putuint32(&b, peer->type.sin.sin_addr.s_addr);
		break;
	case AF_INET6:
		isc_buffer_putuint8(&b, '6');
		isc_buffer_putmem(&b, peer->type.sin6.sin6_addr.s6_addr,
				  sizeof(peer->type.sin6.sin6_addr.s6_addr));
		break;
	default:
		UNREACHABLE();
	}

	isc_buffer_putuint8(&b, '0');

	isc_buffer_usedregion(&b, &used);

	maclen = sizeof(mac);
	RETERR(isc_hmac(ISC_MD_SHA256, router->token_key,
			sizeof(router->token_key), used.base, used.length, mac,
			&maclen));
	INSIST(maclen == ISC_SHA256_DIGESTLENGTH);

	if (!isc_safe_memequal(token + sizeof(normal_token_prefix), mac,
			       sizeof(mac)))
	{
		return ISC_R_CRYPTOFAILURE;
	}

	expires_at = ISC_U8TO64_BE(token + sizeof(normal_token_prefix) +
				   ISC_SHA256_DIGESTLENGTH);
	if (ckd_add(&expires_at, expires_at, normal_token_lifetime)) {
		return ISC_R_TIMEDOUT;
	}

	if (expires_at < isc_time_monotonic()) {
		return ISC_R_TIMEDOUT;
	}

	return ISC_R_SUCCESS;
}

static void
destroy(isc_quic_router_t *router) {
	struct cds_lfht_iter iter;
	reset_entry_t *r;
	cid_entry_t *c;

	cds_lfht_for_each_entry(router->cid_ht, &iter, c, node) {
		INSIST(!cds_lfht_del(router->cid_ht, &c->node));
		call_rcu(&c->rcu_head, cid_free);
	}
	RUNTIME_CHECK(!cds_lfht_destroy(router->cid_ht, NULL));

	cds_lfht_for_each_entry(router->reset_ht, &iter, r, node) {
		INSIST(!cds_lfht_del(router->reset_ht, &r->node));
		call_rcu(&r->rcu_head, reset_free);
	}
	RUNTIME_CHECK(!cds_lfht_destroy(router->reset_ht, NULL));

	isc_safe_memwipe(router->reset_key, sizeof(router->reset_key));
	isc_safe_memwipe(router->token_key, sizeof(router->token_key));

	router->magic = 0;

	isc_mem_putanddetach(&router->mctx, router, sizeof(*router));
}

ISC_REFCOUNT_IMPL(isc_quic_router, destroy);

void
isc_quic_router_create(isc_mem_t *mctx, size_t cidlen,
		       isc_quic_router_t **routerp) {
	isc_quic_router_t *router;

	REQUIRE(routerp != NULL && *routerp == NULL);
	REQUIRE(cidlen >= ISC_QUIC_CID_MIN_LENGTH &&
		cidlen <= ISC_QUIC_CID_MAX_LENGTH);

	router = isc_mem_get(mctx, sizeof(*router));
	*router = (isc_quic_router_t){
		.magic = router_magic,
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.mctx = isc_mem_ref(mctx),
		.cidlen = cidlen,
		.cid_ht = cds_lfht_new(
			ht_init_size, ht_min_size, 0,
			CDS_LFHT_AUTO_RESIZE | CDS_LFHT_ACCOUNTING, NULL),
		.reset_ht = cds_lfht_new(
			ht_init_size, ht_min_size, 0,
			CDS_LFHT_AUTO_RESIZE | CDS_LFHT_ACCOUNTING, NULL),
	};
	INSIST(router->cid_ht != NULL);
	INSIST(router->reset_ht != NULL);

	isc_random_buf(router->reset_key, sizeof(router->reset_key));
	isc_random_buf(router->token_key, sizeof(router->token_key));

	*routerp = router;
}

isc_result_t
isc_quic_router_add_cid(isc_quic_router_t *router, isc_constregion_t cid,
			isc_tid_t tid, void *conn) {
	struct cds_lfht_node *node;
	cid_entry_t *entry;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(cid.base != NULL && cid.length >= ISC_QUIC_CID_MIN_LENGTH &&
		cid.length <= ISC_QUIC_CID_MAX_LENGTH);
	REQUIRE(tid >= 0);

	hash = isc_hash32(cid.base, cid.length, true);

	entry = isc_mem_get(router->mctx,
			    STRUCT_FLEX_SIZE(entry, data, cid.length));
	*entry = (cid_entry_t){
		.value = conn,
		.mctx = isc_mem_ref(router->mctx),
		.tid = tid,
		.length = cid.length,
	};
	memmove(entry->data, cid.base, cid.length);

	/* The routing table holds a reference for as long as it stores conn. */
	isc_quic_conn_ref(conn);

	rcu_read_lock();
	node = cds_lfht_add_unique(router->cid_ht, hash, cid_match, &cid,
				   &entry->node);
	rcu_read_unlock();

	if (node != &entry->node) {
		isc_quic_conn_unref(conn);
		isc_mem_putanddetach(&entry->mctx, entry,
				     STRUCT_FLEX_SIZE(entry, data, cid.length));
		return ISC_R_EXISTS;
	}

	return ISC_R_SUCCESS;
}

isc_result_t
isc_quic_router_get_cid(isc_quic_router_t *router, isc_constregion_t cid,
			isc_tid_t *tidp, isc_quic_conn_t **connp) {
	struct cds_lfht_node *node;
	struct cds_lfht_iter iter;
	isc_result_t result;
	cid_entry_t *entry;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(cid.base != NULL && cid.length >= ISC_QUIC_CID_MIN_LENGTH &&
		cid.length <= ISC_QUIC_CID_MAX_LENGTH);

	hash = isc_hash32(cid.base, cid.length, true);

	rcu_read_lock();
	cds_lfht_lookup(router->cid_ht, hash, cid_match, &cid, &iter);
	node = cds_lfht_iter_get_node(&iter);
	entry = cds_lfht_entry(node, cid_entry_t, node);
	if (entry == NULL) {
		result = ISC_R_NOTFOUND;
	} else {
		result = ISC_R_SUCCESS;
		if (connp != NULL) {
			isc_quic_conn_ref(entry->value);
			*connp = entry->value;
		}
		SET_IF_NOT_NULL(tidp, entry->tid);
	}
	rcu_read_unlock();

	return result;
}

isc_result_t
isc_quic_router_del_cid(isc_quic_router_t *router, isc_constregion_t cid) {
	struct cds_lfht_node *node;
	struct cds_lfht_iter iter;
	isc_result_t result;
	cid_entry_t *entry;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(cid.base != NULL && cid.length >= ISC_QUIC_CID_MIN_LENGTH &&
		cid.length <= ISC_QUIC_CID_MAX_LENGTH);

	hash = isc_hash32(cid.base, cid.length, true);

	rcu_read_lock();
	cds_lfht_lookup(router->cid_ht, hash, cid_match, &cid, &iter);
	node = cds_lfht_iter_get_node(&iter);
	if (node == NULL) {
		result = ISC_R_NOTFOUND;
	} else if (cds_lfht_del(router->cid_ht, node) != 0) {
		/* Another thread removed the same entry first. */
		result = ISC_R_NOTFOUND;
	} else {
		entry = caa_container_of(node, cid_entry_t, node);
		call_rcu(&entry->rcu_head, cid_free);
		result = ISC_R_SUCCESS;
	}
	rcu_read_unlock();

	return result;
}

isc_result_t
isc_quic_router_pull_retry_packet(const isc_quic_router_t *router,
				  isc_quic_version_t version,
				  isc_quic_cid_t *packet_scid,
				  isc_quic_cid_t *packet_dcid,
				  isc_sockaddr_t *peer, isc_region_t out,
				  size_t *writtenp) {
	isc_region_t region;
	isc_buffer_t b;
	ngtcp2_cid ngdcid, ngscid, retry_ngscid;
	uint32_t ngversion;
	uint8_t raw[ISC_QUIC_BIND_RETRY_TOKEN_MAX_LENGTH];

	REQUIRE(VALID_ROUTER(router));
	REQUIRE(writtenp != NULL && out.base != NULL &&
		out.length >= ISC_QUIC_PACKET_MAX_LENGTH);
	REQUIRE(packet_scid != NULL &&
		packet_scid->length >= ISC_QUIC_CID_MIN_LENGTH &&
		packet_scid->length <= ISC_QUIC_CID_MAX_LENGTH);
	REQUIRE(packet_dcid != NULL &&
		packet_dcid->length >= ISC_QUIC_CID_MIN_LENGTH &&
		packet_dcid->length <= ISC_QUIC_CID_MAX_LENGTH);

	switch (version) {
	case ISC_QUIC_VERSION_V1:
		ngversion = NGTCP2_PROTO_VER_V1;
		break;
	case ISC_QUIC_VERSION_V2:
		ngversion = NGTCP2_PROTO_VER_V2;
		break;
	default:
		return ISC_R_NOTIMPLEMENTED;
	}

	retry_ngscid.datalen = ISC_QUIC_CID_MAX_LENGTH;
	isc_random_buf(retry_ngscid.data, ISC_QUIC_CID_MAX_LENGTH);

	isc_buffer_init(&b, raw, sizeof(raw));
	RETERR(derive_retry_token(router, ngversion, &retry_ngscid, packet_dcid,
				  peer, &b));
	isc_buffer_usedregion(&b, &region);

	ngscid.datalen = packet_scid->length;
	memmove(ngscid.data, packet_scid->raw, packet_scid->length);
	ngdcid.datalen = packet_dcid->length;
	memmove(ngdcid.data, packet_dcid->raw, packet_dcid->length);

	return isc__quic_write_retry_packet(ngversion, &ngdcid, &ngscid,
					    &retry_ngscid, region, writtenp,
					    out);
}

isc_result_t
isc_quic_router_derive_normal_token(
	const isc_quic_router_t *router, const struct sockaddr *peer,
	uint8_t token[ISC_QUIC_BIND_NORMAL_TOKEN_LENGTH]) {
	const struct sockaddr_in6 *in6;
	const struct sockaddr_in *in;
	unsigned int maclen;
	isc_region_t used;
	isc_buffer_t b;
	uint8_t serialized[NORMAL_SERIALIZED_MAX_LENGTH];
	uint8_t mac[ISC_SHA256_DIGESTLENGTH];

	REQUIRE(VALID_ROUTER(router));
	REQUIRE(peer != NULL && token != NULL);

	isc_buffer_init(&b, serialized, sizeof(serialized));
	isc_buffer_putmem(&b, normal_token_personality,
			  sizeof(normal_token_personality));
	isc_random_buf(isc_buffer_used(&b), normal_token_random_length);
	isc_buffer_add(&b, normal_token_random_length);
	switch (peer->sa_family) {
	case AF_INET:
		in = (const struct sockaddr_in *)(void *)peer;
		isc_buffer_putuint32(&b, in->sin_addr.s_addr);
		break;
	case AF_INET6:
		in6 = (const struct sockaddr_in6 *)(void *)peer;
		isc_buffer_putmem(&b, in6->sin6_addr.s6_addr,
				  sizeof(in6->sin6_addr.s6_addr));
		break;
	default:
		UNREACHABLE();
	}

	isc_buffer_usedregion(&b, &used);

	maclen = sizeof(mac);
	RETERR(isc_hmac(ISC_MD_SHA256, router->token_key,
			sizeof(router->token_key), used.base, used.length, mac,
			&maclen));
	INSIST(maclen == ISC_SHA256_DIGESTLENGTH);

	isc_buffer_init(&b, token, ISC_QUIC_BIND_NORMAL_TOKEN_LENGTH);
	isc_buffer_putuint8(&b, normal_token_prefix);
	isc_buffer_putmem(&b, mac, sizeof(mac));
	isc_buffer_putmem(&b, serialized + sizeof(normal_token_personality),
			  normal_token_random_length);

	return ISC_R_SUCCESS;
}

void
isc_quic_router_stateless_reset_from_cid(
	const isc_quic_router_t *router, isc_constregion_t cid,
	uint8_t token[restrict ISC_QUIC_STATELESS_TOKEN_LENGTH]) {
	uint8_t mac[ISC_SHA256_DIGESTLENGTH];
	unsigned int maclen = sizeof(mac);

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(cid.base != NULL && cid.length >= NGTCP2_MIN_CIDLEN &&
		cid.length <= NGTCP2_MAX_CIDLEN);
	REQUIRE(token != NULL);

	/*
	 * HMAC failing here is inactionable and points to an unignorable
	 * libcrypto issue.
	 */
	INSIST(isc_hmac(ISC_MD_SHA256, router->reset_key,
			sizeof(router->reset_key), cid.base, cid.length, mac,
			&maclen) == ISC_R_SUCCESS);

	STATIC_ASSERT(sizeof(mac) >= ISC_QUIC_STATELESS_TOKEN_LENGTH,
		      "QUIC stateless token length wrongly reduced to be less "
		      "than SHA-2-256 output size");
	memmove(token, mac, ISC_QUIC_STATELESS_TOKEN_LENGTH);
	isc_safe_memwipe(mac, sizeof(mac));
}

isc_result_t
isc_quic_router_add_stateless_reset(
	isc_quic_router_t *router,
	const uint8_t token[restrict ISC_QUIC_STATELESS_TOKEN_LENGTH],
	isc_tid_t tid, void *conn) {
	struct cds_lfht_node *node;
	reset_entry_t *entry;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(token != NULL);
	REQUIRE(tid >= 0);

	hash = isc_hash32(token, ISC_QUIC_STATELESS_TOKEN_LENGTH, true);

	entry = isc_mem_get(router->mctx, sizeof(*entry));
	*entry = (reset_entry_t){
		.value = conn,
		.mctx = isc_mem_ref(router->mctx),
		.tid = tid,
	};
	memmove(entry->token, token, ISC_QUIC_STATELESS_TOKEN_LENGTH);

	/* The routing table holds a reference for as long as it stores conn. */
	isc_quic_conn_ref(conn);

	rcu_read_lock();
	node = cds_lfht_add_unique(router->reset_ht, hash, reset_match, token,
				   &entry->node);
	rcu_read_unlock();

	if (node != &entry->node) {
		isc_quic_conn_unref(conn);
		isc_mem_putanddetach(&entry->mctx, entry, sizeof(*entry));
		return ISC_R_EXISTS;
	}

	return ISC_R_SUCCESS;
}

isc_result_t
isc_quic_router_get_stateless_reset(
	isc_quic_router_t *router,
	const uint8_t token[const restrict ISC_QUIC_STATELESS_TOKEN_LENGTH],
	isc_tid_t *tidp, isc_quic_conn_t **connp) {
	struct cds_lfht_node *node;
	struct cds_lfht_iter iter;
	reset_entry_t *entry;
	isc_result_t result;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(token != NULL);

	hash = isc_hash32(token, NGTCP2_STATELESS_RESET_TOKENLEN, true);

	rcu_read_lock();
	cds_lfht_lookup(router->reset_ht, hash, reset_match, token, &iter);
	node = cds_lfht_iter_get_node(&iter);
	entry = cds_lfht_entry(node, reset_entry_t, node);
	if (entry == NULL) {
		result = ISC_R_NOTFOUND;
	} else {
		result = ISC_R_SUCCESS;
		SET_IF_NOT_NULL(tidp, entry->tid);
		if (connp != NULL) {
			isc_quic_conn_ref(entry->value);
			*connp = entry->value;
		}
	}
	rcu_read_unlock();

	return result;
}

isc_result_t
isc_quic_router_del_stateless_reset(
	isc_quic_router_t *router,
	const uint8_t token[const restrict ISC_QUIC_STATELESS_TOKEN_LENGTH]) {
	struct cds_lfht_node *node;
	struct cds_lfht_iter iter;
	isc_result_t result;
	reset_entry_t *entry;
	uint32_t hash;

	REQUIRE(router != NULL && router->magic == router_magic);
	REQUIRE(token != NULL);

	hash = isc_hash32(token, NGTCP2_STATELESS_RESET_TOKENLEN, true);

	rcu_read_lock();
	cds_lfht_lookup(router->reset_ht, hash, reset_match, token, &iter);
	node = cds_lfht_iter_get_node(&iter);
	if (node == NULL) {
		result = ISC_R_NOTFOUND;
	} else if (cds_lfht_del(router->reset_ht, node) != 0) {
		/* Another thread removed the same entry first. */
		result = ISC_R_NOTFOUND;
	} else {
		entry = caa_container_of(node, reset_entry_t, node);
		call_rcu(&entry->rcu_head, reset_free);
		result = ISC_R_SUCCESS;
	}
	rcu_read_unlock();

	return result;
}

isc_result_t
isc_quic_router_handle_packet(isc_quic_router_t *router,
			      const isc_sockaddr_t *peer,
			      isc_constregion_t packet,
			      isc_quic_packet_info_t *info, isc_tid_t *tidp,
			      isc_quic_conn_t **connp) {
	ngtcp2_version_cid version;
	const uint8_t *token;
	ngtcp2_pkt_hd hd;
	isc_result_t result;
	int r;

	REQUIRE(VALID_ROUTER(router));
	REQUIRE(peer != NULL);
	REQUIRE(packet.base != NULL && packet.length != 0);
	REQUIRE(info != NULL);
	REQUIRE(connp != NULL && *connp == NULL);

	info->version = ISC_QUIC_VERSION_INVALID;
	info->dcid.length = 0;
	info->scid.length = 0;
	info->original_dcid.length = 0;
	info->token_kind = ISC_QUIC_TOKEN_INVALID;
	info->token_len = 0;

	r = ngtcp2_pkt_decode_version_cid(&version, packet.base, packet.length,
					  router->cidlen);
	switch (r) {
	case 0:
		break;
	case NGTCP2_ERR_VERSION_NEGOTIATION:
		info->version = ISC_QUIC_VERSION_UNKNOWN;

		if (version.dcidlen > ISC_QUIC_CID_MAX_LENGTH ||
		    version.scidlen > ISC_QUIC_CID_MAX_LENGTH)
		{
			return ISC_R_IGNORE;
		}

		/*
		 * ngtcp2 populates all fields of `version` on this path so
		 * the caller can build the Version Negotiation response.
		 */
		info->dcid.length = version.dcidlen;
		memmove(info->dcid.raw, version.dcid, version.dcidlen);
		info->scid.length = version.scidlen;
		memmove(info->scid.raw, version.scid, version.scidlen);

		return ISC_R_NOTIMPLEMENTED;
	case NGTCP2_ERR_INVALID_ARGUMENT:
	default:
		/*
		 * The default is technically not necessary since ngtcp2 prefers
		 * to add a new function version instead but this is an easy
		 * reassurance.
		 */
		return ISC_R_INVALIDPROTO;
	}

	switch (version.version) {
	case NGTCP2_PROTO_VER_V1:
		info->version = ISC_QUIC_VERSION_V1;
		break;
	case NGTCP2_PROTO_VER_V2:
		info->version = ISC_QUIC_VERSION_V2;
		break;
	default:
		info->version = ISC_QUIC_VERSION_UNKNOWN;
		break;
	}

	if (version.dcidlen > ISC_QUIC_CID_MAX_LENGTH ||
	    version.scidlen > ISC_QUIC_CID_MAX_LENGTH)
	{
		return ISC_R_IGNORE;
	}

	if (version.dcid != NULL) {
		info->dcid.length = version.dcidlen;
		memmove(info->dcid.raw, version.dcid, version.dcidlen);
	}

	if (version.scid != NULL) {
		info->scid.length = version.scidlen;
		memmove(info->scid.raw, version.scid, version.scidlen);
	}

	if (version.version == 0) {
		/*
		 * A zero version is reported both for a Short header (1-RTT)
		 * packet and for a received Version Negotiation packet (Long
		 * header). The Header Form bit (RFC9000, Section 17) tells them
		 * apart: only a Short header packet can be a Stateless Reset.
		 */
		if ((((const uint8_t *)packet.base)[0] &
		     quic_long_header_bit) != 0)
		{
			return ISC_R_IGNORE;
		}

		/*
		 * A Stateless Reset is at least
		 * NGTCP2_MIN_STATELESS_RESET_RANDLEN + the token length long
		 * (RFC9000, Section 10.3).
		 */
		if (packet.length < NGTCP2_MIN_STATELESS_RESET_RANDLEN +
					    ISC_QUIC_STATELESS_TOKEN_LENGTH)
		{
			return ISC_R_IGNORE;
		}

		token = (const uint8_t *)packet.base + packet.length -
			ISC_QUIC_STATELESS_TOKEN_LENGTH;

		if (isc_quic_router_get_stateless_reset(router, token, tidp,
							connp) == ISC_R_SUCCESS)
		{
			return ISC_R_CONNECTIONRESET;
		}

		/* Not a Stateless Reset: fall through to the CID lookup. */
	}

	/*
	 * The DCID length is taken from the wire and, for a supported version,
	 * is only bounded above by ngtcp2.  Guard the lookup so an out-of-range
	 * (e.g. zero-length) DCID does not trip the REQUIRE in get_cid().
	 */
	if (info->dcid.length >= ISC_QUIC_CID_MIN_LENGTH &&
	    isc_quic_router_get_cid(
		    router,
		    (isc_constregion_t){ info->dcid.length, info->dcid.raw },
		    tidp, connp) == ISC_R_SUCCESS)
	{
		return ISC_R_SUCCESS;
	}

	if (version.version == 0) {
		/*
		 * A Short header (1-RTT) packet for a connection we do not
		 * know, and not a known Stateless Reset either: the caller
		 * MAY answer with a Stateless Reset (RFC9000, Section 10.3).
		 * ngtcp2_accept() only ever accepts a Long header Initial,
		 * so there is nothing further to try.
		 */
		return ISC_R_UNEXPECTED;
	}

	if (ngtcp2_accept(&hd, packet.base, packet.length) != 0) {
		return ISC_R_IGNORE;
	}

	switch (hd.type) {
	case NGTCP2_PKT_INITIAL:
	case NGTCP2_PKT_0RTT:
		/* No token! */
		if (hd.tokenlen == 0) {
			info->token_kind = ISC_QUIC_TOKEN_NONE;
			return ISC_R_CONNREFUSED;
		}

		/*
		 * GCC doesn't like constexpr-shims for pre-C23 inside switches
		 */
		if (hd.token[0] == retry_token_prefix) {
			result = verify_retry_token(
				router, hd.version,
				(isc_constregion_t){ hd.dcid.datalen,
						     hd.dcid.data },
				&info->original_dcid, peer, hd.token,
				hd.tokenlen);
			if (result != ISC_R_SUCCESS) {
				info->original_dcid.length = 0;
				return ISC_R_IGNORE;
			}

			info->token_kind = ISC_QUIC_TOKEN_RETRY;
		} else if (hd.token[0] == normal_token_prefix) {
			result = verify_normal_token(router, peer, hd.token,
						     hd.tokenlen);
			/*
			 * We pretend that a normal token failure as not having
			 * a validated address as recommended by RFC9000,
			 * Section 8.1.3.
			 */
			if (result != ISC_R_SUCCESS) {
				info->token_kind = ISC_QUIC_TOKEN_NONE;
				return ISC_R_CONNREFUSED;
			}

			info->token_kind = ISC_QUIC_TOKEN_NORMAL;
		} else {
			info->token_kind = ISC_QUIC_TOKEN_INVALID;
			return ISC_R_IGNORE;
		}

		info->token_len = hd.tokenlen;
		memmove(info->token, hd.token, hd.tokenlen);
		break;
	default:
		return ISC_R_IGNORE;
	}

	return ISC_R_NOTFOUND;
}
