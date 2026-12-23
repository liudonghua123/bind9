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
#include <isc/magic.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/rwlock.h>
#include <isc/sieve.h>
#include <isc/stdtime.h>
#include <isc/urcu.h>
#include <isc/uv.h>

#include <dns/callbacks.h>
#include <dns/deleg.h>
#include <dns/name.h>
#include <dns/qp.h>
#include <dns/view.h>

#include "probes-dns.h"

#define DELEGDB_NODE_MAGIC	 ISC_MAGIC('D', 'e', 'G', 'N')
#define VALID_DELEGDB_NODE(node) ISC_MAGIC_VALID(node, DELEGDB_NODE_MAGIC)

#define DELEGDB_MAGIC	  ISC_MAGIC('D', 'e', 'G', 'D')
#define VALID_DELEGDB(db) ISC_MAGIC_VALID(db, DELEGDB_MAGIC)

#define DELEGDB_MINSIZE (1024 * 1024) /* 1MiB */

typedef struct delegdb_node delegdb_node_t;

typedef struct qplru {
	isc_mem_t *mctx;
	isc_refcount_t references;

	isc_rwlock_t lock;
	dns_qp_t *nodes;
	ISC_SIEVE(delegdb_node_t) lru;

	struct rcu_head rcu_head;
} qplru_t;

static void
qplru_destroy(qplru_t *qplru);

#ifdef DNS_DELEGDB_NODETRACE
#define qplru_ref(ptr)	 qplru__ref(ptr, __func__, __FILE__, __LINE__)
#define qplru_unref(ptr) qplru__unref(ptr, __func__, __FILE__, __LINE__)
#define qplru_attach(ptr, ptrp) \
	qplru__attach(ptr, ptrp, __func__, __FILE__, __LINE__)
#define qplru_detach(ptrp) qplru__detach(ptrp, __func__, __FILE__, __LINE__)
ISC_REFCOUNT_STATIC_TRACE_DECL(qplru);
ISC_REFCOUNT_STATIC_TRACE_IMPL(qplru, qplru_destroy);
#else
ISC_REFCOUNT_STATIC_DECL(qplru);
ISC_REFCOUNT_STATIC_IMPL(qplru, qplru_destroy);
#endif

struct dns_delegdb {
	unsigned int magic;

	/*
	 * The DB uses its own memory context in order to easily enforce
	 * overmem policies based on allocations made from this memory context.
	 */
	isc_mem_t *mctx;
	isc_refcount_t references;

	qplru_t *qplru;

	dns_delegdb_config_t config;
};

static void
qplru_shutdown_rcu(struct rcu_head *rcu_head);

static void
delegdb_destroy(dns_delegdb_t *delegdb) {
	REQUIRE(VALID_DELEGDB(delegdb));

	delegdb->magic = 0;

	qplru_t *qplru = rcu_xchg_pointer(&delegdb->qplru, NULL);
	INSIST(qplru != NULL);

	/*
	 * Offload the LRU list node deletion to RCU thread (as well as qptrie
	 * deletion).
	 */
	call_rcu(&qplru->rcu_head, qplru_shutdown_rcu);

	LIBDNS_DELEGDB_SHUTDOWN(delegdb);

	isc_mem_putanddetach(&delegdb->mctx, delegdb, sizeof(*delegdb));
}

ISC_REFCOUNT_IMPL(dns_delegdb, delegdb_destroy);

struct delegdb_node {
	unsigned int magic;

	qplru_t *qplru;

	isc_refcount_t references;

	/* LRU */
	ISC_LINK(delegdb_node_t) link;
	bool visited;

	/*
	 * Used to build a list of nodes to be deleted (when running the
	 * delete tree flow).
	 */
	ISC_LINK(delegdb_node_t) deadlink;

	/*
	 * A "pending" node came from a referral of a CD=1 query. Can be
	 * overriden even if not expired. (This enable to override it with a
	 * validated version if a referral for the same name came from a CD=0
	 * query.)
	 */
	bool pending;

	/*
	 * Immutable node data
	 */
	dns_delegset_t *delegset;

	dns_name_t zonecut;
	uint8_t zonecut_buffer[];
};

static size_t
delegdb_node_size(const delegdb_node_t *node) {
	return sizeof(*node) + node->zonecut.length;
}

static void
delegdb_node_destroy(delegdb_node_t *node) {
	REQUIRE(VALID_DELEGDB_NODE(node));
	REQUIRE(DNS_DELEGSET_VALID(node->delegset));

	qplru_t *qplru = node->qplru;

	node->magic = 0;

	dns_delegset_detach(&node->delegset);

	isc_mem_put(qplru->mctx, node, delegdb_node_size(node));

	qplru_detach(&qplru);
}

#ifdef DNS_DELEGDB_NODETRACE
#define delegdb_node_ref(ptr) \
	delegdb_node__ref(ptr, __func__, __FILE__, __LINE__)
#define delegdb_node_unref(ptr) \
	delegdb_node__unref(ptr, __func__, __FILE__, __LINE__)
#define delegdb_node_attach(ptr, ptrp) \
	delegdb_node__attach(ptr, ptrp, __func__, __FILE__, __LINE__)
#define delegdb_node_detach(ptrp) \
	delegdb_node__detach(ptrp, __func__, __FILE__, __LINE__)
ISC_REFCOUNT_STATIC_TRACE_DECL(delegdb_node);
ISC_REFCOUNT_STATIC_TRACE_IMPL(delegdb_node, delegdb_node_destroy);
#else
ISC_REFCOUNT_STATIC_DECL(delegdb_node);
ISC_REFCOUNT_STATIC_IMPL(delegdb_node, delegdb_node_destroy);
#endif

static void
dbnode_attach(ISC_ATTR_UNUSED void *uctx, void *pval,
	      ISC_ATTR_UNUSED uint32_t ival) {
	delegdb_node_t *node = pval;

	REQUIRE(VALID_DELEGDB_NODE(node));
	delegdb_node_ref(node);
}

static void
dbnode_detach(ISC_ATTR_UNUSED void *uctx, void *pval,
	      ISC_ATTR_UNUSED uint32_t ival) {
	delegdb_node_t *node = pval;

	REQUIRE(VALID_DELEGDB_NODE(node));
	delegdb_node_unref(node);
}

static size_t
makekey(dns_qpkey_t key, void *uctx ISC_ATTR_UNUSED, void *pval,
	uint32_t ival ISC_ATTR_UNUSED) {
	delegdb_node_t *data = pval;
	return dns_qpkey_fromname(key, &data->zonecut, DNS_DBNAMESPACE_NORMAL);
}

static void
triename(ISC_ATTR_UNUSED void *uctx, char *buf, size_t size) {
	(void)strncpy(buf, "delegdb", size);
}

static dns_qpmethods_t qpmethods = { .attach = dbnode_attach,
				     .detach = dbnode_detach,
				     .makekey = makekey,
				     .triename = triename };

void
dns_delegdb_create(dns_delegdb_t **delegdbp) {
	isc_mem_t *mctx = NULL;
	dns_delegdb_t *delegdb = NULL;

	REQUIRE(delegdbp != NULL && *delegdbp == NULL);

	isc_mem_create("dns_delegdb", &mctx);
	isc_mem_setdestroycheck(mctx, true);

	delegdb = isc_mem_get(mctx, sizeof(*delegdb));
	*delegdb = (dns_delegdb_t){ .magic = DELEGDB_MAGIC,
				    .mctx = mctx,
				    .references = ISC_REFCOUNT_INITIALIZER(1),
				    .config = {} };

	qplru_t *qplru = isc_mem_get(mctx, sizeof(*qplru));
	*qplru = (qplru_t){
		.mctx = isc_mem_ref(mctx),
		.references = ISC_REFCOUNT_INITIALIZER(1),
	};

	isc_rwlock_init(&qplru->lock);
	dns_qp_create(mctx, &qpmethods, &qplru->nodes, &qplru->nodes);
	ISC_SIEVE_INIT(qplru->lru);

	delegdb->qplru = MOVE_OWNERSHIP(qplru);

	LIBDNS_DELEGDB_CREATE(delegdb);

	*delegdbp = delegdb;
}

static void
qplru_destroy(qplru_t *qplru) {
	isc_rwlock_destroy(&qplru->lock);
	isc_mem_putanddetach(&qplru->mctx, qplru, sizeof(*qplru));
}

inline static bool
isrootnode(delegdb_node_t *node) {
	return dns_name_isroot(&node->zonecut);
}

inline static bool
isactive(delegdb_node_t *node, dns_ttl_t now, bool pending) {
	bool expired = node->delegset->expires <= now;
	bool skippending = !pending && node->pending;
	return !(expired || skippending);
}

static void
getparentnode(dns_qpchain_t *chain, delegdb_node_t **node, dns_ttl_t now,
	      bool pending) {
	size_t len = dns_qpchain_length(chain);

	while (len >= 2) {
		delegdb_node_t *parent = NULL;
		dns_qpchain_node(chain, len - 2, (void **)&parent, NULL);

		if (isactive(parent, now, pending) || isrootnode(parent)) {
			*node = parent;
			return;
		}
		len--;
	}

	/*
	 * No active proper ancestor was found in the chain.  Signal
	 * "no parent" so the caller does not mistake the original
	 * matched node for an ancestor. Except for root node.
	 */
	if (*node != NULL && !isrootnode(*node)) {
		*node = NULL;
	}
}

/*
 * NOTE: Caller needs to hold the qplru read-lock
 */
static isc_result_t
deleg_lookup(dns_qp_t *qp, const dns_name_t *name, isc_stdtime_t optnow,
	     unsigned int options, dns_name_t *zonecut,
	     dns_name_t *deepestzonecut, dns_delegset_t **delegsetp) {
	isc_result_t result = ISC_R_SUCCESS;
	delegdb_node_t *node = NULL;
	isc_stdtime_t now = optnow > 0 ? optnow : isc_stdtime_now();

	dns_qpchain_t chain = {};
	bool above = (options & DNS_DBFIND_ABOVE) != 0;
	bool include_hint = (options & DNS_DBFIND_HINTOK) != 0;
	bool pending = (options & DNS_DBFIND_PENDINGOK) != 0;

	REQUIRE(DNS_NAME_VALID(name));
	REQUIRE(zonecut == NULL || dns_name_hasbuffer(zonecut));
	REQUIRE(deepestzonecut == NULL || dns_name_hasbuffer(deepestzonecut));

	result = dns_qp_lookup(qp, name, DNS_DBNAMESPACE_NORMAL, NULL, &chain,
			       (void **)&node, NULL);

	if (result != ISC_R_SUCCESS && result != DNS_R_PARTIALMATCH) {
		return ISC_R_NOTFOUND;
	}
	INSIST(VALID_DELEGDB_NODE(node));

	if (zonecut != NULL && deepestzonecut != NULL) {
		dns_name_copy(&node->zonecut, deepestzonecut);
	}

	/*
	 * Walk up the chain when:
	 *  - we have an exact match but the caller asked for DNS_DBFIND_ABOVE
	 *    (i.e. the caller wants the deepest *proper* ancestor), or
	 *  - the matched node is no longer active and we need to fall
	 *    back to the closest still-active ancestor (this applies
	 *    equally to exact and partial matches).
	 *
	 * getparentnode() sets 'node' to NULL when no active ancestor
	 * exists in the chain, so we must NULL-check before dereferencing
	 * 'node' below.
	 */
	if ((result == ISC_R_SUCCESS && above) || !isactive(node, now, pending))
	{
		getparentnode(&chain, &node, now, pending);
	}

	/*
	 * The (non root) expired node will be replaced when the resolver
	 * fetches a fresh delegation, so there is no need to schedule explicit
	 * cleanup here.  Stale nodes that are never replaced will
	 * eventually be evicted by the SIEVE policy under memory
	 * pressure.
	 */
	if (node == NULL) {
		return ISC_R_NOTFOUND;
	}

	if (isrootnode(node)) {
		if (!include_hint) {
			return ISC_R_NOTFOUND;
		}

		if (zonecut != NULL) {
			dns_name_copy(&node->zonecut, zonecut);
		}
		INSIST(!node->pending);
		INSIST(node->delegset);
		dns_delegset_attach(node->delegset, delegsetp);

		/*
		 * The root delegation might be expired, but we still use it,
		 * and return `DNS_R_EXPIRED` so the caller knows it needs to
		 * run priming again.
		 */
		return isactive(node, now, false) ? ISC_R_SUCCESS
						  : DNS_R_EXPIRED;
	}

	if (isactive(node, now, pending)) {
		if (zonecut != NULL) {
			dns_name_copy(&node->zonecut, zonecut);
		}
		INSIST(node->delegset);
		dns_delegset_attach(node->delegset, delegsetp);
		ISC_SIEVE_MARK(node, visited);
		return ISC_R_SUCCESS;
	}

	return ISC_R_NOTFOUND;
}

isc_result_t
dns_delegdb_lookup(dns_delegdb_t *delegdb, const dns_name_t *name,
		   isc_stdtime_t now, unsigned int options, dns_name_t *zonecut,
		   dns_name_t *deepestzonecut, dns_delegset_t **delegsetp) {
	isc_result_t result = ISC_R_SHUTTINGDOWN;
	qplru_t *qplru = delegdb->qplru;
	char namebuf[DNS_NAME_FORMATSIZE];

	REQUIRE(VALID_DELEGDB(delegdb));
	REQUIRE(delegsetp != NULL && *delegsetp == NULL);

	if (LIBDNS_DELEGDB_LOOKUP_START_ENABLED() ||
	    LIBDNS_DELEGDB_LOOKUP_DONE_ENABLED())
	{
		dns_name_format(name, namebuf, sizeof(namebuf));
	}
	LIBDNS_DELEGDB_LOOKUP_START(delegdb, namebuf);

	RWLOCK(&qplru->lock, isc_rwlocktype_read);
	result = deleg_lookup(qplru->nodes, name, now, options, zonecut,
			      deepestzonecut, delegsetp);
	RWUNLOCK(&qplru->lock, isc_rwlocktype_read);

	LIBDNS_DELEGDB_LOOKUP_DONE(delegdb, namebuf, result);

	return result;
}

void
dns_delegset_allocset(dns_delegdb_t *delegdb, dns_delegset_t **delegsetp) {
	REQUIRE(VALID_DELEGDB(delegdb));
	REQUIRE(delegsetp != NULL && *delegsetp == NULL);

	dns_delegset_t *delegset = isc_mem_get(delegdb->mctx,
					       sizeof(*delegset));
	*delegset = (dns_delegset_t){
		.magic = DNS_DELEGSET_MAGIC,
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.delegs = ISC_LIST_INITIALIZER,
	};
	isc_mem_attach(delegdb->mctx, &delegset->mctx);

	*delegsetp = delegset;
}

void
dns_delegset_allocdeleg(dns_delegset_t *delegset, dns_deleg_type_t type,
			dns_deleg_t **delegp) {
	dns_deleg_t *deleg = NULL;

	REQUIRE(DNS_DELEGSET_VALID(delegset));
	REQUIRE(delegp != NULL && *delegp == NULL);
	REQUIRE(type != DNS_DELEGTYPE_UNDEFINED);

	deleg = isc_mem_get(delegset->mctx, sizeof(*deleg));
	*deleg = (dns_deleg_t){ .type = type, .link = ISC_LINK_INITIALIZER };

	switch (type) {
	case DNS_DELEGTYPE_NS_GLUES:
	case DNS_DELEGTYPE_DELEG_ADDRESSES:
		ISC_LIST_INIT(deleg->addresses);
		break;
	case DNS_DELEGTYPE_DELEG_PARAMS:
	case DNS_DELEGTYPE_DELEG_NAMES:
	case DNS_DELEGTYPE_NS_NAMES:
		ISC_LIST_INIT(deleg->names);
		break;
	case DNS_DELEGTYPE_UNDEFINED:
		UNREACHABLE();
		break;
	}

	ISC_LIST_APPEND(delegset->delegs, deleg, link);
	*delegp = deleg;
}

void
dns_delegset_freedeleg(dns_delegset_t *delegset, dns_deleg_t **delegp) {
	REQUIRE(DNS_DELEGSET_VALID(delegset));
	REQUIRE(delegp != NULL && *delegp != NULL);
	REQUIRE(ISC_LIST_EMPTY((*delegp)->addresses));
	REQUIRE(ISC_LIST_EMPTY((*delegp)->names));

	dns_deleg_t *deleg = *delegp;
	*delegp = NULL;

	ISC_LIST_UNLINK(delegset->delegs, deleg, link);

	isc_mem_put(delegset->mctx, deleg, sizeof(*deleg));
}

void
dns_delegset_addaddr(dns_delegset_t *delegset, dns_deleg_t *deleg,
		     const isc_netaddr_t *addr) {
	isc_netaddrlink_t *addrlink = NULL;

	REQUIRE(DNS_DELEGSET_VALID(delegset));
	REQUIRE(deleg != NULL);
	REQUIRE(addr != NULL);
	REQUIRE(deleg->type == DNS_DELEGTYPE_DELEG_ADDRESSES ||
		deleg->type == DNS_DELEGTYPE_NS_GLUES);

	addrlink = isc_mem_get(delegset->mctx, sizeof(*addrlink));
	*addrlink = (isc_netaddrlink_t){ .addr = *addr,
					 .link = ISC_LINK_INITIALIZER };

	ISC_LIST_APPEND(deleg->addresses, addrlink, link);
}

void
dns_delegset_addname(dns_delegset_t *delegset, dns_deleg_t *deleg,
		     const dns_name_t *name) {
	dns_linkedname_t *clone = NULL;

	REQUIRE(DNS_DELEGSET_VALID(delegset));
	REQUIRE(DNS_NAME_VALID(name));
	REQUIRE(deleg->type == DNS_DELEGTYPE_NS_NAMES ||
		deleg->type == DNS_DELEGTYPE_DELEG_NAMES ||
		deleg->type == DNS_DELEGTYPE_DELEG_PARAMS);

	clone = isc_mem_get(delegset->mctx, sizeof(*clone));
	dns_linkedname_init(clone);
	dns_name_dup(name, delegset->mctx, dns_name(clone));
	ISC_LIST_APPEND(deleg->names, clone, link);
}

static size_t
delegset_size(dns_delegset_t *delegset);

/*
 * NOTE: Caller needs to hold the qplru write-lock.
 */
static void
delegdb_cleanup(dns_delegdb_t *delegdb, dns_qp_t *qp, size_t requested) {
	delegdb_node_t *node = NULL;
	size_t reclaimed = 0;

	if (!isc_mem_isovermem(delegdb->mctx)) {
		return;
	}

	LIBDNS_DELEGDB_CLEANUP_START(delegdb, (int)requested);

	while (reclaimed < requested) {
		node = ISC_SIEVE_NEXT(delegdb->qplru->lru, visited, link);

		if (node == NULL) {
			break;
		}
		reclaimed += delegdb_node_size(node) +
			     delegset_size(node->delegset);

		if (LIBDNS_DELEGDB_EVICT_ENABLED()) {
			char namebuf[DNS_NAME_FORMATSIZE];
			dns_name_format(&node->zonecut, namebuf,
					sizeof(namebuf));
			LIBDNS_DELEGDB_EVICT(delegdb, node, namebuf);
		}

		delegdb_node_t *old_node = NULL;
		isc_result_t result = dns_qp_deletename(
			qp, &node->zonecut, DNS_DBNAMESPACE_NORMAL,
			(void *)&old_node, NULL);
		if (result == ISC_R_SUCCESS) {
			ISC_SIEVE_UNLINK(delegdb->qplru->lru, old_node, link);
			delegdb_node_detach(&old_node);
		}
	}

	LIBDNS_DELEGDB_CLEANUP_DONE(delegdb, (int)reclaimed);
}

static size_t
delegset_size(dns_delegset_t *delegset) {
	size_t sz = 0;

	sz += sizeof(*delegset);
	ISC_LIST_FOREACH(delegset->delegs, deleg, link) {
		sz += sizeof(*deleg);
		switch (deleg->type) {
		case DNS_DELEGTYPE_NS_GLUES:
		case DNS_DELEGTYPE_DELEG_ADDRESSES:
			ISC_LIST_FOREACH(deleg->addresses, address, link) {
				sz += sizeof(*address);
			}
			break;
		case DNS_DELEGTYPE_DELEG_PARAMS:
		case DNS_DELEGTYPE_DELEG_NAMES:
		case DNS_DELEGTYPE_NS_NAMES:
			ISC_LIST_FOREACH(deleg->names, name, link) {
				sz += sizeof(*name) + dns_name_size(name);
			}
			break;
		case DNS_DELEGTYPE_UNDEFINED:
			UNREACHABLE();
			break;
		}
	}

	return sz;
}

static dns_ttl_t
normalize_ttl(dns_delegdb_t *delegdb, dns_ttl_t ttl) {
	dns_ttl_t minttl = delegdb->config.minttl;
	dns_ttl_t maxttl = delegdb->config.maxttl;

	if (minttl > 0 && ttl < minttl) {
		return minttl;
	}

	if (maxttl > 0 && ttl > maxttl) {
		return maxttl;
	}

	/*
	 * Even if the min ttl is disabled, it doesn't make sense to add an
	 * already expired delegation. So give it at least one second.
	 */
	return ttl == 0 ? 1 : ttl;
}

static size_t
delegdb_node_prepare(dns_delegdb_t *delegdb, isc_stdtime_t now, dns_ttl_t ttl,
		     const dns_name_t *zonecut, dns_delegset_t *delegset,
		     bool pending, delegdb_node_t **nodep) {
	delegset->expires = ttl + now;

	isc_region_t zonecut_r = { 0 };
	dns_name_toregion(zonecut, &zonecut_r);

	delegdb_node_t *node = isc_mem_get(delegdb->qplru->mctx,
					   sizeof(*node) + zonecut_r.length);
	*node = (delegdb_node_t){
		.magic = DELEGDB_NODE_MAGIC,
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.link = ISC_LINK_INITIALIZER,
		.deadlink = ISC_LINK_INITIALIZER,
		.zonecut = DNS_NAME_INITEMPTY,
		.qplru = qplru_ref(delegdb->qplru),
		.pending = pending,
	};

	dns_delegset_attach(delegset, &node->delegset);

	memmove(node->zonecut_buffer, zonecut_r.base, zonecut_r.length);
	zonecut_r.base = node->zonecut_buffer;
	dns_name_fromregion(&node->zonecut, &zonecut_r);

	*nodep = node;

	return delegdb_node_size(node);
}

static void
insertroot(dns_delegdb_t *delegdb, isc_stdtime_t now, dns_ttl_t ttl,
	   dns_delegset_t *delegset) {
	delegdb_node_t *node = NULL;
	qplru_t *qplru = delegdb->qplru;

	(void)delegdb_node_prepare(delegdb, now, ttl, dns_rootname, delegset,
				   false, &node);

	RWLOCK(&qplru->lock, isc_rwlocktype_write);

	(void)dns_qp_deletename(qplru->nodes, dns_rootname,
				DNS_DBNAMESPACE_NORMAL, NULL, NULL);
	(void)dns_qp_insert(qplru->nodes, node, 0);
	delegdb_node_unref(node);

	RWUNLOCK(&qplru->lock, isc_rwlocktype_write);
}

isc_result_t
dns_delegset_insert(dns_delegdb_t *delegdb, const dns_name_t *zonecut,
		    dns_ttl_t ttl, dns_delegset_t *delegset, bool pending) {
	REQUIRE(VALID_DELEGDB(delegdb));
	REQUIRE(DNS_NAME_VALID(zonecut));
	REQUIRE(DNS_DELEGSET_VALID(delegset));

	/*
	 * Only delegset allocated by this delegdb memory context can be added
	 * in the delegdb.
	 */
	REQUIRE(delegset->mctx == delegdb->mctx);

	isc_result_t result;
	delegdb_node_t *node = NULL;
	qplru_t *qplru = delegdb->qplru;
	isc_stdtime_t now = isc_stdtime_now();
	char zonecutbuf[DNS_NAME_FORMATSIZE];

	if (LIBDNS_DELEGDB_INSERT_START_ENABLED() ||
	    LIBDNS_DELEGDB_INSERT_DONE_ENABLED())
	{
		dns_name_format(zonecut, zonecutbuf, sizeof(zonecutbuf));
	}
	LIBDNS_DELEGDB_INSERT_START(delegdb, zonecutbuf);

	/*
	 * The root zone cut has special handling: it can be proactively
	 * replaced (even if not expired), and must not be part of the LRU
	 * list. It is fine to skip the reclamation phase for this, as it is
	 * really an edge case to have to replace it anyway, and it avoids
	 * riddling the insertion code with specific root checks.
	 */
	if (dns_name_isroot(zonecut)) {
		INSIST(!pending);
		insertroot(delegdb, now, ttl, delegset);
		result = ISC_R_SUCCESS;
		goto cleanup;
	}

	ttl = normalize_ttl(delegdb, ttl);
	size_t requested = delegdb_node_prepare(delegdb, now, ttl, zonecut,
						delegset, pending, &node) +
			   delegset_size(delegset);

	RWLOCK(&qplru->lock, isc_rwlocktype_write);

	result = dns_qp_insert(qplru->nodes, node, 0);
	if (result == ISC_R_EXISTS) {
		/*
		 * Keep a delegation that is still valid, replace an expired
		 * one.
		 */
		delegdb_node_t *old_node = NULL;
		result = dns_qp_getname(qplru->nodes, zonecut,
					DNS_DBNAMESPACE_NORMAL,
					(void **)&old_node, NULL);
		INSIST(result == ISC_R_SUCCESS);
		if (isactive(old_node, now, false)) {
			RWUNLOCK(&qplru->lock, isc_rwlocktype_write);
			delegdb_node_unref(node);
			CLEANUP(ISC_R_EXISTS);
		}

		result = dns_qp_deletename(qplru->nodes, zonecut,
					   DNS_DBNAMESPACE_NORMAL, NULL, NULL);
		INSIST(result == ISC_R_SUCCESS);
		ISC_SIEVE_UNLINK(qplru->lru, old_node, link);
		delegdb_node_detach(&old_node);

		result = dns_qp_insert(qplru->nodes, node, 0);
	}
	INSIST(result == ISC_R_SUCCESS);

	/*
	 * The new node is not on the SIEVE list yet, so it cannot be evicted
	 * here.
	 */
	delegdb_cleanup(delegdb, qplru->nodes, requested);

	delegdb_node_ref(node);
	ISC_SIEVE_INSERT(qplru->lru, node, link);

	delegdb_node_unref(node);
	RWUNLOCK(&qplru->lock, isc_rwlocktype_write);

cleanup:
	LIBDNS_DELEGDB_INSERT_DONE(delegdb, zonecutbuf, result);

	return result;
}

static void
delegset_destroy(dns_delegset_t *delegset) {
	REQUIRE(DNS_DELEGSET_VALID(delegset));

	delegset->magic = 0;
	ISC_LIST_FOREACH(delegset->delegs, deleg, link) {
		ISC_LIST_UNLINK(delegset->delegs, deleg, link);

		switch (deleg->type) {
		case DNS_DELEGTYPE_NS_GLUES:
		case DNS_DELEGTYPE_DELEG_ADDRESSES:
			ISC_LIST_FOREACH(deleg->addresses, address, link) {
				ISC_LIST_UNLINK(deleg->addresses, address,
						link);
				isc_mem_put(delegset->mctx, address,
					    sizeof(*address));
			}
			break;
		case DNS_DELEGTYPE_DELEG_PARAMS:
		case DNS_DELEGTYPE_DELEG_NAMES:
		case DNS_DELEGTYPE_NS_NAMES:
			ISC_LIST_FOREACH(deleg->names, nameserver, link) {
				ISC_LIST_UNLINK(deleg->names, nameserver, link);
				dns_linkedname_free(nameserver, delegset->mctx);
				isc_mem_put(delegset->mctx, nameserver,
					    sizeof(*nameserver));
			}
			break;
		case DNS_DELEGTYPE_UNDEFINED:
			UNREACHABLE();
			break;
		}

		deleg->type = DNS_DELEGTYPE_UNDEFINED;
		isc_mem_put(delegset->mctx, deleg, sizeof(*deleg));
	}

	isc_mem_putanddetach(&delegset->mctx, delegset, sizeof(*delegset));
}
ISC_REFCOUNT_IMPL(dns_delegset, delegset_destroy);

static void
tostring_namelist(dns_namelist_t *namelist, const char *id, FILE *fp) {
	if (!ISC_LIST_EMPTY(*namelist)) {
		fprintf(fp, " %s=", id);
		ISC_LIST_FOREACH(*namelist, name, link) {
			isc_buffer_t nameb;
			char bdata[DNS_NAME_FORMATSIZE];

			isc_buffer_init(&nameb, bdata, sizeof(bdata));
			dns_name_totext(name, 0, &nameb);
			isc_buffer_putuint8(&nameb, 0);
			fprintf(fp, "%s", bdata);

			if (name != ISC_LIST_TAIL(*namelist)) {
				fprintf(fp, ",");
			}
		}
	}
}

static void
deleg_tostring_addresses(dns_deleg_t *deleg, FILE *fp) {
	bool hasv4 = false;
	bool hasv6 = false;

	ISC_LIST_FOREACH(deleg->addresses, address, link) {
		if (address->addr.family == AF_INET) {
			hasv4 = true;
		} else {
			hasv6 = true;
		}
	}

	if (hasv4) {
		bool first = true;

		fprintf(fp, " server-ipv4=");
		ISC_LIST_FOREACH(deleg->addresses, address, link) {
			char addrstr[] = "255.255.255.255";

			if (address->addr.family == AF_INET6) {
				continue;
			}

			if (!first) {
				fprintf(fp, ",");
			}
			first = false;

			inet_ntop(AF_INET, &address->addr.type, addrstr,
				  sizeof(addrstr));
			fprintf(fp, "%s", addrstr);
		}
	}

	if (hasv6) {
		bool first = true;

		fprintf(fp, " server-ipv6=");
		ISC_LIST_FOREACH(deleg->addresses, address, link) {
			char addrstr[INET6_ADDRSTRLEN];

			if (address->addr.family == AF_INET) {
				continue;
			}

			if (!first) {
				fprintf(fp, ",");
			}
			first = false;

			inet_ntop(AF_INET6, &address->addr.type, addrstr,
				  sizeof(addrstr));
			fprintf(fp, "%s", addrstr);
		}
	}
}

static void
delegset_tostring(delegdb_node_t *node, isc_stdtime_t now, FILE *fp) {
	const dns_name_t *zonecut = &node->zonecut;
	dns_delegset_t *delegset = node->delegset;
	const char *pending = node->pending ? " (pending)" : "";

	ISC_LIST_FOREACH(delegset->delegs, deleg, link) {
		isc_buffer_t zonecutb;
		char bdata[DNS_NAME_FORMATSIZE];
		dns_ttl_t ttl = 0;

		if (delegset->expires > now) {
			ttl = delegset->expires - now;
		}

		isc_buffer_init(&zonecutb, bdata, sizeof(bdata));
		dns_name_totext(zonecut, 0, &zonecutb);
		isc_buffer_putuint8(&zonecutb, 0);
		fprintf(fp, "%s %u DELEG", bdata, ttl);

		if (deleg->type == DNS_DELEGTYPE_DELEG_ADDRESSES ||
		    deleg->type == DNS_DELEGTYPE_NS_GLUES)
		{
			deleg_tostring_addresses(deleg, fp);
		} else if (deleg->type == DNS_DELEGTYPE_DELEG_NAMES ||
			   deleg->type == DNS_DELEGTYPE_NS_NAMES)
		{
			tostring_namelist(&deleg->names, "server-name", fp);
		} else if (deleg->type == DNS_DELEGTYPE_DELEG_PARAMS) {
			tostring_namelist(&deleg->names, "include-delegparam",
					  fp);
		} else {
			UNREACHABLE();
		}

		fprintf(fp, "%s\n", pending);
	}
}

void
dns_delegdb_dump(dns_delegdb_t *delegdb, bool expired, FILE *fp) {
	REQUIRE(VALID_DELEGDB(delegdb));
	REQUIRE(fp != NULL);

	dns_qpiter_t it;
	qplru_t *qplru = delegdb->qplru;
	delegdb_node_t *node = NULL;
	isc_stdtime_t now = isc_stdtime_now();

	/*
	 * The iterator is only valid while the trie does not change, so the
	 * read lock is held for the whole dump.
	 */
	RWLOCK(&qplru->lock, isc_rwlocktype_read);

	dns_qpiter_init(qplru->nodes, &it);
	while (dns_qpiter_next(&it, (void **)&node, NULL) == ISC_R_SUCCESS) {
		if (!expired && !isactive(node, now, true) && !isrootnode(node))
		{
			continue;
		}

		delegset_tostring(node, now, fp);
	}

	RWUNLOCK(&qplru->lock, isc_rwlocktype_read);
}

static void
delegset_fromnsrdataset(dns_delegdb_t *db, dns_rdataset_t *rdataset, size_t max,
			dns_delegset_t **delegsetp) {
	dns_delegset_t *delegset = NULL;
	dns_deleg_t *deleg = NULL;
	size_t count = 0;

	dns_delegset_allocset(db, &delegset);
	dns_delegset_allocdeleg(delegset, DNS_DELEGTYPE_NS_NAMES, &deleg);
	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_ns_t ns;

		dns_rdataset_current(rdataset, &rdata);
		dns_rdata_tostruct(&rdata, &ns);
		dns_delegset_addname(delegset, deleg, &ns.name);

		if (max > 0 && ++count >= max) {
			break;
		}
	}

	*delegsetp = delegset;
}

/*
 * Find out which DelegInfo type this is, and go through each element, building
 * a dns_deleg_t. The RR has been validated already, so this is just about
 * allocating resource and copying those. It can't fail.
 *
 * Return either ISC_R_SUCCESS/ISC_R_QUOTA (if we extracted more IP/names
 * than requested, it's still a SUCCESS) or DNS_R_FORMERR if
 * a mandatory key is unsupported.
 */
static isc_result_t
deleginfo_to_deleg(isc_region_t *deleginfo, dns_delegset_t *delegset,
		   size_t *count, size_t max) {
	uint16_t key, len;
	dns_deleg_t *deleg = NULL;

	/*
	 * Extract DelegInfoKey and length of DelegInfoValue.
	 */
	key = deleginfo->base[0] << 8 | deleginfo->base[1];
	isc_region_consume(deleginfo, 2);

	len = deleginfo->base[0] << 8 | deleginfo->base[1];
	isc_region_consume(deleginfo, 2);

	INSIST(deleginfo->length >= len);

	/*
	 * Go through the DelegInfoValue list and copy the elements into a
	 * dns_deleg_t. The DELEG wire format has already been validated at this
	 * point.
	 */
	switch (key) {
	case dns_rdata_delegkey_mandatory:
		/*
		 * The resolver reject unsupported mandatory keys. See
		 * draft-ietf-deleg 3.5.
		 */
		while (deleginfo->length > 0) {
			uint16_t mankey = deleginfo->base[0] << 8 |
					  deleginfo->base[1];
			isc_region_consume(deleginfo, 2);

			switch (mankey) {
			case dns_rdata_delegkey_ipv4:
			case dns_rdata_delegkey_ipv6:
			case dns_rdata_delegkey_name:
			case dns_rdata_delegkey_include:
				break;
			default:
				return DNS_R_FORMERR;
			}
		}
		break;
	case dns_rdata_delegkey_ipv4:
	case dns_rdata_delegkey_ipv6:
		dns_delegset_allocdeleg(delegset, DNS_DELEGTYPE_DELEG_ADDRESSES,
					&deleg);

		while (deleginfo->length > 0) {
			isc_netaddr_t addr = {};
			size_t addrlen;

			if (key == dns_rdata_delegkey_ipv4) {
				addr.family = AF_INET;
				addrlen = sizeof(addr.type.in);
			} else {
				addr.family = AF_INET6;
				addrlen = sizeof(addr.type.in6);
			}

			INSIST(deleginfo->length >= addrlen);

			/*
			 * The address is already in the network-byte order in
			 * the DELEG RR, so we can just copy it.
			 */
			memmove(&addr.type, deleginfo->base, addrlen);
			isc_region_consume(deleginfo, addrlen);

			dns_delegset_addaddr(delegset, deleg, &addr);

			if (++(*count) >= max) {
				return ISC_R_QUOTA;
			}
		}
		break;
	case dns_rdata_delegkey_name:
		dns_delegset_allocdeleg(delegset, DNS_DELEGTYPE_DELEG_NAMES,
					&deleg);
		goto handlenamelist;
	case dns_rdata_delegkey_include:
		dns_delegset_allocdeleg(delegset, DNS_DELEGTYPE_DELEG_PARAMS,
					&deleg);
	handlenamelist:
		while (deleginfo->length > 0) {
			dns_fixedname_t fname;
			dns_name_t *name = dns_fixedname_initname(&fname);
			isc_buffer_t b;

			isc_buffer_init(&b, deleginfo->base, deleginfo->length);
			isc_buffer_add(&b, deleginfo->length);
			isc_buffer_setactive(&b, deleginfo->length);

			INSIST(dns_name_fromwire(name, &b, 0, NULL) ==
			       ISC_R_SUCCESS);
			isc_region_consume(deleginfo,
					   isc_buffer_consumedlength(&b));

			dns_delegset_addname(delegset, deleg, name);

			if (max > 0 && ++(*count) >= max) {
				return ISC_R_QUOTA;
			}
		}
		break;
	default:
		/*
		 * Ignores unsupported non-mandatory DelegInfoKey, see
		 * draft-ietf-deleg 5.1.2.1.
		 */
		break;
	}

	return ISC_R_SUCCESS;
}

/*
 * Go through each DelegInfo of a DELEG RR DelegInfos list.
 */
#define deleginfos_to_delegs(name, delegrd, delegset, count, max)              \
	{                                                                      \
		isc_result_t result;                                           \
                                                                               \
		result = dns_rdata_in_##name##_first(delegrd);                 \
		while (result == ISC_R_SUCCESS) {                              \
			isc_region_t r;                                        \
                                                                               \
			dns_rdata_in_##name##_current(delegrd, &r);            \
			result = deleginfo_to_deleg(&r, delegset, count, max); \
			if (result == ISC_R_QUOTA) {                           \
				/*                                             \
				 * Return from the caller, stop processing     \
				 * the whole RRset.                            \
				 */                                            \
				return;                                        \
			} else if (result == DNS_R_FORMERR) {                  \
				/*                                             \
				 * Skip this whole record: a mandatory key is  \
				 * unsupported. Note that since the mandatory  \
				 * key is always first, nothing has been added \
				 * in the delegset yet, so none of the         \
				 * (supported) key has been added in the       \
				 * delegset. The whole RR is properly skipped  \
				 * without throwing an explicit error.         \
				 * The caller will call this again from the    \
				 * next RR.                                    \
				 */                                            \
				break;                                         \
			}                                                      \
                                                                               \
			result = dns_rdata_in_##name##_next(delegrd);          \
		}                                                              \
	}

static void
delegset_fromdelegrdataset(dns_delegdb_t *db, dns_rdataset_t *rdataset,
			   size_t max, dns_delegset_t **delegsetp) {
	size_t count = 0;

	dns_delegset_allocset(db, delegsetp);
	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;

		dns_rdataset_current(rdataset, &rdata);

		if (rdata.type == dns_rdatatype_deleg) {
			dns_rdata_in_deleg_t delegrd;

			dns_rdata_tostruct(&rdata, &delegrd);
			deleginfos_to_delegs(deleg, &delegrd, *delegsetp,
					     &count, max);
		} else if (rdata.type == dns_rdatatype_delegparam) {
			dns_rdata_in_delegparam_t delegparamrd;

			dns_rdata_tostruct(&rdata, &delegparamrd);
			deleginfos_to_delegs(delegparam, &delegparamrd,
					     *delegsetp, &count, max);
		} else {
			UNREACHABLE();
		}
	}
}

void
dns_delegset_fromrdataset(dns_delegdb_t *db, dns_rdataset_t *rdataset,
			  size_t max, dns_delegset_t **delegsetp) {
	if (rdataset == NULL || !dns_rdataset_isassociated(rdataset) ||
	    delegsetp == NULL || *delegsetp != NULL)
	{
		return;
	}

	switch (rdataset->type) {
	case dns_rdatatype_ns:
		delegset_fromnsrdataset(db, rdataset, max, delegsetp);
		break;
	case dns_rdatatype_deleg:
	case dns_rdatatype_delegparam:
		delegset_fromdelegrdataset(db, rdataset, max, delegsetp);
		break;
	default:
		UNREACHABLE();
	}

	(*delegsetp)->staticstub = rdataset->attributes.staticstub;

	/*
	 * This is overridden if delegset is inserted into the delegdb. But the
	 * field is set for now, in case the delegset is transirent and won't be
	 * inserted into the DB
	 */
	(*delegsetp)->expires = rdataset->ttl + isc_stdtime_now();
}

void
dns_delegset_copy(dns_delegset_t *src, dns_delegdb_t *db,
		  dns_delegset_t **delegsetp) {
	dns_delegset_t *delegset = NULL;

	REQUIRE(DNS_DELEGSET_VALID(src));
	REQUIRE(VALID_DELEGDB(db));
	REQUIRE(delegsetp != NULL && *delegsetp == NULL);

	dns_delegset_allocset(db, &delegset);
	delegset->staticstub = src->staticstub;
	delegset->expires = src->expires;

	ISC_LIST_FOREACH(src->delegs, srcdeleg, link) {
		dns_deleg_t *deleg = NULL;

		dns_delegset_allocdeleg(delegset, srcdeleg->type, &deleg);

		switch (srcdeleg->type) {
		case DNS_DELEGTYPE_NS_GLUES:
		case DNS_DELEGTYPE_DELEG_ADDRESSES:
			ISC_LIST_FOREACH(srcdeleg->addresses, addr, link) {
				dns_delegset_addaddr(delegset, deleg,
						     &addr->addr);
			}
			break;
		case DNS_DELEGTYPE_DELEG_PARAMS:
		case DNS_DELEGTYPE_DELEG_NAMES:
		case DNS_DELEGTYPE_NS_NAMES:
			ISC_LIST_FOREACH(srcdeleg->names, name, link) {
				dns_delegset_addname(delegset, deleg,
						     dns_linkedname_name(name));
			}
			break;
		case DNS_DELEGTYPE_UNDEFINED:
			UNREACHABLE();
			break;
		}
	}

	*delegsetp = delegset;
}

static isc_result_t
deleg_deletetree(qplru_t *qplru, const dns_name_t *name) {
	isc_result_t result;
	delegdb_node_t *node = NULL;
	dns_qpiter_t it;
	ISC_LIST(delegdb_node_t) deadnodes = ISC_LIST_INITIALIZER;

	result = dns_qp_lookup(qplru->nodes, name, DNS_DBNAMESPACE_NORMAL, &it,
			       NULL, (void **)&node, NULL);
	if (result != ISC_R_SUCCESS) {
		goto out;
	}

	INSIST(VALID_DELEGDB_NODE(node));
	do {
		/*
		 * Because QP doesn't allow deleting a node while using the
		 * iterator, the approach is different than `deleg_deletenode()`
		 * here. Instead of removing the node immediately, we add it
		 * into a list that we'll go through after, then delete each
		 * node.
		 */
		ISC_LIST_APPEND(deadnodes, node, deadlink);

		result = dns_qpiter_next(&it, (void **)&node, NULL);
		if (result == ISC_R_NOMORE) {
			result = ISC_R_SUCCESS;
			break;
		}

		INSIST(VALID_DELEGDB_NODE(node));
		if (!dns_name_issubdomain(&node->zonecut, name)) {
			break;
		}
	} while (result == ISC_R_SUCCESS);

out:
	if (ISC_LIST_EMPTY(deadnodes)) {
		result = ISC_R_NOTFOUND;
	} else {
		/*
		 * Let's actually delete the deadnodes!
		 */
		ISC_LIST_FOREACH(deadnodes, deadnode, deadlink) {
			delegdb_node_t *old_node = NULL;
			result = dns_qp_deletename(qplru->nodes,
						   &deadnode->zonecut,
						   DNS_DBNAMESPACE_NORMAL,
						   (void *)&old_node, NULL);
			INSIST(result == ISC_R_SUCCESS);
			INSIST(old_node == deadnode);
			ISC_SIEVE_UNLINK(qplru->lru, old_node, link);
			delegdb_node_detach(&old_node);
		}
	}

	return result;
}

static isc_result_t
deleg_deletenode(qplru_t *qplru, const dns_name_t *name) {
	delegdb_node_t *old_node = NULL;
	isc_result_t result = dns_qp_deletename(qplru->nodes, name,
						DNS_DBNAMESPACE_NORMAL,
						(void *)&old_node, NULL);
	if (result == ISC_R_SUCCESS) {
		ISC_SIEVE_UNLINK(qplru->lru, old_node, link);
		delegdb_node_detach(&old_node);
	}

	return result;
}

isc_result_t
dns_delegdb_delete(dns_delegdb_t *delegdb, const dns_name_t *name, bool tree) {
	REQUIRE(VALID_DELEGDB(delegdb));
	REQUIRE(DNS_NAME_VALID(name));

	qplru_t *qplru = delegdb->qplru;
	isc_result_t result = ISC_R_SHUTTINGDOWN;
	char namebuf[DNS_NAME_FORMATSIZE];

	/*
	 * Once added, the root node must always remain in the DB.
	 */
	if (dns_name_isroot(name)) {
		return DNS_R_REFUSED;
	}

	if (LIBDNS_DELEGDB_DELETE_ENABLED()) {
		dns_name_format(name, namebuf, sizeof(namebuf));
	}

	RWLOCK(&qplru->lock, isc_rwlocktype_write);
	if (tree) {
		result = deleg_deletetree(qplru, name);
	} else {
		result = deleg_deletenode(qplru, name);
	}
	RWUNLOCK(&qplru->lock, isc_rwlocktype_write);

	LIBDNS_DELEGDB_DELETE(delegdb, namebuf, (int)tree, result);

	return result;
}

static void
qplru_shutdown_rcu(struct rcu_head *rcu_head) {
	qplru_t *qplru = caa_container_of(rcu_head, qplru_t, rcu_head);

	ISC_SIEVE_FOREACH(qplru->lru, node, link) {
		ISC_SIEVE_UNLINK(qplru->lru, node, link);
		delegdb_node_detach(&node);
	}

	dns_qp_destroy(&qplru->nodes);

	qplru_detach(&qplru);
}

static void
delegdb_setsize(dns_delegdb_t *delegdb, size_t size) {
	size_t lowater;
	size_t hiwater;

	REQUIRE(VALID_DELEGDB(delegdb));

	if (size != 0 && size < DELEGDB_MINSIZE) {
		size = DELEGDB_MINSIZE;
	}

	hiwater = size - (size >> 3); /* Approximately 7/8ths. */
	lowater = size - (size >> 2); /* Approximately 3/4ths. */

	if (size == 0 || hiwater == 0 || lowater == 0) {
		isc_mem_clearwater(delegdb->mctx);

		/*
		 * TODO: Is it worth a warning if size > 0? Sounds like
		 * implicit overmem bypass, so the user should be warned...
		 */
	} else {
		isc_mem_setwater(delegdb->mctx, hiwater, lowater);
	}
}

dns_delegdb_config_t
dns_delegdb_getconfig(dns_delegdb_t *delegdb) {
	REQUIRE(VALID_DELEGDB(delegdb));
	return delegdb->config;
}

void
dns_delegdb_setconfig(dns_delegdb_t *delegdb,
		      const dns_delegdb_config_t *config) {
	REQUIRE(isc_loop_get(isc_tid()) == isc_loop_main());
	REQUIRE(VALID_DELEGDB(delegdb));

	delegdb->config = *config;

	delegdb_setsize(delegdb, delegdb->config.dbsize);
}

typedef struct {
	dns_delegdb_t *db;
	dns_delegset_t *delegset;
	dns_deleg_t *deleg;
	bool empty_file;
} delegdb_rootns_ctx_t;

static isc_result_t
delegdb_rootns_update(void *arg, const dns_name_t *name,
		      dns_rdataset_t *rdataset, dns_diffop_t op DNS__DB_FLARG) {
	delegdb_rootns_ctx_t *ctx = arg;

	REQUIRE(VALID_DELEGDB(ctx->db));
	REQUIRE(DNS_DELEGSET_VALID(ctx->delegset));

	ctx->empty_file = false;

	if (op != DNS_DIFFOP_ADD) {
		return ISC_R_NOTIMPLEMENTED;
	}

	if (dns_name_isroot(name) && rdataset->type == dns_rdatatype_ns) {
		/*
		 * We don't need root NS names, we're only interested in the
		 * glues. (Otherwise, no point of root hints...)
		 *
		 * Altough, let's fail (see below) if a non-root NS name is
		 * defined here, as it doesn't make any sense.
		 */
		return ISC_R_SUCCESS;
	}

	if (rdataset->type != dns_rdatatype_a &&
	    rdataset->type != dns_rdatatype_aaaa)
	{
		char namestr[DNS_NAME_FORMATSIZE];
		char typestr[DNS_RDATATYPE_FORMATSIZE];

		dns_name_format(name, namestr, sizeof(namestr));
		dns_rdatatype_format(rdataset->type, typestr, sizeof(typestr));
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_HINTS,
			      ISC_LOG_NOTICE,
			      "hints loading has skipped the rdataset %s/%s",
			      namestr, typestr);

		/*
		 * Do not fail the whole root hint loading, though this is
		 * suspicious, hence the log.
		 */
		return ISC_R_SUCCESS;
	}

	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		isc_netaddr_t addr = {};

		switch (rdataset->type) {
		case dns_rdatatype_a: {
			dns_rdata_in_a_t a;

			dns_rdataset_current(rdataset, &rdata);
			dns_rdata_tostruct(&rdata, &a);
			addr.type.in = a.in_addr;
			addr.family = AF_INET;
			break;
		}
		case dns_rdatatype_aaaa: {
			dns_rdata_in_aaaa_t aaaa;

			dns_rdataset_current(rdataset, &rdata);
			dns_rdata_tostruct(&rdata, &aaaa);
			addr.type.in6 = aaaa.in6_addr;
			addr.family = AF_INET6;
			break;
		}
		default:
			UNREACHABLE();
		}

		dns_delegset_addaddr(ctx->delegset, ctx->deleg, &addr);
	}

	return ISC_R_SUCCESS;
}

void
dns_delegdb_rootns_prepare(dns_delegdb_t *db, dns_rdatacallbacks_t *callbacks) {
	REQUIRE(VALID_DELEGDB(db));
	REQUIRE(DNS_CALLBACK_VALID(callbacks));

	callbacks->update = delegdb_rootns_update;

	delegdb_rootns_ctx_t *ctx = isc_mem_cget(db->mctx, 1, sizeof(*ctx));
	dns_delegdb_attach(db, &ctx->db);
	dns_delegset_allocset(db, &ctx->delegset);
	dns_delegset_allocdeleg(ctx->delegset, DNS_DELEGTYPE_NS_GLUES,
				&ctx->deleg);
	ctx->empty_file = true;
	callbacks->add_private = ctx;
}

isc_result_t
dns_delegdb_rootns_commit(dns_rdatacallbacks_t *callbacks) {
	delegdb_rootns_ctx_t *ctx = callbacks->add_private;
	isc_result_t result;

	REQUIRE(VALID_DELEGDB(ctx->db));
	REQUIRE(DNS_DELEGSET_VALID(ctx->delegset));

	/*
	 * The root hints file was empty, this is not really an error.
	 */
	if (ctx->empty_file) {
		INSIST(ISC_LIST_EMPTY(ctx->deleg->addresses));
		return ISC_R_SUCCESS;
	}

	/*
	 * No matter what there was in the root hints file, there were no
	 * glues at all.
	 */
	if (ISC_LIST_EMPTY(ctx->deleg->addresses)) {
		return ISC_R_FAILURE;
	}

	/*
	 * Root NS delegset insertion can't fail. TTL of 0, so it will prime
	 * first time root hints are used.
	 */
	result = dns_delegset_insert(ctx->db, dns_rootname, 0, ctx->delegset,
				     false);
	INSIST(result == ISC_R_SUCCESS);

	return result;
}

void
dns_delegdb_rootns_cleanup(dns_rdatacallbacks_t *callbacks) {
	delegdb_rootns_ctx_t *ctx = callbacks->add_private;
	dns_delegdb_t *db = NULL;

	REQUIRE(VALID_DELEGDB(ctx->db));
	REQUIRE(DNS_DELEGSET_VALID(ctx->delegset));

	dns_delegdb_attach(ctx->db, &db);
	dns_delegset_detach(&ctx->delegset);
	dns_delegdb_detach(&ctx->db);
	isc_mem_cput(db->mctx, ctx, 1, sizeof(*ctx));
	callbacks->add_private = NULL;
	dns_delegdb_detach(&db);
}
