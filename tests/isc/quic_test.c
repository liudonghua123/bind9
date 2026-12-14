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

#include <inttypes.h>
#include <sched.h>  /* IWYU pragma: keep */
#include <setjmp.h> /* IWYU pragma: keep */
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h> /* IWYU pragma: keep */
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/atomic.h>
#include <isc/lib.h>
#include <isc/loop.h>
#include <isc/quic.h>
#include <isc/random.h>
#include <isc/urcu.h>

#include "netmgr_common.h"

#include <tests/isc.h>

typedef struct endpoint endpoint_t;
typedef struct conn_state conn_state_t;
typedef struct stream_state stream_state_t;

struct stream_state {
	int64_t id;
	uint32_t partial;
	uint32_t cursor;
	size_t total_acked;
	ISC_LINK(stream_state_t) link;
};

struct conn_state {
	isc_quic_conn_t *conn;
	ISC_LIST(stream_state_t) stream;
	uint8_t token[ISC_QUIC_BIND_NORMAL_TOKEN_LENGTH];
};

struct endpoint {
	uint32_t len;
	_Atomic(uint32_t) handshakes;
	_Atomic(uint32_t) timedout;
	_Atomic(uint32_t) dead;
	uint32_t total_read;
	isc_quic_router_t *router;
	isc_quic_conn_options_t opts;
	conn_state_t state[] ISC_ATTR_COUNTED_BY(len);
};

constexpr isc_tid_t connection_tid = 3;

constexpr uint8_t client_dcid[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
};

constexpr uint8_t unknown_cid[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
};

/* Adapted from https://quic.xargs.org/ */
constexpr uint8_t initial_frame_v1[1200] = {
	/*
	 * Long Header Packet Byte (RFC9000, Section 17.2):
	 * 11000000
	 * ││├┘├┘├┘
	 * │││ │ └── Packet number field length (1-byte)
	 * │││ └──── Reserved Bits (RFC9000, Section 17.2.2)
	 * ││└────── Long Packet Type (RFC9000, Section 17.2, Table 5)
	 * │└─────── Fixed Bit
	 * └──────── Header Form
	 */
	0xc0,
	/* QUIC version v1 */
	0x00, 0x00, 0x00, 0x01,
	/* 8-bytes of DCID to follow */
	0x08,
	/* DCID */
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	/* 5-bytes of SCID to follow */
	0x05,
	/* SCID */
	0xF0, 0xF1, 0xF2, 0xF3, 0xF4,
	/* 0-bytes of token to follow */
	0x00,
	/* 259-bytes of packet to follow */
	0x41, 0x03,
	/* Packet number */
	0x00
	/* The rest is zero-padded packet information that won't be inspected */
};

constexpr uint8_t initial_frame_reserved_version[1200] = {
	/*
	 * Long Header Packet Byte (RFC9000, Section 17.2):
	 * 11000000
	 * ││├┘├┘├┘
	 * │││ │ └── Packet number field length (1-byte)
	 * │││ └──── Reserved Bits (RFC9000, Section 17.2.2)
	 * ││└────── Long Packet Type (RFC9000, Section 17.2, Table 5)
	 * │└─────── Fixed Bit
	 * └──────── Header Form
	 */
	0xC0,
	/* QUIC reserved version */
	0x0A, 0x0A, 0x0A, 0x0A,
	/* 8-bytes of DCID to follow */
	0x08,
	/* DCID */
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	/* 5-bytes of SCID to follow */
	0x05,
	/* SCID */
	0xF0, 0xF1, 0xF2, 0xF3, 0xF4,
	/* 0-bytes of token to follow */
	0x00,
	/* 259-bytes of packet to follow */
	0x41, 0x03,
	/* Packet number */
	0x00
	/* The rest is zero-padded packet information that won't be inspected */
};

/*
 * A 1-RTT packet for the connection identified by client_dcid. Its last 16
 * bytes deliberately differ from stateless_reset_token.
 */
constexpr uint8_t short_header_v1[] = {
	/*
	 * Short Header Packet Byte (RFC9000, Section 17.3.1):
	 * 01000000
	 * │││├┘│├┘
	 * ││││ │└── Packet Number Length (1-byte)
	 * ││││ └─── Key Phase
	 * │││└───── Reserved Bits
	 * ││└────── Spin Bit
	 * │└─────── Fixed Bit
	 * └──────── Header Form
	 */
	0x40,
	/* DCID (always router->cidlen bytes in a Short header) */
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	/* Packet number */
	0x00,
	/* Protected payload including the AEAD tag; never inspected */
	0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB,
	0xAC, 0xAD, 0xAE, 0xAF
};

constexpr uint8_t stateless_reset_token[ISC_QUIC_STATELESS_TOKEN_LENGTH] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
};

constexpr uint8_t stateless_reset_packet[] = {
	0x40, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0x00, 0x01, 0x02, 0x03,
	0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
};

static const uint8_t alpn[] = { 0x03, 'O', 'w', 'O' };

static const uint8_t messages[][3] = {
	{ 'H', 'i', '!' },
	{ 'U', 'w', 'U' },
	{ 'O', 'w', 'O' },
	{ 'B', 'y', 'e' },
};

static isc_sockaddr_t client_lo_addr;
static isc_sockaddr_t client_addr[32];
static isc_sockaddr_t server_addr;

static bool dns_wire = false;

static isc_tlsctx_t *client_tlsctx = NULL;
static isc_tlsctx_t *server_tlsctx = NULL;

static isc_nm_quiclistener_t *server_listener = NULL;
static isc_quic_router_t *faux_server_router = NULL;

static isc_timer_t *faux_trigger_timer;

static atomic_uint_fast64_t client_handshakes;
static atomic_uint_fast64_t server_handshakes;

static atomic_uint_fast64_t client_timeouts;
static atomic_uint_fast64_t server_timeouts;

static atomic_uint_fast64_t client_total_recv;
static atomic_uint_fast64_t server_total_recv;

static atomic_uint_fast64_t client_count_sent;
static atomic_uint_fast64_t server_count_sent;

static atomic_int_fast64_t faux_udp_sent;

static uint64_t client_expected_handshakes;
static uint64_t server_expected_handshakes;

static isc_quic_conn_options_t client_opts;
static isc_quic_conn_options_t server_opts;

static size_t client_partial;
static size_t server_partial;

static const char *sni = "bind9.local";

static isc_result_t
handshake_completed_cb(void *cbarg);

static void
new_token_cb(isc_quic_conn_t *conn, void *cbarg, isc_constregion_t token);

static isc_result_t
stream_opened_cb(isc_quic_conn_t *conn, void *cbarg, void **stream_data,
		 int64_t stream_id);

static isc_result_t
stream_closed_cb(isc_quic_conn_t *conn, void *cbarg, int64_t stream_id,
		 void *stream_data, isc_quic_application_error_kind_t kind,
		 uint64_t rx_application_error_code,
		 uint64_t tx_application_error_code);

static isc_result_t
data_read_cb(isc_quic_conn_t *conn, void *cbarg,
	     isc_quic_stream_data_info_t info, isc_constregion_t data);

static isc_result_t
data_abandoned_cb(isc_quic_conn_t *conn, void *cbarg,
		  isc_quic_stream_data_info_t info, isc_constregion_t data);

static void
data_acked_cb(isc_quic_conn_t *conn, void *cbarg, void *dataarg,
	      isc_quic_stream_data_info_t info);

static const isc_quic_conn_callbacks_t callbacks = {
	.handshake_completed = handshake_completed_cb,
	.new_token = new_token_cb,
	.stream_opened = stream_opened_cb,
	.stream_closed = stream_closed_cb,
	.data_read = data_read_cb,
	.data_abandoned = data_abandoned_cb,
	.data_acked = data_acked_cb,
};

static int
global_setup(void **state ISC_ATTR_UNUSED) {
	size_t i;

	isc_sockaddr_fromin6(&server_addr, &in6addr_loopback, 9000);

	for (i = 0; i < ARRAY_SIZE(client_addr); i++) {
		isc_sockaddr_fromin6(&client_addr[i], &in6addr_loopback,
				     9100 + i);
	}

	isc_sockaddr_fromin6(&client_lo_addr, &in6addr_loopback, 0);

	return 0;
}

static int
global_teardown(void **state ISC_ATTR_UNUSED) {
	rcu_barrier();
	return 0;
}

static int
setup_quic_nm_test(void **state) {
	isc_result_t result;

	client_partial = 0;
	server_partial = 0;

	faux_trigger_timer = NULL;

	isc_quic_router_create(isc_g_mctx, ISC_QUIC_CID_MAX_LENGTH,
			       &faux_server_router);

	CHECK(isc_tlsctx_createclient(&client_tlsctx));
	CHECK(isc_quic_tlsctx_client_configure(client_tlsctx));

	CHECK(isc_tlsctx_createserver(NULL, NULL, &server_tlsctx));
	CHECK(isc_quic_tlsctx_server_configure(server_tlsctx));

	atomic_init(&client_handshakes, 0);
	atomic_init(&server_handshakes, 0);

	atomic_init(&client_timeouts, 0);
	atomic_init(&server_timeouts, 0);

	atomic_init(&client_total_recv, 0);
	atomic_init(&server_total_recv, 0);

	atomic_init(&client_count_sent, 0);
	atomic_init(&server_count_sent, 0);

	atomic_init(&faux_udp_sent, 0);

	client_expected_handshakes = UINT64_MAX;
	server_expected_handshakes = UINT64_MAX;

	return setup_managers(state);

cleanup:
	return -1;
}

static int
teardown_quic_nm_test(void **state) {
	isc_tlsctx_free(&server_tlsctx);
	isc_tlsctx_free(&client_tlsctx);

	isc_quic_router_detach(&faux_server_router);

	assert_null(faux_trigger_timer);

	assert_null(server_listener);

	assert_int_equal(atomic_load(&client_handshakes),
			 client_expected_handshakes);

	assert_int_equal(atomic_load(&server_handshakes),
			 server_expected_handshakes);

	return teardown_managers(state);
}

static void
async_loop_shutdown(void *cbarg ISC_ATTR_UNUSED) {
	isc_timer_destroy(&faux_trigger_timer);
	isc_loopmgr_shutdown();
}

static void
endpoint_create(bool is_server, size_t len, endpoint_t **ep) {
	isc_quic_router_t *router = NULL;
	isc_tlsctx_t *tlsctx = NULL;
	isc_result_t result;
	endpoint_t *e;

	isc_quic_router_create(isc_g_mctx, ISC_QUIC_CID_MAX_LENGTH, &router);
	assert_non_null(router);

	if (is_server) {
		result = isc_tlsctx_createserver(NULL, NULL, &tlsctx);
		assert_int_equal(result, ISC_R_SUCCESS);

		isc_tlsctx_set_random_session_id_context(tlsctx);

		result = isc_quic_tlsctx_server_configure(tlsctx);
		assert_int_equal(result, ISC_R_SUCCESS);
	} else {
		result = isc_tlsctx_createclient(&tlsctx);
		assert_int_equal(result, ISC_R_SUCCESS);

		isc_tlsctx_set_random_session_id_context(tlsctx);

		result = isc_quic_tlsctx_client_configure(tlsctx);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	e = isc_mem_get(isc_g_mctx, STRUCT_FLEX_SIZE(e, state, len));
	*e = (endpoint_t){
		.len = len,
		.router = router,
		.opts = { .dns_wire = dns_wire,
			  .tlsctx = tlsctx,
			  .alpn = { .base = alpn, .length = sizeof(alpn) },
			  .idle_timeout = 900000000,
			  .handshake_timeout = 900000000,
		},
	};
	memset(e->state, 0, sizeof(*e->state) * len);

	*ep = e;
}

static void
endpoint_destroy(endpoint_t **ep) {
	endpoint_t *e = MOVE_OWNERSHIP(*ep);
	size_t i;

	isc_tlsctx_free(&e->opts.tlsctx);

	for (i = 0; i < e->len; i++) {
		ISC_LIST_FOREACH(e->state[i].stream, s, link) {
			isc_mem_put(isc_g_mctx, s, sizeof(*s));
		}

		if (e->state[i].conn == NULL) {
			continue;
		}

		isc_quic_conn_shutdown(e->state[i].conn);
		isc_quic_conn_unref(e->state[i].conn);
	}

	isc_quic_router_unref(e->router);

	isc_mem_put(isc_g_mctx, e, STRUCT_FLEX_SIZE(e, state, e->len));
}

static isc_result_t
handshake_completed_cb(void *cbarg) {
	endpoint_t *e = cbarg;
	atomic_fetch_add_relaxed(&e->handshakes, 1);
	return ISC_R_SUCCESS;
}

static void
new_token_cb(isc_quic_conn_t *conn, void *cbarg, isc_constregion_t token) {
	endpoint_t *e = cbarg;
	size_t i;

	for (i = 0; i < e->len; i++) {
		if (e->state[i].conn == conn) {
			assert_int_equal(token.length,
					 ISC_QUIC_BIND_NORMAL_TOKEN_LENGTH);
			memmove(e->state[i].token, token.base, token.length);
			return;
		}
	}

	UNREACHABLE();
}

static isc_result_t
stream_opened_cb(isc_quic_conn_t *conn, void *cbarg, void **stream_data,
		 int64_t stream_id) {
	endpoint_t *e = cbarg;
	stream_state_t *s;
	size_t i;

	for (i = 0; i < e->len; i++) {
		if (e->state[i].conn == conn) {
			s = isc_mem_get(isc_g_mctx, sizeof(*s));
			*s = (stream_state_t){
				.id = stream_id,
				.link = ISC_LINK_INITIALIZER,
			};
			ISC_LIST_APPEND(e->state[i].stream, s, link);
			*stream_data = s;
			return ISC_R_SUCCESS;
		}
	}

	UNREACHABLE();
}

static isc_result_t
stream_closed_cb(isc_quic_conn_t *conn, void *cbarg, int64_t stream_id,
		 void *stream_data,
		 isc_quic_application_error_kind_t kind ISC_ATTR_UNUSED,
		 uint64_t rx_application_error_code ISC_ATTR_UNUSED,
		 uint64_t tx_application_error_code ISC_ATTR_UNUSED) {
	stream_state_t *s = stream_data;
	endpoint_t *e = cbarg;
	size_t i;

	for (i = 0; i < e->len; i++) {
		if (e->state[i].conn == conn) {
			assert_int_not_equal(i, e->len);
			assert_int_equal(s->id, stream_id);

			ISC_LIST_UNLINK(e->state[i].stream, s, link);
			isc_mem_put(isc_g_mctx, s, sizeof(*s));
			return ISC_R_SUCCESS;
		}
	}

	UNREACHABLE();
}

static isc_result_t
data_read_cb(isc_quic_conn_t *conn, void *cbarg,
	     isc_quic_stream_data_info_t info, isc_constregion_t data) {
	stream_state_t *s = info.stream_data;
	endpoint_t *e = cbarg;
	size_t i, len;

	assert_int_equal(s->id, info.stream_id);

	for (i = 0; i < e->len; i++) {
		if (e->state[i].conn == conn) {
			break;
		}
	}
	assert_int_not_equal(i, e->len);

	char *cur = (void *)data.base;
	len = data.length;
	if (s->partial != 0) {
		if (len < sizeof(messages[s->cursor]) - s->partial) {
			assert_memory_equal(cur,
					    messages[s->cursor] + s->partial,
					    data.length);
			s->partial += data.length;
			return ISC_R_SUCCESS;
		}

		len = sizeof(messages[s->cursor]) - s->partial;
		assert_memory_equal(cur, messages[s->cursor] + s->partial, len);
		s->partial = 0;
		s->cursor = (s->cursor + 1) % ARRAY_SIZE(messages);
		cur += len;
	}

	len = data.length - len;

	while (len >= 3) {
		assert_memory_equal(cur, messages[s->cursor],
				    sizeof(messages[s->cursor]));
		s->cursor = (s->cursor + 1) % ARRAY_SIZE(messages);
		cur += 3;
		len -= 3;
		fflush(stderr);
	}

	s->partial = len;
	if (len != 0) {
		assert_memory_equal(cur, messages[s->cursor], len);
	}

	return ISC_R_SUCCESS;
}

static isc_result_t
data_abandoned_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED,
		  void *cbarg ISC_ATTR_UNUSED, isc_quic_stream_data_info_t info,
		  isc_constregion_t data ISC_ATTR_UNUSED) {
	stream_state_t *s = info.stream_data;

	assert_int_equal(s->id, info.stream_id);

	return ISC_R_SUCCESS;
}

static void
data_acked_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED,
	      void *cbarg ISC_ATTR_UNUSED, void *dataarg ISC_ATTR_UNUSED,
	      isc_quic_stream_data_info_t info ISC_ATTR_UNUSED) {
	stream_state_t *s = dataarg;

	if (dataarg != NULL) {
		s->total_acked++;
	}
}

static void
try_exchange_packets(isc_quic_conn_t *conn1, isc_quic_conn_t *conn2) {
	uint8_t buf[ISC_QUIC_PACKET_MAX_LENGTH];
	isc_constregion_t packet = { 0, buf };
	isc_region_t out = { .base = buf, .length = sizeof(buf) };
	isc_sockaddr_t addr1, addr2;
	isc_result_t result;
	size_t len;

	len = 0;
	result = isc_quic_conn_pull_packet(conn1, out, &len, &addr1, &addr2);
	if (result == ISC_R_SUCCESS) {
		assert_int_in_range(len, 1, sizeof(buf));
		packet.length = len;
		(void)isc_quic_conn_push_packet(conn2, packet, &addr2, &addr1);
	}

	len = 0;
	result = isc_quic_conn_pull_packet(conn2, out, &len, &addr2, &addr1);
	if (result == ISC_R_SUCCESS) {
		assert_int_in_range(len, 1, sizeof(buf));
		packet.length = len;
		(void)isc_quic_conn_push_packet(conn1, packet, &addr1, &addr2);
	}
}

ISC_ATTR_UNUSED
static isc_result_t
quic_unreachable_accept_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			   isc_result_t result ISC_ATTR_UNUSED,
			   void *cbarg ISC_ATTR_UNUSED) {
	UNREACHABLE();
}

static isc_result_t
quic_unreachable_stream_open_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
				isc_result_t result ISC_ATTR_UNUSED,
				void *cbarg ISC_ATTR_UNUSED) {
	UNREACHABLE();
}

ISC_ATTR_UNUSED
static void
quic_unreachable_recv_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			 isc_result_t result ISC_ATTR_UNUSED,
			 isc_region_t *region ISC_ATTR_UNUSED,
			 void *cbarg ISC_ATTR_UNUSED) {
	UNREACHABLE();
}

static isc_result_t
quic_failed_listener_accept_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			       isc_result_t result,
			       void *cbarg ISC_ATTR_UNUSED) {
	assert_int_equal(result, ISC_R_SUCCESS);

	if (atomic_fetch_add_relaxed(&server_handshakes, 1) > 0) {
		isc_loopmgr_shutdown();
		return ISC_R_SUCCESS;
	}

	return ISC_R_FAILURE;
}

static void
quic_failed_recv_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED, isc_result_t result,
		    isc_region_t *region, void *cbarg ISC_ATTR_UNUSED) {
	assert_int_not_equal(result, ISC_R_SUCCESS);
	assert_null(region);
}

static void
quic_stop_listening(void *arg ISC_ATTR_UNUSED) {
	isc_nm_quiclistener_stop(server_listener);
	isc_nm_quiclistener_detach(&server_listener);
}

ISC_ATTR_UNUSED
static void
udp_stop_listening(void *arg ISC_ATTR_UNUSED) {
	isc_nm_udplistener_stop(udp_listen_sock);
	isc_nm_udplistener_detach(&udp_listen_sock);
}

ISC_RUN_TEST_IMPL(isc_quic_router_cid) {
	isc_quic_router_t *router = NULL;
	isc_quic_conn_t *conn, *found;
	isc_constregion_t cid;
	isc_result_t result;
	isc_tid_t tid = ISC_TID_UNKNOWN;

	isc_quic_conn_options_t opts = {
		.alpn = { sizeof(alpn), alpn },
	};

	isc_quic_router_create(isc_g_mctx, sizeof(client_dcid), &router);

	result = isc_tlsctx_createclient(&opts.tlsctx);
	assert_int_equal(result, ISC_R_SUCCESS);
	conn = NULL;
	result = isc_quic_conn_client_create(
		isc_g_mctx, router, NULL, NULL, &opts, ISC_QUIC_VERSION_V1,
		(isc_constregion_t){ 0, NULL }, NULL, &client_addr[0],
		&server_addr, &conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	cid = (isc_constregion_t){ sizeof(client_dcid), client_dcid };
	result = isc_quic_router_add_cid(router, cid, connection_tid, conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	cid = (isc_constregion_t){ sizeof(client_dcid), client_dcid };
	result = isc_quic_router_add_cid(router, cid, connection_tid, conn);
	assert_int_equal(result, ISC_R_EXISTS);

	found = NULL;
	cid = (isc_constregion_t){ sizeof(client_dcid), client_dcid };
	result = isc_quic_router_get_cid(router, cid, &tid, &found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(found, conn);
	assert_int_equal(tid, connection_tid);
	isc_quic_conn_unref(found);

	found = NULL;
	cid = (isc_constregion_t){ sizeof(unknown_cid), unknown_cid };
	result = isc_quic_router_get_cid(router, cid, NULL, &found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	cid = (isc_constregion_t){ sizeof(unknown_cid), unknown_cid };
	result = isc_quic_router_add_cid(router, cid, connection_tid, conn);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = isc_quic_router_del_cid(router, cid);
	assert_int_equal(result, ISC_R_SUCCESS);

	cid = (isc_constregion_t){ sizeof(client_dcid), client_dcid };
	result = isc_quic_router_del_cid(router, cid);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = isc_quic_router_del_cid(router, cid);
	assert_int_equal(result, ISC_R_NOTFOUND);

	isc_quic_router_detach(&router);
	isc_quic_conn_detach(&conn);
}

ISC_RUN_TEST_IMPL(isc_quic_router_stateless_reset) {
	uint8_t token[ISC_QUIC_STATELESS_TOKEN_LENGTH];
	isc_quic_router_t *router = NULL;
	isc_quic_conn_t *conn, *found;
	isc_result_t result;
	isc_tid_t tid = ISC_TID_UNKNOWN;

	isc_quic_conn_options_t opts = {
		.alpn = { sizeof(alpn), alpn },
	};

	isc_quic_router_create(isc_g_mctx, sizeof(client_dcid), &router);

	result = isc_tlsctx_createclient(&opts.tlsctx);
	assert_int_equal(result, ISC_R_SUCCESS);
	conn = NULL;
	result = isc_quic_conn_client_create(
		isc_g_mctx, router, NULL, NULL, &opts, ISC_QUIC_VERSION_V1,
		(isc_constregion_t){ 0, NULL }, NULL, &client_addr[0],
		&server_addr, &conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_random_buf(token, sizeof(token));

	found = NULL;
	result = isc_quic_router_get_stateless_reset(router, token, NULL,
						     &found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = isc_quic_router_add_stateless_reset(router, token,
						     connection_tid, conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_router_add_stateless_reset(router, token,
						     connection_tid, conn);
	assert_int_equal(result, ISC_R_EXISTS);

	found = NULL;
	result = isc_quic_router_get_stateless_reset(router, token, &tid,
						     &found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(found, conn);
	assert_int_equal(tid, connection_tid);
	isc_quic_conn_unref(found);

	result = isc_quic_router_del_stateless_reset(router, token);
	assert_int_equal(result, ISC_R_SUCCESS);

	found = NULL;
	result = isc_quic_router_get_stateless_reset(router, token, NULL,
						     &found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = isc_quic_router_del_stateless_reset(router, token);
	assert_int_equal(result, ISC_R_NOTFOUND);

	isc_quic_router_detach(&router);
	isc_quic_conn_detach(&conn);
}

ISC_RUN_TEST_IMPL(isc_quic_router_packet) {
	isc_quic_packet_info_t info;
	isc_quic_router_t *router = NULL;
	isc_quic_conn_t *conn, *found;
	isc_result_t result;
	isc_tid_t tid = ISC_TID_UNKNOWN;

	isc_quic_conn_options_t opts = {
		.alpn = { sizeof(alpn), alpn },
	};

	isc_quic_router_create(isc_g_mctx, sizeof(client_dcid), &router);

	result = isc_tlsctx_createclient(&opts.tlsctx);
	assert_int_equal(result, ISC_R_SUCCESS);
	conn = NULL;
	result = isc_quic_conn_client_create(
		isc_g_mctx, router, NULL, NULL, &opts, ISC_QUIC_VERSION_V1,
		(isc_constregion_t){ 0, NULL }, NULL, &client_addr[0],
		&server_addr, &conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* Initial CRYPTO frames MUST be 1200 bytes */
	found = NULL;
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 1199, initial_frame_v1 }, &info, NULL,
		&found);
	assert_int_equal(result, ISC_R_IGNORE);
	assert_int_equal(info.version, ISC_QUIC_VERSION_V1);
	assert_ptr_equal(found, NULL);

	/* Use reserved version 0x0A0A0A0A */
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 1200, initial_frame_reserved_version },
		&info, NULL, &found);
	assert_int_equal(result, ISC_R_NOTIMPLEMENTED);
	assert_int_equal(info.version, ISC_QUIC_VERSION_UNKNOWN);
	assert_ptr_equal(found, NULL);

	/* No token */
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 1200, initial_frame_v1 }, &info, NULL,
		&found);
	assert_int_equal(result, ISC_R_CONNREFUSED);
	assert_int_equal(info.version, ISC_QUIC_VERSION_V1);
	assert_int_equal(info.dcid.length, sizeof(client_dcid));
	assert_memory_equal(info.dcid.raw, client_dcid, info.dcid.length);
	assert_ptr_equal(found, NULL);

	/* A 1-RTT packet for an unknown connection: caller MAY send a reset */
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ sizeof(short_header_v1), short_header_v1 },
		&info, NULL, &found);
	assert_int_equal(result, ISC_R_UNEXPECTED);
	assert_null(found);
	assert_int_equal(info.dcid.length, sizeof(client_dcid));
	assert_memory_equal(info.dcid.raw, client_dcid, info.dcid.length);

	result = isc_quic_router_add_cid(
		router, (isc_constregion_t){ info.dcid.length, info.dcid.raw },
		connection_tid, conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 1200, initial_frame_v1 }, &info, NULL,
		&found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(info.version, ISC_QUIC_VERSION_V1);
	assert_ptr_equal(found, conn);
	isc_quic_conn_unref(found);

	found = NULL;
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 500, initial_frame_v1 }, &info, NULL,
		&found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(found, conn);
	isc_quic_conn_unref(found);

	found = NULL;
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ sizeof(short_header_v1), short_header_v1 },
		&info, &tid, &found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(found, conn);
	assert_int_equal(tid, connection_tid);
	assert_int_equal(info.dcid.length, sizeof(client_dcid));
	assert_memory_equal(info.dcid.raw, client_dcid, info.dcid.length);
	isc_quic_conn_unref(found);

	result = isc_quic_router_del_cid(
		router, (isc_constregion_t){ info.dcid.length, info.dcid.raw });
	assert_int_equal(result, ISC_R_SUCCESS);

	found = NULL;
	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ 1200, initial_frame_v1 }, &info, NULL,
		&found);
	assert_int_equal(result, ISC_R_CONNREFUSED);

	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ sizeof(short_header_v1), short_header_v1 },
		&info, NULL, &found);
	assert_int_equal(result, ISC_R_UNEXPECTED);
	assert_null(found);

	result = isc_quic_router_add_stateless_reset(
		router, stateless_reset_token, connection_tid, conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_router_handle_packet(
		router, &client_addr[0],
		(isc_constregion_t){ sizeof(stateless_reset_packet),
				     stateless_reset_packet },
		&info, NULL, &found);
	assert_int_equal(result, ISC_R_CONNECTIONRESET);
	isc_quic_conn_unref(found);

	result = isc_quic_router_del_stateless_reset(router,
						     stateless_reset_token);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_quic_conn_detach(&conn);
	isc_quic_router_detach(&router);
}

ISC_LOOP_TEST_IMPL(isc_quic_conn_base) {
	isc_quic_packet_info_t info;
	isc_quic_conn_t *conn = NULL;
	isc_sockaddr_t from, to;
	isc_result_t result;
	endpoint_t *client, *server;
	struct stream_state *quic_stream;
	uint8_t buf[ISC_QUIC_PACKET_MAX_LENGTH];
	size_t len, i;

	isc_region_t out = { sizeof(buf), buf };

	constexpr size_t client_len = 16;

	endpoint_create(true, client_len, &server);
	endpoint_create(false, client_len, &client);

	for (i = 0; i < client_len; i++) {
		result = isc_quic_conn_client_create(
			isc_g_mctx, client->router, &callbacks, client,
			&client->opts, ISC_QUIC_VERSION_V1,
			(isc_constregion_t){ 0, NULL }, "bind9.local",
			&client_addr[i], &server_addr, &client->state[i].conn);
		assert_int_equal(result, ISC_R_SUCCESS);

		len = 0;
		result = isc_quic_conn_pull_packet(client->state[i].conn, out,
						   &len, &from, &to);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_true(isc_sockaddr_compare(&from, &client_addr[i],
						 ISC_SOCKADDR_CMPADDR |
							 ISC_SOCKADDR_CMPPORT));
		assert_true(isc_sockaddr_compare(&to, &server_addr,
						 ISC_SOCKADDR_CMPADDR |
							 ISC_SOCKADDR_CMPPORT));

		assert_int_equal(len, 1200);

		conn = NULL;
		result = isc_quic_router_handle_packet(
			server->router, &from, (isc_constregion_t){ len, buf },
			&info, NULL, &conn);
		assert_int_equal(result, ISC_R_CONNREFUSED);
		assert_int_not_equal(info.dcid.length, 0);
		assert_int_not_equal(info.scid.length, 0);
		assert_int_equal(info.original_dcid.length, 0);

		len = 0;
		result = isc_quic_router_pull_retry_packet(
			server->router, info.version, &info.scid, &info.dcid,
			&from, out, &len);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = isc_quic_conn_push_packet(
			client->state[i].conn, (isc_constregion_t){ len, buf },
			&from, &to);
		assert_int_equal(result, ISC_R_SUCCESS);

		len = 0;
		result = isc_quic_conn_pull_packet(client->state[i].conn, out,
						   &len, &from, &to);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(len, ISC_QUIC_PACKET_MAX_LENGTH);

		conn = NULL;
		result = isc_quic_router_handle_packet(
			server->router, &from, (isc_constregion_t){ len, buf },
			&info, NULL, &conn);
		assert_int_equal(result, ISC_R_NOTFOUND);
		assert_int_not_equal(info.scid.length, 0);
		assert_int_not_equal(info.dcid.length, 0);

		server->state[i].conn = NULL;
		result = isc_quic_conn_server_create(
			isc_g_mctx, server->router, &callbacks, server,
			&server->opts, &info, &to, &from,
			&server->state[i].conn);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(server->state[i].conn);

		result = isc_quic_conn_push_packet(
			server->state[i].conn, (isc_constregion_t){ len, buf },
			&to, &from);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	rcu_barrier();

	while (server->handshakes != client_len) {
		for (i = 0; i < client_len; i++) {
			try_exchange_packets(client->state[i].conn,
					     server->state[i].conn);
		}
	}

	while (server->handshakes != client_len) {
		for (i = 0; i < client_len; i++) {
			len = 0;
			result = isc_quic_conn_pull_packet(
				server->state[i].conn, out, &len, &from, &to);
			switch (result) {
			case ISC_R_UNEXPECTEDEND:
			case ISC_R_IGNORE:
				continue;
			case ISC_R_SUCCESS:
				assert_true(isc_sockaddr_compare(
					&from, &server_addr,
					ISC_SOCKADDR_CMPADDR |
						ISC_SOCKADDR_CMPPORT));
				assert_true(isc_sockaddr_compare(
					&to, &client_addr[i],
					ISC_SOCKADDR_CMPADDR |
						ISC_SOCKADDR_CMPPORT));
				break;
			default:
				UNREACHABLE();
			}

			result = isc_quic_conn_push_packet(
				client->state[i].conn,
				(isc_constregion_t){ len, buf }, &to, &from);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		for (i = 0; i < client_len; i++) {
			len = 0;
			result = isc_quic_conn_pull_packet(
				client->state[i].conn, out, &len, &from, &to);
			switch (result) {
			case ISC_R_UNEXPECTEDEND:
			case ISC_R_IGNORE:
				continue;
			case ISC_R_SUCCESS:
				break;
			default:
				UNREACHABLE();
			}

			assert_true(isc_sockaddr_compare(
				&from, &client_addr[i],
				ISC_SOCKADDR_CMPADDR | ISC_SOCKADDR_CMPPORT));
			assert_true(isc_sockaddr_compare(
				&to, &server_addr,
				ISC_SOCKADDR_CMPADDR | ISC_SOCKADDR_CMPPORT));

			result = isc_quic_router_handle_packet(
				server->router, &from,
				(isc_constregion_t){ len, buf }, &info, NULL,
				&conn);
			assert_int_equal(result, ISC_R_SUCCESS);

			result = isc_quic_conn_push_packet(
				conn, (isc_constregion_t){ len, buf }, &to,
				&from);
			assert_int_equal(result, ISC_R_SUCCESS);

			isc_quic_conn_detach(&conn);
		}
	}

	assert_int_equal(client->handshakes, server->handshakes);

	for (i = 0; i < client_len / 2; i++) {
		quic_stream = isc_mem_get(isc_g_mctx, sizeof(*quic_stream));
		*quic_stream = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
		result = isc_quic_conn_open_bidi_stream(client->state[i].conn,
							&quic_stream->id,
							&client->state[i]);
		assert_int_equal(result, ISC_R_SUCCESS);
		ISC_LIST_APPEND(client->state[i].stream, quic_stream, link);

		result = isc_quic_conn_push_stream_data(
			client->state[i].conn, quic_stream->id, NULL, false,
			messages[quic_stream->cursor], sizeof(messages[0]));
		assert_int_equal(result, ISC_R_SUCCESS);
		quic_stream->cursor = (quic_stream->cursor + 1) %
				      ARRAY_SIZE(messages);

		len = 0;
		result = isc_quic_conn_pull_packet(client->state[i].conn, out,
						   &len, &from, &to);
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_int_not_equal(len, 0);

		result = isc_quic_router_handle_packet(
			server->router, &client_addr[i],
			(isc_constregion_t){ len, buf }, &info, NULL, &conn);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = isc_quic_conn_push_packet(
			conn, (isc_constregion_t){ len, buf }, &to, &from);
		assert_int_equal(result, ISC_R_SUCCESS);

		isc_quic_conn_detach(&conn);
	}

	for (i = client_len / 2; i < client_len; i++) {
		quic_stream = isc_mem_get(isc_g_mctx, sizeof(*quic_stream));
		*quic_stream = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
		result = isc_quic_conn_open_bidi_stream(server->state[i].conn,
							&quic_stream->id,
							&server->state[i]);
		assert_int_equal(result, ISC_R_SUCCESS);
		ISC_LIST_APPEND(client->state[i].stream, quic_stream, link);

		result = isc_quic_conn_push_stream_data(
			server->state[i].conn, quic_stream->id, NULL, false,
			messages[quic_stream->cursor], sizeof(messages[0]));
		assert_int_equal(result, ISC_R_SUCCESS);

		len = 0;
		result = isc_quic_conn_pull_packet(server->state[i].conn, out,
						   &len, &from, &to);
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_int_not_equal(len, 0);

		result = isc_quic_conn_push_packet(
			client->state[i].conn, (isc_constregion_t){ len, buf },
			&to, &from);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	endpoint_destroy(&client);
	endpoint_destroy(&server);

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(isc_quic_conn_token) {
	isc_quic_packet_info_t info;
	isc_quic_conn_t *conn = NULL;
	isc_sockaddr_t from, to;
	isc_result_t result;
	endpoint_t *client, *server;
	uint8_t raw[ISC_QUIC_PACKET_MAX_LENGTH];
	size_t written;

	isc_constregion_t packet = { 0, raw };
	isc_region_t out = { sizeof(raw), raw };

	endpoint_create(true, 1, &server);
	endpoint_create(false, 1, &client);

	result = isc_quic_conn_client_create(
		isc_g_mctx, client->router, &callbacks, client, &client->opts,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL },
		"bind9.local", &client_addr[0], &server_addr,
		&client->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_CONNREFUSED);

	written = 0;
	result = isc_quic_router_pull_retry_packet(
		server->router, info.version, &info.scid, &info.dcid,
		&client_addr[0], out, &written);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	result = isc_quic_conn_push_packet(client->state[0].conn, packet,
					   &client_addr[0], &server_addr);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = 0;

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_NOTFOUND);

	server->state[0].conn = NULL;
	result = isc_quic_conn_server_create(
		isc_g_mctx, server->router, &callbacks, server, &server->opts,
		&info, &to, &from, &server->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_packet(server->state[0].conn, packet, &to,
					   &from);
	assert_int_equal(result, ISC_R_SUCCESS);

	while (client->handshakes == 0 && server->handshakes == 0) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	endpoint_destroy(&client);
	endpoint_destroy(&server);

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(isc_quic_conn_large_data) {
	isc_quic_packet_info_t info;
	isc_quic_conn_t *conn = NULL;
	isc_sockaddr_t from, to;
	isc_result_t result;
	endpoint_t *client, *server;
	struct stream_state *s0, *s1;
	uint8_t raw[ISC_QUIC_PACKET_MAX_LENGTH];
	size_t cursor, i, written;

	uint8_t large[3072];

	isc_constregion_t packet = { 0, raw };
	isc_region_t out = { sizeof(raw), raw };

	cursor = 0;
	for (i = 0; i < sizeof(large) / sizeof(messages[0]);
	     i += sizeof(messages[0]))
	{
		memmove(&large[i], messages[cursor], sizeof(messages[cursor]));
		cursor = (cursor + 1) % ARRAY_SIZE(messages);
	}

	endpoint_create(true, 1, &server);
	endpoint_create(false, 1, &client);

	result = isc_quic_conn_client_create(
		isc_g_mctx, client->router, &callbacks, client, &client->opts,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL },
		"bind9.local", &client_addr[0], &server_addr,
		&client->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_CONNREFUSED);

	written = 0;
	result = isc_quic_router_pull_retry_packet(
		server->router, info.version, &info.scid, &info.dcid,
		&client_addr[0], out, &written);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	result = isc_quic_conn_push_packet(client->state[0].conn, packet,
					   &client_addr[0], &server_addr);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_NOTFOUND);

	server->state[0].conn = NULL;
	result = isc_quic_conn_server_create(
		isc_g_mctx, server->router, &callbacks, server, &server->opts,
		&info, &to, &from, &server->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_packet(server->state[0].conn, packet, &to,
					   &from);
	assert_int_equal(result, ISC_R_SUCCESS);

	rcu_barrier();

	while (client->handshakes == 0 && server->handshakes == 0) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	s0 = isc_mem_get(isc_g_mctx, sizeof(*s0));
	*s0 = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
	result = isc_quic_conn_open_bidi_stream(client->state[0].conn, &s0->id,
						&client->state[0]);
	assert_int_equal(result, ISC_R_SUCCESS);
	ISC_LIST_APPEND(client->state[0].stream, s0, link);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large, 511);
	assert_int_equal(result, ISC_R_SUCCESS);

	s1 = isc_mem_get(isc_g_mctx, sizeof(*s1));
	*s1 = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
	result = isc_quic_conn_open_bidi_stream(client->state[0].conn, &s1->id,
						&client->state[0]);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large + 511, 719);
	assert_int_equal(result, ISC_R_SUCCESS);

	ISC_LIST_APPEND(client->state[0].stream, s1, link);
	result = isc_quic_conn_push_stream_data(
		client->state[0].conn, s1->id, s1, false, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large + 1230,
						sizeof(large) - 1230);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, true, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(
		client->state[0].conn, s1->id, s1, false, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	for (i = 0; i < 256; i++) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, true, large, sizeof(large));
	assert_int_equal(result, ISC_R_CONNECTIONRESET);

	assert_int_equal(s0->total_acked, 4);
	assert_int_equal(s1->total_acked, 2);

	endpoint_destroy(&client);
	endpoint_destroy(&server);

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(isc_quic_conn_large_data_dns) {
	isc_quic_packet_info_t info;
	isc_quic_conn_t *conn = NULL;
	isc_sockaddr_t from, to;
	isc_result_t result;
	endpoint_t *client, *server;
	struct stream_state *s0, *s1;
	uint8_t raw[ISC_QUIC_PACKET_MAX_LENGTH];
	size_t cursor, i, written;

	uint8_t large[3072];

	dns_wire = true;

	isc_constregion_t packet = { 0, raw };
	isc_region_t out = { sizeof(raw), raw };

	cursor = 0;
	for (i = 0; i < sizeof(large) / sizeof(messages[0]);
	     i += sizeof(messages[0]))
	{
		memmove(&large[i], messages[cursor], sizeof(messages[cursor]));
		cursor = (cursor + 1) % ARRAY_SIZE(messages);
	}

	endpoint_create(true, 1, &server);
	endpoint_create(false, 1, &client);

	result = isc_quic_conn_client_create(
		isc_g_mctx, client->router, &callbacks, client, &client->opts,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL },
		"bind9.local", &client_addr[0], &server_addr,
		&client->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_CONNREFUSED);

	written = 0;
	result = isc_quic_router_pull_retry_packet(
		server->router, info.version, &info.scid, &info.dcid,
		&client_addr[0], out, &written);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	result = isc_quic_conn_push_packet(client->state[0].conn, packet,
					   &client_addr[0], &server_addr);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_NOTFOUND);

	server->state[0].conn = NULL;
	result = isc_quic_conn_server_create(
		isc_g_mctx, server->router, &callbacks, server, &server->opts,
		&info, &to, &from, &server->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_packet(server->state[0].conn, packet, &to,
					   &from);
	assert_int_equal(result, ISC_R_SUCCESS);

	rcu_barrier();

	while (client->handshakes == 0 && server->handshakes == 0) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	s0 = isc_mem_get(isc_g_mctx, sizeof(*s0));
	*s0 = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
	result = isc_quic_conn_open_bidi_stream(client->state[0].conn, &s0->id,
						&client->state[0]);
	assert_int_equal(result, ISC_R_SUCCESS);
	ISC_LIST_APPEND(client->state[0].stream, s0, link);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large, 511);
	assert_int_equal(result, ISC_R_SUCCESS);

	s1 = isc_mem_get(isc_g_mctx, sizeof(*s1));
	*s1 = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
	result = isc_quic_conn_open_bidi_stream(client->state[0].conn, &s1->id,
						&client->state[0]);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large + 511, 719);
	assert_int_equal(result, ISC_R_SUCCESS);

	ISC_LIST_APPEND(client->state[0].stream, s1, link);
	result = isc_quic_conn_push_stream_data(
		client->state[0].conn, s1->id, s1, false, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, false, large + 1230,
						sizeof(large) - 1230);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, true, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_stream_data(
		client->state[0].conn, s1->id, s1, false, large, sizeof(large));
	assert_int_equal(result, ISC_R_SUCCESS);

	for (i = 0; i < 256; i++) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	result = isc_quic_conn_push_stream_data(client->state[0].conn, s0->id,
						s0, true, large, sizeof(large));
	assert_int_equal(result, ISC_R_CONNECTIONRESET);

	assert_int_equal(s0->total_acked, 4);
	assert_int_equal(s1->total_acked, 2);

	endpoint_destroy(&client);
	endpoint_destroy(&server);

	isc_loopmgr_shutdown();

	dns_wire = false;
}

ISC_LOOP_TEST_IMPL(isc_quic_conn_closed_stream_no_write) {
	isc_quic_packet_info_t info;
	isc_quic_conn_t *conn = NULL;
	isc_sockaddr_t from, to;
	isc_result_t result;
	endpoint_t *client, *server;
	struct stream_state *quic_stream;
	uint8_t raw[ISC_QUIC_PACKET_MAX_LENGTH];
	size_t written;

	isc_constregion_t packet = { 0, raw };
	isc_region_t out = { sizeof(raw), raw };

	endpoint_create(true, 1, &server);
	endpoint_create(false, 1, &client);

	result = isc_quic_conn_client_create(
		isc_g_mctx, client->router, &callbacks, client, &client->opts,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL },
		"bind9.local", &client_addr[0], &server_addr,
		&client->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_CONNREFUSED);

	written = 0;
	result = isc_quic_router_pull_retry_packet(
		server->router, info.version, &info.scid, &info.dcid,
		&client_addr[0], out, &written);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	result = isc_quic_conn_push_packet(client->state[0].conn, packet,
					   &client_addr[0], &server_addr);
	assert_int_equal(result, ISC_R_SUCCESS);

	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	packet.length = written;

	conn = NULL;
	result = isc_quic_router_handle_packet(server->router, &client_addr[0],
					       packet, &info, NULL, &conn);
	assert_int_equal(result, ISC_R_NOTFOUND);

	server->state[0].conn = NULL;
	result = isc_quic_conn_server_create(
		isc_g_mctx, server->router, &callbacks, server, &server->opts,
		&info, &to, &from, &server->state[0].conn);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = isc_quic_conn_push_packet(server->state[0].conn, packet, &to,
					   &from);
	assert_int_equal(result, ISC_R_SUCCESS);

	while (client->handshakes == 0 && server->handshakes == 0) {
		try_exchange_packets(client->state[0].conn,
				     server->state[0].conn);
	}

	quic_stream = isc_mem_get(isc_g_mctx, sizeof(*quic_stream));
	*quic_stream = (stream_state_t){ .link = ISC_LINK_INITIALIZER };
	result = isc_quic_conn_open_bidi_stream(
		client->state[0].conn, &quic_stream->id, &client->state[0]);
	assert_int_equal(result, ISC_R_SUCCESS);
	ISC_LIST_APPEND(client->state[0].stream, quic_stream, link);
	result = isc_quic_conn_push_stream_data(
		client->state[0].conn, quic_stream->id, NULL, false,
		messages[quic_stream->cursor], sizeof(messages[0]));
	assert_int_equal(result, ISC_R_SUCCESS);

	try_exchange_packets(client->state[0].conn, server->state[0].conn);

	/*
	 * Enqueue data to be written by the server.
	 */
	result = isc_quic_conn_push_stream_data(
		server->state[0].conn, quic_stream->id, NULL, false,
		messages[quic_stream->cursor], sizeof(messages[0]));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = isc_quic_conn_push_stream_data(
		server->state[0].conn, quic_stream->id, NULL, false,
		messages[quic_stream->cursor], sizeof(messages[0]));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = isc_quic_conn_push_stream_data(
		server->state[0].conn, quic_stream->id, NULL, false,
		messages[quic_stream->cursor], sizeof(messages[0]));
	assert_int_equal(result, ISC_R_SUCCESS);

	/*
	 * Create packet with stream shutdown and push it to the server
	 */
	result = isc_quic_conn_shutdown_stream_read(client->state[0].conn,
						    quic_stream->id, 123);
	assert_int_equal(result, ISC_R_SUCCESS);
	written = 0;
	result = isc_quic_conn_pull_packet(client->state[0].conn, out, &written,
					   &from, &to);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_not_equal(written, 0);
	packet.length = written;
	result = isc_quic_conn_push_packet(server->state[0].conn, packet, &to,
					   &from);
	assert_int_equal(result, ISC_R_SUCCESS);

	endpoint_destroy(&client);
	endpoint_destroy(&server);

	isc_loopmgr_shutdown();
}

static isc_result_t
quic_noop_accept_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED, isc_result_t result,
		    void *cbarg ISC_ATTR_UNUSED) {
	assert_int_equal(result, ISC_R_SUCCESS);

	atomic_fetch_add_relaxed(&server_handshakes, 1);

	isc_nmhandle_close(handle);
	isc_loopmgr_shutdown();

	return ISC_R_SUCCESS;
}

static void
quic_noop_connect_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
		     isc_result_t result, void *cbarg ISC_ATTR_UNUSED) {
	assert_int_equal(result, ISC_R_SUCCESS);

	atomic_fetch_add_relaxed(&client_handshakes, 1);
}

ISC_LOOP_TEST_IMPL(quic_nm_noop) {
	isc_result_t result;

	client_expected_handshakes = 1;
	server_expected_handshakes = 1;

	client_opts = (isc_quic_conn_options_t){
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	server_opts = (isc_quic_conn_options_t){
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	result = isc_nm_listenquic(ISC_NM_LISTEN_ONE, &server_addr,
				   &server_opts, quic_noop_accept_cb, NULL,
				   quic_unreachable_stream_open_cb, NULL,
				   quic_failed_recv_cb, NULL, &server_listener);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(server_listener);

	isc_loop_teardown(isc_loop_main(), quic_stop_listening, NULL);

	isc_nm_quicconnect(&client_lo_addr, &server_addr, &client_opts, sni,
			   quic_noop_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_failed_recv_cb, NULL);
}

static isc_result_t
quic_single_stream_accept_cb(isc_nmhandle_t *handle, isc_result_t result,
			     void *cbarg ISC_ATTR_UNUSED) {
	if (result != ISC_R_SUCCESS) {
		isc_nmhandle_close(handle);
		isc_loopmgr_shutdown();
	}

	atomic_fetch_add_relaxed(&server_handshakes, 1);

	return ISC_R_SUCCESS;
}

static void
quic_single_stream_send_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			   isc_result_t result, void *cbarg ISC_ATTR_UNUSED) {
	size_t sent = atomic_fetch_add_relaxed(&client_count_sent, 1);

	/*
	 * The failures callbacks will be triggered before the success does it
	 */
	if (dns_wire && sent != ARRAY_SIZE(messages) - 1) {
		assert_int_equal(result, ISC_R_CONNECTIONRESET);
		return;
	}

	assert_int_equal(result, ISC_R_SUCCESS);
}

static void
quic_single_stream_start_sending(isc_nmhandle_t *handle, isc_result_t result,
				 void *cbarg ISC_ATTR_UNUSED) {
	isc_region_t message;
	size_t i;

	assert_int_equal(result, ISC_R_SUCCESS);

	for (i = 0; i < ARRAY_SIZE(messages); i++) {
		message = (isc_region_t){
			.length = sizeof(messages[i]),
			.base = UNCONST(messages[i]),
		};

		isc_nm_send(handle, &message, quic_single_stream_send_cb, NULL);
	}
}

static void
quic_single_stream_connect_cb(isc_nmhandle_t *handle, isc_result_t result,
			      void *cbarg ISC_ATTR_UNUSED) {
	if (result != ISC_R_SUCCESS) {
		isc_loopmgr_shutdown();
		return;
	}

	atomic_fetch_add_relaxed(&client_handshakes, 1);

	isc_nm_quic_open_bidi_stream(handle, quic_single_stream_start_sending,
				     NULL);
}

static isc_result_t
quic_single_stream_server_stream_open_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
					 isc_result_t result,
					 void *cbarg ISC_ATTR_UNUSED) {
	assert_int_equal(result, ISC_R_SUCCESS);

	return ISC_R_SUCCESS;
}

static void
quic_single_stream_client_recv_cb(isc_nmhandle_t *handle, isc_result_t result,
				  isc_region_t *region,
				  void *cbarg ISC_ATTR_UNUSED) {
	uint64_t cursor;
	uint8_t *data;
	size_t total, left, len;

	if (result != ISC_R_SUCCESS) {
		isc_nmhandle_close(handle);
		isc_loopmgr_shutdown();
		return;
	}

	total = 0;
	data = region->base;
	len = region->length;

	cursor = atomic_load_relaxed(&client_total_recv);
	if (client_partial != 0) {
		if (client_partial + len < sizeof(messages[cursor])) {
			assert_memory_equal(messages[cursor] + client_partial,
					    data, len);
			client_partial += len;
			return;
		}

		left = sizeof(messages[cursor]) - client_partial;
		assert_memory_equal(messages[cursor] + client_partial, data,
				    left);
		client_partial = 0;
		data += left;
		len -= left;

		cursor = (cursor + 1) % ARRAY_SIZE(messages);
		total++;
	}

	while (len >= sizeof(messages[cursor])) {
		assert_memory_equal(messages[cursor], data,
				    sizeof(messages[cursor]));
		cursor = (cursor + 1) % ARRAY_SIZE(messages);
		data += sizeof(messages[cursor]);
		len -= sizeof(messages[cursor]);
		total++;
	}

	client_partial = len;
	if (len != 0) {
		assert_memory_equal(messages[cursor], data, len);
	}

	len = atomic_fetch_add_relaxed(&client_total_recv, total);
	if (len + total == ARRAY_SIZE(messages)) {
		isc_loopmgr_shutdown();
	}
}

static void
quic_single_stream_server_recv_cb(isc_nmhandle_t *handle, isc_result_t result,
				  isc_region_t *region,
				  void *cbarg ISC_ATTR_UNUSED) {
	isc_region_t message;
	uint64_t cursor;
	uint8_t *data;
	size_t total, left, len;

	if (result != ISC_R_SUCCESS) {
		isc_nmhandle_close(handle);
		isc_loopmgr_shutdown();
		return;
	}

	assert_non_null(region);

	total = 0;
	data = region->base;
	len = region->length;

	cursor = atomic_load_relaxed(&server_total_recv) % ARRAY_SIZE(messages);
	if (server_partial != 0) {
		if (server_partial + len < sizeof(messages[cursor])) {
			assert_memory_equal(messages[cursor] + server_partial,
					    data, len);
			server_partial += len;
			return;
		}

		left = sizeof(messages[cursor]) - server_partial;
		assert_memory_equal(messages[cursor] + server_partial, data,
				    left);
		server_partial = 0;
		data += left;
		len -= left;

		message = (isc_region_t){
			.length = sizeof(messages[cursor]),
			.base = UNCONST(messages[cursor]),
		};

		isc_nm_send(handle, &message, NULL, NULL);

		cursor = (cursor + 1) % ARRAY_SIZE(messages);
		total++;
	}

	while (len >= sizeof(messages[cursor])) {
		assert_memory_equal(messages[cursor], data,
				    sizeof(messages[cursor]));
		data += sizeof(messages[cursor]);
		len -= sizeof(messages[cursor]);

		message = (isc_region_t){
			.length = sizeof(messages[cursor]),
			.base = UNCONST(messages[cursor]),
		};

		isc_nm_send(handle, &message, NULL, NULL);

		cursor = (cursor + 1) % ARRAY_SIZE(messages);
		total++;
	}

	server_partial = len;
	if (len != 0) {
		assert_memory_equal(messages[cursor], data, len);
	}

	atomic_fetch_add_relaxed(&server_total_recv, total);
}

ISC_LOOP_TEST_IMPL(quic_nm_single_stream) {
	isc_result_t result;

	client_expected_handshakes = 1;
	server_expected_handshakes = 1;

	client_opts = (isc_quic_conn_options_t){
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = 500 * NS_PER_MS,
	};

	server_opts = (isc_quic_conn_options_t){
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = 500 * NS_PER_MS,
	};

	result = isc_nm_listenquic(
		ISC_NM_LISTEN_ALL, &server_addr, &server_opts,
		quic_single_stream_accept_cb, NULL,
		quic_single_stream_server_stream_open_cb, NULL,
		quic_single_stream_server_recv_cb, NULL, &server_listener);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(server_listener);

	isc_loop_teardown(isc_loop_main(), quic_stop_listening, NULL);

	isc_nm_quicconnect(&client_addr[0], &server_addr, &client_opts, sni,
			   quic_single_stream_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_single_stream_client_recv_cb, NULL);
}

ISC_LOOP_TEST_IMPL(quic_nm_dns_single_stream) {
	isc_result_t result;

	client_expected_handshakes = 1;
	server_expected_handshakes = 1;

	dns_wire = true;

	client_opts = (isc_quic_conn_options_t){
		.dns_wire = dns_wire,
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = 500 * NS_PER_MS,
	};

	server_opts = (isc_quic_conn_options_t){
		.dns_wire = dns_wire,
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_CONNECT * NS_PER_MS,
		.idle_timeout = 500 * NS_PER_MS,
	};

	result = isc_nm_listenquic(
		ISC_NM_LISTEN_ALL, &server_addr, &server_opts,
		quic_single_stream_accept_cb, NULL,
		quic_single_stream_server_stream_open_cb, NULL,
		quic_single_stream_server_recv_cb, NULL, &server_listener);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(server_listener);

	isc_loop_teardown(isc_loop_main(), quic_stop_listening, NULL);

	isc_nm_quicconnect(&client_addr[0], &server_addr, &client_opts, sni,
			   quic_single_stream_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_single_stream_client_recv_cb, NULL);
}

ISC_LOOP_TEST_IMPL(quic_nm_listener_handshake_fail) {
	isc_result_t result;

	client_expected_handshakes = 2;
	server_expected_handshakes = 2;

	client_opts = (isc_quic_conn_options_t){
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_SOFT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	server_opts = (isc_quic_conn_options_t){
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_SOFT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	result = isc_nm_listenquic(ISC_NM_LISTEN_ONE, &server_addr,
				   &server_opts, quic_failed_listener_accept_cb,
				   NULL, quic_unreachable_stream_open_cb, NULL,
				   quic_failed_recv_cb, NULL, &server_listener);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(server_listener);

	isc_loop_teardown(isc_loop_main(), quic_stop_listening, NULL);

	isc_nm_quicconnect(&client_lo_addr, &server_addr, &client_opts, sni,
			   quic_noop_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_failed_recv_cb, NULL);

	isc_nm_quicconnect(&client_lo_addr, &server_addr, &client_opts, sni,
			   quic_noop_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_failed_recv_cb, NULL);
}

static void
quic_shutdown_udp_recv_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			  isc_result_t result, isc_region_t *region,
			  void *cbarg) {
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(region);

	isc_quic_conn_unref(cbarg);
	isc_nmhandle_unref(handle);
	isc_loopmgr_shutdown();
}

static void
quic_udp_send_packet_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			isc_result_t result ISC_ATTR_UNUSED, void *cbarg) {
	isc_mem_put(isc_g_mctx, cbarg, ISC_QUIC_PACKET_MAX_LENGTH);
}

static void
quic_listener_handshake_timeout_udp_connect_cb(isc_nmhandle_t *handle,
					       isc_result_t result,
					       void *cbarg ISC_ATTR_UNUSED) {
	isc_quic_router_t *router;
	isc_quic_conn_t *client;
	isc_region_t packet;
	size_t written;
	uint8_t *raw;

	assert_int_equal(result, ISC_R_SUCCESS);

	router = NULL;
	isc_quic_router_create(isc_g_mctx, ISC_QUIC_CID_MAX_LENGTH, &router);
	assert_non_null(router);

	client = NULL;
	result = isc_quic_conn_client_create(
		isc_g_mctx, router, NULL, NULL, &client_opts,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL }, sni,
		&client_addr[0], &server_addr, &client);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(client);

	isc_quic_router_detach(&router);
	isc_nm_read(isc_nmhandle_ref(handle), quic_shutdown_udp_recv_cb,
		    client);

	raw = isc_mem_get(isc_g_mctx, ISC_QUIC_PACKET_MAX_LENGTH);
	packet = (isc_region_t){ ISC_QUIC_PACKET_MAX_LENGTH, raw };

	written = 0;
	result = isc_quic_conn_pull_packet(client, packet, &written,
					   &handle->local, &handle->peer);
	assert_int_equal(result, ISC_R_SUCCESS);

	packet.length = written;
	isc_nm_send(handle, &packet, quic_udp_send_packet_cb, raw);

	isc_time_t time = {
		.seconds = 0,
		.nanoseconds = UDP_T_SOFT * NS_PER_MS,
	};

	INSIST(faux_trigger_timer == NULL);
	isc_timer_create(isc_loop_main(), async_loop_shutdown, NULL,
			 &faux_trigger_timer);
	isc_timer_start(faux_trigger_timer, isc_timertype_once, &time);
}

ISC_LOOP_TEST_IMPL(quic_nm_listener_handshake_timeout) {
	isc_result_t result;

	client_expected_handshakes = 0;
	server_expected_handshakes = 0;

	client_opts = (isc_quic_conn_options_t){
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
	};

	server_opts = (isc_quic_conn_options_t){
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_SOFT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	result = isc_nm_listenquic(ISC_NM_LISTEN_ALL, &server_addr,
				   &server_opts, quic_unreachable_accept_cb,
				   NULL, quic_unreachable_stream_open_cb, NULL,
				   quic_failed_recv_cb, NULL, &server_listener);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(server_listener);

	isc_loop_teardown(isc_loop_main(), quic_stop_listening, NULL);

	isc_nm_udpconnect(&client_addr[0], &server_addr,
			  quic_listener_handshake_timeout_udp_connect_cb, NULL,
			  UDP_T_SOFT);

	uv_sleep(100);
}

static void
quic_client_timeout_server_udp_recv_cb(isc_nmhandle_t *handle,
				       isc_result_t result,
				       isc_region_t *region,
				       void *cbarg ISC_ATTR_UNUSED) {
	isc_quic_packet_info_t packet_info;
	isc_quic_conn_t *conn;
	isc_sockaddr_t peer;
	isc_region_t packet;
	uint8_t *raw;
	size_t written;

	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(region);

	if (atomic_fetch_add(&faux_udp_sent, 1) > 1) {
		return;
	}

	peer = isc_nmhandle_peeraddr(handle);

	conn = NULL;
	result = isc_quic_router_handle_packet(
		faux_server_router, &peer,
		(isc_constregion_t){ region->length, region->base },
		&packet_info, NULL, &conn);
	switch (result) {
	case ISC_R_CONNREFUSED:
		assert_null(conn);

		raw = isc_mem_get(isc_g_mctx, ISC_QUIC_PACKET_MAX_LENGTH);
		packet = (isc_region_t){ ISC_QUIC_PACKET_MAX_LENGTH, raw };

		written = 0;
		result = isc_quic_router_pull_retry_packet(
			faux_server_router, packet_info.version,
			&packet_info.scid, &packet_info.dcid, &peer, packet,
			&written);
		assert_int_equal(result, ISC_R_SUCCESS);
		break;
	case ISC_R_NOTFOUND:
		assert_null(conn);
		result = isc_quic_conn_server_create(
			isc_g_mctx, faux_server_router, NULL, NULL,
			&server_opts, &packet_info, &handle->local,
			&handle->peer, &conn);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(conn);

		result = isc_quic_conn_push_packet(
			conn,
			(isc_constregion_t){ region->length, region->base },
			&handle->local, &handle->peer);
		assert_int_equal(result, ISC_R_SUCCESS);

		raw = isc_mem_get(isc_g_mctx, ISC_QUIC_PACKET_MAX_LENGTH);
		packet = (isc_region_t){ ISC_QUIC_PACKET_MAX_LENGTH, raw };

		written = 0;
		result = isc_quic_conn_pull_packet(
			conn, packet, &written, &handle->local, &handle->peer);
		assert_int_equal(result, ISC_R_SUCCESS);

		isc_quic_conn_detach(&conn);
		break;
	default:
		UNREACHABLE();
	}

	packet.length = written;
	isc_nm_send(handle, &packet, quic_udp_send_packet_cb, raw);
}

static void
quic_client_timeout_connect_cb(isc_nmhandle_t *handle ISC_ATTR_UNUSED,
			       isc_result_t result,
			       void *cbarg ISC_ATTR_UNUSED) {
	atomic_fetch_add_relaxed(&client_timeouts, 1);

	assert_int_not_equal(result, ISC_R_SUCCESS);

	isc_nmhandle_close(handle);
	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(quic_nm_client_handshake_timeout) {
	isc_result_t result;

	client_expected_handshakes = 0;
	server_expected_handshakes = 0;

	client_opts = (isc_quic_conn_options_t){
		.tlsctx = client_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
		.handshake_timeout = UDP_T_SOFT * NS_PER_MS,
		.idle_timeout = UDP_T_SOFT * NS_PER_MS,
	};

	server_opts = (isc_quic_conn_options_t){
		.tlsctx = server_tlsctx,
		.alpn = { .base = alpn, .length = sizeof(alpn) },
	};

	result = isc_nm_listenudp(ISC_NM_LISTEN_ALL, &server_addr,
				  quic_client_timeout_server_udp_recv_cb, NULL,
				  &udp_listen_sock);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(udp_listen_sock);

	isc_loop_teardown(isc_loop_main(), udp_stop_listening, NULL);

	isc_nm_quicconnect(&client_addr[0], &server_addr, &client_opts, sni,
			   quic_client_timeout_connect_cb, NULL,
			   quic_unreachable_stream_open_cb, NULL,
			   quic_unreachable_recv_cb, NULL);
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(isc_quic_router_cid)
ISC_TEST_ENTRY(isc_quic_router_stateless_reset)
ISC_TEST_ENTRY(isc_quic_router_packet)
ISC_TEST_ENTRY_CUSTOM(isc_quic_conn_base, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(isc_quic_conn_token, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(isc_quic_conn_large_data, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(isc_quic_conn_large_data_dns, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(isc_quic_conn_closed_stream_no_write, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(quic_nm_noop, setup_quic_nm_test, teardown_quic_nm_test)
ISC_TEST_ENTRY_CUSTOM(quic_nm_single_stream, setup_quic_nm_test,
		      teardown_quic_nm_test)
ISC_TEST_ENTRY_CUSTOM(quic_nm_dns_single_stream, setup_quic_nm_test,
		      teardown_quic_nm_test)
ISC_TEST_ENTRY_CUSTOM(quic_nm_listener_handshake_fail, setup_quic_nm_test,
		      teardown_quic_nm_test)
ISC_TEST_ENTRY_CUSTOM(quic_nm_listener_handshake_timeout, setup_quic_nm_test,
		      teardown_quic_nm_test)
ISC_TEST_ENTRY_CUSTOM(quic_nm_client_handshake_timeout, setup_quic_nm_test,
		      teardown_quic_nm_test)
ISC_TEST_LIST_END

ISC_TEST_MAIN_CUSTOM(global_setup, global_teardown);
