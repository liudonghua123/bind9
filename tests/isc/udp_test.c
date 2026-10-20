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
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * As a workaround, include an OpenSSL header file before including cmocka.h,
 * because OpenSSL 3.1.0 uses __attribute__(malloc), conflicting with a
 * redefined malloc in cmocka.h.
 */
#include <openssl/err.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/async.h>
#include <isc/job.h>
#include <isc/lib.h>
#include <isc/nonce.h>
#include <isc/os.h>
#include <isc/quota.h>
#include <isc/refcount.h>
#include <isc/sockaddr.h>
#include <isc/thread.h>
#include <isc/util.h>

#include "uv_wrap.h"
#define KEEP_BEFORE

#include "netmgr/socket.c"
#include "netmgr/udp.c"
#include "netmgr_common.h"
#include "uv.c"

#include <tests/isc.h>

/* Callbacks */

static void
mock_recv_cb(isc_nmhandle_t *handle, isc_result_t eresult, isc_region_t *region,
	     void *cbarg) {
	UNUSED(handle);
	UNUSED(eresult);
	UNUSED(region);
	UNUSED(cbarg);
}

static void
udp_connect_nomemory_cb(isc_nmhandle_t *handle, isc_result_t eresult,
			void *cbarg) {
	UNUSED(handle);
	UNUSED(cbarg);

	isc_refcount_decrement(&active_cconnects);
	assert_int_equal(eresult, ISC_R_NOMEMORY);

	isc_loopmgr_shutdown();
}

/* UDP */

ISC_LOOP_TEST_IMPL(mock_listenudp_uv_udp_open) {
	isc_result_t result = ISC_R_SUCCESS;

	WILL_RETURN(uv_udp_open, UV_ENOMEM);

	result = isc_nm_listenudp(ISC_NM_LISTEN_ALL, &udp_listen_addr,
				  mock_recv_cb, NULL, &udp_listen_sock);
	assert_int_not_equal(result, ISC_R_SUCCESS);
	assert_null(udp_listen_sock);

	RESET_RETURN;

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(mock_listenudp_uv_udp_bind) {
	isc_result_t result = ISC_R_SUCCESS;

	WILL_RETURN(uv_udp_bind, UV_EADDRINUSE);

	result = isc_nm_listenudp(ISC_NM_LISTEN_ALL, &udp_listen_addr,
				  mock_recv_cb, NULL, &udp_listen_sock);
	assert_int_not_equal(result, ISC_R_SUCCESS);
	assert_null(udp_listen_sock);

	RESET_RETURN;

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(mock_listenudp_uv_udp_recv_start) {
	isc_result_t result = ISC_R_SUCCESS;

	WILL_RETURN(uv_udp_recv_start, UV_EADDRINUSE);

	result = isc_nm_listenudp(ISC_NM_LISTEN_ALL, &udp_listen_addr,
				  mock_recv_cb, NULL, &udp_listen_sock);
	assert_int_not_equal(result, ISC_R_SUCCESS);
	assert_null(udp_listen_sock);

	RESET_RETURN;

	isc_loopmgr_shutdown();
}

ISC_LOOP_TEST_IMPL(mock_udpconnect_uv_udp_open) {
	WILL_RETURN(uv_udp_open, UV_ENOMEM);

	isc_refcount_increment0(&active_cconnects);
	isc_nm_udpconnect(&udp_connect_addr, &udp_listen_addr,
			  udp_connect_nomemory_cb, NULL, UDP_T_CONNECT);
	isc_loopmgr_shutdown();

	RESET_RETURN;
}

ISC_LOOP_TEST_IMPL(mock_udpconnect_uv_udp_bind) {
	WILL_RETURN(uv_udp_bind, UV_ENOMEM);

	isc_refcount_increment0(&active_cconnects);
	isc_nm_udpconnect(&udp_connect_addr, &udp_listen_addr,
			  udp_connect_nomemory_cb, NULL, UDP_T_CONNECT);
	isc_loopmgr_shutdown();

	RESET_RETURN;
}

ISC_LOOP_TEST_IMPL(mock_udpconnect_uv_udp_connect) {
	WILL_RETURN(uv_udp_connect, UV_ENOMEM);

	isc_refcount_increment0(&active_cconnects);
	isc_nm_udpconnect(&udp_connect_addr, &udp_listen_addr,
			  udp_connect_nomemory_cb, NULL, UDP_T_CONNECT);
	isc_loopmgr_shutdown();

	RESET_RETURN;
}

ISC_LOOP_TEST_IMPL(mock_udpconnect_uv_recv_buffer_size) {
	WILL_RETURN(uv_recv_buffer_size, UV_ENOMEM);

	isc_refcount_increment0(&active_cconnects);
	isc_nm_udpconnect(&udp_connect_addr, &udp_listen_addr,
			  connect_success_cb, NULL, UDP_T_CONNECT);
	isc_loopmgr_shutdown();

	RESET_RETURN;
}

ISC_LOOP_TEST_IMPL(mock_udpconnect_uv_send_buffer_size) {
	WILL_RETURN(uv_send_buffer_size, UV_ENOMEM);

	isc_refcount_increment0(&active_cconnects);
	isc_nm_udpconnect(&udp_connect_addr, &udp_listen_addr,
			  connect_success_cb, NULL, UDP_T_CONNECT);
	isc_loopmgr_shutdown();

	RESET_RETURN;
}

ISC_LOOP_TEST_IMPL(udp_listener_child_ref) {
	isc_result_t result = ISC_R_SUCCESS;
	isc_nmsocket_t *child = NULL;
	isc_nmsocket_t *hold = NULL;
	uint_fast32_t listener_refs;
	uint_fast32_t child_refs;

	result = isc_nm_listenudp(ISC_NM_LISTEN_ONE, &udp_listen_addr,
				  mock_recv_cb, NULL, &udp_listen_sock);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(udp_listen_sock);
	assert_int_equal(udp_listen_sock->nchildren, 1);

	child = udp_listen_sock->children[0];
	assert_non_null(child);
	assert_int_equal(child->type, isc_nm_udpsocket);
	assert_null(child->parent);

	listener_refs = isc_refcount_current(&udp_listen_sock->references);
	child_refs = isc_refcount_current(&child->references);

	isc__nmsocket_attach(child, &hold);
	assert_ptr_equal(hold, child);
	assert_int_equal(isc_refcount_current(&child->references),
			 child_refs + 1);
	assert_int_equal(isc_refcount_current(&udp_listen_sock->references),
			 listener_refs);

	isc__nmsocket_detach(&hold);
	assert_null(hold);

	isc_nm_udplistener_stop(udp_listen_sock);
	isc_nm_udplistener_detach(&udp_listen_sock);
	assert_null(udp_listen_sock);

	isc_loopmgr_shutdown();
}

/*
 * UDP send batching.  The tests script and count the calls that send a
 * whole chunk of the batch: sendmmsg() directly, or uv_udp_try_send2()
 * without it.  With neither the batch is sent one datagram at a time and
 * there is nothing to script.
 */
#if defined(HAVE_SENDMMSG) || defined(HAVE_UV_UDP_TRY_SEND2)

#ifdef HAVE_SENDMMSG
#define batch_will_return(value) WILL_RETURN(sendmmsg, value)
#define batch_calls()		 atomic_load(&__calls_sendmmsg)
#define batch_count()		 atomic_load(&__count_sendmmsg)
#define batch_result()		 atomic_load(&__result_sendmmsg)
#define BATCH_EAGAIN		 (-EAGAIN)
#else
#define batch_will_return(value) WILL_RETURN(uv_udp_try_send2, value)
#define batch_calls()		 atomic_load(&__calls_uv_udp_try_send2)
#define batch_count()		 atomic_load(&__count_uv_udp_try_send2)
#define batch_result()		 atomic_load(&__result_uv_udp_try_send2)
#define BATCH_EAGAIN		 UV_EAGAIN
#endif
#define batch_single_calls() atomic_load(&__calls_uv_udp_try_send)

static isc_nmsocket_t *batch_child = NULL;
static isc_nmhandle_t *batch_handle = NULL;
static atomic_int batch_sent = 0;
static atomic_int batch_canceled = 0;
static atomic_int batch_failed = 0;
static unsigned char batch_payload[64];

static void
batch_send_cb(isc_nmhandle_t *handle, isc_result_t eresult, void *cbarg) {
	UNUSED(cbarg);

	if (eresult == ISC_R_SUCCESS) {
		atomic_fetch_add(&batch_sent, 1);
	} else if (eresult == ISC_R_CANCELED) {
		atomic_fetch_add(&batch_canceled, 1);
	} else {
		atomic_fetch_add(&batch_failed, 1);
	}
	isc_nmhandle_detach(&handle);
}

static void
batch_send(void) {
	isc_region_t region = { .base = batch_payload,
				.length = sizeof(batch_payload) };
	isc_nmhandle_t *sendhandle = NULL;

	isc_nmhandle_attach(batch_handle, &sendhandle);
	isc_nm_send(sendhandle, &region, batch_send_cb, NULL);
}

/*
 * Listen on one socket (on this loop) and get a handle on its child whose
 * peer is the listening address, so the datagrams are sent to the socket
 * itself and swallowed by mock_recv_cb().
 */
static void
batch_listen(void) {
	isc_result_t result;

	result = isc_nm_listenudp(ISC_NM_LISTEN_ONE, &udp_listen_addr,
				  mock_recv_cb, NULL, &udp_listen_sock);
	assert_int_equal(result, ISC_R_SUCCESS);

	batch_child = udp_listen_sock->children[0];
	assert_int_equal(batch_child->tid, isc_tid());
	assert_false(batch_child->client);
	assert_int_equal(batch_child->npending, 0);

	batch_handle = isc__nmhandle_get(batch_child, &udp_listen_addr, NULL);
	atomic_store(&batch_sent, 0);
	atomic_store(&batch_canceled, 0);
	atomic_store(&batch_failed, 0);
}

static void
batch_stop(void) {
	isc_nm_udplistener_stop(udp_listen_sock);
	isc_nm_udplistener_detach(&udp_listen_sock);
	assert_null(udp_listen_sock);
}

static void
batch_finish(void) {
	isc_nmhandle_detach(&batch_handle);
	batch_child = NULL;
	RESET_RETURN;
	isc_loopmgr_shutdown();
}

/*
 * Run 'cb' after two more loop iterations; the flush and any asynchronous
 * send callbacks have run by then.
 */
static struct {
	isc_job_cb cb;
	int hops;
} batch_step;

static void
batch_step_cb(void *arg) {
	if (--batch_step.hops > 0) {
		isc_async_current(batch_step_cb, arg);
		return;
	}
	batch_step.cb(arg);
}

static void
batch_defer(isc_job_cb cb) {
	batch_step.cb = cb;
	batch_step.hops = 2;
	isc_async_current(batch_step_cb, NULL);
}

/* A batch is flushed at the end of the loop iteration */
static void
udp_send_batch_check(void *arg ISC_ATTR_UNUSED) {
	assert_int_equal(atomic_load(&batch_sent), 5);
	assert_int_equal(batch_child->npending, 0);
	assert_false(ISC_LINK_LINKED(batch_child, pending_link));
	assert_int_equal(batch_calls(), 1);
	assert_int_equal(batch_count(), 5);
	assert_int_equal(batch_result(), 5);
	assert_int_equal(batch_single_calls(), 0);

	batch_stop();
	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch) {
	batch_listen();

	for (size_t i = 0; i < 5; i++) {
		batch_send();
	}

	/* Queued: neither sent nor completed yet */
	assert_int_equal(atomic_load(&batch_sent), 0);
	assert_int_equal(batch_child->npending, 5);
	assert_true(ISC_LINK_LINKED(batch_child, pending_link));
	assert_int_equal(batch_calls(), 0);

	batch_defer(udp_send_batch_check);
}

/* A batch larger than one sendmmsg() is flushed in chunks */
#define BATCH_CHUNKS_SENDS (2 * ISC_NETMGR_UDP_SENDMMSG_WIDTH + 5)

static void
udp_send_batch_chunks_check(void *arg ISC_ATTR_UNUSED) {
	assert_int_equal(atomic_load(&batch_sent), BATCH_CHUNKS_SENDS);
	assert_int_equal(batch_child->npending, 0);
	assert_false(ISC_LINK_LINKED(batch_child, pending_link));
	assert_int_equal(batch_calls(), 3);
	/* The last chunk holds what was left after two full ones */
	assert_int_equal(batch_count(), 5);
	assert_int_equal(batch_result(), 5);

	batch_stop();
	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch_chunks) {
	batch_listen();

	for (size_t i = 0; i < BATCH_CHUNKS_SENDS; i++) {
		batch_send();
	}

	/* Nothing is sent before the end of the loop iteration */
	assert_int_equal(atomic_load(&batch_sent), 0);
	assert_int_equal(batch_child->npending, BATCH_CHUNKS_SENDS);
	assert_true(ISC_LINK_LINKED(batch_child, pending_link));
	assert_int_equal(batch_calls(), 0);

	batch_defer(udp_send_batch_chunks_check);
}

/*
 * The datagrams sendmmsg() did not accept are tried again with the next
 * call, which gets the rest of the batch
 */
#define BATCH_PARTIAL_SENDS (ISC_NETMGR_UDP_SENDMMSG_WIDTH + 2)

static void
udp_send_batch_partial_check(void *arg ISC_ATTR_UNUSED) {
	assert_int_equal(atomic_load(&batch_sent), BATCH_PARTIAL_SENDS);
	assert_int_equal(batch_child->npending, 0);
	/* The first chunk minus the 3 accepted, plus the 2 left over */
	assert_int_equal(batch_calls(), 2);
	assert_int_equal(batch_count(), ISC_NETMGR_UDP_SENDMMSG_WIDTH - 1);
	assert_int_equal(batch_result(), ISC_NETMGR_UDP_SENDMMSG_WIDTH - 1);

	batch_stop();
	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch_partial) {
	batch_listen();

	/* Pretend sendmmsg() accepted only 3 datagrams of the first chunk */
	batch_will_return(3);

	for (size_t i = 0; i < BATCH_PARTIAL_SENDS; i++) {
		batch_send();
	}

	batch_defer(udp_send_batch_partial_check);
}

/* UV_EAGAIN from sendmmsg(): the batch is sent one datagram at a time */
static void
udp_send_batch_eagain_check(void *arg ISC_ATTR_UNUSED) {
	assert_int_equal(atomic_load(&batch_sent), 5);
	assert_int_equal(batch_child->npending, 0);
	assert_int_equal(batch_calls(), 1);
	assert_int_equal(batch_single_calls(), 5);

	batch_stop();
	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch_eagain) {
	batch_listen();

	batch_will_return(BATCH_EAGAIN);

	for (size_t i = 0; i < 5; i++) {
		batch_send();
	}

	batch_defer(udp_send_batch_eagain_check);
}

/*
 * A datagram that uv_udp_try_send() does not accept either fails instead
 * of being queued; the others are still sent
 */
static void
udp_send_batch_send_fail_check(void *arg ISC_ATTR_UNUSED) {
	assert_int_equal(atomic_load(&batch_sent), 4);
	assert_int_equal(atomic_load(&batch_failed), 1);
	assert_int_equal(batch_child->npending, 0);
	assert_int_equal(batch_calls(), 1);
	assert_int_equal(batch_single_calls(), 5);

	batch_stop();
	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch_send_fail) {
	batch_listen();

	batch_will_return(BATCH_EAGAIN);
	WILL_RETURN(uv_udp_try_send, UV_EAGAIN);

	for (size_t i = 0; i < 5; i++) {
		batch_send();
	}

	batch_defer(udp_send_batch_send_fail_check);
}

/* Closing a socket with a pending batch cancels the queued sends */
static void
udp_send_batch_close_pending_check(void *arg ISC_ATTR_UNUSED) {
	assert_true(batch_child->closed);
	assert_int_equal(atomic_load(&batch_sent), 0);
	assert_int_equal(atomic_load(&batch_canceled), 5);
	assert_int_equal(batch_calls(), 0);

	batch_finish();
}

ISC_LOOP_TEST_IMPL(udp_send_batch_close_pending) {
	batch_listen();

	for (size_t i = 0; i < 5; i++) {
		batch_send();
	}
	assert_int_equal(batch_child->npending, 5);

	batch_stop();

	assert_true(batch_child->closing);
	assert_int_equal(batch_child->npending, 0);
	assert_false(ISC_LINK_LINKED(batch_child, pending_link));
	assert_int_equal(atomic_load(&batch_sent), 0);

	batch_defer(udp_send_batch_close_pending_check);
}

#endif /* HAVE_SENDMMSG || HAVE_UV_UDP_TRY_SEND2 */

ISC_LOOP_TEST_IMPL(udp_noop) { udp_noop(arg); }

ISC_LOOP_TEST_IMPL(udp_noresponse) { udp_noresponse(arg); }

ISC_LOOP_TEST_IMPL(udp_timeout_recovery) { udp_timeout_recovery(arg); }

ISC_LOOP_TEST_IMPL(udp_shutdown_connect) { udp_shutdown_connect(arg); }

ISC_LOOP_TEST_IMPL(udp_shutdown_read) { udp_shutdown_read(arg); }

ISC_LOOP_TEST_IMPL(udp_cancel_read) { udp_cancel_read(arg); }

ISC_LOOP_TEST_IMPL(udp_recv_one) { udp_recv_one(arg); }

ISC_LOOP_TEST_IMPL(udp_recv_two) { udp_recv_two(arg); }

ISC_LOOP_TEST_IMPL(udp_recv_send) { udp_recv_send(arg); }

ISC_LOOP_TEST_IMPL(udp_double_read) { udp_double_read(arg); }

ISC_TEST_LIST_START

ISC_TEST_ENTRY_CUSTOM(mock_listenudp_uv_udp_open, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_listenudp_uv_udp_bind, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_listenudp_uv_udp_recv_start, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_udpconnect_uv_udp_open, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_udpconnect_uv_udp_bind, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_udpconnect_uv_udp_connect, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_udpconnect_uv_recv_buffer_size, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(mock_udpconnect_uv_send_buffer_size, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_listener_child_ref, setup_udp_test, teardown_udp_test)

#if defined(HAVE_SENDMMSG) || defined(HAVE_UV_UDP_TRY_SEND2)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch, setup_udp_test, teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch_chunks, setup_udp_test, teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch_partial, setup_udp_test, teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch_eagain, setup_udp_test, teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch_send_fail, setup_udp_test,
		      teardown_udp_test)
ISC_TEST_ENTRY_CUSTOM(udp_send_batch_close_pending, setup_udp_test,
		      teardown_udp_test)
#endif /* HAVE_SENDMMSG || HAVE_UV_UDP_TRY_SEND2 */

ISC_TEST_ENTRY_CUSTOM(udp_noop, udp_noop_setup, udp_noop_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_noresponse, udp_noresponse_setup,
		      udp_noresponse_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_timeout_recovery, udp_timeout_recovery_setup,
		      udp_timeout_recovery_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_shutdown_read, udp_shutdown_read_setup,
		      udp_shutdown_read_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_cancel_read, udp_cancel_read_setup,
		      udp_cancel_read_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_shutdown_connect, udp_shutdown_connect_setup,
		      udp_shutdown_connect_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_double_read, udp_double_read_setup,
		      udp_double_read_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_recv_one, udp_recv_one_setup, udp_recv_one_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_recv_two, udp_recv_two_setup, udp_recv_two_teardown)
ISC_TEST_ENTRY_CUSTOM(udp_recv_send, udp_recv_send_setup,
		      udp_recv_send_teardown)

ISC_TEST_LIST_END

ISC_TEST_MAIN
