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

#include <assert.h>
#include <inttypes.h>
#include <unistd.h>

#include <isc/async.h>
#include <isc/atomic.h>
#include <isc/backtrace.h>
#include <isc/barrier.h>
#include <isc/buffer.h>
#include <isc/errno.h>
#include <isc/job.h>
#include <isc/list.h>
#include <isc/log.h>
#include <isc/loop.h>
#include <isc/magic.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/netmgr.h>
#include <isc/quota.h>
#include <isc/random.h>
#include <isc/refcount.h>
#include <isc/region.h>
#include <isc/result.h>
#include <isc/sockaddr.h>
#include <isc/stats.h>
#include <isc/strerr.h>
#include <isc/thread.h>
#include <isc/tid.h>
#include <isc/tls.h>
#include <isc/util.h>
#include <isc/uv.h>

#include "../loop_p.h"
#include "../openssl_shim.h"
#include "netmgr-int.h"

static const isc_statscounter_t udp4statsindex[] = {
	isc_sockstatscounter_udp4open,
	isc_sockstatscounter_udp4openfail,
	isc_sockstatscounter_udp4close,
	isc_sockstatscounter_udp4bindfail,
	isc_sockstatscounter_udp4connectfail,
	isc_sockstatscounter_udp4connect,
	-1,
	-1,
	isc_sockstatscounter_udp4sendfail,
	isc_sockstatscounter_udp4recvfail,
	isc_sockstatscounter_udp4active,
	-1,
};

static const isc_statscounter_t udp6statsindex[] = {
	isc_sockstatscounter_udp6open,
	isc_sockstatscounter_udp6openfail,
	isc_sockstatscounter_udp6close,
	isc_sockstatscounter_udp6bindfail,
	isc_sockstatscounter_udp6connectfail,
	isc_sockstatscounter_udp6connect,
	-1,
	-1,
	isc_sockstatscounter_udp6sendfail,
	isc_sockstatscounter_udp6recvfail,
	isc_sockstatscounter_udp6active,
	-1,
};

static void
nmsocket_maybe_destroy(isc_nm_datagram_socket_t *sock FLARG);
static void
nmhandle_free(isc_nm_datagram_socket_t *sock, isc_nm_datagram_handle_t *handle);
void
isc__nm_datagram_shutdown_walk(uv_handle_t *handle, void *arg);
void
isc_nm_datagram_handle_setwritetimeout(isc_nm_datagram_handle_t *handle,
				       uint64_t write_timeout) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));
	REQUIRE(handle->sock->tid == isc_tid());

	switch (handle->sock->type) {
	case isc_nm_udpsocket:
		handle->sock->write_timeout = write_timeout;
		break;
	case isc_nm_proxyudpsocket:
		isc__nmhandle_proxyudp_setwritetimeout(handle, write_timeout);
		break;
	default:
		UNREACHABLE();
		break;
	}
}

bool
isc__nm_datagram_socket_active(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));

	return sock->active;
}

void
isc___nm_datagram_socket_attach(isc_nm_datagram_socket_t *sock,
				isc_nm_datagram_socket_t **target FLARG) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(target != NULL && *target == NULL);
	isc_refcount_increment0(&sock->references);
	*target = sock;
}

static void
nmsocket_cleanup(void *arg) {
	isc_nm_datagram_socket_t *sock = arg;
	isc__networker_t *worker = sock->worker;
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(!isc__nm_datagram_socket_active(sock));
	REQUIRE(sock->tid == isc_tid());
	REQUIRE(!sock->destroying);
	sock->destroying = true;
	isc_refcount_destroy(&sock->references);
	isc__nm_datagram_decstats(sock, STATID_ACTIVE);
	sock->statichandle = NULL;
	if (sock->outerhandle != NULL) {
		isc_nm_datagram_handle_detach(&sock->outerhandle);
	}
	ISC_LIST_FOREACH(sock->inactive_handles, handle, inactive_link) {
		ISC_LIST_DEQUEUE(sock->inactive_handles, handle, inactive_link);
		nmhandle_free(sock, handle);
	}
	isc__nm_proxyudp_cleanup_data(sock);
	sock->magic = 0;
	ISC_LIST_UNLINK(worker->active_datagram_sockets, sock, active_link);
	isc_mempool_put(worker->datagram_socket_pool, sock);
	isc__networker_detach(&worker);
}

static void
nmsocket_maybe_destroy(isc_nm_datagram_socket_t *sock FLARG) {
	NETMGR_TRACE_LOG("%s():%p->references = %" PRIuFAST32 "\n", __func__,
			 sock, isc_refcount_current(&sock->references));

	REQUIRE(!sock->destroying);
	REQUIRE(!sock->active);

	if (!sock->closed) {
		return;
	}

	if (isc_refcount_current(&sock->references) != 0) {
		/*
		 * Using such check is valid only if we don't use
		 * isc_refcount_increment0() on the same variable.
		 */
		return;
	}

	NETMGR_TRACE_LOG("%s:%p->statichandle = %p\n", __func__, sock,
			 sock->statichandle);

	/* Wait for any remaining request handles before freeing the socket. */
	if (sock->statichandle == NULL && !ISC_LIST_EMPTY(sock->active_handles))
	{
		return;
	}

	if (sock->tid == isc_tid()) {
		nmsocket_cleanup(sock);
	} else {
		isc_async_run(sock->worker->loop, nmsocket_cleanup, sock);
	}
}

void
isc___nm_datagram_socket_prep_destroy(isc_nm_datagram_socket_t *sock FLARG) {
	NETMGR_TRACE_LOG(
		"isc___nm_datagram_socket_prep_destroy():%p->references = "
		"%" PRIuFAST32 "\n",
		sock, isc_refcount_current(&sock->references));

	/*
	 * The final external reference to the socket is gone. We can try
	 * destroying the socket, but we have to wait for all the inflight
	 * handles to finish first.
	 */
	sock->active = false;

	/*
	 * If we're here then we already stopped listening; otherwise
	 * we'd have a hanging reference from the listening process.
	 *
	 * If it's a regular socket we may need to close it.
	 */
	if (!sock->closing && !sock->closed) {
		switch (sock->type) {
		case isc_nm_udpsocket:
			isc__nm_udp_close(sock);
			return;
		case isc_nm_proxyudpsocket:
			isc__nm_proxyudp_close(sock);
			return;
		default:
			break;
		}
	}

	nmsocket_maybe_destroy(sock FLARG_PASS);
}

void
isc___nm_datagram_socket_detach(isc_nm_datagram_socket_t **sockp FLARG) {
	REQUIRE(sockp != NULL && *sockp != NULL);
	isc_nm_datagram_socket_t *sock = *sockp;
	*sockp = NULL;
	REQUIRE(VALID_NMSOCK(sock));
	if (isc_refcount_decrement(&sock->references) == 1) {
		isc___nm_datagram_socket_prep_destroy(sock FLARG_PASS);
	}
}

void
isc___nm_datagram_socket_init(isc_nm_datagram_socket_t *sock,
			      isc__networker_t *worker, isc_nmsocket_type type,
			      isc_sockaddr_t *iface FLARG) {
	uint16_t family;

	REQUIRE(sock != NULL);
	REQUIRE(worker != NULL);

	*sock = (isc_nm_datagram_socket_t){
		.type = type,
		.tid = worker->loop->tid,
		.fd = -1,
		.inactive_handles = ISC_LIST_INITIALIZER,
		.result = ISC_R_UNSET,
		.active_handles = ISC_LIST_INITIALIZER,
		.active_link = ISC_LINK_INITIALIZER,
		.active = true,
	};

	if (iface != NULL) {
		family = iface->type.sa.sa_family;
		sock->iface = *iface;
	} else {
		family = AF_UNSPEC;
	}

	ISC_LIST_APPEND(worker->active_datagram_sockets, sock, active_link);

#if ISC_NETMGR_TRACE
	sock->backtrace_size = isc_backtrace(sock->backtrace, TRACE_SIZE);
#endif

	isc__networker_attach(worker, &sock->worker);
	sock->uv_handle.handle.data = sock;

	switch (type) {
	case isc_nm_udpsocket:
		switch (family) {
		case AF_INET:
			sock->statsindex = udp4statsindex;
			break;
		case AF_INET6:
			sock->statsindex = udp6statsindex;
			break;
		case AF_UNSPEC:
			/*
			 * Route sockets are AF_UNSPEC, and don't
			 * have stats counters.
			 */
			break;
		default:
			UNREACHABLE();
		}
		break;
	default:
		break;
	}

	isc_refcount_init(&sock->references, 1);

	NETMGR_TRACE_LOG("isc__nm_datagram_socket_init():%p->references = "
			 "%" PRIuFAST32 "\n",
			 sock, isc_refcount_current(&sock->references));

	sock->magic = NMSOCK_MAGIC;

	isc__nm_datagram_incstats(sock, STATID_ACTIVE);
}

void
isc__nm_datagram_socket_clearcb(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(sock->tid == isc_tid());

	sock->recv_cb = NULL;
	sock->recv_cbarg = NULL;
	sock->connect_cb = NULL;
	sock->connect_cbarg = NULL;
}

void
isc__nm_datagram_free_uvbuf(isc_nm_datagram_socket_t *sock,
			    const uv_buf_t *buf) {
	REQUIRE(VALID_NMSOCK(sock));

	REQUIRE(buf->base == sock->worker->recvbuf);

	sock->worker->recvbuf_inuse = false;
}

static isc_nm_datagram_handle_t *
alloc_handle(isc_nm_datagram_socket_t *sock) {
	isc_nm_handle_t *envelope = isc_mem_get(sock->worker->mctx,
						sizeof(*envelope));
	envelope->kind = isc_nm_handle_datagram;
	envelope->recv_cb = NULL;
	envelope->recv_cbarg = NULL;
	isc_nm_datagram_handle_t *handle = &envelope->datagram;

	*handle = (isc_nm_datagram_handle_t){
		.magic = NMHANDLE_MAGIC,
		.active_link = ISC_LINK_INITIALIZER,
		.inactive_link = ISC_LINK_INITIALIZER,
	};
	isc_refcount_init(&handle->references, 1);

	return handle;
}

static isc_nm_datagram_handle_t *
dequeue_handle(isc_nm_datagram_socket_t *sock) {
#if !__SANITIZE_ADDRESS__ && !__SANITIZE_THREAD__
	isc_nm_datagram_handle_t *handle =
		ISC_LIST_HEAD(sock->inactive_handles);
	if (handle != NULL) {
		ISC_LIST_DEQUEUE(sock->inactive_handles, handle, inactive_link);

		sock->inactive_handles_cur--;

		isc_refcount_init(&handle->references, 1);
		INSIST(VALID_NMHANDLE(handle));
		return handle;
	}
#else
	INSIST(ISC_LIST_EMPTY(sock->inactive_handles));
#endif /* !__SANITIZE_ADDRESS__ && !__SANITIZE_THREAD__ */
	return NULL;
}

isc_nm_datagram_handle_t *
isc___nm_datagram_handle_get(isc_nm_datagram_socket_t *sock,
			     isc_sockaddr_t const *peer,
			     isc_sockaddr_t const *local FLARG) {
	REQUIRE(VALID_NMSOCK(sock));

	isc_nm_datagram_handle_t *handle = dequeue_handle(sock);
	if (handle == NULL) {
		handle = alloc_handle(sock);
	}

	NETMGR_TRACE_LOG("isc__nm_datagram_handle_get():handle %p->references "
			 "= %" PRIuFAST32 "\n",
			 handle, isc_refcount_current(&handle->references));

	isc___nm_datagram_socket_attach(sock, &handle->sock FLARG_PASS);

#if ISC_NETMGR_TRACE
	handle->backtrace_size = isc_backtrace(handle->backtrace, TRACE_SIZE);
#endif

	if (peer != NULL) {
		handle->peer = *peer;
	} else {
		handle->peer = sock->peer;
	}

	if (local != NULL) {
		handle->local = *local;
	} else {
		handle->local = sock->iface;
	}

	ISC_LIST_APPEND(sock->active_handles, handle, active_link);
	sock->active_handles_cur++;

	if (sock->client) {
		INSIST(sock->statichandle == NULL);
		sock->statichandle = handle;
	}

	return handle;
}

static void
nmhandle_free(isc_nm_datagram_socket_t *sock,
	      isc_nm_datagram_handle_t *handle) {
	handle->magic = 0;

	if (handle->dofree != NULL) {
		handle->dofree(handle->opaque);
	}

	isc_nm_handle_t *envelope = isc_nm_handle_from_datagram(handle);
	isc_mem_put(sock->worker->mctx, envelope, sizeof(*envelope));
}

static void
nmhandle__destroy(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_socket_t *sock = handle->sock;
	handle->sock = NULL;

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
	nmhandle_free(sock, handle);
#else
	if (sock->active &&
	    sock->inactive_handles_cur < sock->inactive_handles_max)
	{
		sock->inactive_handles_cur++;
		ISC_LIST_APPEND(sock->inactive_handles, handle, inactive_link);
	} else {
		nmhandle_free(sock, handle);
	}
#endif

	isc__nm_datagram_socket_detach(&sock);
}

static void
nmhandle_destroy(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_socket_t *sock = handle->sock;

	if (handle->doreset != NULL) {
		handle->doreset(handle->opaque);
	}

	if (handle == sock->statichandle) {
		/* statichandle is assigned, not attached. */
		sock->statichandle = NULL;
	}

	if (handle->proxy_udphandle != NULL) {
		isc_nm_datagram_handle_detach(&handle->proxy_udphandle);
	}

	ISC_LIST_UNLINK(sock->active_handles, handle, active_link);
	INSIST(sock->active_handles_cur > 0);
	sock->active_handles_cur--;

	nmhandle__destroy(handle);
}

#if ISC_NETMGR_TRACE
ISC_REFCOUNT_TRACE_IMPL(isc_nm_datagram_handle, nmhandle_destroy)
#else
ISC_REFCOUNT_IMPL(isc_nm_datagram_handle, nmhandle_destroy);
#endif
void *
isc_nm_datagram_handle_getdata(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));

	return handle->opaque;
}

void
isc_nm_datagram_handle_setdata(isc_nm_datagram_handle_t *handle, void *arg,
			       isc_nm_opaquecb_t doreset,
			       isc_nm_opaquecb_t dofree) {
	REQUIRE(VALID_NMHANDLE(handle));

	handle->opaque = arg;
	handle->doreset = doreset;
	handle->dofree = dofree;
}

void
isc__nm_datagram_failed_send_cb(isc_nm_datagram_socket_t *sock,
				isc__nm_datagram_uvreq_t *req,
				isc_result_t eresult, bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(VALID_UVREQ(req));

	if (req->cb.send != NULL) {
		isc__nm_datagram_sendcb(sock, req, eresult, async);
	} else {
		isc__nm_datagram_uvreq_put(&req);
	}
}

void
isc__nm_datagram_failed_connect_cb(isc_nm_datagram_socket_t *sock,
				   isc__nm_datagram_uvreq_t *req,
				   isc_result_t eresult, bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(VALID_UVREQ(req));
	REQUIRE(sock->tid == isc_tid());
	REQUIRE(req->cb.connect != NULL);
	REQUIRE(sock->connecting);

	sock->connecting = false;

	isc__nm_datagram_incstats(sock, STATID_CONNECTFAIL);

	isc__nm_datagram_socket_timer_stop(sock);
	uv_handle_set_data((uv_handle_t *)&sock->read_timer, sock);

	isc__nm_datagram_socket_clearcb(sock);
	isc__nm_datagram_connectcb(sock, req, eresult, async);

	isc__nm_datagram_socket_prep_destroy(sock);
}

void
isc__nm_datagram_failed_read_cb(isc_nm_datagram_socket_t *sock,
				isc_result_t result, bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	UNUSED(async);
	switch (sock->type) {
	case isc_nm_udpsocket:
		isc__nm_udp_failed_read_cb(sock, result, async);
		return;
	case isc_nm_proxyudpsocket:
		isc__nm_proxyudp_failed_read_cb(sock, result, async);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc__nm_datagram_socket_connecttimeout_cb(uv_timer_t *timer) {
	uv_connect_t *uvreq = uv_handle_get_data((uv_handle_t *)timer);
	isc_nm_datagram_socket_t *sock =
		uv_handle_get_data((uv_handle_t *)uvreq->handle);
	isc__nm_datagram_uvreq_t *req =
		uv_handle_get_data((uv_handle_t *)uvreq);

	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(sock->tid == isc_tid());
	REQUIRE(VALID_UVREQ(req));
	REQUIRE(VALID_NMHANDLE(req->handle));
	REQUIRE(sock->connecting);

	isc__nm_datagram_socket_timer_stop(sock);

	/*
	 * Mark the connection as timed out and shutdown the socket.
	 */
	REQUIRE(!sock->timedout);
	sock->timedout = true;
	isc__nm_datagram_socket_shutdown(sock);
}

void
isc__nm_datagram_socket_readtimeout_cb(uv_timer_t *timer) {
	isc_nm_datagram_socket_t *sock =
		uv_handle_get_data((uv_handle_t *)timer);

	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(sock->tid == isc_tid());

	if (sock->client) {
		uv_timer_stop(timer);

		if (sock->recv_cb != NULL) {
			isc__nm_datagram_uvreq_t *req =
				isc__nm_datagram_get_read_req(sock, NULL);
			isc__nm_datagram_readcb(sock, req, ISC_R_TIMEDOUT,
						false);
		}

		if (!isc__nm_datagram_socket_timer_running(sock)) {
			isc__nm_datagram_socket_clearcb(sock);
			isc__nm_datagram_failed_read_cb(sock, ISC_R_TIMEDOUT,
							false);
		}
	} else {
		isc__nm_datagram_failed_read_cb(sock, ISC_R_TIMEDOUT, false);
	}
}

void
isc__nm_datagram_socket_timer_restart(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));

	switch (sock->type) {
	case isc_nm_proxyudpsocket:
		isc__nmsocket_proxyudp_timer_restart(sock);
		return;
	default:
		break;
	}

	if (uv_is_closing((uv_handle_t *)&sock->read_timer)) {
		return;
	}

	if (sock->connecting) {
		int r;

		if (sock->connect_timeout == 0) {
			return;
		}

		r = uv_timer_start(&sock->read_timer,
				   isc__nm_datagram_socket_connecttimeout_cb,
				   sock->connect_timeout + 10, 0);
		UV_RUNTIME_CHECK(uv_timer_start, r);

	} else {
		int r;

		if (sock->read_timeout == 0) {
			return;
		}

		r = uv_timer_start(&sock->read_timer,
				   isc__nm_datagram_socket_readtimeout_cb,
				   sock->read_timeout, 0);
		UV_RUNTIME_CHECK(uv_timer_start, r);
	}
}

bool
isc__nm_datagram_socket_timer_running(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));

	switch (sock->type) {
	case isc_nm_proxyudpsocket:
		return isc__nmsocket_proxyudp_timer_running(sock);
	default:
		break;
	}

	return uv_is_active((uv_handle_t *)&sock->read_timer);
}

void
isc__nm_datagram_socket_timer_start(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));

	if (isc__nm_datagram_socket_timer_running(sock)) {
		return;
	}

	isc__nm_datagram_socket_timer_restart(sock);
}

void
isc__nm_datagram_socket_timer_stop(isc_nm_datagram_socket_t *sock) {
	int r;

	REQUIRE(VALID_NMSOCK(sock));

	switch (sock->type) {
	case isc_nm_proxyudpsocket:
		isc__nmsocket_proxyudp_timer_stop(sock);
		return;
	default:
		break;
	}

	/* uv_timer_stop() is idempotent, no need to check if running */

	r = uv_timer_stop(&sock->read_timer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);
}

isc__nm_datagram_uvreq_t *
isc___nm_datagram_get_read_req(isc_nm_datagram_socket_t *sock,
			       isc_sockaddr_t *sockaddr FLARG) {
	isc__nm_datagram_uvreq_t *req = NULL;

	req = isc__nm_datagram_uvreq_get(sock);
	req->cb.recv = sock->recv_cb;
	req->cbarg = sock->recv_cbarg;

	switch (sock->type) {
	default:
		if (sock->client && sock->statichandle != NULL) {
#if ISC_NETMGR_TRACE
			isc_nm_datagram_handle__attach(sock->statichandle,
						       &req->handle FLARG_PASS);
#else
			isc_nm_datagram_handle_attach(sock->statichandle,
						      &req->handle);
#endif
		} else {
			req->handle = isc___nm_datagram_handle_get(
				sock, sockaddr, NULL FLARG_PASS);
		}
		break;
	}

	return req;
}

void
isc__nm_datagram_alloc_cb(uv_handle_t *handle, size_t size, uv_buf_t *buf) {
	isc_nm_datagram_socket_t *sock = uv_handle_get_data(handle);
	isc__networker_t *worker = NULL;

	REQUIRE(VALID_NMSOCK(sock));
	/*
	 * The size provided by libuv is only suggested size, and it always
	 * defaults to 64 * 1024 in the current versions of libuv (see
	 * src/unix/udp.c and src/unix/stream.c).
	 */
	UNUSED(size);

	worker = sock->worker;
	INSIST(!worker->recvbuf_inuse);
	INSIST(worker->recvbuf != NULL);

	switch (sock->type) {
	case isc_nm_udpsocket:
		buf->len = ISC_NETMGR_UDP_RECVBUF_SIZE;
		break;
	default:
		UNREACHABLE();
	}

	REQUIRE(buf->len <= ISC_NETMGR_RECVBUF_SIZE);
	buf->base = worker->recvbuf;

	worker->recvbuf_inuse = true;
}

isc_result_t
isc__nm_datagram_start_reading(isc_nm_datagram_socket_t *sock) {
	isc_result_t result = ISC_R_SUCCESS;
	int r;

	if (uv_is_active(&sock->uv_handle.handle)) {
		return ISC_R_SUCCESS;
	}

	switch (sock->type) {
	case isc_nm_udpsocket:
		r = uv_udp_recv_start(&sock->uv_handle.udp,
				      isc__nm_datagram_alloc_cb,
				      isc__nm_udp_read_cb);
		break;
	default:
		UNREACHABLE();
	}
	if (r != 0) {
		result = isc_uverr2result(r);
	}

	return result;
}

void
isc__nm_datagram_stop_reading(isc_nm_datagram_socket_t *sock) {
	int r;

	if (!uv_is_active(&sock->uv_handle.handle)) {
		return;
	}

	switch (sock->type) {
	case isc_nm_udpsocket:
		r = uv_udp_recv_stop(&sock->uv_handle.udp);
		UV_RUNTIME_CHECK(uv_udp_recv_stop, r);
		break;
	default:
		UNREACHABLE();
	}
}

bool
isc__nm_datagram_socket_closing(isc_nm_datagram_socket_t *sock) {
	return isc__nm_closing(sock->worker) || sock->closing;
}

void
isc_nm_datagram_handle_cleartimeout(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	switch (handle->sock->type) {
	case isc_nm_proxyudpsocket:
		isc__nmhandle_proxyudp_cleartimeout(handle);
		return;
	default:
		handle->sock->read_timeout = 0;

		if (uv_is_active((uv_handle_t *)&handle->sock->read_timer)) {
			isc__nm_datagram_socket_timer_stop(handle->sock);
		}
	}
}

void
isc_nm_datagram_handle_settimeout(isc_nm_datagram_handle_t *handle,
				  uint32_t timeout) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	switch (handle->sock->type) {
	case isc_nm_proxyudpsocket:
		isc__nmhandle_proxyudp_settimeout(handle, timeout);
		return;
	default:
		handle->sock->read_timeout = timeout;
		isc__nm_datagram_socket_timer_restart(handle->sock);
	}
}

bool
isc_nm_datagram_handle_timer_running(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	return isc__nm_datagram_socket_timer_running(handle->sock);
}

isc_sockaddr_t
isc_nm_datagram_handle_peeraddr(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));

	return handle->peer;
}

isc_sockaddr_t
isc_nm_datagram_handle_localaddr(isc_nm_datagram_handle_t *handle) {
	isc_sockaddr_t addr;

	REQUIRE(VALID_NMHANDLE(handle));

	addr = handle->local;

#ifdef ISC_SOCKET_DETAILS
	switch (handle->sock->type) {
	case isc_nm_udpsocket:
		uv_udp_getsockname(&handle->sock->uv_handle.udp,
				   (struct sockaddr *)&addr.type,
				   &(int){ sizeof(addr.type) });
		break;

	case isc_nm_proxyudpsocket:
		break;

	default:
		UNREACHABLE();
	}
#endif /* ISC_SOCKET_DETAILS */

	return addr;
}

isc__nm_datagram_uvreq_t *
isc___nm_datagram_uvreq_get(isc_nm_datagram_socket_t *sock FLARG) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(sock->tid == isc_tid());

	isc__networker_t *worker = sock->worker;

	isc__nm_datagram_uvreq_t *req =
		isc_mempool_get(worker->datagram_uvreq_pool);
	*req = (isc__nm_datagram_uvreq_t){
		.connect_tries = 3,
		.link = ISC_LINK_INITIALIZER,
		.active_link = ISC_LINK_INITIALIZER,
		.magic = UVREQ_MAGIC,
	};
	uv_handle_set_data(&req->uv_req.handle, req);

	isc___nm_datagram_socket_attach(sock, &req->sock FLARG_PASS);

	ISC_LIST_APPEND(sock->active_uvreqs, req, active_link);

	return req;
}

void
isc___nm_datagram_uvreq_put(isc__nm_datagram_uvreq_t **reqp FLARG) {
	REQUIRE(reqp != NULL && VALID_UVREQ(*reqp));

	isc__nm_datagram_uvreq_t *req = *reqp;
	isc_nm_datagram_handle_t *handle = req->handle;
	isc_nm_datagram_socket_t *sock = req->sock;

	*reqp = NULL;
	req->handle = NULL;

	REQUIRE(VALID_UVREQ(req));

	ISC_LIST_UNLINK(sock->active_uvreqs, req, active_link);

	if (handle != NULL) {
#if ISC_NETMGR_TRACE
		isc_nm_datagram_handle__detach(&handle, func, file, line);
#else
		isc_nm_datagram_handle_detach(&handle);
#endif
	}

	isc_mempool_put(sock->worker->datagram_uvreq_pool, req);

	isc___nm_datagram_socket_detach(&sock FLARG_PASS);
}

void
isc_nm_datagram_send(isc_nm_datagram_handle_t *handle, isc_region_t *region,
		     isc_nm_datagram_cb_t cb, void *cbarg) {
	REQUIRE(VALID_NMHANDLE(handle));

	switch (handle->sock->type) {
	case isc_nm_udpsocket:
		isc__nm_udp_send(handle, region, cb, cbarg);
		break;
	case isc_nm_proxyudpsocket:
		isc__nm_proxyudp_send(handle, region, cb, cbarg);
		break;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_datagram_read(isc_nm_datagram_handle_t *handle,
		     isc_nm_datagram_recv_cb_t cb, void *cbarg) {
	REQUIRE(VALID_NMHANDLE(handle));

	switch (handle->sock->type) {
	case isc_nm_udpsocket:
		isc__nm_udp_read(handle, cb, cbarg);
		break;
	case isc_nm_proxyudpsocket:
		isc__nm_proxyudp_read(handle, cb, cbarg);
		break;
	default:
		UNREACHABLE();
	}
}

static void
cancelread_cb(void *arg) {
	isc_nm_datagram_handle_t *handle = arg;

	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));
	REQUIRE(handle->sock->tid == isc_tid());

	REQUIRE(handle->sock->tid == isc_tid());

	switch (handle->sock->type) {
	case isc_nm_udpsocket:
	case isc_nm_proxyudpsocket:
		isc__nm_datagram_failed_read_cb(handle->sock, ISC_R_CANCELED,
						false);
		break;
	default:
		UNREACHABLE();
	}

	isc_nm_datagram_handle_detach(&handle);
}

void
isc_nm_datagram_cancelread(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	/* Running this directly could cause a dead-lock */
	isc_nm_datagram_handle_ref(handle);
	isc_async_run(handle->sock->worker->loop, cancelread_cb, handle);
}

void
isc_nm_datagram_handle_close(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	isc__nm_datagram_socket_clearcb(handle->sock);
	isc__nm_datagram_socket_prep_destroy(handle->sock);
}

static void
isc___nm_datagram_connectcb(void *arg) {
	isc__nm_datagram_uvreq_t *uvreq = arg;

	uvreq->cb.connect(uvreq->handle, uvreq->result, uvreq->cbarg);
	isc__nm_datagram_uvreq_put(&uvreq);
}

void
isc__nm_datagram_connectcb(isc_nm_datagram_socket_t *sock,
			   isc__nm_datagram_uvreq_t *uvreq,
			   isc_result_t eresult, bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(VALID_UVREQ(uvreq));
	REQUIRE(VALID_NMHANDLE(uvreq->handle));
	REQUIRE(uvreq->cb.connect != NULL);

	uvreq->result = eresult;

	if (!async) {
		isc___nm_datagram_connectcb(uvreq);
		return;
	}

	isc_job_run(sock->worker->loop, &uvreq->job,
		    isc___nm_datagram_connectcb, uvreq);
}

static void
isc___nm_datagram_readcb(void *arg) {
	isc__nm_datagram_uvreq_t *uvreq = arg;
	isc_region_t region;

	region.base = (unsigned char *)uvreq->uvbuf.base;
	region.length = uvreq->uvbuf.len;
	uvreq->cb.recv(uvreq->handle, uvreq->result, &region, uvreq->cbarg);

	isc__nm_datagram_uvreq_put(&uvreq);
}

void
isc__nm_datagram_readcb(isc_nm_datagram_socket_t *sock,
			isc__nm_datagram_uvreq_t *uvreq, isc_result_t eresult,
			bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(VALID_UVREQ(uvreq));
	REQUIRE(VALID_NMHANDLE(uvreq->handle));

	uvreq->result = eresult;

	if (!async) {
		isc___nm_datagram_readcb(uvreq);
		return;
	}

	isc_job_run(sock->worker->loop, &uvreq->job, isc___nm_datagram_readcb,
		    uvreq);
}

static void
isc___nm_datagram_sendcb(void *arg) {
	isc__nm_datagram_uvreq_t *uvreq = arg;

	uvreq->cb.send(uvreq->handle, uvreq->result, uvreq->cbarg);
	isc__nm_datagram_uvreq_put(&uvreq);
}

void
isc__nm_datagram_sendcb(isc_nm_datagram_socket_t *sock,
			isc__nm_datagram_uvreq_t *uvreq, isc_result_t eresult,
			bool async) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(VALID_UVREQ(uvreq));
	REQUIRE(VALID_NMHANDLE(uvreq->handle));

	uvreq->result = eresult;

	if (!async) {
		isc___nm_datagram_sendcb(uvreq);
		return;
	}

	isc_job_run(sock->worker->loop, &uvreq->job, isc___nm_datagram_sendcb,
		    uvreq);
}

void
isc__nm_datagram_socket_shutdown(isc_nm_datagram_socket_t *sock) {
	REQUIRE(VALID_NMSOCK(sock));
	switch (sock->type) {
	case isc_nm_udpsocket:
		isc__nm_udp_shutdown(sock);
		break;
	default:
		UNREACHABLE();
	}
}

void
isc__nm_datagram_shutdown_walk(uv_handle_t *handle, void *arg ISC_ATTR_UNUSED) {
	REQUIRE(handle->type == UV_UDP);
	if (!uv_is_closing(handle)) {
		isc__nm_datagram_socket_shutdown(uv_handle_get_data(handle));
	}
}

void
isc__nm_datagram_incstats(isc_nm_datagram_socket_t *sock, isc__nm_statid_t id) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(id < STATID_MAX);

	if (sock->statsindex != NULL && isc__netmgr->stats != NULL) {
		isc_stats_increment(isc__netmgr->stats, sock->statsindex[id]);
	}
}

void
isc__nm_datagram_decstats(isc_nm_datagram_socket_t *sock, isc__nm_statid_t id) {
	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(id < STATID_MAX);

	if (sock->statsindex != NULL && isc__netmgr->stats != NULL) {
		isc_stats_decrement(isc__netmgr->stats, sock->statsindex[id]);
	}
}

void
isc_nm_datagram_bad_request(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_socket_t *sock = NULL;

	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	sock = handle->sock;

	switch (sock->type) {
	case isc_nm_udpsocket:
	case isc_nm_proxyudpsocket:
		return;
	default:
		UNREACHABLE();
		break;
	}
}

static isc_nm_datagram_handle_t *
get_proxy_handle(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_socket_t *sock = NULL;

	sock = handle->sock;

	switch (sock->type) {
	case isc_nm_proxyudpsocket:
		return handle;
	default:
		break;
	}

	if (sock->outerhandle != NULL) {
		return get_proxy_handle(sock->outerhandle);
	}

	return NULL;
}

bool
isc_nm_datagram_is_proxy_handle(isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	return get_proxy_handle(handle) != NULL;
}

bool
isc_nm_datagram_is_proxy_unspec(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_handle_t *proxyhandle;
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	if (handle->sock->client) {
		return false;
	}

	proxyhandle = get_proxy_handle(handle);
	if (proxyhandle == NULL) {
		return false;
	}

	return proxyhandle->proxy_is_unspec;
}

isc_sockaddr_t
isc_nm_datagram_handle_real_peeraddr(isc_nm_datagram_handle_t *handle) {
	isc_sockaddr_t addr = { 0 };
	isc_nm_datagram_handle_t *proxyhandle;
	REQUIRE(VALID_NMHANDLE(handle));

	proxyhandle = get_proxy_handle(handle);
	if (proxyhandle == NULL) {
		return isc_nm_datagram_handle_peeraddr(handle);
	}

	INSIST(VALID_NMSOCK(proxyhandle->sock));

	INSIST(proxyhandle->sock->type == isc_nm_proxyudpsocket);
	addr = isc_nm_datagram_handle_peeraddr(proxyhandle->proxy_udphandle);

	return addr;
}

isc_sockaddr_t
isc_nm_datagram_handle_real_localaddr(isc_nm_datagram_handle_t *handle) {
	isc_sockaddr_t addr = { 0 };
	isc_nm_datagram_handle_t *proxyhandle;
	REQUIRE(VALID_NMHANDLE(handle));

	proxyhandle = get_proxy_handle(handle);
	if (proxyhandle == NULL) {
		return isc_nm_datagram_handle_localaddr(handle);
	}

	INSIST(VALID_NMSOCK(proxyhandle->sock));

	INSIST(proxyhandle->sock->type == isc_nm_proxyudpsocket);
	addr = isc_nm_datagram_handle_localaddr(proxyhandle->proxy_udphandle);

	return addr;
}

isc_nmsocket_type
isc_nm_datagram_socket_type(const isc_nm_datagram_handle_t *handle) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	return handle->sock->type;
}

isc_nm_proxy_type_t
isc_nm_datagram_handle_proxy_type(isc_nm_datagram_handle_t *handle) {
	isc_nm_datagram_handle_t *proxyhandle;

	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	proxyhandle = get_proxy_handle(handle);

	if (proxyhandle == NULL) {
		return ISC_NM_PROXY_NONE;
	}

	return ISC_NM_PROXY_PLAIN;
}

void
isc__nm_datagram_socket_log(const isc_nm_datagram_socket_t *sock, int level,
			    const char *fmt, ...) {
	char msgbuf[2048];
	va_list ap;

	if (!isc_log_wouldlog(level)) {
		return;
	}

	va_start(ap, fmt);
	vsnprintf(msgbuf, sizeof(msgbuf), fmt, ap);
	va_end(ap);

	isc_log_write(ISC_LOGCATEGORY_GENERAL, ISC_LOGMODULE_NETMGR, level,
		      "socket %p: %s", sock, msgbuf);
}

void
isc__nm_datagram_handle_log(const isc_nm_datagram_handle_t *handle, int level,
			    const char *fmt, ...) {
	char msgbuf[2048];
	va_list ap;

	if (!isc_log_wouldlog(level)) {
		return;
	}

	va_start(ap, fmt);
	vsnprintf(msgbuf, sizeof(msgbuf), fmt, ap);
	va_end(ap);

	isc__nm_datagram_socket_log(handle->sock, level, "handle %p: %s",
				    handle, msgbuf);
}

void
isc__nm_datagram_received_proxy_header_log(
	isc_nm_datagram_handle_t *handle, const isc_proxy2_command_t cmd,
	const int socktype, const isc_sockaddr_t *restrict src_addr,
	const isc_sockaddr_t *restrict dst_addr,
	const isc_region_t *restrict tlvs) {
	const int log_level = ISC_LOG_DEBUG(1);
	isc_sockaddr_t real_local, real_peer;
	char real_local_fmt[ISC_SOCKADDR_FORMATSIZE] = { 0 };
	char real_peer_fmt[ISC_SOCKADDR_FORMATSIZE] = { 0 };
	char common_msg[512] = { 0 };
	const char *proto = NULL;
	const char *real_addresses_msg =
		"real source and destination addresses are used";

	if (!isc_log_wouldlog(log_level)) {
		return;
	}

	proto = "UDP";

	real_local = isc_nm_datagram_handle_real_localaddr(handle);
	real_peer = isc_nm_datagram_handle_real_peeraddr(handle);

	isc_sockaddr_format(&real_local, real_local_fmt,
			    sizeof(real_local_fmt));

	isc_sockaddr_format(&real_peer, real_peer_fmt, sizeof(real_peer_fmt));

	(void)snprintf(common_msg, sizeof(common_msg),
		       "Received a PROXYv2 header from %s on %s over %s",
		       real_peer_fmt, real_local_fmt, proto);

	if (cmd == ISC_PROXY2_CMD_LOCAL) {
		isc_log_write(ISC_LOGCATEGORY_GENERAL, ISC_LOGMODULE_NETMGR,
			      log_level, "%s: command: LOCAL (%s)", common_msg,
			      real_addresses_msg);
		return;
	} else if (cmd == ISC_PROXY2_CMD_PROXY) {
		const char *tlvs_msg = tlvs == NULL ? "no" : "yes";
		const char *socktype_name = NULL;
		const char *src_addr_msg = "(none)", *dst_addr_msg = "(none)";
		char src_addr_fmt[ISC_SOCKADDR_FORMATSIZE] = { 0 };
		char dst_addr_fmt[ISC_SOCKADDR_FORMATSIZE] = { 0 };

		switch (socktype) {
		case 0:
			isc_log_write(ISC_LOGCATEGORY_GENERAL,
				      ISC_LOGMODULE_NETMGR, log_level,
				      "%s: command: PROXY (unspecified address "
				      "and socket type, %s)",
				      common_msg, real_addresses_msg);
			return;
		case SOCK_STREAM:
			socktype_name = "SOCK_STREAM";
			break;
		case SOCK_DGRAM:
			socktype_name = "SOCK_DGRAM";
			break;
		default:
			UNREACHABLE();
		}

		if (src_addr) {
			isc_sockaddr_format(src_addr, src_addr_fmt,
					    sizeof(src_addr_fmt));
			src_addr_msg = src_addr_fmt;
		}

		if (dst_addr) {
			isc_sockaddr_format(dst_addr, dst_addr_fmt,
					    sizeof(dst_addr_fmt));
			dst_addr_msg = dst_addr_fmt;
		}

		isc_log_write(ISC_LOGCATEGORY_GENERAL, ISC_LOGMODULE_NETMGR,
			      log_level,
			      "%s: command: PROXY, socket type: %s, source: "
			      "%s, destination: %s, TLVs: %s",
			      common_msg, socktype_name, src_addr_msg,
			      dst_addr_msg, tlvs_msg);
	}
}

#if ISC_NETMGR_TRACE
static const char *
nmsocket_type_totext(isc_nmsocket_type type) {
	switch (type) {
	case isc_nm_udpsocket:
		return "isc_nm_udpsocket";
	case isc_nm_proxyudpsocket:
		return "isc_nm_proxyudpsocket";
	default:
		UNREACHABLE();
	}
}

#endif

#if ISC_NETMGR_TRACE
static void
nmhandle_dump(isc_nm_datagram_handle_t *handle) {
	fprintf(stderr, "Active handle %p, refs %" PRIuFAST32 "\n", handle,
		isc_refcount_current(&handle->references));
	fprintf(stderr, "Created by:\n");
	isc_backtrace_symbols_fd(handle->backtrace, handle->backtrace_size,
				 STDERR_FILENO);
	fprintf(stderr, "\n\n");
}

#endif

#if ISC_NETMGR_TRACE
static void
nmsocket_dump(isc_nm_datagram_socket_t *sock) {
	fprintf(stderr, "\n=================\n");
	fprintf(stderr, "Active %s socket %p, type %s, refs %" PRIuFAST32 "\n",
		sock->client ? "client" : "server", sock,
		nmsocket_type_totext(sock->type),
		isc_refcount_current(&sock->references));
	fprintf(stderr, "Static handle %p\n", sock->statichandle);
	fprintf(stderr, "Flags:%s%s%s%s\n", sock->active ? " active" : "",
		sock->closing ? " closing" : "",
		sock->destroying ? " destroying" : "",
		sock->connecting ? " connecting" : "");
	fprintf(stderr, "Created by:\n");
	isc_backtrace_symbols_fd(sock->backtrace, sock->backtrace_size,
				 STDERR_FILENO);
	fprintf(stderr, "\n");

	ISC_LIST_FOREACH(sock->active_handles, handle, active_link) {
		static bool first = true;
		if (first) {
			fprintf(stderr, "Active handles:\n");
			first = false;
		}
		nmhandle_dump(handle);
	}

	fprintf(stderr, "\n");
}

#endif

#if ISC_NETMGR_TRACE
void
isc__nm_datagram_dump_active(isc__networker_t *worker) {
	bool first = true;

	ISC_LIST_FOREACH(worker->active_datagram_sockets, sock, active_link) {
		if (first) {
			fprintf(stderr, "Outstanding sockets\n");
			first = false;
		}
		nmsocket_dump(sock);
	}
}

#endif
