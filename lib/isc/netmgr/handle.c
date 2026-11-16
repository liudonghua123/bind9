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

#include <urcu/compiler.h>

#include <isc/mem.h>
#include <isc/netmgr.h>
#include <isc/util.h>

#include "netmgr-int.h"

isc_nm_handle_t *
isc_nm_handle_from_stream(isc_nm_stream_handle_t *handle) {
	if (handle == NULL) {
		return NULL;
	}
	isc_nm_handle_t *envelope = caa_container_of(handle, isc_nm_handle_t,
						     stream);
	REQUIRE(envelope->kind == isc_nm_handle_stream);
	return envelope;
}

isc_nm_stream_handle_t *
isc_nm_handle_as_stream(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL && handle->kind == isc_nm_handle_stream);
	return &handle->stream;
}

isc_nm_handle_t *
isc_nm_handle_from_datagram(isc_nm_datagram_handle_t *handle) {
	if (handle == NULL) {
		return NULL;
	}
	isc_nm_handle_t *envelope = caa_container_of(handle, isc_nm_handle_t,
						     datagram);
	REQUIRE(envelope->kind == isc_nm_handle_datagram);
	return envelope;
}

isc_nm_datagram_handle_t *
isc_nm_handle_as_datagram(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL && handle->kind == isc_nm_handle_datagram);
	return &handle->datagram;
}

#if ISC_NETMGR_TRACE
isc_nm_handle_t *
isc_nm_handle__ref(isc_nm_handle_t *handle, const char *func, const char *file,
		   unsigned int line) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle__ref(&handle->stream, func, file, line);
		break;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle__ref(&handle->datagram, func, file,
					    line);
		break;
	default:
		UNREACHABLE();
	}
	return handle;
}

void
isc_nm_handle__unref(isc_nm_handle_t *handle, const char *func,
		     const char *file, unsigned int line) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle__unref(&handle->stream, func, file, line);
		break;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle__unref(&handle->datagram, func, file,
					      line);
		break;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle__attach(isc_nm_handle_t *handle, isc_nm_handle_t **target,
		      const char *func, const char *file, unsigned int line) {
	REQUIRE(target != NULL && *target == NULL);
	*target = isc_nm_handle__ref(handle, func, file, line);
}

void
isc_nm_handle__detach(isc_nm_handle_t **handlep, const char *func,
		      const char *file, unsigned int line) {
	REQUIRE(handlep != NULL && *handlep != NULL);
	isc_nm_handle_t *handle = *handlep;
	*handlep = NULL;
	isc_nm_handle__unref(handle, func, file, line);
}

#else
isc_nm_handle_t *
isc_nm_handle_ref(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_ref(&handle->stream);
		break;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_ref(&handle->datagram);
		break;
	default:
		UNREACHABLE();
	}
	return handle;
}

void
isc_nm_handle_unref(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_unref(&handle->stream);
		break;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_unref(&handle->datagram);
		break;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_attach(isc_nm_handle_t *handle, isc_nm_handle_t **target) {
	REQUIRE(target != NULL && *target == NULL);
	*target = isc_nm_handle_ref(handle);
}

void
isc_nm_handle_detach(isc_nm_handle_t **handlep) {
	REQUIRE(handlep != NULL && *handlep != NULL);
	isc_nm_handle_t *handle = *handlep;
	*handlep = NULL;
	isc_nm_handle_unref(handle);
}

#endif
void
isc_nm_handle_setwritetimeout(isc_nm_handle_t *handle, uint64_t write_timeout) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_setwritetimeout(&handle->stream,
						     write_timeout);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_setwritetimeout(&handle->datagram,
						       write_timeout);
		return;
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_handle_is_stream(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return true;
	case isc_nm_handle_datagram:
		return false;
	default:
		UNREACHABLE();
	}
}

void *
isc_nm_handle_getdata(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_getdata(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_getdata(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_setdata(isc_nm_handle_t *handle, void *arg,
		      isc_nm_opaquecb_t doreset, isc_nm_opaquecb_t dofree) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_setdata(&handle->stream, arg, doreset,
					     dofree);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_setdata(&handle->datagram, arg, doreset,
					       dofree);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_cleartimeout(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_cleartimeout(&handle->stream);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_cleartimeout(&handle->datagram);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_settimeout(isc_nm_handle_t *handle, uint32_t timeout) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_settimeout(&handle->stream, timeout);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_settimeout(&handle->datagram, timeout);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_keepalive(isc_nm_handle_t *handle, bool value) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_keepalive(&handle->stream, value);
		return;
	case isc_nm_handle_datagram:
		return;
		return;
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_handle_timer_running(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_timer_running(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_timer_running(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

isc_sockaddr_t
isc_nm_handle_peeraddr(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_peeraddr(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_peeraddr(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

isc_sockaddr_t
isc_nm_handle_localaddr(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_localaddr(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_localaddr(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

void
isc_nm_cancelread(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_cancelread(&handle->stream);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_cancelread(&handle->datagram);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_read_stop(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_read_stop(&handle->stream);
		return;
	case isc_nm_handle_datagram:
		UNREACHABLE();
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_handle_close(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_handle_close(&handle->stream);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_handle_close(&handle->datagram);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_bad_request(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_bad_request(&handle->stream);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_bad_request(&handle->datagram);
		return;
	default:
		UNREACHABLE();
	}
}

isc_result_t
isc_nm_xfr_checkperm(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_xfr_checkperm(&handle->stream);
	case isc_nm_handle_datagram:
		return ISC_R_NOTIMPLEMENTED;
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_is_http_handle(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_is_http_handle(&handle->stream);
	case isc_nm_handle_datagram:
		return false;
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_is_proxy_handle(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_is_proxy_handle(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_is_proxy_handle(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_is_proxy_unspec(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_is_proxy_unspec(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_is_proxy_unspec(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

isc_sockaddr_t
isc_nm_handle_real_peeraddr(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_real_peeraddr(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_real_peeraddr(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

isc_sockaddr_t
isc_nm_handle_real_localaddr(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_real_localaddr(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_real_localaddr(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

void
isc_nm_set_maxage(isc_nm_handle_t *handle, const uint32_t ttl) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_set_maxage(&handle->stream, ttl);
		return;
	case isc_nm_handle_datagram:
		return;
		return;
	default:
		UNREACHABLE();
	}
}

isc_nmsocket_type
isc_nm_socket_type(const isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_socket_type(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_socket_type(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

isc_nm_proxy_type_t
isc_nm_handle_proxy_type(isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_proxy_type(&handle->stream);
	case isc_nm_handle_datagram:
		return isc_nm_datagram_handle_proxy_type(&handle->datagram);
	default:
		UNREACHABLE();
	}
}

bool
isc_nm_has_encryption(const isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_has_encryption(&handle->stream);
	case isc_nm_handle_datagram:
		return false;
	default:
		UNREACHABLE();
	}
}

const char *
isc_nm_verify_tls_peer_result_string(const isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_verify_tls_peer_result_string(
			&handle->stream);
	case isc_nm_handle_datagram:
		return NULL;
	default:
		UNREACHABLE();
	}
}

isc_result_t
isc_nm_handle_set_tcp_nodelay(isc_nm_handle_t *handle, const bool value) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return isc_nm_stream_handle_set_tcp_nodelay(&handle->stream,
							    value);
	case isc_nm_handle_datagram:
		UNREACHABLE();
	default:
		UNREACHABLE();
	}
}

typedef struct {
	isc_mem_t *mctx;
	isc_nm_cb_t cb;
	void *cbarg;
} nm_send_completion_t;
static void
stream_send_done(isc_nm_stream_handle_t *handle, isc_result_t result,
		 void *arg) {
	nm_send_completion_t *completion = arg;
	isc_nm_cb_t cb = completion->cb;
	void *cbarg = completion->cbarg;
	isc_mem_putanddetach(&completion->mctx, completion,
			     sizeof(*completion));
	cb(isc_nm_handle_from_stream(handle), result, cbarg);
}

static void
stream_read_done(isc_nm_stream_handle_t *concrete, isc_result_t result,
		 isc_region_t *region, void *arg ISC_ATTR_UNUSED) {
	isc_nm_handle_t *handle = isc_nm_handle_from_stream(concrete);
	handle->recv_cb(handle, result, region, handle->recv_cbarg);
}

static void
datagram_send_done(isc_nm_datagram_handle_t *handle, isc_result_t result,
		   void *arg) {
	nm_send_completion_t *completion = arg;
	isc_nm_cb_t cb = completion->cb;
	void *cbarg = completion->cbarg;
	isc_mem_putanddetach(&completion->mctx, completion,
			     sizeof(*completion));
	cb(isc_nm_handle_from_datagram(handle), result, cbarg);
}

static void
datagram_read_done(isc_nm_datagram_handle_t *concrete, isc_result_t result,
		   isc_region_t *region, void *arg ISC_ATTR_UNUSED) {
	isc_nm_handle_t *handle = isc_nm_handle_from_datagram(concrete);
	handle->recv_cb(handle, result, region, handle->recv_cbarg);
}

void
isc_nm_send(isc_nm_handle_t *handle, isc_region_t *region, isc_nm_cb_t cb,
	    void *cbarg) {
	REQUIRE(handle != NULL && cb != NULL);
	isc_mem_t *mctx = isc__nm_handle_worker(handle)->mctx;
	nm_send_completion_t *completion = isc_mem_get(mctx,
						       sizeof(*completion));
	*completion = (nm_send_completion_t){ .cb = cb, .cbarg = cbarg };
	isc_mem_attach(mctx, &completion->mctx);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_send(&handle->stream, region, stream_send_done,
				   completion);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_send(&handle->datagram, region,
				     datagram_send_done, completion);
		return;
	default:
		UNREACHABLE();
	}
}

void
isc_nm_read(isc_nm_handle_t *handle, isc_nm_recv_cb_t cb, void *cbarg) {
	REQUIRE(handle != NULL && cb != NULL);
	handle->recv_cb = cb;
	handle->recv_cbarg = cbarg;
	switch (handle->kind) {
	case isc_nm_handle_stream:
		isc_nm_stream_read(&handle->stream, stream_read_done, NULL);
		return;
	case isc_nm_handle_datagram:
		isc_nm_datagram_read(&handle->datagram, datagram_read_done,
				     NULL);
		return;
	default:
		UNREACHABLE();
	}
}

isc__networker_t *
isc__nm_handle_worker(const isc_nm_handle_t *handle) {
	REQUIRE(handle != NULL);
	switch (handle->kind) {
	case isc_nm_handle_stream:
		return handle->stream.sock->worker;
	case isc_nm_handle_datagram:
		return handle->datagram.sock->worker;
	default:
		UNREACHABLE();
	}
}
