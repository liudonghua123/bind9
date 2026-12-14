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

#include <isc/async.h>
#include <isc/attributes.h>
#include <isc/dnsstream.h>
#include <isc/magic.h>
#include <isc/mem.h>
#include <isc/netmgr.h>
#include <isc/quic.h>
#include <isc/thread.h>
#include <isc/tid.h>
#include <isc/timer.h>
#include <isc/util.h>
#include <isc/uv.h>

#include "netmgr-int.h"

#define VALID_LISTENER(l) ISC_MAGIC_VALID(l, listener_magic)

typedef struct ack_data_req ack_data_req_t;
typedef struct set_tlsctx_job set_tlsctx_job_t;
typedef struct push_packet_job push_packet_job_t;
typedef struct stop_socket_job stop_socket_job_t;

/*
 * TODO(aydin): Add information for better debugging, we have some padding
 * space
 */
struct isc__nm_quic_packet {
	uint32_t length;
	uint8_t data[] ISC_ATTR_COUNTED_BY(length);
};

/**
 * \brief
 * The QUIC connection plumbing between netmgr and the QUIC state machine.
 *
 * This structure is unique for a connection and must stay that way.
 *
 * ## Why this is not inside `isc_nmsocket_t`?
 *
 * First of all, the lifetime requirements of the QUIC connection doesn't match
 * with nmsocket closing when done from its own side. This
 *
 * Furthermore, A QUIC connection is not backed by an IP address and so the
 * protocol isn't bound to a single socket.
 *
 * Also as a bonus this is 20% the size of `isc_nmsocket_t`. Alongside
 * `isc__nm_quic_stream_t` being 15% of the size, this gives us massive savings
 * instead of creating a socket for each connection and stream.
 *
 * ## Lifetime
 *
 * The closing and draining states of a QUIC connection are not immediate
 * cancelations as to ensure the connection closes cleanly.
 *
 * Thus, the QUIC traffic should still be open for some time after it is
 * considered closed from netmgr's side. We currently wait for three times the
 * probe timeout (PTO) per the recommendation of RFC9000, Section 10.1.
 *
 * This lifetime is kept open by the structure having a circular reference
 * to itself, kept unaffected from netmgr's actions.
 *
 * This reference is released when:
 * - The graceful close timer has run its course.
 * - The connection is aborted.
 */
struct isc__nm_quic_conn {
	isc_refcount_t references;

	isc_quic_conn_t *inner;

	isc_nmhandle_t *udphandle;
	isc_nmsocket_t *sock;

	isc_nm_accept_cb_t stream_open_cb;
	void *stream_open_cbarg;

	union {
		isc_nm_accept_cb_t accept_cb;
		isc_nm_cb_t connect_cb;
	};

	union {
		void *accept_cbarg;
		void *connect_cbarg;
	};

	/**
	 * \brief
	 * Initial read callback of a new stream.
	 *
	 * Currently, this will not be called without an associated stream as we
	 * do not support the DATAGRAM extension.
	 */
	isc_nm_recv_cb_t recv_cb;

	void *recv_cbarg;

	bool alive;
	bool active;
	bool closing;

	bool dns_wire;

	bool send_scheduled;

	ISC_LIST(ack_data_req_t) data_reqs;

	isc_job_t send_job;

	/**
	 * \brief
	 * Initial timeout value of future streams of the connection.
	 */
	uint64_t idle_timeout;

	/**
	 * \brief
	 * Timer for QUIC state machine events.
	 *
	 * While the connection is active, it fires at the next QUIC expiry
	 * time. The callback checks whether the connection has timed out or
	 * not.
	 *
	 * When the connection is closing, it delays destroying the connection
	 * context by 3 times the Probe Timeout (PTO) per RFC9000, Section 1.1.1
	 *
	 * \note
	 * Keep in mind that the expiry time for QUIC is not the same as what
	 * netmgr uses.
	 *
	 * The handle data holds a reference to the `isc__networker_t` used by
	 * the connection.
	 */
	uv_timer_t event_timer;
};

/**
 * \brief
 * The QUIC stream plumbing between netmgr and the state machine.
 */
struct isc__nm_quic_stream {
	isc_refcount_t references;

	int64_t id;

	isc_quic_conn_t *conn;

	isc_nm_recv_cb_t recv_cb;
	void *recv_cbarg;

	uint64_t idle_timeout;

	/**
	 * \brief
	 * Timer for user-provided read timeouts.
	 *
	 * This timer is data read timeout and not a QUIC packet read timeout.
	 *
	 * The handle data holds a reference to the `isc__networker_t` used by
	 * the connection.
	 */
	uv_timer_t idle_timer;
};

struct isc_nm_quiclistener {
	uint32_t magic;
	isc_refcount_t references;
	isc_mem_t *mctx;

	isc_quic_router_t *router;
	isc_nm_udplistener_t *udp_listener;

	isc_nm_accept_cb_t accept_cb;
	void *accept_cbarg;

	isc_nm_accept_cb_t stream_open_cb;
	void *stream_open_cbarg;

	isc_nm_recv_cb_t recv_cb;
	void *recv_cbarg;

	bool closing;

	isc_quic_conn_options_t options;

	uint32_t nchildren;
	isc_nmsocket_t *children[] ISC_ATTR_COUNTED_BY(nchildren);
};

struct ack_data_req {
	isc_nm_cb_t cb;
	void *cbarg;
	ISC_LINK(ack_data_req_t) link;
};

struct set_tlsctx_job {
	isc_nm_quiclistener_t *listener;
	isc_tlsctx_t *tlsctx;
	isc_tid_t tid;
};

struct push_packet_job {
	isc_mem_t *mctx;
	isc_quic_conn_t *conn;
	isc__nm_quic_conn_t *nmconn;
	uint32_t len;
	uint8_t data[] ISC_ATTR_COUNTED_BY(len);
};

struct stop_socket_job {
	isc_nm_quiclistener_t *listener;
	isc_tid_t tid;
};

/**
 * \brief
 * The DoQ implementation encountered a protocol error and is forcibly aborting
 * the connection.
 *
 * Specified in RFC9250, Section 4.3.
 */
constexpr uint64_t doq_protocol_error = 0x02;

constexpr uint32_t listener_magic = ISC_MAGIC('N', 'M', 'q', 'c');

constexpr isc_nanosecs_t closing_multiplier = 3;

static isc_result_t
client_handshake_completed_cb(void *cbarg);

static isc_result_t
listener_handshake_completed_cb(void *cbarg);

static isc_result_t
stream_opened_cb(isc_quic_conn_t *conn, void *cbarg, void **stream_data,
		 int64_t stream_id);

static isc_result_t
stream_closed_cb(isc_quic_conn_t *conn, void *cbarg, int64_t stream_id,
		 void *stream_data, isc_quic_application_error_kind_t kind,
		 uint64_t rx_application_error_code,
		 uint64_t tx_application_error_code);

static void
stream_abandoned_cb(isc_quic_conn_t *conn, void *cbarg, int64_t stream_id,
		    void *stream_data);

static isc_result_t
data_read_cb(isc_quic_conn_t *conn, void *cbarg,
	     isc_quic_stream_data_info_t info, isc_constregion_t data);

static void
data_acked_cb(isc_quic_conn_t *conn, void *cbarg, void *dataarg,
	      isc_quic_stream_data_info_t info);

static void
udp_send_cb(isc_nmhandle_t *handle, isc_result_t result, void *cbarg);

static void
arm_event_timer(isc__nm_quic_conn_t *nmconn);

static isc_result_t
try_push_packet(isc__nm_quic_conn_t *nmconn, isc_constregion_t packet);

static isc_result_t
try_send_packet(isc__nm_quic_conn_t *nmconn);

static isc_quic_conn_callbacks_t listener_cb = {
	.handshake_completed = listener_handshake_completed_cb,
	.stream_opened = stream_opened_cb,
	.stream_closed = stream_closed_cb,
	.stream_abandoned = stream_abandoned_cb,
	.data_read = data_read_cb,
	.data_acked = data_acked_cb,
};

static isc_quic_conn_callbacks_t client_cb = {
	.handshake_completed = client_handshake_completed_cb,
	.stream_opened = stream_opened_cb,
	.stream_closed = stream_closed_cb,
	.stream_abandoned = stream_abandoned_cb,
	.data_read = data_read_cb,
	.data_acked = data_acked_cb,
};

static void
async_send_packet(void *cbarg) {
	isc__nm_quic_conn_t *nmconn = cbarg;

	/* Try to send two packets if possible */
	if (try_send_packet(nmconn) == ISC_R_SUCCESS) {
		(void)try_send_packet(nmconn);
	}

	nmconn->send_scheduled = false;
	isc__nm_quic_conn_unref(nmconn);
}

static void
async_push_packet(void *cbarg) {
	isc__nm_quic_conn_t *nmconn;
	push_packet_job_t *job;
	isc__networker_t *worker;
	isc_result_t result;

	job = cbarg;
	nmconn = isc_quic_conn_get_callback_arg(job->conn);
	worker = nmconn->event_timer.data;

	result = try_push_packet(nmconn,
				 (isc_constregion_t){ job->len, job->data });
	INSIST(result != ISC_R_CONNREFUSED);

	if (result == ISC_R_SUCCESS || result == ISC_R_UNEXPECTEDEND) {
		if (!nmconn->send_scheduled) {
			nmconn->send_scheduled = true;
			isc_job_run(worker->loop, &nmconn->send_job,
				    async_send_packet,
				    isc__nm_quic_conn_ref(nmconn));
		}
	}

	isc__nm_quic_conn_detach(&job->nmconn);
	isc_quic_conn_detach(&job->conn);

	isc_mem_put(worker->mctx, job, STRUCT_FLEX_SIZE(job, data, job->len));
}

static void
async_stop_socket(void *cbarg) {
	isc_nm_quiclistener_t *listener;
	stop_socket_job_t *job;
	isc_nmsocket_t *sock;

	job = cbarg;
	listener = job->listener;
	sock = MOVE_OWNERSHIP(listener->children[job->tid]);

	if (sock->outerhandle != NULL) {
		isc__nm_stop_reading(sock->outerhandle->sock);
		isc_nmhandle_detach(&sock->outerhandle);
	}

	isc__nmsocket_timer_stop(sock);
	isc__nmsocket_clearcb(sock);
	isc__nmsocket_prep_destroy(sock);
	isc__nmsocket_detach(&sock);

	isc_mem_put(listener->mctx, job, sizeof(*job));
	isc_nm_quiclistener_unref(listener);
}

static void
async_set_tlsctx(void *cbarg) {
	isc_nm_quiclistener_t *listener;
	set_tlsctx_job_t *job;
	isc_tid_t tid;

	job = cbarg;
	listener = job->listener;
	tid = job->tid;

	isc_tlsctx_free(&listener->children[tid]->tlsstream.ctx);

	/*
	 * Re-use refcount increment made while creating the job :3
	 */
	listener->children[tid]->tlsstream.ctx = job->tlsctx;

	if (tid == 0) {
		isc_tlsctx_free(&listener->options.tlsctx);
		isc_tlsctx_attach(job->tlsctx, &listener->options.tlsctx);
	}

	isc_mem_put(listener->mctx, job, sizeof(*job));
	isc_nm_quiclistener_unref(listener);
}

static void
event_timer_closing_uv_cb(uv_timer_t *uvtimer) {
	isc__nm_quic_conn_t *nmconn;
	int r;

	nmconn = caa_container_of(uvtimer, isc__nm_quic_conn_t, event_timer);

	INSIST(!nmconn->alive);
	INSIST(nmconn->closing);
	nmconn->active = false;

	r = uv_timer_stop(uvtimer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);

	isc__nm_quic_conn_unref(nmconn);
}

/**
 * \brief
 * QUIC event timeout callback.
 *
 * Keep in mind this doesn't necessarily mean we timed out. Instead, this is the
 * time for the QUIC state machine to decide what to do.
 *
 * \param uvtimer Points to a `isc__nm_quic_conn_t.event_timer`
 */
static void
event_timer_uv_cb(uv_timer_t *uvtimer) {
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nmhandle_t *handle;

	nmconn = caa_container_of(uvtimer, isc__nm_quic_conn_t, event_timer);
	if (nmconn->closing) {
		nmconn->alive = false;
	}

	if (!nmconn->alive) {
		event_timer_closing_uv_cb(uvtimer);
		return;
	}

	handle = isc__nmhandle_get(nmconn->sock, &nmconn->udphandle->peer,
				   &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);

	switch (isc_quic_conn_handle_expiry(nmconn->inner)) {
	case ISC_R_TIMEDOUT:
		nmconn->alive = false;
		nmconn->closing = true;
		isc_quic_conn_terminate(nmconn->inner);
		if (nmconn->sock->connecting && nmconn->connect_cb != NULL) {
			INSIST(!nmconn->active && nmconn->sock->client);
			nmconn->connect_cb(handle, ISC_R_TIMEDOUT,
					   nmconn->connect_cbarg);
			nmconn->sock->connecting = false;
		} else if (nmconn->active && nmconn->recv_cb != NULL) {
			nmconn->active = false;
			nmconn->recv_cb(handle, ISC_R_TIMEDOUT, NULL,
					nmconn->recv_cbarg);
		}
		event_timer_closing_uv_cb(uvtimer);
		break;
	case ISC_R_CANCELED:
		nmconn->closing = true;
		(void)isc_quic_conn_shutdown(nmconn->inner);
		if (nmconn->sock->connecting && nmconn->connect_cb != NULL) {
			INSIST(!nmconn->active);
			nmconn->connect_cb(handle, ISC_R_TIMEDOUT,
					   nmconn->connect_cbarg);
			nmconn->sock->connecting = false;
		} else if (nmconn->recv_cb != NULL) {
			nmconn->active = false;
			nmconn->recv_cb(handle, ISC_R_TIMEDOUT, NULL,
					nmconn->recv_cbarg);
		}
		FALLTHROUGH;
	case ISC_R_SUCCESS:
		if (!nmconn->send_scheduled) {
			nmconn->send_scheduled = true;
			worker = nmconn->event_timer.data;
			isc_job_run(worker->loop, &nmconn->send_job,
				    async_send_packet,
				    isc__nm_quic_conn_ref(nmconn));
		}
		break;
	default:
		UNREACHABLE();
	}

	isc_nmhandle_detach(&handle);
}

/**
 * Callback function for stream data read timeout.
 *
 * \param uvtimer Points to a `isc__nm_quic_stream_t.idle_timer`
 */
static void
stream_timeout_uv_cb(uv_timer_t *uvtimer) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc_nmhandle_t *handle;

	nmstream = caa_container_of(uvtimer, isc__nm_quic_stream_t, idle_timer);

	isc_quic_conn_shutdown_stream(nmstream->conn, nmstream->id, 0);

	if (nmstream->recv_cb != NULL) {
		nmconn = isc_quic_conn_get_callback_arg(nmstream->conn);
		handle = isc__nmhandle_get(nmconn->sock,
					   &nmconn->udphandle->peer,
					   &nmconn->udphandle->local);
		isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
		isc__nm_quic_stream_attach(nmstream, &handle->quic.stream);
		nmstream->recv_cb(handle, ISC_R_TIMEDOUT, NULL,
				  nmstream->recv_cbarg);
		isc_nmhandle_detach(&handle);
		return;
	}
}

static void
event_timer_close_uv_cb(uv_handle_t *uvhandle) {
	isc__nm_quic_conn_t *nmconn = caa_container_of(
		(uv_timer_t *)uvhandle, isc__nm_quic_conn_t, event_timer);
	isc__networker_t *worker = uvhandle->data;

	if (nmconn->inner != NULL) {
		isc_quic_conn_shutdown(nmconn->inner);
		isc_quic_conn_detach(&nmconn->inner);
	}

	ISC_LIST_FOREACH(nmconn->data_reqs, req, link) {
		isc_mem_put(worker->mctx, req, sizeof(*req));
	}

	isc_mem_put(worker->mctx, nmconn, sizeof(*nmconn));
	isc__networker_unref(worker);
}

static void
idle_timer_close_uv_cb(uv_handle_t *uvhandle) {
	isc__nm_quic_stream_t *nmstream = caa_container_of(
		(uv_timer_t *)uvhandle, isc__nm_quic_stream_t, idle_timer);
	isc__networker_t *worker = uvhandle->data;

	if (nmstream->conn != NULL) {
		isc_quic_conn_detach(&nmstream->conn);
	}

	isc_mem_put(worker->mctx, nmstream, sizeof(*nmstream));
	isc__networker_unref(worker);
}

static isc_result_t
listener_handshake_completed_cb(void *cbarg) {
	isc__nm_quic_conn_t *nmconn = cbarg;
	isc_nmhandle_t *handle;
	isc_result_t result;

	nmconn->active = true;

	handle = isc__nmhandle_get(nmconn->sock, &nmconn->udphandle->peer,
				   &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);

	result = nmconn->accept_cb(handle, ISC_R_SUCCESS, nmconn->accept_cbarg);
	if (result != ISC_R_SUCCESS) {
		nmconn->closing = true;
		result = isc_quic_conn_shutdown(nmconn->inner);

		arm_event_timer(nmconn);
	}

	isc_nmhandle_detach(&handle);
	return result;
}

static isc_result_t
client_handshake_completed_cb(void *cbarg) {
	isc__nm_quic_conn_t *nmconn = cbarg;
	isc_nmhandle_t *handle;

	nmconn->active = true;

	nmconn->sock->connected = true;
	nmconn->sock->connecting = false;

	handle = isc__nmhandle_get(nmconn->sock, &nmconn->udphandle->peer,
				   &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);

	nmconn->connect_cb(handle, ISC_R_SUCCESS, nmconn->accept_cbarg);

	isc_nmhandle_unref(handle);

	return ISC_R_SUCCESS;
}

static isc_result_t
stream_opened_cb(isc_quic_conn_t *conn, void *cbarg, void **stream_data,
		 int64_t stream_id) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nmhandle_t *handle;
	int r;

	nmconn = cbarg;
	worker = nmconn->sock->worker;

	nmstream = isc_mem_get(worker->mctx, sizeof(*nmstream));
	*nmstream = (isc__nm_quic_stream_t){
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.id = stream_id,
		.conn = isc_quic_conn_ref(conn),
		.recv_cb = nmconn->recv_cb,
		.recv_cbarg = nmconn->recv_cbarg,
		.idle_timeout = nmconn->idle_timeout,
	};
	r = uv_timer_init(&worker->loop->loop, &nmstream->idle_timer);
	UV_RUNTIME_CHECK(uv_timer_init, r);
	uv_handle_set_data(&nmstream->idle_timer, isc__networker_ref(worker));

	handle = isc__nmhandle_get(nmconn->sock, &nmconn->udphandle->peer,
				   &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
	isc__nm_quic_stream_attach(nmstream, &handle->quic.stream);
	if (nmconn->stream_open_cb != NULL) {
		(void)nmconn->stream_open_cb(handle, ISC_R_SUCCESS,
					     nmconn->stream_open_cbarg);
	}
	isc_nmhandle_detach(&handle);

	*stream_data = nmstream;

	r = uv_timer_start(&nmstream->idle_timer, stream_timeout_uv_cb,
			   nmstream->idle_timeout, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);

	return ISC_R_SUCCESS;
}

static isc_result_t
stream_closed_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED,
		 void *cbarg ISC_ATTR_UNUSED, int64_t stream_id ISC_ATTR_UNUSED,
		 void *stream_data,
		 isc_quic_application_error_kind_t kind ISC_ATTR_UNUSED,
		 uint64_t rx_application_error_code ISC_ATTR_UNUSED,
		 uint64_t tx_application_error_code ISC_ATTR_UNUSED)

{
	isc__nm_quic_stream_t *nmstream = stream_data;
	int r;

	nmstream->recv_cb = NULL;
	nmstream->recv_cbarg = NULL;

	r = uv_timer_stop(&nmstream->idle_timer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);

	/*
	 * No more stream data can be processed after the stream close callback.
	 * Thus, this is where we remove the refcount created inside
	 * `stream_opened_cb`/`isc_nm_quic_open_bidi_stream`.
	 */
	isc__nm_quic_stream_unref(nmstream);

	return ISC_R_SUCCESS;
}

static void
stream_abandoned_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED,
		    void *cbarg ISC_ATTR_UNUSED,
		    int64_t stream_id ISC_ATTR_UNUSED, void *stream_data) {
	isc__nm_quic_stream_t *nmstream = stream_data;
	int r;

	nmstream->recv_cb = NULL;
	nmstream->recv_cbarg = NULL;

	r = uv_timer_stop(&nmstream->idle_timer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);

	/*
	 * No more stream data can be processed after the stream close callback.
	 * Thus, this is where we remove the refcount created inside
	 * `stream_opened_cb`/`isc_nm_quic_open_bidi_stream`.
	 */
	isc__nm_quic_stream_unref(nmstream);
}

static isc_result_t
data_read_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED, void *cbarg,
	     isc_quic_stream_data_info_t info, isc_constregion_t data) {
	isc__nm_quic_stream_t *nmstream = info.stream_data;
	isc__nm_quic_conn_t *nmconn = cbarg;
	isc_nmhandle_t *handle;
	isc_region_t region = { data.length, UNCONST(data.base) };
	int r;

	r = uv_timer_start(&nmstream->idle_timer, stream_timeout_uv_cb,
			   nmstream->idle_timeout, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);

	handle = isc__nmhandle_get(nmconn->sock, &nmconn->udphandle->peer,
				   &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
	isc__nm_quic_stream_attach(nmstream, &handle->quic.stream);
	nmstream->recv_cb(handle, ISC_R_SUCCESS, &region, nmstream->recv_cbarg);
	isc_nmhandle_detach(&handle);

	return ISC_R_SUCCESS;
}

static void
data_acked_cb(isc_quic_conn_t *conn ISC_ATTR_UNUSED, void *cbarg, void *dataarg,
	      isc_quic_stream_data_info_t info) {
	isc__nm_quic_stream_t *nmstream = info.stream_data;
	isc__nm_quic_conn_t *nmconn = cbarg;
	isc_nmhandle_t *handle;
	ack_data_req_t *req = dataarg;
	int r;

	r = uv_timer_start(&nmstream->idle_timer, stream_timeout_uv_cb,
			   nmstream->idle_timeout, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);

	if (req->cb != NULL) {
		handle = isc__nmhandle_get(nmconn->sock,
					   &nmconn->udphandle->peer,
					   &nmconn->udphandle->local);
		isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
		isc__nm_quic_stream_attach(nmstream, &handle->quic.stream);
		req->cb(handle, ISC_R_SUCCESS, req->cbarg);
		isc_nmhandle_detach(&handle);
	}

	ISC_LIST_UNLINK(nmconn->data_reqs, req, link);
	isc_mem_put(nmconn->sock->worker->mctx, req, sizeof(*req));
}

static void
udp_send_cb(isc_nmhandle_t *handle, isc_result_t result ISC_ATTR_UNUSED,
	    void *cbarg) {
	isc__nm_quic_packet_t *packet = cbarg;
	isc_mem_put(handle->sock->worker->mctx, packet,
		    STRUCT_FLEX_SIZE(packet, data, packet->length));
}

static void
listener_udp_recv_cb(isc_nmhandle_t *udphandle, isc_result_t eresult,
		     isc_region_t *region, void *cbarg) {
	isc_quic_packet_info_t packet_info;
	isc_quic_conn_options_t options;
	isc__nm_quic_packet_t *retry;
	isc_nm_quiclistener_t *listener;
	isc__nm_quic_conn_t *nmconn;
	isc_constregion_t packet = { region->length, region->base };
	push_packet_job_t *job;
	isc__networker_t *worker;
	isc_quic_conn_t *conn;
	isc_nmsocket_t *sock;
	isc_result_t result;
	isc_region_t out;
	isc_tid_t tid;
	uint64_t idle;
	size_t written;
	int r;

	isc_sockaddr_t local, peer;

	uint8_t packetbuf[ISC_QUIC_PACKET_MAX_LENGTH];

	INSIST(VALID_LISTENER(cbarg));

	listener = cbarg;
	if (eresult != ISC_R_SUCCESS) {
		return;
	}

	worker = udphandle->sock->worker;
	local = isc_nmhandle_localaddr(udphandle);
	peer = isc_nmhandle_peeraddr(udphandle);

	sock = listener->children[isc_tid()];

	tid = ISC_TID_UNKNOWN;
	conn = NULL;
	result = isc_quic_router_handle_packet(listener->router, &peer, packet,
					       &packet_info, &tid, &conn);
	switch (result) {
	case ISC_R_SUCCESS:
		INSIST(conn != NULL);
		nmconn = isc_quic_conn_get_callback_arg(conn);
		if (tid != isc_tid()) {
			worker = isc__networker_get(tid);

			job = isc_mem_get(
				worker->mctx,
				STRUCT_FLEX_SIZE(job, data, packet.length));
			*job = (push_packet_job_t){
				/*
				 * cheekly re-use the refcount increased
				 * by the router
				 */
				.conn = conn,
				.nmconn = isc__nm_quic_conn_ref(nmconn),
				.len = packet.length,
			};

			memmove(job->data, packet.base, packet.length);

			isc_async_run(worker->loop, async_push_packet, job);
			return;
		}
		break;
	case ISC_R_NOTFOUND:
		INSIST(udphandle->sock->tid == isc_tid());

		nmconn = isc_mem_get(worker->mctx, sizeof(*nmconn));

		options = listener->options;
		options.tlsctx = listener->children[isc_tid()]->tlsstream.ctx;
		result = isc_quic_conn_server_create(
			listener->mctx, listener->router, &listener_cb, nmconn,
			&options, &packet_info, &local, &peer, &conn);
		if (result != ISC_R_SUCCESS) {
			isc__nmsocket_log(sock, ISC_LOG_ERROR,
					  "QUIC server connection "
					  "creation failed '%s'",
					  isc_result_totext(result));
			isc_mem_put(worker->mctx, nmconn, sizeof(*nmconn));
			return;
		}

		idle = listener->options.idle_timeout;
		if (idle != 0) {
			/* Round sub-ms timeout to 1ms. */
			idle = ISC_MAX(idle / NS_PER_MS, 1);
		}

		*nmconn = (isc__nm_quic_conn_t){
			.references = ISC_REFCOUNT_INITIALIZER(1),
			.inner = isc_quic_conn_ref(conn),
			.udphandle = isc_nmhandle_ref(udphandle),
			.stream_open_cb = listener->stream_open_cb,
			.stream_open_cbarg = listener->stream_open_cbarg,
			.accept_cb = listener->accept_cb,
			.accept_cbarg = listener->accept_cbarg,
			.recv_cb = listener->recv_cb,
			.recv_cbarg = listener->recv_cbarg,
			.alive = true,
			.dns_wire = listener->options.dns_wire,
			.data_reqs = ISC_LIST_INITIALIZER,
			.send_job = ISC_JOB_INITIALIZER,
			.idle_timeout = idle,
		};
		isc__nmsocket_attach(sock, &nmconn->sock);

		r = uv_timer_init(&worker->loop->loop, &nmconn->event_timer);
		UV_RUNTIME_CHECK(uv_timer_init, r);
		uv_handle_set_data(&nmconn->event_timer,
				   isc__networker_ref(worker));

#if ISC_NETMGR_TRACE
		fprintf(stderr,
			"ISC_REFCOUNT_INITIALIZER:%s:%s:%u:t%" PRItid
			":%p->references = %" PRIuFAST32 "\n",
			__func__, __FILE__, __LINE__, isc_tid(), nmconn,
			isc_refcount_current(&nmconn->references));
#endif
		break;
	case ISC_R_CONNECTIONRESET:
		INSIST(conn != NULL);
		isc_quic_conn_detach(&conn);
		return;
	case ISC_R_CONNREFUSED:
		INSIST(conn == NULL);

		written = 0;
		result = isc_quic_router_pull_retry_packet(
			listener->router, packet_info.version,
			&packet_info.scid, &packet_info.dcid, &peer,
			(isc_region_t){ sizeof(packetbuf), packetbuf },
			&written);
		if (result != ISC_R_SUCCESS) {
			return;
		}

		INSIST(written != 0);
		retry = isc_mem_get(worker->mctx,
				    STRUCT_FLEX_SIZE(retry, data, written));
		retry->length = written;
		memmove(retry->data, packetbuf, written);

		out = (isc_region_t){ retry->length, retry->data };
		isc_nm_send(udphandle, &out, udp_send_cb, retry);
		return;
	default:
		INSIST(conn == NULL);
		return;
	}

	if (try_push_packet(nmconn, packet) == ISC_R_CONNREFUSED) {
		nmconn->alive = false;
		nmconn->closing = true;
		isc_quic_conn_terminate(nmconn->inner);

		out = (isc_region_t){ sizeof(packetbuf), packetbuf };
		event_timer_closing_uv_cb(&nmconn->event_timer);

		written = 0;
		result = isc_quic_router_pull_retry_packet(
			listener->router, packet_info.version,
			&packet_info.scid, &packet_info.dcid, &peer, out,
			&written);
		if (result == ISC_R_SUCCESS) {
			INSIST(udphandle->sock->tid == isc_tid());
			retry = isc_mem_get(
				worker->mctx,
				STRUCT_FLEX_SIZE(retry, data, written));
			retry->length = written;
			memmove(retry->data, packetbuf, written);

			out = (isc_region_t){ retry->length, retry->data };
			isc_nm_send(udphandle, &out, udp_send_cb, retry);
		}
	} else if (!nmconn->send_scheduled) {
		nmconn->send_scheduled = true;
		isc_job_run(worker->loop, &nmconn->send_job, async_send_packet,
			    isc__nm_quic_conn_ref(nmconn));
	}

	isc_quic_conn_detach(&conn);
}

static void
client_udp_recv_cb(isc_nmhandle_t *udphandle, isc_result_t eresult,
		   isc_region_t *region, void *cbarg) {
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nmhandle_t *handle;
	isc_result_t result;

	INSIST(udphandle->sock->tid == isc_tid());
	INSIST(udphandle->sock->type == isc_nm_udpsocket);

	nmconn = cbarg;
	if (!nmconn->alive) {
		return;
	} else if (nmconn->closing) {
		arm_event_timer(nmconn);
		return;
	}

	if (eresult != ISC_R_SUCCESS) {
		handle = isc__nmhandle_get(nmconn->sock, &udphandle->peer,
					   &udphandle->local);
		isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
		if (nmconn->sock->connecting && nmconn->connect_cb != NULL) {
			nmconn->connect_cb(handle, eresult,
					   nmconn->connect_cbarg);

		} else if (nmconn->recv_cb != NULL) {
			nmconn->recv_cb(handle, eresult, NULL,
					nmconn->recv_cbarg);
		}
		isc_nmhandle_detach(&handle);

		return;
	}

	INSIST(region != NULL);

	result = try_push_packet(
		nmconn, (isc_constregion_t){ region->length, region->base });
	if (result != ISC_R_SUCCESS) {
		isc_nm_read(nmconn->udphandle, client_udp_recv_cb, nmconn);
		if (!nmconn->send_scheduled) {
			nmconn->send_scheduled = true;
			worker = nmconn->event_timer.data;
			isc_job_run(worker->loop, &nmconn->send_job,
				    async_send_packet,
				    isc__nm_quic_conn_ref(nmconn));
		}

		return;
	}

	if (!nmconn->send_scheduled) {
		nmconn->send_scheduled = true;
		worker = nmconn->event_timer.data;
		isc_job_run(worker->loop, &nmconn->send_job, async_send_packet,
			    isc__nm_quic_conn_ref(nmconn));
	}

	if (result == ISC_R_SUCCESS) {
		isc_nm_read(nmconn->udphandle, client_udp_recv_cb, nmconn);
	}
}

static void
client_udp_connect_cb(isc_nmhandle_t *udphandle, isc_result_t eresult,
		      void *cbarg) {
	isc__nm_quic_packet_t *packet = NULL;
	isc__nm_quic_conn_t *nmconn;
	isc_quic_router_t *router;
	isc__networker_t *worker;
	isc_quic_conn_t *conn;
	isc_nmhandle_t *handle;
	isc_nmsocket_t *sock;
	isc_result_t result;
	isc_region_t out;
	size_t written;
	int r;

	uint8_t packetbuf[ISC_QUIC_PACKET_MAX_LENGTH];

	INSIST(udphandle->sock->tid == isc_tid());

	sock = cbarg;
	worker = sock->worker;

	if (eresult != ISC_R_SUCCESS) {
		sock->connect_cb(NULL, eresult, sock->connect_cbarg);
		isc__nmsocket_detach(&sock);
		return;
	}

	router = NULL;
	isc_quic_router_create(worker->mctx, ISC_QUIC_CID_MAX_LENGTH, &router);

	nmconn = isc_mem_get(worker->mctx, sizeof(*nmconn));

	conn = NULL;
	result = isc_quic_conn_client_create(
		worker->mctx, router, &client_cb, nmconn, sock->quic.options,
		ISC_QUIC_VERSION_V1, (isc_constregion_t){ 0, NULL },
		sock->quic.sni, &sock->iface, &sock->peer, &conn);
	isc_quic_router_detach(&router);

	*nmconn = (isc__nm_quic_conn_t){
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.inner = conn,
		.udphandle = isc_nmhandle_ref(udphandle),
		.sock = sock, /* Reuse the refcount from quicconnect */
		.stream_open_cb = sock->stream_open_cb,
		.stream_open_cbarg = sock->stream_open_cbarg,
		.connect_cb = sock->connect_cb,
		.connect_cbarg = sock->connect_cbarg,
		.recv_cb = sock->recv_cb,
		.recv_cbarg = sock->recv_cbarg,
		.alive = true,
		.dns_wire = sock->quic.options->dns_wire,
		.data_reqs = ISC_LIST_INITIALIZER,
		.send_job = ISC_JOB_INITIALIZER,
		.idle_timeout = sock->read_timeout,
	};

	r = uv_timer_init(&worker->loop->loop, &nmconn->event_timer);
	UV_RUNTIME_CHECK(uv_timer_init, r);
	uv_handle_set_data(&nmconn->event_timer, isc__networker_ref(worker));

	CHECK(result);

#if ISC_NETMGR_TRACE
	fprintf(stderr,
		"ISC_REFCOUNT_INITIALIZER:%s:%s:%u:t%" PRItid
		":%p->references = %" PRIuFAST32 "\n",
		__func__, __FILE__, __LINE__, isc_tid(), nmconn,
		isc_refcount_current(&nmconn->references));
#endif

	isc_nmhandle_attach(udphandle, &sock->outerhandle);

	out = (isc_region_t){ sizeof(packetbuf), packetbuf };

	written = 0;
	CHECK(isc_quic_conn_pull_packet(conn, out, &written, &sock->iface,
					&sock->peer));

	arm_event_timer(nmconn);

	isc_nmhandle_cleartimeout(udphandle);
	isc_nm_read(udphandle, client_udp_recv_cb, nmconn);

	INSIST(udphandle->sock->tid == isc_tid());

	packet = isc_mem_get(worker->mctx,
			     STRUCT_FLEX_SIZE(packet, data, written));
	packet->length = written;
	memmove(packet->data, packetbuf, written);

	out = (isc_region_t){ packet->length, packet->data };
	isc_nm_send(udphandle, &out, udp_send_cb, packet);

	return;

cleanup:
	nmconn->closing = true;
	(void)isc_quic_conn_shutdown(nmconn->inner);

	handle = isc__nmhandle_get(nmconn->sock, &udphandle->peer,
				   &udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);
	sock->connect_cb(handle, result, sock->connect_cbarg);
	isc_nmhandle_detach(&handle);

	isc__nm_quic_conn_detach(&nmconn);
}

static void
arm_event_timer(isc__nm_quic_conn_t *nmconn) {
	isc_nanosecs_t timeout, pto;
	int r;

	if (nmconn->closing) {
		pto = isc_quic_conn_probe_timeout(nmconn->inner);
		timeout = pto != isc_quic_timestamp_invalid
				  ? ISC_CHECKED_MUL(pto, closing_multiplier)
				  : 1;

		nmconn->alive = false;

		r = uv_timer_start(&nmconn->event_timer,
				   event_timer_closing_uv_cb,
				   timeout / (isc_nanosecs_t)NS_PER_MS, 0);
		UV_RUNTIME_CHECK(uv_timer_start, r);

		return;
	}

	timeout = isc_quic_conn_next_expiry_time(nmconn->inner);
	if (timeout == isc_quic_timestamp_invalid) {
		return;
	}

	if (ckd_sub(&timeout, timeout, isc_time_monotonic())) {
		event_timer_uv_cb(&nmconn->event_timer);
		return;
	}

	/* Round sub-millisecond timeouts to 1ms */
	timeout = ISC_MAX(timeout, NS_PER_MS);

	r = uv_timer_start(&nmconn->event_timer, event_timer_uv_cb,
			   timeout / NS_PER_MS, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);
}

static isc_result_t
try_push_packet(isc__nm_quic_conn_t *nmconn, isc_constregion_t packet) {
	isc_nmhandle_t *handle;
	isc_result_t result;
	isc_nanosecs_t pto;
	uint64_t timeout;
	int r;

	result = isc_quic_conn_push_packet(nmconn->inner, packet,
					   &nmconn->udphandle->local,
					   &nmconn->udphandle->peer);
	switch (result) {
	case ISC_R_SUCCESS:
	case ISC_R_UNEXPECTEDEND:
	case ISC_R_CONNREFUSED:
		break;
	default:
		nmconn->closing = true;
		(void)isc_quic_conn_shutdown(nmconn->inner);
		nmconn->alive = false;

		pto = isc_quic_conn_probe_timeout(nmconn->inner);
		if (pto == isc_quic_timestamp_invalid) {
			pto = 0;
		} else {
			pto = ISC_CHECKED_MUL(pto, closing_multiplier);
		}

		timeout = pto > NS_PER_MS ? pto : 1;
		r = uv_timer_start(&nmconn->event_timer,
				   event_timer_closing_uv_cb, timeout, 0);
		UV_RUNTIME_CHECK(uv_timer_start, r);

		handle = isc__nmhandle_get(nmconn->sock,
					   &nmconn->udphandle->peer,
					   &nmconn->udphandle->local);
		isc__nm_quic_conn_attach(nmconn, &handle->quic.conn);

		if (nmconn->sock->connecting && nmconn->connect_cb != NULL) {
			nmconn->connect_cb(handle, result,
					   nmconn->connect_cbarg);
		} else if (nmconn->active && nmconn->recv_cb != NULL) {
			nmconn->recv_cb(handle, result, NULL,
					nmconn->recv_cbarg);
		}

		isc_nmhandle_detach(&handle);
		break;
	}

	return result;
}

static isc_result_t
try_send_packet(isc__nm_quic_conn_t *nmconn) {
	isc__nm_quic_packet_t *packet;
	isc__networker_t *worker;
	isc_result_t result;
	isc_region_t out;
	size_t written;

	uint8_t packetbuf[ISC_QUIC_PACKET_MAX_LENGTH];

	worker = nmconn->event_timer.data;
	if (isc__nm_closing(worker)) {
		nmconn->active = false;
		nmconn->closing = true;

		(void)isc_quic_conn_shutdown(nmconn->inner);
		nmconn->alive = false;

		/*
		 * The networker is closing, abruptly close since we shouldn't
		 * linger around for the probe timeout.
		 */
		event_timer_closing_uv_cb(&nmconn->event_timer);
		return ISC_R_SHUTTINGDOWN;
	}

	out = (isc_region_t){ sizeof(packetbuf), packetbuf };

	written = 0;
	result = isc_quic_conn_pull_packet(nmconn->inner, out, &written,
					   &nmconn->udphandle->local,
					   &nmconn->udphandle->peer);
	arm_event_timer(nmconn);
	switch (result) {
	case ISC_R_SUCCESS:
		INSIST(nmconn->udphandle->sock->tid == isc_tid());
		packet = isc_mem_get(worker->mctx,
				     STRUCT_FLEX_SIZE(packet, data, written));
		packet->length = written;
		memmove(packet->data, packetbuf, written);

		out = (isc_region_t){ packet->length, packet->data };
		isc_nm_send(nmconn->udphandle, &out, udp_send_cb, packet);
		break;
	case ISC_R_CONNREFUSED:
		UNREACHABLE();
	default:
		if (nmconn->active && !nmconn->closing) {
			nmconn->closing = true;

			(void)isc_quic_conn_shutdown(nmconn->inner);
			nmconn->alive = false;

			written = 0;
			if (isc_quic_conn_pull_packet(
				    nmconn->inner, out, &written,
				    &nmconn->udphandle->local,
				    &nmconn->udphandle->peer) == ISC_R_SUCCESS)
			{
				arm_event_timer(nmconn);
				packet = isc_mem_get(worker->mctx,
						     STRUCT_FLEX_SIZE(packet,
								      data,
								      written));
				packet->length = written;
				memmove(packet->data, packetbuf, written);

				out = (isc_region_t){ packet->length,
						      packet->data };
				isc_nm_send(nmconn->udphandle, &out,
					    udp_send_cb, packet);
				return result;
			}

			/*
			 * Can't do much if we can't get the shutdown packet,
			 * just wait for the close timer to be completed.
			 */
		}
		FALLTHROUGH;
	case ISC_R_IGNORE:
	case ISC_R_IOERROR:
	case ISC_R_UNEXPECTEDEND:
		break;
	}

	return result;
}

static void
listener_destroy(isc_nm_quiclistener_t *listener) {
	size_t i;

	isc_refcount_destroy(&listener->references);

	listener->magic = 0x00;

	for (i = 0; i < listener->nchildren; i++) {
		INSIST(listener->children[i] == NULL);
	}

	isc_quic_router_unref(listener->router);

	isc_mem_putanddetach(
		&listener->mctx, listener,
		STRUCT_FLEX_SIZE(listener, children, listener->nchildren));
}

static void
nmconn_destroy(isc__nm_quic_conn_t *nmconn) {
	isc_nmsocket_t *sock;
	int r;

	isc_refcount_destroy(&nmconn->references);

	sock = nmconn->udphandle->sock;
	if (sock->client) {
		isc__nmsocket_timer_stop(sock);
		isc__nmsocket_clearcb(sock);
		isc__nmsocket_prep_destroy(sock);
		isc__nm_quic_close(nmconn->sock);
	}

	isc_nmhandle_detach(&nmconn->udphandle);

	isc__nmsocket_detach(&nmconn->sock);

	r = uv_timer_stop(&nmconn->event_timer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);
	uv_close(&nmconn->event_timer, event_timer_close_uv_cb);
}

static void
nmstream_destroy(isc__nm_quic_stream_t *nmstream) {
	int r;

	isc_refcount_destroy(&nmstream->references);

	r = uv_timer_stop(&nmstream->idle_timer);
	UV_RUNTIME_CHECK(uv_timer_stop, r);
	uv_close(&nmstream->idle_timer, idle_timer_close_uv_cb);
}

ISC_REFCOUNT_IMPL(isc_nm_quiclistener, listener_destroy);

static void
inner_send(isc_nmhandle_t *handle, isc_region_t *region, isc_nm_cb_t cb,
	   void *cbarg, bool fin) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nmsocket_t *sock;
	ack_data_req_t *req;
	isc_result_t result;
	int r;

	if (region->base == NULL || region->length == 0) {
		return;
	}

	nmconn = handle->quic.conn;
	if (!nmconn->alive) {
		if (cb != NULL) {
			cb(handle, ISC_R_CANCELED, cbarg);
		}
		return;
	} else if (!nmconn->active) {
		if (cb != NULL) {
			cb(handle, ISC_R_NOTCONNECTED, cbarg);
		}
		return;
	} else if (nmconn->closing) {
		if (cb != NULL) {
			cb(handle, ISC_R_SHUTTINGDOWN, cbarg);
		}
		return;
	}

	sock = handle->sock;
	nmstream = handle->quic.stream;
	if (isc__nm_closing(sock->worker) || nmstream->conn == NULL) {
		if (cb != NULL) {
			cb(handle, ISC_R_SHUTTINGDOWN, cbarg);
		}
		return;
	}

	req = isc_mem_get(sock->worker->mctx, sizeof(*req));
	*req = (ack_data_req_t){
		.cb = cb,
		.cbarg = cbarg,
		.link = ISC_LINK_INITIALIZER,
	};

	result = isc_quic_conn_push_stream_data(nmstream->conn, nmstream->id,
						req, fin, region->base,
						region->length);
	if (result != ISC_R_SUCCESS) {
		isc_mem_put(sock->worker->mctx, req, sizeof(*req));
		if (cb != NULL) {
			cb(handle, result, cbarg);
		}
		return;
	}

	ISC_LIST_APPEND(nmconn->data_reqs, req, link);

	r = uv_timer_start(&nmstream->idle_timer, stream_timeout_uv_cb,
			   nmstream->idle_timeout, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);

	if (!nmconn->send_scheduled) {
		nmconn->send_scheduled = true;
		worker = nmconn->event_timer.data;
		isc_job_run(worker->loop, &nmconn->send_job, async_send_packet,
			    isc__nm_quic_conn_ref(nmconn));
	}
}

#if ISC_NETMGR_TRACE
ISC_REFCOUNT_TRACE_IMPL(isc__nm_quic_conn, nmconn_destroy);
ISC_REFCOUNT_TRACE_IMPL(isc__nm_quic_stream, nmstream_destroy);
#else  /* ISC_NETMGR_TRACE */
ISC_REFCOUNT_IMPL(isc__nm_quic_conn, nmconn_destroy);
ISC_REFCOUNT_IMPL(isc__nm_quic_stream, nmstream_destroy);
#endif /* ISC_NETMGR_TRACE */

void
isc__nm_quic_send(isc_nmhandle_t *handle, isc_region_t *region, isc_nm_cb_t cb,
		  void *cbarg) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));
	REQUIRE(handle->sock->tid == isc_tid());
	REQUIRE(handle->sock->type == isc_nm_quicsocket);
	REQUIRE(handle->quic.conn != NULL && handle->quic.stream != NULL);

	inner_send(handle, region, cb, cbarg, handle->quic.conn->dns_wire);
}

void
isc__nm_quic_sendxfr(isc_nmhandle_t *handle, isc_region_t *region,
		     isc_nm_cb_t cb, void *cbarg) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));
	REQUIRE(handle->sock->tid == isc_tid());
	REQUIRE(handle->sock->type == isc_nm_quicsocket);
	REQUIRE(handle->quic.conn != NULL && handle->quic.stream != NULL);

	inner_send(handle, region, cb, cbarg, false);
}

void
isc__nm_quic_read(isc_nmhandle_t *handle, isc_nm_recv_cb_t cb, void *cbarg) {
	REQUIRE(VALID_NMHANDLE(handle));
	REQUIRE(VALID_NMSOCK(handle->sock));

	REQUIRE(handle->sock->tid == isc_tid());
	REQUIRE(handle->quic.conn != NULL && handle->quic.stream != NULL);

	if (handle->quic.stream != NULL) {
		handle->quic.stream->recv_cb = cb;
		handle->quic.stream->recv_cbarg = cbarg;
		handle->sock->reading = true;
	} else {
		handle->quic.conn->recv_cb = cb;
		handle->quic.conn->recv_cbarg = cbarg;
	}
}

void
isc__nmhandle_quic_close(isc_nmhandle_t *handle) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nanosecs_t pto;
	isc_result_t result;
	uint64_t timeout;
	int r;

	REQUIRE(handle->sock->tid == isc_tid());

	nmconn = handle->quic.conn;
	INSIST(nmconn != NULL && nmconn->sock == handle->sock);
	worker = nmconn->event_timer.data;

	nmstream = handle->quic.stream;
	if (nmstream != NULL) {
		(void)isc_quic_conn_shutdown_stream(nmstream->conn,
						    nmstream->id, 0);
		if (!nmconn->send_scheduled) {
			nmconn->send_scheduled = true;
			isc_job_run(worker->loop, &nmconn->send_job,
				    async_send_packet,
				    isc__nm_quic_conn_ref(nmconn));
		}
	} else if (nmconn->active && !nmconn->closing) {
		nmconn->closing = true;
		nmconn->active = false;
		result = isc_quic_conn_shutdown(nmconn->inner);
		nmconn->alive = false;

		if (result != ISC_R_SUCCESS) {
			return;
		}

		pto = isc_quic_conn_probe_timeout(nmconn->inner);
		timeout = pto != isc_quic_timestamp_invalid
				  ? ISC_CHECKED_MUL(pto, closing_multiplier)
				  : 1;

		r = uv_timer_start(&nmconn->event_timer,
				   event_timer_closing_uv_cb, timeout, 0);
		UV_RUNTIME_CHECK(uv_timer_start, r);

		if (!nmconn->send_scheduled) {
			nmconn->send_scheduled = true;
			isc_job_run(worker->loop, &nmconn->send_job,
				    async_send_packet,
				    isc__nm_quic_conn_ref(nmconn));
		}
	}
}

void
isc__nm_quic_bad_request(isc_nmhandle_t *handle) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;

	REQUIRE(handle->sock->type == isc_nm_quicsocket);
	REQUIRE(handle->sock->tid == isc_tid());

	nmstream = handle->quic.stream;
	nmconn = handle->quic.conn;

	INSIST(nmconn != NULL && nmstream != NULL);

	if (!nmconn->active) {
		return;
	}

	(void)isc_quic_conn_shutdown_stream(nmstream->conn, nmstream->id,
					    doq_protocol_error);

	if (!nmconn->send_scheduled) {
		nmconn->send_scheduled = true;
		worker = nmconn->event_timer.data;
		isc_job_run(worker->loop, &nmconn->send_job, async_send_packet,
			    isc__nm_quic_conn_ref(nmconn));
	}
}

void
isc__nm_quic_close(isc_nmsocket_t *sock) {
	void *sni;

	REQUIRE(VALID_NMSOCK(sock));
	REQUIRE(sock->type == isc_nm_quicsocket && sock->tid == isc_tid());

	sock->closing = true;

	isc__nmsocket_timer_stop(sock);
	if (sock->outerhandle != NULL) {
		INSIST(sock->client);
		isc__nm_stop_reading(sock->outerhandle->sock);
		isc__nmsocket_prep_destroy(sock->outerhandle->sock);
		isc_nmhandle_detach(&sock->outerhandle);
	}
	sock->active = false;
	sock->closed = true;
	sock->reading = false;

	if (sock->client && sock->quic.sni != NULL) {
		sni = UNCONST(sock->quic.sni);
		isc_mem_free(sock->worker->mctx, sni);
		sock->quic.sni = NULL;
	}
}

void
isc_nm_quicconnect(isc_sockaddr_t *local, isc_sockaddr_t *peer,
		   isc_quic_conn_options_t *options, const char *sni,
		   isc_nm_cb_t connect_cb, void *connect_cbarg,
		   isc_nm_accept_cb_t stream_open_cb, void *stream_open_cbarg,
		   isc_nm_recv_cb_t recv_cb, void *recv_cbarg) {
	isc__networker_t *worker;
	isc_nmsocket_t *sock;
	uint64_t timeout;

	REQUIRE(local != NULL && peer != NULL);

	worker = isc__networker_current();
	if (isc__nm_closing(worker)) {
		connect_cb(NULL, ISC_R_SHUTTINGDOWN, connect_cbarg);
		return;
	}

	sock = isc_mempool_get(worker->nmsocket_pool);
	isc__nmsocket_init(sock, worker, isc_nm_quicsocket, local, NULL);
	sock->client = true;
	sock->peer = *peer;
	sock->quic.options = options;
	sock->quic.sni = isc_mem_strdup(worker->mctx, sni);
	sock->connect_cb = connect_cb;
	sock->connect_cbarg = connect_cbarg;
	sock->stream_open_cb = stream_open_cb;
	sock->stream_open_cbarg = stream_open_cbarg;
	sock->recv_cb = recv_cb;
	sock->recv_cbarg = recv_cbarg;
	sock->connecting = true;
	sock->active = true;

	timeout = options->idle_timeout;
	if (timeout != 0) {
		timeout = ISC_MAX(timeout / NS_PER_MS, 1);
	}
	sock->read_timeout = timeout;

	timeout = options->handshake_timeout;
	if (timeout != 0) {
		timeout = ISC_MAX(timeout / NS_PER_MS, 1);
	}
	sock->connect_timeout = timeout;

	isc_nm_udpconnect(local, peer, client_udp_connect_cb, sock, timeout);
}

isc_result_t
isc_nm_listenquic(uint32_t workers, isc_sockaddr_t *iface,
		  isc_quic_conn_options_t *options,
		  isc_nm_accept_cb_t accept_cb, void *accept_cbarg,
		  isc_nm_accept_cb_t stream_open_cb, void *stream_open_cbarg,
		  isc_nm_recv_cb_t recv_cb, void *recv_cbarg,
		  isc_nm_quiclistener_t **listenerp) {
	isc_nm_quiclistener_t *listener;
	isc__networker_t *worker;
	isc_result_t result;
	uint32_t i, len;

	REQUIRE(isc_tid() == 0);
	REQUIRE(listenerp != NULL && *listenerp == NULL);

	worker = isc__networker_current();
	if (isc__nm_closing(worker)) {
		return ISC_R_SHUTTINGDOWN;
	}

	len = (workers == ISC_NM_LISTEN_ALL) ? (uint32_t)isc_loopmgr_nloops()
					     : workers;
	INSIST(len > 0 && len <= isc_loopmgr_nloops());

	listener = isc_mem_get(worker->mctx,
			       STRUCT_FLEX_SIZE(listener, children, len));
	*listener = (isc_nm_quiclistener_t){
		.magic = listener_magic,
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.mctx = isc_mem_ref(worker->mctx),
		.options = *options,
		.accept_cb = accept_cb,
		.accept_cbarg = accept_cbarg,
		.stream_open_cb = stream_open_cb,
		.stream_open_cbarg = stream_open_cbarg,
		.recv_cb = recv_cb,
		.recv_cbarg = recv_cbarg,
		.nchildren = len,
	};
	isc_tlsctx_attach(options->tlsctx, &listener->options.tlsctx);

	isc_quic_router_create(worker->mctx, ISC_QUIC_CID_MAX_LENGTH,
			       &listener->router);

	for (i = 0; i < len; i++) {
		worker = isc__networker_get(i);
		listener->children[i] = isc_mempool_get(worker->nmsocket_pool);
		isc__nmsocket_init(listener->children[i], worker,
				   isc_nm_quicsocket, iface, NULL);
		isc_tlsctx_attach(options->tlsctx,
				  &listener->children[i]->tlsstream.ctx);
	}

	CHECK(isc_nm_listenudp(workers, iface, listener_udp_recv_cb, listener,
			       &listener->udp_listener));

	*listenerp = listener;

	return ISC_R_SUCCESS;

cleanup:
	listener->closing = true;
	isc_nm_udplistener_stop(listener->udp_listener);
	isc_nm_udplistener_detach(&listener->udp_listener);
	isc_nm_quiclistener_detach(&listener);
	return result;
}

void
isc_nm_quiclistener_set_tlsctx(isc_nm_quiclistener_t *listener,
			       isc_tlsctx_t *tlsctx) {
	set_tlsctx_job_t *job;
	uint32_t i;

	REQUIRE(VALID_LISTENER(listener));
	REQUIRE(tlsctx != NULL);

	for (i = 0; i < listener->nchildren; i++) {
		job = isc_mem_get(listener->mctx, sizeof(*job));
		*job = (set_tlsctx_job_t){
			.listener = isc_nm_quiclistener_ref(listener),
			.tid = i,
		};
		isc_tlsctx_attach(tlsctx, &job->tlsctx);

		isc_async_run(isc_loop_get(i), async_set_tlsctx, job);
	}
}

void
isc_nm_quiclistener_stop(isc_nm_quiclistener_t *listener) {
	stop_socket_job_t *job;
	isc_loop_t *loop;
	size_t i;

	REQUIRE(VALID_LISTENER(listener) && !listener->closing);
	REQUIRE(isc_tid() == 0);

	listener->closing = true;
	isc_nm_udplistener_stop(listener->udp_listener);
	isc_nm_udplistener_detach(&listener->udp_listener);

	job = isc_mem_get(listener->mctx, sizeof(*job));
	*job = (stop_socket_job_t){
		.listener = isc_nm_quiclistener_ref(listener),
		.tid = 0,
	};

	async_stop_socket(job);

	for (i = 1; i < listener->nchildren; i++) {
		job = isc_mem_get(listener->mctx, sizeof(*job));
		*job = (stop_socket_job_t){
			.listener = isc_nm_quiclistener_ref(listener),
			.tid = i,
		};

		loop = listener->children[i]->worker->loop;
		isc_async_run(loop, async_stop_socket, job);
	}
}

void
isc_nm_quic_open_bidi_stream(isc_nmhandle_t *handle, isc_nm_cb_t cb,
			     void *cbarg) {
	isc__nm_quic_stream_t *nmstream;
	isc__nm_quic_conn_t *nmconn;
	isc__networker_t *worker;
	isc_nmhandle_t *stream_handle;
	isc_result_t result;
	int r;

	REQUIRE(cb != NULL);
	REQUIRE(VALID_NMHANDLE(handle) &&
		handle->sock->type == isc_nm_quicsocket);
	REQUIRE(handle->quic.conn != NULL && handle->quic.stream == NULL);

	nmconn = handle->quic.conn;
	worker = handle->sock->worker;

	nmstream = isc_mem_get(worker->mctx, sizeof(*nmstream));
	*nmstream = (isc__nm_quic_stream_t){
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.id = -1,
		.conn = isc_quic_conn_ref(nmconn->inner),
		.recv_cb = nmconn->recv_cb,
		.recv_cbarg = nmconn->recv_cbarg,
		.idle_timeout = nmconn->idle_timeout,
	};
	r = uv_timer_init(&worker->loop->loop, &nmstream->idle_timer);
	UV_RUNTIME_CHECK(uv_timer_init, r);
	uv_handle_set_data(&nmstream->idle_timer, isc__networker_ref(worker));

	stream_handle = isc__nmhandle_get(nmconn->sock,
					  &nmconn->udphandle->peer,
					  &nmconn->udphandle->local);
	isc__nm_quic_conn_attach(nmconn, &stream_handle->quic.conn);
	isc__nm_quic_stream_attach(nmstream, &stream_handle->quic.stream);

	result = isc_quic_conn_open_bidi_stream(nmconn->inner, &nmstream->id,
						nmstream);
	if (result != ISC_R_SUCCESS) {
		cb(stream_handle, result, cbarg);
		isc_nmhandle_detach(&stream_handle);
		isc__nm_quic_stream_detach(&nmstream);
		return;
	}

	INSIST(nmstream->id != -1);

	r = uv_timer_start(&nmstream->idle_timer, stream_timeout_uv_cb,
			   nmstream->idle_timeout, 0);
	UV_RUNTIME_CHECK(uv_timer_start, r);

	cb(stream_handle, result, cbarg);
	isc_nmhandle_detach(&stream_handle);
}
