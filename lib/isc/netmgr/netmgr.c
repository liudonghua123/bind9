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

#if HAVE_DECL_UV_UDP_LINUX_RECVERR
#define MINIMAL_UV_VERSION UV_VERSION(1, 42, 0)
#elif HAVE_DECL_UV_UDP_MMSG_FREE
#define MINIMAL_UV_VERSION UV_VERSION(1, 40, 0)
#elif HAVE_DECL_UV_UDP_RECVMMSG
#define MAXIMAL_UV_VERSION UV_VERSION(1, 39, 99)
#define MINIMAL_UV_VERSION UV_VERSION(1, 37, 0)
#else
#define MAXIMAL_UV_VERSION UV_VERSION(1, 34, 99)
#define MINIMAL_UV_VERSION UV_VERSION(1, 34, 0)
#endif

isc__netmgr_t *isc__netmgr = NULL;
static void
shutdown_walk_cb(uv_handle_t *handle, void *arg) {
	if (handle->type == UV_UDP) {
		isc__nm_datagram_shutdown_walk(handle, arg);
	} else if (handle->type == UV_TCP) {
		isc__nm_stream_shutdown_walk(handle, arg);
	}
}

static void
networker_teardown(void *arg) {
	isc__networker_t *worker = arg;
	isc_loop_t *loop = worker->loop;

	worker->shuttingdown = true;

	isc__netmgr_log(
		ISC_LOG_DEBUG(1),
		"Shutting down network manager worker on loop %p(%" PRItid ")",
		loop, isc_tid());

	uv_walk(&loop->loop, shutdown_walk_cb, NULL);

	isc__networker_detach(&worker);
}

static void
netmgr_teardown(void *arg ISC_ATTR_UNUSED) {
	if (atomic_compare_exchange_strong_acq_rel(&isc__netmgr->shuttingdown,
						   &(bool){ false }, true))
	{
		isc__netmgr_log(ISC_LOG_DEBUG(1),
				"Shutting down network manager");
	}
}

void
isc_netmgr_create(isc_mem_t *mctx) {
	isc__netmgr_t *netmgr = NULL;
	in_port_t port_low, port_high;

#ifdef MAXIMAL_UV_VERSION
	if (uv_version() > MAXIMAL_UV_VERSION) {
		FATAL_ERROR("libuv version too new: running with libuv %s "
			    "when compiled with libuv %s will lead to "
			    "libuv failures",
			    uv_version_string(), UV_VERSION_STRING);
	}
#endif /* MAXIMAL_UV_VERSION */

	if (uv_version() < MINIMAL_UV_VERSION) {
		FATAL_ERROR("libuv version too old: running with libuv %s "
			    "when compiled with libuv %s will lead to "
			    "libuv failures",
			    uv_version_string(), UV_VERSION_STRING);
	}

	netmgr = isc_mem_get(mctx, sizeof(*netmgr));
	*netmgr = (isc__netmgr_t){
		.nloops = isc_loopmgr_nloops(),
	};

	isc_mem_attach(mctx, &netmgr->mctx);
	isc_refcount_init(&netmgr->references, 1);
	atomic_init(&netmgr->maxudp, 0);
	atomic_init(&netmgr->shuttingdown, false);
	atomic_init(&netmgr->recv_tcp_buffer_size, 0);
	atomic_init(&netmgr->send_tcp_buffer_size, 0);
	atomic_init(&netmgr->recv_udp_buffer_size, 0);
	atomic_init(&netmgr->send_udp_buffer_size, 0);
	atomic_init(&netmgr->port_low4, 0);
	atomic_init(&netmgr->port_high4, 65535);
	atomic_init(&netmgr->port_low6, 0);
	atomic_init(&netmgr->port_high6, 65535);

#if HAVE_SO_REUSEPORT_LB
	netmgr->load_balance_sockets = true;
#else
	netmgr->load_balance_sockets = false;
#endif

	/*
	 * Default TCP timeout values.
	 * May be updated by isc_nm_tcptimeouts().
	 */
	atomic_init(&netmgr->init, 30000);
	atomic_init(&netmgr->idle, 30000);
	atomic_init(&netmgr->keepalive, 30000);
	atomic_init(&netmgr->advertised, 30000);
	atomic_init(&netmgr->primaries, 30000);

	netmgr->workers = isc_mem_cget(mctx, netmgr->nloops,
				       sizeof(netmgr->workers[0]));

	isc_loopmgr_teardown(netmgr_teardown, netmgr);

	netmgr->magic = NM_MAGIC;

	for (size_t i = 0; i < netmgr->nloops; i++) {
		isc_loop_t *loop = isc_loop_get(i);
		isc__networker_t *worker = &netmgr->workers[i];

		*worker = (isc__networker_t){
			.recvbuf = isc_mem_get(loop->mctx,
					       ISC_NETMGR_RECVBUF_SIZE),
			.active_stream_sockets = ISC_LIST_INITIALIZER,
			.active_datagram_sockets = ISC_LIST_INITIALIZER,
		};

		isc__netmgr_ref(netmgr);

		isc_mem_attach(loop->mctx, &worker->mctx);

		isc_mempool_create(worker->mctx, sizeof(isc_nm_stream_socket_t),
				   "stream_socket_pool",
				   &worker->stream_socket_pool);
		isc_mempool_setfreemax(worker->stream_socket_pool,
				       ISC_NM_NMSOCKET_MAX);

		isc_mempool_create(worker->mctx, sizeof(isc__nm_stream_uvreq_t),
				   "stream_uvreq_pool",
				   &worker->stream_uvreq_pool);
		isc_mempool_setfreemax(worker->stream_uvreq_pool,
				       ISC_NM_UVREQS_MAX);
		isc_mempool_create(
			worker->mctx, sizeof(isc_nm_datagram_socket_t),
			"datagram_socket_pool", &worker->datagram_socket_pool);
		isc_mempool_setfreemax(worker->datagram_socket_pool,
				       ISC_NM_NMSOCKET_MAX);

		isc_mempool_create(
			worker->mctx, sizeof(isc__nm_datagram_uvreq_t),
			"datagram_uvreq_pool", &worker->datagram_uvreq_pool);
		isc_mempool_setfreemax(worker->datagram_uvreq_pool,
				       ISC_NM_UVREQS_MAX);

		isc_loop_attach(loop, &worker->loop);
		isc_loop_teardown(loop, networker_teardown, worker);
		isc_refcount_init(&worker->references, 1);
	}

	isc__netmgr = netmgr;

	/*
	 * Set the initial port range for IP_LOCAL_PORT_RANGE.
	 */
	isc_net_getportrange(AF_INET, &port_low, &port_high);
	isc_netmgr_portrange(AF_INET, port_low, port_high);

	isc_net_getportrange(AF_INET6, &port_low, &port_high);
	isc_netmgr_portrange(AF_INET6, port_low, port_high);
}

static void
netmgr_destroy(isc__netmgr_t *netmgr) {
	REQUIRE(VALID_NM(netmgr));

	isc_refcount_destroy(&netmgr->references);

	netmgr->magic = 0;

	if (netmgr->stats != NULL) {
		isc_stats_detach(&netmgr->stats);
	}

	isc_mem_cput(netmgr->mctx, netmgr->workers, netmgr->nloops,
		     sizeof(netmgr->workers[0]));
	isc_mem_putanddetach(&netmgr->mctx, netmgr, sizeof(*netmgr));
}

#if ISC_NETMGR_TRACE
ISC_REFCOUNT_TRACE_IMPL(isc__netmgr, netmgr_destroy)
#else
ISC_REFCOUNT_IMPL(isc__netmgr, netmgr_destroy);
#endif
void
isc_netmgr_destroy(void) {
	isc__netmgr_detach(&isc__netmgr);
}

void
isc_nm_maxudp(uint32_t maxudp) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->maxudp, maxudp);
}

void
isc_nm_setinitialtimeout(uint32_t timeout_ms) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->init, timeout_ms);
}

void
isc_nm_setprimariestimeout(uint32_t timeout_ms) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->primaries, timeout_ms);
}

void
isc_nm_setidletimeout(uint32_t timeout_ms) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->idle, timeout_ms);
}

void
isc_nm_setkeepalivetimeout(uint32_t timeout_ms) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->keepalive, timeout_ms);
}

void
isc_nm_setadvertisedtimeout(uint32_t timeout_ms) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->advertised, timeout_ms);
}

void
isc_nm_setnetbuffers(int32_t recv_tcp, int32_t send_tcp, int32_t recv_udp,
		     int32_t send_udp) {
	REQUIRE(VALID_NM(isc__netmgr));

	atomic_store_relaxed(&isc__netmgr->recv_tcp_buffer_size, recv_tcp);
	atomic_store_relaxed(&isc__netmgr->send_tcp_buffer_size, send_tcp);
	atomic_store_relaxed(&isc__netmgr->recv_udp_buffer_size, recv_udp);
	atomic_store_relaxed(&isc__netmgr->send_udp_buffer_size, send_udp);
}

bool
isc_nm_getloadbalancesockets(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return isc__netmgr->load_balance_sockets;
}

void
isc_nm_setloadbalancesockets(ISC_ATTR_UNUSED bool enabled) {
	REQUIRE(VALID_NM(isc__netmgr));

#if HAVE_SO_REUSEPORT_LB
	isc__netmgr->load_balance_sockets = enabled;
#endif
}

uint32_t
isc_nm_getinitialtimeout(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return atomic_load_relaxed(&isc__netmgr->init);
}

uint32_t
isc_nm_getprimariestimeout(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return atomic_load_relaxed(&isc__netmgr->primaries);
}

uint32_t
isc_nm_getidletimeout(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return atomic_load_relaxed(&isc__netmgr->idle);
}

uint32_t
isc_nm_getkeepalivetimeout(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return atomic_load_relaxed(&isc__netmgr->keepalive);
}

uint32_t
isc_nm_getadvertisedtimeout(void) {
	REQUIRE(VALID_NM(isc__netmgr));

	return atomic_load_relaxed(&isc__netmgr->advertised);
}

bool
isc__nm_closing(isc__networker_t *worker) {
	return worker->shuttingdown;
}

void
isc_nm_setstats(isc_stats_t *stats) {
	REQUIRE(VALID_NM(isc__netmgr));
	REQUIRE(isc__netmgr->stats == NULL);
	REQUIRE(isc_stats_ncounters(stats) == isc_sockstatscounter_max);

	isc_stats_attach(stats, &isc__netmgr->stats);
}

isc_result_t
isc_nm_checkaddr(const isc_sockaddr_t *addr, isc_socktype_t type) {
	int proto, pf, addrlen, fd, r;

	REQUIRE(addr != NULL);

	switch (type) {
	case isc_socktype_tcp:
		proto = SOCK_STREAM;
		break;
	case isc_socktype_udp:
		proto = SOCK_DGRAM;
		break;
	default:
		return ISC_R_NOTIMPLEMENTED;
	}

	pf = isc_sockaddr_pf(addr);
	if (pf == AF_INET) {
		addrlen = sizeof(struct sockaddr_in);
	} else {
		addrlen = sizeof(struct sockaddr_in6);
	}

	fd = socket(pf, proto, 0);
	if (fd < 0) {
		return isc_errno_toresult(errno);
	}

	r = bind(fd, (const struct sockaddr *)&addr->type.sa, addrlen);
	if (r < 0) {
		close(fd);
		return isc_errno_toresult(errno);
	}

	close(fd);
	return ISC_R_SUCCESS;
}

void
isc__nm_set_network_buffers(uv_handle_t *handle) {
	int32_t recv_buffer_size = 0;
	int32_t send_buffer_size = 0;

	switch (handle->type) {
	case UV_TCP:
		recv_buffer_size =
			atomic_load_relaxed(&isc__netmgr->recv_tcp_buffer_size);
		send_buffer_size =
			atomic_load_relaxed(&isc__netmgr->send_tcp_buffer_size);
		break;
	case UV_UDP:
		recv_buffer_size =
			atomic_load_relaxed(&isc__netmgr->recv_udp_buffer_size);
		send_buffer_size =
			atomic_load_relaxed(&isc__netmgr->send_udp_buffer_size);
		break;
	default:
		UNREACHABLE();
	}

	if (recv_buffer_size > 0) {
		int r = uv_recv_buffer_size(handle, &recv_buffer_size);
		UV_RUNTIME_CHECK(uv_recv_buffer_size, r);
	}

	if (send_buffer_size > 0) {
		int r = uv_send_buffer_size(handle, &send_buffer_size);
		UV_RUNTIME_CHECK(uv_send_buffer_size, r);
	}
}

bool
isc__nm_valid_proxy_addresses(const isc_sockaddr_t *src,
			      const isc_sockaddr_t *dst) {
	struct in_addr inv4 = { 0 };
	struct in6_addr inv6 = { 0 };
	isc_netaddr_t zerov4 = { 0 }, zerov6 = { 0 };
	isc_netaddr_t src_addr = { 0 }, dst_addr = { 0 };

	if (src == NULL || dst == NULL) {
		return false;
	}

	/*
	 * We should not allow using 0 in source addresses as well, but we
	 * have a precedent of a tool that issues port 0 in the source
	 * addresses (kdig).
	 */
	if (isc_sockaddr_getport(dst) == 0) {
		return false;
	}

	/*
	 * Anybody using zeroes in source or destination addresses is not
	 * a friend. Considering that most of the upper level code is
	 * written with consideration that bot source and destination
	 * addresses are returned by the OS and should be valid, we should
	 * discard so suspicious addresses. Also, keep in mind that both
	 * "0.0.0.0" and "::" match all interfaces when using as listener
	 * addresses.
	 */
	isc_netaddr_fromin(&zerov4, &inv4);
	isc_netaddr_fromin6(&zerov6, &inv6);

	isc_netaddr_fromsockaddr(&src_addr, src);
	isc_netaddr_fromsockaddr(&dst_addr, dst);

	INSIST(isc_sockaddr_pf(src) == isc_sockaddr_pf(dst));

	switch (isc_sockaddr_pf(src)) {
	case AF_INET:
		if (isc_netaddr_equal(&src_addr, &zerov4)) {
			return false;
		}

		if (isc_netaddr_equal(&dst_addr, &zerov4)) {
			return false;
		}
		break;
	case AF_INET6:
		if (isc_netaddr_equal(&src_addr, &zerov6)) {
			return false;
		}

		if (isc_netaddr_equal(&dst_addr, &zerov6)) {
			return false;
		}
		break;
	default:
		UNREACHABLE();
	}

	return true;
}

static void
isc__networker_destroy(isc__networker_t *worker) {
	isc__netmgr_log(ISC_LOG_DEBUG(1),
			"Destroying network manager worker on loop %p(%" PRItid
			")",
			worker->loop, isc_tid());

	isc_loop_detach(&worker->loop);

	isc_mempool_destroy(&worker->stream_uvreq_pool);
	isc_mempool_destroy(&worker->datagram_uvreq_pool);
	isc_mempool_destroy(&worker->stream_socket_pool);
	isc_mempool_destroy(&worker->datagram_socket_pool);

	isc_mem_putanddetach(&worker->mctx, worker->recvbuf,
			     ISC_NETMGR_RECVBUF_SIZE);

	isc__netmgr_unref(isc__netmgr);
}

ISC_REFCOUNT_IMPL(isc__networker, isc__networker_destroy);
void
isc__netmgr_log(int level, const char *fmt, ...) {
	char msgbuf[2048];
	va_list ap;

	if (!isc_log_wouldlog(level)) {
		return;
	}

	va_start(ap, fmt);
	vsnprintf(msgbuf, sizeof(msgbuf), fmt, ap);
	va_end(ap);

	isc_log_write(ISC_LOGCATEGORY_GENERAL, ISC_LOGMODULE_NETMGR, level,
		      "netmgr %p: %s", isc__netmgr, msgbuf);
}

void
isc_nm_proxyheader_info_init(isc_nm_proxyheader_info_t *restrict info,
			     isc_sockaddr_t *restrict src_addr,
			     isc_sockaddr_t *restrict dst_addr,
			     isc_region_t *restrict tlv_data) {
	REQUIRE(info != NULL);
	REQUIRE(src_addr != NULL);
	REQUIRE(dst_addr != NULL);
	REQUIRE(tlv_data == NULL ||
		(tlv_data->length > 0 && tlv_data->base != NULL));

	*info = (isc_nm_proxyheader_info_t){ .proxy_info.src_addr = *src_addr,
					     .proxy_info.dst_addr = *dst_addr };
	if (tlv_data != NULL) {
		info->proxy_info.tlv_data = *tlv_data;
	}
}

void
isc_nm_proxyheader_info_init_complete(isc_nm_proxyheader_info_t *restrict info,
				      isc_region_t *restrict header_data) {
	REQUIRE(info != NULL);
	REQUIRE(header_data != NULL);
	REQUIRE(header_data->base != NULL &&
		header_data->length >= ISC_PROXY2_HEADER_SIZE);

	*info = (isc_nm_proxyheader_info_t){ .complete = true,
					     .complete_header = *header_data };
}

isc__networker_t *
isc__networker_current(void) {
	REQUIRE(VALID_NM(isc__netmgr));
	return &isc__netmgr->workers[isc_tid()];
}

isc__networker_t *
isc__networker_get(uint32_t tid) {
	REQUIRE(VALID_NM(isc__netmgr));
	return &isc__netmgr->workers[tid];
}

void
isc_netmgr_portrange(sa_family_t af, in_port_t low, in_port_t high) {
	REQUIRE(VALID_NM(isc__netmgr));
	switch (af) {
	case AF_INET:
		atomic_store_relaxed(&isc__netmgr->port_low4, low);
		atomic_store_relaxed(&isc__netmgr->port_high4, high);
		break;
	case AF_INET6:
		atomic_store_relaxed(&isc__netmgr->port_low6, low);
		atomic_store_relaxed(&isc__netmgr->port_high6, high);
		break;
	default:
		INSIST(0);
	}
}

#if ISC_NETMGR_TRACE
void
isc__nm_dump_active_manager(void) {
	for (size_t i = 0; i < isc__netmgr->nloops; i++) {
		isc__networker_t *worker = isc__networker_get(i);

		if (!ISC_LIST_EMPTY(worker->active_stream_sockets) ||
		    !ISC_LIST_EMPTY(worker->active_datagram_sockets))
		{
			fprintf(stderr, "Worker #%zu (%p)\n", i, worker);
			isc__nm_stream_dump_active(worker);
			isc__nm_datagram_dump_active(worker);
		}
	}
}
#endif
