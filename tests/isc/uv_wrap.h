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

#pragma once

#if HAVE_CMOCKA
#include <errno.h>
#include <inttypes.h>
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <isc/atomic.h>
#include <isc/util.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/uv.h>

/* uv_udp_t */

int
__wrap_uv_udp_open(uv_udp_t *handle, uv_os_sock_t sock);
int
__wrap_uv_udp_bind(uv_udp_t *handle, const struct sockaddr *addr,
		   unsigned int flags);
int
__wrap_uv_udp_connect(uv_udp_t *handle, const struct sockaddr *addr);
int
__wrap_uv_udp_getpeername(const uv_udp_t *handle, struct sockaddr *name,
			  int *namelen);
int
__wrap_uv_udp_getsockname(const uv_udp_t *handle, struct sockaddr *name,
			  int *namelen);
int
__wrap_uv_udp_try_send(uv_udp_t *handle, const uv_buf_t bufs[],
		       unsigned int nbufs, const struct sockaddr *addr);
#ifdef HAVE_UV_UDP_TRY_SEND2
int
__wrap_uv_udp_try_send2(uv_udp_t *handle, unsigned int count, uv_buf_t *bufs[],
			unsigned int nbufs[], struct sockaddr *addrs[],
			unsigned int flags);
#endif
#ifdef HAVE_SENDMMSG
int
__wrap_sendmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen,
		int flags);
#endif
int
__wrap_uv_udp_recv_start(uv_udp_t *handle, uv_alloc_cb alloc_cb,
			 uv_udp_recv_cb recv_cb);
int
__wrap_uv_udp_recv_stop(uv_udp_t *handle);

/* uv_tcp_t */
int
__wrap_uv_tcp_open(uv_tcp_t *handle, uv_os_sock_t sock);
int
__wrap_uv_tcp_bind(uv_tcp_t *handle, const struct sockaddr *addr,
		   unsigned int flags);
int
__wrap_uv_tcp_getsockname(const uv_tcp_t *handle, struct sockaddr *name,
			  int *namelen);
int
__wrap_uv_tcp_getpeername(const uv_tcp_t *handle, struct sockaddr *name,
			  int *namelen);
int
__wrap_uv_tcp_connect(uv_connect_t *req, uv_tcp_t *handle,
		      const struct sockaddr *addr, uv_connect_cb cb);

/* uv_stream_t */
int
__wrap_uv_listen(uv_stream_t *stream, int backlog, uv_connection_cb cb);
int
__wrap_uv_accept(uv_stream_t *server, uv_stream_t *client);

/* uv_handle_t */
int
__wrap_uv_send_buffer_size(uv_handle_t *handle, int *value);
int
__wrap_uv_recv_buffer_size(uv_handle_t *handle, int *value);
int
__wrap_uv_fileno(const uv_handle_t *handle, uv_os_fd_t *fd);

/* uv_timer_t */
/* FIXME */
/*
 * uv_timer_init
 * uv_timer_start
 */

static atomic_int __state_uv_udp_open = 0;

int
__wrap_uv_udp_open(uv_udp_t *handle, uv_os_sock_t sock) {
	if (atomic_load(&__state_uv_udp_open) == 0) {
		return uv_udp_open(handle, sock);
	}
	return atomic_load(&__state_uv_udp_open);
}

static atomic_int __state_uv_udp_bind = 0;

int
__wrap_uv_udp_bind(uv_udp_t *handle, const struct sockaddr *addr,
		   unsigned int flags) {
	if (atomic_load(&__state_uv_udp_bind) == 0) {
		return uv_udp_bind(handle, addr, flags);
	}
	return atomic_load(&__state_uv_udp_bind);
}

static atomic_int __state_uv_udp_connect ISC_ATTR_UNUSED = 0;

int
__wrap_uv_udp_connect(uv_udp_t *handle, const struct sockaddr *addr) {
	if (atomic_load(&__state_uv_udp_connect) == 0) {
		return uv_udp_connect(handle, addr);
	}
	return atomic_load(&__state_uv_udp_connect);
}

static atomic_int __state_uv_udp_getpeername ISC_ATTR_UNUSED = 0;

int
__wrap_uv_udp_getpeername(const uv_udp_t *handle, struct sockaddr *name,
			  int *namelen) {
	if (atomic_load(&__state_uv_udp_getpeername) == 0) {
		return uv_udp_getpeername(handle, name, namelen);
	}
	return atomic_load(&__state_uv_udp_getpeername);
}

static atomic_int __state_uv_udp_getsockname = 0;
int
__wrap_uv_udp_getsockname(const uv_udp_t *handle, struct sockaddr *name,
			  int *namelen) {
	if (atomic_load(&__state_uv_udp_getsockname) == 0) {
		return uv_udp_getsockname(handle, name, namelen);
	}
	return atomic_load(&__state_uv_udp_getsockname);
}

/*
 * A scripted value is used for one call only and returned without calling
 * libuv; the calls are counted for the batching tests.
 */
static atomic_int __state_uv_udp_try_send = 0;
static atomic_int __calls_uv_udp_try_send = 0;
int
__wrap_uv_udp_try_send(uv_udp_t *handle, const uv_buf_t bufs[],
		       unsigned int nbufs, const struct sockaddr *addr) {
	int state = atomic_exchange(&__state_uv_udp_try_send, 0);

	atomic_fetch_add(&__calls_uv_udp_try_send, 1);
	if (state == 0) {
		return uv_udp_try_send(handle, bufs, nbufs, addr);
	}
	return state;
}

#ifdef HAVE_UV_UDP_TRY_SEND2
/*
 * A scripted value is used for one call only and returned without calling
 * libuv: a positive one as the number of datagrams sent, a negative one
 * as the libuv error.  The calls, the last 'count' and the last result
 * are recorded for the batching tests.
 */
static atomic_int __state_uv_udp_try_send2 = 0;
static atomic_int __calls_uv_udp_try_send2 = 0;
static atomic_int __count_uv_udp_try_send2 = 0;
static atomic_int __result_uv_udp_try_send2 = 0;
int
__wrap_uv_udp_try_send2(uv_udp_t *handle, unsigned int count, uv_buf_t *bufs[],
			unsigned int nbufs[], struct sockaddr *addrs[],
			unsigned int flags) {
	int state = atomic_exchange(&__state_uv_udp_try_send2, 0);
	int r = state;

	atomic_fetch_add(&__calls_uv_udp_try_send2, 1);
	atomic_store(&__count_uv_udp_try_send2, count);
	if (state == 0) {
		r = uv_udp_try_send2(handle, count, bufs, nbufs, addrs, flags);
	}
	atomic_store(&__result_uv_udp_try_send2, r);
	return r;
}
#define RESET_RETURN_uv_udp_try_send2                        \
	{                                                    \
		atomic_store(&__state_uv_udp_try_send2, 0);  \
		atomic_store(&__calls_uv_udp_try_send2, 0);  \
		atomic_store(&__count_uv_udp_try_send2, 0);  \
		atomic_store(&__result_uv_udp_try_send2, 0); \
	}
#else
#define RESET_RETURN_uv_udp_try_send2
#endif /* HAVE_UV_UDP_TRY_SEND2 */

#ifdef HAVE_SENDMMSG
/*
 * A scripted value is used for one call only: a positive one is returned
 * as the number of datagrams sent without calling sendmmsg(), a negative
 * one is the errno to fail with.  The calls, the last 'vlen' and the
 * last result are recorded for the batching tests.
 */
static atomic_int __state_sendmmsg = 0;
static atomic_int __calls_sendmmsg = 0;
static atomic_int __count_sendmmsg = 0;
static atomic_int __result_sendmmsg = 0;
int
__wrap_sendmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen,
		int flags) {
	int state = atomic_exchange(&__state_sendmmsg, 0);
	int r = state;

	atomic_fetch_add(&__calls_sendmmsg, 1);
	atomic_store(&__count_sendmmsg, vlen);
	if (state == 0) {
		r = sendmmsg(sockfd, msgvec, vlen, flags);
	} else if (state < 0) {
		errno = -state;
		r = -1;
	}
	atomic_store(&__result_sendmmsg, r);
	return r;
}
#define RESET_RETURN_sendmmsg                        \
	{                                            \
		atomic_store(&__state_sendmmsg, 0);  \
		atomic_store(&__calls_sendmmsg, 0);  \
		atomic_store(&__count_sendmmsg, 0);  \
		atomic_store(&__result_sendmmsg, 0); \
	}
#else
#define RESET_RETURN_sendmmsg
#endif /* HAVE_SENDMMSG */

static atomic_int __state_uv_udp_recv_start = 0;
int
__wrap_uv_udp_recv_start(uv_udp_t *handle, uv_alloc_cb alloc_cb,
			 uv_udp_recv_cb recv_cb) {
	if (atomic_load(&__state_uv_udp_recv_start) == 0) {
		return uv_udp_recv_start(handle, alloc_cb, recv_cb);
	}
	return atomic_load(&__state_uv_udp_recv_start);
}

static atomic_int __state_uv_udp_recv_stop = 0;
int
__wrap_uv_udp_recv_stop(uv_udp_t *handle) {
	if (atomic_load(&__state_uv_udp_recv_stop) == 0) {
		return uv_udp_recv_stop(handle);
	}
	return atomic_load(&__state_uv_udp_recv_stop);
}

static atomic_int __state_uv_tcp_open = 0;
int
__wrap_uv_tcp_open(uv_tcp_t *handle, uv_os_sock_t sock) {
	if (atomic_load(&__state_uv_tcp_open) == 0) {
		return uv_tcp_open(handle, sock);
	}
	return atomic_load(&__state_uv_tcp_open);
}

static atomic_int __state_uv_tcp_bind = 0;
int
__wrap_uv_tcp_bind(uv_tcp_t *handle, const struct sockaddr *addr,
		   unsigned int flags) {
	if (atomic_load(&__state_uv_tcp_bind) == 0) {
		return uv_tcp_bind(handle, addr, flags);
	}
	return atomic_load(&__state_uv_tcp_bind);
}

static atomic_int __state_uv_tcp_getsockname = 0;
int
__wrap_uv_tcp_getsockname(const uv_tcp_t *handle, struct sockaddr *name,
			  int *namelen) {
	if (atomic_load(&__state_uv_tcp_getsockname) == 0) {
		return uv_tcp_getsockname(handle, name, namelen);
	}
	return atomic_load(&__state_uv_tcp_getsockname);
}

static atomic_int __state_uv_tcp_getpeername = 0;
int
__wrap_uv_tcp_getpeername(const uv_tcp_t *handle, struct sockaddr *name,
			  int *namelen) {
	if (atomic_load(&__state_uv_tcp_getpeername) == 0) {
		return uv_tcp_getpeername(handle, name, namelen);
	}
	return atomic_load(&__state_uv_tcp_getpeername);
}

static atomic_int __state_uv_tcp_connect = 0;
int
__wrap_uv_tcp_connect(uv_connect_t *req, uv_tcp_t *handle,
		      const struct sockaddr *addr, uv_connect_cb cb) {
	if (atomic_load(&__state_uv_tcp_connect) == 0) {
		return uv_tcp_connect(req, handle, addr, cb);
	}
	return atomic_load(&__state_uv_tcp_connect);
}

static atomic_int __state_uv_listen = 0;
int
__wrap_uv_listen(uv_stream_t *stream, int backlog, uv_connection_cb cb) {
	if (atomic_load(&__state_uv_listen) == 0) {
		return uv_listen(stream, backlog, cb);
	}
	return atomic_load(&__state_uv_listen);
}

static atomic_int __state_uv_accept = 0;
int
__wrap_uv_accept(uv_stream_t *server, uv_stream_t *client) {
	if (atomic_load(&__state_uv_accept) == 0) {
		return uv_accept(server, client);
	}
	return atomic_load(&__state_uv_accept);
}

static atomic_int __state_uv_send_buffer_size = 0;
int
__wrap_uv_send_buffer_size(uv_handle_t *handle, int *value) {
	if (atomic_load(&__state_uv_send_buffer_size) == 0) {
		return uv_send_buffer_size(handle, value);
	}
	return atomic_load(&__state_uv_send_buffer_size);
}

static atomic_int __state_uv_recv_buffer_size = 0;
int
__wrap_uv_recv_buffer_size(uv_handle_t *handle, int *value) {
	if (atomic_load(&__state_uv_recv_buffer_size) == 0) {
		return uv_recv_buffer_size(handle, value);
	}
	return atomic_load(&__state_uv_recv_buffer_size);
}

static atomic_int __state_uv_fileno = 0;
int
__wrap_uv_fileno(const uv_handle_t *handle, uv_os_fd_t *fd) {
	if (atomic_load(&__state_uv_fileno) == 0) {
		return uv_fileno(handle, fd);
	}
	return atomic_load(&__state_uv_fileno);
}

#define uv_udp_open(...)	__wrap_uv_udp_open(__VA_ARGS__)
#define uv_udp_bind(...)	__wrap_uv_udp_bind(__VA_ARGS__)
#define uv_udp_connect(...)	__wrap_uv_udp_connect(__VA_ARGS__)
#define uv_udp_getpeername(...) __wrap_uv_udp_getpeername(__VA_ARGS__)
#define uv_udp_getsockname(...) __wrap_uv_udp_getsockname(__VA_ARGS__)
#define uv_udp_try_send(...)	__wrap_uv_udp_try_send(__VA_ARGS__)
#ifdef HAVE_UV_UDP_TRY_SEND2
#define uv_udp_try_send2(...) __wrap_uv_udp_try_send2(__VA_ARGS__)
#endif
#ifdef HAVE_SENDMMSG
#define sendmmsg(...) __wrap_sendmmsg(__VA_ARGS__)
#endif
#define uv_udp_recv_start(...) __wrap_uv_udp_recv_start(__VA_ARGS__)
#define uv_udp_recv_stop(...)  __wrap_uv_udp_recv_stop(__VA_ARGS__)

#define uv_tcp_open(...)	__wrap_uv_tcp_open(__VA_ARGS__)
#define uv_tcp_bind(...)	__wrap_uv_tcp_bind(__VA_ARGS__)
#define uv_tcp_getsockname(...) __wrap_uv_tcp_getsockname(__VA_ARGS__)
#define uv_tcp_getpeername(...) __wrap_uv_tcp_getpeername(__VA_ARGS__)
#define uv_tcp_connect(...)	__wrap_uv_tcp_connect(__VA_ARGS__)

#define uv_listen(...) __wrap_uv_listen(__VA_ARGS__)
#define uv_accept(...) __wrap_uv_accept(__VA_ARGS__)

#define uv_send_buffer_size(...) __wrap_uv_send_buffer_size(__VA_ARGS__)
#define uv_recv_buffer_size(...) __wrap_uv_recv_buffer_size(__VA_ARGS__)
#define uv_fileno(...)		 __wrap_uv_fileno(__VA_ARGS__)

#define RESET_RETURN                                           \
	{                                                      \
		atomic_store(&__state_uv_udp_open, 0);         \
		atomic_store(&__state_uv_udp_bind, 0);         \
		atomic_store(&__state_uv_udp_connect, 0);      \
		atomic_store(&__state_uv_udp_getpeername, 0);  \
		atomic_store(&__state_uv_udp_getsockname, 0);  \
		atomic_store(&__state_uv_udp_try_send, 0);     \
		atomic_store(&__calls_uv_udp_try_send, 0);     \
		RESET_RETURN_uv_udp_try_send2;                 \
		RESET_RETURN_sendmmsg;                         \
		atomic_store(&__state_uv_udp_recv_start, 0);   \
		atomic_store(&__state_uv_udp_recv_stop, 0);    \
		atomic_store(&__state_uv_tcp_open, 0);         \
		atomic_store(&__state_uv_tcp_bind, 0);         \
		atomic_store(&__state_uv_tcp_getpeername, 0);  \
		atomic_store(&__state_uv_tcp_getsockname, 0);  \
		atomic_store(&__state_uv_tcp_connect, 0);      \
		atomic_store(&__state_uv_listen, 0);           \
		atomic_store(&__state_uv_accept, 0);           \
		atomic_store(&__state_uv_send_buffer_size, 0); \
		atomic_store(&__state_uv_recv_buffer_size, 0); \
		atomic_store(&__state_uv_fileno, 0);           \
	}

#define WILL_RETURN(func, value) atomic_store(&__state_##func, value)

#endif /* HAVE_CMOCKA */
