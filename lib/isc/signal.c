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

#include <stdlib.h>

#include <isc/mem.h>
#include <isc/signal.h>
#include <isc/thread.h>
#include <isc/urcu.h>
#include <isc/uv.h>

static struct {
	isc_mem_t *mctx;
	uv_loop_t loop;
	uv_async_t shutdown;
	uv_sem_t ready;
	isc_thread_t thread;
	const isc_signal_callback_t *callbacks;
	uv_signal_t *watchers;
	size_t count;
} signals;

static void
signal_received(uv_signal_t *handle ISC_ATTR_UNUSED, int signum) {
	const isc_signal_callback_t *callback = &signals.callbacks[signum];

	callback->cb(callback->arg, signum);
}

static void
signal_shutdown(uv_async_t *handle) {
	for (size_t i = 0; i < signals.count; i++) {
		if (signals.callbacks[i].cb != NULL) {
			uv_close((uv_handle_t *)&signals.watchers[i], NULL);
		}
	}
	uv_close((uv_handle_t *)handle, NULL);
}

static void *
signal_run(void *arg ISC_ATTR_UNUSED) {
	int r = uv_loop_init(&signals.loop);
	UV_RUNTIME_CHECK(uv_loop_init, r);
	r = uv_async_init(&signals.loop, &signals.shutdown, signal_shutdown);
	UV_RUNTIME_CHECK(uv_async_init, r);

	for (size_t i = 0; i < signals.count; i++) {
		if (signals.callbacks[i].cb == NULL) {
			continue;
		}
		r = uv_signal_init(&signals.loop, &signals.watchers[i]);
		UV_RUNTIME_CHECK(uv_signal_init, r);
		r = uv_signal_start(&signals.watchers[i], signal_received,
				    (int)i);
		UV_RUNTIME_CHECK(uv_signal_start, r);
	}
	uv_sem_post(&signals.ready);

	rcu_thread_offline();
	r = uv_run(&signals.loop, UV_RUN_DEFAULT);
	UV_RUNTIME_CHECK(uv_run, r);
	rcu_thread_online();

	r = uv_loop_close(&signals.loop);
	UV_RUNTIME_CHECK(uv_loop_close, r);
	isc_mem_cput(signals.mctx, signals.watchers, signals.count,
		     sizeof(*signals.watchers));
	signals.watchers = NULL;
	return NULL;
}

void
isc_signal_start(isc_mem_t *mctx, const isc_signal_callback_t *callbacks,
		 size_t count) {
	REQUIRE(signals.mctx == NULL);
	REQUIRE(callbacks != NULL);
	REQUIRE(count > 0);

	isc_mem_attach(mctx, &signals.mctx);
	signals.callbacks = callbacks;
	signals.count = count;
	signals.watchers = isc_mem_cget(mctx, count, sizeof(*signals.watchers));
	int r = uv_sem_init(&signals.ready, 0);
	UV_RUNTIME_CHECK(uv_sem_init, r);
	isc_thread_create(signal_run, NULL, &signals.thread);
	isc_thread_setname(signals.thread, "isc-signal");
	uv_sem_wait(&signals.ready);
	uv_sem_destroy(&signals.ready);
}

void
isc_signal_stop(void) {
	REQUIRE(signals.mctx != NULL);
	int r = uv_async_send(&signals.shutdown);
	UV_RUNTIME_CHECK(uv_async_send, r);
	isc_thread_join(signals.thread, NULL);
	signals.callbacks = NULL;
	signals.count = 0;
	isc_mem_detach(&signals.mctx);
}

bool
isc_signal_active(void) {
	return signals.mctx != NULL;
}
