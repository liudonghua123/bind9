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
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "isc/attributes.h"

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/atomic.h>
#include <isc/lib.h>
#include <isc/loop.h>
#include <isc/os.h>
#include <isc/result.h>
#include <isc/util.h>

/*
 * Prevent the odr-violation by renaming isc__loopmgr when including loop.c for
 * the second time.
 */
#define isc__loopmgr isc___loopmgr
#include "loop.c"

#include <tests/isc.h>

static atomic_uint scheduled = 0;

static void
count(void *arg ISC_ATTR_UNUSED) {
	atomic_fetch_add(&scheduled, 1);
}

static void
shutdown_loopmgr(void *arg ISC_ATTR_UNUSED) {
	while (atomic_load(&scheduled) != isc_loopmgr_nloops()) {
		isc_thread_yield();
	}

	isc_loopmgr_shutdown();
}

ISC_RUN_TEST_IMPL(isc_loopmgr) {
	atomic_store(&scheduled, 0);

	isc_loopmgr_setup(count, NULL);
	isc_loop_setup(isc_loop_main(), shutdown_loopmgr, NULL);

	isc_loopmgr_run(NULL, 0);

	assert_int_equal(atomic_load(&scheduled), isc_loopmgr_nloops());
}

static void
runjob(void *arg ISC_ATTR_UNUSED) {
	isc_async_current(count, NULL);
	if (isc_tid() == 0) {
		isc_async_current(shutdown_loopmgr, NULL);
	}
}

ISC_RUN_TEST_IMPL(isc_loopmgr_runjob) {
	atomic_store(&scheduled, 0);

	isc_loopmgr_setup(runjob, NULL);
	isc_loopmgr_run(NULL, 0);
	assert_int_equal(atomic_load(&scheduled), isc_loopmgr_nloops());
}

static void
pause_loopmgr(void *arg ISC_ATTR_UNUSED) {
	isc_loopmgr_pause();

	assert_true(isc_loopmgr_paused());

	for (size_t i = 0; i < isc_loopmgr_nloops(); i++) {
		isc_loop_t *loop = isc_loop_get(i);

		assert_true(loop->paused);
	}

	atomic_init(&scheduled, isc_loopmgr_nloops());

	isc_loopmgr_resume();
}

ISC_RUN_TEST_IMPL(isc_loopmgr_pause) {
	isc_loop_setup(isc_loop_main(), pause_loopmgr, NULL);
	isc_loop_setup(isc_loop_main(), shutdown_loopmgr, NULL);
	isc_loopmgr_run(NULL, 0);
}

static void
send_signal(int signum) {
	assert_int_equal(kill(getpid(), signum), 0);

	/* The signal must be handled while the main loop is still busy. */
	uint64_t deadline = uv_hrtime() + 5 * NS_PER_SEC;
	while (!isc_loopmgr_shuttingdown() && uv_hrtime() < deadline) {
		isc_thread_yield();
	}
	assert_true(isc_loopmgr_shuttingdown());
}

static void
send_sigint(void *arg ISC_ATTR_UNUSED) {
	send_signal(SIGINT);
}

ISC_RUN_TEST_IMPL(isc_loopmgr_sigint) {
	isc_loop_setup(isc_loop_main(), send_sigint, NULL);
	isc_loopmgr_run(NULL, 0);
}

static void
send_sigterm(void *arg ISC_ATTR_UNUSED) {
	send_signal(SIGTERM);
}

ISC_RUN_TEST_IMPL(isc_loopmgr_sigterm) {
	isc_loop_setup(isc_loop_main(), send_sigterm, NULL);
	isc_loopmgr_run(NULL, 0);
}

static void
request_shutdown(void *arg ISC_ATTR_UNUSED, int signum ISC_ATTR_UNUSED) {
	isc_loopmgr_shutdown();
}

ISC_RUN_TEST_IMPL(signal_without_loopmgr) {
	const isc_signal_callback_t callbacks[] = {
		[SIGTERM] = { .cb = request_shutdown },
	};

	assert_null(isc__loopmgr);
	assert_false(isc_loopmgr_shuttingdown());
	isc_signal_start(isc_g_mctx, callbacks, ARRAY_SIZE(callbacks));
	send_signal(SIGTERM);
	isc_signal_stop();
	assert_null(isc__loopmgr);
}

static atomic_uint received;
static atomic_bool off_loop;

static void
signal_received(void *arg ISC_ATTR_UNUSED, int signum) {
	atomic_store(&off_loop, isc_loop() == NULL && signum == SIGUSR1);
	isc_async_run(isc_loop_main(), count, NULL);
	atomic_fetch_add(&received, 1);
}

static void
exercise_watcher(void *arg ISC_ATTR_UNUSED) {
	/* Signals must also work while the application loops are paused. */
	isc_loopmgr_pause();

	for (unsigned int i = 1; i <= 2; i++) {
		assert_int_equal(kill(getpid(), SIGUSR1), 0);
		uint64_t deadline = uv_hrtime() + 5 * NS_PER_SEC;
		while (atomic_load(&received) != i && uv_hrtime() < deadline) {
			isc_thread_yield();
		}
		assert_int_equal(atomic_load(&received), i);
		assert_true(atomic_load(&off_loop));
	}
	assert_int_equal(atomic_load(&scheduled), 0);
	isc_loopmgr_resume();
	isc_loopmgr_shutdown();
}

ISC_RUN_TEST_IMPL(isc_loopmgr_signal_thread) {
	atomic_store(&scheduled, 0);
	atomic_store(&received, 0);
	atomic_store(&off_loop, false);
	const isc_signal_callback_t callbacks[] = {
		[SIGUSR1] = { .cb = signal_received },
	};
	isc_loop_setup(isc_loop_main(), exercise_watcher, NULL);
	isc_loopmgr_run(callbacks, ARRAY_SIZE(callbacks));
	assert_int_equal(atomic_load(&scheduled), 2);
}

static void
stop_loopmgr(void *arg ISC_ATTR_UNUSED) {
	isc_loopmgr_stop();
}

ISC_RUN_TEST_IMPL(external_signals) {
	const isc_signal_callback_t callbacks[] = {
		[SIGTERM] = { .cb = request_shutdown },
	};

	isc_signal_start(isc_g_mctx, callbacks, ARRAY_SIZE(callbacks));
	isc_loop_setup(isc_loop_main(), stop_loopmgr, NULL);
	isc_loopmgr_run(NULL, 0);

	/* Normal loop completion must neither cancel work nor stop signals. */
	assert_false(isc_loopmgr_shuttingdown());
	assert_true(isc_signal_active());
	send_signal(SIGTERM);
	isc_signal_stop();
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(signal_without_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr, setup_loopmgr, teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr_pause, setup_loopmgr, teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr_runjob, setup_loopmgr, teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr_sigint, setup_loopmgr, teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr_sigterm, setup_loopmgr, teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(isc_loopmgr_signal_thread, setup_loopmgr,
		      teardown_loopmgr)
ISC_TEST_ENTRY_CUSTOM(external_signals, setup_loopmgr, teardown_loopmgr)
ISC_TEST_LIST_END

ISC_TEST_MAIN
