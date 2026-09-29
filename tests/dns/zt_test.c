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
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/async.h>
#include <isc/atomic.h>
#include <isc/buffer.h>
#include <isc/file.h>
#include <isc/lib.h>
#include <isc/loop.h>
#include <isc/timer.h>
#include <isc/urcu.h>
#include <isc/util.h>

#include <dns/db.h>
#include <dns/lib.h>
#include <dns/name.h>
#include <dns/view.h>
#include <dns/zone.h>
#include <dns/zoneproperties.h>
#include <dns/zt.h>

#include <tests/dns.h>

static dns_db_t *db = NULL;
static FILE *zonefile, *origfile;
static dns_view_t *view = NULL;

static int
teardown_test(void **state) {
	teardown_managers(state);
	dns_test_destroyzonemgr();
	return 0;
}

static isc_result_t
count_zone(dns_zone_t *zone, void *uap) {
	int *nzones = (int *)uap;

	UNUSED(zone);

	*nzones += 1;
	return ISC_R_SUCCESS;
}

/* apply a function to a zone table */
ISC_LOOP_TEST_IMPL(apply) {
	isc_result_t result;
	dns_zone_t *zone = NULL;
	dns_zt_t *zt = NULL;
	int nzones = 0;

	result = dns_test_makezone("foo", &zone, NULL, true);
	assert_int_equal(result, ISC_R_SUCCESS);

	view = dns_zone_getview(zone);
	rcu_read_lock();
	zt = rcu_dereference(view->zonetable);
	rcu_read_unlock();

	assert_non_null(zt);

	assert_int_equal(nzones, 0);
	result = dns_view_apply(view, false, NULL, count_zone, &nzones);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(nzones, 1);

	/* The view was left attached in dns_test_makezone() */
	dns_view_detach(&view);
	dns_zone_detach(&zone);
	isc_loopmgr_shutdown();
}

static void
load_done_last(void *uap, isc_result_t loadresult ISC_ATTR_UNUSED) {
	dns_zone_t *zone = uap;
	isc_result_t result;

	/* The zone should now be loaded; test it */
	result = dns_zone_getdb(zone, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_non_null(db);
	if (db != NULL) {
		dns_db_detach(&db);
	}

	dns_test_closezonemgr();

	dns_zone_detach(&zone);
	dns_view_detach(&view);

	isc_loopmgr_shutdown();
}

static isc_result_t reload_result = ISC_R_FAILURE;
static bool reload_pending = false;

static void
wait_reload(void *uap) {
	dns_zone_t *zone = uap;

	if (dns__zone_loadpending(zone)) {
		usleep(1000);
		isc_async_run(isc_loop(), wait_reload, zone);
		return;
	}

	dns_zone_asyncload(zone, DNS_ZONELOAD_NEWONLY, load_done_last, zone);
}

static void
load_done_reload(void *uap, isc_result_t loadresult) {
	dns_zone_t *zone = uap;

	/*
	 * Recorded here and checked once the loop has finished (see
	 * teardown_asyncload_zone), as a failed assertion in a loop
	 * callback would leave the loop running.
	 */
	reload_result = loadresult;
	reload_pending = dns__zone_loadpending(zone);

	wait_reload(zone);
}

static void
load_done_new_only(void *uap, isc_result_t loadresult ISC_ATTR_UNUSED) {
	dns_zone_t *zone = uap;
	isc_result_t result;

	/* The zone should now be loaded; test it */
	result = dns_zone_getdb(zone, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_detach(&db);

	/* Reload the changed zone file for real */
	dns_zone_asyncload(zone, 0, load_done_reload, zone);
}

static void
load_done_first(void *uap, isc_result_t loadresult) {
	dns_zone_t *zone = uap;
	isc_result_t result;

	assert_int_equal(loadresult, ISC_R_SUCCESS);

	/* The zone should now be loaded; test it */
	result = dns_zone_getdb(zone, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_detach(&db);

	/*
	 * Add something to zone file, reload zone with newonly - it should
	 * not be reloaded.
	 */
	fprintf(zonefile, "\nb in a 1.2.3.4\n");
	fflush(zonefile);
	fclose(zonefile);

	/*
	 * The zone is only reloaded if the file is newer than the
	 * zone's load time, which is the file's modification time at
	 * the first load.  Both writes happen within a few
	 * milliseconds, so on a kernel with coarse-grained file
	 * timestamps they may share the same mtime; push the mtime
	 * past the load time explicitly to keep the reload below
	 * deterministic.
	 */
	isc_time_t loadtime;
	isc_time_t filetime;
	isc_interval_t second;
	dns_zone_getloadtime(zone, &loadtime);
	isc_interval_set(&second, 1, 0);
	isc_time_add(&loadtime, &second, &filetime);
	result = isc_file_settime("./zone.data", &filetime);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_zone_asyncload(zone, DNS_ZONELOAD_NEWONLY, load_done_new_only,
			   zone);
}

static int
teardown_asyncload_zone(void **state) {
	/*
	 * Tear the managers down first: a failed assertion jumps out
	 * of the teardown, and leaving the loop manager behind would
	 * make the next test's setup abort instead of just failing.
	 */
	int ret = teardown_test(state);

	/*
	 * Without DNS_ZONELOAD_ASYNC the callback reports that the
	 * reload has been started, not that it has finished.
	 */
	assert_int_equal(reload_result, DNS_R_CONTINUE);
	assert_true(reload_pending);

	return ret;
}

/* asynchronous zone load */
ISC_LOOP_TEST_IMPL(asyncload_zone) {
	dns_test_setupzonemgr();
	isc_result_t result;
	int n;
	dns_zone_t *zone = NULL;
	dns_zt_t *zt = NULL;
	char buf[4096];

	result = dns_test_makezone("foo", &zone, NULL, true);
	assert_int_equal(result, ISC_R_SUCCESS);

	view = dns_zone_getview(zone);
	rcu_read_lock();
	zt = rcu_dereference(view->zonetable);
	rcu_read_unlock();
	assert_non_null(zt);

	assert_false(dns__zone_loadpending(zone));
	zonefile = fopen("./zone.data", "wb");
	assert_non_null(zonefile);
	origfile = fopen(TESTS_DIR "/testdata/zt/zone1.db", "r+b");
	assert_non_null(origfile);
	n = fread(buf, 1, 4096, origfile);
	fclose(origfile);
	fwrite(buf, 1, n, zonefile);
	fflush(zonefile);

	dns_zone_setfile(zone, "./zone.data", NULL, dns_masterformat_text,
			 &dns_master_style_default);

	dns_zone_asyncload(zone, 0, load_done_first, zone);
}

static isc_result_t cancel_result = ISC_R_FAILURE;
static bool cancel_loaded = true;

static void
load_done_canceled(void *uap, isc_result_t loadresult) {
	dns_zone_t *zone = uap;

	/* Recorded here and checked in teardown_asyncload_cancel */
	cancel_result = loadresult;
	cancel_loaded = dns_zone_getdb(zone, &db) == ISC_R_SUCCESS;
	if (cancel_loaded) {
		dns_db_detach(&db);
	}

	dns_test_closezonemgr();

	dns_zone_detach(&zone);
	dns_view_detach(&view);

	isc_loopmgr_shutdown();
}

static int
teardown_asyncload_cancel(void **state) {
	/* See teardown_asyncload_zone */
	int ret = teardown_test(state);

	assert_int_equal(cancel_result, ISC_R_CANCELED);
	assert_false(cancel_loaded);

	return ret;
}

/* asynchronous zone load canceled before it could start */
ISC_LOOP_TEST_IMPL(asyncload_cancel) {
	dns_test_setupzonemgr();
	isc_result_t result;
	dns_zone_t *zone = NULL;

	result = dns_test_makezone("foo", &zone, NULL, true);
	assert_int_equal(result, ISC_R_SUCCESS);

	view = dns_zone_getview(zone);

	dns_zone_setfile(zone, TESTS_DIR "/testdata/zt/zone1.db", NULL,
			 dns_masterformat_text, &dns_master_style_default);

	result = dns_zone_asyncload(zone, DNS_ZONELOAD_ASYNC,
				    load_done_canceled, zone);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* The load is queued on the loop but has not started yet */
	dns_zone_cancelload(zone);
}

dns_zone_t *zone1 = NULL, *zone2 = NULL, *zone3 = NULL;

static isc_result_t
all_done(void *arg ISC_ATTR_UNUSED) {
	isc_result_t result;

	/* Both zones should now be loaded; test them */
	result = dns_zone_getdb(zone1, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);
	if (db != NULL) {
		dns_db_detach(&db);
	}

	result = dns_zone_getdb(zone2, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);
	if (db != NULL) {
		dns_db_detach(&db);
	}

	dns_test_closezonemgr();

	dns_zone_detach(&zone1);
	dns_zone_detach(&zone2);
	dns_zone_detach(&zone3);
	dns_view_detach(&view);

	isc_loopmgr_shutdown();
	return ISC_R_SUCCESS;
}

/* asynchronous zone table load */
ISC_LOOP_TEST_IMPL(asyncload_zt) {
	isc_result_t result;
	dns_zt_t *zt = NULL;
	atomic_bool done;

	dns_test_setupzonemgr();
	atomic_init(&done, false);

	result = dns_test_makezone("foo", &zone1, NULL, true);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_zone_setfile(zone1, TESTS_DIR "/testdata/zt/zone1.db", NULL,
			 dns_masterformat_text, &dns_master_style_default);
	view = dns_zone_getview(zone1);

	result = dns_test_makezone("bar", &zone2, view, false);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_zone_setfile(zone2, TESTS_DIR "/testdata/zt/zone1.db", NULL,
			 dns_masterformat_text, &dns_master_style_default);

	/* This one will fail to load */
	result = dns_test_makezone("fake", &zone3, view, false);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_zone_setfile(zone3, TESTS_DIR "/testdata/zt/nonexistent.db", NULL,
			 dns_masterformat_text, &dns_master_style_default);

	rcu_read_lock();
	zt = rcu_dereference(view->zonetable);
	rcu_read_unlock();
	assert_non_null(zt);

	assert_false(dns__zone_loadpending(zone1));
	assert_false(dns__zone_loadpending(zone2));
	assert_false(atomic_load(&done));

	rcu_read_lock();
	zt = rcu_dereference(view->zonetable);
	dns_zt_asyncload(zt, false, all_done, NULL);
	rcu_read_unlock();
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY_CUSTOM(apply, setup_managers, teardown_test)
ISC_TEST_ENTRY_CUSTOM(asyncload_zone, setup_managers, teardown_asyncload_zone)
ISC_TEST_ENTRY_CUSTOM(asyncload_cancel, setup_managers,
		      teardown_asyncload_cancel)
ISC_TEST_ENTRY_CUSTOM(asyncload_zt, setup_managers, teardown_test)
ISC_TEST_LIST_END

ISC_TEST_MAIN
