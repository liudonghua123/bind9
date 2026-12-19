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

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <dns/lib.h>
#include <dns/zoneproperties.h>

#include "catz.c"

#include <tests/dns.h>

ISC_LOOP_TEST_IMPL(catalog_views) {
	dns_catz_zonemodmethods_t methods = { 0 };
	dns_catz_zones_t *catzs = dns_catz_zones_new(isc_g_mctx, &methods);
	dns_catz_zone_t *first = NULL, *second = NULL;
	dns_zone_t *zone = NULL;
	dns_view_t *original = NULL, *candidate = NULL;
	dns_fixedname_t fixed;
	dns_name_t *name = dns_fixedname_initname(&fixed);

	assert_int_equal(dns_name_fromstring(name, "catalog.example.",
					     dns_rootname, 0, NULL),
			 ISC_R_SUCCESS);
	dns_view_create(isc_g_mctx, NULL, dns_rdataclass_in, "test", &original);
	dns_view_create(isc_g_mctx, NULL, dns_rdataclass_in, "test",
			&candidate);
	assert_int_equal(dns_catz_zone_add(catzs, name, &first), ISC_R_SUCCESS);
	assert_int_equal(dns_catz_zone_add(catzs, dns_rootname, &second),
			 ISC_R_SUCCESS);

	dns_zone_create(&zone, isc_g_mctx, 0);
	dns_zone_setorigin(zone, name);
	dns_zone_setview(zone, original);
	dns_zone_catz_enable(zone, catzs);
	assert_ptr_equal(first->view, original);
	assert_null(second->view);
	dns_catz_zone_setview(catzs, dns_rootname, original);

	/* Configuring one catalog must not change another catalog's view. */
	dns_zone_setview(zone, candidate);
	dns_zone_catz_enable(zone, catzs);
	/* Enabling the catalog again with an unchanged view is harmless. */
	dns_zone_catz_enable(zone, catzs);
	assert_ptr_equal(first->view, candidate);
	assert_ptr_equal(second->view, original);

	/* Rollback restores the view without another database notification. */
	dns_zone_setviewrevert(zone);
	assert_ptr_equal(first->view, original);
	assert_ptr_equal(second->view, original);

	/* A newly added catalog does not inherit another catalog's view. */
	dns_catz_zone_t *fresh = dns_catz_zone_new(catzs, name);
	assert_null(fresh->view);
	dns_catz_zone_detach(&fresh);

	/* Cleanup can revert a DNS zone after its catalog was removed. */
	dns_catz_prereconfig(catzs);
	dns_catz_postreconfig(catzs);
	dns_zone_setviewrevert(zone);
	dns_catz_zones_shutdown(catzs);
	dns_zone_setviewrevert(zone);
	dns_catz_zones_detach(&catzs);
	dns_zone_detach(&zone);
	dns_view_detach(&candidate);
	dns_view_detach(&original);
	isc_loopmgr_shutdown();
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY_CUSTOM(catalog_views, setup_loopmgr, teardown_loopmgr)
ISC_TEST_LIST_END

ISC_TEST_MAIN
