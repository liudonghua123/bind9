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

#if HAVE_CMOCKA

#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/list.h>
#include <isc/util.h>

#include <dns/diff.h>

#include "dnstest.h"

/*
 * Make everything local, so that the static functions of diff.c can be
 * tested.
 */
#include "../diff.c"

static int
_setup(void **state) {
	isc_result_t result;

	UNUSED(state);

	result = dns_test_begin(NULL, false);
	assert_int_equal(result, ISC_R_SUCCESS);

	return (0);
}

static int
_teardown(void **state) {
	UNUSED(state);

	dns_test_end();

	return (0);
}

static unsigned char data_1[] = "\006name_1";
static unsigned char offsets_1[] = { 0, 7 };
static dns_name_t name_1 = DNS_NAME_INITABSOLUTE(data_1, offsets_1);

static unsigned char data_2[] = "\006name_2";
static unsigned char offsets_2[] = { 0, 7 };
static dns_name_t name_2 = DNS_NAME_INITABSOLUTE(data_2, offsets_2);

static unsigned char data_3[] = "\006name_3";
static unsigned char offsets_3[] = { 0, 7 };
static dns_name_t name_3 = DNS_NAME_INITABSOLUTE(data_3, offsets_3);

static size_t
count_elements(const dns_diff_t *diff) {
	dns_difftuple_t *ot = NULL;
	size_t count = 0;

	for (ot = ISC_LIST_HEAD(diff->tuples); ot != NULL;
	     ot = ISC_LIST_NEXT(ot, link))
	{
		++count;
	}

	return (count);
}

static void
prepare_rdata_text(dns_rdata_t *rdata, unsigned char *dest, size_t dest_size,
		   const char *text) {
	isc_result_t result;

	*rdata = (dns_rdata_t)DNS_RDATA_INIT;
	result = dns_test_rdatafromstring(rdata, dns_rdataclass_in,
					  dns_rdatatype_txt, dest, dest_size,
					  text, false);
	INSIST(result == ISC_R_SUCCESS);
}

typedef struct {
	dns_diffop_t op;
	const dns_name_t *name;
	dns_ttl_t ttl;
	const char *text;
} expected_tuple_t;

static dns_difftuple_t *
new_tuple_rdata(dns_diffop_t op, const dns_name_t *name, dns_ttl_t ttl,
		dns_rdata_t *rdata) {
	dns_difftuple_t *tup = NULL;
	isc_result_t result = dns_difftuple_create(dt_mctx, op, name, ttl,
						   rdata, &tup);
	assert_int_equal(result, ISC_R_SUCCESS);

	return (tup);
}

static dns_difftuple_t *
new_tuple(dns_diffop_t op, const dns_name_t *name, dns_ttl_t ttl,
	  const char *text) {
	dns_rdata_t rdata;
	unsigned char buf[128];

	prepare_rdata_text(&rdata, buf, sizeof(buf), text);

	return (new_tuple_rdata(op, name, ttl, &rdata));
}

static void
appendminimal_tuple(dns_diff_t *diff, dns_diffop_t op, const dns_name_t *name,
		    dns_ttl_t ttl, const char *text) {
	dns_difftuple_t *tup = new_tuple(op, name, ttl, text);

	dns_diff_appendminimal(diff, &tup);
	assert_null(tup);
}

static void
check_tuples(dns_diff_t *diff, const expected_tuple_t *expected, size_t count) {
	dns_difftuple_t *t = NULL;
	size_t i = 0;

	ISC_LIST_FOREACH(diff->tuples, t, link) {
		dns_rdata_t rdata;
		unsigned char buf[128];

		assert_true(i < count);
		prepare_rdata_text(&rdata, buf, sizeof(buf), expected[i].text);

		assert_int_equal(t->op, expected[i].op);
		assert_true(dns_name_caseequal(&t->name, expected[i].name));
		assert_int_equal(t->ttl, expected[i].ttl);
		assert_int_equal(dns_rdata_compare(&t->rdata, &rdata), 0);
		i++;
	}

	assert_int_equal(i, count);
}

/*
 * An addition and a deletion cancel when the name, the rdata and the TTL
 * are all the same, wherever in the diff the older tuple is.  The tuples
 * that stay keep their order.
 */
static void
dns_diff_appendminimal_cancel(void **state) {
	dns_diff_t diff;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);

	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-2 wid-2");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_2, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 2, "cid-1 wid-1");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_DEL, &name_1, 1, "cid-2 wid-2" },
			     { DNS_DIFFOP_ADD, &name_2, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_ADD, &name_1, 2, "cid-1 wid-1" },
		     },
		     4);

	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_2, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_ADD, &name_1, 2, "cid-1 wid-1" },
		     },
		     2);

	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 2, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_2, 1, "cid-1 wid-1");
	check_tuples(&diff, NULL, 0);

	/* The diff is usable again after it became empty. */
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_3, 1, "cid-3 wid-3");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_3, 1, "cid-3 wid-3");
	check_tuples(&diff, NULL, 0);

	dns_diff_clear(&diff);
}

/*
 * A tuple that repeats a tuple of the diff, with the same operation, takes
 * its place.
 */
static void
dns_diff_appendminimal_sameop(void **state) {
	dns_diff_t diff;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);

	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2" },
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
		     },
		     2);

	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-1 wid-1");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2" },
		     },
		     1);

	dns_diff_clear(&diff);
}

/*
 * dns_diff_appendminimal() finds the tuples that the other functions put
 * into the diff, and does not find the ones they took out of it.
 */
static void
dns_diff_appendminimal_othermethods(void **state) {
	dns_diff_t diff, other;
	dns_difftuple_t *tup = NULL;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);
	dns_diff_init(dt_mctx, &other);

	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");

	tup = new_tuple(DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2");
	dns_diff_append(&diff, &tup);
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-2 wid-2");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
		     },
		     1);

	tup = new_tuple(DNS_DIFFOP_ADD, &name_1, 1, "cid-3 wid-3");
	dns_diff_prepend(&diff, &tup);
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-3 wid-3");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
		     },
		     1);

	appendminimal_tuple(&other, DNS_DIFFOP_ADD, &name_1, 1, "cid-4 wid-4");
	appendminimal_tuple(&other, DNS_DIFFOP_ADD, &name_1, 1, "cid-5 wid-5");
	dns_diff_appendlist(&diff, &other);
	check_tuples(&other, NULL, 0);
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-4 wid-4" },
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-5 wid-5" },
		     },
		     3);

	appendminimal_tuple(&other, DNS_DIFFOP_DEL, &name_1, 1, "cid-4 wid-4");
	check_tuples(&other,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_DEL, &name_1, 1, "cid-4 wid-4" },
		     },
		     1);
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-5 wid-5");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-4 wid-4" },
		     },
		     2);

	tup = ISC_LIST_TAIL(diff.tuples);
	dns_diff_unlink(&diff, tup);
	dns_difftuple_free(&tup);
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-4 wid-4");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_DEL, &name_1, 1, "cid-4 wid-4" },
		     },
		     2);

	dns_diff_clear(&other);
	dns_diff_clear(&diff);
}

/*
 * A diff in which two tuples have the same name, rdata and TTL is not
 * minimal, and dns_diff_appendminimal() refuses to work on it.
 */
static void
dns_diff_appendminimal_nonminimal(void **state) {
	dns_diff_t diff;
	dns_difftuple_t *tup = NULL;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);

	tup = new_tuple(DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");
	dns_diff_append(&diff, &tup);
	tup = new_tuple(DNS_DIFFOP_DEL, &name_1, 1, "cid-1 wid-1");
	dns_diff_append(&diff, &tup);

	tup = new_tuple(DNS_DIFFOP_ADD, &name_1, 1, "cid-2 wid-2");
	expect_assert_failure(dns_diff_appendminimal(&diff, &tup));

	/* The assertion left the two tuples in the diff. */
	assert_int_equal(count_elements(&diff), 2);
	dns_difftuple_free(&tup);
	dns_diff_clear(&diff);
}

/*
 * A diff the size of a large dynamic update: every tuple is still found
 * after the diff grew, and the rest after half of them are gone.
 */
static void
dns_diff_appendminimal_many(void **state) {
	enum { COUNT = 4096 };
	dns_diff_t diff;
	dns_difftuple_t *t = NULL;
	char text[64];
	size_t i = 0;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);

	for (i = 0; i < COUNT; i++) {
		snprintf(text, sizeof(text), "cid-%zu wid-%zu", i, i);
		appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, text);
	}
	assert_int_equal(count_elements(&diff), COUNT);

	for (i = 1; i < COUNT; i += 2) {
		snprintf(text, sizeof(text), "cid-%zu wid-%zu", i, i);
		appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, text);
	}
	assert_int_equal(count_elements(&diff), COUNT / 2);

	i = 0;
	ISC_LIST_FOREACH(diff.tuples, t, link) {
		dns_rdata_t rdata;
		unsigned char buf[128];

		snprintf(text, sizeof(text), "cid-%zu wid-%zu", i, i);
		prepare_rdata_text(&rdata, buf, sizeof(buf), text);
		assert_int_equal(dns_rdata_compare(&t->rdata, &rdata), 0);
		i += 2;
	}
	assert_int_equal(i, COUNT);

	for (i = COUNT; i > 0; i -= 2) {
		snprintf(text, sizeof(text), "cid-%zu wid-%zu", i - 2, i - 2);
		appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, text);
	}
	assert_int_equal(count_elements(&diff), 0);

	dns_diff_clear(&diff);
}

/* Owner case changes must survive minimization. */
static void
dns_diff_appendminimal_ownercase(void **state) {
	unsigned char data[] = "\006NAME_1";
	unsigned char offsets[] = { 0, 7 };
	dns_name_t upper = DNS_NAME_INITABSOLUTE(data, offsets);
	dns_diff_t diff;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);
	assert_true(dns_name_equal(&name_1, &upper));
	assert_false(dns_name_caseequal(&name_1, &upper));

	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &upper, 1, "cid-1 wid-1");
	check_tuples(&diff,
		     (expected_tuple_t[]){
			     { DNS_DIFFOP_DEL, &name_1, 1, "cid-1 wid-1" },
			     { DNS_DIFFOP_ADD, &upper, 1, "cid-1 wid-1" },
		     },
		     2);

	/* Reverting the case change cancels each exact spelling. */
	appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &upper, 1, "cid-1 wid-1");
	appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1, "cid-1 wid-1");
	check_tuples(&diff, NULL, 0);

	dns_diff_clear(&diff);
}

/* The index must preserve the equality rules of each RDATA type. */
static void
dns_diff_appendminimal_rdata(void **state) {
	const struct {
		dns_rdatatype_t type;
		const char *text[2];
		bool equal;
	} cases[] = {
		{ .type = dns_rdatatype_txt,
		  .text = { "\"Hello\"", "\"hello\"" },
		  .equal = false },
		{ .type = dns_rdatatype_mx,
		  .text = { "10 Mail.Example.", "10 mail.example." },
		  .equal = true },
		/* The preference bytes must not be case-folded either. */
		{ .type = dns_rdatatype_mx,
		  .text = { "65 mail.example.", "97 mail.example." },
		  .equal = false },
		{ .type = dns_rdatatype_soa,
		  .text = { "Ns.Example. Hostmaster.Example. 1 2 3 4 5",
			    "ns.example. hostmaster.example. 1 2 3 4 5" },
		  .equal = true },
		/* The signer name of an RRSIG is compared case-sensitively. */
		{ .type = dns_rdatatype_rrsig,
		  .text = { "TXT 8 1 300 20300101000000 20260101000000 "
			    "12345 Example. QUFB",
			    "TXT 8 1 300 20300101000000 20260101000000 "
			    "12345 example. QUFB" },
		  .equal = false },
		/* QUFB and YWFh decode to case-distinct signature bytes. */
		{ .type = dns_rdatatype_rrsig,
		  .text = { "TXT 8 1 300 20300101000000 20260101000000 "
			    "12345 example. QUFB",
			    "TXT 8 1 300 20300101000000 20260101000000 "
			    "12345 example. YWFh" },
		  .equal = false },
		/* NSEC's next name is compared case-sensitively. */
		{ .type = dns_rdatatype_nsec,
		  .text = { "Next.Example. A", "next.example. A" },
		  .equal = false },
		/* TKEY has no digest, but its algorithm name ignores case. */
		{ .type = dns_rdatatype_tkey,
		  .text = { "Hmac-Sha256. 0 0 3 NOERROR 0 0",
			    "hmac-sha256. 0 0 3 NOERROR 0 0" },
		  .equal = true },
		{ .type = 65500,
		  .text = { "\\# 1 41", "\\# 1 61" },
		  .equal = false },
		{ .type = 65500, .text = { "\\# 0", "\\# 0" }, .equal = true },
	};

	UNUSED(state);

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		dns_diff_t diff;
		dns_rdata_t rdata[2] = { DNS_RDATA_INIT, DNS_RDATA_INIT };
		unsigned char buf[2][256];
		dns_difftuple_t *tup = NULL;
		isc_result_t result;

		dns_diff_init(dt_mctx, &diff);
		for (size_t j = 0; j < 2; j++) {
			result = dns_test_rdatafromstring(
				&rdata[j], dns_rdataclass_in, cases[i].type,
				buf[j], sizeof(buf[j]), cases[i].text[j],
				false);
			assert_int_equal(result, ISC_R_SUCCESS);
		}
		assert_true((dns_rdata_compare(&rdata[0], &rdata[1]) == 0) ==
			    cases[i].equal);

		tup = new_tuple_rdata(DNS_DIFFOP_ADD, &name_1, 1, &rdata[0]);
		dns_diff_appendminimal(&diff, &tup);
		tup = new_tuple_rdata(DNS_DIFFOP_DEL, &name_1, 1, &rdata[1]);
		dns_diff_appendminimal(&diff, &tup);

		assert_int_equal(count_elements(&diff), cases[i].equal ? 0 : 2);
		dns_diff_clear(&diff);
	}
}

/*
 * Tuples that differ only in the case of a letter that is not in a
 * domain name do not match, but they have the same key in the index.
 * Each of them is found, in whatever order they leave the diff.
 */
static void
dns_diff_appendminimal_samekey(void **state) {
	enum { COUNT = 4 };
	const char *text[COUNT] = { "cid-a wid-a", "CID-a wid-a", "cid-A wid-a",
				    "cid-a WID-a" };
	const size_t order[][COUNT] = {
		{ 0, 1, 2, 3 }, { 3, 2, 1, 0 }, { 1, 0, 3, 2 }, { 2, 3, 0, 1 }
	};
	index_key_t key[COUNT];
	dns_diff_t diff;

	UNUSED(state);

	dns_diff_init(dt_mctx, &diff);

	for (size_t i = 0; i < COUNT; i++) {
		dns_difftuple_t *tup = new_tuple(DNS_DIFFOP_ADD, &name_1, 1,
						 text[i]);

		index_key(tup, &key[i]);
		assert_memory_equal(&key[i], &key[0], sizeof(key[0]));
		dns_difftuple_free(&tup);
	}

	for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
		for (size_t j = 0; j < COUNT; j++) {
			appendminimal_tuple(&diff, DNS_DIFFOP_ADD, &name_1, 1,
					    text[j]);
		}
		check_tuples(&diff,
			     (expected_tuple_t[]){
				     { DNS_DIFFOP_ADD, &name_1, 1, text[0] },
				     { DNS_DIFFOP_ADD, &name_1, 1, text[1] },
				     { DNS_DIFFOP_ADD, &name_1, 1, text[2] },
				     { DNS_DIFFOP_ADD, &name_1, 1, text[3] },
			     },
			     COUNT);

		for (size_t j = 0; j < COUNT; j++) {
			dns_difftuple_t *t = NULL;

			appendminimal_tuple(&diff, DNS_DIFFOP_DEL, &name_1, 1,
					    text[order[i][j]]);
			assert_int_equal(count_elements(&diff), COUNT - j - 1);
			ISC_LIST_FOREACH(diff.tuples, t, link) {
				assert_int_equal(t->op, DNS_DIFFOP_ADD);
			}
		}
	}

	dns_diff_clear(&diff);
}

/* The key covers all of an rdata that is longer than one hash chunk. */
static void
dns_diff_appendminimal_longrdata(void **state) {
	unsigned char buf[3][INDEX_HASH_CHUNK + 100];
	dns_rdata_t rdata[3] = { DNS_RDATA_INIT, DNS_RDATA_INIT,
				 DNS_RDATA_INIT };
	index_key_t key[3];
	dns_diff_t diff;
	dns_difftuple_t *tup = NULL;

	UNUSED(state);

	/* Past the first chunk, [1] differs in case and [2] in value. */
	for (size_t i = 0; i < 3; i++) {
		isc_region_t region = { .base = buf[i],
					.length = sizeof(buf[i]) };

		memset(buf[i], 'a', sizeof(buf[i]));
		dns_rdata_fromregion(&rdata[i], dns_rdataclass_in, 65500,
				     &region);
	}
	buf[1][sizeof(buf[1]) - 1] = 'A';
	buf[2][sizeof(buf[2]) - 1] = 'b';

	for (size_t i = 0; i < 3; i++) {
		tup = new_tuple_rdata(DNS_DIFFOP_ADD, &name_1, 1, &rdata[i]);
		index_key(tup, &key[i]);
		dns_difftuple_free(&tup);
	}
	assert_memory_equal(&key[1], &key[0], sizeof(key[0]));
	assert_memory_not_equal(&key[2], &key[0], sizeof(key[0]));

	dns_diff_init(dt_mctx, &diff);

	for (size_t i = 0; i < 3; i++) {
		tup = new_tuple_rdata(DNS_DIFFOP_ADD, &name_1, 1, &rdata[i]);
		dns_diff_appendminimal(&diff, &tup);
	}
	assert_int_equal(count_elements(&diff), 3);

	for (size_t i = 0; i < 3; i++) {
		tup = new_tuple_rdata(DNS_DIFFOP_DEL, &name_1, 1, &rdata[i]);
		dns_diff_appendminimal(&diff, &tup);
		assert_int_equal(count_elements(&diff), 3 - i - 1);
	}

	dns_diff_clear(&diff);
}

int
main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(dns_diff_appendminimal_cancel,
						_setup, _teardown),
		cmocka_unit_test_setup_teardown(dns_diff_appendminimal_sameop,
						_setup, _teardown),
		cmocka_unit_test_setup_teardown(
			dns_diff_appendminimal_othermethods, _setup, _teardown),
		cmocka_unit_test_setup_teardown(
			dns_diff_appendminimal_nonminimal, _setup, _teardown),
		cmocka_unit_test_setup_teardown(dns_diff_appendminimal_many,
						_setup, _teardown),
		cmocka_unit_test_setup_teardown(
			dns_diff_appendminimal_ownercase, _setup, _teardown),
		cmocka_unit_test_setup_teardown(dns_diff_appendminimal_rdata,
						_setup, _teardown),
		cmocka_unit_test_setup_teardown(dns_diff_appendminimal_samekey,
						_setup, _teardown),
		cmocka_unit_test_setup_teardown(
			dns_diff_appendminimal_longrdata, _setup, _teardown),
	};

	return (cmocka_run_group_tests(tests, NULL, NULL));
}

#else /* HAVE_CMOCKA */

#include <stdio.h>

int
main(void) {
	printf("1..0 # Skipped: cmocka not available\n");
	return (SKIPPED_TEST_EXIT_CODE);
}

#endif /* if HAVE_CMOCKA */
