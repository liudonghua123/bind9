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

#include <isc/lib.h>
#include <isc/mem.h>
#include <isc/u16map.h>

#include <tests/isc.h>

ISC_RUN_TEST_IMPL(lookup_and_growth) {
	int values[257];
	const int context = 42;
	isc_u16map_t *map = isc_u16map_create(isc_g_mctx, 0);
	map->arg = &context;

	assert_int_equal(isc_u16map_find(map, 0), -1);
	assert_int_equal(isc_u16map_find(map, UINT16_MAX), -1);

	for (size_t i = 0; i < 257; i++) {
		const uint32_t capacity = map->capacity;
		const uint16_t key = (uint16_t)(i * 257);
		isc_u16map_t *old = map;

		values[i] = (int)i;
		isc_u16map_insert(&map, isc_g_mctx, key, &values[i]);
		assert_int_equal(map->count, i + 1);
		assert_ptr_equal(map->arg, &context);
		if (i < capacity) {
			assert_ptr_equal(map, old);
			assert_int_equal(map->capacity, capacity);
		} else {
			assert_int_equal(map->capacity,
					 capacity == 0 ? 8 : capacity * 2);
		}

		/* A match in an unused SIMD lane must not be returned. */
		for (size_t j = map->count; j < map->capacity; j++) {
			isc_u16map_keys(map)[j] = 50000;
		}
		assert_int_equal(isc_u16map_find(map, 50000), -1);

		for (size_t j = 0; j <= i; j++) {
			assert_int_equal(
				isc_u16map_find(map, (uint16_t)(j * 257)), j);
			assert_int_equal(isc_u16map_keys(map)[j],
					 (uint16_t)(j * 257));
			assert_ptr_equal(isc_u16map_values(map)[j], &values[j]);
		}
	}
	assert_int_equal(isc_u16map_find(map, UINT16_MAX), 255);
	isc_u16map_destroy(&map, isc_g_mctx, NULL);
	assert_null(map);
}

ISC_RUN_TEST_IMPL(full_key_space) {
	const uint32_t count = (uint32_t)UINT16_MAX + 1;
	int value = 42;
	isc_u16map_t *map = isc_u16map_create(isc_g_mctx, 0);

	for (size_t i = 0; i < count; i++) {
		isc_u16map_insert(&map, isc_g_mctx, (uint16_t)i, &value);
	}
	assert_int_equal(map->count, count);
	assert_int_equal(map->capacity, count);
	for (size_t i = 0; i < count; i++) {
		assert_int_equal(isc_u16map_find(map, (uint16_t)i), i);
		assert_ptr_equal(isc_u16map_values(map)[i], &value);
	}
	isc_u16map_destroy(&map, isc_g_mctx, NULL);
	assert_null(map);
}

static size_t destroyed;

static void *
clone_value(void *value) {
	int *copy = isc_mem_get(isc_g_mctx, sizeof(*copy));
	*copy = *(int *)value;
	return copy;
}

static void
destroy_value(void *value) {
	int *copy = value;
	isc_mem_put(isc_g_mctx, copy, sizeof(*copy));
	destroyed++;
}

ISC_RUN_TEST_IMPL(allocation_and_clone) {
	const int context = 42;
	int values[33];
	for (uint32_t count = 0; count <= 33; count++) {
		isc_u16map_t *map = isc_u16map_create(isc_g_mctx, count);
		assert_true(map->capacity >= count);
		assert_int_equal(map->count, 0);
		assert_null(map->arg);
		map->arg = &context;
		for (size_t i = 0; i < count; i++) {
			values[i] = (int)i;
			isc_u16map_insert(&map, isc_g_mctx, (uint16_t)i,
					  &values[i]);
		}
		isc_u16map_t *copy = isc_u16map_clone(map, isc_g_mctx,
						      clone_value);
		assert_ptr_equal(copy->arg, &context);
		assert_int_equal(copy->count, count);
		isc_u16map_destroy(&map, isc_g_mctx, NULL);
		assert_null(map);
		for (size_t i = 0; i < count; i++) {
			assert_int_equal(isc_u16map_find(copy, (uint16_t)i), i);
			int *value = isc_u16map_values(copy)[i];
			assert_ptr_not_equal(value, &values[i]);
			assert_int_equal(*value, i);
			*value = -1;
			assert_int_equal(values[i], i);
		}
		assert_int_equal(isc_u16map_find(copy, UINT16_MAX), -1);
		destroyed = 0;
		isc_u16map_destroy(&copy, isc_g_mctx, destroy_value);
		assert_null(copy);
		assert_int_equal(destroyed, count);
	}
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(lookup_and_growth)
ISC_TEST_ENTRY(full_key_space)
ISC_TEST_ENTRY(allocation_and_clone)
ISC_TEST_LIST_END

ISC_TEST_MAIN
