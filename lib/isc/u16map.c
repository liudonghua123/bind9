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

#include <string.h>

#include <isc/mem.h>
#include <isc/u16map.h>

#define MAP_CAPACITY_INCREMENT 8

#ifdef __SSE2__
/* The final SIMD load reads a full register, including unused key slots. */
STATIC_ASSERT(MAP_CAPACITY_INCREMENT >= sizeof(__m128i) / sizeof(uint16_t) &&
		      MAP_CAPACITY_INCREMENT %
				      (sizeof(__m128i) / sizeof(uint16_t)) ==
			      0,
	      "capacity increment must be a multiple of the SIMD key count");
#endif

static size_t
alloc_size(uint32_t capacity) {
	return sizeof(isc_u16map_t) + isc__u16map_keys_size(capacity) +
	       (size_t)capacity * sizeof(void *);
}

isc_u16map_t *
isc_u16map_create(isc_mem_t *mctx, uint32_t capacity) {
	REQUIRE(capacity <= UINT32_MAX - (MAP_CAPACITY_INCREMENT - 1));
	capacity = (capacity + MAP_CAPACITY_INCREMENT - 1) /
		   MAP_CAPACITY_INCREMENT * MAP_CAPACITY_INCREMENT;
	if (capacity == 0) {
		capacity = MAP_CAPACITY_INCREMENT;
	}
	REQUIRE((SIZE_MAX - sizeof(isc_u16map_t)) / capacity >=
		sizeof(uint16_t) + sizeof(void *));
	isc_u16map_t *map = isc_mem_get(mctx, alloc_size(capacity));
	*map = (isc_u16map_t){ .capacity = capacity };
	return map;
}

isc_u16map_t *
isc_u16map_clone(const isc_u16map_t *map, isc_mem_t *mctx,
		 isc_u16map_clonevalue_t clonevalue) {
	REQUIRE(map != NULL);
	REQUIRE(clonevalue != NULL);
	isc_u16map_t *copy = isc_u16map_create(mctx, map->count);
	copy->arg = map->arg;
	copy->count = map->count;
	memmove(isc_u16map_keys(copy), isc_u16map_keys(map),
		(size_t)map->count * sizeof(uint16_t));
	void **src = isc_u16map_values(map);
	void **dst = isc_u16map_values(copy);
	for (size_t i = 0; i < map->count; i++) {
		dst[i] = clonevalue(src[i]);
	}
	return copy;
}

void
isc_u16map_destroy(isc_u16map_t **mapp, isc_mem_t *mctx,
		   isc_u16map_destroyvalue_t destroyvalue) {
	REQUIRE(mapp != NULL && *mapp != NULL);
	isc_u16map_t *map = *mapp;
	if (destroyvalue != NULL) {
		void **values = isc_u16map_values(map);
		for (size_t i = 0; i < map->count; i++) {
			destroyvalue(values[i]);
		}
	}
	isc_mem_put(mctx, map, alloc_size(map->capacity));
	*mapp = NULL;
}

static void
grow(isc_u16map_t **mapp, isc_mem_t *mctx) {
	isc_u16map_t *old = *mapp;
	REQUIRE(old->capacity <= UINT32_MAX / 2);
	isc_u16map_t *new = isc_u16map_create(mctx, old->capacity * 2);
	new->arg = old->arg;
	new->count = old->count;
	memmove(isc_u16map_keys(new), isc_u16map_keys(old),
		(size_t)old->count * sizeof(uint16_t));
	memmove(isc_u16map_values(new), isc_u16map_values(old),
		(size_t)old->count * sizeof(void *));
	isc_u16map_destroy(mapp, mctx, NULL);
	*mapp = new;
}

void
isc_u16map_insert(isc_u16map_t **mapp, isc_mem_t *mctx, uint16_t key,
		  void *value) {
	isc_u16map_t *map = *mapp;
	if (map->count == map->capacity) {
		grow(mapp, mctx);
		map = *mapp;
	}
	isc_u16map_keys(map)[map->count] = key;
	isc_u16map_values(map)[map->count] = value;
	map->count++;
}
