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

#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __SSE2__
#include <x86intrin.h>
#endif

#include <isc/types.h>

typedef struct isc_u16map {
	const void *arg;
	uint32_t    count;
	uint32_t    capacity;
	alignas(void *) char entries[];
} isc_u16map_t;

static inline uint16_t *
isc_u16map_keys(const isc_u16map_t *map) {
	return (uint16_t *)(void *)map->entries;
}

static inline size_t
isc__u16map_keys_size(uint32_t capacity) {
	size_t keys_bytes = (size_t)capacity * sizeof(uint16_t);
	return (keys_bytes + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
}

static inline void **
isc_u16map_values(const isc_u16map_t *map) {
	return (void **)(void *)((char *)map->entries +
				 isc__u16map_keys_size(map->capacity));
}

static inline int
isc_u16map_find(const isc_u16map_t *map, uint16_t key) {
	const uint16_t *keys = isc_u16map_keys(map);
	const size_t	count = map->count;

#ifdef __SSE2__
	const __m128i needle = _mm_set1_epi16((short)key);
	const size_t  full = (count / 8) * 8;

	/* Process full 8-element (16-byte) chunks */
	for (size_t i = 0; i < full; i += 8) {
		__m128i chunk = _mm_loadu_si128((const __m128i *)(keys + i));
		__m128i cmp = _mm_cmpeq_epi16(chunk, needle);
		int	mask = _mm_movemask_epi8(cmp);
		if (mask != 0) {
			return (int)(i +
				     (unsigned)__builtin_ctz((unsigned)mask) /
					     2);
		}
	}

	/* Process remaining elements (1..7) with tail mask */
	size_t remaining = count - full;
	if (remaining > 0) {
		__m128i chunk = _mm_loadu_si128((const __m128i *)(keys + full));
		__m128i cmp = _mm_cmpeq_epi16(chunk, needle);
		int	mask = _mm_movemask_epi8(cmp);
		/* Each element contributes 2 bits to movemask;
		 * keep only the first 'remaining' elements. */
		mask &= (1 << (2 * remaining)) - 1;
		if (mask != 0) {
			return (int)(full +
				     (unsigned)__builtin_ctz((unsigned)mask) /
					     2);
		}
	}

	return -1;
#else
	for (size_t i = 0; i < count; i++) {
		if (keys[i] == key) {
			return (int)i;
		}
	}
	return -1;
#endif
}

typedef void *(*isc_u16map_clonevalue_t)(void *value);
typedef void (*isc_u16map_destroyvalue_t)(void *value);

isc_u16map_t *
isc_u16map_create(isc_mem_t *mctx, uint32_t capacity);

isc_u16map_t *
isc_u16map_clone(const isc_u16map_t *map, isc_mem_t *mctx,
		 isc_u16map_clonevalue_t clonevalue);

void
isc_u16map_destroy(isc_u16map_t **mapp, isc_mem_t *mctx,
		   isc_u16map_destroyvalue_t destroyvalue);

void
isc_u16map_insert(isc_u16map_t **mapp, isc_mem_t *mctx, uint16_t key,
		  void *value);
