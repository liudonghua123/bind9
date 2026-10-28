/* Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 * SPDX-License-Identifier: MPL-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Rust-owned map of uint16_t keys to non-NULL caller-owned pointers.
 * All map pointers must be valid and non-NULL. Calls must be externally
 * serialized. Callbacks must not reenter the map.
 */
typedef struct IscRustHashmap isc_rust_hashmap_t;

isc_rust_hashmap_t *
isc_rust_hashmap_new(void);
void
isc_rust_hashmap_free(isc_rust_hashmap_t *map);
void *
isc_rust_hashmap_get(const isc_rust_hashmap_t *map, uint16_t key);
/* Return the existing value without replacing it, or NULL on insertion. */
void *
isc_rust_hashmap_insert(isc_rust_hashmap_t *map, uint16_t key, void *value);
void *
isc_rust_hashmap_remove(isc_rust_hashmap_t *map, uint16_t key);
size_t
isc_rust_hashmap_len(const isc_rust_hashmap_t *map);
/* Remove entries for which action returns true; action may free the value. */
void
isc_rust_hashmap_foreach(isc_rust_hashmap_t *map,
			 bool (*action)(uint16_t, void *, void *), void *arg);
