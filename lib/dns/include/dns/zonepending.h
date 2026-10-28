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

#include <stddef.h>

#include <isc/types.h>

#include <dns/types.h>

/* Each entry owns one zone reference, including repeated pointers. */
struct dns_zonepending {
	isc_mem_t   *mctx;
	dns_zone_t **items;
	size_t	     length;
	size_t	     capacity;
};

void
dns_zonepending_init(dns_zonepending_t *pending, isc_mem_t *mctx,
		     size_t capacity);
/*%< Initialize a zero-initialized vector, reserving 'capacity' entries. */

void
dns_zonepending_push_move(dns_zonepending_t *pending, dns_zone_t **zonep);
/*%< Transfer the reference at '*zonep' into the vector and set '*zonep' to
 * NULL. */

void
dns_zonepending_resize(dns_zonepending_t *pending, size_t length);
/*%<
 * Change only the length, within the existing capacity. The caller must
 * initialize added entries and release or move references from removed entries.
 */

void
dns_zonepending_deinit(dns_zonepending_t *pending);
/*%<
 * Detach all remaining references, free storage, and zero the vector.
 * Safe to call on a zero-initialized or already deinitialized vector.
 */
