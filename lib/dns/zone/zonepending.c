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

#include <isc/mem.h>
#include <isc/overflow.h>
#include <isc/util.h>

#include <dns/zone.h>
#include <dns/zonepending.h>

void
dns_zonepending_init(dns_zonepending_t *pending, isc_mem_t *mctx,
		     size_t capacity) {
	REQUIRE(pending != NULL);
	REQUIRE(pending->mctx == NULL);
	REQUIRE(pending->items == NULL);
	REQUIRE(pending->length == 0);
	REQUIRE(pending->capacity == 0);

	isc_mem_attach(mctx, &pending->mctx);
	if (capacity > 0) {
		pending->items = isc_mem_cget(mctx, capacity,
					      sizeof(*pending->items));
	}
	pending->capacity = capacity;
}

void
dns_zonepending_push_move(dns_zonepending_t *pending, dns_zone_t **zonep) {
	REQUIRE(pending != NULL);
	REQUIRE(pending->mctx != NULL);
	REQUIRE(zonep != NULL && *zonep != NULL);
	REQUIRE(pending->length <= pending->capacity);

	if (pending->length == pending->capacity) {
		size_t capacity = pending->capacity == 0
					  ? 1
					  : ISC_CHECKED_MUL(pending->capacity,
							    2);
		pending->items = isc_mem_creget(pending->mctx, pending->items,
						pending->capacity, capacity,
						sizeof(*pending->items));
		pending->capacity = capacity;
	}
	INSIST(pending->items[pending->length] == NULL);
	pending->items[pending->length++] = MOVE_OWNERSHIP(*zonep);
}

void
dns_zonepending_resize(dns_zonepending_t *pending, size_t length) {
	REQUIRE(pending != NULL);
	REQUIRE(pending->mctx != NULL);
	REQUIRE(length <= pending->capacity);

	pending->length = length;
}

void
dns_zonepending_deinit(dns_zonepending_t *pending) {
	REQUIRE(pending != NULL);
	if (pending->mctx == NULL) {
		return;
	}

	for (size_t i = 0; i < pending->length; i++) {
		dns_zone_detach(&pending->items[i]);
	}
	if (pending->items != NULL) {
		isc_mem_cput(pending->mctx, pending->items, pending->capacity,
			     sizeof(*pending->items));
	}
	isc_mem_detach(&pending->mctx);
	*pending = (dns_zonepending_t){ 0 };
}
