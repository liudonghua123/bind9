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

#include <isc/types.h>

typedef void (*isc_signal_cb)(void *, int);

typedef struct {
	isc_signal_cb cb;
	void	     *arg;
} isc_signal_callback_t;

void
isc_signal_start(isc_mem_t *mctx, const isc_signal_callback_t *callbacks,
		 size_t count);
/*%<
 * Start the signal thread and wait until its watchers are installed.
 * The callback table is indexed by signal number; NULL entries are skipped.
 * The table and callback arguments must remain valid until isc_signal_stop()
 * returns. Callbacks must not block or use RCU.
 */

void
isc_signal_stop(void);
/*%<
 * Stop the signal thread and join it before returning.
 */

bool
isc_signal_active(void);
