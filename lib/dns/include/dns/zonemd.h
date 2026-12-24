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

#include <dns/types.h>

#define DNS_ZONEMD_BUFFERSIZE (6U + 64U)

isc_result_t
dns_zonemd_buildrdata(dns_rdata_t *rdata, dns_db_t *db,
		      dns_dbversion_t *version, uint8_t scheme,
		      uint8_t algorithm, isc_mem_t *mctx, unsigned char *buf,
		      size_t size);
/*%<
 * Iterates version 'version' of database 'db', generating a ZONEMD rdata
 * according to scheme 'scheme' and digest_type 'algorithm'. The result is
 * stored as wire format in 'buf'.  If 'rdata' is not NULL, it is
 * updated to refer to 'buf'.
 *
 * Requires:
 *\li	'db' is not NULL
 *\li	'buf' is not NULL
 */

bool
dns_zonemd_supported(dns_rdata_t *rdata);
/*%<
 * Examines an rdata of type ZONEMD, and returns true if the scheme
 * and digest_type values are supported. (Currently, only scheme SIMPLE
 * and digest types SHA384 and SHA512 are supported.)
 *
 * Requires:
 *\li	'rdata' is not NULL
 *\li	'rdata->length' is at least 6
 *\li	'rdata->type' is dns_rdatatype_zonemd
 */

bool
dns_zonemd_present(dns_db_t *db, dns_dbversion_t *ver);
/*%<
 * Returns true if version 'ver' of database 'db' contains a signed
 * ZONEMD record at the apex.
 */
