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

/*****
***** Module Info
*****/

/*! \file dns/json.h
 * \brief
 * JSON output shared by the DNS tools (dig, mdig, delv, dnstap-read).
 *
 * Notes:
 *\li	The tools write JSON Lines: every response, frame or error is one
 *	compact JSON text on a line of its own, flushed as it is written.
 *	DNS messages and resource records follow RFC 8427; the members
 *	outside the RFC are profile extensions in camelCase.
 *
 *\li	Objects are json-c objects.  json-c's header is not included here;
 *	callers that build on the objects include <json_object.h> themselves.
 *	The functions exist only when BIND is built with json-c.
 */

/***
 ***	Imports
 ***/

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include <isc/formatcheck.h>
#include <isc/sockaddr.h>
#include <isc/time.h>

#include <dns/types.h>

struct json_object;

#ifdef HAVE_JSON_C

/***
 ***	Functions
 ***/

void
dns_json_writeline(FILE *fp, struct json_object *obj);
/*%<
 * Write 'obj' to 'fp' as one compact JSON text followed by a newline,
 * flush 'fp', and release 'obj'.
 *
 * Requires:
 *\li	'fp' and 'obj' are not NULL.
 */

void
dns_json_addsockaddr(struct json_object *obj, const char *addrkey,
		     const char *portkey, const isc_sockaddr_t *sa);
/*%<
 * Add 'sa' to 'obj' as two members: the address in presentation form as
 * the string 'addrkey' and the port as the integer 'portkey'.
 *
 * Requires:
 *\li	'obj', 'addrkey', 'portkey' and 'sa' are not NULL.
 */

struct json_object *
dns_json_envelope(struct json_object *events, const char *protocol,
		  const isc_sockaddr_t *peer, const isc_sockaddr_t *local);
/*%<
 * Create the top-level object of a MESSAGE line with the members that
 * describe the exchange: "type", "events" ('events', an array the
 * object takes over, when it is not NULL: what happened before the
 * exchange comes first), "socketFamily" ("INET" or "INET6"),
 * "socketProtocol" ('protocol': "UDP", "TCP", "DOT", "DOH" or "DOQ"),
 * "responseAddress"/"responsePort" from 'peer' and, when 'local' is not
 * NULL, "queryAddress"/"queryPort" from it.  The socket members are
 * omitted when 'peer' is neither IPv4 nor IPv6.
 *
 * Requires:
 *\li	'protocol' and 'peer' are not NULL.
 *
 * Returns:
 *\li	A new object owned by the caller.
 */

struct json_object *
dns_json_message(dns_message_t *msg, const isc_time_t *when, bool usec,
		 size_t length);
/*%<
 * Create the RFC 8427 object for the parsed message 'msg': the header
 * fields as integers with the mnemonic twins "Opcodename" and
 * "RCODEname" ("RCODE" is the 4-bit header field), the counts, the
 * "QNAME"/"QTYPE"/"QCLASS" members and their "*name" twins when the
 * message has a question, and one "<section>RRs" array per non-empty
 * section with one object per record ("NAME", "TYPE", "TYPEname",
 * "CLASS", "CLASSname", "TTL" and "rdata<TYPEname>" holding the
 * presentation form).  Question entries have no "TTL" and no rdata.
 * The TSIG and SIG(0) records are appended to "additionalRRs" in wire
 * order.  The OPT record is not listed; its decoded form is the "EDNS"
 * member ("version", "flags", "rcode", "udpsize" and the "options" list
 * of {"code", "name", "value"} objects), following
 * draft-peltan-edns-presentation-format.  An OPT the parser rejected as
 * the message's EDNS record stays in its section as a record with
 * "RDLENGTH" and "RDATAHEX".
 *
 * When 'when' is not NULL it is emitted as "dateString" (RFC 3339, UTC)
 * and "dateSeconds", with microsecond precision if 'usec' is true and
 * millisecond precision otherwise.  When 'length' is not 0 it is
 * emitted as "messageLength".
 *
 * Requires:
 *\li	'msg' is a valid message.
 *
 * Returns:
 *\li	A new object owned by the caller.
 */

void
dns_json_addname(struct json_object *obj, const char *key,
		 const dns_name_t *name);
void
dns_json_addrdatatype(struct json_object *obj, const char *key,
		      const char *namekey, dns_rdatatype_t type);
void
dns_json_addrdataclass(struct json_object *obj, const char *key,
		       const char *namekey, dns_rdataclass_t rdclass);
void
dns_json_addrcode(struct json_object *obj, const char *key, const char *namekey,
		  dns_rcode_t rcode);
/*%<
 * Add the members dns_json_message() uses for a name (its presentation
 * form as the string 'key'), a type, class or rcode (the integer 'key'
 * and its mnemonic as the string 'namekey'; a decimal string where IANA
 * has no mnemonic), for building partial message objects.
 *
 * Requires:
 *\li	'obj', 'key', 'namekey' and 'name' are not NULL.
 */

void
dns_json_addrdataset(struct json_object **arrayp, isc_mem_t *mctx,
		     const dns_name_t *owner, dns_rdataset_t *rdataset,
		     bool ttl);
/*%<
 * Append one RFC 8427 resource record object per record of 'rdataset',
 * owned by 'owner', to '*arrayp', creating the array on the first record
 * when '*arrayp' is NULL.  The objects have a "TTL" member only when
 * 'ttl' is true.
 *
 * Requires:
 *\li	'arrayp', 'mctx', 'owner' and 'rdataset' are not NULL.
 */

struct json_object *
dns_json_error(const char *format, ...) ISC_FORMAT_PRINTF(1, 2);
struct json_object *
dns_json_errorv(const char *format, va_list args) ISC_FORMAT_PRINTF(1, 0);
/*%<
 * Create an ERROR line: {"type": "ERROR", "error": {"text": <text>}},
 * where <text> is the printf-formatted message.
 *
 * Requires:
 *\li	'format' is not NULL.
 *
 * Returns:
 *\li	A new object owned by the caller.
 */

#endif /* HAVE_JSON_C */
