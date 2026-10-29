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

/*! \file */

#include <inttypes.h>
#include <json_object.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <isc/buffer.h>
#include <isc/mem.h>
#include <isc/net.h>
#include <isc/sockaddr.h>
#include <isc/time.h>
#include <isc/util.h>

#include <dns/json.h>
#include <dns/message.h>
#include <dns/name.h>
#include <dns/opcode.h>
#include <dns/rcode.h>
#include <dns/rdata.h>
#include <dns/rdataclass.h>
#include <dns/rdataset.h>
#include <dns/rdatatype.h>

void
dns_json_writeline(FILE *fp, json_object *obj) {
	REQUIRE(fp != NULL);
	REQUIRE(obj != NULL);

	fprintf(fp, "%s\n",
		json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN));
	fflush(fp);
	json_object_put(obj);
}

void
dns_json_addsockaddr(json_object *obj, const char *addrkey, const char *portkey,
		     const isc_sockaddr_t *sa) {
	char buf[ISC_SOCKADDR_FORMATSIZE];
	char *hash;

	REQUIRE(obj != NULL);
	REQUIRE(addrkey != NULL);
	REQUIRE(portkey != NULL);
	REQUIRE(sa != NULL);

	/*
	 * isc_sockaddr_format() appends "#port"; the port is a member of
	 * its own.
	 */
	isc_sockaddr_format(sa, buf, sizeof(buf));
	hash = strchr(buf, '#');
	if (hash != NULL) {
		*hash = '\0';
	}

	json_object_object_add(obj, addrkey, json_object_new_string(buf));
	json_object_object_add(obj, portkey,
			       json_object_new_int(isc_sockaddr_getport(sa)));
}

json_object *
dns_json_envelope(const char *protocol, const isc_sockaddr_t *peer,
		  const isc_sockaddr_t *local) {
	json_object *obj = NULL;
	int pf;

	REQUIRE(protocol != NULL);
	REQUIRE(peer != NULL);

	obj = json_object_new_object();
	json_object_object_add(obj, "type", json_object_new_string("MESSAGE"));

	pf = isc_sockaddr_pf(peer);
	if (pf == PF_INET || pf == PF_INET6) {
		json_object_object_add(
			obj, "socketFamily",
			json_object_new_string(pf == PF_INET ? "INET"
							     : "INET6"));
		json_object_object_add(obj, "socketProtocol",
				       json_object_new_string(protocol));
		dns_json_addsockaddr(obj, "responseAddress", "responsePort",
				     peer);
	}

	if (local != NULL) {
		dns_json_addsockaddr(obj, "queryAddress", "queryPort", local);
	}

	return obj;
}

/*
 * A JSON string holding the used region of 'b'.
 */
static json_object *
buffer_string(isc_buffer_t *b) {
	return json_object_new_string_len(isc_buffer_base(b),
					  isc_buffer_usedlength(b));
}

static void
add_bit(json_object *obj, const char *key, unsigned int flags,
	unsigned int bit) {
	json_object_object_add(obj, key,
			       json_object_new_int((flags & bit) != 0 ? 1 : 0));
}

static void
add_name(json_object *obj, const char *key, const dns_name_t *name) {
	char text[DNS_NAME_FORMATSIZE];
	isc_buffer_t b;

	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_name_totext(name, 0, &b) == ISC_R_SUCCESS);
	json_object_object_add(obj, key, buffer_string(&b));
}

/*
 * Add 'value' as the integer 'key' and its mnemonic as the string
 * 'namekey'.  Where IANA has no mnemonic, BIND's text functions produce
 * "RESERVEDn"; the mnemonic member is then the decimal number as a string.
 */
static void
add_mnemonic(json_object *obj, const char *key, const char *namekey,
	     unsigned int value, isc_buffer_t *text) {
	json_object_object_add(obj, key, json_object_new_int(value));
	if (isc_buffer_usedlength(text) >= 8 &&
	    strncmp(isc_buffer_base(text), "RESERVED", 8) == 0)
	{
		char decimal[sizeof("4294967295")];
		snprintf(decimal, sizeof(decimal), "%u", value);
		json_object_object_add(obj, namekey,
				       json_object_new_string(decimal));
	} else {
		json_object_object_add(obj, namekey, buffer_string(text));
	}
}

static void
add_rdatatype(json_object *obj, const char *key, const char *namekey,
	      dns_rdatatype_t type) {
	char text[DNS_RDATATYPE_FORMATSIZE];
	isc_buffer_t b;

	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_rdatatype_totext(type, &b) == ISC_R_SUCCESS);
	add_mnemonic(obj, key, namekey, type, &b);
}

static void
add_rdataclass(json_object *obj, const char *key, const char *namekey,
	       dns_rdataclass_t rdclass) {
	char text[DNS_RDATACLASS_FORMATSIZE];
	isc_buffer_t b;

	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_rdataclass_totext(rdclass, &b) == ISC_R_SUCCESS);
	add_mnemonic(obj, key, namekey, rdclass, &b);
}

/*
 * The presentation form of 'rdata' on one line.  The buffer grows until
 * the text fits.
 */
static json_object *
rdata_string(isc_mem_t *mctx, dns_rdata_t *rdata) {
	isc_buffer_t *b = NULL;
	unsigned int size = 1024;
	isc_result_t result;
	json_object *str = NULL;

	for (;;) {
		isc_buffer_allocate(mctx, &b, size);
		result = dns_rdata_totext(rdata, NULL, b);
		if (result != ISC_R_NOSPACE) {
			break;
		}
		isc_buffer_free(&b);
		size *= 2;
	}
	RUNTIME_CHECK(result == ISC_R_SUCCESS);

	str = buffer_string(b);
	isc_buffer_free(&b);
	return str;
}

/*
 * One RFC 8427 resource record object.  'rdata' is NULL for a question
 * entry, which has no TTL and no rdata.
 */
static json_object *
json_rr(isc_mem_t *mctx, const dns_name_t *name, const dns_rdataset_t *rds,
	dns_rdata_t *rdata) {
	json_object *obj = json_object_new_object();

	add_name(obj, "NAME", name);
	add_rdatatype(obj, "TYPE", "TYPEname", rds->type);
	add_rdataclass(obj, "CLASS", "CLASSname", rds->rdclass);

	if (rdata != NULL) {
		char key[sizeof("rdata") + DNS_RDATATYPE_FORMATSIZE];
		json_object *typename = NULL;

		json_object_object_add(obj, "TTL",
				       json_object_new_int64(rds->ttl));

		RUNTIME_CHECK(
			json_object_object_get_ex(obj, "TYPEname", &typename));
		snprintf(key, sizeof(key), "rdata%s",
			 json_object_get_string(typename));
		json_object_object_add(obj, key, rdata_string(mctx, rdata));
	}

	return obj;
}

/*
 * Append one object per record of 'rds' to 'array', creating it on the
 * first record.
 */
static void
add_rdataset(json_object **arrayp, isc_mem_t *mctx, const dns_name_t *name,
	     dns_rdataset_t *rds) {
	DNS_RDATASET_FOREACH(rds) {
		dns_rdata_t rdata = DNS_RDATA_INIT;

		dns_rdataset_current(rds, &rdata);
		if (*arrayp == NULL) {
			*arrayp = json_object_new_array();
		}
		json_object_array_add(*arrayp,
				      json_rr(mctx, name, rds, &rdata));
	}
}

/*
 * The "<section>RRs" array of 'section', or NULL when it is empty.
 */
static json_object *
json_section(dns_message_t *msg, dns_section_t section) {
	json_object *array = NULL;

	MSG_SECTION_FOREACH(msg, section, name) {
		ISC_LIST_FOREACH(name->list, rds, link) {
			if (section == DNS_SECTION_QUESTION) {
				if (array == NULL) {
					array = json_object_new_array();
				}
				json_object_array_add(array,
						      json_rr(msg->mctx,
							      dns_name(name),
							      rds, NULL));
			} else {
				add_rdataset(&array, msg->mctx, dns_name(name),
					     rds);
			}
		}
	}

	return array;
}

static void
add_section(json_object *obj, const char *key, dns_message_t *msg,
	    dns_section_t section) {
	json_object *array = json_section(msg, section);

	if (section == DNS_SECTION_ADDITIONAL) {
		/*
		 * The parser detaches the SIG(0) and TSIG records from the
		 * section; they are ordinary records of it on the wire, in
		 * this order.
		 */
		const dns_name_t *owner = NULL;
		dns_rdataset_t *rds = NULL;

		rds = dns_message_getsig0(msg, &owner);
		if (rds != NULL) {
			add_rdataset(&array, msg->mctx, owner, rds);
		}
		rds = dns_message_gettsig(msg, &owner);
		if (rds != NULL) {
			add_rdataset(&array, msg->mctx, owner, rds);
		}
	}

	if (array != NULL) {
		json_object_object_add(obj, key, array);
	}
}

static void
add_time(json_object *obj, const isc_time_t *when, bool usec) {
	char text[64];
	uint32_t seconds = isc_time_seconds(when);
	uint32_t nanoseconds = isc_time_nanoseconds(when);

	if (usec) {
		isc_time_formatISO8601us(when, text, sizeof(text));
	} else {
		isc_time_formatISO8601ms(when, text, sizeof(text));
	}
	json_object_object_add(obj, "dateString", json_object_new_string(text));

	/*
	 * json-c prints doubles with %.17g, which would turn .275 into
	 * .27500009537; give it the text to print instead, with the same
	 * fraction as dateString.
	 */
	if (usec) {
		snprintf(text, sizeof(text), "%" PRIu32 ".%06" PRIu32, seconds,
			 nanoseconds / 1000);
	} else {
		snprintf(text, sizeof(text), "%" PRIu32 ".%03" PRIu32, seconds,
			 nanoseconds / 1000000);
	}
	json_object_object_add(
		obj, "dateSeconds",
		json_object_new_double_s(seconds + nanoseconds / 1e9, text));
}

json_object *
dns_json_message(dns_message_t *msg, const isc_time_t *when, bool usec,
		 size_t length) {
	json_object *obj = NULL;
	char text[sizeof("RESERVED15")];
	isc_buffer_t b;

	REQUIRE(DNS_MESSAGE_VALID(msg));

	obj = json_object_new_object();

	json_object_object_add(obj, "ID", json_object_new_int(msg->id));
	add_bit(obj, "QR", msg->flags, DNS_MESSAGEFLAG_QR);

	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_opcode_totext(msg->opcode, &b) == ISC_R_SUCCESS);
	add_mnemonic(obj, "Opcode", "Opcodename", msg->opcode, &b);

	add_bit(obj, "AA", msg->flags, DNS_MESSAGEFLAG_AA);
	add_bit(obj, "TC", msg->flags, DNS_MESSAGEFLAG_TC);
	add_bit(obj, "RD", msg->flags, DNS_MESSAGEFLAG_RD);
	add_bit(obj, "RA", msg->flags, DNS_MESSAGEFLAG_RA);
	add_bit(obj, "AD", msg->flags, DNS_MESSAGEFLAG_AD);
	add_bit(obj, "CD", msg->flags, DNS_MESSAGEFLAG_CD);

	/*
	 * msg->rcode carries the EDNS extended RCODE; the header field is
	 * its low four bits.
	 */
	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_rcode_totext(msg->rcode & 0x0f, &b) == ISC_R_SUCCESS);
	add_mnemonic(obj, "RCODE", "RCODEname", msg->rcode & 0x0f, &b);

	json_object_object_add(
		obj, "QDCOUNT",
		json_object_new_int(msg->counts[DNS_SECTION_QUESTION]));
	json_object_object_add(
		obj, "ANCOUNT",
		json_object_new_int(msg->counts[DNS_SECTION_ANSWER]));
	json_object_object_add(
		obj, "NSCOUNT",
		json_object_new_int(msg->counts[DNS_SECTION_AUTHORITY]));
	json_object_object_add(
		obj, "ARCOUNT",
		json_object_new_int(msg->counts[DNS_SECTION_ADDITIONAL]));

	if (dns_message_firstname(msg, DNS_SECTION_QUESTION) == ISC_R_SUCCESS) {
		dns_linkedname_t *name = NULL;
		dns_rdataset_t *rds = NULL;

		dns_message_currentname(msg, DNS_SECTION_QUESTION, &name);
		rds = ISC_LIST_HEAD(name->list);
		if (rds != NULL) {
			add_name(obj, "QNAME", dns_name(name));
			add_rdatatype(obj, "QTYPE", "QTYPEname", rds->type);
			add_rdataclass(obj, "QCLASS", "QCLASSname",
				       rds->rdclass);
		}
	}

	if (when != NULL) {
		add_time(obj, when, usec);
	}
	if (length != 0) {
		json_object_object_add(obj, "messageLength",
				       json_object_new_int64(length));
	}

	add_section(obj, "questionRRs", msg, DNS_SECTION_QUESTION);
	add_section(obj, "answerRRs", msg, DNS_SECTION_ANSWER);
	add_section(obj, "authorityRRs", msg, DNS_SECTION_AUTHORITY);
	add_section(obj, "additionalRRs", msg, DNS_SECTION_ADDITIONAL);

	return obj;
}

json_object *
dns_json_errorv(const char *format, va_list args) {
	char text[1024];
	json_object *obj = NULL;
	json_object *error = NULL;

	REQUIRE(format != NULL);

	vsnprintf(text, sizeof(text), format, args);

	obj = json_object_new_object();
	error = json_object_new_object();
	json_object_object_add(obj, "type", json_object_new_string("ERROR"));
	json_object_object_add(error, "text", json_object_new_string(text));
	json_object_object_add(obj, "error", error);

	return obj;
}

json_object *
dns_json_error(const char *format, ...) {
	va_list args;
	json_object *obj = NULL;

	va_start(args, format);
	obj = dns_json_errorv(format, args);
	va_end(args);

	return obj;
}
