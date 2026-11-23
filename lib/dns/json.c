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
#include <isc/hex.h>
#include <isc/mem.h>
#include <isc/net.h>
#include <isc/sockaddr.h>
#include <isc/string.h>
#include <isc/time.h>
#include <isc/utf8.h>
#include <isc/util.h>

#include <dns/ede.h>
#include <dns/fixedname.h>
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

	/*
	 * Only the quote and the backslash are escaped; json-c would
	 * otherwise write every slash of a name or of base64 rdata as "\/".
	 */
	fprintf(fp, "%s\n",
		json_object_to_json_string_ext(
			obj, JSON_C_TO_STRING_PLAIN |
				     JSON_C_TO_STRING_NOSLASHESCAPE));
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
dns_json_envelope(json_object *events, const char *protocol,
		  const isc_sockaddr_t *peer, const isc_sockaddr_t *local) {
	json_object *obj = NULL;
	int pf;

	REQUIRE(protocol != NULL);
	REQUIRE(peer != NULL);

	obj = json_object_new_object();
	json_object_object_add(obj, "type", json_object_new_string("MESSAGE"));
	if (events != NULL) {
		json_object_object_add(obj, "events", events);
	}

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
 * The mnemonic in 'text' as a JSON string.  Where IANA has no mnemonic,
 * BIND's text functions produce "RESERVEDn"; the result is then the
 * decimal 'value' as a string.
 */
static json_object *
mnemonic_string(isc_buffer_t *text, unsigned int value) {
	if (isc_buffer_usedlength(text) >= 8 &&
	    strncmp(isc_buffer_base(text), "RESERVED", 8) == 0)
	{
		char decimal[sizeof("4294967295")];
		snprintf(decimal, sizeof(decimal), "%u", value);
		return json_object_new_string(decimal);
	}
	return buffer_string(text);
}

/*
 * Add 'value' as the integer 'key' and its mnemonic as the string
 * 'namekey'.
 */
static void
add_mnemonic(json_object *obj, const char *key, const char *namekey,
	     unsigned int value, isc_buffer_t *text) {
	json_object_object_add(obj, key, json_object_new_int(value));
	json_object_object_add(obj, namekey, mnemonic_string(text, value));
}

/*
 * 'data' as an uppercase base16 string.
 */
static json_object *
hex_string(isc_mem_t *mctx, const unsigned char *data, size_t length) {
	isc_region_t r = { .base = UNCONST(data), .length = length };
	size_t size = length * 2 + 1;
	char *text = isc_mem_get(mctx, size);
	isc_buffer_t b;
	json_object *str = NULL;

	isc_buffer_init(&b, text, size);
	RUNTIME_CHECK(isc_hex_totext(&r, 0, "", &b) == ISC_R_SUCCESS);
	str = buffer_string(&b);
	isc_mem_put(mctx, text, size);
	return str;
}

/*
 * Whether 'data' is UTF-8 text without control characters, i.e. fit to
 * be shown as a string rather than as base16.
 */
static bool
is_text(const unsigned char *data, size_t length) {
	if (!isc_utf8_valid(data, length)) {
		return false;
	}
	for (size_t i = 0; i < length; i++) {
		if (data[i] < 0x20 || data[i] == 0x7f) {
			return false;
		}
	}
	return true;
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
 * entry, which has no TTL and no rdata.  "TTL" is left out when 'ttl' is
 * false, for records that have none of their own.
 *
 * An OPT record that the parser did not accept as the message's EDNS
 * record (wrong owner or section, or a second OPT) stays an ordinary
 * record of its section and has no decoded form; it is shown as
 * draft-peltan-edns-presentation-format section 4 prescribes, with the
 * raw CLASS and TTL fields and the rdata as base16.
 */
static json_object *
json_rr(isc_mem_t *mctx, const dns_name_t *name, const dns_rdataset_t *rds,
	dns_rdata_t *rdata, bool ttl) {
	json_object *obj = json_object_new_object();

	add_name(obj, "NAME", name);
	add_rdatatype(obj, "TYPE", "TYPEname", rds->type);

	if (rdata != NULL && rds->type == dns_rdatatype_opt) {
		json_object_object_add(obj, "CLASS",
				       json_object_new_int(rds->rdclass));
		json_object_object_add(obj, "TTL",
				       json_object_new_int64(rds->ttl));
		json_object_object_add(obj, "RDLENGTH",
				       json_object_new_int(rdata->length));
		json_object_object_add(
			obj, "RDATAHEX",
			hex_string(mctx, rdata->data, rdata->length));
		return obj;
	}

	add_rdataclass(obj, "CLASS", "CLASSname", rds->rdclass);

	if (rdata != NULL) {
		char key[sizeof("rdata") + DNS_RDATATYPE_FORMATSIZE];
		json_object *typename = NULL;

		if (ttl) {
			json_object_object_add(obj, "TTL",
					       json_object_new_int64(rds->ttl));
		}

		RUNTIME_CHECK(
			json_object_object_get_ex(obj, "TYPEname", &typename));
		snprintf(key, sizeof(key), "rdata%s",
			 json_object_get_string(typename));
		/*
		 * Empty rdata is the empty string whatever the type, also
		 * where the presentation form would be "\# 0".
		 */
		json_object_object_add(obj, key,
				       rdata->length == 0
					       ? json_object_new_string("")
					       : rdata_string(mctx, rdata));
	}

	return obj;
}

/*
 * Append one object per record of 'rds' to 'array', creating it on the
 * first record.
 */
static void
add_rdataset(json_object **arrayp, isc_mem_t *mctx, const dns_name_t *name,
	     dns_rdataset_t *rds, bool ttl) {
	DNS_RDATASET_FOREACH(rds) {
		dns_rdata_t rdata = DNS_RDATA_INIT;

		dns_rdataset_current(rds, &rdata);
		if (*arrayp == NULL) {
			*arrayp = json_object_new_array();
		}
		json_object_array_add(*arrayp,
				      json_rr(mctx, name, rds, &rdata, ttl));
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
				json_object_array_add(
					array,
					json_rr(msg->mctx, dns_name(name), rds,
						NULL, false));
			} else {
				add_rdataset(&array, msg->mctx, dns_name(name),
					     rds, true);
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
			add_rdataset(&array, msg->mctx, owner, rds, true);
		}
		rds = dns_message_gettsig(msg, &owner);
		if (rds != NULL) {
			add_rdataset(&array, msg->mctx, owner, rds, true);
		}
	}

	if (array != NULL) {
		json_object_object_add(obj, key, array);
	}
}

/*
 * EDNS option values.  Each decoder returns an object of named members,
 * or NULL when the option's contents do not have the expected form or
 * are no more readable than their base16; the option is then shown by
 * its "valueHEX" alone.  An empty option never reaches a decoder.
 */

static json_object *
opt_object(const char *key, json_object *member) {
	json_object *obj = json_object_new_object();

	json_object_object_add(obj, key, member);
	return obj;
}

static json_object *
opt_nsid(const unsigned char *data, size_t length) {
	if (!is_text(data, length)) {
		return NULL;
	}
	return opt_object(
		"TEXT", json_object_new_string_len((const char *)data, length));
}

static json_object *
opt_cookie(const unsigned char *data, size_t length, isc_mem_t *mctx) {
	json_object *obj = NULL;

	/* A client cookie alone, or with a server cookie of 8 to 32 octets. */
	if (length != 8 && (length < 16 || length > 40)) {
		return NULL;
	}
	obj = opt_object("CLIENT", hex_string(mctx, data, 8));
	if (length > 8) {
		json_object_object_add(obj, "SERVER",
				       hex_string(mctx, data + 8, length - 8));
	}
	return obj;
}

static json_object *
opt_ecs(const unsigned char *data, size_t length) {
	isc_buffer_t b;
	uint16_t family;
	uint8_t source, scope, addrbytes;
	unsigned char addr[16] = { 0 };
	char addrtext[INET6_ADDRSTRLEN];
	json_object *obj = NULL;

	if (length < 4) {
		return NULL;
	}
	isc_buffer_init(&b, UNCONST(data), length);
	isc_buffer_add(&b, length);
	family = isc_buffer_getuint16(&b);
	source = isc_buffer_getuint8(&b);
	scope = isc_buffer_getuint8(&b);
	addrbytes = (source + 7) / 8;
	if (isc_buffer_remaininglength(&b) != addrbytes ||
	    addrbytes > sizeof(addr))
	{
		return NULL;
	}
	memmove(addr, isc_buffer_current(&b), addrbytes);

	switch (family) {
	case 0:
		if (source != 0 || scope != 0) {
			return NULL;
		}
		strlcpy(addrtext, "0", sizeof(addrtext));
		break;
	case 1:
		if (source > 32 || scope > 32) {
			return NULL;
		}
		inet_ntop(AF_INET, addr, addrtext, sizeof(addrtext));
		break;
	case 2:
		if (source > 128 || scope > 128) {
			return NULL;
		}
		inet_ntop(AF_INET6, addr, addrtext, sizeof(addrtext));
		break;
	default:
		return NULL;
	}

	obj = opt_object("ADDRESS", json_object_new_string(addrtext));
	json_object_object_add(obj, "SOURCE", json_object_new_int(source));
	json_object_object_add(obj, "SCOPE", json_object_new_int(scope));
	return obj;
}

/*
 * An integer of 'expected_length' octets under 'key': CLIENT-TAG and
 * SERVER-TAG, and the non-empty form of EXPIRE (RFC 7314) and KEEPALIVE
 * (RFC 7828).
 */
static json_object *
opt_integer(const char *key, const unsigned char *data, size_t length,
	    size_t expected_length) {
	isc_buffer_t b;

	if (length != expected_length) {
		return NULL;
	}
	isc_buffer_init(&b, UNCONST(data), length);
	isc_buffer_add(&b, length);
	if (expected_length == 2) {
		return opt_object(
			key, json_object_new_int(isc_buffer_getuint16(&b)));
	}
	return opt_object(key, json_object_new_int64(isc_buffer_getuint32(&b)));
}

/*
 * Whether 'data' is all zero octets, as padding (RFC 7830) should be;
 * such padding is described by its length and its base16 is left out.
 */
static bool
is_zero(const unsigned char *data, size_t length) {
	for (size_t i = 0; i < length; i++) {
		if (data[i] != 0) {
			return false;
		}
	}
	return true;
}

static json_object *
opt_ede(const unsigned char *data, size_t length) {
	json_object *obj = NULL;
	uint16_t code;
	const char *purpose = NULL;

	if (length < 2) {
		return NULL;
	}
	if (length > 2 && !is_text(data + 2, length - 2)) {
		return NULL;
	}

	code = ((uint16_t)data[0] << 8) | data[1];
	obj = json_object_new_object();
	json_object_object_add(obj, "CODE", json_object_new_int(code));
	purpose = dns_ede_totext(code);
	if (purpose != NULL) {
		json_object_object_add(obj, "Purpose",
				       json_object_new_string(purpose));
	}
	if (length > 2) {
		json_object_object_add(
			obj, "TEXT",
			json_object_new_string_len((const char *)data + 2,
						   length - 2));
	}
	return obj;
}

/*
 * DAU, DHU, N3U (one octet each) and KEYTAG (two octets each): a list of
 * integers under 'key'.
 */
static json_object *
opt_integer_list(const char *key, const unsigned char *data, size_t length,
		 size_t item_length) {
	json_object *array = NULL;
	isc_buffer_t b;

	if (length % item_length != 0) {
		return NULL;
	}
	isc_buffer_init(&b, UNCONST(data), length);
	isc_buffer_add(&b, length);
	array = json_object_new_array();
	while (isc_buffer_remaininglength(&b) > 0) {
		json_object_array_add(
			array,
			json_object_new_int(
				item_length == 1 ? isc_buffer_getuint8(&b)
						 : isc_buffer_getuint16(&b)));
	}
	return opt_object(key, array);
}

/*
 * CHAIN (RFC 7901) and REPORT (RFC 9567): a domain name in wire form,
 * under 'key'.
 */
static json_object *
opt_name(const char *key, const unsigned char *data, size_t length) {
	dns_fixedname_t fixed;
	dns_name_t *name = dns_fixedname_initname(&fixed);
	char text[DNS_NAME_FORMATSIZE];
	isc_buffer_t b;

	isc_buffer_init(&b, UNCONST(data), length);
	isc_buffer_add(&b, length);
	isc_buffer_setactive(&b, length);
	if (dns_name_fromwire(name, &b, NULL, NULL) != ISC_R_SUCCESS ||
	    isc_buffer_activelength(&b) != 0)
	{
		return NULL;
	}
	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_name_totext(name, 0, &b) == ISC_R_SUCCESS);
	return opt_object(key, buffer_string(&b));
}

/*
 * UL (RFC 9664): LEASE and, when present, KEY-LEASE.
 */
static json_object *
opt_ul(const unsigned char *data, size_t length) {
	json_object *obj = NULL;
	isc_buffer_t b;

	if (length != 4 && length != 8) {
		return NULL;
	}
	isc_buffer_init(&b, UNCONST(data), length);
	isc_buffer_add(&b, length);
	obj = json_object_new_object();
	json_object_object_add(obj, "LEASE",
			       json_object_new_int64(isc_buffer_getuint32(&b)));
	if (length == 8) {
		json_object_object_add(
			obj, "KEY-LEASE",
			json_object_new_int64(isc_buffer_getuint32(&b)));
	}
	return obj;
}

/*
 * ZONEVERSION (RFC 9660): the label count, type and version, plus the
 * zone name when the question name allows deriving it.  The version is
 * the serial number when the type is SOA-SERIAL, base16 otherwise.
 */
static json_object *
opt_zoneversion(dns_message_t *msg, const unsigned char *data, size_t length) {
	json_object *obj = NULL;
	unsigned int labels, type;
	dns_linkedname_t *linkedname = NULL;
	dns_name_t *qname = NULL;

	if (length < 2) {
		return NULL;
	}
	labels = data[0];
	type = data[1];

	obj = json_object_new_object();
	json_object_object_add(obj, "LABELCOUNT", json_object_new_int(labels));
	json_object_object_add(obj, "TYPE", json_object_new_int(type));
	if (type == 0 && length == 6) {
		uint32_t serial = ((uint32_t)data[2] << 24) |
				  ((uint32_t)data[3] << 16) |
				  ((uint32_t)data[4] << 8) | data[5];
		json_object_object_add(obj, "VERSION",
				       json_object_new_int64(serial));
	} else {
		json_object_object_add(
			obj, "VERSION",
			hex_string(msg->mctx, data + 2, length - 2));
	}

	linkedname = ISC_LIST_HEAD(msg->sections[DNS_SECTION_QUESTION]);
	qname = (linkedname != NULL) ? dns_name(linkedname) : NULL;
	if (msg->counts[DNS_SECTION_QUESTION] == 1 && qname != NULL &&
	    dns_name_countlabels(qname) >= labels + 1)
	{
		dns_name_t suffix = DNS_NAME_INITEMPTY;
		dns_name_split(qname, labels + 1, NULL, &suffix);
		add_name(obj, "ZONE", &suffix);
	}
	return obj;
}

/*
 * The IANA mnemonic of option 'code' (draft-peltan section 14), or
 * "OPT<code>" where there is none.  LLQ is deprecated and has no
 * presentation format; it is shown as OPT1.
 */
static const char *
opt_mnemonic(uint16_t code, char *buf, size_t size) {
	static const char *names[] = {
		[DNS_OPT_UL] = "UL",
		[DNS_OPT_NSID] = "NSID",
		[DNS_OPT_DAU] = "DAU",
		[DNS_OPT_DHU] = "DHU",
		[DNS_OPT_N3U] = "N3U",
		[DNS_OPT_CLIENT_SUBNET] = "ECS",
		[DNS_OPT_EXPIRE] = "EXPIRE",
		[DNS_OPT_COOKIE] = "COOKIE",
		[DNS_OPT_TCP_KEEPALIVE] = "KEEPALIVE",
		[DNS_OPT_PAD] = "PADDING",
		[DNS_OPT_CHAIN] = "CHAIN",
		[DNS_OPT_KEY_TAG] = "KEYTAG",
		[DNS_OPT_EDE] = "EDE",
		[DNS_OPT_CLIENT_TAG] = "CLIENT-TAG",
		[DNS_OPT_SERVER_TAG] = "SERVER-TAG",
		[DNS_OPT_REPORT_CHANNEL] = "REPORT",
		[DNS_OPT_ZONEVERSION] = "ZONEVERSION",
	};

	if (code < ARRAY_SIZE(names) && names[code] != NULL) {
		return names[code];
	}
	snprintf(buf, size, "OPT%u", code);
	return buf;
}

/*
 * The decoded value of option 'code', or NULL when it has none: the
 * option is empty or unknown, or its contents do not have the expected
 * form.
 */
static json_object *
opt_value(dns_message_t *msg, uint16_t code, const unsigned char *data,
	  size_t length) {
	if (length == 0) {
		return NULL;
	}

	switch (code) {
	case DNS_OPT_NSID:
		return opt_nsid(data, length);
	case DNS_OPT_COOKIE:
		return opt_cookie(data, length, msg->mctx);
	case DNS_OPT_CLIENT_SUBNET:
		return opt_ecs(data, length);
	case DNS_OPT_EXPIRE:
		return opt_integer("EXPIRE", data, length, 4);
	case DNS_OPT_TCP_KEEPALIVE:
		return opt_integer("TIMEOUT", data, length, 2);
	case DNS_OPT_PAD:
		return opt_object("LENGTH", json_object_new_int(length));
	case DNS_OPT_EDE:
		return opt_ede(data, length);
	case DNS_OPT_DAU:
	case DNS_OPT_DHU:
	case DNS_OPT_N3U:
		return opt_integer_list("ALGORITHMS", data, length, 1);
	case DNS_OPT_KEY_TAG:
		return opt_integer_list("TAGS", data, length, 2);
	case DNS_OPT_CHAIN:
		return opt_name("TRUST-POINT", data, length);
	case DNS_OPT_REPORT_CHANNEL:
		return opt_name("AGENT", data, length);
	case DNS_OPT_UL:
		return opt_ul(data, length);
	case DNS_OPT_CLIENT_TAG:
	case DNS_OPT_SERVER_TAG:
		return opt_integer("TAG", data, length, 2);
	case DNS_OPT_ZONEVERSION:
		return opt_zoneversion(msg, data, length);
	default:
		return NULL;
	}
}

/*
 * The "EDNS" object: the decoded OPT record of 'msg', following
 * draft-peltan-edns-presentation-format for the header members, with the
 * options as an ordered list of {code, name, valueHEX, value} objects so
 * that repeated options survive.  "valueHEX" is the option's contents as
 * base16 and "value" its decoded members, present only when the option
 * has a human-readable form.
 * Nothing is added when the message has no OPT record.
 */
static void
add_edns(json_object *obj, dns_message_t *msg) {
	dns_rdataset_t *opt = dns_message_getopt(msg);
	json_object *edns = NULL, *flags = NULL, *options = NULL;
	char text[sizeof("RESERVED15")];
	isc_buffer_t b;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	isc_buffer_t optbuf;
	uint16_t extflags;

	if (opt == NULL) {
		return;
	}

	edns = json_object_new_object();
	json_object_object_add(edns, "version",
			       json_object_new_int((opt->ttl >> 16) & 0xff));

	/*
	 * Bits are counted from the DO bit as bit 0; DO and CO have names,
	 * every other set bit is "BITn".
	 */
	flags = json_object_new_array();
	extflags = opt->ttl & 0xffff;
	for (unsigned int bit = 0; bit < 16; bit++) {
		uint16_t mask = 0x8000 >> bit;
		if ((extflags & mask) == 0) {
			continue;
		}
		if (mask == DNS_MESSAGEEXTFLAG_DO) {
			json_object_array_add(flags,
					      json_object_new_string("DO"));
		} else if (mask == DNS_MESSAGEEXTFLAG_CO) {
			json_object_array_add(flags,
					      json_object_new_string("CO"));
		} else {
			char name[sizeof("BIT15")];
			snprintf(name, sizeof(name), "BIT%u", bit);
			json_object_array_add(flags,
					      json_object_new_string(name));
		}
	}
	json_object_object_add(edns, "flags", flags);

	/* The full extended RCODE; the header RCODE is its low four bits. */
	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_rcode_totext(msg->rcode, &b) == ISC_R_SUCCESS);
	json_object_object_add(edns, "rcode", mnemonic_string(&b, msg->rcode));

	json_object_object_add(edns, "udpsize",
			       json_object_new_int(opt->rdclass));

	options = json_object_new_array();
	if (dns_rdataset_first(opt) == ISC_R_SUCCESS) {
		dns_rdataset_current(opt, &rdata);
	}
	isc_buffer_init(&optbuf, rdata.data, rdata.length);
	isc_buffer_add(&optbuf, rdata.length);
	while (isc_buffer_remaininglength(&optbuf) != 0) {
		json_object *option = json_object_new_object();
		json_object *value = NULL;
		uint16_t code, length;
		const unsigned char *data = NULL;
		char namebuf[sizeof("OPT65535")];

		/* The parser has checked the option framing. */
		INSIST(isc_buffer_remaininglength(&optbuf) >= 4U);
		code = isc_buffer_getuint16(&optbuf);
		length = isc_buffer_getuint16(&optbuf);
		INSIST(isc_buffer_remaininglength(&optbuf) >= length);
		data = isc_buffer_current(&optbuf);
		isc_buffer_forward(&optbuf, length);

		json_object_object_add(option, "code",
				       json_object_new_int(code));
		json_object_object_add(
			option, "name",
			json_object_new_string(
				opt_mnemonic(code, namebuf, sizeof(namebuf))));
		if (code != DNS_OPT_PAD || length == 0 ||
		    !is_zero(data, length))
		{
			json_object_object_add(
				option, "valueHEX",
				hex_string(msg->mctx, data, length));
		}
		value = opt_value(msg, code, data, length);
		if (value != NULL) {
			json_object_object_add(option, "value", value);
		}
		json_object_array_add(options, option);
	}
	json_object_object_add(edns, "options", options);

	json_object_object_add(obj, "EDNS", edns);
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
	add_edns(obj, msg);

	return obj;
}

void
dns_json_addname(json_object *obj, const char *key, const dns_name_t *name) {
	REQUIRE(obj != NULL);
	REQUIRE(key != NULL);
	REQUIRE(name != NULL);

	add_name(obj, key, name);
}

void
dns_json_addrdatatype(json_object *obj, const char *key, const char *namekey,
		      dns_rdatatype_t type) {
	REQUIRE(obj != NULL);
	REQUIRE(key != NULL);
	REQUIRE(namekey != NULL);

	add_rdatatype(obj, key, namekey, type);
}

void
dns_json_addrdataclass(json_object *obj, const char *key, const char *namekey,
		       dns_rdataclass_t rdclass) {
	REQUIRE(obj != NULL);
	REQUIRE(key != NULL);
	REQUIRE(namekey != NULL);

	add_rdataclass(obj, key, namekey, rdclass);
}

void
dns_json_addrcode(json_object *obj, const char *key, const char *namekey,
		  dns_rcode_t rcode) {
	char text[sizeof("RESERVED15")];
	isc_buffer_t b;

	REQUIRE(obj != NULL);
	REQUIRE(key != NULL);
	REQUIRE(namekey != NULL);

	isc_buffer_init(&b, text, sizeof(text));
	RUNTIME_CHECK(dns_rcode_totext(rcode, &b) == ISC_R_SUCCESS);
	add_mnemonic(obj, key, namekey, rcode, &b);
}

void
dns_json_addrdataset(json_object **arrayp, isc_mem_t *mctx,
		     const dns_name_t *owner, dns_rdataset_t *rdataset,
		     bool ttl) {
	REQUIRE(arrayp != NULL);
	REQUIRE(mctx != NULL);
	REQUIRE(owner != NULL);
	REQUIRE(rdataset != NULL);

	add_rdataset(arrayp, mctx, owner, rdataset, ttl);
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
