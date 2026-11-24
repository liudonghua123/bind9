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

#include <inttypes.h>
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>
#include <json_tokener.h>

#include <isc/buffer.h>
#include <isc/hex.h>
#include <isc/lib.h>
#include <isc/netaddr.h>
#include <isc/sockaddr.h>
#include <isc/time.h>

#include <dns/lib.h>
#include <dns/message.h>
#include <dns/rdatalist.h>

#include "../../lib/dns/json.c"

#include <tests/isc.h>

/*
 * A response header with one question and one additional record, the
 * question for a.example/IN/A, and the fixed part of an OPT record
 * advertising 1232 octets with no flags set.
 */
#define HEADER	 "1234 8180 0001 0000 0000 0001"
#define QUESTION "01 61 07 6578616d706c65 00 0001 0001"
#define OPT	 "00 0029 04d0 00000000"

typedef struct {
	unsigned char data[512];
	size_t length;
} wire_t;

/*
 * Convert base16 text, with optional spaces, to octets.
 */
static void
fromhex(const char *hex, wire_t *wire) {
	isc_buffer_t b;

	isc_buffer_init(&b, wire->data, sizeof(wire->data));
	assert_int_equal(isc_hex_decodestring(hex, &b), ISC_R_SUCCESS);
	wire->length = isc_buffer_usedlength(&b);
}

/*
 * Parse the message given as base16 text; 'wire' holds its octets and has
 * to outlive the message.
 */
static dns_message_t *
parse(const char *hex, wire_t *wire, unsigned int options,
      isc_result_t expected) {
	dns_message_t *msg = NULL;
	isc_result_t result;
	isc_buffer_t b;

	fromhex(hex, wire);
	isc_buffer_init(&b, wire->data, wire->length);
	isc_buffer_add(&b, wire->length);
	dns_message_create(isc_g_mctx, NULL, NULL, DNS_MESSAGE_INTENTPARSE,
			   &msg);
	result = dns_message_parse(msg, &b, options);
	if (result != expected) {
		fail_msg("dns_message_parse: %s", isc_result_totext(result));
	}
	return msg;
}

/*
 * Check that 'actual' is the JSON value written in 'expected', where the
 * strings may be quoted with apostrophes.  The order of the members of
 * an object does not matter.  'actual' is not consumed.
 */
static void
check_json(json_object *actual, const char *expected) {
	json_object *obj = json_tokener_parse(expected);

	assert_non_null(obj);
	if (!json_object_equal(actual, obj)) {
		fail_msg("got      %s\nexpected %s",
			 json_object_to_json_string_ext(actual,
							JSON_C_TO_STRING_PLAIN),
			 json_object_to_json_string_ext(
				 obj, JSON_C_TO_STRING_PLAIN));
	}
	json_object_put(obj);
}

/*
 * Check the member 'key' of 'obj' against 'expected'; NULL means that the
 * member has to be absent.
 */
static void
check_member(json_object *obj, const char *key, const char *expected) {
	json_object *member = NULL;

	if (expected == NULL) {
		if (json_object_object_get_ex(obj, key, &member)) {
			fail_msg("unexpected member %s: %s", key,
				 json_object_to_json_string(member));
		}
		return;
	}
	if (!json_object_object_get_ex(obj, key, &member)) {
		fail_msg("no member %s", key);
	}
	check_json(member, expected);
}

/*
 * The header of a query for a.example/IN/A, with the question members
 * and the question section; nothing else, as the message has no other
 * records, and neither a time nor a length was given.
 */
ISC_RUN_TEST_IMPL(message_query) {
	wire_t wire;
	dns_message_t *msg = parse("0001 0000 0001 0000 0000 0000" QUESTION,
				   &wire, 0, ISC_R_SUCCESS);
	json_object *obj = dns_json_message(msg, NULL, false, 0);

	check_json(obj, "{'ID':1,'QR':0,'Opcode':0,'Opcodename':'QUERY',"
			"'AA':0,'TC':0,'RD':0,'RA':0,'AD':0,'CD':0,"
			"'RCODE':0,'RCODEname':'NOERROR',"
			"'QDCOUNT':1,'ANCOUNT':0,'NSCOUNT':0,'ARCOUNT':0,"
			"'QNAME':'a.example.','QTYPE':1,'QTYPEname':'A',"
			"'QCLASS':1,'QCLASSname':'IN',"
			"'questionRRs':[{'NAME':'a.example.','TYPE':1,"
			"'TYPEname':'A','CLASS':1,'CLASSname':'IN'}]}");

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * Every header flag set, and an opcode and an RCODE that have no
 * mnemonic: these are named by their number.  A message without a
 * question has no question members.  The parser takes such a message
 * only when asked for its best effort.
 */
ISC_RUN_TEST_IMPL(message_header_without_mnemonics) {
	wire_t wire;
	dns_message_t *msg = parse("beef 9fbc 0000 0000 0000 0000", &wire,
				   DNS_MESSAGEPARSE_BESTEFFORT, ISC_R_SUCCESS);
	json_object *obj = dns_json_message(msg, NULL, false, 0);

	check_json(obj, "{'ID':48879,'QR':1,'Opcode':3,'Opcodename':'3',"
			"'AA':1,'TC':1,'RD':1,'RA':1,'AD':1,'CD':1,"
			"'RCODE':12,'RCODEname':'12',"
			"'QDCOUNT':0,'ANCOUNT':0,'NSCOUNT':0,'ARCOUNT':0}");

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * The time of the message is given with millisecond or microsecond
 * precision, as text and as a number with exactly as many decimals.
 */
ISC_RUN_TEST_IMPL(message_time_and_length) {
	wire_t wire;
	dns_message_t *msg = parse("0001 0000 0001 0000 0000 0000" QUESTION,
				   &wire, 0, ISC_R_SUCCESS);
	json_object *obj = NULL;
	isc_time_t when;

	isc_time_set(&when, 1700000000, 7654321);

	obj = dns_json_message(msg, &when, false, wire.length);
	check_member(obj, "dateString", "'2023-11-14T22:13:20.007Z'");
	check_member(obj, "messageLength", "27");
	assert_non_null(strstr(
		json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN),
		"\"dateSeconds\":1700000000.007,"));
	json_object_put(obj);

	obj = dns_json_message(msg, &when, true, wire.length);
	check_member(obj, "dateString", "'2023-11-14T22:13:20.007654Z'");
	assert_non_null(strstr(
		json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN),
		"\"dateSeconds\":1700000000.007654,"));
	json_object_put(obj);

	dns_message_detach(&msg);
}

/*
 * The records of each section: several records of one RRset, a type and
 * a class without a mnemonic, the largest TTL and empty rdata.
 */
ISC_RUN_TEST_IMPL(message_records) {
	wire_t wire;
	dns_message_t *msg =
		parse("1234 8400 0001 0002 0002 0001" QUESTION
		      /* a.example. 300 IN A 10.0.0.1 and 10.0.0.2 */
		      "c00c 0001 0001 0000012c 0004 0a000001"
		      "c00c 0001 0001 0000012c 0004 0a000002"
		      /* example. 2147483647 IN TYPE65280 \# 2 abcd */
		      "c00e ff00 0001 7fffffff 0002 abcd"
		      /* example. 0 IN TYPE65280, no rdata */
		      "c00e ff01 0001 00000000 0000"
		      /* b.example. 5 IN TXT "sl/ash" "q\"uote" */
		      "01 62 c00e 0010 0001 00000005 000e 06 736c2f617368"
		      "06 712275 6f7465",
		      &wire, 0, ISC_R_SUCCESS);
	json_object *obj = dns_json_message(msg, NULL, false, 0);

	check_member(obj, "ANCOUNT", "2");
	check_member(obj, "answerRRs",
		     "[{'NAME':'a.example.','TYPE':1,'TYPEname':'A',"
		     "'CLASS':1,'CLASSname':'IN','TTL':300,"
		     "'rdataA':'10.0.0.1'},"
		     "{'NAME':'a.example.','TYPE':1,'TYPEname':'A',"
		     "'CLASS':1,'CLASSname':'IN','TTL':300,"
		     "'rdataA':'10.0.0.2'}]");
	check_member(obj, "authorityRRs",
		     "[{'NAME':'example.','TYPE':65280,"
		     "'TYPEname':'TYPE65280','CLASS':1,'CLASSname':'IN',"
		     "'TTL':2147483647,'rdataTYPE65280':'\\\\# 2 ABCD'},"
		     "{'NAME':'example.','TYPE':65281,"
		     "'TYPEname':'TYPE65281','CLASS':1,'CLASSname':'IN',"
		     "'TTL':0,'rdataTYPE65281':''}]");
	check_member(obj, "additionalRRs",
		     "[{'NAME':'b.example.','TYPE':16,'TYPEname':'TXT',"
		     "'CLASS':1,'CLASSname':'IN','TTL':5,"
		     "'rdataTXT':'\\\"sl/ash\\\" \\\"q\\\\\\\"uote\\\"'}]");
	check_member(obj, "EDNS", NULL);

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * A TSIG record is the last record of the additional section, after
 * the records the parser left there.
 */
ISC_RUN_TEST_IMPL(message_tsig) {
	wire_t wire;
	dns_message_t *msg = parse("1234 8400 0001 0000 0000 0002" QUESTION
				   /* b.example. 5 IN A 10.0.0.3 */
				   "01 62 c00e 0001 0001 00000005 0004 0a000003"
				   /* key. 0 ANY TSIG hmac-sha256. ... BADTIME
				      with the time */
				   "03 6b6579 00 00fa 00ff 00000000 0027"
				   "0b 686d61632d736861323536 00"
				   "00006553f100 012c 0004 deadbeef 1234 0012"
				   "0006 00006553f100",
				   &wire, 0, ISC_R_SUCCESS);
	json_object *obj = dns_json_message(msg, NULL, false, 0);

	check_member(obj, "ARCOUNT", "2");
	check_member(obj, "additionalRRs",
		     "[{'NAME':'b.example.','TYPE':1,'TYPEname':'A',"
		     "'CLASS':1,'CLASSname':'IN','TTL':5,"
		     "'rdataA':'10.0.0.3'},"
		     "{'NAME':'key.','TYPE':250,'TYPEname':'TSIG',"
		     "'CLASS':255,'CLASSname':'ANY','TTL':0,"
		     "'rdataTSIG':'hmac-sha256. 1700000000 300 4 3q2+7w== "
		     "4660 BADTIME 6 AABlU/EA'}]");

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * The EDNS object of an OPT record without options.  The flags are
 * named from the DO bit on, by "BITn" where they have no name, and the
 * RCODE is the extended one while the header keeps its four bits.
 */
ISC_RUN_TEST_IMPL(edns_header) {
	wire_t wire;
	dns_message_t *msg = NULL;
	json_object *obj = NULL;

	/* BADVERS: extended RCODE 1 over header RCODE 0; EDNS version 2. */
	msg = parse("1234 8180 0001 0000 0000 0001" QUESTION
		    "00 0029 04d0 0102c001 0000",
		    &wire, 0, ISC_R_SUCCESS);
	obj = dns_json_message(msg, NULL, false, 0);
	check_member(obj, "RCODE", "0");
	check_member(obj, "RCODEname", "'NOERROR'");
	check_member(obj, "ARCOUNT", "1");
	check_member(obj, "additionalRRs", NULL);
	check_member(obj, "EDNS",
		     "{'version':2,'flags':['DO','CO','BIT15'],"
		     "'rcode':'BADVERS','udpsize':1232,'options':[]}");
	json_object_put(obj);
	dns_message_detach(&msg);

	/* An extended RCODE without a mnemonic, and no flags. */
	msg = parse("1234 818f 0001 0000 0000 0001" QUESTION
		    "00 0029 1000 ff000000 0000",
		    &wire, 0, ISC_R_SUCCESS);
	obj = dns_json_message(msg, NULL, false, 0);
	check_member(obj, "RCODE", "15");
	check_member(obj, "RCODEname", "'15'");
	check_member(obj, "EDNS",
		     "{'version':0,'flags':[],'rcode':'4095',"
		     "'udpsize':4096,'options':[]}");
	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * The options are listed in the order they have in the record, repeated
 * ones included.  Each has its contents as base16, except padding of
 * zeros, and a decoded value where the contents have a readable form.
 */
ISC_RUN_TEST_IMPL(edns_options) {
	wire_t wire;
	dns_message_t *msg = parse(HEADER QUESTION OPT "0023"
						       "0003 0003 6e7333"
						       "fde9 0002 0102"
						       "0003 0000"
						       "000c 0003 000000"
						       "000c 0002 00ff"
						       "0003 0001 78",
				   &wire, 0, ISC_R_SUCCESS);
	json_object *obj = dns_json_message(msg, NULL, false, 0);
	json_object *edns = NULL;

	assert_true(json_object_object_get_ex(obj, "EDNS", &edns));
	check_member(edns, "options",
		     "[{'code':3,'name':'NSID','valueHEX':'6E7333',"
		     "'value':{'TEXT':'ns3'}},"
		     "{'code':65001,'name':'OPT65001','valueHEX':'0102'},"
		     "{'code':3,'name':'NSID','valueHEX':''},"
		     "{'code':12,'name':'PADDING','value':{'LENGTH':3}},"
		     "{'code':12,'name':'PADDING','valueHEX':'00FF',"
		     "'value':{'LENGTH':2}},"
		     "{'code':3,'name':'NSID','valueHEX':'78',"
		     "'value':{'TEXT':'x'}}]");

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * An OPT record the parser does not take for the EDNS record of the
 * message, here because it is in the answer section, stays a record of
 * its section and is shown with its raw fields.
 */
ISC_RUN_TEST_IMPL(edns_rejected_opt_record) {
	wire_t wire;
	dns_message_t *msg = parse("1234 8180 0001 0001 0000 0000" QUESTION
				   "00 0029 04d0 00008000 0004 00030000",
				   &wire, DNS_MESSAGEPARSE_BESTEFFORT,
				   DNS_R_RECOVERABLE);
	json_object *obj = dns_json_message(msg, NULL, false, 0);

	check_member(obj, "answerRRs",
		     "[{'NAME':'.','TYPE':41,'TYPEname':'OPT',"
		     "'CLASS':1232,'TTL':32768,'RDLENGTH':4,"
		     "'RDATAHEX':'00030000'}]");
	check_member(obj, "EDNS", NULL);

	json_object_put(obj);
	dns_message_detach(&msg);
}

/*
 * The decoded value of each option, and the contents that have none:
 * those of a wrong length or form, and those no more readable than
 * their base16.
 */
ISC_RUN_TEST_IMPL(edns_option_values) {
	static const struct {
		uint16_t code;
		const char *hex;
		const char *expected;
	} tests[] = {
		/* NSID is shown as text only where it is text. */
		{ DNS_OPT_NSID, "6e7333", "{'TEXT':'ns3'}" },
		{ DNS_OPT_NSID, "c3a9", "{'TEXT':'\\u00e9'}" },
		{ DNS_OPT_NSID, "6e0a", NULL },
		{ DNS_OPT_NSID, "6e7f", NULL },
		{ DNS_OPT_NSID, "ff", NULL },

		/* A client cookie, alone or with a server cookie. */
		{ DNS_OPT_COOKIE, "0102030405060708",
		  "{'CLIENT':'0102030405060708'}" },
		{ DNS_OPT_COOKIE, "0102030405060708 a1a2a3a4a5a6a7a8",
		  "{'CLIENT':'0102030405060708',"
		  "'SERVER':'A1A2A3A4A5A6A7A8'}" },
		{ DNS_OPT_COOKIE,
		  "0102030405060708"
		  "a1a2a3a4a5a6a7a8a1a2a3a4a5a6a7a8"
		  "a1a2a3a4a5a6a7a8a1a2a3a4a5a6a7a8",
		  "{'CLIENT':'0102030405060708',"
		  "'SERVER':'A1A2A3A4A5A6A7A8A1A2A3A4A5A6A7A8"
		  "A1A2A3A4A5A6A7A8A1A2A3A4A5A6A7A8'}" },
		{ DNS_OPT_COOKIE, "01020304050607", NULL },
		{ DNS_OPT_COOKIE, "0102030405060708 a1a2a3a4a5a6a7", NULL },
		{ DNS_OPT_COOKIE,
		  "0102030405060708"
		  "a1a2a3a4a5a6a7a8a1a2a3a4a5a6a7a8"
		  "a1a2a3a4a5a6a7a8a1a2a3a4a5a6a7a8 ff",
		  NULL },

		/* ECS: the address, padded with zeros, and both lengths. */
		{ DNS_OPT_CLIENT_SUBNET, "0001 18 00 0a0001",
		  "{'ADDRESS':'10.0.1.0','SOURCE':24,'SCOPE':0}" },
		{ DNS_OPT_CLIENT_SUBNET, "0001 20 10 0a000102",
		  "{'ADDRESS':'10.0.1.2','SOURCE':32,'SCOPE':16}" },
		{ DNS_OPT_CLIENT_SUBNET, "0002 38 30 20010db8000001",
		  "{'ADDRESS':'2001:db8:0:100::','SOURCE':56,'SCOPE':48}" },
		{ DNS_OPT_CLIENT_SUBNET, "0000 00 00",
		  "{'ADDRESS':'0','SOURCE':0,'SCOPE':0}" },
		{ DNS_OPT_CLIENT_SUBNET, "0001 00 00",
		  "{'ADDRESS':'0.0.0.0','SOURCE':0,'SCOPE':0}" },
		{ DNS_OPT_CLIENT_SUBNET, "0001 18", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0001 18 00 0a00", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0001 18 00 0a000102", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0001 21 00 0a00010200", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0001 18 21 0a0001", NULL },
		{ DNS_OPT_CLIENT_SUBNET,
		  "0002 81 00 20010db8000000000000000000000000 00", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0000 08 00 0a", NULL },
		{ DNS_OPT_CLIENT_SUBNET, "0003 08 00 0a", NULL },

		/* Integers of a fixed length. */
		{ DNS_OPT_EXPIRE, "ffffffff", "{'EXPIRE':4294967295}" },
		{ DNS_OPT_EXPIRE, "000001", NULL },
		{ DNS_OPT_EXPIRE, "0000000100", NULL },
		{ DNS_OPT_TCP_KEEPALIVE, "ffff", "{'TIMEOUT':65535}" },
		{ DNS_OPT_TCP_KEEPALIVE, "01", NULL },
		{ DNS_OPT_CLIENT_TAG, "0102", "{'TAG':258}" },
		{ DNS_OPT_CLIENT_TAG, "010203", NULL },
		{ DNS_OPT_SERVER_TAG, "ffff", "{'TAG':65535}" },
		{ DNS_OPT_SERVER_TAG, "01", NULL },

		/* Padding is described by its length whatever it holds. */
		{ DNS_OPT_PAD, "0000", "{'LENGTH':2}" },
		{ DNS_OPT_PAD, "00ff00", "{'LENGTH':3}" },

		/* EDE: the code, its meaning where known, the text. */
		{ DNS_OPT_EDE, "0012", "{'CODE':18,'Purpose':'Prohibited'}" },
		{ DNS_OPT_EDE, "0012 6e6f",
		  "{'CODE':18,'Purpose':'Prohibited','TEXT':'no'}" },
		{ DNS_OPT_EDE, "ffff 6e6f", "{'CODE':65535,'TEXT':'no'}" },
		{ DNS_OPT_EDE, "00", NULL },
		{ DNS_OPT_EDE, "0012 6e00", NULL },
		{ DNS_OPT_EDE, "0012 ff", NULL },

		/* Lists of algorithm numbers and of key tags. */
		{ DNS_OPT_DAU, "080d0f", "{'ALGORITHMS':[8,13,15]}" },
		{ DNS_OPT_DHU, "02", "{'ALGORITHMS':[2]}" },
		{ DNS_OPT_N3U, "01ff", "{'ALGORITHMS':[1,255]}" },
		{ DNS_OPT_KEY_TAG, "0001 ffff", "{'TAGS':[1,65535]}" },
		{ DNS_OPT_KEY_TAG, "0001 ff", NULL },

		/* A name in wire form, with nothing after it. */
		{ DNS_OPT_CHAIN, "07 6578616d706c65 00",
		  "{'TRUST-POINT':'example.'}" },
		{ DNS_OPT_CHAIN, "00", "{'TRUST-POINT':'.'}" },
		{ DNS_OPT_CHAIN, "07 6578616d706c65", NULL },
		{ DNS_OPT_CHAIN, "07 6578616d706c65 00 00", NULL },
		{ DNS_OPT_CHAIN, "c00c", NULL },
		{ DNS_OPT_REPORT_CHANNEL, "02 6572 07 6578616d706c65 00",
		  "{'AGENT':'er.example.'}" },
		{ DNS_OPT_REPORT_CHANNEL, "02 65", NULL },

		/* UL: the lease and, optionally, the key lease. */
		{ DNS_OPT_UL, "00000e10", "{'LEASE':3600}" },
		{ DNS_OPT_UL, "00000e10 ffffffff",
		  "{'LEASE':3600,'KEY-LEASE':4294967295}" },
		{ DNS_OPT_UL, "00000e", NULL },
		{ DNS_OPT_UL, "00000e10 ff", NULL },

		/*
		 * ZONEVERSION: a SOA serial is a number, any other version
		 * is base16; the zone is named where the label count fits
		 * the question name, a.example.
		 */
		{ DNS_OPT_ZONEVERSION, "01 00 ffffffff",
		  "{'LABELCOUNT':1,'TYPE':0,'VERSION':4294967295,"
		  "'ZONE':'example.'}" },
		{ DNS_OPT_ZONEVERSION, "02 00 00000001",
		  "{'LABELCOUNT':2,'TYPE':0,'VERSION':1,"
		  "'ZONE':'a.example.'}" },
		{ DNS_OPT_ZONEVERSION, "00 00 00000001",
		  "{'LABELCOUNT':0,'TYPE':0,'VERSION':1,'ZONE':'.'}" },
		{ DNS_OPT_ZONEVERSION, "03 00 00000001",
		  "{'LABELCOUNT':3,'TYPE':0,'VERSION':1}" },
		{ DNS_OPT_ZONEVERSION, "01 00 000001",
		  "{'LABELCOUNT':1,'TYPE':0,'VERSION':'000001',"
		  "'ZONE':'example.'}" },
		{ DNS_OPT_ZONEVERSION, "01 01 00000001",
		  "{'LABELCOUNT':1,'TYPE':1,'VERSION':'00000001',"
		  "'ZONE':'example.'}" },
		{ DNS_OPT_ZONEVERSION, "01 01",
		  "{'LABELCOUNT':1,'TYPE':1,'VERSION':'',"
		  "'ZONE':'example.'}" },
		{ DNS_OPT_ZONEVERSION, "01", NULL },

		/* Options without a decoded form. */
		{ DNS_OPT_LLQ, "0001", NULL },
		{ 65001, "0102", NULL },
	};
	wire_t wire;
	dns_message_t *msg = parse("0001 0000 0001 0000 0000 0000" QUESTION,
				   &wire, 0, ISC_R_SUCCESS);

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		wire_t data;
		json_object *value = NULL;

		fromhex(tests[i].hex, &data);
		value = opt_value(msg, tests[i].code, data.data, data.length);
		if (tests[i].expected == NULL) {
			if (value != NULL) {
				fail_msg("option %u '%s': unexpected value %s",
					 tests[i].code, tests[i].hex,
					 json_object_to_json_string(value));
			}
			continue;
		}
		if (value == NULL) {
			fail_msg("option %u '%s': no value", tests[i].code,
				 tests[i].hex);
		}
		check_json(value, tests[i].expected);
		json_object_put(value);
	}

	/* An empty option has no value, whichever option it is. */
	for (unsigned int code = 0; code < 32; code++) {
		assert_null(opt_value(msg, code, wire.data, 0));
	}

	dns_message_detach(&msg);
}

/*
 * The name of every option that has one, and "OPTn" for the rest; LLQ
 * is deliberately among the rest.
 */
ISC_RUN_TEST_IMPL(edns_option_names) {
	static const struct {
		uint16_t code;
		const char *name;
	} tests[] = {
		{ 0, "OPT0" },
		{ DNS_OPT_LLQ, "OPT1" },
		{ DNS_OPT_UL, "UL" },
		{ DNS_OPT_NSID, "NSID" },
		{ 4, "OPT4" },
		{ DNS_OPT_DAU, "DAU" },
		{ DNS_OPT_DHU, "DHU" },
		{ DNS_OPT_N3U, "N3U" },
		{ DNS_OPT_CLIENT_SUBNET, "ECS" },
		{ DNS_OPT_EXPIRE, "EXPIRE" },
		{ DNS_OPT_COOKIE, "COOKIE" },
		{ DNS_OPT_TCP_KEEPALIVE, "KEEPALIVE" },
		{ DNS_OPT_PAD, "PADDING" },
		{ DNS_OPT_CHAIN, "CHAIN" },
		{ DNS_OPT_KEY_TAG, "KEYTAG" },
		{ DNS_OPT_EDE, "EDE" },
		{ DNS_OPT_CLIENT_TAG, "CLIENT-TAG" },
		{ DNS_OPT_SERVER_TAG, "SERVER-TAG" },
		{ DNS_OPT_REPORT_CHANNEL, "REPORT" },
		{ DNS_OPT_ZONEVERSION, "ZONEVERSION" },
		{ 65535, "OPT65535" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		char buf[sizeof("OPT65535")];

		assert_string_equal(
			opt_mnemonic(tests[i].code, buf, sizeof(buf)),
			tests[i].name);
	}
}

/*
 * The envelope of a MESSAGE line: the family and both addresses with
 * their ports as members of their own, the local address only when
 * there is one, and the events when there are any.
 */
ISC_RUN_TEST_IMPL(envelope) {
	isc_sockaddr_t peer, local;
	struct in_addr in;
	struct in6_addr in6;
	json_object *obj = NULL, *events = NULL;

	assert_int_equal(inet_pton(AF_INET, "10.53.0.3", &in), 1);
	isc_sockaddr_fromin(&peer, &in, 53);
	assert_int_equal(inet_pton(AF_INET, "10.53.0.1", &in), 1);
	isc_sockaddr_fromin(&local, &in, 65535);

	obj = dns_json_envelope(NULL, "UDP", &peer, &local);
	check_json(obj, "{'type':'MESSAGE','socketFamily':'INET',"
			"'socketProtocol':'UDP',"
			"'responseAddress':'10.53.0.3','responsePort':53,"
			"'queryAddress':'10.53.0.1','queryPort':65535}");
	json_object_put(obj);

	assert_int_equal(inet_pton(AF_INET6, "fd92:7065:b8e:ffff::3", &in6), 1);
	isc_sockaddr_fromin6(&peer, &in6, 853);
	events = json_tokener_parse("[{'type':'X','text':'y'}]");
	assert_non_null(events);

	obj = dns_json_envelope(events, "DOT", &peer, NULL);
	check_json(obj, "{'type':'MESSAGE',"
			"'events':[{'type':'X','text':'y'}],"
			"'socketFamily':'INET6','socketProtocol':'DOT',"
			"'responseAddress':'fd92:7065:b8e:ffff::3',"
			"'responsePort':853}");
	json_object_put(obj);
}

/*
 * An ERROR line has the formatted text, cut at the size of the buffer
 * it is formatted in.
 */
ISC_RUN_TEST_IMPL(error) {
	char text[2048];
	json_object *obj = NULL, *error = NULL, *member = NULL;

	obj = dns_json_error("%s: %d \"quoted\"", "failed", 5);
	check_json(obj, "{'type':'ERROR',"
			"'error':{'text':'failed: 5 \\\"quoted\\\"'}}");
	json_object_put(obj);

	memset(text, 'x', sizeof(text) - 1);
	text[sizeof(text) - 1] = '\0';
	obj = dns_json_error("%s", text);
	assert_true(json_object_object_get_ex(obj, "error", &error));
	assert_true(json_object_object_get_ex(error, "text", &member));
	assert_int_equal(json_object_get_string_len(member), 1023);
	json_object_put(obj);
}

/*
 * An object is written as one line, with nothing escaped but the quote,
 * the backslash and the control characters, and with non-ASCII text as
 * it is.
 */
ISC_RUN_TEST_IMPL(writeline) {
	static const char expected[] =
		"{\"a\":\"b/c \\\"d\\\" \\\\e \\n \xc3\xa9\",\"f\":[1,{}]}\n"
		"{}\n";
	char text[sizeof(expected) + 1] = { 0 };
	json_object *obj = json_object_new_object();
	json_object *array = json_object_new_array();
	FILE *fp = tmpfile();

	assert_non_null(fp);

	json_object_object_add(
		obj, "a", json_object_new_string("b/c \"d\" \\e \n \xc3\xa9"));
	json_object_array_add(array, json_object_new_int(1));
	json_object_array_add(array, json_object_new_object());
	json_object_object_add(obj, "f", array);

	dns_json_writeline(fp, obj);
	dns_json_writeline(fp, json_object_new_object());

	rewind(fp);
	assert_int_equal(fread(text, 1, sizeof(text), fp),
			 sizeof(expected) - 1);
	assert_string_equal(text, expected);
	fclose(fp);
}

/*
 * The members the tools add on their own: a name, a type, a class and
 * an RCODE, each number with its mnemonic or, where it has none, with
 * itself as a string.
 */
ISC_RUN_TEST_IMPL(members) {
	json_object *obj = json_object_new_object();

	dns_json_addname(obj, "root", dns_rootname);
	dns_json_addrdatatype(obj, "T1", "T1name", dns_rdatatype_aaaa);
	dns_json_addrdatatype(obj, "T2", "T2name", 65280);
	dns_json_addrdataclass(obj, "C1", "C1name", dns_rdataclass_chaos);
	dns_json_addrdataclass(obj, "C2", "C2name", 4660);
	dns_json_addrcode(obj, "R1", "R1name", dns_rcode_nxdomain);
	dns_json_addrcode(obj, "R2", "R2name", dns_rcode_badvers);
	dns_json_addrcode(obj, "R3", "R3name", 4095);

	check_json(obj, "{'root':'.',"
			"'T1':28,'T1name':'AAAA',"
			"'T2':65280,'T2name':'TYPE65280',"
			"'C1':3,'C1name':'CH',"
			"'C2':4660,'C2name':'CLASS4660',"
			"'R1':3,'R1name':'NXDOMAIN',"
			"'R2':16,'R2name':'BADVERS',"
			"'R3':4095,'R3name':'4095'}");

	json_object_put(obj);
}

/*
 * The records of an rdataset are appended to an array that is created
 * with the first of them, with or without their TTL.
 */
ISC_RUN_TEST_IMPL(rdataset) {
	unsigned char data[][4] = { { 10, 0, 0, 1 }, { 10, 0, 0, 2 } };
	dns_rdata_t rdata[2] = { DNS_RDATA_INIT, DNS_RDATA_INIT };
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	json_object *array = NULL;

	dns_rdatalist_init(&rdatalist);
	rdatalist.type = dns_rdatatype_a;
	rdatalist.rdclass = dns_rdataclass_in;
	rdatalist.ttl = 3600;
	for (size_t i = 0; i < ARRAY_SIZE(rdata); i++) {
		isc_region_t r = { .base = data[i], .length = sizeof(data[i]) };

		dns_rdata_fromregion(&rdata[i], dns_rdataclass_in,
				     dns_rdatatype_a, &r);
		ISC_LIST_APPEND(rdatalist.rdata, &rdata[i], link);
	}
	dns_rdatalist_tordataset(&rdatalist, &rdataset);

	dns_json_addrdataset(&array, isc_g_mctx, dns_rootname, &rdataset, true);
	assert_non_null(array);
	check_json(array, "[{'NAME':'.','TYPE':1,'TYPEname':'A','CLASS':1,"
			  "'CLASSname':'IN','TTL':3600,'rdataA':'10.0.0.1'},"
			  "{'NAME':'.','TYPE':1,'TYPEname':'A','CLASS':1,"
			  "'CLASSname':'IN','TTL':3600,'rdataA':'10.0.0.2'}]");

	dns_json_addrdataset(&array, isc_g_mctx, dns_rootname, &rdataset,
			     false);
	assert_int_equal(json_object_array_length(array), 4);
	check_json(json_object_array_get_idx(array, 3),
		   "{'NAME':'.','TYPE':1,'TYPEname':'A','CLASS':1,"
		   "'CLASSname':'IN','rdataA':'10.0.0.2'}");

	json_object_put(array);
	dns_rdataset_disassociate(&rdataset);
}

ISC_TEST_LIST_START

ISC_TEST_ENTRY(message_query)
ISC_TEST_ENTRY(message_header_without_mnemonics)
ISC_TEST_ENTRY(message_time_and_length)
ISC_TEST_ENTRY(message_records)
ISC_TEST_ENTRY(message_tsig)
ISC_TEST_ENTRY(edns_header)
ISC_TEST_ENTRY(edns_options)
ISC_TEST_ENTRY(edns_rejected_opt_record)
ISC_TEST_ENTRY(edns_option_values)
ISC_TEST_ENTRY(edns_option_names)
ISC_TEST_ENTRY(envelope)
ISC_TEST_ENTRY(error)
ISC_TEST_ENTRY(writeline)
ISC_TEST_ENTRY(members)
ISC_TEST_ENTRY(rdataset)

ISC_TEST_LIST_END

ISC_TEST_MAIN
