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

#include <json_object.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <isc/net.h>
#include <isc/sockaddr.h>
#include <isc/util.h>

#include <dns/json.h>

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
