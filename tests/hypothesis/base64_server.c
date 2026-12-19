/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 * SPDX-License-Identifier: MPL-2.0
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <isc/base64.h>
#include <isc/buffer.h>
#include <isc/lex.h>
#include <isc/lib.h>
#include <isc/mem.h>
#include <isc/util.h>

#include "base64.pb-c.h"

int
main(void) {
	isc_mem_t *mctx = NULL;
	isc_mem_create("base64-test", &mctx);
	uint32_t wire_length;
	unsigned char data[65536];

	while (true) {
		size_t n = fread(&wire_length, 1, sizeof(wire_length), stdin);
		if (n == 0 && feof(stdin)) {
			break;
		}
		RUNTIME_CHECK(n == sizeof(wire_length));
		size_t length = ntohl(wire_length);
		RUNTIME_CHECK(length > 0 && length <= sizeof(data));
		RUNTIME_CHECK(fread(data, 1, length, stdin) == length);
		Base64__Request *request = base64__request__unpack(NULL, length,
								   data);
		RUNTIME_CHECK(request != NULL);
		unsigned char decoded[8192], string_decoded[8192];
		char text[32768];
		isc_buffer_t source, target, string_target;
		isc_lex_t *lexer = NULL;
		RUNTIME_CHECK(request->text.len < sizeof(text));
		RUNTIME_CHECK(request->capacity <= sizeof(decoded));
		RUNTIME_CHECK(request->length >= isc_one_or_more);
		if (request->text.len != 0) {
			memmove(text, request->text.data, request->text.len);
		}
		text[request->text.len] = '\0';
		isc_buffer_init(&source, text, request->text.len);
		isc_buffer_add(&source, request->text.len);
		isc_buffer_init(&target, decoded, request->capacity);
		isc_buffer_init(&string_target, string_decoded,
				request->capacity);
		isc_lex_create(mctx, sizeof(text), &lexer);
		RUNTIME_CHECK(isc_lex_openbuffer(lexer, &source) ==
			      ISC_R_SUCCESS);
		isc_result_t result = isc_base64_tobuffer(lexer, &target,
							  request->length);
		isc_result_t string_result =
			isc_base64_decodestring(text, &string_target);
		isc_lex_destroy(&lexer);
		base64__request__free_unpacked(request, NULL);

		Base64__Response response = {
			.base = PROTOBUF_C_MESSAGE_INIT(
				&base64__response__descriptor),
			.lexer_result = (char *)isc_result_toid(result),
			.lexer_output = { .len = isc_buffer_usedlength(&target),
					  .data = decoded },
			.string_result = (char *)isc_result_toid(string_result),
			.string_output = { .len = isc_buffer_usedlength(
						   &string_target),
					   .data = string_decoded },
		};
		length = base64__response__get_packed_size(&response);
		RUNTIME_CHECK(length <= sizeof(data));
		base64__response__pack(&response, data);
		wire_length = htonl(length);
		RUNTIME_CHECK(fwrite(&wire_length, 1, sizeof(wire_length),
				     stdout) == sizeof(wire_length));
		RUNTIME_CHECK(fwrite(data, 1, length, stdout) == length);
		RUNTIME_CHECK(fflush(stdout) == 0);
	}
	isc_mem_detach(&mctx);
	return 0;
}
