# Copyright (C) Internet Systems Consortium, Inc. ("ISC")
#
# SPDX-License-Identifier: MPL-2.0
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.
#
# See the COPYRIGHT file distributed with this work for additional
# information regarding copyright ownership.

"""
Compare ISC's lexer and string base64 decoders with Python's decoder.
"""

import base64
import binascii
import os
import sys

from isc_hypothesis import RestartingProtobufServer

try:
    from hypothesis import example, given, settings
    from hypothesis import strategies as st

    import base64_pb2 as proto  # pylint: disable=import-error
except ModuleNotFoundError as error:
    print(f"skipping base64 hypothesis tests: {error}", file=sys.stderr)
    sys.exit(77)

server = None
ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


@settings(max_examples=5000, deadline=None)
@given(
    payload=st.binary(max_size=4096),
    width=st.integers(1, 128),
    separator=st.sampled_from([b" ", b"\t", b" \t "]),
)
@example(payload=b"", width=1, separator=b" ")
@example(payload=bytes(range(256)), width=128, separator=b" ")
@example(payload=b"a" * 4096, width=127, separator=b"\t")
def test_valid(payload, width, separator):
    encoded = base64.b64encode(payload)
    expected = base64.b64decode(encoded, validate=True)
    # Split at arbitrary positions, including within a four-digit quantum.
    split = separator.join(
        encoded[i : i + width] for i in range(0, len(encoded), width)
    )
    for text in (encoded, split):
        for capacity in sorted(
            {0, max(0, len(expected) - 1), len(expected), len(expected) + 1}
        ):
            for length in sorted({-1, len(expected)}):
                response = server.command(
                    proto.Request(text=text, capacity=capacity, length=length)
                )
                result = (
                    "ISC_R_SUCCESS" if capacity >= len(expected) else "ISC_R_NOSPACE"
                )
                assert response.lexer_result == result
                assert response.string_result == result
                if result == "ISC_R_SUCCESS":
                    assert response.lexer_output == expected
                    assert response.string_output == expected
                else:
                    assert len(response.lexer_output) <= capacity
                    assert len(response.string_output) <= capacity
                    assert expected.startswith(response.lexer_output)
                    assert expected.startswith(response.string_output)


@settings(max_examples=1000, deadline=None)
@given(
    text=st.one_of(
        st.lists(st.sampled_from(list(ALPHABET + b"=!_\x80\xff")), max_size=128).map(
            bytes
        ),
        st.binary(max_size=96).map(base64.b64encode),
    )
)
@example(text=b"AB==")
@example(text=b"AAB=")
@example(text=b"AAAA====")
@example(text=b"AAAAAA==A")
@example(text=b"A")
@example(text=b"=AAA")
@example(text=b"AA=A")
@example(text=b"AAAA\xffAAA")
def test_single_token(text):
    # Python accepts nonzero padding bits and some redundant padding even
    # with validate=True. Re-encoding restricts it to BIND's canonical form.
    try:
        expected = base64.b64decode(text, validate=True)
        valid = base64.b64encode(expected) == text
    except binascii.Error:
        expected = b""
        valid = False
    response = server.command(proto.Request(text=text, capacity=8192, length=-1))
    result = "ISC_R_SUCCESS" if valid else "ISC_R_BADBASE64"
    assert response.lexer_result == result
    assert response.string_result == result
    if valid:
        assert response.lexer_output == expected
        assert response.string_output == expected


def test_edge_cases():
    # Keep the boundary cases explicit, independently of generated examples.
    for text in (b"", b" ", b"\t", b"\r", b"\n", b" \t\r\n "):
        assert base64.b64decode(text) == b""
        for length, result in (
            (-1, "ISC_R_SUCCESS"),
            (-2, "ISC_R_UNEXPECTEDEND"),
            (1, "ISC_R_UNEXPECTEDEND"),
        ):
            response = server.command(
                proto.Request(text=text, capacity=0, length=length)
            )
            assert response.lexer_result == result, (text, length, response)
            assert response.string_result == "ISC_R_SUCCESS", (text, response)
            assert response.lexer_output == response.string_output == b""

    for text in (
        b"=",
        b"==",
        b"===",
        b"====",
        b"A",
        b"AA",
        b"AAA",
        b"=AAA",
        b"A=AA",
        b"AA=A",
        b"AA=",
        b"AA===",
        b"AAA==",
        b"AAAA=",
        b"AAAA====",
        b"AB==",
        b"AAB=",
        b"AA==A",
        b"AAA=A",
        b"!",
        b"_",
        b"-",
        b"\x80",
        b"\xff",
    ):
        response = server.command(proto.Request(text=text, capacity=8192, length=-1))
        assert response.lexer_result == "ISC_R_BADBASE64", (text, response)
        assert response.string_result == "ISC_R_BADBASE64", (text, response)


@settings(max_examples=3000, deadline=None)
@given(
    payload=st.binary(min_size=3, max_size=1024),
    invalid=st.sampled_from(list(b"!_%:-" + bytes(range(128, 256)))),
    position=st.integers(0, 3),
    quantum=st.integers(0, 341),
)
def test_invalid_characters(payload, invalid, position, quantum):
    # Replace each possible table-lookup position, after a valid prefix.
    encoded = bytearray(base64.b64encode(payload))
    offset = 4 * (quantum % (len(encoded) // 4)) + position
    encoded[offset] = invalid
    text = bytes(encoded)
    try:
        base64.b64decode(text, validate=True)
    except binascii.Error:
        pass
    else:
        raise AssertionError(f"Python accepted invalid input: {text!r}")
    response = server.command(proto.Request(text=text, capacity=8192, length=-1))
    assert response.lexer_result == "ISC_R_BADBASE64"
    assert response.string_result == "ISC_R_BADBASE64"


if __name__ == "__main__":
    with RestartingProtobufServer(
        os.environ["BASE64_SERVER"], proto.Response
    ) as server:
        test_edge_cases()
        print("test_edge_cases: passed", flush=True)
        test_invalid_characters()  # pylint: disable=no-value-for-parameter
        print("test_invalid_characters: passed", flush=True)
        test_valid()  # pylint: disable=no-value-for-parameter
        print("test_valid: passed", flush=True)
        test_single_token()  # pylint: disable=no-value-for-parameter
        print("test_single_token: passed", flush=True)
