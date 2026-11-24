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

from pathlib import Path

import glob
import os
import re
import struct

import dns.rcode
import dns.rrset
import pytest
import yaml

from dnstap.common import ARTIFACTS, dnstap_read

import isctest
import isctest.mark

pytestmark = [
    isctest.mark.with_dnstap,
    pytest.mark.extra_artifacts(ARTIFACTS),
]


@isctest.mark.with_json_c
def test_dnstap_read_json():
    """
    Check that dnstap-read -j prints one JSON line per frame that
    validates against the dnstap-read schema, with the message object
    of the frame's direction and a millisecond timestamp.
    """
    result = isctest.run.cmd(
        [isctest.vars.ALL["DNSTAPREAD"], "-j", "large-answer.fstrm"]
    )
    lines = isctest.jsonout.check("dnstap-read", result.out)
    assert lines
    for line in lines:
        direction = "query" if line["type"].endswith("_QUERY") else "response"
        message = line[f"{direction}Message"]
        assert message["QR"] == (0 if direction == "query" else 1)
        assert re.match(
            r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", message["dateString"]
        )


def fstrm_frames(path):
    """
    Split an fstrm file into its control frames and data frames.
    """
    with open(path, "rb") as f:
        data = f.read()
    control, frames, i = [], [], 0
    while i < len(data):
        (length,) = struct.unpack(">I", data[i : i + 4])
        i += 4
        if length == 0:
            (length,) = struct.unpack(">I", data[i : i + 4])
            control.append(data[i - 4 : i + 4 + length])
            i += 4 + length
        else:
            frames.append(data[i : i + length])
            i += length
    return control, frames


def protobuf_field(number, wire_type, payload):
    def varint(value):
        out = b""
        while True:
            byte, value = value & 0x7F, value >> 7
            out += bytes([byte | (0x80 if value else 0)])
            if not value:
                return out

    if wire_type == 2:
        payload = varint(len(payload)) + payload
    elif wire_type == 5:
        payload = struct.pack("<I", payload)
    else:
        payload = varint(payload)
    return varint((number << 3) | wire_type) + payload


def write_fstrm(path, frames):
    """
    Write an fstrm file of the given data frames, with the control
    frames of large-answer.fstrm around them.
    """
    control, _ = fstrm_frames("large-answer.fstrm")
    with open(path, "wb") as f:
        f.write(control[0])
        for frame in frames:
            f.write(struct.pack(">I", len(frame)) + frame)
        for frame in control[1:]:
            f.write(frame)


@isctest.mark.with_json_c
def test_dnstap_read_json_rejected_frame():
    """
    Check that a frame dns_dt_parse() rejects, which the other output
    modes skip, is an ERROR line carrying the identity and version the
    frame had.  The frame is a Dnstap protobuf with an undefined type.
    """
    _, frames = fstrm_frames("large-answer.fstrm")
    rejected = (
        protobuf_field(1, 2, b"sheep")  # identity
        + protobuf_field(2, 2, b"BIND 9.x")  # version
        + protobuf_field(15, 0, 99)  # type: not MESSAGE
    )
    write_fstrm("dnstap.out.rejected", frames + [rejected])

    result = isctest.run.cmd(
        [isctest.vars.ALL["DNSTAPREAD"], "-j", "dnstap.out.rejected"]
    )
    lines = isctest.jsonout.check("dnstap-read", result.out)
    assert len(lines) == len(frames) + 1
    assert lines[-1] == {
        "type": "ERROR",
        "error": {"text": "malformed DNSTAP data"},
        "identity": "sheep",
        "version": "BIND 9.x",
    }


@isctest.mark.with_json_c
def test_dnstap_read_json_unparsable_message():
    """
    Check that a well-formed frame whose DNS message does not parse,
    which the text output shows with a question of "?", is an ERROR
    line carrying the identity and version of the frame.
    """
    message = (
        protobuf_field(1, 0, 5)  # type: CLIENT_QUERY
        + protobuf_field(2, 0, 1)  # socket_family: INET
        + protobuf_field(3, 0, 1)  # socket_protocol: UDP
        + protobuf_field(10, 2, b"\x12\x34\x01")  # query_message: truncated header
    )
    frame = (
        protobuf_field(1, 2, b"sheep")  # identity
        + protobuf_field(2, 2, b"BIND 9.x")  # version
        + protobuf_field(14, 2, message)
        + protobuf_field(15, 0, 1)  # type: MESSAGE
    )
    write_fstrm("dnstap.out.unparsable", [frame])

    result = dnstap_read("dnstap.out.unparsable", "-j")
    assert isctest.jsonout.check("dnstap-read", result.out) == [
        {
            "type": "ERROR",
            "error": {"text": "DNS message does not parse"},
            "identity": "sheep",
            "version": "BIND 9.x",
        }
    ]


@isctest.mark.with_json_c
def test_dnstap_read_json_minimal_frame():
    """
    Check that a frame with nothing but the message type, the DNS
    message and its time is a line of just these: the identity, the
    version and the socket members are optional in dnstap and left out
    when the frame does not have them.
    """
    (expected,) = isctest.jsonout.check(
        "dnstap-read", dnstap_read("large-answer.fstrm", "-j").out
    )
    wire = bytes.fromhex(dnstap_read("large-answer.fstrm", "-x").out.splitlines()[-1])
    message = (
        protobuf_field(1, 0, 6)  # type: CLIENT_RESPONSE
        + protobuf_field(12, 0, 86400)  # response_time_sec
        + protobuf_field(13, 5, 0)  # response_time_nsec
        + protobuf_field(14, 2, wire)  # response_message
    )
    frame = protobuf_field(14, 2, message) + protobuf_field(15, 0, 1)
    write_fstrm("dnstap.out.minimal", [frame])

    (line,) = isctest.jsonout.check(
        "dnstap-read", dnstap_read("dnstap.out.minimal", "-j").out
    )
    assert set(line) == {"type", "responseMessage"}
    assert line["type"] == "CLIENT_RESPONSE"
    assert line["responseMessage"]["dateString"] == "1970-01-02T00:00:00.000Z"
    assert line["responseMessage"]["dateSeconds"] == 86400
    for member in ("dateString", "dateSeconds"):
        del line["responseMessage"][member]
        del expected["responseMessage"][member]
    assert line["responseMessage"] == expected["responseMessage"]


@isctest.mark.with_json_c
def test_dnstap_read_json_frame_without_time():
    """
    Check that the message of a frame that does not say when it was
    captured has no dateString and dateSeconds, and is otherwise the
    same.
    """
    (expected,) = isctest.jsonout.check(
        "dnstap-read", dnstap_read("large-answer.fstrm", "-j").out
    )
    wire = bytes.fromhex(dnstap_read("large-answer.fstrm", "-x").out.splitlines()[-1])
    message = protobuf_field(1, 0, 6) + protobuf_field(14, 2, wire)
    frame = protobuf_field(14, 2, message) + protobuf_field(15, 0, 1)
    write_fstrm("dnstap.out.notime", [frame])

    (line,) = isctest.jsonout.check(
        "dnstap-read", dnstap_read("dnstap.out.notime", "-j").out
    )
    for member in ("dateString", "dateSeconds"):
        assert member not in line["responseMessage"]
        del expected["responseMessage"][member]
    assert line["responseMessage"] == expected["responseMessage"]


@isctest.mark.with_json_c
@pytest.mark.parametrize("options", ["-y", "-x", "-p", "-t"])
def test_dnstap_read_json_overrides_other_formats(options):
    """
    Check that -j selects the JSON output whichever other format option
    it is combined with, in either order.
    """
    expected = dnstap_read("large-answer.fstrm", "-j").out
    assert isctest.jsonout.check("dnstap-read", expected)
    assert dnstap_read("large-answer.fstrm", "-j", options).out == expected
    assert dnstap_read("large-answer.fstrm", options, "-j").out == expected


def test_dnstap_dispatch_socket_addresses(ns3):
    # Send some query to ns3 so that it records something in its dnstap file.
    msg = isctest.query.create("mail.example.", "A")
    res = isctest.query.tcp(msg, ns3.ip, expected_rcode=dns.rcode.NOERROR)
    assert res.answer == [
        dns.rrset.from_text("mail.example.", 300, "IN", "A", "10.0.0.2")
    ]

    # Before continuing, roll dnstap file to ensure it is flushed to disk.
    ns3.rndc("dnstap -roll 1")

    # Move the dnstap file aside so that it is retained for troubleshooting.
    os.rename(os.path.join("ns3", "dnstap.out.0"), "dnstap.out.resolver_addresses")

    # Read the contents of the dnstap file using dnstap-read.
    dnstapread = isctest.run.cmd(
        [isctest.vars.ALL["DNSTAPREAD"], "dnstap.out.resolver_addresses"],
    )

    # Check whether all frames contain the expected addresses.
    #
    # Expected dnstap-read output format:
    #
    #     22-Jun-2022 12:09:06.168 RR 10.53.0.3:0 -> 10.53.0.1:7523 TCP ...
    #     22-Jun-2022 12:09:06.168 RR 10.53.0.3:0 <- 10.53.0.1:7523 TCP ...
    #     22-Jun-2022 12:09:06.168 RQ 10.53.0.3:56306 -> 10.53.0.2:7523 UDP ...
    #     22-Jun-2022 12:09:06.168 RQ 10.53.0.3:56306 <- 10.53.0.2:7523 UDP ...
    #
    bad_frames = []
    inspected_frames = 0
    addr_regex = r"^10\.53\.0\.[0-9]+:[0-9]{1,5}$"
    for line in dnstapread.out.splitlines():
        _, _, frame_type, addr1, _, addr2, _ = line.split(" ", 6)
        # Only inspect RESOLVER_QUERY and RESOLVER_RESPONSE frames.
        if frame_type not in ("RQ", "RR"):
            continue
        inspected_frames += 1
        if not re.match(addr_regex, addr1) or not re.match(addr_regex, addr2):
            bad_frames.append(line)

    assert inspected_frames > 0, "no resolver frames were captured"
    assert (
        len(bad_frames) == 0
    ), "{} out of {} inspected frames contain unexpected addresses:\n\n{}".format(
        len(bad_frames), inspected_frames, "\n".join(bad_frames)
    )


def test_large_answer():
    """
    Check that a large DNS message is printed completely, both as the parsed
    message and as the response_message_data text.
    """
    frames = list(yaml.safe_load_all(dnstap_read("large-answer.fstrm", "-y").out))
    assert len(frames) == 1
    message = frames[0]["message"]
    assert message["response_message_data"]["opcode"] == "QUERY"
    assert "opcode: QUERY" in message["response_message"]


@pytest.mark.parametrize(
    "ns",
    [
        pytest.param("ns3", id="default"),
        pytest.param("ns2", id="unlimited"),
    ],
)
@pytest.mark.parametrize("versions", [6, 3, 1])
def test_roll(servers, ns, versions):
    for i in range(12):
        Path(f"{ns}/dnstap.out.{i}").touch()

    servers[ns].rndc(f"dnstap -roll {versions}")

    def check():
        files = glob.glob(f"{ns}/dnstap.out.[0-9]")
        assert len(files) == versions, sorted(files)
        return True

    isctest.run.retry_with_timeout(check, 10)
