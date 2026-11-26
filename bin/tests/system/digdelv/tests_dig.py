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
Tests for the dig tool.
"""

from re import compile as Re

import ipaddress
import os
import re

import pytest

from digdelv.common import ARTIFACTS, check_ttl_range, parse_yaml
from isctest.util import param

import isctest
import isctest.mark

pytestmark = [
    pytest.mark.extra_artifacts(ARTIFACTS),
]


@pytest.fixture(name="dig")
def dig_fixture(named_port):
    return isctest.run.EnvCmd("DIG", f"-p {named_port}")


def edns_yaml(text, direction="query"):
    """
    Get the EDNS OPT pseudosection mapping of the first message in
    dig +yaml output.
    """
    message = parse_yaml(text)[0]["message"]
    return message[f"{direction}_message_data"]["OPT_PSEUDOSECTION"]["EDNS"]


def edns_json(text, direction="query"):
    """
    Get the EDNS object of the query or response message on the first
    line of dig +json output.
    """
    return isctest.jsonout.check("dig", text)[0][f"{direction}Message"]["EDNS"]


def edns_json_option(text, name, direction="query"):
    """
    Get the single EDNS option called 'name' from the query or response
    message on the first line of dig +json output.
    """
    options = [o for o in edns_json(text, direction)["options"] if o["name"] == name]
    assert len(options) == 1
    return options[0]


def test_update_response(dig, ans6):
    """
    Check that dig rejects a response with the UPDATE opcode.
    """
    result = dig(
        f"@{ans6.ip} +tries=1 +timeout=1 cname foo.bar", raise_on_exception=False
    )
    assert result.rc != 0
    assert "Opcode mismatch" in result.out


def test_short(dig, ns3):
    """
    Check that dig +short returns a single-line answer.
    """
    result = dig(f"@{ns3.ip} +short a a.example")
    assert len(result.out.splitlines()) == 1


@pytest.mark.parametrize("option", ["+split=4", "+sp=4"])
def test_split_width(dig, ns3, option):
    """
    Check that dig +split (and its +sp abbreviation) splits hex data
    into fields of the requested width.
    """
    result = dig(f"@{ns3.ip} {option} -t sshfp foo.example")
    assert " 9ABC DEF6 7890 " in result.out
    assert check_ttl_range(result.out, "SSHFP", 300)


def test_unknownformat(dig, ns3):
    """
    Check that dig +unknownformat prints RFC 3597 format.
    """
    result = dig(f"@{ns3.ip} +unknownformat a a.example")
    assert Re(r"CLASS1\s+TYPE1\s+\\# 4 0A000001") in result.out
    assert check_ttl_range(result.out, "TYPE1", 300)


def test_reverse_lookup(dig, ns3):
    """
    Check that dig -x works.
    """
    result = dig(f"@{ns3.ip} -x 127.0.0.1")
    # doesn't matter if has answer
    assert Re(r"127\.in-addr\.arpa\.", re.IGNORECASE) in result.out
    assert check_ttl_range(result.out, "SOA", 86400)


def test_reverse_lookup_deeply_nested(dig):
    """
    Check that dig -x rejects deeply nested input cleanly instead of
    crashing on unbounded recursion in reverse_octets().
    """
    longinput = "1." * 6400 + "1"
    result = dig(f"-x {longinput}", raise_on_exception=False)
    assert result.rc == 1
    assert "Invalid IP address" in result.err


def test_tcp(dig, ns3):
    """
    Check that dig over TCP works.
    """
    result = dig(f"+tcp @{ns3.ip} a a.example")
    assert Re(r"10\.0\.0\.1$") in result.out
    assert check_ttl_range(result.out, "A", 300)


@pytest.mark.parametrize(
    "args,expect_rrcomment",
    [
        param("+multi +norrcomments -t DNSKEY example", False, id="multi-norrcomments"),
        param("+rrcomments DNSKEY example", True, id="rrcomments"),
        param("+short +rrcomments DNSKEY example", True, id="short-rrcomments"),
    ],
)
def test_dnskey_rrcomments(dig, ns3, zsk, args, expect_rrcomment):
    """
    Check that +[no]rrcomments controls the DNSKEY comment
    (the default is rrcomments, even with +multi).
    """
    result = dig(f"+tcp @{ns3.ip} {args}")
    assert (zsk.rrcomment in result.out) == expect_rrcomment
    if "+short" not in args:
        assert check_ttl_range(result.out, "DNSKEY", 300)


def test_soa_norrcomments(dig, ns3):
    """
    Check that +multi +norrcomments suppresses the SOA field comments.
    """
    result = dig(f"+tcp @{ns3.ip} +multi +norrcomments -t SOA example")
    assert "; serial" not in result.out
    assert check_ttl_range(result.out, "SOA", 300)


def test_short_nosplit(dig, ns3, zsk):
    """
    Check that dig +short +nosplit does not split the key data.
    """
    result = dig(f"+tcp @{ns3.ip} +short +nosplit DNSKEY example")
    assert zsk.keydata.replace(" ", "") in result.out


def test_short_rrcomments_line(dig, ns3, zsk):
    """
    Check the exact dig +short +rrcomments output line.
    """
    result = dig(f"+tcp @{ns3.ip} +short +rrcomments DNSKEY example")
    expected = re.escape(f"{zsk.keydata}  {zsk.rrcomment}")
    assert Re(expected + "$") in result.out


def test_multi_flag_is_local(dig, ns3):
    """
    Check that +[no]multi applies to a single lookup only.
    """
    lines = {}
    for flags in [
        ("nomulti", "nomulti"),
        ("multi", "nomulti"),
        ("nomulti", "multi"),
        ("multi", "multi"),
    ]:
        first, second = flags
        result = dig(f"+tcp @{ns3.ip} -t DNSKEY example +{first} example +{second}")
        assert check_ttl_range(result.out, "DNSKEY", 300)
        lines[flags] = len(result.out.splitlines())
    assert lines[("multi", "multi")] >= lines[("nomulti", "multi")]
    assert lines[("multi", "multi")] >= lines[("multi", "nomulti")]
    assert lines[("nomulti", "multi")] >= lines[("nomulti", "nomulti")]
    assert lines[("multi", "nomulti")] >= lines[("nomulti", "nomulti")]


def test_noheader_only(dig, ns3):
    """
    Check that dig +noheader-only sends a full query.
    """
    result = dig(f"+tcp @{ns3.ip} +noheader-only A example")
    assert "Got answer:" in result.out
    assert check_ttl_range(result.out, "SOA", 300)


@pytest.mark.parametrize(
    "class_type",
    [
        param("", id="default"),
        param("-c IN -t A", id="with-class-and-type"),
    ],
)
def test_header_only(dig, ns3, class_type):
    """
    Check that dig +header-only sends a query without a question.
    """
    result = dig(f"+tcp @{ns3.ip} +header-only {class_type} example")
    assert Re(r"^;; flags: qr rd; QUERY: 0, ANSWER: 0,") in result.out
    assert Re(r"^;; QUESTION SECTION:") not in result.out


@pytest.mark.parametrize(
    "qname,ttl",
    [
        param("weeks", "3w"),
        param("days", "3d"),
        param("hours", "3h"),
        param("minutes", "45m"),
        param("seconds", "45s"),
    ],
)
def test_ttl_units(dig, ns2, qname, ttl):
    """
    Check that dig +ttlunits prints TTLs in time units.
    """
    result = dig(f"+tcp @{ns2.ip} +ttlunits A {qname}.example")
    assert Re(rf"^{qname}\.example\.\s+{ttl}\s") in result.out


@pytest.mark.parametrize(
    "options,field",
    [
        param("+ttlunits +nottlid", "IN", id="nottlid-wins"),
        param("+nottlid +ttlunits", "3w", id="ttlunits-wins"),
        param("+nottlid +nottlunits", "1814400", id="plain-seconds"),
    ],
)
def test_ttl_units_precedence(dig, ns2, options, field):
    """
    Check that the last of the +ttlid/+ttlunits options wins.
    """
    result = dig(f"+tcp @{ns2.ip} {options} A weeks.example")
    assert Re(rf"^weeks\.example\.\s+{re.escape(field)}\s") in result.out


def test_class_chaos(dig, ns3):
    """
    Check that dig -c CHAOS works.
    """
    result = dig(f"@{ns3.ip} -c CHAOS -t txt version.bind")
    assert "version.bind.\t\t0\tCH\tTXT" in result.out


def test_bad_escape(dig, ns3):
    """
    Check that dig gracefully rejects a bad escape in the domain name.
    """
    result = dig(rf"@{ns3.ip} \0.", raise_on_exception=False)
    assert result.rc == 10
    assert "REQUIRE" not in result.err
    assert "is not a legal name (bad escape)" in result.err


def test_q_m(dig, ns3):
    """
    Check that -q -m treats -m as a query name, not as the memory
    debugging flag.
    """
    result = dig(f"@{ns3.ip} -q -m", raise_on_exception=False)
    assert Re(r"^;-m\..*IN.*A$") in result.out
    assert "Dump of all outstanding memory allocations" not in result.out


@pytest.mark.parametrize(
    "options,pattern",
    [
        param(
            "+expandaaaa",
            r"ns2\.example.*fd92:7065:0b8e:ffff:0000:0000:0000:0002",
            id="expandaaaa",
        ),
        param(
            "+noexpandaaaa", r"ns2\.example.*fd92:7065:b8e:ffff::2", id="noexpandaaaa"
        ),
        param("", r"ns2\.example.*fd92:7065:b8e:ffff::2", id="default"),
        param(
            "+short +expandaaaa",
            r"^fd92:7065:0b8e:ffff:0000:0000:0000:0002$",
            id="short-expandaaaa",
        ),
    ],
)
def test_expandaaaa(dig, ns3, options, pattern):
    """
    Check that +[no]expandaaaa controls AAAA address formatting
    (the default is +noexpandaaaa).
    """
    result = dig(f"@{ns3.ip} {options} AAAA ns2.example")
    assert Re(pattern) in result.out


def test_bufsize_zero(dig, ns3):
    """
    Check that +bufsize=0 just sets the advertised buffer size to 0
    instead of disabling EDNS.
    """
    result = dig(f"@{ns3.ip} a.example +bufsize=0 +qr")
    assert "EDNS:" in result.out


def test_bufsize_restores_default(dig, ns3):
    """
    Check that a later +bufsize restores the default buffer size.
    """
    result = dig(f"@{ns3.ip} a.example +bufsize=0 +bufsize +qr")
    assert len(result.out.grep(Re(r"EDNS:.* udp:"))) == 2
    assert len(result.out.grep(Re(r"EDNS:.* udp: 1232"))) == 2


@pytest.mark.parametrize(
    "options,unit",
    [
        param("", "msec", id="msec"),
        param("-u", "usec", id="usec"),
    ],
)
def test_query_time_units(dig, ns3, options, unit):
    """
    Check that Query time is in milliseconds, or in microseconds
    with -u.
    """
    result = dig(f"{options} @{ns3.ip} a.example")
    assert Re(rf";; Query time: \d+ {unit}") in result.out


@pytest.mark.parametrize(
    "options,digits",
    [
        param("+yaml", 3, id="msec"),
        param("-u +yaml", 6, id="usec"),
    ],
)
def test_yaml_timestamp_precision(dig, ns3, options, digits):
    """
    Check that +yaml timestamps have millisecond precision, or
    microsecond precision with -u.
    """
    result = dig(f"{options} @{ns3.ip} a.example")
    for field in ("query_time", "response_time"):
        pattern = (
            rf"{field}: !!timestamp \d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{{{digits}}}Z"
        )
        assert Re(pattern) in result.out


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "options,protocol",
    [
        param("", "UDP", id="udp"),
        param("+tcp", "TCP", id="tcp"),
    ],
)
def test_json_envelope(dig, ns3, named_port, options, protocol):
    """
    Check the top-level transport members of a +json MESSAGE line.
    """
    result = dig(f"+json {options} @{ns3.ip} a.example")
    lines = isctest.jsonout.parse(result.out)
    assert len(lines) == 1
    line = lines[0]
    assert line["type"] == "MESSAGE"
    assert line["socketFamily"] == "INET"
    assert line["socketProtocol"] == protocol
    assert line["responseAddress"] == ns3.ip
    assert line["responsePort"] == named_port
    assert isinstance(line["queryAddress"], str)
    assert 0 <= line["queryPort"] < 65536


@isctest.mark.with_json_c
def test_json_response_message(dig, ns3):
    """
    Check the RFC 8427 responseMessage object of a +json line: header
    fields with their mnemonic twins, question members, timestamp,
    length and the section arrays of RR objects.
    """
    result = dig(f"+json @{ns3.ip} a.example")
    lines = isctest.jsonout.check("dig", result.out)
    assert len(lines) == 1
    message = lines[0]["responseMessage"]
    assert message["QR"] == 1
    assert message["Opcode"] == 0
    assert message["Opcodename"] == "QUERY"
    assert message["RD"] == 1
    assert message["RA"] == 1
    assert message["RCODE"] == 0
    assert message["RCODEname"] == "NOERROR"
    assert message["QDCOUNT"] == 1
    assert message["ANCOUNT"] == 1
    assert message["QNAME"] == "a.example."
    assert message["QTYPE"] == 1
    assert message["QTYPEname"] == "A"
    assert message["QCLASS"] == 1
    assert message["QCLASSname"] == "IN"
    assert Re(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$").match(message["dateString"])
    assert isinstance(message["dateSeconds"], float)
    assert message["messageLength"] > 12
    assert message["questionRRs"] == [
        {
            "NAME": "a.example.",
            "TYPE": 1,
            "TYPEname": "A",
            "CLASS": 1,
            "CLASSname": "IN",
        }
    ]
    assert len(message["answerRRs"]) == 1
    answer = message["answerRRs"][0]
    assert isinstance(answer.pop("TTL"), int)
    assert answer == {
        "NAME": "a.example.",
        "TYPE": 1,
        "TYPEname": "A",
        "CLASS": 1,
        "CLASSname": "IN",
        "rdataA": "10.0.0.1",
    }


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "name,rdtype",
    [
        param("empty-unknown", "TYPE65280", id="unknown-type"),
        param("empty-apl", "APL", id="apl"),
    ],
)
def test_json_empty_rdata(dig, ns2, name, rdtype):
    """
    Check that a record without rdata has the empty string as its rdata
    member with +json, also for an unknown type, whose presentation
    form would be the RFC 3597 one.
    """
    result = dig(f"+json @{ns2.ip} {name}.example {rdtype}")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    (record,) = message["answerRRs"]
    assert record["TYPEname"] == rdtype
    assert record[f"rdata{rdtype}"] == ""


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "options,flags,option_names",
    [
        param("", [], ["COOKIE"], id="default"),
        param("+dnssec +nocookie", ["DO"], [], id="do-nocookie"),
        param("+dnssec +coflag", ["DO"], ["COOKIE"], id="do-coflag-query-only"),
        param("+noedns", None, None, id="noedns"),
    ],
)
def test_json_edns(dig, ns3, options, flags, option_names):
    """
    Check the EDNS object of a +json responseMessage: the OPT record is
    not listed in additionalRRs, its decoded form carries the version,
    the flags as a list, the extended rcode and the options in order.
    """
    result = dig(f"+json {options} @{ns3.ip} a.example")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    if flags is None:
        assert "EDNS" not in message
        assert message["ARCOUNT"] == 0
        return
    assert "additionalRRs" not in message
    assert message["ARCOUNT"] == 1
    edns = message["EDNS"]
    assert edns["version"] == 0
    assert edns["flags"] == flags
    assert edns["rcode"] == "NOERROR"
    assert isinstance(edns["udpsize"], int)
    assert [option["name"] for option in edns["options"]] == option_names
    for option in edns["options"]:
        if option["name"] == "COOKIE":
            assert option["code"] == 10
            client = option["value"]["CLIENT"]
            server = option["value"]["SERVER"]
            assert Re(r"^[0-9A-F]{16}$").match(client)
            assert Re(r"^[0-9A-F]{16,64}$").match(server)
            assert option["valueHEX"] == client + server


@isctest.mark.with_json_c
def test_json_query_message(dig, ns3):
    """
    Check that +qr adds the sent query to its response's line as
    queryMessage instead of printing it at send time.
    """
    result = dig(
        f"+json +qr +dnssec +coflag +ednsopt=UPDATE-LEASE:00000e1000127500 "
        f"@{ns3.ip} a.example"
    )
    lines = isctest.jsonout.check("dig", result.out)
    assert len(lines) == 1
    query = lines[0]["queryMessage"]
    response = lines[0]["responseMessage"]
    assert query["QR"] == 0
    assert query["ID"] == response["ID"]
    assert query["QNAME"] == "a.example."
    assert query["ANCOUNT"] == 0
    assert "answerRRs" not in query
    assert query["dateSeconds"] <= response["dateSeconds"]
    assert query["EDNS"]["flags"] == ["DO", "CO"]
    options = {option["name"]: option for option in query["EDNS"]["options"]}
    assert options["UL"] == {
        "code": 2,
        "name": "UL",
        "valueHEX": "00000E1000127500",
        "value": {"LEASE": 3600, "KEY-LEASE": 1209600},
    }
    assert list(options["COOKIE"]["value"]) == ["CLIENT"]


@isctest.mark.with_json_c
def test_json_query_message_padding(dig, ns3):
    """
    Check that queryMessage describes the query as it went out on the
    wire: the padding dig adds while rendering is reported with its
    length.
    """
    result = dig(f"+json +qr +padding=128 @{ns3.ip} a.example")
    query = isctest.jsonout.check("dig", result.out)[0]["queryMessage"]
    assert query["messageLength"] == 128
    options = {option["name"]: option for option in query["EDNS"]["options"]}
    assert "valueHEX" not in options["PADDING"]
    assert options["PADDING"]["value"]["LENGTH"] > 0


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "options,name,expected",
    [
        param(
            "+ednsopt=65001:c0ffee",
            "OPT65001",
            {"valueHEX": "C0FFEE"},
            id="unknown",
        ),
        param("+ednsopt=65001", "OPT65001", {"valueHEX": ""}, id="unknown-empty"),
        param("+nsid", "NSID", {"valueHEX": ""}, id="nsid-empty"),
        param(
            "+ednsopt=nsid:6e7331",
            "NSID",
            {"valueHEX": "6E7331", "value": {"TEXT": "ns1"}},
            id="nsid-text",
        ),
        param("+ednsopt=nsid:ff00", "NSID", {"valueHEX": "FF00"}, id="nsid-binary"),
        param(
            "+nocookie +ednsopt=cookie:0102",
            "COOKIE",
            {"valueHEX": "0102"},
            id="cookie-undecodable",
        ),
        param(
            "+ednsopt=dau:080d",
            "DAU",
            {"valueHEX": "080D", "value": {"ALGORITHMS": [8, 13]}},
            id="dau",
        ),
        param(
            "+ednsopt=padding:000000",
            "PADDING",
            {"value": {"LENGTH": 3}},
            id="padding-zero",
        ),
        param(
            "+ednsopt=padding:000100",
            "PADDING",
            {"valueHEX": "000100", "value": {"LENGTH": 3}},
            id="padding-nonzero",
        ),
        param("+ednsopt=padding", "PADDING", {"valueHEX": ""}, id="padding-empty"),
        param(
            "+ednsopt=zoneversion:01f6abcdef",
            "ZONEVERSION",
            {
                "valueHEX": "01F6ABCDEF",
                "value": {
                    "LABELCOUNT": 1,
                    "TYPE": 246,
                    "VERSION": "ABCDEF",
                    "ZONE": "example.",
                },
            },
            id="zoneversion-opaque",
        ),
    ],
)
def test_json_option_entry(dig, ns3, options, name, expected):
    """
    Check the shape of an EDNS option entry with +json: valueHEX is the
    option's contents and value its decoded members, absent when the
    option is unknown, empty or cannot be decoded; only an all-zero
    PADDING has no valueHEX.
    """
    result = dig(f"@{ns3.ip} +json +qr {options} a.example")
    option = edns_json_option(result.out, name)
    del option["code"], option["name"]
    assert option == expected


@isctest.mark.with_json_c
def test_json_query_message_axfr(dig, ans5, set_response_sequence):
    """
    Check that a zone transfer carries queryMessage on its first line
    only and that every line reports the same message ID.
    """
    set_response_sequence("complete-axfr")
    result = dig(f"+json +qr @{ans5.ip} example AXFR")
    lines = isctest.jsonout.check("dig", result.out)
    assert "queryMessage" in lines[0]
    assert all("queryMessage" not in line for line in lines[1:])
    assert {line["responseMessage"]["ID"] for line in lines} == {
        lines[0]["queryMessage"]["ID"]
    }
    assert lines[0]["responseMessage"]["answerRRs"][0]["TYPEname"] == "SOA"
    assert lines[-1]["responseMessage"]["answerRRs"][-1]["TYPEname"] == "SOA"


@isctest.mark.with_json_c
def test_json_transfer_failed(dig, ns2):
    """
    Check that a refused zone transfer ends in an ERROR line after the
    response that refused it, so the stream stays JSON.
    """
    result = dig(f"+json @{ns2.ip} example AXFR")
    lines = isctest.jsonout.check("dig", result.out)
    assert lines[0]["responseMessage"]["RCODEname"] == "REFUSED"
    errors = [line["error"]["text"] for line in lines if line["type"] == "ERROR"]
    assert errors[0] == "Transfer failed."


@isctest.mark.with_json_c
def test_json_bad_packet_error_line(dig, ans7):
    """
    Check that a response dig cannot parse, here because of a malformed
    EDNS option, is reported as an ERROR line and not passed over in
    silence.
    """
    result = dig(f"+json +qr @{ans7.ip} bad-option.example")
    lines = isctest.jsonout.check("dig", result.out)
    assert lines == [
        {
            "type": "ERROR",
            "error": {"text": "Got bad packet: malformed OPT option"},
        }
    ]


@isctest.mark.with_json_c
def test_json_events_of_abandoned_lookup(dig, ans7):
    """
    Check that the events of a lookup dig gives up without printing a
    response or an error of its own, here on a TCP response with the
    wrong ID, are written on an ERROR line instead of being dropped.
    """
    result = dig(f"+json +tcp @{ans7.ip} bad-id.example")
    (line,) = isctest.jsonout.check("dig", result.out)
    assert line["type"] == "ERROR"
    assert line["error"] == {"text": "lookup ended without a response to print"}
    (event,) = line["events"]
    assert event["type"] == "ID_MISMATCH"
    assert re.fullmatch(r"ERROR: ID mismatch: expected ID \d+, got \d+", event["text"])


@isctest.mark.with_json_c
def test_json_events_on_error_line(dig, ans6):
    """
    Check that the warnings of a lookup that ends without a response
    are carried as events on its ERROR line, in order, regardless of
    +nocomments.
    """
    result = dig(
        f"+json +nocomments +tries=1 +timeout=1 @{ans6.ip} cname foo.bar",
        raise_on_exception=False,
    )
    lines = isctest.jsonout.check("dig", result.out)
    assert lines[-1]["type"] == "ERROR"
    assert lines[-1]["error"]["text"] == "no servers could be reached"
    assert {
        "type": "OPCODE_MISMATCH",
        "text": "Warning: Opcode mismatch: expected QUERY, got UPDATE",
    } in lines[-1]["events"]


@isctest.mark.with_json_c
def test_json_events_connection_failed(dig, ns3):
    """
    Check that a refused TCP connection is an event with the text of
    the text-mode warning.
    """
    result = dig(
        f"+json +tcp +tries=1 @{ns3.ip} -p 1 a.example", raise_on_exception=False
    )
    lines = isctest.jsonout.check("dig", result.out)
    assert lines[-1]["type"] == "ERROR"
    events = lines[-1]["events"]
    assert events[0]["type"] == "CONNECTION_FAILED"
    assert events[0]["text"].startswith(f"Connection to {ns3.ip}#1(")
    assert events[0]["text"].endswith("failed: connection refused.")


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "server,options,event",
    [
        param("ns2", "+showtruncated truncated.example TXT", "MSG_TRUNCATED"),
        param("ns3", "+edns=1 +showbadvers a.example", "BADVERS"),
    ],
)
def test_json_events_on_shown_response(dig, servers, server, options, event):
    """
    Check that a response dig retries after, when it is printed, carries
    the retry event itself instead of leaving it to the retry's line.
    """
    result = dig(f"+json @{servers[server].ip} {options}")
    shown, retry = isctest.jsonout.check("dig", result.out)
    assert [e["type"] for e in shown["events"]] == [event]
    assert "events" not in retry


@isctest.mark.with_json_c
def test_json_verification_cookie(dig, ns3):
    """
    Check that the cookie verdict is reported in the verification
    object when a cookie was sent and the reply carried one.
    """
    result = dig(f"+json @{ns3.ip} a.example")
    line = isctest.jsonout.check("dig", result.out)[0]
    assert line["verification"] == {"cookie": {"status": "good"}}

    result = dig(f"+json +nocookie @{ns3.ip} a.example")
    line = isctest.jsonout.check("dig", result.out)[0]
    assert "verification" not in line


@isctest.mark.with_json_c
def test_json_verification_tsig_failed(dig, ns3):
    """
    Check that a reply to a query signed with a key the server does not
    know reports a failed TSIG verdict with the server's error code.
    """
    secret = "Zq3nR8pV0tG5cXwL2kYyB9mFhJdNsE1uQaKoT7iHxWc="
    result = dig(f"+json -y hmac-sha256:nokey:{secret} @{ns3.ip} a.example")
    line = isctest.jsonout.check("dig", result.out)[0]
    assert line["responseMessage"]["RCODEname"] == "NOTAUTH"
    assert line["verification"]["tsig"] == {"status": "failed", "error": "BADKEY"}
    assert line["responseMessage"]["additionalRRs"][-1]["TYPEname"] == "TSIG"


@isctest.mark.with_json_c
def test_json_timestamp_precision(dig, ns3):
    """
    Check that -u gives dateString and dateSeconds microsecond precision.
    """
    result = dig(f"-u +json @{ns3.ip} a.example")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    assert Re(r"\.\d{6}Z$").search(message["dateString"])
    # The number is checked on the wire text: a float loses the digit count.
    assert Re(r'"dateSeconds":\d+\.\d{6},') in result.out


@isctest.mark.with_json_c
def test_json_bad_key_error_line(dig, ns3):
    """
    Check that an unusable -y key is reported as an ERROR line in JSON
    mode, ahead of the response to the query dig then sends without it.
    """
    result = dig(f"+json -y hmac-sha256:key:not!base64 @{ns3.ip} a.example")
    error, message = isctest.jsonout.check("dig", result.out)
    assert error == {
        "type": "ERROR",
        "error": {"text": "Couldn't create key key: bad base64 encoding"},
    }
    assert message["type"] == "MESSAGE"
    assert "Couldn't create key" not in result.err


@isctest.mark.with_json_c
def test_json_trace_unresolvable_server_not_on_stdout(dig, ns1):
    """
    Check that +trace reports a name server whose address it cannot
    find on stderr in JSON mode, leaving only JSON lines on stdout.
    """
    result = dig(f"+json +trace @{ns1.ip} a.example", raise_on_exception=False)
    assert isctest.jsonout.check("dig", result.out)
    assert "couldn't get address for 'a.root-servers.nil'" in result.err
    assert "couldn't get address" not in result.out


@isctest.mark.with_json_c
def test_json_bad_option_value_not_on_stdout(dig, ns3):
    """
    Check that the complaint about an option value that is not a number
    goes to stderr, wherever +json is on the command line.
    """
    result = dig(f"+tries=abc +json @{ns3.ip} a.example", raise_on_exception=False)
    assert result.rc != 0
    assert result.out == ""
    assert "invalid tries 'abc'" in result.err


@isctest.mark.with_json_c
def test_json_error_line(dig, ns3):
    """
    Check that a lookup that gets no response ends in an ERROR line,
    which never carries the query even with +qr.
    """
    result = dig(
        f"+json +qr +time=1 +tries=1 @{ns3.ip} -p 1 a.example",
        raise_on_exception=False,
    )
    lines = isctest.jsonout.check("dig", result.out)
    assert len(lines) == 1
    assert lines[0]["type"] == "ERROR"
    assert lines[0]["error"] == {"text": "no servers could be reached"}
    assert "queryMessage" not in lines[0]


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "options",
    [
        param("+json +short", id="short-after"),
        param("+short +json", id="short-before"),
    ],
)
def test_json_overrides_short(dig, ns3, options):
    """
    Check that +json wins over +short wherever it is.
    """
    result = dig(f"{options} @{ns3.ip} a.example")
    lines = isctest.jsonout.check("dig", result.out)
    assert len(lines) == 1
    assert lines[0]["responseMessage"]["answerRRs"][0]["rdataA"] == "10.0.0.1"


@isctest.mark.with_json_c
@pytest.mark.parametrize("options", ["+json +yaml", "+yaml +json"])
def test_json_and_yaml_rejected(dig, ns3, options):
    """
    Check that dig refuses +json together with +yaml, in either order,
    and that turning one of them off again makes the other usable.
    """
    result = dig(f"{options} @{ns3.ip} a.example", raise_on_exception=False)
    assert result.rc != 0
    assert result.out == ""
    assert "only one of +json and +yaml allowed" in result.err

    result = dig(f"+yaml +noyaml +json @{ns3.ip} a.example")
    assert len(isctest.jsonout.check("dig", result.out)) == 1


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "options",
    [
        param("+noall +answer", id="noall-answer"),
        param("+noquestion +noauthority +noadditional", id="nosections"),
        param("+multi", id="multi"),
        param("+ttlunits +ttlid", id="ttlunits"),
        param("+nocrypto", id="nocrypto"),
        param("+nocmd +nostats", id="nocmd-nostats"),
    ],
)
def test_json_ignores_display_options(dig, ns2, options):
    """
    Check that the options shaping the text output leave the JSON
    message complete: every section is present, the TTL is a number and
    the rdata is the single-line presentation form.
    """
    result = dig(f"+json +norec +dnssec {options} @{ns2.ip} weeks.example")
    lines = isctest.jsonout.check("dig", result.out)
    assert len(lines) == 1
    message = lines[0]["responseMessage"]
    assert message["questionRRs"] == [
        {
            "NAME": "weeks.example.",
            "TYPE": 1,
            "TYPEname": "A",
            "CLASS": 1,
            "CLASSname": "IN",
        }
    ]
    address, rrsig = message["answerRRs"]
    assert address["TTL"] == 1814400
    assert address["rdataA"] == "10.53.0.2"
    assert Re(r"^A \d+ 2 1814400 \d{14} \d{14} \d+ example\. [A-Za-z0-9+/= ]+$").match(
        rrsig["rdataRRSIG"]
    )
    assert {rr["TYPEname"] for rr in message["authorityRRs"]} == {"NS", "RRSIG"}
    assert {rr["TYPEname"] for rr in message["additionalRRs"]} == {
        "A",
        "AAAA",
        "RRSIG",
    }
    assert message["EDNS"]["flags"] == ["DO"]


@isctest.mark.with_json_c
def test_json_several_lookups(dig, ns3):
    """
    Check that every lookup on the command line gets its own MESSAGE
    line, in order, each with its own question and transport.
    """
    result = dig(f"+json @{ns3.ip} a.example A b.example AAAA +tcp")
    first, second = isctest.jsonout.check("dig", result.out)
    assert first["socketProtocol"] == "UDP"
    assert first["responseMessage"]["QNAME"] == "a.example."
    assert first["responseMessage"]["QTYPEname"] == "A"
    assert second["socketProtocol"] == "TCP"
    assert second["responseMessage"]["QNAME"] == "b.example."
    assert second["responseMessage"]["QTYPEname"] == "AAAA"


@isctest.mark.with_json_c
def test_json_batch_file(dig, ns3, tmp_path):
    """
    Check that +json given on the command line applies to every line of
    a -f batch file, and that a line that fails is an ERROR line after
    the MESSAGE lines of the lines before it.
    """
    batch = tmp_path / "batch.txt"
    batch.write_text(
        f"@{ns3.ip} a.example A\n"
        f"@{ns3.ip} b.example AAAA\n"
        f"+tries=1 +time=1 @{ns3.ip} -p 1 +tcp c.example A\n",
        encoding="utf-8",
    )
    result = dig(f"+json -f {batch}", raise_on_exception=False)
    first, second, failed = isctest.jsonout.check("dig", result.out)
    assert first["responseMessage"]["QNAME"] == "a.example."
    assert second["responseMessage"]["QNAME"] == "b.example."
    assert second["responseMessage"]["QTYPEname"] == "AAAA"
    assert failed["type"] == "ERROR"
    assert failed["error"] == {"text": "no servers could be reached"}


@isctest.mark.with_json_c
def test_json_header_only(dig, ns2):
    """
    Check that the response to a +header-only query has no question
    members and no section arrays, only the header and EDNS.
    """
    result = dig(f"+json +norec +header-only @{ns2.ip} example")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    assert message["QDCOUNT"] == 0
    for member in ("QNAME", "QTYPE", "QTYPEname", "QCLASS", "QCLASSname"):
        assert member not in message
    for section in ("questionRRs", "answerRRs", "authorityRRs", "additionalRRs"):
        assert section not in message
    assert message["EDNS"]["version"] == 0


@isctest.mark.with_json_c
def test_json_reverse_lookup(dig, ns3):
    """
    Check the question and the NXDOMAIN answer of a -x lookup.
    """
    result = dig(f"+json -x 10.0.0.1 @{ns3.ip}")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    assert message["QNAME"] == "1.0.0.10.in-addr.arpa."
    assert message["QTYPEname"] == "PTR"
    assert message["RCODE"] == 3
    assert message["RCODEname"] == "NXDOMAIN"
    assert "answerRRs" not in message
    assert [rr["TYPEname"] for rr in message["authorityRRs"]] == ["SOA"]


@isctest.mark.with_json_c
def test_json_chaos_class(dig, ns2):
    """
    Check that a class other than IN is reported on the question and on
    the records.
    """
    result = dig(f"+json +norec @{ns2.ip} -c CH -t TXT version.bind")
    message = isctest.jsonout.check("dig", result.out)[0]["responseMessage"]
    assert message["QCLASS"] == 3
    assert message["QCLASSname"] == "CH"
    (answer,) = message["answerRRs"]
    assert answer["CLASS"] == 3
    assert answer["CLASSname"] == "CH"
    assert Re(r'^"[^"]+"$').match(answer["rdataTXT"])


@isctest.mark.with_json_c
def test_json_noedns(dig, ns3):
    """
    Check that a response without an OPT record has no EDNS member and
    no cookie verdict.
    """
    result = dig(f"+json +noedns @{ns3.ip} a.example")
    line = isctest.jsonout.check("dig", result.out)[0]
    assert "EDNS" not in line["responseMessage"]
    assert line["responseMessage"]["ARCOUNT"] == 0
    assert "verification" not in line


def test_local_reserved_warning(dig, ns3):
    """
    Check that dig warns about .local queries.
    """
    result = dig(f"@{ns3.ip} local soa")
    assert ";; WARNING: .local is reserved for Multicast DNS" in result.out


def test_nocrypto(dig, ns1):
    """
    Check that +nocrypto omits the key and signature data.
    """
    alg_num = os.environ["DEFAULT_ALGORITHM_NUMBER"]
    result = dig(f"+dnssec +norec +nocrypto DNSKEY . @{ns1.ip}")
    assert Re(rf"256 \d+ {alg_num} \[key id = \d+]") in result.out
    assert Re(r"RRSIG.* \[omitted]") in result.out
    result = dig(f"+norec +nocrypto DS example @{ns1.ip}")
    assert Re(r"DS.* \d+ [12] \[omitted]") in result.out


def test_coflag(dig, ns3):
    """
    Check that dig +coflag sets the EDNS CO flag in the sent query.
    """
    result = dig(f"+tcp @{ns3.ip} +coflag +qr example")
    assert Re(r"^; EDNS: version: 0, flags: co;") in result.out
    assert check_ttl_range(result.out, "SOA", 300)


def test_coflag_yaml(dig, ns3):
    """
    Check that dig +coflag +yaml shows the CO flag in the sent query.
    """
    result = dig(f"+yaml +tcp @{ns3.ip} +coflag +qr example")
    assert edns_yaml(result.out)["flags"] == "co"


@pytest.mark.parametrize(
    "option,sent_flags",
    [
        param("+raflag", "rd ra ad"),
        param("+tcflag", "tc rd ad"),
    ],
)
def test_header_flag_options(dig, ns3, option, sent_flags):
    """
    Check that +raflag/+tcflag set the flag in the sent query and that
    the response is unaffected.
    """
    result = dig(f"+tcp @{ns3.ip} {option} +qr example")
    assert Re(rf"^;; flags: {sent_flags}; QUERY: 1, ANSWER: 0") in result.out
    assert Re(r"^;; flags: qr rd ra; QUERY: 1, ANSWER: 0,") in result.out
    assert check_ttl_range(result.out, "SOA", 300)


def test_zflag(dig, ns3):
    """
    Check that dig +zflag sets the MBZ bit and that named ignores it.
    """
    result = dig(f"+tcp @{ns3.ip} +zflag +qr A example")
    assert Re(r"^;; flags: rd ad; MBZ: 0x4;") in result.out
    assert Re(r"^;; flags: qr rd ra; QUERY: 1") in result.out
    assert check_ttl_range(result.out, "SOA", 300)


def test_ednsopt_08_no_insist(dig, ns3):
    """
    Check that +qr +ednsopt=08 does not cause an INSIST failure.
    """
    result = dig(f"@{ns3.ip} +ednsopt=08 +qr a a.example")
    assert "INSIST" not in result.out
    assert "FORMERR" in result.out


def test_nxname_returns_formerr(dig, ns3):
    """
    checking dig NXNAME returns FORMERR.
    """
    result = dig(f"@{ns3.ip} +qr NXNAME a.example")
    assert Re(r"^; EDE: 30 \(Invalid Query Type\)") in result.out
    assert Re(r"^;a\.example\.\s+IN\sNXNAME$") in result.out
    assert "FORMERR" in result.out


@pytest.mark.parametrize(
    "option",
    [
        param("3", id="number"),
        param("nsid", id="name"),
    ],
)
def test_ednsopt_nsid(dig, ns3, option):
    """
    Check that +ednsopt accepts an option number as well as a name.
    """
    result = dig(f"@{ns3.ip} +ednsopt={option} a.example")
    assert Re(r'NSID: .* \("ns3"\)') in result.out
    assert check_ttl_range(result.out, "A", 300)


def test_ednsopt_update_lease(dig, ns3):
    """
    Check that a single-lease UPDATE-LEASE option prints as expected.
    """
    result = dig(f"@{ns3.ip} +ednsopt=UPDATE-LEASE:00000e10 +qr a.example")
    assert "UPDATE-LEASE: 3600 (1 hour)" in result.out


def test_ednsopt_update_lease_yaml(dig, ns3):
    """
    Check that a single-lease UPDATE-LEASE option prints as expected
    with +yaml.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt=UPDATE-LEASE:00000e10 +qr a.example")
    assert edns_yaml(result.out)["UPDATE-LEASE"]["LEASE"] == 3600
    assert "LEASE: 3600 # 1 hour" in result.out


def test_ednsopt_update_lease_split(dig, ns3):
    """
    Check that a split-lease UPDATE-LEASE option prints as expected.
    """
    result = dig(f"@{ns3.ip} +ednsopt=UPDATE-LEASE:00000e1000127500 +qr a.example")
    assert "UPDATE-LEASE: 3600/1209600 (1 hour/2 weeks)" in result.out


def test_ednsopt_update_lease_split_yaml(dig, ns3):
    """
    Check that a split-lease UPDATE-LEASE option prints as expected
    with +yaml.
    """
    result = dig(
        f"@{ns3.ip} +yaml +ednsopt=UPDATE-LEASE:00000e1000127500 +qr a.example"
    )
    update_lease = edns_yaml(result.out)["UPDATE-LEASE"]
    assert update_lease["LEASE"] == 3600
    assert update_lease["KEY-LEASE"] == 1209600
    assert "LEASE: 3600 # 1 hour" in result.out
    assert "KEY-LEASE: 1209600 # 2 weeks" in result.out


def test_ednsopt_llq(dig, ns3):
    """
    Check that the LLQ option prints as expected.
    """
    result = dig(
        f"@{ns3.ip} +ednsopt=llq:0001000200001234567812345678fefefefe +qr a.example"
    )
    pattern = (
        r"LLQ: Version: 1, Opcode: 2, Error: 0, "
        r"Identifier: 1311768465173141112, Lifetime: 4278124286$"
    )
    assert Re(pattern) in result.out


def test_ednsopt_llq_yaml(dig, ns3):
    """
    Check that the LLQ option prints as expected with +yaml.
    """
    result = dig(
        f"@{ns3.ip} +yaml +ednsopt=llq:0001000200001234567812345678fefefefe "
        "+qr a.example"
    )
    llq = edns_yaml(result.out)["LLQ"]
    assert llq["LLQ-VERSION"] == 1
    assert llq["LLQ-OPCODE"] == 2
    assert llq["LLQ-ERROR"] == 0
    assert llq["LLQ-ID"] == 1311768465173141112
    assert llq["LLQ-LEASE"] == 4278124286


@isctest.mark.with_json_c
def test_ednsopt_llq_json(dig, ns3):
    """
    Check that the deprecated LLQ option is an undecoded OPT1 with +json.
    """
    result = dig(
        f"@{ns3.ip} +json +ednsopt=llq:0001000200001234567812345678fefefefe "
        "+qr a.example"
    )
    assert edns_json_option(result.out, "OPT1") == {
        "code": 1,
        "name": "OPT1",
        "valueHEX": "0001000200001234567812345678FEFEFEFE",
    }


def test_ednsopt_key_tag_empty(dig, ns3):
    """
    Check that an empty key-tag option is sent and FORMERR is returned.
    """
    result = dig(f"@{ns3.ip} +ednsopt=key-tag a.example +qr")
    assert Re(r"; KEY-TAG: *$") in result.out
    assert "status: FORMERR" in result.out


def test_ednsopt_key_tag(dig, ns3):
    """
    Check that a key-tag value list is sent and accepted.
    """
    result = dig(f"@{ns3.ip} +ednsopt=key-tag:00010002 a.example +qr")
    assert Re(r"; KEY-TAG: 1, 2$") in result.out
    assert "status: FORMERR" not in result.out
    assert check_ttl_range(result.out, "A", 300)


def test_ednsopt_key_tag_yaml(dig, ns3):
    """
    Check that a key-tag value list prints as a list with +yaml.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt=key-tag:00010002 a.example +qr")
    assert edns_yaml(result.out)["KEY-TAG"] == [1, 2]


@isctest.mark.with_json_c
def test_ednsopt_key_tag_json(dig, ns3):
    """
    Check that a key-tag value list is a KEYTAG list with +json.
    """
    result = dig(f"@{ns3.ip} +json +ednsopt=key-tag:00010002 a.example +qr")
    assert edns_json_option(result.out, "KEYTAG") == {
        "code": 14,
        "name": "KEYTAG",
        "valueHEX": "00010002",
        "value": {"TAGS": [1, 2]},
    }


def test_ednsopt_key_tag_malformed(dig, ns3):
    """
    Check that a malformed key-tag value list is sent as raw data and
    FORMERR is returned.
    """
    result = dig(f"@{ns3.ip} +ednsopt=key-tag:0001000201 a.example +qr")
    assert "; KEY-TAG: 00 01 00 02 01" in result.out
    assert "status: FORMERR" in result.out


@pytest.mark.parametrize("tag", ["client-tag", "server-tag"])
def test_ednsopt_tag(dig, ns3, tag):
    """
    Check that a valid client/server-tag value is sent and accepted.
    """
    result = dig(f"@{ns3.ip} +ednsopt={tag}:0001 a.example +qr")
    assert Re(rf"; {tag.upper()}: 1$") in result.out
    assert "status: FORMERR" not in result.out


@pytest.mark.parametrize("tag", ["client-tag", "server-tag"])
def test_ednsopt_tag_yaml(dig, ns3, tag):
    """
    Check that a client/server-tag value prints as expected with +yaml.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt={tag}:0001 a.example +qr")
    assert edns_yaml(result.out)[tag.upper()] == 1


@isctest.mark.with_json_c
@pytest.mark.parametrize("tag", ["client-tag", "server-tag"])
def test_ednsopt_tag_json(dig, ns3, tag):
    """
    Check that a client/server-tag value is an integer with +json.
    """
    result = dig(f"@{ns3.ip} +json +ednsopt={tag}:0001 a.example +qr")
    option = edns_json_option(result.out, tag.upper())
    assert option["valueHEX"] == "0001"
    assert option["value"] == {"TAG": 1}


@pytest.mark.parametrize(
    "value",
    [
        param("01", id="too-short"),
        param("000001", id="too-long"),
    ],
)
@pytest.mark.parametrize("tag", ["client-tag", "server-tag"])
def test_ednsopt_tag_bad_length(dig, ns3, tag, value):
    """
    Check that FORMERR is returned for a client/server-tag value of the
    wrong length.
    """
    result = dig(f"@{ns3.ip} +ednsopt={tag}:{value} a.example +qr")
    assert f"; {tag.upper()}" in result.out
    assert "status: FORMERR" in result.out


def test_ednsopt_chain(dig, ns3):
    """
    Check that the CHAIN option prints special characters escaped.
    """
    result = dig(rf'@{ns3.ip} +ednsopt=chain:02002200 a.\000" +qr')
    assert r'; CHAIN: "\000\""' in result.out


def test_ednsopt_chain_yaml(dig, ns3):
    """
    Check that the CHAIN option prints special characters escaped
    with +yaml.
    """
    result = dig(rf'@{ns3.ip} +yaml +ednsopt=chain:02002200 a.\000" +qr')
    assert edns_yaml(result.out)["CHAIN"] == r"\000\""


@isctest.mark.with_json_c
def test_ednsopt_chain_json(dig, ns3):
    """
    Check that the CHAIN option is an absolute name in presentation
    form with +json, with the escapes kept and only the quote escaped
    for JSON.
    """
    result = dig(rf'@{ns3.ip} +json +ednsopt=chain:02002200 a.\000" +qr')
    option = edns_json_option(result.out, "CHAIN")
    assert option["valueHEX"] == "02002200"
    assert option["value"] == {"TRUST-POINT": r"\000\"."}


def test_expire(dig, ns1):
    """
    Check that dig processes +expire.
    """
    result = dig(f"@{ns1.ip} +expire . soa")
    assert "; EXPIRE: 1200 (20 minutes)" in result.out


def test_expire_yaml(dig, ns1):
    """
    Check that dig processes +expire with +yaml.
    """
    result = dig(f"@{ns1.ip} +yaml +expire . soa")
    assert edns_yaml(result.out, "response")["EXPIRE"] == 1200
    assert "EXPIRE: 1200 # 20 minutes" in result.out


@isctest.mark.with_json_c
def test_expire_json(dig, ns1):
    """
    Check that +expire is sent as the empty option, which has an empty
    valueHEX and no value, and answered with the seconds with +json.
    """
    result = dig(f"@{ns1.ip} +json +qr +expire . soa")
    assert edns_json_option(result.out, "EXPIRE", "query") == {
        "code": 9,
        "name": "EXPIRE",
        "valueHEX": "",
    }
    assert edns_json_option(result.out, "EXPIRE", "response") == {
        "code": 9,
        "name": "EXPIRE",
        "valueHEX": "000004B0",
        "value": {"EXPIRE": 1200},
    }


def test_keepalive(dig, ns1):
    """
    Check that dig processes +keepalive.
    """
    result = dig(f"@{ns1.ip} +keepalive . soa +tcp")
    assert "; TCP-KEEPALIVE: 30.0 secs" in result.out


def test_keepalive_yaml(dig, ns1):
    """
    Check that dig processes +keepalive with +yaml.
    """
    result = dig(f"@{ns1.ip} +yaml +keepalive . soa +tcp")
    assert edns_yaml(result.out, "response")["TCP-KEEPALIVE"] == "30.0 secs"


@isctest.mark.with_json_c
def test_keepalive_json(dig, ns1):
    """
    Check that +keepalive is sent as the empty option and answered in
    tenths of a second with +json.
    """
    result = dig(f"@{ns1.ip} +json +qr +keepalive . soa +tcp")
    assert edns_json_option(result.out, "KEEPALIVE", "query") == {
        "code": 11,
        "name": "KEEPALIVE",
        "valueHEX": "",
    }
    assert edns_json_option(result.out, "KEEPALIVE", "response") == {
        "code": 11,
        "name": "KEEPALIVE",
        "valueHEX": "012C",
        "value": {"TIMEOUT": 300},
    }


@pytest.mark.parametrize(
    "payload,expected",
    [
        param("ede:0000666f6f", "; EDE: 0 (Other): (foo)", id="first-defined-code"),
        param(
            "ede:0023",
            "; EDE: 35 (Blocked by Upstream DNS Server)",
            id="last-defined-code",
        ),
        param("ede:0040666f6f", "; EDE: 64: (foo)", id="undefined-code"),
        param("ede", "; EDE:", id="empty"),
        param("ede:00", '; EDE: 00 (".")', id="too-short"),
    ],
)
def test_ednsopt_ede(dig, ns3, payload, expected):
    """
    Check that Extended DNS Error options, including invalid ones with
    a too short payload, are printed correctly.
    """
    result = dig(f"@{ns3.ip} +ednsopt={payload} a.example +qr")
    assert Re("^" + re.escape(expected) + "$") in result.out


@pytest.mark.parametrize(
    "payload,info_code,extra_text",
    [
        param("ede:0000666f6f", "0 (Other)", "foo", id="first-defined-code"),
        param(
            "ede:0023",
            "35 (Blocked by Upstream DNS Server)",
            None,
            id="last-defined-code",
        ),
        param("ede:0040666f6f", 64, "foo", id="undefined-code"),
    ],
)
def test_ednsopt_ede_yaml(dig, ns3, payload, info_code, extra_text):
    """
    Check that Extended DNS Error options are printed correctly
    with +yaml.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt={payload} a.example +qr")
    ede = edns_yaml(result.out)["EDE"]
    assert ede["INFO-CODE"] == info_code
    if extra_text is None:
        assert "EXTRA-TEXT" not in ede
    else:
        assert ede["EXTRA-TEXT"] == extra_text


def test_ednsopt_ede_yaml_specials(dig, ns3):
    """
    Check that EDE extra text with '"' and '\\' specials survives YAML
    quoting.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt=ede:0000666f6f225c a.example +qr")
    assert edns_yaml(result.out)["EDE"]["EXTRA-TEXT"] == 'foo"\\'


@pytest.mark.parametrize(
    "payload,expected",
    [
        param("ede", None, id="empty"),
        param("ede:00", '00 (".")', id="too-short"),
    ],
)
def test_ednsopt_ede_yaml_invalid(dig, ns3, payload, expected):
    """
    Check that invalid Extended DNS Error options with a too short
    payload are printed correctly with +yaml.
    """
    result = dig(f"@{ns3.ip} +yaml +ednsopt={payload} a.example +qr")
    assert edns_yaml(result.out)["EDE"] == expected


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "payload,value",
    [
        param(
            "ede:0000666f6f",
            {"CODE": 0, "Purpose": "Other", "TEXT": "foo"},
            id="first-defined-code",
        ),
        param(
            "ede:0023",
            {"CODE": 35, "Purpose": "Blocked by Upstream DNS Server"},
            id="last-defined-code",
        ),
        param("ede:0040666f6f", {"CODE": 64, "TEXT": "foo"}, id="undefined-code"),
        param(
            "ede:0000666f6f225c",
            {"CODE": 0, "Purpose": "Other", "TEXT": 'foo"\\'},
            id="specials",
        ),
        param("ede", None, id="empty"),
        param("ede:00", None, id="too-short"),
    ],
)
def test_ednsopt_ede_json(dig, ns3, payload, value):
    """
    Check the EDE option with +json: valueHEX is the payload, and value
    the decoded object, with the purpose only for codes IANA names and
    the text only when present; there is no value when the payload is
    empty or too short to decode.
    """
    result = dig(f"@{ns3.ip} +json +ednsopt={payload} a.example +qr")
    option = edns_json_option(result.out, "EDE")
    assert option["valueHEX"] == payload.partition(":")[2].upper()
    assert option.get("value") == value


def test_ednsopt_malformed(dig, ns3):
    """
    Check that dig handles the malformed option '+ednsopt=:'
    gracefully.
    """
    result = dig(f"@{ns3.ip} +ednsopt=: a.example", raise_on_exception=False)
    assert result.rc != 0
    assert "ednsopt no code point specified" in result.err


def test_zoneversion(dig, ns2):
    """
    Check +zoneversion against an authoritative server.
    """
    result = dig(f"@{ns2.ip} +zoneversion a.example")
    assert "; ZONEVERSION: ZONE: example, SOA-SERIAL: 2000042407" in result.out


def test_zoneversion_disabled(dig, ns2):
    """
    Check +zoneversion against an authoritative server with zoneversion
    disabled.
    """
    result = dig(f"@{ns2.ip} +zoneversion a.example.tld")
    assert "status: NOERROR" in result.out
    assert "; ZONEVERSION:" not in result.out


def test_zoneversion_yaml(dig, ns2):
    """
    Check +yaml +zoneversion against an authoritative server.
    """
    result = dig(f"@{ns2.ip} +yaml +zoneversion a.example")
    assert edns_yaml(result.out, "response")["ZONEVERSION"] == {
        "ZONE": "example",
        "SOA-SERIAL": 2000042407,
    }


@isctest.mark.with_json_c
def test_zoneversion_json(dig, ns2):
    """
    Check +json +zoneversion against an authoritative server: the zone
    derived from the question name and the version as the serial
    number.
    """
    result = dig(f"@{ns2.ip} +json +zoneversion a.example")
    assert edns_json_option(result.out, "ZONEVERSION", "response") == {
        "code": 19,
        "name": "ZONEVERSION",
        "valueHEX": "0100773639A7",
        "value": {
            "LABELCOUNT": 1,
            "TYPE": 0,
            "VERSION": 2000042407,
            "ZONE": "example.",
        },
    }


def test_ednsopt_zoneversion(dig, ns2):
    """
    Check that a ZONEVERSION option sent in a query returns FORMERR.
    """
    result = dig(f"@{ns2.ip} +ednsopt=ZONEVERSION:0100000007DA a.example")
    assert "status: FORMERR" in result.out
    assert "; ZONEVERSION:" not in result.out


def test_zoneversion_recursive(dig, ns3):
    """
    Check that +zoneversion via a recursive server returns no
    ZONEVERSION.
    """
    result = dig(f"@{ns3.ip} +zoneversion a.example")
    assert "; ZONEVERSION:" not in result.out


def test_zoneversion_non_serial(dig, ns2):
    """
    Check the display of a non SOA-SERIAL type zoneversion.
    """
    result = dig(f"@{ns2.ip} +qr +ednsopt=ZONEVERSION:0100000007DA a.example")
    assert (
        '; ZONEVERSION: LABELS: 1, TYPE: 0, VALUE: 000007da ("....")' not in result.out
    )


def test_zoneversion_non_serial_yaml(dig, ns2):
    """
    Check the display of a non SOA-SERIAL type zoneversion with +yaml.
    """
    result = dig(f"@{ns2.ip} +qr +ednsopt=ZONEVERSION:0100000007DA a.example +yaml")
    assert "ZONEVERSION" in edns_yaml(result.out)


@isctest.mark.with_json_c
def test_zoneversion_in_query_json(dig, ns2):
    """
    Check that a ZONEVERSION option sent in a query is decoded in the
    +json query message like a response one.
    """
    result = dig(f"@{ns2.ip} +qr +ednsopt=ZONEVERSION:0100000007DA a.example +json")
    assert edns_json_option(result.out, "ZONEVERSION")["value"] == {
        "LABELCOUNT": 1,
        "TYPE": 0,
        "VERSION": 2010,
        "ZONE": "example.",
    }


def test_ednsflags_reenables_edns(dig, ns3):
    """
    Check that +noedns +ednsflags=<nonzero> re-enables EDNS.
    """
    result = dig(f"@{ns3.ip} +qr +noedns +ednsflags=0x70 a.example")
    assert "; EDNS: version: 0, flags:; MBZ: 0x0070, udp: 1232" in result.out
    assert "; EDNS: version: 0, flags:; udp: 1232" in result.out


def test_showbadvers(dig, ns3):
    """
    Check that +showbadvers displays the BADVERS response as well as
    the retry without EDNS version 1.
    """
    result = dig(f"@{ns3.ip} +edns=1 +qr +showbadvers a.example")
    assert "; EDNS: version: 1, flags:; udp: 1232" in result.out
    assert "; EDNS: version: 0, flags:; udp: 1232" in result.out
    assert "status: BADVERS" in result.out
    assert "status: NOERROR" in result.out


def test_showtruncated(dig, ns2):
    """
    Check that +showtruncated displays the truncated response as well
    as the TCP retry.
    """
    result = dig(f"@{ns2.ip} +qr +showtruncated truncated.example TXT")
    assert Re(r"flags:[^;]* tc[ ;].*ANSWER: 0") in result.out
    assert "ANSWER: 100," in result.out


def test_subnet(dig, ns2):
    """
    Check that dig +subnet sends the client subnet.
    """
    result = dig(f"+tcp @{ns2.ip} +subnet=127.0.0.1 A a.example")
    assert "CLIENT-SUBNET: 127.0.0.1/32/0" in result.out
    assert check_ttl_range(result.out, "A", 300)


def test_subnet_last_wins(dig, ns2):
    """
    Check that the last of multiple +subnet options wins.
    """
    result = dig(f"+tcp @{ns2.ip} +subnet=127.0.0.0 +subnet=127.0.0.1 A a.example")
    assert "CLIENT-SUBNET: 127.0.0.1/32/0" in result.out
    assert check_ttl_range(result.out, "A", 300)


@pytest.mark.parametrize("plen", range(1, 25))
def test_subnet_prefix_lengths(dig, ns2, plen):
    """
    Check that dig +subnet masks the address to various prefix
    lengths.
    """
    result = dig(f"+tcp @{ns2.ip} +subnet=255.255.255.255/{plen} A a.example")
    addr = ipaddress.ip_address((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)
    assert "FORMERR" not in result.out
    assert f"CLIENT-SUBNET: {addr}/{plen}/0" in result.out
    assert check_ttl_range(result.out, "A", 300)


@pytest.mark.parametrize("plen", range(9, 16))
def test_subnet_prefix_between_byte_boundaries(dig, ns2, plen):
    """
    Check dig +subnet with prefix lengths between byte boundaries.
    """
    result = dig(f"+tcp @{ns2.ip} +subnet=10.53/{plen} A a.example")
    assert "FORMERR" not in result.out
    assert Re(rf"CLIENT-SUBNET.*/{plen}/0") in result.out
    assert check_ttl_range(result.out, "A", 300)


ZERO_SUBNETS = [
    param("+subnet=0/0", "0.0.0.0/0/0"),
    param("+subnet=0", "0.0.0.0/0/0"),
    param("+subnet=::/0", "::/0/0"),
]


@pytest.mark.parametrize("option,subnet", ZERO_SUBNETS)
def test_subnet_zero(dig, ns2, option, subnet):
    """
    Check that a zero-length client subnet is sent and answered.
    """
    result = dig(f"+tcp @{ns2.ip} {option} A a.example")
    assert "status: NOERROR" in result.out
    assert f"CLIENT-SUBNET: {subnet}" in result.out
    assert "10.0.0.1" in result.out
    assert check_ttl_range(result.out, "A", 300)


@pytest.mark.parametrize("option,subnet", ZERO_SUBNETS)
def test_subnet_zero_yaml(dig, ns2, option, subnet):
    """
    Check that a zero-length client subnet is echoed in the +yaml
    response.
    """
    result = dig(f"+yaml +tcp @{ns2.ip} {option} A a.example")
    assert edns_yaml(result.out, "response")["CLIENT-SUBNET"] == subnet


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "option,address",
    [
        param("+subnet=0/0", "0.0.0.0"),
        param("+subnet=0", "0.0.0.0"),
        param("+subnet=::/0", "::"),
    ],
)
def test_subnet_zero_json(dig, ns2, option, address):
    """
    Check that a zero-length client subnet is echoed as ECS in the
    +json response, with the zero source and scope.
    """
    result = dig(f"+json +tcp @{ns2.ip} {option} A a.example")
    assert edns_json_option(result.out, "ECS", "response")["value"] == {
        "ADDRESS": address,
        "SOURCE": 0,
        "SCOPE": 0,
    }


def test_subnet_yaml(dig, ns2):
    """
    Check that +subnet=dead::/16 is shown in the +yaml query.
    """
    result = dig(f"+yaml +tcp @{ns2.ip} +qr +subnet=dead::/16 A a.example")
    assert edns_yaml(result.out)["CLIENT-SUBNET"] == "dead::/16/0"


@isctest.mark.with_json_c
def test_subnet_json(dig, ns2):
    """
    Check that +subnet=dead::/16 is the ECS option of the +json query.
    """
    result = dig(f"+json +tcp @{ns2.ip} +qr +subnet=dead::/16 A a.example")
    assert edns_json_option(result.out, "ECS") == {
        "code": 8,
        "name": "ECS",
        "valueHEX": "00021000DEAD",
        "value": {"ADDRESS": "dead::", "SOURCE": 16, "SCOPE": 0},
    }


def test_subnet_raw_zero(dig, ns2):
    """
    Check that a raw zero-length ECS option (family 0, source 0,
    scope 0) is rejected by the server with FORMERR.
    """
    result = dig(f"+tcp @{ns2.ip} +ednsopt=8:00000000 A a.example")
    assert "status: FORMERR" in result.out
    assert "CLIENT-SUBNET" not in result.out


def test_subnet_raw_unknown_family(dig, ns2):
    """
    Check that a raw ECS option with an unknown family (3) is sent
    as-is and rejected by the server with FORMERR.
    """
    result = dig(f"+qr +tcp @{ns2.ip} +ednsopt=8:00030000 A a.example")
    assert "status: FORMERR" in result.out
    assert len(result.out.grep("CLIENT-SUBNET: 00 03 00 00")) == 1


def test_origin_preserved_on_tcp_retries(dig, ans4):
    """
    Check that dig preserves the search origin when retrying over
    TCP.
    """
    result = dig(
        f"-d +tcp @{ans4.ip} +retry=1 +time=1 +domain=bar foo",
        raise_on_exception=False,
    )
    assert result.rc != 0
    assert len(result.err.grep("trying origin bar")) == 2
    assert "using root origin" not in result.err


def test_4_and_6_mutually_exclusive(dig, ns2):
    """
    Check that dig rejects -4 combined with -6.
    """
    result = dig(f"+tcp @{ns2.ip} -4 -6 A a.example", raise_on_exception=False)
    assert result.rc != 0
    assert "only one of -4 and -6 allowed" in result.err


@isctest.mark.with_ipv6
def test_ipv6_server_with_ipv4_only(dig):
    """
    Check that dig -4 rejects an IPv6 server address.
    """
    result = dig("+tcp @fd92:7065:b8e:ffff::2 -4 A a.example", raise_on_exception=False)
    assert result.rc != 0
    assert "address family not supported" in result.err


@isctest.mark.with_ipv6
@pytest.mark.parametrize("option", ["+tcp", "+notcp"])
def test_ipv4_server_with_ipv6_only(dig, ns2, option):
    """
    Check that dig -6 does not use a mapped form of an IPv4 server
    address.
    """
    result = dig(f"{option} @{ns2.ip} -6 A a.example")
    assert f"SERVER: ::ffff:{ns2.ip}#" not in result.out


@pytest.fixture(name="set_response_sequence")
def set_response_sequence_fixture(dig, ans5):
    """
    Arm the sequence of AXFR responses served by ans5.
    """

    def _set(sequence):
        dig(f"@{ans5.ip} {sequence}.response-sequence._control TXT")

    return _set


@pytest.mark.parametrize(
    "sequence,tries,expect_failure,eof_errors",
    [
        param("no-response", 2, True, 2, id="immediate-immediate"),
        param("partial-axfr", 2, True, 2, id="partial-partial"),
        param("no-response.partial-axfr", 2, True, 2, id="immediate-partial"),
        param("partial-axfr.no-response", 2, True, 2, id="partial-immediate"),
        param("no-response.complete-axfr", 2, False, 1, id="immediate-complete"),
        param("partial-axfr.complete-axfr", 2, False, 1, id="partial-complete"),
        param("no-response", 1, True, 1, id="tries-1-no-second-retry"),
    ],
)
def test_axfr_retry_upon_tcp_eof(
    dig, ans5, set_response_sequence, sequence, tries, expect_failure, eof_errors
):
    """
    Check the exit code and the number of retries for an AXFR retried
    upon TCP EOF.
    """
    set_response_sequence(sequence)
    result = dig(f"@{ans5.ip} example AXFR +tries={tries}", raise_on_exception=False)
    assert (result.rc != 0) == expect_failure
    # Sanity check: ensure ans5 behaves as expected.
    eof_pattern = Re("communications error.*end of file")
    assert len(result.out.grep(eof_pattern)) == eof_errors


def test_axfr_no_retry_with_retry_0(dig, ans5, set_response_sequence):
    """
    Check that +retry=0 does not retry upon TCP EOF.
    """
    set_response_sequence("no-response")
    result = dig(f"@{ans5.ip} example AXFR +retry=0", raise_on_exception=False)
    assert result.rc != 0
    # Sanity check: ensure ans5 behaves as expected.
    eof_pattern = Re("communications error.*end of file")
    assert len(result.out.grep(eof_pattern)) == 1


@pytest.mark.parametrize(
    "option",
    [
        param("", id="udp"),
        param("+tcp", id="tcp"),
    ],
)
def test_timeout_then_servfail(dig, ans7, option):
    """
    Check that dig handles a timeout followed by a SERVFAIL
    correctly.  See GL #3020 for more information.
    """
    result = dig(f"+timeout=1 +nofail {option} @{ans7.ip} silent-then-servfail.example")
    assert "status: SERVFAIL" in result.out


def test_comments_retry_comment(dig, ans7):
    """
    Check that dig +comments emits the retry comment.
    """
    result = dig(
        f"+timeout=1 +nofail +comments @{ans7.ip} silent-then-servfail.example"
    )
    assert ";; Got SERVFAIL reply from" in result.out


def test_short_comments_suppresses_retry_comment(dig, ans7):
    """
    Check that dig +short +comments does not leak the ";; " comments
    into the short-form output.  +short normally turns comments off, but
    "+short +comments" re-enables them while short form is still in
    effect; the comment output then belongs to the verbose form and
    would corrupt the short output.
    """
    result = dig(
        f"+timeout=1 +nofail +short +comments @{ans7.ip} silent-then-servfail.example"
    )
    assert ";; Got SERVFAIL reply from" not in result.out


ERROR_PATTERN = Re("connection refused|timed out|network unreachable|host unreachable")


@pytest.mark.parametrize(
    "option",
    [
        param("", id="udp"),
        param("+tcp", id="tcp"),
    ],
)
def test_next_server_after_network_unreachable(dig, ns3, option):
    """
    Check that dig tries the next server after a socket network
    unreachable error.
    """
    result = dig(f"{option} @192.0.2.128 @{ns3.ip} a.example")
    assert len(result.out.grep(ERROR_PATTERN)) == 3
    assert "status: NOERROR" in result.out


def test_next_server_after_udp_read_error(dig, ns3):
    """
    Check that dig tries the next server after a UDP socket read
    error.
    """
    result = dig(f"@10.53.0.99 @{ns3.ip} a.example")
    assert "status: NOERROR" in result.out


def test_next_server_after_tcp_read_error(dig, ans7, ns3):
    """
    Check that dig tries the next server after a TCP socket read
    error.
    """
    result = dig(f"+tcp @{ans7.ip} @{ns3.ip} close.example")
    assert "status: NOERROR" in result.out


def test_next_server_after_tcp_connection_error(dig, ns3):
    """
    Check that dig tries the next server after a TCP socket connection
    error/timeout.  The connection error and timeout cases are combined,
    because it is not trivial to simulate the timeout case in a system
    test in Linux without a firewall, but the code which handles error
    cases during connection establishment does not differentiate between
    timeout and other types of errors (unlike during reading), so this
    one check should be sufficient for both cases.
    """
    result = dig(f"+tcp @10.53.0.99 @{ns3.ip} a.example")
    assert len(result.out.grep(ERROR_PATTERN)) == 3
    assert "status: NOERROR" in result.out


@pytest.mark.parametrize(
    "option",
    [
        param("", id="udp"),
        param("+tcp", id="tcp"),
    ],
)
def test_next_server_after_read_timeout(dig, ans7, ns3, option):
    """
    Check that dig tries the next server after socket read timeouts.
    """
    result = dig(f"+timeout=1 {option} @{ans7.ip} @{ns3.ip} silent.example")
    assert "status: NOERROR" in result.out


def test_mapped_ipv6_server_refused(dig, ans7):
    """
    Check that dig refuses to use a server with an IPv4-mapped IPv6
    address after failing with the regular IP address.  See GL #3248
    for more information.
    """
    result = dig(f"@{ans7.ip} @::ffff:{ans7.ip} silent.example")
    assert ";; Skipping mapped address" in result.out
    assert ";; No acceptable nameservers" in result.out


def test_qr_and_y_with_failed_query(dig, ns3):
    """
    Check that dig handles printing query information with +qr and +y
    when multiple queries are involved, including a failed one.  See
    GL #3244 for more information.
    """
    result = dig(f"+timeout=1 +qr +y @127.0.0.1 @{ns3.ip} a.example")
    assert "IN A 10.0.0.1" in result.out


def test_startup_banner_default(dig, ans7):
    """
    Check that dig prints the startup banner by default, including on
    the error path.  This makes the absence check with +nocmd
    meaningful.
    """
    result = dig(
        f"silent.example @{ans7.ip} +notcp +timeout=1 +tries=1",
        raise_on_exception=False,
    )
    assert result.rc != 0
    assert "<<>> DiG" in result.out
    assert "no servers could be reached" in result.out


def test_nocmd_after_query_name(dig, ans7):
    """
    Check that +nocmd placed after the query name suppresses the
    startup banner, including on the error path.  This regressed because
    the banner was built as soon as the query name was seen, before
    +nocmd had been parsed.
    """
    result = dig(
        f"silent.example @{ans7.ip} +notcp +timeout=1 +tries=1 +nocmd",
        raise_on_exception=False,
    )
    assert result.rc != 0
    assert "<<>> DiG" not in result.out
    assert "no servers could be reached" in result.out


def test_yaml_valid_when_no_server_reached(dig, ans7):
    """
    Check that dig +yaml produces valid YAML when no servers could be
    reached; the ";"-prefixed startup banner must not precede the
    DIG_ERROR block.  The query name is deliberately placed before +yaml
    on the command line: that is what makes dig build the banner (while
    +cmd is still in effect) before switching to YAML output, which is
    the ordering that regressed.
    """
    result = dig(
        f"silent.example @{ans7.ip} +notcp +timeout=1 +tries=1 +yaml",
        raise_on_exception=False,
    )
    assert result.rc != 0
    assert parse_yaml(result.out)[0]["type"] == "DIG_ERROR"


@isctest.mark.with_json_c
def test_json_valid_when_no_server_reached(dig, ans7):
    """
    Check that dig +json produces only JSON when no servers could be
    reached; the ";"-prefixed startup banner must not precede the ERROR
    line.  The query name is deliberately placed before +json on the
    command line, which makes dig build the banner (while +cmd is still
    in effect) before switching to JSON output.
    """
    result = dig(
        f"silent.example @{ans7.ip} +notcp +timeout=1 +tries=1 +json",
        raise_on_exception=False,
    )
    assert result.rc != 0
    lines = isctest.jsonout.check("dig", result.out)
    assert lines[-1]["type"] == "ERROR"


@isctest.mark.with_ipv6
def test_source_address_both_families_no_crash(dig, ns1):
    """
    Check that dig with an IPv4 source address and a server with both
    IPv4 and IPv6 addresses does not crash.  @localhost is not really
    expected to have an answer for the query; only a crash (termination
    by a signal) is an error.  Without IPv6, @localhost resolves to the
    IPv4 address only and the address-family mismatch under test never
    happens.  See GL #5609 for more information.
    """
    result = dig(f"@localhost example -b {ns1.ip}", raise_on_exception=False)
    assert result.rc >= 0


def test_yaml_any_output(dig, ns3):
    """
    Check the structure of dig +yaml output for an ANY query.
    """
    result = dig(f"+qr +yaml @{ns3.ip} any ns2.example")
    messages = parse_yaml(result.out)
    query = messages[0]["message"]["query_message_data"]
    assert query["status"] == "NOERROR"
    response = messages[1]["message"]["response_message_data"]
    assert response["status"] == "NOERROR"
    assert response["QUESTION_SECTION"][0] == "ns2.example. IN ANY"


def test_yaml_ipv6_trailing_zeroes(dig, ns3):
    """
    Check dig +yaml output of an IPv6 address ending in zeroes.
    """
    result = dig(f"+qr +yaml @{ns3.ip} aaaa d.example")
    response = parse_yaml(result.out)[1]["message"]["response_message_data"]
    answer = response["ANSWER_SECTION"][0]
    assert answer == "d.example. 300 IN AAAA fd92:7065:b8e:ffff::0"


@isctest.mark.with_json_c
def test_json_ipv6_trailing_zeroes(dig, ns3):
    """
    Check dig +json output of an IPv6 address ending in zeroes: the
    presentation form, with no trailing zero appended.
    """
    result = dig(f"+json @{ns3.ip} aaaa d.example")
    answer = isctest.jsonout.check("dig", result.out)[0]["responseMessage"][
        "answerRRs"
    ][0]
    assert answer["rdataAAAA"] == "fd92:7065:b8e:ffff::"


@pytest.mark.parametrize(
    "qname", ["yaml", "'.yaml", "[.yaml", "{.yaml", "&.yaml", "#.yaml"]
)
def test_yaml_special_characters_in_qname(dig, ns3, qname):
    """
    Check that qnames containing characters special to YAML are quoted
    correctly in dig +yaml output.
    """
    result = dig(f"@{ns3.ip} +yaml {qname}.example TXT +qr")
    query = parse_yaml(result.out)[0]["message"]["query_message_data"]
    question = query["QUESTION_SECTION"][0]
    assert question == f"{qname}.example. IN TXT"
    response = parse_yaml(result.out)[1]["message"]["response_message_data"]
    answer = response["ANSWER_SECTION"][0]
    assert answer == f'{qname}.example. 300 IN TXT "a: b"'


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "qname", ["yaml", "'.yaml", "[.yaml", "{.yaml", "&.yaml", "#.yaml"]
)
def test_json_special_characters_in_qname(dig, ns3, qname):
    """
    Check that qnames containing characters special to YAML pass
    through dig +json output unchanged in the query and the answer.
    """
    result = dig(f"@{ns3.ip} +json {qname}.example TXT +qr")
    line = isctest.jsonout.check("dig", result.out)[0]
    assert line["queryMessage"]["QNAME"] == f"{qname}.example."
    answer = line["responseMessage"]["answerRRs"][0]
    assert answer["NAME"] == f"{qname}.example."
    assert answer["rdataTXT"] == '"a: b"'


def test_yaml_character_values(dig, ns3):
    """
    Check the quoting of all 256 character values in dig +yaml TXT
    output.
    """

    def quoted(i):
        char = chr(i)
        if char in ('"', "\\"):
            return f'"\\{char}"'
        if 32 <= i <= 126:
            return f'"{char}"'
        return f'"\\{i:03d}"'

    result = dig(f"@{ns3.ip} +yaml all.yaml.example TXT +qr")
    response = parse_yaml(result.out)[1]["message"]["response_message_data"]
    answer = response["ANSWER_SECTION"][0]
    strings = " ".join(quoted(i) for i in range(256))
    assert answer == f"all.yaml.example. 300 IN TXT {strings}"


@isctest.mark.with_json_c
def test_json_slash_not_escaped(dig, ns3):
    """
    Check that a slash is written as it is: only the quote and the
    backslash are escaped in JSON strings.
    """
    result = dig(f"@{ns3.ip} +json a/b.example")
    assert '"QNAME":"a/b.example."' in result.out


@isctest.mark.with_json_c
def test_json_character_values(dig, ns3):
    """
    Check that all 256 character values of a TXT record reach dig +json
    output in presentation form: \\DDD escapes for the non-printable
    octets and backslash escapes for the quote and the backslash.
    """

    def quoted(i):
        char = chr(i)
        if char in ('"', "\\"):
            return f'"\\{char}"'
        if 32 <= i <= 126:
            return f'"{char}"'
        return f'"\\{i:03d}"'

    result = dig(f"@{ns3.ip} +json all.yaml.example TXT")
    answer = isctest.jsonout.check("dig", result.out)[0]["responseMessage"][
        "answerRRs"
    ][0]
    assert answer["rdataTXT"] == " ".join(quoted(i) for i in range(256))


def test_deflag(dig, ns3):
    """
    Check that the DE flag is sent when specified.
    """
    result = dig(f"@{ns3.ip} +de a.example +qr")
    assert "flags: de" in result.out
    result = dig(f"@{ns3.ip} a.example +qr")
    assert "flags: de" not in result.out
