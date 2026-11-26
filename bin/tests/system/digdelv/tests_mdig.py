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
Tests for the mdig tool.
"""

import os

import pytest

from digdelv.common import ARTIFACTS, parse_yaml

import isctest
import isctest.mark

pytestmark = [
    pytest.mark.extra_artifacts(ARTIFACTS),
]


@pytest.fixture(name="mdig")
def mdig_fixture(named_port):
    return isctest.run.EnvCmd("MDIG", f"-p {named_port}")


def test_tcp_with_source_address_and_port(mdig, ns3):
    """
    Check that mdig +tcp works with a source address and port.  When
    running more than once in quick succession with a source
    address#port, the query can fail with "response failed with address
    not available" because the address#port is still busy; that error is
    not interesting, only the unexpected error case is.  See GL #4969
    for more information.
    """
    extraport8 = os.environ["EXTRAPORT8"]
    result = mdig(
        f"-b {ns3.ip}#{extraport8} +tcp @{ns3.ip} example", raise_on_exception=False
    )
    assert "unexpected error" not in result.out
    assert "unexpected error" not in result.err


def test_ednsopt_malformed(mdig, ns3):
    """
    Check that mdig handles the malformed option '+ednsopt=:'
    gracefully.
    """
    result = mdig(f"@{ns3.ip} +ednsopt=: a.example", raise_on_exception=False)
    assert result.rc != 0
    assert "ednsopt no code point specified" in result.err


def test_ednsopt_ednsopts(mdig, ns3):
    """
    Check that mdig handles multiple queries with ednsopts.
    """
    result = mdig(f"@{ns3.ip} +ednsopt=100:00 a.example b.example")
    assert result.rc == 0


def test_dnskey_norrcomments(mdig, ns3, zsk):
    """
    Check that +multi +norrcomments suppresses the DNSKEY comment
    (the default is rrcomments).
    """
    result = mdig(f"+tcp @{ns3.ip} +multi +norrcomments -t DNSKEY example")
    assert zsk.rrcomment not in result.out


def test_soa_norrcomments(mdig, ns3):
    """
    Check that +multi +norrcomments suppresses the SOA field
    comments.
    """
    result = mdig(f"+tcp @{ns3.ip} +multi +norrcomments -t SOA example")
    assert "; serial" not in result.out


def test_yaml_output(mdig, ns3):
    """
    Check the structure of mdig +yaml output.
    """
    result = mdig(f"+yaml @{ns3.ip} -t any ns2.example")
    response = parse_yaml(result.out)[0]["message"]["response_message_data"]
    assert response["status"] == "NOERROR"
    assert response["QUESTION_SECTION"][0] == "ns2.example. IN ANY"


@isctest.mark.with_json_c
def test_json_envelope(mdig, ns3, named_port):
    """
    Check the top-level transport members of a +json MESSAGE line.
    Without -b the socket is bound to the unspecified address, which is
    what is reported, as dig does.
    """
    result = mdig(f"+json @{ns3.ip} ns2.example")
    lines = isctest.jsonout.parse(result.out)
    assert len(lines) == 1
    line = lines[0]
    assert line["type"] == "MESSAGE"
    assert line["socketFamily"] == "INET"
    assert line["socketProtocol"] == "UDP"
    assert line["responseAddress"] == ns3.ip
    assert line["responsePort"] == named_port
    assert line["queryAddress"] == "0.0.0.0"
    assert line["queryPort"] == 0

    result = mdig(f"+json -b {ns3.ip} @{ns3.ip} ns2.example")
    lines = isctest.jsonout.parse(result.out)
    assert len(lines) == 1
    assert lines[0]["queryAddress"] == ns3.ip
    assert lines[0]["queryPort"] == 0


@isctest.mark.with_json_c
def test_json_response_message(mdig, ns3):
    """
    Check the responseMessage object of a +json line.
    """
    result = mdig(f"+json @{ns3.ip} ns2.example")
    lines = isctest.jsonout.check("mdig", result.out)
    assert len(lines) == 1
    message = lines[0]["responseMessage"]
    assert message["QR"] == 1
    assert message["RCODEname"] == "NOERROR"
    assert message["QNAME"] == "ns2.example."
    assert message["QTYPEname"] == "A"
    assert message["questionRRs"] == [
        {
            "NAME": "ns2.example.",
            "TYPE": 1,
            "TYPEname": "A",
            "CLASS": 1,
            "CLASSname": "IN",
        }
    ]
    assert message["answerRRs"][0]["rdataA"] == "10.53.0.2"
    assert message["EDNS"]["version"] == 0
    assert message["EDNS"]["rcode"] == "NOERROR"


@isctest.mark.with_json_c
def test_json_error_line(mdig, ns3):
    """
    Check that a failed query is reported as an ERROR line.
    """
    result = mdig(
        f"+json +timeout=1 +retry=0 @{ns3.ip} -p 1 ns2.example",
        raise_on_exception=False,
    )
    assert isctest.jsonout.check("mdig", result.out) == [
        {"type": "ERROR", "error": {"text": "response failed with connection refused"}}
    ]


@isctest.mark.with_json_c
def test_json_tcp(mdig, ns3):
    """
    Check that a +tcp query is reported with the TCP socket protocol.
    """
    result = mdig(f"+json +tcp @{ns3.ip} a.example")
    lines = isctest.jsonout.check("mdig", result.out)
    assert len(lines) == 1
    assert lines[0]["socketProtocol"] == "TCP"
    assert lines[0]["responseMessage"]["answerRRs"][0]["rdataA"] == "10.0.0.1"


@isctest.mark.with_json_c
def test_json_several_queries(mdig, ns3):
    """
    Check that each query of a pipelined run gets its own MESSAGE line.
    The responses are printed as they arrive, in no particular order.
    """
    result = mdig(f"+json @{ns3.ip} a.example b.example -t AAAA c.example")
    lines = isctest.jsonout.check("mdig", result.out)
    questions = {
        (line["responseMessage"]["QNAME"], line["responseMessage"]["QTYPEname"])
        for line in lines
    }
    assert len(lines) == 3
    assert questions == {
        ("a.example.", "A"),
        ("b.example.", "A"),
        ("c.example.", "AAAA"),
    }


@isctest.mark.with_json_c
def test_json_edns_options(mdig, ns3):
    """
    Check the EDNS object of a response: the options the server answers
    are decoded, with their wire form next to the value.
    """
    result = mdig(f"+json +nsid +cookie @{ns3.ip} a.example")
    edns = isctest.jsonout.check("mdig", result.out)[0]["responseMessage"]["EDNS"]
    assert edns["flags"] == []
    assert edns["udpsize"] == 1232
    options = {option["name"]: option for option in edns["options"]}
    assert set(options) == {"NSID", "COOKIE"}
    assert options["NSID"]["code"] == 3
    assert options["NSID"]["valueHEX"] == "6E7333"
    assert options["NSID"]["value"] == {"TEXT": "ns3"}
    cookie = options["COOKIE"]
    assert cookie["valueHEX"] == cookie["value"]["CLIENT"] + cookie["value"]["SERVER"]


@isctest.mark.with_json_c
def test_json_noedns(mdig, ns3):
    """
    Check that a response without an OPT record has no EDNS member.
    """
    result = mdig(f"+json +noedns @{ns3.ip} a.example")
    message = isctest.jsonout.check("mdig", result.out)[0]["responseMessage"]
    assert message["ARCOUNT"] == 0
    assert "EDNS" not in message


@isctest.mark.with_json_c
def test_json_dnssec(mdig, ns2):
    """
    Check that +dnssec sets the DO flag and that the signatures are
    listed as records of their own in every section.
    """
    result = mdig(f"+json +norec +dnssec @{ns2.ip} -t SOA example")
    message = isctest.jsonout.check("mdig", result.out)[0]["responseMessage"]
    assert message["AA"] == 1
    assert message["EDNS"]["flags"] == ["DO"]
    assert [rr["TYPEname"] for rr in message["answerRRs"]] == ["SOA", "RRSIG"]
    assert message["answerRRs"][1]["rdataRRSIG"].startswith("SOA ")
    assert "RRSIG" in [rr["TYPEname"] for rr in message["authorityRRs"]]
    assert "RRSIG" in [rr["TYPEname"] for rr in message["additionalRRs"]]


@isctest.mark.with_json_c
@pytest.mark.parametrize("options", ["+json +yaml", "+yaml +json"])
def test_json_and_yaml_rejected(mdig, ns3, options):
    """
    Check that mdig refuses +json together with +yaml, in either order,
    and that turning one of them off again makes the other usable.
    """
    result = mdig(f"{options} @{ns3.ip} a.example", raise_on_exception=False)
    assert result.rc != 0
    assert result.out == ""
    assert "only one of +json and +yaml allowed" in result.err

    result = mdig(f"+yaml +noyaml +json @{ns3.ip} a.example")
    assert len(isctest.jsonout.check("mdig", result.out)) == 1
