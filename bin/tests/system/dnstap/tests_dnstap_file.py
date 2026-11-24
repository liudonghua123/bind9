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
Check the dnstap file output: the frames logged for authoritative, recursive
and forwarding traffic, the reopen/roll commands, and the dnstap-read formats.
"""

from re import compile as Re

import os
import re

import dns.update
import pytest
import yaml

from dnstap.common import ARTIFACTS, check_counts, dnstap_read
from isctest.util import param

import isctest
import isctest.mark

pytestmark = [
    isctest.mark.with_dnstap,
    pytest.mark.requires_zones_loaded("ns1", "ns2", "ns3", "ns4", "ns5"),
    pytest.mark.extra_artifacts(ARTIFACTS),
]


def query(server, qname="a.example.", qtype="A"):
    msg = isctest.query.create(qname, qtype)
    return isctest.query.udp(msg, server.ip)


@pytest.fixture(scope="module", autouse=True)
def captures(ns1, ns2, ns3, ns5):
    """
    Generate the dnstap traffic and flush it to disk.

    After this fixture runs, "nsX/dnstap.out.save" holds the frames logged
    before the output files were reopened and "nsX/dnstap.out" the frames
    logged afterwards.
    """
    # Both the 'a.example/A' lookup and the './NS' lookup to ns1 need to
    # complete before reopening/rolling for the counts to be correct.
    with ns1.watch_log_from_start() as watcher:
        query(ns3)
        watcher.wait_for_line("(.): reset client")

    # Check three different dnstap reopen/roll methods:
    for ns in (ns1, ns2, ns5):
        os.rename(f"{ns}/dnstap.out", f"{ns}/dnstap.out.save")
    ns1.rndc("dnstap-reopen")
    ns2.rndc("dnstap -reopen")
    ns3.rndc("dnstap -roll")
    ns5.rndc("dnstap -reopen")

    # Send test traffic.
    query(ns5)
    update = dns.update.Update("example")
    update.add("b.example.", 3600, "A", "10.10.10.10")
    ns2.nsupdate(update)

    # File output should be flushed once a second according to the libfstrm
    # source, but it doesn't seem to happen until enough data has
    # accumulated. To get all the output, we stop the name servers, forcing
    # a flush on shutdown. It would be nice to find a better way to do this.
    for ns in (ns1, ns2, ns3, ns5):
        ns.stop()

    os.rename("ns3/dnstap.out.0", "ns3/dnstap.out.save")


@pytest.mark.parametrize(
    "ns, expected",
    [
        param("ns1", {"TCP": 6, "AQ": 3, "AR": 2, "CR": 1}),
        param("ns2", {"UDP": 2, "TCP": 2, "AQ": 2, "AR": 1, "CR": 1}),
        param("ns3", {"UDP": 4, "TCP": 6, "AQ": 1, "CQ": 1, "CR": 2, "RQ": 3, "RR": 3}),
        param("ns5", {"TCP": 2, "AQ": 1, "CR": 1}),
    ],
)
def test_initial_counts(ns, expected):
    check_counts(f"{ns}/dnstap.out.save", expected)


@pytest.mark.parametrize(
    "ns, expected",
    [
        param("ns1", {}),
        param("ns2", {"UDP": 2, "UQ": 1, "UR": 1}),
        param("ns3", {"UDP": 2, "CQ": 1, "CR": 1}),
        param("ns5", {"UDP": 4, "CQ": 1, "CR": 1, "FQ": 1, "FR": 1}),
    ],
)
def test_reopened_counts(ns, expected):
    check_counts(f"{ns}/dnstap.out", expected)


def test_client_query_destination_port(ns3, named_port):
    """
    Check that the destination UDP port is logged for client queries.
    """
    pattern = Re(rf"CQ [0-9:.]+ -> {re.escape(ns3.ip)}:{named_port} UDP")
    assert pattern in dnstap_read("ns3/dnstap.out.save").out


def test_yaml_output():
    frames = list(yaml.safe_load_all(dnstap_read("ns3/dnstap.out.save", "-y").out))
    assert frames
    for frame in frames:
        assert frame["type"] == "MESSAGE"
        assert frame["identity"] == "ns3"
        assert frame["version"] == "xxx"


@isctest.mark.with_json_c
def test_json_output():
    result = dnstap_read("ns3/dnstap.out.save", "-j")
    frames = isctest.jsonout.check("dnstap-read", result.out)
    assert frames
    for frame in frames:
        assert frame["identity"] == "ns3"
        assert frame["version"] == "xxx"


MESSAGE_TYPES = {
    "AQ": "AUTH_QUERY",
    "AR": "AUTH_RESPONSE",
    "CQ": "CLIENT_QUERY",
    "CR": "CLIENT_RESPONSE",
    "FQ": "FORWARDER_QUERY",
    "FR": "FORWARDER_RESPONSE",
    "RQ": "RESOLVER_QUERY",
    "RR": "RESOLVER_RESPONSE",
    "UQ": "UPDATE_QUERY",
    "UR": "UPDATE_RESPONSE",
}


@isctest.mark.with_json_c
@pytest.mark.parametrize(
    "path",
    [
        "ns1/dnstap.out.save",
        "ns2/dnstap.out.save",
        "ns3/dnstap.out.save",
        "ns5/dnstap.out.save",
        "ns2/dnstap.out",
        "ns3/dnstap.out",
        "ns5/dnstap.out",
    ],
)
def test_json_matches_text_output(path):
    """
    Check that every frame is one JSON line saying what the text line
    of the frame says: the message type, both socket addresses, the
    protocol, the message size and the question.

    Each line of the text output looks like:

        22-Jun-2022 12:09:06.168 RQ 10.53.0.3:56306 -> 10.53.0.2:7523 UDP 54b example/IN/A
    """
    text = dnstap_read(path).out.splitlines()
    frames = isctest.jsonout.check("dnstap-read", dnstap_read(path, "-j").out)
    assert frames
    assert len(frames) == len(text)
    for line, frame in zip(text, frames):
        _, _, mtype, source, arrow, destination, protocol, size, question = line.split()
        direction = "query" if arrow == "->" else "response"
        message = frame[f"{direction}Message"]
        assert frame["type"] == MESSAGE_TYPES[mtype]
        assert frame["socketFamily"] == "INET"
        assert frame["socketProtocol"] == protocol
        assert f"{frame['queryAddress']}:{frame['queryPort']}" == source
        assert f"{frame['responseAddress']}:{frame['responsePort']}" == destination
        assert f"{message['messageLength']}b" == size
        assert message["QR"] == (0 if direction == "query" else 1)
        assert (
            "/".join(
                [
                    message["QNAME"].rstrip(".") or ".",
                    message["QCLASSname"],
                    message["QTYPEname"],
                ]
            )
            == question
        )


@isctest.mark.with_json_c
def test_json_update_frames():
    """
    Check that the frames of a dynamic update carry the UPDATE opcode,
    the zone as the question and the added record in the query only.
    """
    frames = isctest.jsonout.check(
        "dnstap-read", dnstap_read("ns2/dnstap.out", "-j").out
    )
    request, response = frames
    assert request["type"] == "UPDATE_QUERY"
    assert response["type"] == "UPDATE_RESPONSE"
    for message in (request["queryMessage"], response["responseMessage"]):
        assert message["Opcodename"] == "UPDATE"
        assert message["QNAME"] == "example."
        assert message["QTYPEname"] == "SOA"
    (record,) = request["queryMessage"]["authorityRRs"]
    assert record["NAME"] == "b.example."
    assert record["TTL"] == 3600
    assert record["rdataA"] == "10.10.10.10"
    assert response["responseMessage"]["RCODEname"] == "NOERROR"
    assert "authorityRRs" not in response["responseMessage"]


@isctest.mark.with_json_c
def test_json_query_zone():
    """
    Check that the frames of a resolver's outgoing queries name the zone
    cut the query was sent for.
    """
    frames = isctest.jsonout.check(
        "dnstap-read", dnstap_read("ns3/dnstap.out.save", "-j").out
    )
    zones = {
        frame["queryZone"] for frame in frames if frame["type"].startswith("RESOLVER_")
    }
    assert zones == {".", "example."}
    assert all(
        "queryZone" not in frame
        for frame in frames
        if frame["type"].startswith("CLIENT_")
    )


def test_hex_output():
    hexdump = dnstap_read("ns3/dnstap.out", "-x").out.splitlines()[-1]
    result = isctest.run.cmd(
        [os.environ["WIREFORMAT"]], input_text=hexdump.encode("ascii")
    )
    assert "status: NOERROR" in result.out
    assert "ANSWER: 3, AUTHORITY: 0" in result.out
