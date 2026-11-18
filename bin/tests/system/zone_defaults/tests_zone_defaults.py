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

import dns.message
import dns.rcode
import pytest

import isctest

pytestmark = pytest.mark.extra_artifacts(["ns1/*.db", "ns1/*.nzd*", "ns1/*.nzf*"])


def bootstrap():
    base = """$TTL 300
@ SOA ns hostmaster 1 3600 1200 604800 300
  NS ns
ns A 192.0.2.1
"""
    for count in (2, 3, 4):
        records = "".join(f"host A 192.0.2.{i + 10}\n" for i in range(count))
        Path(f"ns1/records{count}.db").write_text(base + records, encoding="ascii")
    Path("ns1/badname.db").write_text(base + "bad_name A 192.0.2.2\n", encoding="ascii")


@pytest.mark.parametrize("source", ["10.53.0.2", "10.53.0.3"])
@pytest.mark.parametrize(
    "zone,global_rcode,local_rcode",
    [
        ("inherited", dns.rcode.REFUSED, dns.rcode.NOERROR),
        ("limited", dns.rcode.SERVFAIL, dns.rcode.NOERROR),
        ("template", dns.rcode.NOERROR, dns.rcode.NOERROR),
        ("override", dns.rcode.SERVFAIL, dns.rcode.SERVFAIL),
        ("checknames", dns.rcode.SERVFAIL, dns.rcode.NOERROR),
        ("checknames-override", dns.rcode.SERVFAIL, dns.rcode.SERVFAIL),
    ],
)
def test_defaults_precedence(ns1, source, zone, global_rcode, local_rcode):
    expected = global_rcode if source == "10.53.0.2" else local_rcode
    isctest.query.tcp(
        dns.message.make_query(f"{zone}.example", "SOA"),
        ns1.ip,
        source=source,
        expected_rcode=expected,
    )


def test_defaults_dynamic_and_reconfig(ns1):
    """
    Dynamic zones and NZD reloads use the same view defaults as static zones.
    """
    ns1.rndc('addzone dynamic.example in local { type primary; file "records3.db"; };')
    query = dns.message.make_query("host.dynamic.example", "A")
    answer = isctest.query.tcp(query, ns1.ip, source="10.53.0.3")
    assert len(answer.answer[0]) == 3

    ns1.reconfigure()
    answer = isctest.query.tcp(query, ns1.ip, source="10.53.0.3")
    assert len(answer.answer[0]) == 3

    ns1.rndc(
        "modzone dynamic.example in local { template generous; "
        'file "records3.db"; allow-query { none; }; };'
    )
    isctest.query.tcp(
        query, ns1.ip, source="10.53.0.3", expected_rcode=dns.rcode.REFUSED
    )
    ns1.rndc(
        'modzone dynamic.example in local { template generous; file "records3.db"; };'
    )
    answer = isctest.query.tcp(query, ns1.ip, source="10.53.0.3")
    assert len(answer.answer[0]) == 3

    # Replace the view ACL; existing zones must receive the new parsed ACL.
    config = Path("ns1/named.conf")
    text = config.read_text(encoding="utf-8")
    config.write_text(
        text.replace(
            "match-clients { any; };\n\tallow-query { any; };",
            "match-clients { any; };\n\tallow-query { none; };",
        ),
        encoding="utf-8",
    )
    ns1.reconfigure()
    isctest.query.tcp(
        dns.message.make_query("inherited.example", "SOA"),
        ns1.ip,
        source="10.53.0.3",
        expected_rcode=dns.rcode.REFUSED,
    )
    # The template override still wins over the replacement view ACL.
    answer = isctest.query.tcp(query, ns1.ip, source="10.53.0.3")
    assert len(answer.answer[0]) == 3


def test_undefined_inherited_also_notify(ns1):
    cmd = ns1.rndc(
        'addzone notify.example in local { type primary; file "records2.db"; '
        "notify explicit; };",
        raise_on_exception=False,
    )
    assert cmd.rc == 1
