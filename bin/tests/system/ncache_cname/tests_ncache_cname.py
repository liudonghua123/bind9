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

from re import compile as Re

import time

import dns.rrset
import pytest

import isctest

INSECURE_CNAME = "www.insecure.example."
INSECURE_TARGET = "target.insecure.example."
SECURE_NO_CNAME = "nocname.example."
PREFETCH_CNAME = "alias.insecure.example."

# ns2 has "prefetch 10 16".
PREFETCH_TRIGGER = 10

pytestmark = pytest.mark.extra_artifacts(
    [
        "ans1/dsset-*",
        "ans1/zones/*.db",
        "ans1/zones/*.db.signed",
    ]
)


def bootstrap():
    child = isctest.zone.Zone("insecure.example.", isctest.template.ANS1)
    child.configure()

    parent = isctest.zone.Zone("example.", isctest.template.ANS1, signed=True)
    parent.delegations = [child]
    parent.configure(csk=True)

    return {"trust_anchors": parent.trust_anchors()}


def test_cd_cname_answer_meets_cached_cname_nodata(ns2):
    """
    ans1 serves the unsigned zone insecure.example, in which
    www.insecure.example has no CNAME record, yet it answers A queries for
    that name with a CNAME.  A CD=0 CNAME query gets the NODATA validated
    as insecure and cached.  A CD=1 A query then starts a non-validating
    fetch, whose CNAME answer is less trusted than that negative entry.
    ns2 must follow the CNAME all the same: the entry denies the CNAME type
    and says nothing about A.  Before the fix, ns2 answered with an empty
    NOERROR until the negative entry expired.
    """
    # Cache a NODATA for CNAME, validated as insecure.
    msg = isctest.query.create(INSECURE_CNAME, "CNAME")
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    isctest.check.noadflag(res)
    isctest.check.empty_answer(res)

    # The CD=1 answer must follow the CNAME.
    msg = isctest.query.create(INSECURE_CNAME, "A", cd=True)
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    assert res.answer == [
        dns.rrset.from_text(INSECURE_CNAME, 300, "IN", "CNAME", INSECURE_TARGET),
        dns.rrset.from_text(INSECURE_TARGET, 300, "IN", "A", "192.0.2.1"),
    ], res


def test_cd_cname_answer_meets_validated_cname_nodata(ans1, ns2):
    """
    ans1 serves the signed zone example, in which nocname.example has no
    CNAME record, yet it answers A queries for that name with an unsigned
    CNAME.  A CD=0 CNAME query gets the NODATA validated as secure and
    cached.  A CD=1 A query then starts a non-validating fetch, whose CNAME
    answer ns2 must discard: DNSSEC proves that the name has no CNAME.

    This test passes on an unpatched resolver too.  It fails if the fix
    lets an unsigned CNAME replace a secure denial.
    """
    # Cache a NODATA for CNAME, validated as secure.
    msg = isctest.query.create(SECURE_NO_CNAME, "CNAME")
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    isctest.check.adflag(res)
    isctest.check.empty_answer(res)

    # The CD=1 query must reach ans1, and its CNAME answer must be
    # discarded.
    with ans1.watch_log_from_here() as watcher:
        msg = isctest.query.create(SECURE_NO_CNAME, "A", cd=True)
        res = isctest.query.udp(msg, ns2.ip)
        watcher.wait_for_line(f"Received {SECURE_NO_CNAME.rstrip('.')}/IN/A ")
    isctest.check.noerror(res)
    isctest.check.empty_answer(res)


def test_cname_prefetch_asks_for_client_qtype(ans1, ns2):
    """
    The unsigned zone insecure.example holds alias.insecure.example, a
    CNAME with the lowest TTL that ns2 prefetches.  When an A query finds
    the cached CNAME close to its expiry, ns2 must refresh it with an A
    query.  From a server that answers A queries with a CNAME it does not
    hold, as for www.insecure.example, a CNAME query would get NODATA, and
    a negative entry would take the place of the CNAME in the cache.
    Before the fix, the prefetch was a CNAME query.
    """
    msg = isctest.query.create(PREFETCH_CNAME, "A")
    answer = [
        dns.rrset.from_text(PREFETCH_CNAME, 16, "IN", "CNAME", INSECURE_TARGET),
        dns.rrset.from_text(INSECURE_TARGET, 300, "IN", "A", "192.0.2.1"),
    ]

    # Cache the CNAME.
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    assert res.answer == answer, res

    # Wait until the TTL of the cached CNAME is within the prefetch trigger.
    time.sleep(res.answer[0].ttl - PREFETCH_TRIGGER + 1)

    # Trigger the prefetch, which must ask ans1 for the A type.
    with ans1.watch_log_from_here() as watcher:
        res = isctest.query.udp(msg, ns2.ip)
        isctest.check.noerror(res)
        assert res.answer == answer, res
        assert 0 < res.answer[0].ttl <= PREFETCH_TRIGGER, res
        prefetch = watcher.wait_for_line(
            Re(r"Received alias\.insecure\.example/IN/(\w+) ")
        )
    assert prefetch.group(1) == "A"
