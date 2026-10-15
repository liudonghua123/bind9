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
from re import escape

import pytest

from isctest.template import NS1, NS2, NS3, zones
from isctest.zone import Zone

import isctest

pytestmark = pytest.mark.extra_artifacts(["ns*/zones/*.db"])

# ns3 recurses for the first client only
RECURSIVE_CLIENT = "10.53.0.4"
OTHER_CLIENT = "10.53.0.1"


def bootstrap():
    # ns1 serves "example" and ns3 serves "test", each delegating a
    # subdomain to ns2
    sub_example = Zone("sub.example", NS2)
    sub_test = Zone("sub.test", NS2)
    example = Zone("example", NS1)
    example.delegations = [sub_example]
    test = Zone("test", NS3)
    test.delegations = [sub_test]

    zone_list = [sub_example, sub_test, example, test]
    for zone in zone_list:
        zone.configure()
    return {"zones": zones(zone_list)}


def _referral(server, qname, rd, source=None):
    """
    Query 'server' for an A record below the delegation and check that
    it answers with a referral.
    """
    # DO=0: with DO=1, a delegation result makes named skip RPZ altogether
    msg = isctest.query.create(qname, "A", dnssec=False, rd=rd)
    res = isctest.query.udp(msg, server.ip, source=source)
    isctest.check.noerror(res)
    isctest.check.empty_answer(res)
    assert res.authority, str(res)
    return res


def _cache_delegation(resolver, zone):
    """
    Have 'resolver' cache the NS RRset of 'zone': 9.20 and older look the
    NS RRsets up for RPZ only when the cache holds a delegation for them.
    """
    msg = isctest.query.create(zone, "NS", dnssec=False)
    res = isctest.query.udp(msg, resolver.ip, source=RECURSIVE_CLIENT)
    isctest.check.noerror(res)


def _queries_from(server, ns2, qname):
    """
    The query log lines of ns2 for 'qname' sent by 'server'.
    """
    return ns2.log.grep(Re(rf"{escape(server.ip)}#\d+ \({escape(qname)}\): query: "))


def test_recursion_disabled(ns1, ns2):
    """
    ns1 has "recursion no" and a response policy with NS triggers that
    also applies to non-recursive queries.  A query for a name below a
    delegation in its own zone must get a referral without ns1 looking
    the delegated name servers up on the client's behalf.
    """
    res = _referral(ns1, "a.sub.example.", rd=False)
    isctest.check.noraflag(res)
    assert not _queries_from(ns1, ns2, "a.sub.example")


def test_recursion_not_allowed(ns3, ns2):
    """
    The same kind of query, asking for recursion, from a client that ns3
    does not recurse for must likewise get a referral without ns3
    recursing for the client.
    """
    _cache_delegation(ns3, "sub.test.")
    res = _referral(ns3, "a.sub.test.", rd=True, source=OTHER_CLIENT)
    isctest.check.noraflag(res)
    assert not _queries_from(ns3, ns2, "a.sub.test")


def test_recursion_not_requested(ns3, ns2):
    """
    A client that ns3 recurses for, asking for no recursion, has ns3
    look the NS RRsets up and must still get the referral from the
    local zone afterwards.
    """
    _cache_delegation(ns3, "sub.test.")
    _referral(ns3, "b.sub.test.", rd=False, source=RECURSIVE_CLIENT)
    assert _queries_from(ns3, ns2, "b.sub.test")
