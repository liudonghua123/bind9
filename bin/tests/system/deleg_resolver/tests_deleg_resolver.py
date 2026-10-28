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
from re import compile as Re

import subprocess

from dns.rcode import NOERROR, NXDOMAIN, SERVFAIL

import pytest

from isctest import mark
from isctest.template import NS1, NS4, NS5, zones
from isctest.zone import Zone

import isctest


def bootstrap():
    nsdeleg = Zone("nsdeleg.delegsigned3", NS5, signed=True)
    nsdeleg.configure()

    sub1delegonly = Zone("sub1.delegonly", NS5, signed=False)
    sub1delegonly.configure()

    sub2delegonly = Zone("sub2.delegonly", NS5, signed=False)
    sub2delegonly.configure()

    topnsdeleg = Zone("topnsdeleg", NS4, signed=True)
    topnsdeleg.configure()

    abtopnsdeleg = Zone("a.b.topnsdeleg", NS5, signed=False)
    abtopnsdeleg.configure()

    delegwrongsig = Zone("delegwrongsig", NS5, signed=True)
    delegwrongsig.configure()

    delegsigned3 = Zone("delegsigned3", NS4, signed=True)
    delegsigned3.delegations = [nsdeleg]
    delegsigned3.configure(adt=False)

    slowns = Zone("slow-ns", NS5, signed=False)
    slowns.configure()

    adtbroken = Zone("adtbroken.delegsigned", NS5, signed=True)
    adtbroken.configure()

    delegsigned = Zone("delegsigned", NS4, signed=True)
    delegsigned.delegations = [adtbroken]
    delegsigned.configure(adt=True)

    # Hack the adtbroken delegation to remove DELEG and its RRSIG.
    # This is a simulation of a downgrade attack.
    signedzone = Path("ns4/zones/delegsigned.db.signed")
    patterns = r"/^adtbroken\.delegsigned\.[[:space:]]+300[[:space:]]+IN[[:space:]]+(DELEG|RRSIG[[:space:]]+DELEG)[[:space:]]/d"

    tmpfile = signedzone.with_name(signedzone.name + ".tmp")
    with tmpfile.open("wb") as out:
        subprocess.run(["sed", "-E", patterns, str(signedzone)], check=True, stdout=out)
    tmpfile.replace(signedzone)

    # Like delegsigned, but delegsigned2 have ADT=0
    sub = Zone("sub.delegsigned2", NS5, signed=True)
    sub.configure()

    delegsigned2 = Zone("delegsigned2", NS4, signed=True)
    delegsigned2.delegations = [sub]
    delegsigned2.configure(adt=False)

    # Hack the sub delegation to remove DELEG and its RRSIG.
    # This is a simulation of a downgrade attack. This one would
    # work, since ADT=0.
    signedzone2 = Path("ns4/zones/delegsigned2.db.signed")
    patterns = r"/^sub\.delegsigned2\.[[:space:]]+300[[:space:]]+IN[[:space:]]+(DELEG|RRSIG[[:space:]]+DELEG)[[:space:]]/d"

    tmpfile = signedzone2.with_name(signedzone2.name + ".tmp")
    with tmpfile.open("wb") as out:
        subprocess.run(
            ["sed", "-E", patterns, str(signedzone2)], check=True, stdout=out
        )
    tmpfile.replace(signedzone2)

    # A custom root zone is needed, so configure_root() is not used here.
    root = Zone(".", NS1, signed=True)
    root.delegations = [
        delegsigned,
        delegsigned2,
        delegsigned3,
        delegwrongsig,
        topnsdeleg,
    ]
    root.configure()

    # Remove RRSIG of delegwrongsig in the root
    rootsigned = Path("ns1/zones/root.db.signed")
    pattern = r"/^delegwrongsig\.[[:space:]]+300[[:space:]]+IN[[:space:]]+RRSIG/d"
    tmpfile = rootsigned.with_name(rootsigned.name + ".tmp")
    with tmpfile.open("wb") as out:
        subprocess.run(["sed", "-E", pattern, str(rootsigned)], check=True, stdout=out)
    tmpfile.replace(rootsigned)

    return {
        "trust_anchors": root.trust_anchors(),
        "zones": zones(
            [
                root,
                delegsigned,
                adtbroken,
                sub,
                nsdeleg,
                delegwrongsig,
                topnsdeleg,
                abtopnsdeleg,
                sub1delegonly,
                sub2delegonly,
                slowns,
            ]
        ),
    }


# Enabled only on developer mode because this test needs WANT_QUERYTRACE.
@mark.with_developer
def test_deleg_resolver_cachedparentdnskey(ns10):
    with ns10.watch_log_from_here() as watcher:
        msg = isctest.query.create("a.sub1.delegonly", "A")
        res = isctest.query.udp(msg, ns10.ip)
        isctest.check.rcode(res, NOERROR)
        isctest.check.has_answer(res)

        # This fetch triggered delegonly/DNSKEY fetch/validation
        # before continuing the resolution.
        watcher.wait_for_sequence(
            [
                Re(
                    r"\(sub1\.delegonly/NS\): \[result: not found\] valreferral_ns_fromcache"
                ),
                Re(r"\(sub1\.delegonly/NS\): valreferral_ns_fetchdnskey"),
                Re(r"fetch: delegonly/DNSKEY"),
                Re(r"\(sub1\.delegonly/NS\): wait for validator"),
                Re(r"\(a\.sub1\.delegonly/A\): resume_qmin"),
            ]
        )

        # And this is actually the only fetch for this DNSKEY
        assert len(ns10.log.grep("fetch: delegonly/DNSKEY")) == 1

    with ns10.watch_log_from_here() as watcher:
        msg = isctest.query.create("a.sub2.delegonly", "A")
        res = isctest.query.udp(msg, ns10.ip)
        isctest.check.rcode(res, NOERROR)
        isctest.check.has_answer(res)

        # This does not triggers another delegonly/DNSKEY fetch as its cached
        # and so the resolution continue immediately.
        watcher.wait_for_sequence(
            [
                Re(
                    r"\(sub2\.delegonly/NS\): \[result: ncache nxrrset\] valreferral_ns_fromcache"
                ),
                Re(r"DELEGATION: sub2\.delegonly"),
                Re(r"\(a\.sub2\.delegonly/A\): resume_qmin"),
            ]
        )

        # And there is still only one fetch for this DNSKEY
        assert len(ns10.log.grep("fetch: delegonly/DNSKEY")) == 1

        # And definitely not validation during sub2 referral
        assert len(ns10.log.grep("(sub2.delegonly/NS): wait for validator")) == 0


def run_test(ns10, ns11, qname, cd, rcode, ad, flush, qmin):
    ns = ns10
    if qmin is not True:
        ns = ns11

    if flush is True:
        ns.rndc("flush")

    msg = isctest.query.create(qname, "A", cd=cd)
    res = isctest.query.udp(msg, ns.ip)

    isctest.check.rcode(res, rcode)
    if ad is True:
        isctest.check.adflag(res)
    else:
        isctest.check.noadflag(res)


@pytest.mark.parametrize(
    "qname, rcode, ad",
    [
        ("a.delegonly", NOERROR, False),
        # A unsigned deleg delegation (delegonly is not signed) below a signed delegation (root is signed)
        ("a.subunsigned.delegonly", NOERROR, False),
        ("a.delegsigned", NOERROR, True),
        ("a.mixed", NOERROR, False),
        ("a.delegname", NOERROR, False),
        ("a.delegips", NOERROR, False),
        ("a.delegips4", NOERROR, False),
        ("a.delegmultiple", NOERROR, False),
        ("a.delegmandatory", NOERROR, False),
        ("a.delegunsupportedman", SERVFAIL, False),
        ("a.delegunsupportedman2", NOERROR, False),
        ("a.delegparam", NOERROR, False),
        ("b.delegparam", NOERROR, False),
        ("a.delegparam2", SERVFAIL, False),
        ("a.delegparam3", NOERROR, False),
        ("donotexists.neither", NXDOMAIN, True),
        ("donotexists.delegsigned", NXDOMAIN, True),
        ("a.donotexists.neither", NXDOMAIN, True),
        ("a.donotexists.delegsigned", NXDOMAIN, True),
        # DELEG has been removed from the zone, validation
        # fails as ADT=1 and the resolver can't prove
        # non-existence of DELEG.
        ("a.adtbroken.delegsigned", SERVFAIL, False),
        # DELEG has been removed from the zone, validation
        # succeed as ADT=0, so the resolver don't try to
        # prove non-existence of DELEG.
        ("a.sub.delegsigned2", NOERROR, True),
        # And a legitimate NS delegation, which will succeed as
        # well as ADT=0 too.
        ("a.nsdeleg.delegsigned3", NOERROR, True),
        # Signature of delegwrongsig is broken in root
        ("a.delegwrongsig", SERVFAIL, False),
        # topnsdeleg/DNSKEY returns a CNAME! This must not confuses or crash the
        # valreferral logic.
        ("a.b.topnsdeleg", NOERROR, False),
        ("a.sub1.delegonly", NOERROR, False),
        ("a.sub2.delegonly", NOERROR, False),
    ],
)
@pytest.mark.parametrize(
    "flush", [pytest.param(False, id="Hot cache"), pytest.param(True, id="Cold cache")]
)
@pytest.mark.parametrize(
    "qmin",
    [pytest.param(True, id="qmin enabled"), pytest.param(False, id="qmin disabled")],
)
def test_deleg_resolver(ns10, ns11, qname, rcode, ad, flush, qmin):
    run_test(ns10, ns11, qname, False, rcode, ad, flush, qmin)


@pytest.mark.parametrize(
    "cd, ad",
    [
        (True, False),
        (False, True),
    ],
)
def test_deleg_resolver_cd(ns10, cd, ad):
    ns10.rndc("flush")
    run_test(ns10, None, "a.delegsigned", cd, NOERROR, ad, False, True)


# Ensures the servers does not misbehaves when an RRset mixes
# include-delegparam and addresses or names.
def test_deleg_addr_delegparam(ns10):
    for label in ["a", "b"]:
        msg = isctest.query.create(f"{label}.delegaddrparam.", "A")
        res = isctest.query.udp(msg, ns10.ip)
        isctest.check.rcode(res, NOERROR)
        isctest.check.noadflag(res)


def test_deleg_authoritative_section_parsing(ns10):
    msg = isctest.query.create("a.b.formerrreferral.", "A")
    res = isctest.query.udp(msg, ns10.ip)
    isctest.check.rcode(res, SERVFAIL)
    isctest.check.noadflag(res)


# Enabled only on developer mode because this test needs WANT_QUERYTRACE.
@mark.with_developer
def test_deleg_delegparam_fail(ns10):
    msg = isctest.query.create("a.failed-delegparam", "A")
    with ns10.watch_log_from_here() as watcher:
        res = isctest.query.udp(msg, ns10.ip)
        isctest.check.rcode(res, SERVFAIL)
        watcher.wait_for_line(
            Re(
                r"\(a\.failed-delegparam/A\): query_gotanswer: unexpected error: failure"
            )
        )
        assert len(ns10.log.grep(Re(r"\(a\.failed-delegparam/A\): timed out"))) == 0


def test_deleg_delegparam_waiting(ns10):
    msg = isctest.query.create("a.slow-ns.", "A")
    res = isctest.query.udp(msg, ns10.ip)
    isctest.check.rcode(res, NOERROR)
    isctest.check.has_answer(res)
