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

import os
import time

from dns import rdatatype, update

import pytest

from isctest.template import NS1, NS2, zones
from isctest.zone import Zone, configure_root

import isctest


def bootstrap():
    mirror = Zone(
        "mirror.tld",
        NS2,
        signed=True,
        options=[
            "allow-update { any; }",
            'key-directory "keys"',
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    mirror.configure()

    nozm = Zone(
        "nozm.tld",
        NS2,
        signed=True,
        options=[
            "allow-update { any; }",
            'key-directory "keys"',
        ],
    )
    nozm.configure()

    tld = Zone("tld", NS2, signed=True)
    tld.delegations = [mirror, nozm]
    tld.configure()

    root = configure_root([tld])

    # four more zones for testing dynamic inline-signing zones:
    # inline-signing yes, allow-update { any }
    # 1. unsigned without ZONEMD, dnssec-policy: zonemd yes
    # 2. unsigned with ZONEMD, dnssec-policy: zonemd yes
    # 3. unsigned with ZONEMD, dnssec-policy: default
    # 4. unsigned with ZONEMD, dnssec-policy: zonemd no
    unozm = Zone(
        "unsigned-nozm",
        NS1,
        options=[
            "allow-update { any; }",
            "dnssec-policy nsec-inline",
        ],
    )
    unozm.configure()

    uzm = Zone(
        "unsigned-zm",
        NS1,
        options=[
            "allow-update { any; }",
            "dnssec-policy nsec-inline",
        ],
    )
    uzm.configure()

    uzmdef = Zone(
        "unsigned-zm-default",
        NS1,
        options=[
            "allow-update { any; }",
            "dnssec-policy default",
        ],
    )
    uzmdef.configure()

    uzmno = Zone(
        "unsigned-nozm-no",
        NS1,
        options=[
            'initial-file "unsigned-nozm.db"',
            "allow-update { any; }",
            "dnssec-policy nozm",
        ],
    )
    uzmno.configure()

    # signed zone, ZONEMD scheme simple, but only unsupported hash algorithms
    unsup = Zone(
        "unsup",
        NS1,
        signed=True,
        options=[
            'key-directory "keys"',
            "allow-update { any; }",
        ],
    )
    unsup.configure()

    changettl = Zone(
        "update-ttl-change",
        NS1,
        options=[
            'key-directory "keys"',
            "allow-update { any; }",
            "dnssec-policy default",
        ],
    )
    changettl.configure()

    return {
        "trust_anchors": root.trust_anchors(),
        "zones": zones(
            [root, tld, mirror, nozm, unozm, uzm, uzmdef, uzmno, unsup, changettl]
        ),
    }


def test_zonemd_dynamic_update(ns2, ns3):
    """
    Test adding a dummy ZOMEMD record using DNS UPDATE and verify
    that it is recalculated as part of the post UPDATE processing.
    Then add an A record using DNS UPDATE and verify that the ZONEMD
    record is further updated as part of post UPDATE processing.
    The ZONEMD and SOA serials should be consistent post UPDATE.
    """

    def zonemd():
        msg = isctest.query.create("mirror.tld", "ZONEMD")
        for _ in range(10):
            res = isctest.query.udp(msg, ns2.ip)
            if len(res.answer) != 0:
                return res.answer[0][0]
        assert False, "no ZONEMD found"

    def check_different():
        zonemd2 = zonemd()
        return (
            zonemd1.scheme == zonemd2.scheme
            and zonemd1.hash_algorithm == zonemd2.hash_algorithm
            and zonemd1.serial != zonemd2.serial
            and zonemd1.digest != zonemd2.digest
        )

    def same_soas():
        msg = isctest.query.create("mirror.tld", "SOA")
        res1 = isctest.query.udp(msg, ns2.ip)
        res2 = isctest.query.udp(msg, ns3.ip)
        return res1.answer[0][0].serial == res2.answer[0][0].serial

    def zone_soa_zonemd_consistent(ns):
        msg1 = isctest.query.create("mirror.tld", "SOA")
        res1 = isctest.query.udp(msg1, ns.ip)
        msg2 = isctest.query.create("mirror.tld", "ZONEMD")
        res2 = isctest.query.udp(msg2, ns.ip)
        isctest.check.noerror(res1)
        isctest.check.noerror(res2)
        assert res1.answer[0][0].serial == res2.answer[0][0].serial

    # ZONEMD should not exist yet
    msg = isctest.query.create("mirror.tld", "ZONEMD")
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.empty_answer(res)

    # wait for the zone to transfer to ns3
    # (failure expected: there's no ZONEMD yet and no mirror.tld trust anchor)
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("mirror.tld/IN.*Transfer status: verify failure"))

    # add a ZONEMD to ns2
    up = update.UpdateMessage("mirror.tld.")
    up.add(
        "mirror.tld.",
        300,
        "ZONEMD",
        "0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    with ns3.watch_log_from_here() as watcher:
        # send update
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        # check correctness
        zonemd1 = zonemd()
        zone_soa_zonemd_consistent(ns2)
        # wait for transfer
        watcher.wait_for_line(Re("mirror.tld/IN.*Transfer status: success"))

    zone_soa_zonemd_consistent(ns3)

    # update again, and see that the ZONEMD changes
    up = update.UpdateMessage("mirror.tld.")
    up.add("new.mirror.tld.", 300, "A", "10.53.0.1")
    res = isctest.query.tcp(up, ns2.ip)
    isctest.check.noerror(res)
    isctest.run.retry_with_timeout(check_different, timeout=5)

    zone_soa_zonemd_consistent(ns2)

    # wait for another transfer (should be IXFR)
    with ns3.watch_log_from_here() as watcher:
        ns3.rndc("flush")
        watcher.wait_for_line(Re("mirror.tld/IN.*Transfer status: success"))

    zone_soa_zonemd_consistent(ns3)

    isctest.run.retry_with_timeout(check_different, timeout=5)
    isctest.run.retry_with_timeout(same_soas, timeout=5)


def test_zonemd_invalid_zonemd_update(ns2):
    """
    This test attempts to add a ZONEMD record with an unsupported hash
    algorithm (4) to a zone using dynamic update.  The record is silently
    dropped (DNS level) as the hash cannot be calculated as part of the
    update process.
    """
    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_line("all zones loaded")

    msg = isctest.query.create("nozm.tld", "SOA")
    res1 = isctest.query.tcp(msg, ns2.ip)

    up = update.UpdateMessage("nozm.tld.")
    up.add(
        "nozm.tld.",
        300,
        "ZONEMD",
        "0 1 4 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    with ns2.watch_log_from_here() as watcher:
        isctest.query.tcp(up, ns2.ip)
        watcher.wait_for_line(
            Re("nozm.tld/IN.*attempt to add unsupported ZONEMD record")
        )

    # make sure the SOA hasn't changed
    res2 = isctest.query.tcp(msg, ns2.ip)
    isctest.check.same_answer(res1, res2)


@pytest.mark.requires_zones_loaded("ns1")
@pytest.mark.parametrize(
    "zone",
    [
        "unsigned-nozm",
        "unsigned-zm",
        "unsigned-zm-default",
    ],
)
def test_zonemd_update_inline(zone, ns1):
    """
    Test dynamic zones with inline-signing, with ZONEMD in the raw zone,
    and both with and without zonemd in the dnssec-policy.
    """

    # return the list of records in the ZONEMD rrset
    def zonemd(zone):
        msg = isctest.query.create(zone, "ZONEMD")
        res = isctest.query.udp(msg, ns1.ip)
        if len(res.answer) != 0:
            return [r[0] for r in res.answer if r.rdtype == rdatatype.ZONEMD]
        assert False, "no ZONEMD found"

    # check that old and new contain a matching set of ZONEMD records
    # (i.e., same scheme and algorithm), but that each pair has different
    # serial and digest values.
    def different(old, new):
        def key(r):
            return (r.scheme, r.hash_algorithm)

        oldset = {key(r): r for r in old}
        newset = {key(r): r for r in new}
        if set(oldset) != set(newset):
            return False
        return all(
            oldset[k].serial != newset[k].serial
            and oldset[k].digest != newset[k].digest
            for k in oldset
        )

    with ns1.watch_log_from_start() as watcher:
        watcher.wait_for_line(f"{zone}/IN (signed): zone_rekey done")

    # make the name absolute
    zone += "."

    # ZONEMD should already exist
    msg = isctest.query.create(zone, "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.noerror(res)
    old = zonemd(zone)

    if zone == "unsigned-zm-default.":
        # with two ZONEMDs in the input and dnssec-policy default,
        # we should now have two ZONEMDs and an RRSIG
        isctest.check.rr_count_eq(res.answer, 3)
    else:
        # with one ZONEMD digest type in the dnssec-policy, we should
        # have one ZONEMD and an RRSIG
        isctest.check.rr_count_eq(res.answer, 2)

    for string in "one", "two", "three", "four":
        up = update.UpdateMessage(zone)
        up.add(zone, 300, "TXT", string)
        res = isctest.query.tcp(up, ns1.ip)
        isctest.check.noerror(res)
        for _ in range(10):
            new = zonemd(zone)
            if not different(old, new):
                time.sleep(0.5)
                continue
            break
        assert different(old, new)
        old = new


@pytest.mark.requires_zones_loaded("ns1")
def test_zonemd_inline_delete(ns1):
    zone = "unsigned-nozm-no."

    def do_add(rrtype, rdata):
        up = update.UpdateMessage(zone)
        up.add(zone, 300, rrtype, rdata)
        res = isctest.query.tcp(up, ns1.ip)
        isctest.check.noerror(res)

    msg = isctest.query.create(zone, "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.empty_answer(res)

    do_add("TXT", "one")
    do_add(
        "ZONEMD",
        "0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )

    # wait for "one" to sync over, then check that ZONEMD hasn't been added
    # (because the ZONEMD policy is no).
    for _ in range(5):
        msg = isctest.query.create(zone, "TXT")
        res = isctest.query.udp(msg, ns1.ip)
        if any(r for r in res.answer if "one" in r):
            break
        time.sleep(0.5)

    msg = isctest.query.create(zone, "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.empty_answer(res)

    do_add("TXT", "two")

    up = update.UpdateMessage(zone)
    up.delete(zone, "ZONEMD")
    res = isctest.query.tcp(up, ns1.ip)
    isctest.check.noerror(res)

    # wait for "two" to sync over, then check that ZONEMD is still missing
    for _ in range(5):
        msg = isctest.query.create(zone, "TXT")
        res = isctest.query.udp(msg, ns1.ip)
        if any(r for r in res.answer if "two" in r):
            break
        time.sleep(0.5)

    msg = isctest.query.create(zone, "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.empty_answer(res)


@pytest.mark.requires_zones_loaded("ns1")
def test_zonemd_update_unsupported(ns1):
    up = update.UpdateMessage("unsup.")
    up.add("unsup.", 300, "TXT", "test")
    res = isctest.query.tcp(up, ns1.ip)
    isctest.check.noerror(res)

    msg = isctest.query.create("unsup", "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.empty_answer(res)


@pytest.mark.requires_zones_loaded("ns1")
def test_zonemd_update_ttl_change(ns1):
    """
    Test that TTL changes to ZONEMD records are properly processed
    by sync_secure_journal.  These require special handling as the
    actual records from the unsigned zone are not passed through.
    Add a ZONEMD with a TTL of 300 and verify that the signed
    instance returns records with a TTL of 300.  Update the TTL by
    adding a second ZONEMD using a second hash and a TTL of 600.
    We should see a TTL change and an additional ZONEMD record.
    """
    with ns1.watch_log_from_here() as watcher:
        up = update.UpdateMessage("update-ttl-change.")
        up.add(
            "update-ttl-change.",
            300,
            "ZONEMD",
            "0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        )
        res = isctest.query.tcp(up, ns1.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line(
            "zone_needdump: zone update-ttl-change/IN (signed): enter"
        )

    msg = isctest.query.create("update-ttl-change", "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.noerror(res)
    isctest.check.rr_count_eq(res.answer, 2)
    assert res.answer[0].ttl == 300

    with ns1.watch_log_from_here() as watcher:
        up = update.UpdateMessage("update-ttl-change.")
        up.add(
            "update-ttl-change.",
            600,
            "ZONEMD",
            "0 1 2 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        )
        res = isctest.query.tcp(up, ns1.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line(
            "zone_needdump: zone update-ttl-change/IN (signed): enter"
        )

    msg = isctest.query.create("update-ttl-change", "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.noerror(res)
    isctest.check.rr_count_eq(res.answer, 3)
    assert res.answer[0].ttl == 600


def test_zonemd_update_soa_unsigned(ns1):
    msg = isctest.query.create("unsigned-zm-default", "ZONEMD")
    res = isctest.query.udp(msg, ns1.ip)
    zonemd1 = res.answer[0][0]

    ns1.rndc("signing -serial 9999 unsigned-zm-default")

    for _ in range(5):
        res = isctest.query.udp(msg, ns1.ip)
        zonemd2 = res.answer[0][0]
        if zonemd2.serial == 9999:
            break
        time.sleep(0.5)

    assert zonemd1 != zonemd2
    assert zonemd2.serial == 9999
