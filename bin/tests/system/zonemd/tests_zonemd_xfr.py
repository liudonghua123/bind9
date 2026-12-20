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

from dns import update, zone

from isctest.run import EnvCmd
from isctest.template import NS2, zones
from isctest.zone import Zone, configure_root

import isctest


def bootstrap():
    # a signed mirror with a valid ZONEMD
    mirror = Zone(
        "mirror.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    mirror.configure()
    mirror.sign("-Z sha512")

    # a signed mirror zone with an unsupported ZONEMD
    unsup = Zone(
        "unsup.tld",
        NS2,
        signed=True,
        options=[
            "allow-update { any; }",
            'key-directory "keys"',
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    unsup.configure()
    unsup.sign("-U ignore_zonemd")

    # a signed secondary zone with no ZONEMD
    nozm = Zone(
        "nozm.tld",
        NS2,
        signed=True,
        options=[
            "allow-update { any; }",
            'key-directory "keys"',
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    nozm.configure()

    # a signed mirror zone with an insecure delegation
    insec_mirror = Zone(
        "insec-mirror.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    insec_mirror.configure(insec=True)
    insec_mirror.sign("-Z sha512")

    # a signed secondary zone with an insecure delegation
    insec_sec = Zone(
        "insec-sec.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    insec_sec.configure(insec=True)
    insec_sec.sign("-Z sha512")

    # a signed mirror with a broken ZONEMD, and "check-zonemd warn-dnssec"
    warn_mirror = Zone(
        "warn-mirror.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    warn_mirror.configure()
    warn_mirror.sign("-U ignore_zonemd")

    # unsigned mirror with a ZONEMD
    unsign = Zone(
        "unsigned.tld",
        NS2,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    unsign.configure()

    # unsigned secondary with a ZONEMD
    unsign_sec = Zone(
        "unsign-sec.tld",
        NS2,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    unsign_sec.configure()

    # signed mirror with DS digest disabled
    dsdis = Zone(
        "ds-disabled.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    dsdis.configure()
    dsdis.sign("-Z sha512")

    # signed mirror with DS algorithm disabled
    algdis = Zone(
        "alg-disabled.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    algdis.configure()
    algdis.sign("-Z sha512")

    # signed mirror with NSEC3
    nsec3 = Zone(
        "nsec3.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    nsec3.configure()
    nsec3.sign("-3- -Z sha512")

    # signed zone with ZONEMD added but then stripped, leaving the bit in NSEC
    missing = Zone(
        "missing.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    missing.configure()
    missing.sign("-Z sha512")
    z = zone.from_file("ns2/zones/missing.tld.db.signed", origin="missing.tld")
    w = z.writer()
    w.delete("@", "zonemd")
    w.commit()
    z.to_file("ns2/zones/missing.tld.db.signed")

    # same but with RRSIG(ZONEMD) stripped
    msig = Zone(
        "missing-sig.tld",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    msig.configure()
    msig.sign("-Z sha512")
    z = zone.from_file("ns2/zones/missing-sig.tld.db.signed",
                       origin="missing-sig.tld")
    w = z.writer()
    w.delete("@", "rrsig", "zonemd")
    w.commit()
    z.to_file("ns2/zones/missing-sig.tld.db.signed")

    tld = Zone(
        "tld",
        NS2,
        signed=True,
        options=[
            "allow-update { any; }",
            'key-directory "keys"',
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    tld.delegations = [
        mirror,
        unsup,
        nozm,
        insec_mirror,
        insec_sec,
        warn_mirror,
        unsign,
        unsign_sec,
        dsdis,
        algdis,
        missing,
        msig,
        nsec3,
    ]
    tld.configure()
    tld.sign("-Z sha512")

    # the "alt" TLD is unsigned but still contains an insecure DS for
    # "fakemirror.alt", which should *not* validate
    fakemirror = Zone(
        "fakemirror.alt",
        NS2,
        signed=True,
        options=[
            "also-notify { 10.53.0.3 " + f'port {os.environ["PORT"]}' + "; }",
        ],
    )
    fakemirror.configure()
    fakemirror.sign("-Z sha512")

    alt = Zone("alt", NS2)
    alt.delegations = [fakemirror]
    alt.configure()

    root = configure_root([tld, alt])
    root.sign("-Z sha512")

    return {
        "trust_anchors": root.trust_anchors(),
        "zones": zones(
            [
                root,
                tld,
                mirror,
                unsup,
                nozm,
                insec_mirror,
                insec_sec,
                warn_mirror,
                unsign,
                unsign_sec,
                dsdis,
                algdis,
                missing,
                msig,
                nsec3,
                alt,
                fakemirror,
            ]
        ),
    }


def test_zonemd_update(ns2, ns3):
    """
    Test that mirror zone transfer fail when there is a DS mismatch
    causing the chain of trust to break.  Also test that mirror zones
    fail when there isn't a DS record for the mirror zone (another
    broken chain of trust).
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line("mirror.tld/IN: mirror zone is now in use")

    msg = isctest.query.create("mirror.tld", "SOA")
    res1 = isctest.query.udp(msg, ns3.ip)
    isctest.check.noerror(res1)

    # change the DS so the trust-anchor won't work anymore
    up = update.UpdateMessage("tld.")
    up.delete("mirror.tld.", "DS")
    up.add(
        "mirror.tld.",
        300,
        "DS",
        "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
    )
    res = isctest.query.tcp(up, ns2.ip)
    isctest.check.noerror(res)

    # force a new transfer, this one should fail to validate due to
    # the parent DS having changed
    with ns3.watch_log_from_here() as watcher:
        ns3.rndc("flush")
        ns3.rndc("retransfer mirror.tld")
        watcher.wait_for_line("mirror.tld/IN: ZONEMD: self validation failure DNSKEY")

    res2 = isctest.query.udp(msg, ns3.ip)
    isctest.check.same_answer(res1, res2)

    # delete the DS so that it can't be fetched
    up = update.UpdateMessage("tld.")
    up.delete("mirror.tld.", "DS")
    res = isctest.query.tcp(up, ns2.ip)
    isctest.check.noerror(res)

    # force a new transfer, this one should fail too
    with ns3.watch_log_from_here() as watcher:
        ns3.rndc("flush")
        ns3.rndc("retransfer mirror.tld")
        watcher.wait_for_line(Re("mirror.tld/IN.*Transfer status: ncache nxrrset"))

    res3 = isctest.query.udp(msg, ns3.ip)
    isctest.check.same_answer(res1, res3)


def test_zonemd_unsupported_mirror(ns2, ns3):
    """
    Test that a mirror zone with only an unsupported ZONEMD hash algormithm
    is rejected.
    """
    msg = isctest.query.create("unsup.tld", "ZONEMD", rd=False)
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    isctest.check.has_answer(res)

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("unsigned.tld.*Transfer status: bad zone"))

    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.servfail(res)
    assert len(ns3.log.grep("unsup.tld/IN: mirror zone is now in use")) == 0


def test_zonemd_insecure_mirror(ns2, ns3):
    msg = isctest.query.create("insec-mirror.tld", "ZONEMD", rd=False)
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    isctest.check.has_answer(res)

    res = isctest.query.udp(msg, ns3.ip)
    assert len(ns3.log.grep("insec-mirror.tld/IN: mirror zone is now in use")) == 0
    isctest.check.servfail(res)


def test_zonemd_insecure_secondary(ns2, ns3):
    msg = isctest.query.create("insec-sec.tld", "ZONEMD", rd=False)
    res1 = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res1)
    isctest.check.has_answer(res1)

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("insec-sec.tld/IN.*ZONEMD failure permitted"))

    res2 = isctest.query.udp(msg, ns3.ip)
    isctest.check.same_answer(res1, res2)


def test_zonemd_toggle_mirror(ns2, ns3):
    # zone should be unusable because the ZONEMD is unsupported
    msg = isctest.query.create("unsup.tld", "SOA", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.servfail(res)

    # delete the ZONEMD; this should still fail because there's
    # no trust anchor for full-zone verification
    up = update.UpdateMessage("unsup.tld.")
    up.delete("unsup.tld.", "ZONEMD")

    with ns3.watch_log_from_here() as watcher:
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line("unsup.tld/IN: zone verification failed")

    # add a new ZONEMD, and now it should transfer
    up = update.UpdateMessage("unsup.tld.")
    up.add(
        "unsup.tld.",
        300,
        "ZONEMD",
        "0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    up.add(
        "unsup.tld.",
        300,
        "ZONEMD",
        "0 1 2 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    with ns3.watch_log_from_here() as watcher:
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line("unsup.tld/IN: mirror zone is now in use")

    res1 = isctest.query.udp(msg, ns3.ip)
    isctest.check.has_answer(res1)

    # delete it again (should be an IXFR, should fail)
    up = update.UpdateMessage("unsup.tld.")
    up.delete("unsup.tld.", "ZONEMD")

    with ns3.watch_log_from_here() as watcher:
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line("unsup.tld/IN: zone verification failed")

    res2 = isctest.query.udp(msg, ns3.ip)
    isctest.check.same_answer(res1, res2)


def test_zonemd_toggle_secondary(ns2, ns3):
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("nozm.tld/IN.*Transfer status: success"))

    # zone has no ZONEMD, should be fine
    msg = isctest.query.create("nozm.tld", "ZONEMD", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.empty_answer(res)

    # add a new ZONEMD (should be an IXFR)
    up = update.UpdateMessage("nozm.tld.")
    up.add(
        "nozm.tld.",
        300,
        "ZONEMD",
        "1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    )
    with ns3.watch_log_from_here() as watcher:
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line(Re("nozm.tld/IN.*Transfer status: success"))

    res1 = isctest.query.udp(msg, ns3.ip)
    isctest.check.has_answer(res1)

    # delete it again (should be an IXFR)
    up = update.UpdateMessage("nozm.tld.")
    up.delete("nozm.tld.", "ZONEMD")

    with ns3.watch_log_from_here() as watcher:
        res = isctest.query.tcp(up, ns2.ip)
        isctest.check.noerror(res)
        watcher.wait_for_line(Re("nozm.tld/IN.*Transfer status: success"))

    res2 = isctest.query.udp(msg, ns3.ip)
    isctest.check.empty_answer(res2)


def test_zonemd_warn_mirror(ns3):
    """
    a mirror zone configured with "check-zonemd warn" should be treated
    the same as if it were "fail-dnssec"
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("warn-mirror.tld/IN.*Transfer status: bad zone"))


def test_zonemd_unsigned_mirror(ns3):
    """
    a mirror zone with a ZONEMD but not signed must not be accepted.
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("unsigned.tld.*Transfer status: bad zone"))

    msg = isctest.query.create("unsigned.tld", "SOA", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.servfail(res)


def test_zonemd_unsigned_inline_secondary(ns3):
    """
    a secondary zone, using inline-signing, with an unsigned (but
    valid) ZONEMD in the input zone, should be accepted and signed
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("unsign-sec.tld.*zone_rekey done"))

    msg = isctest.query.create("unsign-sec.tld", "SOA", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.rr_count_eq(res.answer, 2)


def test_zonemd_insecure_parent_mirror(ns3):
    """
    a mirror with an insecure parent DS that does not validate its key
    should not be accepted
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(
            Re("fakemirror.alt/IN.*Transfer status: broken trust chain")
        )

    assert len(ns3.log.grep("fakemirror.alt/IN: mirror zone is now in use")) == 0


def test_zonemd_disabled_alg_mirror(ns3):
    """
    if we can't find a matching DS at the parent using a non-disabled
    algorithm, a mirror zone may not be accepted.
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("ds-disabled.tld/IN.*Transfer status: bad zone"))

    assert len(ns3.log.grep("ds-disabled.tld/IN: mirror zone is now in use")) == 0

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("alg-disabled.tld/IN.*Transfer status: bad zone"))

    assert len(ns3.log.grep("alg-disabled.tld/IN: mirror zone is now in use")) == 0


def test_zonemd_nsec3(ns3):
    """
    ensure that a zone with ZONEMD can be correctly transferred if using
    NSEC3, and that the resulting zone passes dnssec-verification. (this is
    a regression test for a bug encountered during development.)
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("nsec3.tld/IN: mirror zone is now in use"))

    ns3.rndc("sync nsec3.tld")
    verify = EnvCmd("VERIFY", "-Z")
    result = verify("-o nsec3.tld nsec3.tld.db", cwd="ns3")
    assert "ZONEMD verification: success" in result.out
    assert result.rc == 0


def test_zonemd_missing(ns3):
    """
    ensure that:
    - a zone with the ZONEMD stripped, but still present in NSEC,
      is not accepted (fail-dnssec mode)
    - a zone with the RRSIG(ZONEMD) stripped, but otherwise signed,
      is not accepted (fail mode)
    """
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("missing.tld/IN.*Transfer status"))
    msg = isctest.query.create("missing.tld", "SOA", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.servfail(res)

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re("missing-sig.tld/IN.*Transfer status"))
    msg = isctest.query.create("missing-sig.tld", "SOA", rd=False)
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.servfail(res)
