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
import shutil

import dns.zone
import pytest

from isctest.algorithms import Algorithm
from isctest.run import EnvCmd

import isctest


def bootstrap():
    alg = Algorithm.default()
    keygen = EnvCmd("KEYGEN", f"-q -a {alg.number} -b {alg.bits} -L 3600")
    signer = EnvCmd("SIGNER", "-P -S -Z sha512")
    makejournal = EnvCmd("MAKEJOURNAL")

    # set up "broken-axfr":
    # generate a trust anchor, but don't use it for signing
    badksk = keygen("-f KSK broken-axfr", cwd="ns1").out.strip()
    data = {
        "trust_anchors": [],
    }
    data["trust_anchors"].append(
        isctest.kasp.Key(badksk, keydir="ns1").into_ta("static-ds")
    )
    os.remove(f"ns1/{badksk}.key")
    os.remove(f"ns1/{badksk}.private")

    # use these for signing
    keygen("-f KSK broken-axfr", cwd="ns1").out.strip()
    keygen("broken-axfr", cwd="ns1").out.strip()
    signer("-o broken-axfr -f broken-axfr.db broken.db.in", cwd="ns1")

    # set up "broken-ixfr":
    # generate a trust anchor and use it for signing, but then
    # delete it, so when we re-sign later, it will be wrong.
    goodksk = keygen("-f KSK broken-ixfr", cwd="ns1").out.strip()
    keygen("broken-ixfr", cwd="ns1").out.strip()
    signer("-o broken-ixfr -f broken-ixfr.db broken.db.in", cwd="ns1")
    data["trust_anchors"].append(
        isctest.kasp.Key(goodksk, keydir="ns1").into_ta("static-key")
    )

    # now remove the KSK and generate a replacement that will be used
    # when the zone is re-signed
    os.remove(f"ns1/{goodksk}.key")
    os.remove(f"ns1/{goodksk}.private")
    keygen("-f KSK broken-ixfr", cwd="ns1").out.strip()

    # Sign a zone with a NSEC3PARAM with only non zero flags.
    # Simulates a partially signed NSEC3 zone which should be
    # treated as unsigned.
    goodcsk = keygen("no-valid-nsec3param", cwd="ns1").out.strip()
    signer(
        "-U nonsecify -o no-valid-nsec3param -f no-valid-nsec3param.db.signed no-valid-nsec3param.db",
        cwd="ns1",
    )
    data["trust_anchors"].append(
        isctest.kasp.Key(goodcsk, keydir="ns1").into_ta("static-key")
    )

    # Sign a zone without ZONEMD.
    goodcsk = keygen("nozm", cwd="ns1").out.strip()
    signer("-o nozm -f nozm.db.signed nozm.db", cwd="ns1")

    # Set up a zone to be served by IXFR, with a broken second delta.
    goodcsk = keygen("-fK ixfr2", cwd="ns1").out.strip()
    signer("-zo ixfr2 -f ixfr2.db.signed broken.db.in", cwd="ns1")
    # original delta gets copied to ns2...
    shutil.copyfile("ns1/ixfr2.db.signed", "ns2/ixfr2.db")
    # add a record and resign, but without updating the ZONEMD
    with open("ns1/ixfr2.db.signed", "a", encoding="utf-8") as f:
        f.write("new.ixfr2. 300 IN A 4.3.2.1\n")
        f.close()
    signer(
        "-U ignore_zonemd -N increment -zo ixfr2 -f ixfr2.db.signed ixfr2.db.signed",
        cwd="ns1",
    )
    # make a journal file using the two versions
    makejournal("ixfr2 ns2/ixfr2.db ns1/ixfr2.db.signed ns1/ixfr2.db.signed.jnl")
    data["trust_anchors"].append(
        isctest.kasp.Key(goodcsk, keydir="ns1").into_ta("static-key")
    )

    # Another zone to be served by IXFR, with a broken second delta, but
    # a good third one.
    goodcsk = keygen("-fK ixfr3", cwd="ns1").out.strip()
    signer("-zo ixfr3 -f ixfr3.db.signed broken.db.in", cwd="ns1")
    # original delta gets copied to ns2...
    shutil.copyfile("ns1/ixfr3.db.signed", "ns2/ixfr3.db")
    # add a record and resign, but without updating the ZONEMD
    with open("ns1/ixfr3.db.signed", "a", encoding="utf-8") as f:
        f.write("new.ixfr3. 300 IN A 4.3.2.1\n")
        f.close()
    signer(
        "-U ignore_zonemd -N increment -zo ixfr3 -f ixfr3.db.signed ixfr3.db.signed",
        cwd="ns1",
    )
    # make a journal file using the first two versions
    makejournal("ixfr3 ns2/ixfr3.db ns1/ixfr3.db.signed ns1/ixfr3.db.signed.jnl")
    # save version 2, sign correctly, and then add the new delta to the journal
    shutil.copyfile("ns1/ixfr3.db.signed", "ns1/ixfr3.db.signed.2")
    signer(
        "-N increment -zo ixfr3 -f ixfr3.db.signed ixfr3.db.signed",
        cwd="ns1",
    )
    makejournal(
        "ixfr3 ns1/ixfr3.db.signed.2 ns1/ixfr3.db.signed ns1/ixfr3.db.signed.jnl"
    )
    os.unlink("ns1/ixfr3.db.signed.2")
    data["trust_anchors"].append(
        isctest.kasp.Key(goodcsk, keydir="ns1").into_ta("static-key")
    )

    return data


def test_zonemd_axfr_validation(ns2):
    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_line("broken-axfr/IN: ZONEMD: self validation failure DNSKEY")

    msg = isctest.query.create("broken-axfr", "SOA")
    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.servfail(res)


def test_zonemd_ixfr_validation(ns1, ns2):
    signer = EnvCmd("SIGNER", "-P -S -Z sha512")

    # initial transfer should work
    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_line("broken-ixfr/IN: transferred serial 1")

    msg = isctest.query.create("broken-ixfr", "SOA")
    res1 = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res1)

    # change the serial number and sign again with new keys
    signer("-o broken-ixfr -N increment -f broken-ixfr.db broken.db.in", cwd="ns1")
    # this transfer should fail and the SOA response should be unchanged
    with ns2.watch_log_from_here() as watcher2:
        ns1.rndc("reload broken-ixfr")
        with ns1.watch_log_from_start() as watcher1:
            watcher1.wait_for_line("broken-ixfr/IN: loaded serial 2")
        watcher2.wait_for_line("broken-ixfr/IN: ZONEMD: self validation failure DNSKEY")

    res2 = isctest.query.udp(msg, ns2.ip)
    isctest.check.same_answer(res1, res2)


def test_zonemd_check_dnssec(ns1, ns2, templates):
    """
    Verify correct handling of the check-zonemd fail-dnssec mode

    ns1/unsigned.db is unsigned but still contains a ZONEMD record. It
    should be rejected.  Reconfiguring ns1 with "check-zonemd warn-dnssec"
    should allow it to load, but then be rejected on transfer to ns2.
    Reconfiguring ns2 with "check-zonemd fail" (without "-dnssec") should
    allow it to transfer.
    """
    with ns1.watch_log_from_start() as watcher:
        watcher.wait_for_line("unsigned/IN: ZONEMD found but zone unsigned")

    msg = isctest.query.create("unsigned", "SOA")

    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.servfail(res)

    templates.render("ns1/named.conf", {"zonemd_dnssec": False})
    with ns1.watch_log_from_here() as watcher:
        ns1.rndc("reload")
        watcher.wait_for_line("unsigned/IN: loaded serial 1")

    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.noerror(res)

    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_line("unsigned/IN: ZONEMD found but zone unsigned")

    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.servfail(res)

    templates.render("ns2/named.conf", {"zonemd_dnssec": False})
    with ns2.watch_log_from_here() as watcher:
        ns2.rndc("reload")
        watcher.wait_for_line("unsigned/IN: transferred serial 1")

    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)


def test_zonemd_signzone():
    alg = Algorithm.default()
    keygen = EnvCmd("KEYGEN", f"-q -a {alg.number} -b {alg.bits}")
    signer = EnvCmd("SIGNER", "-xzS")

    # sign the original file which already has a ZONEMD
    keygen("-fk resigned", cwd="ns1").out.strip()
    signer("-o resigned -f resigned.db.signed unsigned.db", cwd="ns1")
    zone = dns.zone.from_file("ns1/resigned.db.signed", origin="resigned")

    zm = zone.find_rrset("resigned.", "ZONEMD")
    assert len(zm) == 1
    assert zm[0].scheme == 1
    assert zm[0].hash_algorithm == 1

    # now sign but remove the ZONEMD
    signer("-o resigned -Z none -f resigned.db.signed unsigned.db", cwd="ns1")
    zone = dns.zone.from_file("ns1/resigned.db.signed", origin="resigned")
    with pytest.raises(KeyError):
        zm = zone.find_rrset("resigned.", "ZONEMD")

    # sign again, but add a SHA512 ZONEMD
    signer("-o resigned -Z sha512 -f resigned.db.signed unsigned.db", cwd="ns1")
    zone = dns.zone.from_file("ns1/resigned.db.signed", origin="resigned")
    zm = zone.find_rrset("resigned.", "ZONEMD")
    assert len(zm) == 2
    hashes = 0
    for record in zm:
        assert record.scheme == 1
        hashes |= record.hash_algorithm
    assert hashes == 3

    # again, but delete the SHA384 ZONEMD
    signer(
        "-o resigned -Z none -Z sha512 -f resigned.db.signed resigned.db.signed",
        cwd="ns1",
    )
    zone = dns.zone.from_file("ns1/resigned.db.signed", origin="resigned")
    zm = zone.find_rrset("resigned.", "ZONEMD")
    assert len(zm) == 1
    assert zm[0].scheme == 1
    assert zm[0].hash_algorithm == 2

    # strip all ZONEMDs then sign with both hashes
    signer("-o resigned -Z none -f resigned.db.signed unsigned.db", cwd="ns1")
    signer(
        "-o resigned -Z sha384 -Z sha512 -f resigned.db.signed resigned.db.signed",
        cwd="ns1",
    )
    zone = dns.zone.from_file("ns1/resigned.db.signed", origin="resigned")
    zm = zone.find_rrset("resigned.", "ZONEMD")
    assert len(zm) == 2
    hashes = 0
    for record in zm:
        assert record.scheme == 1
        hashes |= record.hash_algorithm
    assert hashes == 3


def test_zonemd_signed_no_zonemd(ns1):
    # lack of a ZONEMD shouldn't cause failure with "fail-dnssec"
    with ns1.watch_log_from_start() as watcher:
        watcher.wait_for_line("zone nozm/IN: loaded serial 1")

    msg = isctest.query.create("nozm", "SOA")
    res = isctest.query.udp(msg, ns1.ip)
    isctest.check.noerror(res)


def test_zonemd_no_valid_nsec3parm(ns2):
    # This simulates a zone that is in the processes of being signed
    # using NSEC3.  There is not yet a NSEC3PARAM record with flags == 0.
    checkzone = EnvCmd("CHECKZONE")

    # test that named-checkzone doesn't abort
    output = checkzone(
        "-z dnssec no-valid-nsec3param ns1/no-valid-nsec3param.db.signed",
        raise_on_exception=False,
    )
    assert "zone no-valid-nsec3param/IN: ZONEMD found but zone unsigned" in output.out
    assert "zone no-valid-nsec3param/IN: not loaded due to errors." in output.out

    # test that named returns the expected error messages
    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_all(
            [
                "zone no-valid-nsec3param/IN: ZONEMD found but zone unsigned",
                "zone no-valid-nsec3param/IN: dns_zone_checkzonemd -> bad zone",
            ]
        )


def test_zonemd_bad_ixfr_deltas(ns1, ns2):
    """
    Ensure that a bad IXFR delta is dropped and not added to the journal,
    unless followed by a good one.
    """
    with ns1.watch_log_from_start() as watcher:
        watcher.wait_for_all(
            [
                "zone ixfr2/IN: loaded serial 2",
                "zone ixfr3/IN: loaded serial 3",
            ]
        )

    with ns2.watch_log_from_start() as watcher:
        watcher.wait_for_all(
            [
                "zone ixfr2/IN: loaded serial 1",
                "zone ixfr3/IN: loaded serial 1",
            ]
        )

    # restart NS1 to force notifications to NS2
    with ns2.watch_log_from_here() as watcher:
        ns1.stop()
        ns1.start(["--noclean", "--restart", "--port", os.environ["PORT"]])
        watcher.wait_for_all(
            [
                Re("ixfr2/IN.*Transfer status: IXFR failed"),
                Re("ixfr3/IN.*Transfer status: success"),
            ]
        )

    msg1 = isctest.query.create("new.ixfr2.", "A")
    res1 = isctest.query.udp(msg1, ns2.ip)
    isctest.check.nxdomain(res1)

    msg2 = isctest.query.create("new.ixfr3.", "A")
    res2 = isctest.query.udp(msg2, ns2.ip)
    isctest.check.noerror(res2)
    isctest.check.has_answer(res2)

    # ensure the zone still looks the same after restart
    with ns2.watch_log_from_start() as watcher:
        ns2.stop()
        ns2.start(["--noclean", "--restart", "--port", os.environ["PORT"]])
        watcher.wait_for_all(
            [
                "zone ixfr2/IN: loaded serial 1",
                "zone ixfr3/IN: loaded serial 3",
            ]
        )

    res1 = isctest.query.udp(msg1, ns2.ip)
    isctest.check.nxdomain(res1)

    res2 = isctest.query.udp(msg2, ns2.ip)
    isctest.check.noerror(res2)
    isctest.check.has_answer(res2)
