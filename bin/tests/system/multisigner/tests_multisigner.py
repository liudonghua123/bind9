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

from datetime import timedelta
from pathlib import Path
from re import compile as Re

import os
import shutil

import dns.update
import pytest

from isctest.algorithms import Algorithm
from isctest.kasp import SettimeOptions
from isctest.run import EnvCmd
from isctest.template import Nameserver, Zone
from isctest.util import param
from rollover.setup import configure_root, setkeytimes

import isctest

pytestmark = pytest.mark.extra_artifacts(
    [
        "*.axfr",
        "*.created",
        "cdnskey.ns*",
        "cds.ns*",
        "dig.out.*",
        "rndc.dnssec.status.out.*",
        "secondary.cdnskey.ns*",
        "secondary.cds.ns*",
        "unused.*",
        "verify.out.*",
        "ns*/*.db",
        "ns*/*.db.in",
        "ns*/*.jbk",
        "ns*/*.jnl",
        "ns*/*.journal.out.*",
        "ns*/*.signed",
        "ns*/*.zsk",
        "ns*/db-*",
        "ns*/dsset-*",
        "ns*/K*",
        "ns*/keygen.out.*",
        "ns*/managed-keys.bind*",
        "ns*/settime.out.*",
        "ns*/trusted.conf",
    ]
)

CONFIG = {
    "dnskey-ttl": timedelta(hours=1),
    "ds-ttl": timedelta(days=1),
    "max-zone-ttl": timedelta(days=1),
    "parent-propagation-delay": timedelta(hours=1),
    "publish-safety": timedelta(hours=1),
    "retire-safety": timedelta(hours=1),
    "signatures-refresh": timedelta(days=5),
    "signatures-validity": timedelta(days=14),
    "zone-propagation-delay": timedelta(minutes=5),
}
TTL = 3600


def configure_tld(zonename: str, delegations: list[Zone]) -> Zone:
    templates = isctest.template.TemplateEngine(".")
    alg = Algorithm.default()
    keygen = EnvCmd("KEYGEN", f"-q -a {alg.number} -b {alg.bits} -L 3600")
    signer = EnvCmd("SIGNER", "-S -g")

    isctest.log.info(f"create {zonename} zone with delegations and sign")

    for zone in delegations:
        try:
            shutil.copy(f"{zone.ns.name}/dsset-{zone.name}.", "ns2/")
        except FileNotFoundError:
            # Some delegations are unsigned.
            pass

    ksk_name = keygen(f"-f KSK {zonename}", cwd="ns2").out.strip()
    zsk_name = keygen(f"{zonename}", cwd="ns2").out.strip()
    ksk = isctest.kasp.Key(ksk_name, keydir="ns2")
    zsk = isctest.kasp.Key(zsk_name, keydir="ns2")
    dnskeys = [ksk.dnskey, zsk.dnskey]

    template = f"{zonename}.db.j2.manual"
    outfile = f"{zonename}.db"
    tdata = {
        "fqdn": f"{zonename}.",
        "delegations": delegations,
        "dnskeys": dnskeys,
    }

    isctest.log.info(f"render ns2/{outfile} with template ns2/{template}")

    templates.render(f"ns2/{outfile}", tdata, template=f"ns2/{template}")
    signer(f"-P -x -O full -o {zonename} -f {outfile}.signed {outfile}", cwd="ns2")

    return Zone(zonename, Nameserver("ns2"), filepath=Path(f"{outfile}.signed"))


def dsfromkey(key, cds=True):
    dsfromkey_command = EnvCmd("DSFROMKEY", f"-T {TTL} -a SHA-256 -w")

    if cds:
        cmd = dsfromkey_command(f"-C {key.keyfile}")
    else:
        cmd = dsfromkey_command(f"{key.keyfile}")

    return cmd


def cdsfromkey(key):
    cmd = dsfromkey(key, cds=True)
    return cmd.out.strip().split()


def setup_keys(zonename, keydir, store_zsk=False) -> Zone:
    default_algorithm = Algorithm.default()
    keygen = EnvCmd(
        "KEYGEN",
        f"-q -a {default_algorithm.number} -b {default_algorithm.bits} -L 3600",
    )

    when = "now-7d"
    ksk_timings = SettimeOptions(
        g="OMNIPRESENT",
        k=f"OMNIPRESENT {when}",
        r=f"OMNIPRESENT {when}",
        d=f"OMNIPRESENT {when}",
    )
    zsk_timings = SettimeOptions(
        g="OMNIPRESENT",
        k=f"OMNIPRESENT {when}",
        z=f"OMNIPRESENT {when}",
    )

    # Key generation.
    ksk_name = keygen(
        f"-f KSK -P {when} -A {when} -L 3600 {zonename}", cwd=keydir
    ).out.strip()
    zsk_name = keygen(f"-P {when} -A {when} -L 3600 {zonename}", cwd=keydir).out.strip()
    # Key state timing metadata.
    setkeytimes(ksk_name, ksk_timings, key_dir=keydir)
    setkeytimes(zsk_name, zsk_timings, key_dir=keydir)
    # DS from KSK.
    ksk = isctest.kasp.Key(ksk_name, keydir=keydir)
    ds = dsfromkey(ksk).out.strip()
    with open(f"{keydir}/dsset-{zonename}.", "w", encoding="utf-8") as f:
        f.write(f"{ds}\n")

    if store_zsk:
        # Store the clean ZSK records, they will be added to
        # the other provider with nsupdate.
        with open(f"{keydir}/{zsk_name}.key", "r", encoding="utf-8") as keyfile:
            with open(f"{keydir}/{zonename}.zsk", "w", encoding="utf-8") as f:
                for line in keyfile:
                    if line.startswith(";"):
                        continue

                    f.write(f"{line}")


def setup_zone(zonename, primary, servers) -> Zone:
    templates = isctest.template.TemplateEngine(".")

    # Configuration.
    isctest.log.info(f"setup {zonename}")
    template = "template.db.j2.manual"
    outfile = f"{zonename}.db"

    ns = []
    for server in servers:
        ns.append(Nameserver(server))

    tdata = {
        "fqdn": f"{zonename}.",
        "nameservers": ns,
    }
    templates.render(f"{primary}/{outfile}", tdata, template=f"ns3/{template}")

    return Zone(zonename, Nameserver(primary))


def bootstrap():
    # Chain of trust.
    data = {
        "tlds": [],
        "trust_anchors": [],
    }

    tlds = ["multisigner", "explicit-notify", "no-notify", "update-any", "bad-dsync"]
    for tld in tlds:
        zones = []
        zonename = f"model2.{tld}"
        zones.append(setup_zone(zonename, "ns3", ["ns3"]))
        zones.append(setup_zone(zonename, "ns4", ["ns4"]))
        setup_keys(zonename, "ns3")
        setup_keys(zonename, "ns4")

        data["tlds"].append(configure_tld(tld, zones))

    tld = "secondary"
    zones = []
    zone = setup_zone(f"model2.{tld}", "ns5", ["ns3", "ns4"])
    zones.append(Zone(zone.name, Nameserver("ns3")))
    zones.append(Zone(zone.name, Nameserver("ns4")))
    setup_keys(zone.name, "ns3", store_zsk=True)
    setup_keys(zone.name, "ns4", store_zsk=True)

    data["tlds"].append(configure_tld(tld, zones))

    ta = configure_root(data["tlds"])
    data["trust_anchors"].append(ta)

    return data


def check_dnssec(server, zone, keys, expected):
    ksks = [k for k in keys if k.is_ksk()]
    zsks = [k for k in keys if not k.is_ksk()]

    isctest.kasp.check_keys(zone, keys, expected)

    for kp in expected:
        kp.set_expected_keytimes(CONFIG)
        kp.set_expected_keytimes(CONFIG)
        start = kp.key.get_timing("Created")
        kp.timing["Published"] = start
        kp.timing["Active"] = start
        if kp.role != "zsk":
            kp.timing["PublishCDS"] = start

    isctest.kasp.check_dnssec_verify(server, zone)
    isctest.kasp.check_apex(server, zone, ksks, zsks)


def check_no_dnssec_in_journal(server, zone):
    journalprint = [
        os.environ.get("JOURNALPRINT"),
        f"{server.identifier}/{zone}.db.jnl",
    ]

    cmd = isctest.run.cmd(journalprint)
    assert (
        Re(r"^\s*(?:\S+\s+){4}(NSEC|NSEC3|NSEC3PARAM|RRSIG)") not in cmd.out
    ), "dnssec record found in journal"


def wait_for_serial(primary, server, zone, previous_serial=None):
    if primary.identifier == server.identifier:
        assert previous_serial is not None

        def check_prev_serial():
            return isctest.query.get_soa_serial(server.ip, zone) != previous_serial

        isctest.run.retry_with_timeout(check_prev_serial, timeout=30)
        return

    def check_serial():
        serial1 = isctest.query.get_soa_serial(primary.ip, zone)
        serial2 = isctest.query.get_soa_serial(server.ip, zone)

        return (
            f"zone {zone}/IN (signed): serial {serial2} (unsigned {serial1})"
            in server.log
        )

    isctest.run.retry_with_timeout(check_serial, timeout=30)


def nsupdate_and_wait(primary, server, zone, update_msg):
    previous_serial = None
    if primary.identifier == server.identifier:
        previous_serial = isctest.query.get_soa_serial(server.ip, zone)

    primary.nsupdate(update_msg)
    wait_for_serial(primary, server, zone, previous_serial)


def check_add_zsk(server, zone, keys, expected, extra_keys, extra, primary=None):
    if primary is None:
        primary = server

    isctest.log.info("add dnskey record:")

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: update zone with ZSK from other providers"
    )

    update_msg = dns.update.UpdateMessage(zone)
    for zsk in extra_keys:
        dnskey = str(zsk.dnskey).split()
        rdata = " ".join(dnskey[4:])
        update_msg.add(f"{zone}.", TTL, "DNSKEY", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # Check the new DNSKEY RRset.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check DNSKEY RRset after update add"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Check the logs for find zone keys errors.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: make sure we did not try to sign with the keys added with nsupdate"
    )
    assert f"dns_zone_findkeys: error reading ./K{zone}" not in server.log

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)
    assert f"dns_zone_findkeys: error reading ./K{zone}" not in server.log


def _check_remove_zsk_fail(
    server, zone, keys, expected, extra_keys, extra, primary=None
):
    if primary is None:
        primary = server

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: try to remove own ZSK (should fail)"
    )

    zsks = [k for k in keys if not k.is_ksk()]
    dnskey = str(zsks[0].dnskey).split()
    rdata = " ".join(dnskey[4:])
    update_msg = dns.update.UpdateMessage(zone)
    update_msg.delete(f"{zone}.", "DNSKEY", rdata)
    with primary.watch_log_from_here() as watcher:
        primary.nsupdate(update_msg)
        watcher.wait_for_line(
            f"updating zone '{zone}/IN': attempt to delete in use DNSKEY ignored"
        )

    # Both ZSKs should still be published.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check DNSKEY RRset after ignored remove"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)


def check_remove_zsk(
    server,
    zone,
    keys,
    expected,
    extra_keys,
    extra,
    primary=None,
    check_fail=False,
    update_any=False,
):
    isctest.log.info("remove dnskey record:")

    if primary is None:
        primary = server

    if check_fail:
        _check_remove_zsk_fail(
            server,
            zone,
            keys,
            expected,
            extra_keys,
            extra,
            primary=primary,
        )

    if update_any:
        # Remove ZSK with update ANY.
        isctest.log.info(
            f"- zone {zone} {primary.identifier}: remove DNSKEY RRset with update ANY (expect ours)"
        )
        update_msg = dns.update.UpdateMessage(zone)
        update_msg.delete(f"{zone}.", "DNSKEY")
    else:
        # Remove actual ZSK.
        update_msg = dns.update.UpdateMessage(zone)
        for zsk in extra_keys:
            dnskey = str(zsk.dnskey).split()
            rdata = " ".join(dnskey[4:])
            update_msg.delete(f"{zone}.", "DNSKEY", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # We should have only the KSK and ZSK from server.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check DNSKEY RRset after update remove"
    )
    check_dnssec(server, zone, keys, expected)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys, expected)


def check_add_cdnskey(server, zone, keys, expected, extra_keys, extra, primary=None):
    if primary is None:
        primary = server

    isctest.log.info("add cdnskey record:")

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: update zone with CDNSKEY from other providers"
    )

    # Update the server with the CDNSKEY record from the other providers.
    update_msg = dns.update.UpdateMessage(zone)
    for ksk in extra_keys:
        dnskey = str(ksk.dnskey).split()
        rdata = " ".join(dnskey[4:])
        update_msg.add(f"{zone}.", TTL, "CDNSKEY", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # Now there should be two CDNSKEY records.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDNSKEY RRset after update add"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)


def _check_remove_cdnskey_fail(
    server, zone, keys, expected, extra_keys, extra, primary=None
):
    if primary is None:
        primary = server

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: try to remove own CDNSKEY (should fail)"
    )

    ksks = [k for k in keys if not k.is_ksk()]
    dnskey = str(ksks[0].dnskey).split()
    rdata = " ".join(dnskey[4:])
    update_msg = dns.update.UpdateMessage(zone)
    update_msg.delete(f"{zone}.", "CDNSKEY", rdata)
    with primary.watch_log_from_here() as watcher:
        primary.nsupdate(update_msg)
        watcher.wait_for_line(
            f"updating zone '{zone}/IN': attempt to delete in use CDNSKEY ignored"
        )

    # Both CDNSKEY records should still be published.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDNSKEY RRset after ignored remove"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)


def check_remove_cdnskey(
    server,
    zone,
    keys,
    expected,
    extra_keys,
    extra,
    primary=None,
    check_fail=False,
    update_any=False,
):
    isctest.log.info("remove cdnskey record:")

    if primary is None:
        primary = server

    if check_fail:
        _check_remove_cdnskey_fail(
            server,
            zone,
            keys,
            expected,
            extra_keys,
            extra,
            primary=primary,
        )

    if update_any:
        # Remove CDNSKEY with update ANY.
        isctest.log.info(
            f"- zone {zone} {primary.identifier}: remove CDNSKEY RRset with update ANY (expect ours)"
        )
        update_msg = dns.update.UpdateMessage(zone)
        update_msg.delete(f"{zone}.", "CDNSKEY")
    else:
        # Remove actual CDNSKEY.
        isctest.log.info(
            f"- zone {zone} {primary.identifier}: remove CDNSKEY from other providers"
        )

        update_msg = dns.update.UpdateMessage(zone)
        for ksk in extra_keys:
            dnskey = str(ksk.dnskey).split()
            rdata = " ".join(dnskey[4:])
            update_msg.delete(f"{zone}.", "CDNSKEY", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # Now there should be one CDNSKEY record again.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDNSKEY RRset after update remove"
    )
    check_dnssec(server, zone, keys, expected)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys, expected)


def check_add_cds(server, zone, keys, expected, extra_keys, extra, primary=None):
    isctest.log.info("add cds record:")

    if primary is None:
        primary = server

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: update zone with CDS from other providers"
    )

    # Update the server with the CDS record from the other providers.
    update_msg = dns.update.UpdateMessage(zone)
    for ksk in extra_keys:
        ds = cdsfromkey(ksk)
        rdata = " ".join(ds[4:])
        update_msg.add(f"{zone}.", TTL, "CDS", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # Now there should be two CDS records.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDS RRset after update add"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)


def _check_remove_cds_fail(
    server, zone, keys, expected, extra_keys, extra, primary=None
):
    if primary is None:
        primary = server

    isctest.log.info(
        f"- zone {zone} {primary.identifier}: try to remove own CDS (should fail)"
    )

    ksks = [k for k in keys if not k.is_ksk()]
    ds = cdsfromkey(ksks[0])
    rdata = " ".join(ds[4:])
    update_msg = dns.update.UpdateMessage(zone)
    update_msg.delete(f"{zone}.", "CDS", rdata)
    with primary.watch_log_from_here() as watcher:
        primary.nsupdate(update_msg)
        watcher.wait_for_line(
            f"updating zone '{zone}/IN': attempt to delete in use CDS ignored"
        )

    # Both CDS records should still be published.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDS RRset after ignored remove"
    )
    check_dnssec(server, zone, keys + extra_keys, expected + extra)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys + extra_keys, expected + extra)


def check_remove_cds(
    server,
    zone,
    keys,
    expected,
    extra_keys,
    extra,
    primary=None,
    check_fail=False,
    update_any=False,
):
    isctest.log.info("remove cds record:")

    if primary is None:
        primary = server

    if check_fail:
        _check_remove_cds_fail(
            server, zone, keys, expected, extra_keys, extra, primary=primary
        )

    if update_any:
        # Remove CDS with update ANY.
        isctest.log.info(
            f"- zone {zone} {primary.identifier}: remove CDS RRset with update ANY (expect ours)"
        )
        update_msg = dns.update.UpdateMessage(zone)
        update_msg.delete(f"{zone}.", "CDS")
    else:
        # Remove actual CDS.
        isctest.log.info(
            f"- zone {zone} {primary.identifier}: remove CDS from other providers"
        )

        update_msg = dns.update.UpdateMessage(zone)
        for ksk in extra_keys:
            ds = cdsfromkey(ksk)
            rdata = " ".join(ds[4:])
            update_msg.delete(f"{zone}.", "CDS", rdata)
    nsupdate_and_wait(primary, server, zone, update_msg)

    # Now there should be one CDS record again.
    isctest.log.info(
        f"- zone {zone} {server.identifier}: check CDS RRset after update remove"
    )
    check_dnssec(server, zone, keys, expected)

    # Trigger keymgr.
    with server.watch_log_from_here() as watcher:
        server.rndc(f"loadkeys {zone}")
        watcher.wait_for_line(f"keymgr: {zone} done")

    # Check again.
    isctest.log.info(f"- zone {zone} {server.identifier}: check again after keymgr run")
    check_dnssec(server, zone, keys, expected)


@pytest.mark.parametrize(
    "zone, notifytype, endpoint",
    [
        param("model2.multisigner", "yes", "ns1"),
        param("model2.explicit-notify", "explicit", "ns1"),
        param("model2.no-notify", "no", None),
    ],
)
def test_multisigner(zone, notifytype, endpoint, servers, default_algorithm):
    ns2 = servers["ns2"]
    ns3 = servers["ns3"]
    ns4 = servers["ns4"]

    tld = zone.split(".")[-1]

    keyprops = [
        f"ksk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent krrsig:omnipresent ds:omnipresent sep",
        f"zsk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent zrrsig:omnipresent",
    ]

    # First make sure the zone is properly signed.
    isctest.log.info(f"basic DNSSEC tests for {zone}")
    isctest.kasp.wait_keymgr_done(ns3, zone)
    isctest.kasp.wait_keymgr_done(ns4, zone)

    if notifytype == "yes":
        with ns3.watch_log_from_start() as watcher:
            watcher.wait_for_line(
                f"zone {zone}/IN: dsyncfetch: send NOTIFY(CDS) query to scanner.{tld}"
            )

        with ns4.watch_log_from_start() as watcher:
            watcher.wait_for_line(
                f"zone {zone}/IN (signed): dsyncfetch: send NOTIFY(CDS) query to scanner.{tld}"
            )

        with ns2.watch_log_from_start() as watcher:
            # Receiving NOTIFY(CDS) has not been implemented yet.  Until
            # then, notifies for child zones towards the parent result in
            # not authoritative (unless child and parent are served by the
            # same name server).
            watcher.wait_for_line(f"received NOTIFY(CDS) for zone '{zone}': NOTIMP")

    if notifytype != "no" and endpoint is not None:
        # Explicit notify endpoint.
        server = servers[endpoint]
        with server.watch_log_from_start() as watcher:
            watcher.wait_for_line(f"received NOTIFY(CDS) for zone '{zone}': NOTIMP")

    keys3 = isctest.kasp.keydir_to_keylist(zone, ns3.identifier)
    ksks3 = [k for k in keys3 if k.is_ksk()]
    zsks3 = [k for k in keys3 if not k.is_ksk()]
    expected3 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns3, zone, keys3, expected3)

    keys4 = isctest.kasp.keydir_to_keylist(zone, ns4.identifier)
    ksks4 = [k for k in keys4 if k.is_ksk()]
    zsks4 = [k for k in keys4 if not k.is_ksk()]
    expected4 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns4, zone, keys4, expected4)

    # Add DNSKEY to RRset.
    newprops = [f"zsk unlimited {default_algorithm.number} {default_algorithm.bits}"]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra)
    check_add_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove DNSKEY from RRset.
    check_remove_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra, check_fail=True)
    check_remove_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra, check_fail=True)
    check_no_dnssec_in_journal(ns4, zone)

    # Add CDNSKEY RRset.
    newprops = [
        f"ksk unlimited {default_algorithm.number} {default_algorithm.bits} sep"
    ]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_cdnskey(ns3, zone, keys3, expected3, [ksks4[0]], extra)
    check_add_cdnskey(ns4, zone, keys4, expected4, [ksks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDNSKEY RRset.
    check_remove_cdnskey(
        ns3, zone, keys3, expected3, [ksks4[0]], extra, check_fail=True
    )
    check_remove_cdnskey(
        ns4, zone, keys4, expected4, [ksks3[0]], extra, check_fail=True
    )
    check_no_dnssec_in_journal(ns4, zone)

    # Update CDS RRset.
    check_add_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra)
    check_add_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDS RRset.
    check_remove_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra, check_fail=True)
    check_remove_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra, check_fail=True)
    check_no_dnssec_in_journal(ns4, zone)


def test_multisigner_update_any(ns2, ns3, ns4, default_algorithm):
    zone = "model2.update-any"
    keyprops = [
        f"ksk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent krrsig:omnipresent ds:omnipresent sep",
        f"zsk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent zrrsig:omnipresent",
    ]

    # First make sure the zone is properly signed.
    isctest.log.info(f"basic DNSSEC tests for {zone}")
    isctest.kasp.wait_keymgr_done(ns3, zone)
    isctest.kasp.wait_keymgr_done(ns4, zone)

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(
            f"zone {zone}/IN: dsyncfetch: send NOTIFY(CDS) query to scanner.update-any"
        )

    with ns4.watch_log_from_start() as watcher:
        watcher.wait_for_line(
            f"zone {zone}/IN (signed): dsyncfetch: send NOTIFY(CDS) query to scanner.update-any"
        )

    with ns2.watch_log_from_start() as watcher:
        # Receiving NOTIFY(CDS) has not been implemented yet.  Until
        # then, notifies for child zones towards the parent result in
        # not authoritative (unless child and parent are served by the
        # same name server).
        watcher.wait_for_line(f"received NOTIFY(CDS) for zone '{zone}': NOTIMP")

    keys3 = isctest.kasp.keydir_to_keylist(zone, ns3.identifier)
    ksks3 = [k for k in keys3 if k.is_ksk()]
    zsks3 = [k for k in keys3 if not k.is_ksk()]
    expected3 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns3, zone, keys3, expected3)

    keys4 = isctest.kasp.keydir_to_keylist(zone, ns4.identifier)
    ksks4 = [k for k in keys4 if k.is_ksk()]
    zsks4 = [k for k in keys4 if not k.is_ksk()]
    expected4 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns4, zone, keys4, expected4)

    # Add DNSKEY to RRset.
    newprops = [f"zsk unlimited {default_algorithm.number} {default_algorithm.bits}"]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra)
    check_add_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove DNSKEY from RRset.
    check_remove_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra, update_any=True)
    check_remove_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra, update_any=True)
    check_no_dnssec_in_journal(ns4, zone)

    # Add CDNSKEY RRset.
    newprops = [
        f"ksk unlimited {default_algorithm.number} {default_algorithm.bits} sep"
    ]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_cdnskey(ns3, zone, keys3, expected3, [ksks4[0]], extra)
    check_add_cdnskey(ns4, zone, keys4, expected4, [ksks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDNSKEY RRset.
    check_remove_cdnskey(
        ns3, zone, keys3, expected3, [ksks4[0]], extra, update_any=True
    )
    check_remove_cdnskey(
        ns4, zone, keys4, expected4, [ksks3[0]], extra, update_any=True
    )
    check_no_dnssec_in_journal(ns4, zone)

    # Update CDS RRset.
    check_add_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra)
    check_add_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDS RRset.
    check_remove_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra, update_any=True)
    check_remove_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra, update_any=True)
    check_no_dnssec_in_journal(ns4, zone)


def test_multisigner_bad_dsync(ns3, ns4):
    zone = "model2.bad-dsync"

    # First make sure the zone is properly signed.
    isctest.log.info(f"basic DNSSEC tests for {zone}")
    isctest.kasp.wait_keymgr_done(ns3, zone)
    isctest.kasp.wait_keymgr_done(ns4, zone)

    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(
            f"zone {zone}/IN: dsyncfetch: multiple DSYNC records matching NOTIFY scheme and CDS RRtype, dropping response"
        )

    with ns4.watch_log_from_start() as watcher:
        watcher.wait_for_line(
            f"zone {zone}/IN (signed): dsyncfetch: multiple DSYNC records matching NOTIFY scheme and CDS RRtype, dropping response"
        )


def test_multisigner_secondary(ns2, ns3, ns4, ns5, default_algorithm):
    zone = "model2.secondary"
    keyprops = [
        f"ksk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent krrsig:omnipresent ds:omnipresent sep",
        f"zsk 0 {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:omnipresent zrrsig:omnipresent",
    ]

    # First make sure the zone is properly signed.
    isctest.log.info(f"basic DNSSEC tests for {zone}")
    isctest.kasp.wait_keymgr_done(ns3, zone)
    isctest.kasp.wait_keymgr_done(ns4, zone)

    for server in [ns3, ns4]:
        with server.watch_log_from_start() as watcher:
            watcher.wait_for_line(
                f"zone {zone}/IN (signed): dsyncfetch: send NOTIFY(CDS) query to scanner.secondary"
            )

        msg = f"zone {zone}/IN (signed): dsyncfetch: DSYNC RRtype CSYNC not supported, ignoring"
        assert msg in server.log
        msg = f"zone {zone}/IN (signed): dsyncfetch: DSYNC RRtype DSYNC not supported, ignoring"
        assert msg in server.log

    with ns2.watch_log_from_start() as watcher:
        # Receiving NOTIFY(CDS) has not been implemented yet.  Until
        # then, notifies for child zones towards the parent result in
        # not authoritative (unless child and parent are served by the
        # same name server).
        watcher.wait_for_line(f"received NOTIFY(CDS) for zone '{zone}': NOTIMP")

    keys3 = isctest.kasp.keydir_to_keylist(zone, ns3.identifier)
    ksks3 = [k for k in keys3 if k.is_ksk()]
    zsks3 = [k for k in keys3 if not k.is_ksk()]
    expected3 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns3, zone, keys3, expected3)

    keys4 = isctest.kasp.keydir_to_keylist(zone, ns4.identifier)
    ksks4 = [k for k in keys4 if k.is_ksk()]
    zsks4 = [k for k in keys4 if not k.is_ksk()]
    expected4 = isctest.kasp.policy_to_properties(ttl=TTL, keys=keyprops)

    check_dnssec(ns4, zone, keys4, expected4)

    # Add DNSKEY to RRset.
    newprops = [f"zsk unlimited {default_algorithm.number} {default_algorithm.bits}"]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra, primary=ns5)
    check_add_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove DNSKEY from RRset.
    check_remove_zsk(ns3, zone, keys3, expected3, [zsks4[0]], extra, primary=ns5)
    check_remove_zsk(ns4, zone, keys4, expected4, [zsks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)

    # Add CDNSKEY RRset.
    newprops = [
        f"ksk unlimited {default_algorithm.number} {default_algorithm.bits} sep"
    ]
    extra = isctest.kasp.policy_to_properties(ttl=TTL, keys=newprops)
    extra[0].private = False
    extra[0].legacy = True

    check_add_cdnskey(ns3, zone, keys3, expected3, [ksks4[0]], extra, primary=ns5)
    check_add_cdnskey(ns4, zone, keys4, expected4, [ksks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDNSKEY RRset.
    check_remove_cdnskey(ns3, zone, keys3, expected3, [ksks4[0]], extra, primary=ns5)
    check_remove_cdnskey(ns4, zone, keys4, expected4, [ksks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)

    # Update CDS RRset.
    check_add_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra, primary=ns5)
    check_add_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)

    # Remove CDS RRset.
    check_remove_cds(ns3, zone, keys3, expected3, [ksks4[0]], extra, primary=ns5)
    check_remove_cds(ns4, zone, keys4, expected4, [ksks3[0]], extra, primary=ns5)
    check_no_dnssec_in_journal(ns3, zone)
    check_no_dnssec_in_journal(ns4, zone)
