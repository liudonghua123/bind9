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

import isctest


def check_rpz(secondary, updated=False):
    isctest.check.nxdomain(
        isctest.query.tcp(isctest.query.create("old1.example", "A"), secondary.ip)
    )
    response = isctest.query.tcp(
        isctest.query.create("new1.example", "A"), secondary.ip
    )
    isctest.check.noerror(response)
    assert response.answer[0][0].address == "192.0.2.55"
    if updated:
        isctest.check.nxdomain(
            isctest.query.tcp(isctest.query.create("extra.example", "A"), secondary.ip)
        )


def check_catalog(secondary, updated=False):
    for member in ["member1", "member2"] + (["member3"] if updated else []):
        response = isctest.query.tcp(isctest.query.create(member, "A"), secondary.ip)
        isctest.check.noerror(response)
        isctest.check.aaflag(response)
        assert response.answer[0][0].address == "192.0.2.1"


def reject_oversized_axfr(primary, secondary, templates, zone):
    # The other primary stays at serial 1.  This one has no journal, so its
    # response to the IXFR request is a full transfer, rejected after a batch
    # is stored.
    templates.render(
        f"{primary.identifier}/{zone}.db", {"serial": 2, "oversized": True}, newer=True
    )
    primary.rndc(f"reload {zone}")
    with secondary.watch_log_from_here() as watcher:
        secondary.rndc(f"refresh {zone}")
        watcher.wait_for_line(f"transfer of '{zone}/IN' from {primary.ip}")
        watcher.wait_for_line("Transfer status: too many records")
    assert isctest.query.get_soa_serial(secondary.ip, zone) == 1


def apply_ixfr(primary, secondary, templates, zone):
    templates.render(
        f"{primary.identifier}/{zone}.db", {"serial": 3, "updated": True}, newer=True
    )
    primary.rndc(f"reload {zone}")
    with secondary.watch_log_from_here() as watcher:
        secondary.rndc(f"refresh {zone}")
        watcher.wait_for_line("got incremental response")
        watcher.wait_for_line(f"zone {zone}/IN: transferred serial 3")
    assert isctest.query.get_soa_serial(secondary.ip, zone) == 3


def test_failed_axfr_keeps_rpz_updates(ns1, ns2, ns3, templates):
    """
    A rejected AXFR must not replace the policy or detach its updates (#6477).
    """
    zone = "rpz.example"
    reload_done = f"rpz: {zone}: reload done: success"
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_line(reload_done)
    check_rpz(ns3)
    reject_oversized_axfr(ns2, ns3, templates, zone)
    check_rpz(ns3)
    with ns3.watch_log_from_here() as watcher:
        apply_ixfr(ns1, ns3, templates, zone)
        watcher.wait_for_line(reload_done)
    check_rpz(ns3, updated=True)


def test_failed_axfr_keeps_catalog_updates(ns1, ns2, ns3, templates):
    """
    A rejected AXFR must not replace the catalog or detach its updates (#6477).
    """
    zone = "catalog.example"
    with ns3.watch_log_from_start() as watcher:
        watcher.wait_for_all(
            [
                "zone member1/IN: transferred serial 1",
                "zone member2/IN: transferred serial 1",
            ]
        )
    check_catalog(ns3)
    reject_oversized_axfr(ns2, ns3, templates, zone)
    check_catalog(ns3)
    with ns3.watch_log_from_here() as watcher:
        apply_ixfr(ns1, ns3, templates, zone)
        watcher.wait_for_line("zone member3/IN: transferred serial 1")
    check_catalog(ns3, updated=True)
