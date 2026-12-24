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
Tests for adding/updating ZONEMD records via nsupdate.
"""

import os

import pytest

import isctest

pytestmark = pytest.mark.extra_artifacts(
    [
        "ns*/*.bk",
        "ns*/*.conf",
        "ns*/*.db",
        "ns*/*.db.jnl",
        "ns*/*.db.signed",
        "ns*/*.jnl",
        "ns*/*.key",
        "ns*/K*.key",
        "ns*/K*.private",
        "ns*/K*.state",
        "ns*/dsset-*.",
        "ns6/sigaxfr.bk",
        "verylarge",
    ]
)


def nsupdate(config):
    isctest.run.cmd(
        [
            os.environ["NSUPDATE"],
            "-D",
            "-C",
            "resolv.conf",
        ],
        input_text=config.encode("utf-8"),
    )


def test_nsupdate_zonemd(ns3):
    """
    Add ZONEMD records via nsupdate and check that they are created
    and their hashes are updated.
    """
    nsupdate_config = f"""
    server {ns3.ip} {os.environ["PORT"]}
    zone zonemd.test
    update add zonemd.test 0 zonemd 0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
    send
    """
    with ns3.watch_log_from_here() as watcher:
        nsupdate(nsupdate_config)
        watcher.wait_for_line("committing update transaction")

    msg = isctest.query.create("zonemd.test", "ZONEMD")
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.noerror(res)
    isctest.check.rr_count_eq(res.answer, 1)  # one ZONEMD, no RRSIG
    assert "ZONEMD 0 1 1 00000" not in str(res.answer[0])
    assert "ZONEMD 2 1 1" in str(res.answer[0])

    nsupdate_nsec_config = f"""
    server {ns3.ip} {os.environ["PORT"]}
    zone zonemd-nsec.test
    update add zonemd-nsec.test 0 zonemd 0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
    send
    """
    with ns3.watch_log_from_here() as watcher:
        nsupdate(nsupdate_nsec_config)
        watcher.wait_for_line("committing update transaction")
    msg = isctest.query.create("zonemd-nsec.test", "ZONEMD")
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.noerror(res)
    isctest.check.rr_count_eq(res.answer, 2)  # one ZONEMD, one RRSIG
    assert "ZONEMD 0 1 1 00000" not in str(res.answer[0])
    assert "ZONEMD 2 1 1" in str(res.answer[0])
    assert "RRSIG ZONEMD" in str(res.answer[1])

    nsupdate_nsec3_config = f"""
    server {ns3.ip} {os.environ["PORT"]}
    zone zonemd-nsec3.test
    update add zonemd-nsec3.test 0 zonemd 0 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
    send
    """
    with ns3.watch_log_from_here() as watcher:
        nsupdate(nsupdate_nsec3_config)
        watcher.wait_for_line("committing update transaction")
    msg = isctest.query.create("zonemd-nsec3.test", "ZONEMD")
    res = isctest.query.udp(msg, ns3.ip)
    isctest.check.noerror(res)
    isctest.check.rr_count_eq(res.answer, 2)  # one ZONEMD, one RRSIG
    assert "ZONEMD 0 1 1 00000" not in str(res.answer[0])
    assert "ZONEMD 2 1 1" in str(res.answer[0])
    assert "RRSIG ZONEMD" in str(res.answer[1])
