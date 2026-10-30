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

import pytest

from isctest.log.watchlog import WatchLogTimeout

import isctest


def test_late_ixfr_does_not_reload_expired_policy(ns6, ans5):
    """
    An IXFR that completes after its zone expired must not reload the policy.
    """
    zone = "policy"
    reload_done = f"rpz: {zone}: reload done: success"

    with ns6.watch_log_from_start() as watcher:
        ns6.rndc(f"refresh {zone}")
        watcher.wait_for_line(reload_done)

    query = isctest.query.create("blocked.example.", "A")
    isctest.check.nxdomain(isctest.query.tcp(query, ns6.ip))

    with ns6.watch_log_from_here(timeout=30) as watcher:
        with ans5.watch_log_from_here() as primary_watcher:
            isctest.query.tcp(
                isctest.query.create("start-ixfr._control.", "TXT"), ans5.ip
            )
            ns6.rndc(f"refresh {zone}")
            primary_watcher.wait_for_line(f"Sending {zone}/IN/IXFR")
        watcher.wait_for_sequence(
            ["response-policy zone expired; policies unloaded", reload_done]
        )

    response = isctest.query.tcp(query, ns6.ip)
    isctest.check.noerror(response)
    assert response.answer[0][0].address == "192.0.2.55"

    with ns6.watch_log_from_here(timeout=2) as rpz_watcher:
        with ns6.watch_log_from_here() as watcher:
            isctest.query.tcp(
                isctest.query.create("release-ixfr._control.", "TXT"), ans5.ip
            )
            watcher.wait_for_line("Transfer status: success")
        # With min-update-interval 0 a stale notification reloads at once; the
        # answers stay NOERROR either way, so only the log shows it.
        with pytest.raises(WatchLogTimeout):
            rpz_watcher.wait_for_line(f"rpz: {zone}: reload start")

    response = isctest.query.tcp(query, ns6.ip)
    isctest.check.noerror(response)
    assert response.answer[0][0].address == "192.0.2.55"
    assert "query_getzonedb() failed: expired" not in ns6.log
