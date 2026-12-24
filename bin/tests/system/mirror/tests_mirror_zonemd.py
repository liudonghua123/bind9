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

import pytest

pytestmark = pytest.mark.extra_artifacts(
    [
        "ns*/db-*",
        "ns*/dsset-*",
        "ns*/jn-*",
        "ns*/K*",
        "ns*/*.conf",
        "ns*/*.db",
        "ns*/*.jnl",
        "ns*/*.mirror",
        "ns*/*.nzf*",
        "ns*/*.nzd*",
        "ns*/*.signed",
    ]
)


@pytest.mark.parametrize(
    "zonemd_mode", ["fail-dnssec", "fail", "warn-dnssec", "warn", "ignore"]
)
def test_mirror_bad_zonemd(zonemd_mode, templates, ns3):
    ns3.stop()
    templates.render("ns3/named.conf", {"zonemd_mode": zonemd_mode})
    with ns3.watch_log_from_here(timeout=30) as watcher:
        ns3.start(["--noclean", "--restart", "--port", os.environ["PORT"]])
        if zonemd_mode == "ignore":
            bashash_re = Re("zonemd-badhash.*status: success")
            nochain_re = Re("zonemd-nochain.*status: verify failure")
        else:
            bashash_re = Re("zonemd-badhash.*status: bad zone")
            nochain_re = Re(
                "zonemd-nochain.*status: (verify failure|SERVFAIL|ncache nxdomain)"
            )

        watcher.wait_for_all(
            [
                Re("zonemd-unsigned.*status: (verify failure|bad zone)"),
                bashash_re,
                Re("zonemd-badsig.*status: (verify failure|bad zone)"),
                nochain_re,
            ]
        )
    # zonemd-badhash is accepted in ignore; none of the others should be
    assert len(ns3.log.grep(Re("zone zonemd-(?!badhash).*mirror zone is now"))) == 0
