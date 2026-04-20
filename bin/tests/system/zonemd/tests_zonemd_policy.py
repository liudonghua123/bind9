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


from isctest.template import NS1, zones
from isctest.zone import Zone

import isctest


def bootstrap():
    nsec = Zone(
        "nsec",
        NS1,
        signed=True,
        options=[
            "dnssec-policy nsec",
        ],
    )
    nsec.configure()

    nsec3 = Zone(
        "nsec3",
        NS1,
        signed=True,
        options=[
            "dnssec-policy nsec3",
        ],
    )
    nsec3.configure()

    nsec_inline = Zone(
        "nsec-inline",
        NS1,
        signed=True,
        options=[
            "dnssec-policy nsec-inline",
        ],
    )
    nsec_inline.configure()

    nsec3_inline = Zone(
        "nsec3-inline",
        NS1,
        signed=True,
        options=[
            "dnssec-policy nsec3-inline",
        ],
    )
    nsec3_inline.configure()

    return {
        "trust_anchors": [
            nsec.trust_anchors()[0],
            nsec3.trust_anchors()[0],
            nsec_inline.trust_anchors()[0],
            nsec3_inline.trust_anchors()[0],
        ],
        "zones": zones(
            [
                nsec,
                nsec3,
                nsec_inline,
                nsec3_inline,
            ]
        ),
    }


def test_zonemd_policy(ns1, templates):
    """
    Switch to "zonemd no" and confirm ZONEMD is removed, for four
    policy combinations: inline-signing yes/no and NSEC/NSEC3
    """

    def check_zonemd(zone, expected):
        msg = isctest.query.create(zone, "zonemd", rd=0)
        res = isctest.query.tcp(msg, ns1.ip)
        try:
            isctest.check.noerror(res)
            if expected:
                isctest.check.has_answer(res)
            else:
                isctest.check.empty_answer(res)
        except Exception:  # pylint: disable=broad-except
            return False
        return True

    assert check_zonemd("nsec", True)
    assert check_zonemd("nsec3", True)
    assert check_zonemd("nsec-inline", True)
    assert check_zonemd("nsec3-inline", True)

    templates.render("ns1/policy.conf", {"zonemd_dnssec": False})
    with ns1.watch_log_from_here() as watcher:
        ns1.reconfigure()
        watcher.wait_for_all(
            [
                "nsec/IN (signed): zone_rekey done",
                "nsec3/IN (signed): zone_rekey done",
                "nsec-inline/IN (signed): zone_rekey done",
                "nsec3-inline/IN (signed): zone_rekey done",
            ]
        )

    assert check_zonemd("nsec", False)
    assert check_zonemd("nsec3", False)
    assert check_zonemd("nsec-inline", False)
    assert check_zonemd("nsec3-inline", False)
