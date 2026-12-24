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

import isctest

TESTZONE = "oversized.test"

pytestmark = [
    pytest.mark.extra_artifacts(
        [
            "ans*/dsset-*",
            "ans*/keys/",
            "ans*/zones/*.db",
            "ans*/zones/*.db.signed",
        ]
    ),
]


def bootstrap():
    zone = isctest.zone.Zone(f"{TESTZONE}.", isctest.template.ANS1, signed=True)
    zone.configure(csk=True, sign_params="-3 -")

    return {"trust_anchors": zone.trust_anchors()}


def test_oversized_rrset_validation_cost(ns2):
    """
    Query the resolver.
    """
    query = isctest.query.create(f"badsig-404.{TESTZONE}.", "MINFO")
    response = isctest.query.tcp(query, ns2.ip, timeout=30, attempts=1)
    isctest.check.servfail(response)
    err = f"'badsig-404.{TESTZONE}/MINFO' in './IN' (cache): too many records (must not exceed 100)"
    assert err in ns2.log
