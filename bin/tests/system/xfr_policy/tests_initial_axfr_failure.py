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


def test_failed_initial_axfr_does_not_block_readiness(ns4):
    with ns4.watch_log_from_start() as watcher:
        watcher.wait_for_line("Transfer status: too many records")

    response = isctest.query.tcp(isctest.query.create("allowed.example.", "A"), ns4.ip)
    isctest.check.noerror(response)
    assert response.answer[0][0].address == "192.0.2.55"
    assert "rpz: oversized-rpz.example: reload done" not in ns4.log
