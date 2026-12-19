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
import isctest.mark


def bootstrap():
    return {"zones": []}


def test_nsec3_overapex(ns6):
    with ns6.watch_log_from_start() as watcher:
        watcher.wait_for_line("zone ./IN: loaded serial 1")
    msg = isctest.query.create(".", "TXT")
    res = isctest.query.tcp(msg, ns6.ip)
    isctest.check.noerror(res)
    isctest.check.empty_answer(res)
