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

import concurrent.futures

import dns.message
import pytest

from isctest.template import ANS1

import isctest

pytestmark = pytest.mark.asyncserver_test


def query(qname: str, rdtype: str = "A") -> dns.message.Message:
    msg = isctest.query.create(qname, rdtype, dnssec=False, rd=False)
    return isctest.query.tcp(msg, ANS1.ip, attempts=1)


def test_response_is_held_until_its_event_is_set(ans1):
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        with ans1.watch_log_from_here() as watcher:
            held = pool.submit(query, "first.test.")
            watcher.wait_for_line("until first-released")

        isctest.check.servfail(query("now.first-released._control.", "TXT"))
        isctest.check.noerror(query("second-released._control.", "TXT"))
        isctest.check.noerror(query("second.test."))
        with pytest.raises(concurrent.futures.TimeoutError):
            held.result(timeout=1)

        isctest.check.noerror(query("first-released._control.", "TXT"))
        isctest.check.noerror(held.result())

    isctest.check.noerror(query("first.test."))


def test_query_sets_the_event_another_response_waits_for(ans1):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        with ans1.watch_log_from_here() as watcher:
            early = pool.submit(query, "early.test.")
            watcher.wait_for_line("until late-pending")

        late = pool.submit(query, "late.test.")
        isctest.check.noerror(early.result())
        with pytest.raises(concurrent.futures.TimeoutError):
            late.result(timeout=1)

        isctest.check.noerror(query("early-received._control.", "TXT"))
        isctest.check.noerror(late.result())
