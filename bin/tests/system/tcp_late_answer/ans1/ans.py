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

from collections.abc import AsyncGenerator

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import TruncateUdpHandler
from isctest.asyncserver.matchers import Once, Qname


class DelayedAnswerHandler(ResponseHandler):
    """
    Answer from zone data after the delay set by the subclass.
    TruncateUdpHandler sends the resolver to TCP, where it pipelines the
    queries of all its fetches on the one connection it keeps to this
    server.  Queries on a TCP connection are read and answered one at a
    time, so a delayed answer also holds back the answers to the queries
    queued behind it on the same connection.
    """

    delay = 0.0

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        yield DnsResponseSend(qctx.response, delay=self.delay)


class LateAnswerHandler(DelayedAnswerHandler):
    """
    Answer after the resolver's per-query TCP timeout (1.2 s) has passed
    for the query sent right behind this one.  Only the first query is
    delayed: should the resolver time it out and resend it, the resend
    must not hold up the queries behind it again.
    """

    matcher = Once(Qname("late.test."))
    delay = 1.8


class CanceledAnswerHandler(DelayedAnswerHandler):
    """
    Answer after the resolver has had time to cancel the fetch, but
    before its per-query timeout.
    """

    matcher = Qname("canceled.test.")
    delay = 0.5


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(TruncateUdpHandler())
    server.install_response_handlers(
        LateAnswerHandler(),
        CanceledAnswerHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
