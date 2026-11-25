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

import logging

import dns.edns
import dns.opcode
import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import QueryContext


class NotifyLogger(ResponseHandler):
    """
    Log the source, QNAME, opcode, QTYPE, and Report-Channel EDNS options of
    every query, so that the test can check which primaries include the
    option in their NOTIFY(CDS).
    """

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        reportchannel = qctx.query.get_options(dns.edns.REPORTCHANNEL)
        options = " ".join(opt.to_text() for opt in reportchannel) or "-"
        logging.info(
            "Received from %s: %s %s %s %s",
            qctx.peer.host,
            qctx.qname,
            dns.opcode.to_text(qctx.query.opcode()),
            dns.rdatatype.to_text(qctx.qtype),
            options,
        )
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(NotifyLogger())
    server.run()


if __name__ == "__main__":
    main()
