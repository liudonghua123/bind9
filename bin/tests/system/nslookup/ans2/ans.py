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

import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.matchers import Qname, Qtype


class LongAHandler(ResponseHandler):
    """
    Answer a CHAOS/A query with a long chaos address
    """

    matcher = Qname("example.com.") & Qtype(dns.rdatatype.A)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        ch_addr = f"{'a'*60}.{'b'*60}.{'c'*60}.{'d'*60}. 12345"
        rrset = dns.rrset.from_text(
            "example.com.", 300, dns.rdataclass.CH, dns.rdatatype.A, ch_addr
        )
        qctx.response.answer.append(rrset)
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(LongAHandler())
    server.run()


if __name__ == "__main__":
    main()
