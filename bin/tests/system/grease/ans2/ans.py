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

from dns import rrset

import dns.rcode
import dns.rdataclass
import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, QueryContext
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import StaticResponseHandler
from isctest.asyncserver.matchers import Domain, Qname, Qtype

APEX = "example."
NS2 = "ns2.example."


class BreakFlags:
    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        # pylint: disable=no-member
        async for r in super().get_responses(qctx):
            # copy reserved flags (violation of STD13)
            if qctx.query.flags & 0x40:
                r.response.flags |= 0x40
            # copy all EDNS flags (violation of STD75)
            r.response.use_edns(ednsflags=qctx.query.ednsflags)

            logging.info("DNS header flags: 0x%04x", r.response.flags)
            logging.info("EDNS header flags: 0x%04x", qctx.query.ednsflags)
            yield r


class AHandler(BreakFlags, StaticResponseHandler):
    matcher = Qname(APEX) & Qtype(dns.rdatatype.A)

    answer = [
        rrset.from_text(APEX, 86400, dns.rdataclass.IN, dns.rdatatype.A, "10.53.0.2")
    ]
    rcode = dns.rcode.NOERROR
    authoritative = True


class AAAAHandler(BreakFlags, StaticResponseHandler):
    matcher = Qname(APEX) & Qtype(dns.rdatatype.AAAA)

    answer = [
        rrset.from_text(
            APEX, 86400, dns.rdataclass.IN, dns.rdatatype.AAAA, "fd92:7065:b8e:ffff::2"
        )
    ]
    rcode = dns.rcode.NOERROR
    authoritative = True


class TXTHandler(BreakFlags, StaticResponseHandler):
    matcher = Qname(APEX) & Qtype(dns.rdatatype.TXT)

    answer = [
        rrset.from_text(
            APEX, 86400, dns.rdataclass.IN, dns.rdatatype.TXT, "Some Text Here"
        )
    ]
    rcode = dns.rcode.NOERROR
    authoritative = True


class NSHandler(BreakFlags, StaticResponseHandler):
    matcher = Qname(APEX) & Qtype(dns.rdatatype.NS)

    answer = [rrset.from_text(APEX, 86400, dns.rdataclass.IN, dns.rdatatype.NS, NS2)]
    rcode = dns.rcode.NOERROR
    authoritative = True
    additional = [
        rrset.from_text(NS2, 86400, dns.rdataclass.IN, dns.rdatatype.A, "10.53.0.2"),
        rrset.from_text(
            NS2, 86400, dns.rdataclass.IN, dns.rdatatype.AAAA, "fd92:7065:b8e:ffff::2"
        ),
    ]


class SOAHandler(BreakFlags, StaticResponseHandler):
    matcher = Qname(APEX) & Qtype(dns.rdatatype.SOA)

    answer = [
        rrset.from_text(
            APEX, 86400, dns.rdataclass.IN, dns.rdatatype.SOA, ". . 0 0 0 0 0"
        )
    ]
    rcode = dns.rcode.NOERROR
    authoritative = True


class NxdomainHandler(BreakFlags, StaticResponseHandler):
    matcher = Domain(APEX)

    rcode = dns.rcode.NXDOMAIN
    authoritative = True
    authority = [
        rrset.from_text(
            APEX, 86400, dns.rdataclass.IN, dns.rdatatype.SOA, ". . 0 0 0 0 0"
        )
    ]


def main() -> None:
    server = AsyncDnsServer(default_aa=False, default_rcode=dns.rcode.REFUSED)
    server.install_response_handlers(
        AHandler(),
        AAAAHandler(),
        NSHandler(),
        TXTHandler(),
        SOAHandler(),
        NxdomainHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
