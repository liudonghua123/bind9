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

import asyncio

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import (
    ControlCommand,
    ControllableAsyncDnsServer,
    QueryContext,
    ResponseHandler,
)
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import AxfrHandler, SingleResponseHandler
from isctest.asyncserver.matchers import Once, Qname, Qtype

ZONE = "policy."


def rrset(
    owner: str | dns.name.Name, rdtype: dns.rdatatype.RdataType, rdata: str
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, 60, dns.rdataclass.IN, rdtype, rdata)


def soa(serial: int) -> dns.rrset.RRset:
    return rrset(
        ZONE, dns.rdatatype.SOA, f"ns.{ZONE} hostmaster.{ZONE} {serial} 9 1 10 60"
    )


def cname(owner: str | dns.name.Name) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.CNAME, ".")


class InitialSoaHandler(SingleResponseHandler):
    matcher = Qname(ZONE) & Qtype(dns.rdatatype.SOA)
    answer = [soa(1)]


class InitialAxfrHandler(AxfrHandler):
    matcher = Once(Qname(ZONE) & Qtype(dns.rdatatype.AXFR))
    initial_soa = soa(1)
    zone_contents = [
        rrset(ZONE, dns.rdatatype.NS, f"ns.{ZONE}"),
        cname(f"blocked.example.{ZONE}"),
    ]
    final_soa = soa(1)


class UpdatedSoaHandler(SingleResponseHandler):
    matcher = Qname(ZONE) & Qtype(dns.rdatatype.SOA)
    answer = [soa(2)]


class HeldIxfrHandler(ResponseHandler):
    """
    Hold the second IXFR message until the release-ixfr command arrives.
    """

    matcher = Qname(ZONE) & Qtype(dns.rdatatype.IXFR)

    def __init__(self, release_ixfr: asyncio.Event) -> None:
        self._release_ixfr = release_ixfr

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.response.answer = [soa(2), soa(1), soa(2)]
        yield DnsResponseSend(qctx.response)
        await self._release_ixfr.wait()
        qctx.prepare_new_response()
        qctx.response.answer = [cname(f"new.example.{ZONE}"), soa(2)]
        yield DnsResponseSend(qctx.response)


class RefusedHandler(SingleResponseHandler):
    rcode = dns.rcode.REFUSED


class StartIxfrCommand(ControlCommand):
    control_subdomain = "start-ixfr"

    def handle(
        self, args: list[str], server: ControllableAsyncDnsServer, qctx: QueryContext
    ) -> str | None:
        server.prepend_response_handler(UpdatedSoaHandler())
        return "advertising serial 2"


class ReleaseIxfrCommand(ControlCommand):
    control_subdomain = "release-ixfr"

    def __init__(self, release_ixfr: asyncio.Event) -> None:
        self._release_ixfr = release_ixfr

    def handle(
        self, args: list[str], server: ControllableAsyncDnsServer, qctx: QueryContext
    ) -> str | None:
        self._release_ixfr.set()
        return "releasing the held IXFR"


def main() -> None:
    server = ControllableAsyncDnsServer(
        default_aa=True, default_rcode=dns.rcode.NOERROR
    )
    release_ixfr = asyncio.Event()
    server.install_response_handlers(
        InitialSoaHandler(),
        InitialAxfrHandler(),
        HeldIxfrHandler(release_ixfr),
    )
    server.install_response_handlers(RefusedHandler())
    server.install_control_command(StartIxfrCommand())
    server.install_control_command(ReleaseIxfrCommand(release_ixfr))
    server.run()


if __name__ == "__main__":
    main()
