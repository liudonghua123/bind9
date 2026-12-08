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

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import (
    ControllableAsyncDnsServer,
    QueryContext,
    ResponseAction,
    ResponseHandler,
)
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.commands import SwitchControlCommand
from isctest.asyncserver.dnssec import NonExistenceProver
from isctest.asyncserver.handlers import ResponseHandlerWrapper, SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype

VICTIM = "victim.tld.test."


def a(owner: str | dns.name.Name, address: str, ttl: int = 300) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, dns.rdatatype.A, address)


class ZeroTtlDsHandler(ResponseHandler):
    """
    The attack needs the zone's DNSKEY RRset cached as secure and its DS
    gone from the cache, so that the DS is asked for again.  A TTL of zero
    does not invalidate the DS's RRSIG.
    """

    matcher = Qname(VICTIM) & Qtype(dns.rdatatype.DS)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        for rrset in qctx.response.answer:
            rrset.ttl = 0
        yield DnsResponseSend(qctx.response)


class AttackAHandler(SingleResponseHandler):
    """
    An answer without signatures.  The resolver will query for the DS, to
    check if the DNSSEC status is insecure.
    """

    matcher = Qname(VICTIM) & Qtype(dns.rdatatype.A)
    answer = [a(VICTIM, "6.6.6.60")]


class AttackDsHandler(ResponseHandler):
    """
    Deny the DS with a replayed NSEC3 record of the delegated zone itself,
    the one for its apex.  A DS RRset belongs to the parent zone, so only
    the parent's NSEC3 records can prove that it does not exist, and this
    one must be ignored.  The delegated zone is signed with more NSEC3
    iterations than the validator accepts, which makes a vulnerable
    resolver take the answer as insecure instead of rejecting it.
    """

    matcher = Qname(VICTIM) & Qtype(dns.rdatatype.DS)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)

        assert qctx.soa
        qctx.response.authority.append(qctx.soa)
        if soa_rrsig := qctx.get_rrsig(qctx.soa):
            qctx.response.authority.append(soa_rrsig)

        # Retrieve the NSEC3 that matches the apex of the delegation.
        NonExistenceProver.for_query(
            zone=qctx.zones[qctx.qname],
            qname=qctx.qname,
            qclass=qctx.qclass,
            response=qctx.response,
        ).prove_nodata()

        yield DnsResponseSend(qctx.response)


class ProveEmptyNonTerminal(ResponseHandlerWrapper):
    """
    Add an NSEC record of the parent zone that shows the name as an empty
    non-terminal, which it is once the delegation is removed and only names
    below it are left in the parent zone.  The DS is then denied for real,
    but nothing says that the name is an insecure delegation, and the
    replayed NSEC3 record must not be taken for that either.
    """

    def _modify_response(
        self, qctx: QueryContext, response_action: ResponseAction
    ) -> None:
        assert isinstance(response_action, DnsResponseSend)
        assert qctx.zone
        assert qctx.zone.origin

        apex_nsec = qctx.zone.find_rrset(qctx.zone.origin, dns.rdatatype.NSEC)
        below = dns.name.from_text("below", origin=qctx.qname)
        ent_nsec = dns.rrset.from_rdata(
            apex_nsec.name, apex_nsec.ttl, apex_nsec[0].replace(next=below)
        )
        response_action.response.authority.append(ent_nsec)
        response_action.response.authority.append(qctx.sign(ent_nsec))


def main() -> None:
    server = ControllableAsyncDnsServer(
        default_rcode=dns.rcode.NOERROR, default_aa=True
    )
    switch_command = SwitchControlCommand(
        {
            "genuine": [ZeroTtlDsHandler()],
            "attack": [AttackAHandler(), AttackDsHandler()],
            "attack-after-removal": [
                AttackAHandler(),
                ProveEmptyNonTerminal(AttackDsHandler()),
            ],
        }
    )
    server.install_control_command(switch_command)
    server.run()


if __name__ == "__main__":
    main()
