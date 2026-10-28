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

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer
from isctest.asyncserver.handlers import SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype
from isctest.template import NS5


def rrset(
    owner: dns.name.Name | str,
    rdtype: dns.rdatatype.RdataType,
    rdata: str,
    ttl: int = 300,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


class RrsigOnlyReferralHandler(SingleResponseHandler):
    """
    Send a response that is supposed to look like a referral, but only contains
    an RRSIG(NS) RRset.  An older revision of the DELEG code crashed when
    handling such a response, as the presence of the RRSIG(NS) RRset in the
    AUTHORITY section updated zone cut information in resolver code, but at the
    same time no NS or DELEG RRsets were to be found in the same response.
    """

    matcher = Qname("a.b.formerrreferral.") & Qtype(dns.rdatatype.A)
    authority = [
        rrset(
            matcher.of(Qname).qname,
            dns.rdatatype.RRSIG,
            "NS 8 2 3600 20991231000000 20261101000000 12345 "
            f"{matcher.of(Qname).qname.parent()} ABCD",
        )
    ]


class IdelegServfailHandler(SingleResponseHandler):
    """
    Fail the DELEGPARAM lookup that the slow-ns. and failed-delegparam.
    delegations include.
    """

    matcher = Qname("ideleg.slow-ns.aux.")
    rcode = dns.rcode.SERVFAIL


class DelayedNsAddressHandler(SingleResponseHandler):
    """
    Answer the address of the slow-ns. name server after a delay, so that the
    resolver has to wait for it.
    """

    matcher = Qname("ns.slow-ns.aux.")
    answer = [rrset(matcher.qname, dns.rdatatype.A, NS5.ip)]
    authoritative = True
    delay = 1.0


def main() -> None:
    server = AsyncDnsServer(default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        RrsigOnlyReferralHandler(),
        IdelegServfailHandler(),
        DelayedNsAddressHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
