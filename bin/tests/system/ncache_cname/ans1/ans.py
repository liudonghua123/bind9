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


def cname(owner: dns.name.Name, target: str) -> dns.rrset.RRset:
    return dns.rrset.from_text(
        owner, 300, dns.rdataclass.IN, dns.rdatatype.CNAME, target
    )


class InsecureCnameHandler(SingleResponseHandler):
    """
    Answer an A query for www.insecure.example with a CNAME that the
    unsigned zone does not hold, as some load balancers do.  Queries of any
    other type for that name are not matched and get the zone's response;
    for CNAME that is NODATA.
    """

    matcher = Qname("www.insecure.example.") & Qtype(dns.rdatatype.A)
    answer = [cname(matcher.of(Qname).qname, "target.insecure.example.")]


class SecureCnameHandler(SingleResponseHandler):
    """
    Answer an A query for nocname.example with an unsigned CNAME that the
    signed zone does not hold.  Queries of any other type for that name are
    not matched and get the zone's response; for CNAME that is a signed
    NODATA.
    """

    matcher = Qname("nocname.example.") & Qtype(dns.rdatatype.A)
    answer = [cname(matcher.of(Qname).qname, "target.example.")]


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        InsecureCnameHandler(),
        SecureCnameHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
