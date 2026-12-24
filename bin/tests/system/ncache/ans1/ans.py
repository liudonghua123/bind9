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

import dns.flags
import dns.rcode
import dns.rdatatype

from isctest.asyncserver import ControllableAsyncDnsServer, Event
from isctest.asyncserver.commands import SetEventCommand
from isctest.asyncserver.handlers import HoldUntil, SingleResponseHandler
from isctest.asyncserver.matchers import Flags, Qname, Qtype

from ..ncache_ans import rrset


class HeldAddressHandler(SingleResponseHandler):
    """
    Answer a CD=1 A query for nodata.example with unsigned addresses, but
    only once the "nodata-cached._control." command has been received.  CD=0
    queries are not matched and get the zone's signed NODATA response.

    The RRset has as many records as the negative cache entry built from
    that NODATA response (SOA, NSEC and their RRSIGs), so that a cache
    comparing the two does not stop at the record count.
    """

    matcher = Qname("nodata.example.") & Qtype(dns.rdatatype.A) & Flags(dns.flags.CD)
    answer = [
        rrset(
            matcher.of(Qname).qname,
            dns.rdatatype.A,
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
        )
    ]


def main() -> None:
    server = ControllableAsyncDnsServer(
        default_aa=True, default_rcode=dns.rcode.NOERROR
    )
    nodata_cached = Event("nodata-cached")
    server.install_response_handlers(HoldUntil(HeldAddressHandler(), nodata_cached))
    server.install_control_command(SetEventCommand(nodata_cached))
    server.run()


if __name__ == "__main__":
    main()
