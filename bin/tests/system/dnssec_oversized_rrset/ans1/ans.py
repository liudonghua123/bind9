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

import random
import struct

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import BytesResponseSend, DnsResponseSend
from isctest.asyncserver.context import DnsProtocol
from isctest.asyncserver.matchers import LeftmostLabelPrefix, Protocol, Qtype

TTL = 300

# The QNAME follows the 12-octet header; every record is owned by it.
QNAME_OFFSET = 12
QNAME_POINTER = struct.pack("!H", 0xC000 | QNAME_OFFSET)


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    *rdatas: str,
) -> dns.rrset.RRset:
    return dns.rrset.from_text_list(owner, TTL, dns.rdataclass.IN, rdtype, rdatas)


def large_txt(owner: dns.name.Name, count: int = 100) -> dns.rrset.RRset:
    """
    As many TXT records as "max-records-per-type" allows by default, filling
    a 64 KB message.
    """
    return rrset(
        owner,
        dns.rdatatype.TXT,
        *(f'"{n:03d}{"x" * 252}" "{"x" * 255}" "{"x" * 80}"' for n in range(count)),
    )


def pointer(offset: int) -> bytes:
    return struct.pack("!H", 0xC000 | offset)


def record(rdtype: dns.rdatatype.RdataType, rdata: bytes) -> bytes:
    fixed = struct.pack("!HHIH", rdtype, dns.rdataclass.IN, TTL, len(rdata))
    return QNAME_POINTER + fixed + rdata


def minfo_records(qname: dns.name.Name, count: int = 3400) -> list[bytes]:
    """
    As many MINFO records as fit in a 64 KB message, 19 octets each, which
    expand to about 500 octets of RDATA each once the names are decompressed.

    RMAILBOX is the same maximum-length name in every record, so comparing two
    records always walks all of it.  EMAILBOX is that name with a different
    first label.  The long name is spelled out once, in the first record; all
    the other names are pointers into it.  The records are in no sorted order.
    """
    qname_length = len(qname.to_wire())
    apex_length = qname_length - 1 - len(qname.labels[0])
    apex_offset = QNAME_OFFSET + 1 + len(qname.labels[0])
    # The first record's RDATA follows the question and the record's own
    # owner, type, class, TTL and RDLENGTH.
    long_name_offset = QNAME_OFFSET + qname_length + 4 + 12
    # Leave room for the three octets of EMAILBOX's own first label.
    long_name = b"\x01a" * ((254 - apex_length) // 2) + pointer(apex_offset)

    records = [record(dns.rdatatype.MINFO, long_name + pointer(long_name_offset))]
    for n in random.Random(0).sample(range(count - 1), count - 1):
        emailbox = bytes([2, 0x80 + n // 64, 0x80 + n % 64]) + pointer(
            long_name_offset + 2
        )
        records.append(
            record(dns.rdatatype.MINFO, pointer(long_name_offset) + emailbox)
        )
    return records


def bad_rrsigs(qctx: QueryContext, count: int = 2) -> list[bytes]:
    """
    RRSIGs made with the zone's key over another MINFO RRset: well-formed
    signatures that do not verify.
    """
    other_rrset = rrset(qctx.qname, dns.rdatatype.MINFO, r"\# 2 0000")
    rrsig = qctx.sign(other_rrset)[0]
    return [
        record(
            dns.rdatatype.RRSIG,
            rrsig.replace(expiration=rrsig.expiration + n).to_wire(),
        )
        for n in range(count)
    ]


def raw_response(qctx: QueryContext, records: list[bytes]) -> bytes:
    """
    The prepared response with the given records as its ANSWER section.

    dnspython does not compress the names in MINFO RDATA, so the message is
    put together by hand.
    """
    response = qctx.prepare_new_response(with_zone_data=False)
    response.use_edns(False)
    header_and_question = response.to_wire()
    counts = struct.pack("!HHH", len(records), 0, 1)
    opt = b"\x00" + struct.pack("!HHIH", dns.rdatatype.OPT, 1232, dns.flags.DO, 0)
    wire = (
        header_and_question[:6]
        + counts
        + header_and_question[12:]
        + b"".join(records)
        + opt
    )
    assert len(wire) < 65536, len(wire)
    return wire


class TruncatedOverUdpHandler(ResponseHandler):
    """
    Make the resolver fetch the large answers over TCP.
    """

    matcher = Protocol(DnsProtocol.UDP) & Qtype(dns.rdatatype.MINFO, dns.rdatatype.TXT)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.flags |= dns.flags.TC
        yield DnsResponseSend(qctx.response)


class BaselineSignedTxtHandler(ResponseHandler):
    """
    A large positive response: a correctly signed 64 KB TXT RRset of 100
    records.
    """

    matcher = (
        LeftmostLabelPrefix(b"baseline-")
        & Qtype(dns.rdatatype.TXT)
        & Protocol(DnsProtocol.TCP)
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        txt_rrset = large_txt(qctx.qname)
        qctx.response.answer.append(txt_rrset)
        qctx.response.answer.append(qctx.sign(txt_rrset))
        yield DnsResponseSend(qctx.response)


class ControlUnsignedMinfoHandler(ResponseHandler):
    """
    The attack's 64 KB MINFO RRset without any RRSIG: the validator rejects
    it without verifying anything.
    """

    matcher = (
        LeftmostLabelPrefix(b"unsigned-")
        & Qtype(dns.rdatatype.MINFO)
        & Protocol(DnsProtocol.TCP)
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[BytesResponseSend, None]:
        yield BytesResponseSend(raw_response(qctx, minfo_records(qctx.qname)))


class AttackBadlySignedMinfoHandler(ResponseHandler):
    """
    A 64 KB MINFO RRset, far over "max-records-per-type", with two RRSIGs
    that do not verify: the validator sorts the whole RRset for each attempt
    to verify one of them, before the cache gets to refuse it.
    """

    matcher = (
        LeftmostLabelPrefix(b"badsig-")
        & Qtype(dns.rdatatype.MINFO)
        & Protocol(DnsProtocol.TCP)
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[BytesResponseSend, None]:
        records = minfo_records(qctx.qname) + bad_rrsigs(qctx)
        yield BytesResponseSend(raw_response(qctx, records))


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        TruncatedOverUdpHandler(),
        BaselineSignedTxtHandler(),
        ControlUnsignedMinfoHandler(),
        AttackBadlySignedMinfoHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
