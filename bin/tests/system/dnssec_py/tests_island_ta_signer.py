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

"""
Island-of-security trust anchor must not be bypassed by a forged RRSIG signer.

Topology:

    .                           signed, root trust anchor
    secure.                     signed, DS in root
    insecure.secure.            insecure delegation (no DS); secure.
                                serves the authenticated no-DS proof,
                                so insecure.secure. is provably insecure
                                under the root chain
    ta-island.insecure.secure.  signed island of security, reached only
                                via its own configured trust anchor
                                (no DS in the parent)

A forged NXDOMAIN for a name under the island carries an in-bailiwick
NSEC/SOA proof whose RRSIG SignerName points at the insecure parent
(insecure.secure.) with bogus signature bytes.  A validator that
re-anchored the proof on the unverified signer would walk up to the
root, hit the genuine no-DS proof at insecure.secure., and downgrade
the answer to Insecure -- serving the forged NXDOMAIN with AD=0
instead of SERVFAIL.

BIND anchors every insecurity proof at the deepest enclosing trust
anchor of the queried name (the island), never at the RRSIG signer,
and so cannot prove insecurity below the island apex.  The forged
NXDOMAIN must therefore be SERVFAIL.  This reproduces the
Unbound/Knot/PowerDNS island-TA downgrade report and asserts BIND is
not affected.

"""

from pathlib import Path

import dns.name
import dns.rdataset
import dns.rdatatype
import dns.zone

from dnssec_py.common import DNSSEC_PY_MARK
from isctest.template import NS2, NS3, zones
from isctest.zone import Zone, configure_root

import isctest

pytestmark = DNSSEC_PY_MARK

SECURE = "secure"
INSECURE = f"insecure.{SECURE}"
ISLAND = f"ta-island.{INSECURE}"
FORGED_COVERS = (dns.rdatatype.SOA, dns.rdatatype.NSEC)


def forge_negative_proof_signers(signed_path: Path) -> None:
    """
    Rewrite the SignerName of every SOA/NSEC RRSIG in the island zone to the
    provably-insecure parent (insecure.secure.), leaving the signature bytes intact
    so they are bogus relative to any key.  DNSKEY and address RRSIGs keep the
    genuine island signer, so the island trust anchor stays operative and
    positive answers still validate -- exactly the asymmetry the report
    exploits between positive answers and the NXDOMAIN proof.
    """
    zone = dns.zone.from_file(str(signed_path), origin=f"{ISLAND}.")
    for _name, node in zone.nodes.items():
        for rdataset in list(node.rdatasets):
            if rdataset.rdtype != dns.rdatatype.RRSIG:
                continue
            if rdataset.covers not in FORGED_COVERS:
                continue
            forged = dns.rdataset.Rdataset(
                rdataset.rdclass, dns.rdatatype.RRSIG, rdataset.covers
            )
            forged.update_ttl(rdataset.ttl)
            signer = dns.name.from_text(f"{INSECURE}")
            for rrsig in rdataset:
                forged.add(rrsig.replace(signer=signer))
            node.rdatasets.remove(rdataset)
            node.rdatasets.append(forged)
    zone.to_file(str(signed_path))


def bootstrap():
    # Island of security: a signed zone whose parent is provably insecure.
    island = Zone(f"{ISLAND}", NS2, signed=True)
    island.configure()
    forge_negative_proof_signers(island.path_signed)

    # Unsigned parent that delegates the island.  Because it is unsigned, no DS
    # is published for the island; the island is reached only via its own
    # configured trust anchor.
    insecure = Zone(f"{INSECURE}", NS3, signed=False)
    insecure.delegations = [island]
    insecure.configure()

    # Signed grandparent providing the authenticated no-DS proof that makes
    # insecure.secure. provably insecure under the root chain.
    secure = Zone(f"{SECURE}", NS2, signed=True)
    secure.delegations = [insecure]
    secure.configure()

    root = configure_root([secure])

    return {
        "trust_anchors": root.trust_anchors() + island.trust_anchors(),
        "zones": zones([root, secure, insecure, island]),
    }


def test_secure_grandparent(ns9):
    # Precondition: the root -> secure. chain is secure (root trust anchor live).
    msg = isctest.query.create(f"a.{SECURE}", "A")
    res = isctest.query.tcp(msg, ns9.ip)
    isctest.check.noerror(res)
    isctest.check.adflag(res)


def test_parent_provably_insecure(ns9):
    # Precondition: insecure.secure. is provably insecure (no DS, signed no-DS proof).
    msg = isctest.query.create(f"a.{INSECURE}", "A")
    res = isctest.query.tcp(msg, ns9.ip)
    isctest.check.noerror(res)
    isctest.check.noadflag(res)


def test_island_trust_anchor_operative(ns9):
    # Gate: the island trust anchor validates positive answers under the island
    # (AD=1).  Without this, a SERVFAIL below would be meaningless.
    msg = isctest.query.create(f"a.{ISLAND}.", "A")
    res = isctest.query.tcp(msg, ns9.ip)
    isctest.check.noerror(res)
    isctest.check.adflag(res)


def test_forged_nxdomain_is_servfail(ns9):
    # The attack: a forged NXDOMAIN under the island whose NSEC/SOA RRSIGs are
    # signed by the insecure parent must not be downgraded to an insecure
    # (AD=0) NXDOMAIN.  BIND anchors the proof at the island trust anchor and
    # cannot prove insecurity below it, so the answer is SERVFAIL.
    qname = f"www.{ISLAND}"
    msg = isctest.query.create(f"{qname}.", "A")
    with ns9.watch_log_from_here() as watcher:
        res = isctest.query.tcp(msg, ns9.ip)
        isctest.check.servfail(res)
        # The SERVFAIL must come from the validator rejecting the forged proof
        # for the queried name, not from an unrelated resolution failure.
        watcher.wait_for_line(f"query failed (broken trust chain) for {qname}/IN/A")
