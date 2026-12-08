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

import time

import pytest

import isctest

PARENT = "tld.test."
VICTIM = f"victim.{PARENT}"
# DNS_NSEC3_MAXITERATIONS is 50 on 9.20 and newer, 150 on older branches.
ITERATIONS = 51

pytestmark = pytest.mark.extra_artifacts(
    [
        "ans*/dsset-*",
        "ans*/zones/*.db",
        "ans*/zones/*.db.signed",
    ]
)


def bootstrap():
    zone = isctest.zone.Zone(VICTIM, isctest.template.ANS1, signed=True)
    zone.configure(csk=True, sign_params=f"-3 - -H too-many -H {ITERATIONS}")

    parent = isctest.zone.Zone(PARENT, isctest.template.ANS1, signed=True)
    parent.delegations = [zone]
    parent.configure(csk=True)

    return {"trust_anchors": parent.trust_anchors()}


def switch_handlers(ans1, handlers):
    query = isctest.query.create(f"{handlers}.switch._control.", "TXT")
    isctest.check.noerror(isctest.query.tcp(query, ans1.ip))


@pytest.fixture(autouse=True)
def reset_resolver_and_server(ns2, ans1):
    ns2.rndc("flush")
    switch_handlers(ans1, "genuine")


def cache_dnskey_without_ds(ns2):
    # The zone is secure; the resolver now holds its DNSKEY RRset.
    response = isctest.query.tcp(isctest.query.create(VICTIM, "SOA"), ns2.ip)
    isctest.check.noerror(response)
    isctest.check.adflag(response)

    # The DS came with a TTL of zero: let it leave the cache.
    time.sleep(2)


def test_child_nsec3_does_not_deny_ds(ns2, ans1):
    """
    Reproducer for #6613: Validator accepts a zone's own NSEC3 as proof
    that its DS does not exist when the NSEC3 iteration limit is exceeded.

    When validating a No Data response to a DS query, the validator must
    ignore NSEC3 records of the delegated zone itself and of zones below
    it: only the parent zone can prove that a DS does not exist.  This
    holds even if the records have more iterations than the validator
    accepts.
    """
    cache_dnskey_without_ds(ns2)
    switch_handlers(ans1, "attack")

    # An unsigned answer from that zone must result in bogus.
    response = isctest.query.tcp(isctest.query.create(VICTIM, "A"), ns2.ip)
    isctest.check.servfail(response)


def test_child_nsec3_does_not_answer_ds_query(ns2, ans1):
    """
    Variant of the reproducer for #6613: a client queries the DS itself,
    and the zone's own NSEC3 must not be accepted as proof that the DS does
    not exist.
    """
    cache_dnskey_without_ds(ns2)
    switch_handlers(ans1, "attack")

    response = isctest.query.tcp(isctest.query.create(VICTIM, "DS"), ns2.ip)
    isctest.check.servfail(response)


def test_child_nsec3_does_not_make_removed_delegation_insecure(ns2, ans1):
    """
    Variant of the reproducer for #6613: once the delegation is removed
    from the parent zone, the parent zone itself proves that the name has
    no DS, and the name is not a delegation anymore.  The NSEC3 of the
    former zone, replayed next to that proof, must not make the validator
    treat the name as an insecure delegation.
    """
    cache_dnskey_without_ds(ns2)
    switch_handlers(ans1, "attack-after-removal")

    # The name belongs to the signed parent zone now.
    response = isctest.query.tcp(isctest.query.create(VICTIM, "A"), ns2.ip)
    isctest.check.servfail(response)
