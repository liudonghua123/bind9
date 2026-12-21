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

from re import compile as Re

import pytest

import isctest

pytestmark = pytest.mark.extra_artifacts(
    [
        "ns1/example.db",
    ]
)


@pytest.fixture(name="nslookup")
def nslookup_fixture(named_port):
    return isctest.run.EnvCmd("NSLOOKUP", f"-port={named_port}")


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_big_name(nslookup, ns1):
    """
    Check that domain names that are too big when applying a search
    list entry are handled cleanly
    """
    l = "012345678901234567890123456789012345678901234567890123456789012"
    t = "0123456789012345678901234567890123456789012345678901234567890"
    d = f"{l}.{l}.{l}.{t}"
    result = nslookup(
        f"-domain={d} -type=soa example {ns1.ip}",
    )

    assert not result.err
    assert "origin = ns1.example" in result.out


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_a_only(nslookup, ns1):
    """
    Check A only lookup
    """
    result = nslookup(f"a-only.example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep("Server:")
    assert result.out.grep("a-only.example.net")
    assert result.out.grep("1.2.3.4")


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_aaaa_only(nslookup, ns1):
    """
    Check AAAA only lookup
    """
    result = nslookup(f"aaaa-only.example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep("Server:")
    assert result.out.grep("aaaa-only.example.net")
    assert result.out.grep("2001::ffff")


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_dual(nslookup, ns1):
    """
    Check dual A + AAAA lookup
    """
    result = nslookup(f"dual.example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep("Server:")
    assert result.out.grep("dual.example.net")
    assert result.out.grep("1.2.3.4")
    assert result.out.grep("2001::ffff")


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_cname_a_only(nslookup, ns1):
    """
    Check CNAME to A only lookup
    """
    result = nslookup(f"cname-a-only.example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep("Server:")
    assert result.out.grep("canonical name")
    assert result.out.grep("1.2.3.4")
    assert any(
        "a-only.example.net" in l
        and "canonical name" not in l
        and not l.startswith(";;")
        for l in result.out.splitlines()
    )


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_cname_aaaa_only(nslookup, ns1):
    """
    Check CNAME to AAAA only lookup
    """
    result = nslookup(f"cname-aaaa-only.example.net {ns1.ip}")

    assert result.out.grep("Server:")
    assert result.out.grep("canonical name")
    assert result.out.grep("2001::ffff")
    assert any(
        "aaaa-only.example.net" in l
        and "canonical name" not in l
        and not l.startswith(";;")
        for l in result.out.splitlines()
    )


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_cname_dual(nslookup, ns1):
    """
    Check CNAME to dual A + AAAA lookup
    """
    result = nslookup(f"cname-dual.example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep("Server:")
    assert result.out.grep("canonical name")
    assert result.out.grep("1.2.3.4")
    assert result.out.grep("2001::ffff")
    assert (
        len(
            [
                l
                for l in result.out.splitlines()
                if "dual.example.net" in l
                and "canonical name" not in l
                and not l.startswith(";;")
            ]
        )
        == 2
    )


@pytest.mark.requires_zones_loaded("ns1")
def test_nslookup_any(nslookup, named_port, ns1):
    """
    Check ANY lookup
    """
    result = nslookup(f"-type=ANY example.net {ns1.ip}")

    assert not result.err
    assert result.out.grep(f"Address:\t{ns1.ip}#{named_port}")
    assert result.out.grep(
        Re("(origin = ns1.example.net|nameserver = ns1.example.net)")
    )


def test_nslookup_chaos_bigaddr(nslookup, ans2):
    """
    Check that a class-CH address lookup prints long addresses correctly.
    """
    result = nslookup(f"-class=CH example.com {ans2.ip}")
    ch_addr = f"{'a'*60}\\.{'b'*60}\\.{'c'*60}\\.{'d'*60}\\. 12345"
    assert result.out.grep(ch_addr)
