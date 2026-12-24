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

import os

from dns import rdatatype, zone

import pytest

import isctest

pytest.importorskip("dns", minversion="2.0.0")

pytestmark = pytest.mark.extra_artifacts(
    [
        "good1.db.raw",
        "zones/good.zonemd.db",
        "zones/bad.zonemd*.db",
        "named-compilezone",
        "test.*",
        "zones/bad-tsig.db",
        "zones/zone1_*.txt",
    ]
)

CHECKZONE = os.environ.get("CHECKZONE")


def test_checkzone_z_lower():
    # create a zone with an unsigned but otherwise valid ZONEMD
    try:
        z = zone.from_file("zones/good1.db", origin="example")
        zonemd = z.compute_digest(1, 1)
        w = z.writer()
        w.add("@", 600, zonemd)
        w.commit()
        z.to_file("zones/good.zonemd.db")
    except:  # pylint: disable=bare-except
        assert False, "unable to generate ZONEMD"

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "fail", "example", "zones/good.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "OK" in stream

    # use the first ZONEMD in different zone
    try:
        z = zone.from_file("zones/test1.db", origin="example")
        w = z.writer()
        w.add("@", 600, zonemd)
        w.commit()
        z.to_file("zones/bad.zonemd.db")
    except:  # pylint: disable=bare-except
        assert False, "unable to add bad ZONEMD"

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "fail", "example", "zones/bad.zonemd.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" in stream
    assert "not loaded due to errors" in stream

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "warn", "example", "zones/bad.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" in stream
    assert "OK" in stream

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "ignore", "example", "zones/bad.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" not in stream
    assert "OK" in stream

    # add a valid ZONEMD in addition to the bad one
    try:
        z = zone.from_file("zones/bad.zonemd.db", origin="example")
        zonemd2 = z.compute_digest(2, 1)
        w = z.writer()
        w.add("@", 600, zonemd2)
        w.commit()
        z.to_file("zones/bad.zonemd2.db")
    except:  # pylint: disable=bare-except
        assert False, "unable to add bad ZONEMD"

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "fail", "example", "zones/bad.zonemd2.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" not in stream
    assert "OK" in stream

    # a zone with two conflicting ZONEMDs
    try:
        z = zone.from_file("zones/bad.zonemd.db", origin="example")
        zonemd = z.compute_digest(1, 1)
        w = z.writer()
        w.add("@", 600, zonemd)
        w.commit()
        z.to_file("zones/bad.zonemd.db")
    except:  # pylint: disable=bare-except
        assert False, "unable to add second ZONEMD"

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "fail", "example", "zones/bad.zonemd.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" in stream
    assert "not loaded due to errors" in stream

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "warn", "example", "zones/bad.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" in stream
    assert "OK" in stream

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "ignore", "example", "zones/bad.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD does not match" not in stream
    assert "OK" in stream

    # check -z require
    output = isctest.run.cmd(
        [CHECKZONE, "-z", "require", "example", "zones/good1.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD required but not present" in stream

    output = isctest.run.cmd(
        [CHECKZONE, "-z", "require", "example", "zones/good.zonemd.db"],
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "OK" in stream

    # check -z dnssec
    output = isctest.run.cmd(
        [CHECKZONE, "-z", "dnssec", "example", "zones/good.zonemd.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD found but zone unsigned" in stream

    # check -z dnssec
    output = isctest.run.cmd(
        [CHECKZONE, "-z", "dnssec", "unsigned", "zones/warn-zonemd-sig-unsigned.db"],
        raise_on_exception=False,
        log_stdout=True,
    )
    stream = (output.out + output.err).replace("\n", "")
    assert "ZONEMD found but zone unsigned" in stream


def test_checkzone_z_upper():
    """
    Test that named-checkzone -Z correctly generates ZONEMD records
    comparing them to the dnspython implementation.

    This tests "named-checkzone -Z simple-sha384", "named-checkzone
    -Z simple-sha512", "named-checkzone -Z simple-sha384 -Z
    simple-sha512" which add these records to a zone with no existing
    ZONEMD records.

    This tests "named-checkzone -Z update" (3 scenarios) to update
    existing ZONEMD records.

    This tests "named-checkzone -Z none" which removes existing
    ZONEMD records.

    This tests changing the ZONEMD record from simple-sha384 to
    simple-sha512.

    This tests adding a second ZONEMD with a second digest type to
    zone with a ZONEMD of a different type.  The existing ZONEMD
    record is updated.
    """

    def gen_zonemd_records(file, origin):
        # generate simple-sha384 and simple-sha512 ZONEMD records
        try:
            z = zone.from_file(file, origin=origin)
            zonemd1 = z.compute_digest(1, 1)
            zonemd2 = z.compute_digest(2, 1)
        except:  # pylint: disable=bare-except
            assert False, "unable to generate ZONEMD"
        return zonemd1, zonemd2

    def strip_nid_and_l64_records(text):
        # remove NID and L64 records as dnsypython doesn't parse valid
        # records emitted by named-checkzone.  Missing leading zeros are
        # not handled correctly.
        lines = text.splitlines()
        lines = [line for line in lines if not "IN NID" in line]
        lines = [line for line in lines if not "IN L64" in line]
        return "\n".join(lines)

    # Compute the simple ZONEMD records for the given zone
    zonemd1, zonemd2 = gen_zonemd_records("zones/good1.db", "example")

    # Run named-checkzone -Z simple-sha384 on the given zone
    output = isctest.run.cmd(
        [CHECKZONE, "-q", "-D", "-Z", "simple-sha384", "example", "zones/good1.db"],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd[0] == zonemd1, "ZONEMD simple-sha384 record does not match"
    assert len(zonemd) == 1, "Incorrect number of ZONEMD records"

    # Run named-checkzone -Z simple-sha512 on the given zone
    output = isctest.run.cmd(
        [CHECKZONE, "-q", "-D", "-Z", "simple-sha512", "example", "zones/good1.db"],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd[0] == zonemd2, "ZONEMD simple-sha512 record does not match"
    assert len(zonemd) == 1, "Incorrect number of ZONEMD records"

    # Run named-checkzone -Z simple-sha384 -Z simple-sha512 on the given zone
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "simple-sha384",
            "-Z",
            "simple-sha512",
            "example",
            "zones/good1.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd1 in zonemd, "ZONEMD simple-sha384 record not found"
    assert zonemd2 in zonemd, "ZONEMD simple-sha512 record not found"
    assert len(zonemd) == 2, "Incorrect number of ZONEMD records"

    # Compute the simple ZONEMD records for the given zone
    zonemd1, zonemd2 = gen_zonemd_records("zones/bad-zonemd-sha384.db", "example")

    # Run named-checkzone -Z update on a zone with out-of-date
    # simple-sha384 ZONEMD # records.  This record should be updated.
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "update",
            "example",
            "zones/bad-zonemd-sha384.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd1 in zonemd, "ZONEMD simple-sha384 record not found"
    assert len(zonemd) == 1, "Incorrect number of ZONEMD records"

    # Compute the simple ZONEMD records for the given zone
    zonemd1, zonemd2 = gen_zonemd_records("zones/bad-zonemd-sha512.db", "example")

    # Run named-checkzone -Z update on a zone with out-of-date
    # simple-sha512 ZONEMD records.  This record should be updated.
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "update",
            "example",
            "zones/bad-zonemd-sha512.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd2 in zonemd, "ZONEMD simple-sha512 record not found"
    assert len(zonemd) == 1, "Incorrect number of ZONEMD records"

    # Compute the simple ZONEMD records for a given zone
    zonemd1, zonemd2 = gen_zonemd_records(
        "zones/bad-zonemd-sha384-sha512.db", "example"
    )

    # Run named-checkzone -Z update on a zone with out-of-date
    # simple-sha384 and simple-sha512 records.  These records should
    # be updated.
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "update",
            "example",
            "zones/bad-zonemd-sha384-sha512.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd1 in zonemd, "ZONEMD simple-sha384 record not found"
    assert zonemd2 in zonemd, "ZONEMD simple-sha512 record not found"
    assert len(zonemd) == 2, "Incorrect number of ZONEMD records"

    # Run "named-checkzone -Z none".  This should remove all the zonemd records
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "none",
            "example",
            "zones/bad-zonemd-sha384-sha512.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = None
    try:
        zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    except KeyError:
        pass
    assert zonemd is None, "ZONEMD records not removed"

    # Compute the simple ZONEMD records for the given zone
    zonemd1, zonemd2 = gen_zonemd_records("zones/bad-zonemd-sha384.db", "example")

    # Run named-checkzone -Z none -Z simple-sha512  on a zone with
    # out-of-date simple-sha384 ZONEMD records.  This existing
    # simple-sha384 ZONEMD record should be replaced with an
    # up-to-date simple-sha512 ZONEMD record.
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "none",
            "-Z",
            "simple-sha512",
            "example",
            "zones/bad-zonemd-sha384.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd2 in zonemd, "ZONEMD simple-sha512 record not found"
    assert len(zonemd) == 1, "Incorrect number of ZONEMD records"

    # Run named-checkzone -Z simple-sha512  on a zone with out-of-date
    # simple-sha384 ZONEMD records.  This existing simple-sha384
    # ZONEMD record should be updated and a simple-sha512 ZONEMD
    # record added.
    output = isctest.run.cmd(
        [
            CHECKZONE,
            "-q",
            "-D",
            "-Z",
            "simple-sha512",
            "example",
            "zones/bad-zonemd-sha384.db",
        ],
        log_stdout=True,
    )

    # Check the generated ZONEMD records match expectations
    z = zone.from_text(strip_nid_and_l64_records(output.out), origin="example")
    zonemd = z.find_rdataset("example.", rdatatype.ZONEMD)
    assert zonemd1 in zonemd, "ZONEMD simple-sha384 record not found"
    assert zonemd2 in zonemd, "ZONEMD simple-sha512 record not found"
    assert len(zonemd) == 2, "Incorrect number of ZONEMD records"

    # Make sure -Z none succeeds when there are no ZONEMD records
    output = isctest.run.cmd(
        [CHECKZONE, "-q", "-D", "-Z", "none", "example", "zones/good1.db"],
        log_stdout=True,
    )
