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
An UPDATE client that may change CDS at the apex of a dnssec-policy zone
deletes thousands of CDS records the zone does not have in one message.
Clients of another zone must still be answered while named processes it.
"""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from re import compile as Re

import time

import dns.rcode
import dns.tsigkeyring
import dns.update
import pytest

import isctest

pytestmark = pytest.mark.extra_artifacts(
    [
        "ns1/K*",
        "ns1/*.jbk",
        "ns1/*.jnl",
        "ns1/*.signed",
    ]
)

ZONE = "example."
PARTNER = dns.tsigkeyring.from_text(
    {"partner": "cGFydG5lciBtYXkgY2hhbmdlIENEUyBhdCB0aGUgYXBleC4="}
)

# The key directory of ns1 is its working directory.  It stands for that of
# a server with OTHER_ZONES more signed zones, three files per key.
OTHER_ZONES = 1000

# As many deletions as fit in one message: 17 octets each.
DELETIONS = 3400

# How long a client of the other zone may wait, in seconds.
PATIENCE = 1


def bootstrap():
    for zone in range(OTHER_ZONES):
        for suffix in ("key", "private", "state"):
            Path(f"ns1/Kcustomer{zone}.+013+{10000 + zone}.{suffix}").touch()
    return {}


def delete_absent(rdatas):
    update = dns.update.UpdateMessage(ZONE, keyring=PARTNER, keyalgorithm="hmac-sha256")
    for rdata in rdatas:
        update.delete(ZONE, *rdata.split(maxsplit=1))
    return update


def victim_wait(ns1):
    """
    The time a client of the other zone waits for its answer.
    """
    query = isctest.query.create("victim.", "SOA")
    start = time.monotonic()
    response = isctest.query.udp(query, ns1.ip, timeout=60, attempts=1)
    isctest.check.noerror(response)
    return time.monotonic() - start


def victim_wait_during(ns1, update, started):
    """
    The same while ns1 processes the update; also how long the update took.
    """

    def send():
        start = time.monotonic()
        response = isctest.query.tcp(
            update, ns1.ip, timeout=60, attempts=1, log_query=False
        )
        assert response.rcode() == dns.rcode.NOERROR
        return time.monotonic() - start

    with ThreadPoolExecutor() as executor:
        with ns1.watch_log_from_here() as watcher:
            sent = executor.submit(send)
            watcher.wait_for_line(started)
        waited = victim_wait(ns1)
        return waited, sent.result()


def test_update_keydir(ns1):
    with ns1.watch_log_from_start() as watcher:
        watcher.wait_for_line(Re(r"zone example/IN( \(signed\))?: next key event"))

    idle = victim_wait(ns1)

    # The control differs in the record type only.
    control, control_update = victim_wait_during(
        ns1,
        delete_absent(f"CSYNC {serial} 0" for serial in range(DELETIONS)),
        "deleting an RR at example CSYNC",
    )
    attack, attack_update = victim_wait_during(
        ns1,
        delete_absent(f"CDS {tag} 0 0 00" for tag in range(1, DELETIONS + 1)),
        "deleting an RR at example CDS",
    )

    isctest.log.info(
        f"a client of the other zone waited {idle * 1000:.1f} ms idle, "
        f"{control * 1000:.1f} ms during the CSYNC update "
        f"({control_update * 1000:.1f} ms), "
        f"{attack * 1000:.1f} ms during the CDS update "
        f"({attack_update * 1000:.1f} ms)"
    )
    assert attack < PATIENCE
