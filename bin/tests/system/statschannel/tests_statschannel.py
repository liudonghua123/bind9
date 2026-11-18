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
import socket
import threading
import time

import pytest

from isctest.template import NS6, zones
from isctest.zone import Zone

import isctest.mark

pytestmark = [
    isctest.mark.with_json_c,
]


def bootstrap():
    zone_list = [Zone(f"zone{i}", NS6) for i in range(100)]
    for zone in zone_list:
        zone.configure()
    return {"zones": zones(zone_list)}


def hammer_statschannel(ip, port, errors):
    while True:
        try:
            s = socket.create_connection((ip, port), timeout=5)
            s.sendall(
                b"GET /json/v1/zones HTTP/1.1\r\n"
                b"Host: whatever\r\n"
                b"Connection: close\r\n\r\n"
            )
            s.settimeout(15)
            while s.recv(65536):
                pass
            s.close()
        except ConnectionError:
            # Multiple cases, named:
            # - refused connections (stats channel disabled on reload)
            # - reset connections (TCP socket closed on shutdown)
            break
        except OSError as exc:
            # Anything else (in particular a timeout) means named accepted
            # the connection and then neither answered nor closed it.
            errors.append(exc)
            break


@pytest.mark.parametrize(
    # Order matter: stop must run first, because "reconfig" scrap the zones.
    "cmd",
    ["stop", "reconfig"],
)
@pytest.mark.requires_zones_loaded("ns6")
def test_statschannel_reloadinflight(ns6, cmd, templates):
    port = os.environ["EXTRAPORT1"]
    errors = []
    threads = [
        threading.Thread(target=hammer_statschannel, args=(ns6.ip, port, errors))
        for _ in range(12)
    ]
    for t in threads:
        t.start()

    # Give a bit of time so all threads are hammering the server
    time.sleep(1)

    if cmd == "reconfig":
        # Disable stats channel and reconfig the server while sending queries.
        # The zones defined in bootstrap() will be removed, but it doesn't
        # matter, we won't use the server instance nor config after a successful
        # reconfiguration.
        templates.render("ns6/named.conf", {"statschannel": False})
        ns6.rndc("reconfig")
    else:
        # Unlike a bare "rndc stop", this waits until named has exited.
        ns6.stop()

    # At that point, server correctly handled in-flight stats-channel queries
    # after being reconfigured and stats-channel being disabled. If it hasn't
    # the crash would be detected during test teardown.
    for t in threads:
        t.join()

    assert not errors

    if cmd == "stop":
        # Restart the server for "reconfig" test.
        ns6.start(["--noclean", "--restart", "--port", os.environ["PORT"]])
