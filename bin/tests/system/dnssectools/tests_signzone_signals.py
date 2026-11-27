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

import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess
import time

import pytest

import isctest.vars

pytestmark = pytest.mark.extra_artifacts(
    [
        "kasp.conf",
        "conf/keystore-keydirectory.conf",
        "Ksignal.example.*",
        "dsset-signal.example.",
        "signal.*",
        "tmp-*",
    ]
)

TIMEOUT = 30
ORIGIN = "signal.example"
HEADER = "$TTL 300\n@ IN SOA ns root 1 300 300 300 300\n@ IN NS ns\nns IN A 192.0.2.1\n"


def zone_text(count):
    return HEADER + "".join(f"host{i} IN A 192.0.2.1\n" for i in range(count))


def signer_args(output, *options):
    return [
        isctest.vars.ALL["SIGNER"],
        "-q",
        "-S",
        "-n",
        "2",
        "-o",
        ORIGIN,
        "-f",
        output,
        *options,
        "signal.db",
    ]


@pytest.fixture(scope="module", autouse=True)
def signing_keys():
    for flags in ([], ["-f", "KSK"]):
        subprocess.run(
            [isctest.vars.ALL["KEYGEN"], "-q", "-a", "ECDSAP256SHA256"]
            + flags
            + [ORIGIN],
            check=True,
            stdout=subprocess.DEVNULL,
        )


@pytest.fixture(
    name="interrupt_signal",
    params=[signal.SIGINT, signal.SIGTERM],
    ids=["SIGINT", "SIGTERM"],
)
def fixture_interrupt_signal(request):
    return request.param


def finish(proc):
    try:
        proc.communicate(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        pytest.fail("signzone did not exit after cancellation")


def test_cancel_load(interrupt_signal):
    """
    Feed enough data to prove the synchronous loader is running.
    """
    fifo = Path("signal.db")
    fifo.unlink(missing_ok=True)
    os.mkfifo(fifo)
    try:
        with subprocess.Popen(
            signer_args("signal.signed"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc:
            deadline = time.monotonic() + TIMEOUT
            while True:
                try:
                    fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                    break
                except OSError:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        proc.kill()
                        pytest.fail("signzone did not open its input")
                    time.sleep(0.01)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
            with os.fdopen(fd, "wb") as writer:
                writer.write(zone_text(65536).encode("ascii"))
                writer.flush()
                proc.send_signal(interrupt_signal)
                # EOF wakes the blocking read; cancellation must beat success.
            proc.wait(timeout=TIMEOUT)
            assert proc.returncode == 1
    finally:
        fifo.unlink(missing_ok=True)


@pytest.mark.parametrize("output_format", ["text", "raw"])
def test_cancel_dump(interrupt_signal, output_format):
    """
    An unread stdout pipe holds the main thread inside its dump.
    """
    Path("signal.db").write_text(zone_text(8192), encoding="ascii")
    with subprocess.Popen(
        signer_args("-", "-O", output_format),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        ready, _, _ = select.select([proc.stdout], [], [], TIMEOUT)
        if not ready or not proc.stdout.read(1):
            proc.kill()
            finish(proc)
            pytest.fail("signzone did not reach the dump phase")
        proc.send_signal(interrupt_signal)
        time.sleep(0.1)
        # Drain the pipe to unblock the write so main can check cancellation.
        finish(proc)
        assert proc.returncode == 1


def test_cancel_removes_tempfile(interrupt_signal):
    """
    Cancel worker signing with a temporary file open; preserve old output.
    """
    Path("signal.db").write_text(zone_text(8192), encoding="ascii")
    output = Path("signal.signed")
    output.write_bytes(b"previous signed zone\n")
    before = set(Path.cwd().glob("tmp-*"))
    with subprocess.Popen(
        signer_args(str(output), "-v", "1"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    ) as proc:
        # Signing a non-apex name proves the workers have started. Keeping
        # stderr unread afterwards blocks them before the zone can finish.
        deadline = time.monotonic() + TIMEOUT
        seen = b""
        while b"host" not in seen:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([proc.stderr], [], [], remaining)[0]:
                proc.kill()
                finish(proc)
                pytest.fail("worker signing did not start")
            data = os.read(proc.stderr.fileno(), 4096)
            if not data:
                pytest.fail("signzone exited before worker signing")
            seen += data
        created = set(Path.cwd().glob("tmp-*")) - before
        assert created, "signzone did not create its temporary output"
        proc.send_signal(interrupt_signal)
        finish(proc)
        assert proc.returncode == 1
    assert output.read_bytes() == b"previous signed zone\n"
    assert not any(path.exists() for path in created)


@pytest.mark.parametrize("options", [[], ["-3", "-"], ["-D"]])
def test_normal_completion(options):
    """
    Stopping the signing loops must still permit the final dump.
    """
    Path("signal.db").write_text(zone_text(8), encoding="ascii")
    subprocess.run(
        signer_args("signal.signed", *options),
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=TIMEOUT,
    )
    assert b"RRSIG" in Path("signal.signed").read_bytes()
    if "-D" not in options:
        subprocess.run(
            [isctest.vars.ALL["VERIFY"], "-o", ORIGIN, "signal.signed"],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
