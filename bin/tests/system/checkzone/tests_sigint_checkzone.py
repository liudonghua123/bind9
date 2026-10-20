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
import select
import signal
import subprocess
import time

import pytest

import isctest.vars

pytestmark = pytest.mark.extra_artifacts(
    [
        # created by setup.sh
        "good1.db.raw",
        "named-compilezone",
        "zones/bad-tsig.db",
        # created by the tests below
        "sigint.conf",
        "sigint.db",
        "sigint.fifo",
        "sigint.raw",
    ]
)

# A tool that handles the interrupt gracefully cleans up and exits
# with status 1; a tool killed by the signal's default action reports
# -SIGINT instead, so the tests must not accept just any nonzero code.
GRACEFUL_EXIT = 1

# Upper bound on any wait; only reached when the interrupt handling
# is broken.
TIMEOUT = 10

# Enough zone data (~2 MB) to exceed any pipe capacity (64 kB by
# default on Linux, 1 MB at most): once a write of this much has been
# consumed, the tool is provably reading the stream, and once this
# much dump output has been written to an unread pipe, the dump is
# provably blocked.
PIPE_SYNC_RECORDS = 65536

ZONE_HEADER = (
    "$TTL 300\n"
    "@ IN SOA ns root 1 300 300 300 300\n"
    "@ IN NS ns\n"
    "ns IN A 10.53.0.1\n"
)


def record(i):
    return f"host{i} IN A 10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}\n"


def records(n):
    return "".join(record(i) for i in range(n))


@pytest.fixture(
    name="interrupt_signal",
    params=[signal.SIGINT, signal.SIGTERM],
    ids=["SIGINT", "SIGTERM"],
)
def fixture_interrupt_signal(request):
    return request.param


def interrupt_load(args, interrupt_signal):
    """
    Run a tool that reads a zone from stdin, interrupt it while
    the zone is provably still being loaded, and return its exit
    code.
    """
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as proc:
        # Feed an incomplete zone and keep the stream open, so the
        # load cannot finish before the interrupt, however fast the
        # machine.  Once the flush returns, more data than the pipe
        # can hold has been consumed: the tool is loading the zone,
        # and the loop manager's signal handlers are installed.
        try:
            proc.stdin.write(ZONE_HEADER.encode("ascii"))
            proc.stdin.write(records(PIPE_SYNC_RECORDS).encode("ascii"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            proc.wait()
            pytest.fail(f"{args[0]} exited while the zone was being fed")

        proc.send_signal(interrupt_signal)

        # The loader only checks for cancellation between records, so
        # keep the stream flowing instead of leaving it blocked on a
        # read.
        i = PIPE_SYNC_RECORDS
        deadline = time.monotonic() + TIMEOUT
        try:
            while proc.poll() is None and time.monotonic() < deadline:
                proc.stdin.write(record(i).encode("ascii"))
                proc.stdin.flush()
                i += 1
        except (BrokenPipeError, OSError):
            pass
        try:
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

        try:
            status = proc.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            pytest.fail(f"{args[0]} did not exit after SIGINT")
        return status


def open_fifo_writer(path, proc, tool):
    """
    Open the write end of 'path' without blocking forever if
    'proc' never opens the read end.
    """
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError:
            if proc.poll() is not None:
                pytest.fail(f"{tool} exited before opening the zone")
            time.sleep(0.05)
    else:
        pytest.fail(f"{tool} never opened the zone file")
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
    return fd


def test_checkzone_sigint_raw(interrupt_signal):
    """
    Interrupt named-checkzone while it is loading a raw-format zone
    from a FIFO; it must cancel the load, clean up and exit with
    status 1 even though the rest of the zone keeps arriving.
    """
    with open("sigint.db", "w", encoding="ascii") as f:
        f.write(ZONE_HEADER)
        f.write(records(PIPE_SYNC_RECORDS))
    subprocess.run(
        ["./named-compilezone", "-q", "-F", "raw", "-o", "sigint.raw"]
        + ["example", "sigint.db"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    with open("sigint.raw", "rb") as f:
        raw = f.read()

    if os.path.exists("sigint.fifo"):
        os.unlink("sigint.fifo")
    os.mkfifo("sigint.fifo")
    args = [isctest.vars.ALL["CHECKZONE"], "-q", "-f", "raw", "example"]
    with subprocess.Popen(
        args + ["sigint.fifo"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as proc:
        fd = open_fifo_writer("sigint.fifo", proc, "named-checkzone")
        # Keep back the tail of the zone so that the load cannot
        # finish before the interrupt; once the write of the rest
        # returns, more data than the pipe can hold has been consumed.
        split = len(raw) // 2
        try:
            os.write(fd, raw[:split])
        except OSError:
            proc.wait()
            pytest.fail("named-checkzone exited while the zone was being fed")

        proc.send_signal(interrupt_signal)

        # Keep the rest of the zone flowing, so that the load either
        # notices the cancellation between records or completes.
        deadline = time.monotonic() + TIMEOUT
        try:
            while (
                split < len(raw) and proc.poll() is None and time.monotonic() < deadline
            ):
                split += os.write(fd, raw[split : split + 4096])
        except OSError:
            pass
        os.close(fd)

        try:
            status = proc.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            pytest.fail("named-checkzone did not exit after SIGINT")
        assert status == GRACEFUL_EXIT


def test_checkzone_sigint(interrupt_signal):
    """
    Interrupt named-checkzone while it is loading a zone; it must
    cancel the load, clean up and exit with status 1.
    """
    args = [isctest.vars.ALL["CHECKZONE"], "-q", "example", "-"]
    assert interrupt_load(args, interrupt_signal) == GRACEFUL_EXIT


def test_checkzone_sigint_before_eof(interrupt_signal):
    """
    Interrupt named-checkzone while it is waiting for more of the
    zone, then end the stream.  The load can only complete once the
    tool has already started shutting down, so it must still exit
    with status 1 instead of checking the zone as if it had never
    been interrupted.
    """
    args = [isctest.vars.ALL["CHECKZONE"], "-q", "example", "-"]
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            proc.stdin.write(ZONE_HEADER.encode("ascii"))
            proc.stdin.write(records(PIPE_SYNC_RECORDS).encode("ascii"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            proc.wait()
            pytest.fail("named-checkzone exited while the zone was being fed")

        # Let the loader consume what the pipe still holds and block
        # waiting for more, then let the interrupt reach the event
        # loop while it is blocked, so that the end of the stream is
        # what completes the load.
        time.sleep(0.5)
        proc.send_signal(interrupt_signal)
        time.sleep(0.5)
        try:
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

        try:
            status = proc.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            pytest.fail("named-checkzone did not exit after SIGINT")
        assert status == GRACEFUL_EXIT


def test_checkconf_sigint(interrupt_signal):
    """
    Interrupt "named-checkconf -z" while it is loading a zone; it
    must cancel the load, clean up and exit with status 1.  The zone
    file "-" makes named-checkconf load the zone from stdin, driven
    the same way as in the named-checkzone test.
    """
    with open("sigint.conf", "w", encoding="utf-8") as f:
        f.write('zone "example" { type primary; file "-"; };\n')
    args = [isctest.vars.ALL["CHECKCONF"], "-z", "sigint.conf"]
    assert interrupt_load(args, interrupt_signal) == GRACEFUL_EXIT


@pytest.mark.parametrize("output_format", ["text", "raw"])
def test_compilezone_sigint(interrupt_signal, output_format):
    """
    Interrupt named-compilezone while it is dumping a zone; it
    must cancel the dump, clean up and exit with status 1.

    The zone (complete this time, so that the load can finish) is
    dumped to stdout, which is not read until after the interrupt:
    the dump blocks once the pipe is full, so it cannot finish early.
    The first bytes on stdout show that the dump phase has started.
    """
    with subprocess.Popen(
        ["./named-compilezone", "-q", "-F", output_format, "-o", "-", "example", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            proc.stdin.write(ZONE_HEADER.encode("ascii"))
            proc.stdin.write(records(PIPE_SYNC_RECORDS).encode("ascii"))
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            proc.wait()
            pytest.fail("named-compilezone exited while the zone was being fed")
        # Before Python 3.14, communicate() flushes a manually closed
        # stdin and dies with ValueError; drop the reference so that
        # it only drains stdout.
        proc.stdin = None

        ready, _, _ = select.select([proc.stdout], [], [], TIMEOUT)
        if not ready or not proc.stdout.read(1):
            proc.kill()
            proc.communicate()
            pytest.fail("the dump phase never started")

        proc.send_signal(interrupt_signal)

        # Drain stdout so that the dumper unblocks and notices the
        # cancellation.
        try:
            proc.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            pytest.fail("named-compilezone did not exit after SIGINT")
        assert proc.returncode == GRACEFUL_EXIT
