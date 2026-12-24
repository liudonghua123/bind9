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

import dns.rcode

from isctest.asyncserver import ControllableAsyncDnsServer, Event
from isctest.asyncserver.commands import SetEventCommand
from isctest.asyncserver.handlers import (
    HoldUntil,
    SetEventOnQuery,
    SingleResponseHandler,
)
from isctest.asyncserver.matchers import Qname


class FirstHandler(SingleResponseHandler):
    matcher = Qname("first.test.")


class SecondHandler(SingleResponseHandler):
    matcher = Qname("second.test.")


class EarlyHandler(SingleResponseHandler):
    matcher = Qname("early.test.")


class LateHandler(SingleResponseHandler):
    matcher = Qname("late.test.")


def main() -> None:
    server = ControllableAsyncDnsServer(default_rcode=dns.rcode.NOERROR)
    first_released = Event("first-released")
    second_released = Event("second-released")
    late_pending = Event("late-pending")
    early_received = Event("early-received")
    server.install_response_handlers(
        HoldUntil(FirstHandler(), first_released),
        HoldUntil(SecondHandler(), second_released),
        HoldUntil(EarlyHandler(), late_pending),
        SetEventOnQuery(HoldUntil(LateHandler(), early_received), late_pending),
    )
    server.install_control_commands(
        SetEventCommand(first_released),
        SetEventCommand(second_released),
        SetEventCommand(early_received),
    )
    server.run()


if __name__ == "__main__":
    main()
