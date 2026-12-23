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

import dns.rdatatype
import pytest

from isctest.asyncserver.matchers import FirstN, Once, Qname, Qtype

pytestmark = pytest.mark.asyncserver_test


@pytest.mark.parametrize(
    "wrap",
    [
        lambda matcher: matcher & Qtype(dns.rdatatype.A),
        lambda matcher: matcher | Qtype(dns.rdatatype.A),
        lambda matcher: ~matcher,
        lambda matcher: FirstN(2, matcher),
        Once,
        lambda matcher: Once(~(matcher & Qtype(dns.rdatatype.A))),
    ],
    ids=["and", "or", "not", "first-n", "once", "nested"],
)
def test_wrapped_matcher_is_read_back(wrap):
    qname = Qname("unit.test.")
    assert wrap(qname).of(Qname) is qname
