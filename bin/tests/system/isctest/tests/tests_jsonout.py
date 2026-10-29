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
isctest.jsonout self-test: the schemas in doc/misc/json-schema accept
the documented examples and reject the deliberately broken lines.
"""

from pathlib import Path

import pytest

import isctest.jsonout

EXAMPLES = isctest.jsonout.SCHEMA_DIR / "examples"
INVALID = EXAMPLES / "dig-invalid.jsonl"


def tool_of(path: Path) -> str:
    """
    The tool an example file belongs to, from its name prefix
    ("dnstap-read-frames.jsonl" -> "dnstap-read").
    """
    for tool in sorted(isctest.jsonout.TOOLS, key=len, reverse=True):
        if path.name.startswith(f"{tool}-"):
            return tool
    raise ValueError(f"example {path.name} has no tool prefix")


def valid_examples() -> list[Path]:
    return [p for p in sorted(EXAMPLES.glob("*.jsonl")) if p != INVALID]


@pytest.mark.parametrize("tool", sorted(isctest.jsonout.TOOLS))
def test_schema_is_well_formed(tool):
    isctest.jsonout.validator(tool)


@pytest.mark.parametrize("path", valid_examples(), ids=lambda p: p.stem)
def test_example_validates(path):
    objects = isctest.jsonout.check(tool_of(path), path.read_text(encoding="utf-8"))
    assert objects


def test_invalid_lines_are_rejected():
    for lineno, obj in enumerate(
        isctest.jsonout.parse(INVALID.read_text(encoding="utf-8")), 1
    ):
        assert isctest.jsonout.errors("dig", obj), f"line {lineno} was accepted"


def test_mdig_has_no_query_message():
    worked = EXAMPLES / "dig-worked.jsonl"
    objects = isctest.jsonout.parse(worked.read_text(encoding="utf-8"))
    assert len(objects) == 1
    obj = objects[0]
    assert "queryMessage" in obj
    assert not isctest.jsonout.errors("dig", obj)
    assert isctest.jsonout.errors("mdig", obj)
