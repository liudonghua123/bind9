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
Validation of the tools' JSON output (dig/mdig/delv +json, dnstap-read
-j) against the JSON schemas kept in doc/misc/json-schema.

    result = dig("@10.53.0.3 example +json")
    lines = isctest.jsonout.check("dig", result.out)
    assert lines[0]["responseMessage"]["RCODEname"] == "NOERROR"
"""

from pathlib import Path
from typing import Any

import functools
import json

from referencing import Registry, Resource

import jsonschema

from .vars.build import BUILD_VARS

SCHEMA_DIR = Path(BUILD_VARS["TOP_SRCDIR"]) / "doc" / "misc" / "json-schema"

# Tools with a schema (the schema file stems).
TOOLS = ("dig", "mdig", "delv", "dnstap-read")


@functools.cache
def _registry() -> Registry:
    """
    All schema files, registered under their file names so that the
    relative "$ref": "common.schema.json#/..." references resolve.
    """
    registry: Registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        registry = registry.with_resource(path.name, Resource.from_contents(schema))
    return registry


@functools.cache
def validator(tool: str) -> Any:
    """
    A validator for the given tool's schema.
    """
    if tool not in TOOLS:
        raise ValueError(f"no JSON schema for tool {tool!r}")
    schema = json.loads(
        (SCHEMA_DIR / f"{tool}.schema.json").read_text(encoding="utf-8")
    )
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, registry=_registry(), format_checker=cls.FORMAT_CHECKER)


def parse(text: str) -> list[Any]:
    """
    Parse JSON Lines output: one JSON text per non-empty line.
    """
    objects = []
    for lineno, line in enumerate(str(text).splitlines(), 1):
        if not line.strip():
            continue
        try:
            objects.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise AssertionError(f"line {lineno} is not JSON: {exc}: {line!r}") from exc
    return objects


def errors(tool: str, obj: Any) -> list[str]:
    """
    Schema violations of one output line, as human-readable strings;
    empty when the line is valid.
    """
    found = []
    for error in validator(tool).iter_errors(obj):
        best = jsonschema.exceptions.best_match([error])
        where = "/".join(str(p) for p in best.absolute_path) or "<root>"
        found.append(f"{where}: {best.message}")
    return found


def check(tool: str, text: str) -> list[Any]:
    """
    Parse the tool's JSON output and validate every line against its
    schema.  Returns the parsed objects; raises AssertionError listing
    every violation otherwise.
    """
    objects = parse(text)
    problems = []
    for lineno, obj in enumerate(objects, 1):
        for message in errors(tool, obj):
            problems.append(f"line {lineno}: {message}")
    assert (
        not problems
    ), f"{tool} JSON output violates {tool}.schema.json:\n" + "\n".join(problems)
    return objects
