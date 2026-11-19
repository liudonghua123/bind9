# JSON schemas for the tools' `+json` output

JSON Schema draft 2020-12 descriptions of the JSON output of dig,
mdig, delv (`+json`) and dnstap-read (`-j`). System tests validate the
tools' JSON output against these files with `isctest.jsonout.check()`,
and `bin/tests/system/isctest/tests/tests_jsonout.py` checks the
examples below against the schemas.

| File | Covers |
| --- | --- |
| `common.schema.json` | shared objects: RFC 8427 message and RR, EDNS (draft-peltan-edns-presentation-format header members with an options list), transport, verification, events, error |
| `dig.schema.json` | one dig line: `MESSAGE` or `ERROR` |
| `mdig.schema.json` | dig's schema minus `queryMessage` |
| `delv.schema.json` | the single `RESULT` object |
| `dnstap-read.schema.json` | one frame line (fourteen types) or `ERROR` |

`examples/<tool>-*.jsonl` are valid outputs, one object per line as
the tools write them; `examples/dig-invalid.jsonl` is twenty
deliberately broken dig lines, every one of which the dig schema must
reject.

To check output by hand, from `bin/tests/system`:

```
python3 -c 'import sys, isctest.jsonout as j; j.check("dig", sys.stdin.read())' < out.jsonl
```
