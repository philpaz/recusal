"""Build a corpus of hooks.json texts and record whether Codex's own reader accepts each.

The reader is this folder's Rust program: Codex's HooksFile, HookEventsToml, MatcherGroup,
HookHandlerConfig and HookFailurePolicy types at rust-v0.174.0, built with the serde and
serde_json versions in Codex's Cargo.lock and the serde_json features the codex CLI's
dependency graph turns on (arbitrary_precision, raw_value). Writes the fixture
tests/test_codex_hooks_file_oracle.py reads. From this folder:

    cargo build --release
    python gen_corpus.py target/release/codex_serde_oracle ../../tests/fixtures/codex_hooks_file_oracle.json

(``codex_serde_oracle.exe`` on Windows.) The output is the same on every run.
"""

import itertools
import json
import subprocess
import sys

EXE = sys.argv[1]
OUT = sys.argv[2]

EVENTS = ["PreToolUse", "Stop", "SessionStart", "NotAnEvent"]
GOOD_COMMAND = {"type": "command", "command": "python gate.py"}
GOOD_MCP = {"type": "mcp_tool", "server": "s", "tool": "t"}

texts = []


def add(obj):
    texts.append(json.dumps(obj, ensure_ascii=False))


def raw(text):
    texts.append(text)


VALUES = [
    None,
    True,
    False,
    0,
    1,
    -1,
    60,
    2**63 - 1,
    2**63,
    2**64 - 1,
    2**64,
    -(2**63),
    -(2**63) - 1,
    1.5,
    -0.0,
    "",
    "x",
    [],
    {},
    ["x"],
    {"a": 1},
]

# --- the top level -------------------------------------------------------------------------
for top in [{}, {"hooks": {}}, {"description": "d"}, {"description": "d", "hooks": {}}]:
    add(top)
for value in VALUES:
    add({"description": value})
    add({"hooks": value})
    add({"other": value})
add([])
add("x")
add(1)
add(None)

# --- events and groups ---------------------------------------------------------------------
for event in EVENTS:
    for value in VALUES:
        add({"hooks": {event: value}})
        add({"hooks": {event: [value]}})
        add({"hooks": {event: [{"matcher": value}]}})
        add({"hooks": {event: [{"hooks": value}]}})
        add({"hooks": {event: [{"hooks": [value]}]}})
        add({"hooks": {event: [{"hooks": [GOOD_COMMAND], "extra": value}]}})

# --- handler fields, one at a time ---------------------------------------------------------
COMMAND_FIELDS = [
    "command",
    "commandWindows",
    "command_windows",
    "timeout",
    "async",
    "statusMessage",
    "onFailure",
    "additionalContextLimit",
    "unknown",
]
MCP_FIELDS = [
    "server",
    "tool",
    "input",
    "timeout",
    "statusMessage",
    "onFailure",
    "additionalContextLimit",
    "unknown",
]
for field, value in itertools.product(COMMAND_FIELDS, VALUES + ["block", "continue", "Block"]):
    add({"hooks": {"PreToolUse": [{"hooks": [{**GOOD_COMMAND, field: value}]}]}})
for field, value in itertools.product(MCP_FIELDS, VALUES + ["block"]):
    add({"hooks": {"Stop": [{"hooks": [{**GOOD_MCP, field: value}]}]}})
for value in VALUES:
    add({"hooks": {"Stop": [{"hooks": [{**GOOD_MCP, "input": {"k": value}}]}]}})
    add({"hooks": {"Stop": [{"hooks": [{**GOOD_MCP, "input": {"k": [value]}}]}]}})
    add({"hooks": {"Stop": [{"hooks": [{**GOOD_MCP, "input": {"k": {"j": value}}}]}]}})
for kind in ["command", "mcp_tool", "prompt", "agent", "Command", "", None, 1]:
    add({"hooks": {"Stop": [{"hooks": [{"type": kind}]}]}})
    add({"hooks": {"Stop": [{"hooks": [{"type": kind, "command": "x"}]}]}})
    add({"hooks": {"Stop": [{"hooks": [{"type": kind, "server": "s", "tool": "t"}]}]}})
add({"hooks": {"Stop": [{"hooks": [{"command": "x"}]}]}})
add(
    {
        "hooks": {
            "Stop": [{"hooks": [{**GOOD_COMMAND, "commandWindows": "a", "command_windows": "b"}]}]
        }
    }
)
for kind in ["prompt", "agent"]:
    add({"hooks": {"Stop": [{"hooks": [{"type": kind, "prompt": "p", "x": [1, 2]}]}]}})

# --- text forms Python's json reads differently -------------------------------------------
EVENT_TEXT = '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"%s}]}]}}'
for extra in [
    ',"x":NaN',
    ',"x":Infinity',
    ',"x":-Infinity',
    ',"x":1e400',
    ',"x":-1e400',
    ',"x":1e-400',
    ',"timeout":60.0',
    ',"timeout":6e1',
    ',"timeout":-0',
    ',"x":"\\ud800"',
    ',"x":"\\udc00"',
    ',"x":"\\ud83d\\ude00"',
    ',"command":"y"',
    ',"type":"command"',
    ',"timeout":1,"timeout":2',
    ',"unknown":1,"unknown":2',
]:
    raw(EVENT_TEXT % extra)
for extra in [',"x":NaN', ',"x":"\\ud800"', ',"x":1e400', ',"type":"prompt"']:
    raw('{"hooks":{"Stop":[{"hooks":[{"type":"prompt"%s}]}]}}' % extra)
for extra in ['"\\ud800"', "NaN", "1e400", "[" * 130 + "]" * 130, "[" * 100 + "]" * 100]:
    raw('{"hooks":{"NotAnEvent":%s}}' % extra)
    raw('{"hooks":{"Stop":[{"matcher":"*","extra":%s,"hooks":[]}]}}' % extra)
    raw('{"description":%s}' % extra)
for depth in (100, 125, 126, 127, 128, 130):
    raw(
        '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x","x":%s}]}]}}'
        % ("[" * depth + "]" * depth)
    )
raw('{"hooks":{},"hooks":{}}')
raw('{"description":"a","description":"b"}')
raw('{"hooks":{"Stop":[],"Stop":[]}}')
raw('{"hooks":{"NotAnEvent":1,"NotAnEvent":2}}')
raw('{"hooks":{"Stop":[{"matcher":"a","matcher":"b"}]}}')
raw('{"hooks":{"Stop":[{"hooks":[],"hooks":[]}]}}')
raw(
    '{"hooks":{"Stop":[{"hooks":[{"type":"mcp_tool","server":"s","tool":"t","input":{"a":1,"a":2}}]}]}}'
)
raw(
    '{"hooks":{"Stop":[{"hooks":[{"type":"mcp_tool","server":"s","tool":"t","input":{"a":null,"a":2}}]}]}}'
)
raw("")
raw("   ")
raw("{}\n")
raw("{} {}")
raw("﻿{}")
raw('{"hooks":{}} // comment')
raw("{'hooks':{}}")
raw('{"hooks":{},}')

# --- a handler as a sequence: its tag, then its variant's fields in declared order ---------
SEQUENCE_FIELDS = {
    "command": [
        ["echo"],
        [None, "w"],
        [None, 5, -1, 1.5],
        [True, False, None, 0],
        [None, "m", 1],
        [None, "block", "x"],
        [None, 3, -1],
    ],
    "mcp_tool": [
        ["s", 5],
        ["t", None],
        [{}, {"a": 1}, None, 5, 2**64, 1.5, [1]],
        [None, 5],
        [None, "m"],
        [None, "continue"],
        [None, 2],
    ],
    "prompt": [],
    "agent": [],
}
for kind, fields in SEQUENCE_FIELDS.items():
    firsts = [field[0] for field in fields]
    for length in range(len(fields) + 2):
        add({"hooks": {"Stop": [{"hooks": [[kind] + (firsts + [0])[:length]]}]}})
    for index, field in enumerate(fields):
        for value in field[1:]:
            add({"hooks": {"Stop": [{"hooks": [[kind] + firsts[:index] + [value]]}]}})
for kind in ["nope", None, 5, "Command"]:
    add({"hooks": {"Stop": [{"hooks": [[kind]]}]}})
add({"hooks": {"Stop": [{"hooks": [[]]}]}})
add(
    {
        "hooks": {
            "PreToolUse": [["*", [["command", "python gate.py", None, 600, False, None, "block"]]]]
        }
    }
)
# --- a key given twice: only the variant's own fields are refused --------------------------
ALL_FIELDS = sorted(set(COMMAND_FIELDS) | set(MCP_FIELDS) | {"type", "prompt"})
for base in (
    '"type":"command","command":"a"',
    '"type":"mcp_tool","server":"s","tool":"t"',
    '"type":"prompt"',
    '"type":"agent"',
):
    for field in ALL_FIELDS:
        raw('{"hooks":{"Stop":[{"hooks":[{%s,"%s":true,"%s":true}]}]}}' % (base, field, field))
        raw('{"hooks":{"Stop":[{"hooks":[{%s,"%s":"x","%s":"y"}]}]}}' % (base, field, field))

texts = list(dict.fromkeys(texts))
out = subprocess.run(
    [EXE], input=json.dumps(texts), capture_output=True, text=True, check=True
).stdout
verdicts = out.splitlines()
assert len(verdicts) == len(texts), (len(verdicts), len(texts))
cases = [
    {"text": t, "codex_loads": v == "OK", "codex_says": v[4:] or None}
    for t, v in zip(texts, verdicts)
]
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(
        {
            "about": "hooks.json texts and whether Codex CLI rust-v0.174.0 loads each: Codex's "
            "own serde types read by serde 1.0.228 and serde_json 1.0.149 with the "
            "arbitrary_precision and raw_value features its CLI's dependency graph enables",
            "cases": cases,
        },
        fh,
        indent=1,
        ensure_ascii=True,
    )
    fh.write("\n")
print(len(cases), "cases,", sum(c["codex_loads"] for c in cases), "loaded")
