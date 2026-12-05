"""Zero gate degradation, held against a recorded release: the deny-list refuses everything
the pinned main refused.

``tests/fixtures/deny_list_main_rulings.json`` records, for every command string the
deny-list and hook tests use, whether the deny-list at the named main commit refused it as a
shell command, as an MCP tool's path, and as a ``Write`` target. A change may add refusals;
it may not drop one. To move the pin forward, regenerate the file from the new main and
review every ruling that changed.
"""

import json
from pathlib import Path

import pytest

from recusal.deny_list import deny_list_policy

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "deny_list_main_rulings.json"
PINNED = json.loads(FIXTURE.read_text(encoding="utf-8"))
RULINGS = PINNED["rulings"]

SHAPES = {
    "bash": lambda text: ("Bash", {"command": text}),
    "mcp_path": lambda text: ("mcp__fs__write_file", {"path": text, "content": "x"}),
    "write": lambda text: ("Write", {"file_path": text, "content": "x"}),
}
REFUSED = [(r["input"], shape) for r in RULINGS for shape in SHAPES if r[shape]]


def test_the_pin_names_a_commit_and_is_large_enough_to_mean_something():
    assert len(PINNED["main"]) == 40 and len(RULINGS) >= 300
    assert len(REFUSED) >= 200


@pytest.mark.parametrize(
    "text, shape", REFUSED, ids=[f"{s}:{i}" for i, (_, s) in enumerate(REFUSED)]
)
def test_what_main_refused_is_still_refused(text, shape, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    tool_name, tool_input = SHAPES[shape](text)
    assert deny_list_policy()(tool_name, tool_input), f"main refused this {shape}: {text!r}"
