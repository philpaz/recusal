"""Zero gate degradation, held against a recorded release: the deny-list refuses everything
the pinned main refused.

``tests/fixtures/deny_list_main_rulings.json`` records whether the deny-list at the named
main commit refused each input in six shapes: a shell command, an MCP tool's path, a
``Write`` and an ``Edit`` target, and an ``apply_patch`` and a ``view_image`` call (a host's
own tools that share a name with Codex's). The inputs are those in
``tests/fixtures/deny_list_main_inputs.json`` (the strings the first pin took from the
tests, and each a review named), and each spelled another way by
``tools/pin_main_rulings.py``, which writes the file from main's own code. Replayed here, a
change may add refusals; it may not drop one, in any shape. The pin catches what its inputs
reach, not every input there is: a reading that narrows main elsewhere is found by review,
and its input added. To move the pin forward, name the new main in the inputs file, run the
tool, and review every ruling that changed.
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
    "edit": lambda text: ("Edit", {"file_path": text, "old_string": "a", "new_string": "b"}),
    # a host's own tool that shares a name with a Codex tool is read as main read it
    "apply_patch": lambda text: ("apply_patch", {"command": text}),
    "view_image": lambda text: ("view_image", {"path": text}),
}
REFUSED = [(r["input"], shape) for r in RULINGS for shape in SHAPES if r[shape]]


def test_the_pin_holds_every_named_input_and_the_same_commit():
    named = json.loads((FIXTURE.parent / "deny_list_main_inputs.json").read_text("utf-8"))
    assert named["main"] == PINNED["main"]
    pinned = {r["input"] for r in RULINGS}
    assert set(named["inputs"]) <= pinned
    assert all(set(r) == {"input", *SHAPES} for r in RULINGS)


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
