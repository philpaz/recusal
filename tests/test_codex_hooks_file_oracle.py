"""The ``hooks.json`` reader agrees with Codex's own, case by case.

Codex drops a ``hooks.json`` it cannot parse, with only a logged warning, so ``init`` must not
add the gate to a file Codex would drop, and ``doctor`` must not call a dropped file healthy.
:func:`recusal.codex.hooks_file_errors` says which files Codex loads. The fixture records,
for each of its texts, what Codex CLI ``rust-v0.174.0`` itself does: its own serde types,
read by the serde and serde_json versions and features its CLI is built with
(``tools/codex_serde_oracle``, which regenerates the fixture byte for byte).
"""

import json
from pathlib import Path

import pytest

from recusal import codex

FIXTURE = Path(__file__).parent / "fixtures" / "codex_hooks_file_oracle.json"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def _loads(text):
    try:
        return not codex.hooks_file_errors(codex.load_hooks_file(text))
    except (ValueError, RecursionError):
        return False


def test_the_fixture_covers_both_verdicts_widely():
    loaded = sum(case["codex_loads"] for case in CASES)
    assert len(CASES) >= 1000 and 300 <= loaded <= len(CASES) - 300


@pytest.mark.parametrize("case", CASES, ids=range(len(CASES)))
def test_recusal_reads_each_hooks_file_as_codex_does(case):
    assert _loads(case["text"]) is case["codex_loads"], (case["text"][:200], case["codex_says"])


def test_the_file_init_writes_is_one_codex_loads(tmp_path):
    entry = codex.hook_entry(r"C:\py\python.exe", r"C:\p\.codex\hooks\recusal_gate.py", (3, 12))
    text = json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [entry]}]}})
    assert _loads(text)
    shaped = [c for c in CASES if '"timeout"' in c["text"] and c["codex_loads"]]
    assert shaped, "the fixture holds a loaded handler with a timeout, as init writes"
