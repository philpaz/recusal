"""The answers the deny-list keeps while it judges one call, and the PowerShell reader's
shortcut for a line that names no item: neither may change what a line is read as."""

import json
from pathlib import Path

import pytest

from recusal import _credentials, _powershell
from recusal import deny_list as dl

FIXTURES = Path(__file__).parent / "fixtures"
LINES = [
    case["line"]
    for case in json.loads((FIXTURES / "powershell_review_cases.json").read_text("utf-8"))
] + [
    case["line"]
    for case in json.loads((FIXTURES / "powershell_forms_cases.json").read_text("utf-8"))
]


def kept() -> dict:
    return {
        "_norm_path": dl._norm_path.cache_info().currsize,
        "store_of": _credentials._store_of.cache_info().currsize,
        "leads": _credentials._leads.cache_info().currsize,
    }


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("Bash", {"command": "for d in a b; do cat ~/.aws/credentials $d/x; done"}),
        ("Bash", {"command": "foreach ($b in 'a','b') { cd ..; cd $b; sc x x }"}),
        ("Read", {"file_path": "~/.aws/credentials"}),
        ("Write", {"file_path": "notes/x.txt", "content": "x"}),
    ],
)
def test_nothing_is_kept_past_a_judgment(tmp_path, monkeypatch, tool, tool_input):
    # each call starts as a hook's own process does, and no command's text outlives it
    monkeypatch.chdir(tmp_path)
    dl.deny_list_policy()(tool, tool_input)
    assert kept() == {"_norm_path": 0, "store_of": 0, "leads": 0}


def test_nothing_is_kept_when_a_judgment_raises(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = dl.deny_list_policy()

    def broken(*_args, **_kwargs):
        dl._norm_path("a/b")
        _credentials.store_of(["~", ".aws", "credentials"])
        raise RuntimeError("broken")

    monkeypatch.setattr(dl, "_iter_command_values", broken)
    with pytest.raises(RuntimeError):
        policy("mcp__shell__run", {"command": "ls"})
    assert kept() == {"_norm_path": 0, "store_of": 0, "leads": 0}


def test_a_listing_is_written_with_no_name_protected():
    # the reader writes what a listing gives even when no name is protected: the shortcut
    # for a line that lists nothing may never skip it
    assert _powershell.named("gci .aws -Force | Copy-Item -Destination x", ()) == (
        "gci .aws -Force | Copy-Item -Destination x .aws\\* .aws\\.* .aws "
    )


def test_a_spelled_name_is_written_where_nothing_is_listed():
    # and a protected name the texts spell is written on a line that lists nothing
    assert _powershell.named("$a='.cod'; sc ($a+'ex\\hooks.json') x", (".codex/hooks.json",)) == (
        "$a='.cod'; sc ($a+'ex\\hooks.json' .codex\\hooks.json ) x .codex\\hooks.json "
    )


#: the names the kept lines spell (the gate's own files) and the credential stores'
NEEDLES = (
    ".codex/hooks.json",
    ".claude/settings.json",
    ".claude/hooks",
    ".git/hooks",
) + _credentials.NEEDLES


def read_all(needles):
    out = []
    for line in LINES:
        try:
            out.append(_powershell.named(line, needles))
        except _powershell.TooMuch:
            out.append("TooMuch")
    return out


@pytest.mark.parametrize("needles", [(), NEEDLES], ids=["none", "protected"])
def test_the_shortcut_reads_every_kept_line_as_the_full_reading_does(monkeypatch, needles):
    shortcut = read_all(needles)
    monkeypatch.setattr(_powershell, "_names_items", lambda reader: True)
    assert shortcut == read_all(needles)
    assert len(LINES) > 800
