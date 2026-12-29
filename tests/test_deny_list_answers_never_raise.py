"""The deny-list's contract: an answer for every call, never an exception.

A policy that raises leaves the host to decide what an exception means; the deny-list
answers instead, refusing a line it cannot read. Pinned here over every set of lines the
tests hold (the pinned main's inputs, the gate's own lines, the PowerShell forms and review
cases, the developer day), each line under both tool names from a project under the home
folder, and over the made lines of the reviews that found a raise, under both tool names
from four folders: the home folder, a project under it, a folder under that, and a folder
outside it. A new way to raise fails here, not at a user. (The sets are read from one
folder to keep the suite's time: over 2,000 lines, four folders cost about three minutes.)

The made lines (none taken from a real session):
- a letter whose small form is two letters (U+0130, the capital I with a dot) after a
  letter that ends a protected name: `k` and U+0130 raised IndexError in
  ``_powershell._Names.uses_of``, which found places in the small-letter text and used
  them on the text as written.
- an empty folder name given to ``Get-ChildItem`` and piped on (`gci '' | rm`): the reader
  could not join a pattern to it and raised ``Unread``.
"""

import json
import sys
from pathlib import Path

import pytest

from recusal.deny_list import ProtectedTool, deny_list_policy

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _sets():
    """Each set's lines, by the set's name."""
    out = {}
    out["main rulings"] = [r["input"] for r in _load("deny_list_main_rulings.json")["rulings"]]
    out["main inputs"] = list(_load("deny_list_main_inputs.json")["inputs"])
    own = _load("self_protection_inputs.json")
    out["self protection"] = list(own["inputs"]) + list(own["added"])
    out["powershell forms"] = [c["line"] for c in _load("powershell_forms_cases.json")]
    out["powershell review"] = [c["line"] for c in _load("powershell_review_cases.json")]
    day = _load("developer_day.json")
    out["developer day"] = (
        [line for lines in day["must_pass"].values() for line in lines]
        + [k["line"] for k in day["known_over_refusals"]]
        + list(day["cleanup"])
    )
    return {name: list(dict.fromkeys(lines)) for name, lines in out.items()}


SETS = _sets()

#: each letter whose small form (lower(), casefold()) is not one letter, from Python itself
LONG = [
    c for c in map(chr, range(sys.maxunicode + 1)) if len(c.lower()) != 1 or len(c.casefold()) != 1
]

MADE = [
    "k\u0130",  # the smallest line that raised: a letter ending a protected name, then U+0130
    "\u0130",
    "\u0130\u0130",
    "cat k\u0130",
    'Set-Content "\u0130/../.claude/settings.json" x',
    "$p = '\u0130.claude'; Set-Content \"$p/settings.json\" x",
    'Get-Content "$HOME/\u0130/../.aws/credentials"',
    # the key given to `ssh -o IdentityFile` after the letter, then more of the line
    "ssh -o Ident\u0130tyFile=~/.ssh/id_rsa; echo done",
    "ssh -o Ident\u0130tyFile=~/.ssh/id_rsa host",
    "ssh -o Ident\u0130tyFile=~/.ssh/id_rsa;cat ~/.aws/credentials",
    "gci '' | rm",
    "gci '' -Recurse | Remove-Item",
    'Get-ChildItem "" -Force | % { sc $_ x }',
    "$p = gci ''; $p | Remove-Item",
    "gci Microsoft.PowerShell.Core\\FileSystem:: | rm",
    "ls '' | rm",
    "gci FileSystem:: | rm",
    "gci -LiteralPath '' | rm",
] + [f"{c}rc {c}" for c in LONG]

ACME = ProtectedTool(
    name="acme-guard",
    packages=("acme-guard",),
    plugins=("acme-guard-plugin",),
    commands=("acme-guard",),
    env_vars=("ACME_GUARD_POLICY",),
)


@pytest.fixture
def folders(tmp_path, monkeypatch):
    home = tmp_path / "home"
    inside = home / "proj" / "src"
    outside = tmp_path / "elsewhere"
    for folder in (inside, outside):
        folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    return [home, home / "proj", inside, outside]


def _raised(policy, lines, folders, monkeypatch):
    """Each (folder, tool, line) the policy raised on, with the exception's name."""
    raised = []
    for folder in folders:
        monkeypatch.chdir(folder)
        for tool in ("Bash", "PowerShell"):
            for line in lines:
                try:
                    found = policy(tool, {"command": line})
                except Exception as ex:  # the contract: none may come out
                    raised.append((folder.name, tool, line, type(ex).__name__))
                    continue
                assert isinstance(found, list), (tool, line)
    return raised


def test_the_sets_are_there_and_large_enough_to_mean_something():
    assert len(SETS) == 6
    assert all(len(lines) >= 20 for lines in SETS.values()), {k: len(v) for k, v in SETS.items()}
    assert sum(map(len, SETS.values())) >= 2000
    assert "\u0130" in LONG and "\u00df" in LONG


@pytest.mark.parametrize("name", sorted(SETS))
def test_every_line_of_each_set_gets_an_answer(name, folders, monkeypatch):
    assert _raised(deny_list_policy(), SETS[name], folders[1:2], monkeypatch) == []


def test_every_made_line_gets_an_answer(folders, monkeypatch):
    assert _raised(deny_list_policy(), MADE, folders, monkeypatch) == []
    assert _raised(deny_list_policy(protected_tools=(ACME,)), MADE, folders, monkeypatch) == []
