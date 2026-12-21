"""The developer-day set: ordinary work the default gate must not refuse, the mirror of the
attack corpus, measured on every change (Philip 2026-12-10: "yes, add the developer day set
to .22"). The lines are in tests/fixtures/developer_day.json.

- must_pass: no line may be refused, by the gate every init writes (the deny-list with the
  settings in force), with no settings file.
- known_over_refusals: refused today, each by the check named. A fix fails this test until
  the line moves to must_pass, so the over-refusal count never changes unseen.
- cleanup: refused by default, let through by the home-folder allow entry.

HOME and USERPROFILE point at a temporary folder: no real settings file is read."""

import json
from pathlib import Path

import pytest

from recusal.settings import SETTINGS_NAME, settings_policy

SET = json.loads(
    (Path(__file__).parent / "fixtures" / "developer_day.json").read_text(encoding="utf-8")
)
MUST_PASS = [(group, line) for group, lines in SET["must_pass"].items() for line in lines]


@pytest.fixture
def project(tmp_path, monkeypatch):
    home, root = tmp_path / "home", tmp_path / "project"
    for folder in (home, root / "src", root / "build", root / "tests"):
        folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(root)
    return home, root


def _refusals(policy, line):
    return sorted({f.check for f in policy("Bash", {"command": line}) if not f.passed})


def test_no_line_of_ordinary_work_is_refused(project):
    _home, root = project
    policy = settings_policy(str(root))
    refused = [(group, line, _refusals(policy, line)) for group, line in MUST_PASS]
    refused = [r for r in refused if r[2]]
    assert refused == [], refused
    assert len(MUST_PASS) >= 100


@pytest.mark.parametrize("known", SET["known_over_refusals"], ids=lambda k: k["line"][:40])
def test_each_known_over_refusal_is_still_refused_by_the_check_named(project, known):
    _home, root = project
    assert _refusals(settings_policy(str(root)), known["line"]) == [known["check"]]
    assert known["why"]


def test_the_cleanup_lines_are_refused_by_default_and_let_through_by_the_home_entry(project):
    home, root = project
    for line in SET["cleanup"]:
        assert _refusals(settings_policy(str(root)), line) == ["destructive_command"], line
    (home / SETTINGS_NAME).write_text(
        json.dumps(
            {
                "version": 1,
                "allow": [
                    {"rule": "destructive_command", "remove": ["build", "dist", "node_modules"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    for line in SET["cleanup"]:
        assert _refusals(settings_policy(str(root)), line) == [], line


def test_no_line_is_in_two_places():
    lines = [line for _group, line in MUST_PASS]
    known = [k["line"] for k in SET["known_over_refusals"]]
    every = lines + known + SET["cleanup"]
    assert len(every) == len(set(every))
