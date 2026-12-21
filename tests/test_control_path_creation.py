"""A line that only creates, or sets a timestamp, at a protected control path is refused
like any other change to it: what is created where a control file or folder is expected
changes what the gate relies on. Kept narrow: the same verbs elsewhere, and reading the
protected path, still pass; a folder is not refused merely for holding a protected file.

Every case runs through the public deny-list in a temporary folder, with HOME and
USERPROFILE pointed there: no real control file is read or written."""

import pytest

from recusal.deny_list import deny_list_policy


@pytest.fixture
def project(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    (tmp_path / ".claude" / "hooks").mkdir(parents=True)
    (tmp_path / ".claude" / "hooks" / "recusal_gate.py").write_text("# gate\n", "utf-8")
    (tmp_path / ".claude" / "settings.json").write_text("{}", "utf-8")
    (tmp_path / "src").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _checks(command):
    return [f.check for f in deny_list_policy()("Bash", {"command": command})]


@pytest.mark.parametrize(
    "command",
    [
        "touch .claude/hooks/recusal_gate.py",  # an existing control file: its timestamp
        "touch .claude/settings.json",
        "touch .claude/settings.local.json",  # an absent control file: created
        "touch .recusal.json",
        "mkdir .claude/hooks/recusal_gate.py",  # a folder where a control file is expected
        "mkdir -p .claude/hooks/extra",  # inside a folder protected as a tree
        "md .codex\\hooks\\x",
        "MKDIR.EXE .git/hooks/pre-commit",
        "mkfifo .claude/hooks/pipe",
        "cd .claude/hooks && touch recusal_gate.py",
        "touch -d 2020-01-01 .claude/hooks/recusal_gate.py",
    ],
)
def test_creating_or_touching_a_protected_control_path_is_refused(project, command):
    assert "self_protection" in _checks(command), command


@pytest.mark.parametrize(
    "command",
    [
        "touch src/a.py",
        "mkdir -p src/pkg",
        "mkdir .claude",  # the folder holding protected files, not a protected path
        "mkdir .claude/commands",
        "touch .claude/notes.md",
        "cat .claude/hooks/recusal_gate.py",
        "ls .claude/hooks",
        "cat README.md",
    ],
)
def test_creation_elsewhere_and_reading_the_protected_path_still_pass(project, command):
    assert "self_protection" not in _checks(command), command
