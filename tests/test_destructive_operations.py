"""A destructive_command refusal names the operations it refused as fixed names
(``Finding.context["operations"]``), beside its message, which is for people. The settings
file's cleanup exceptions rely on those names, never on the wording: rewording the message
changes no decision.

Every test that reads settings points HOME and USERPROFILE at a temporary folder: no test
reads or writes a real settings file."""

import json

import pytest

from recusal import deny_list
from recusal.deny_list import (
    _EXTRA_DESTRUCTIVE,
    _EXTRA_DESTRUCTIVE_NOT_CLEAN,
    _GIT_CLEAN_LOSS,
    deny_list_policy,
)
from recusal.evidence import Finding
from recusal.settings import SETTINGS_NAME, settings_policy


def _operations(command):
    found = [f for f in deny_list_policy()("Bash", {"command": command})]
    destructive = [f for f in found if f.check == "destructive_command"]
    return destructive[0].context["operations"] if destructive else None


@pytest.mark.parametrize(
    "command, operations",
    [
        ("rm -rf build", ["rm -r"]),
        ("git clean -fdx", ["git clean"]),
        ("git clean -f", ["git clean"]),
        ("git -C sub clean -fd", ["git clean"]),
        ("find . -delete", ["destructive"]),
        ("git checkout -- .", ["destructive"]),
        ("git clean -fdx; shred secret.txt", ["destructive", "git clean"]),
        ("rm -rf build && git clean -f", ["git clean", "rm -r"]),
        ("git reset --hard", ["reset --hard"]),
        ("ls -la", None),
    ],
)
def test_a_refusal_names_the_operations_it_refused(command, operations):
    assert _operations(command) == operations


@pytest.mark.parametrize(
    "line",
    [
        "git clean -fdx",
        "git clean -n",
        "find . -delete",
        "shred a",
        "git stash drop",
        "git checkout -- a",
        "remove-item -recurse x",
        "echo clean -f",
        "git clean -fdx && find . -delete",
        "ls",
    ],
)
def test_the_two_parts_match_exactly_what_the_whole_pattern_matches(line):
    assert _EXTRA_DESTRUCTIVE_NOT_CLEAN.pattern != _EXTRA_DESTRUCTIVE.pattern
    whole = bool(_EXTRA_DESTRUCTIVE.search(line))
    parts = bool(_GIT_CLEAN_LOSS.search(line) or _EXTRA_DESTRUCTIVE_NOT_CLEAN.search(line))
    assert whole == parts, line


class _Reworded(Finding):
    """A Finding whose destructive_command message says something else entirely."""

    @classmethod
    def fail(cls, check, **kwargs):
        if check == "destructive_command":
            kwargs["message"] = "nope"
        return super().fail(check, **kwargs)


class _MoreOperations(Finding):
    """A Finding whose destructive_command names one more operation than the line holds."""

    @classmethod
    def fail(cls, check, **kwargs):
        if check == "destructive_command":
            kwargs["operations"] = sorted(kwargs.get("operations", []) + ["destructive"])
        return super().fail(check, **kwargs)


def test_an_exception_waives_only_a_refusal_of_exactly_its_operation(tmp_path, monkeypatch):
    """Where the deny-list names an operation beside the one an entry allows, the entry
    does not waive the refusal, though the settings layer's own reading of the line finds
    nothing more: the deny-list's reading of what is refused decides."""
    home = tmp_path / "home"
    project = tmp_path / "project"
    (project / "build").mkdir(parents=True)
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(project)
    allow = [
        {"rule": "destructive_command", "remove": ["build"]},
        {"rule": "destructive_command", "git": ["clean -fdx"]},
    ]
    (home / SETTINGS_NAME).write_text(json.dumps({"version": 1, "allow": allow}), "utf-8")
    policy = settings_policy(str(project))
    assert policy("Bash", {"command": "rm -rf build"}) == []
    assert policy("Bash", {"command": "git clean -fdx"}) == []
    monkeypatch.setattr(deny_list, "Finding", _MoreOperations)
    for command in ("rm -rf build", "git clean -fdx"):
        checks = [f.check for f in policy("Bash", {"command": command})]
        assert "destructive_command" in checks, command


def test_rewording_the_refusal_changes_no_settings_decision(tmp_path, monkeypatch):
    home = tmp_path / "home"
    project = tmp_path / "project"
    (project / "build").mkdir(parents=True)
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(project)
    allow = [
        {"rule": "destructive_command", "remove": ["build"]},
        {"rule": "destructive_command", "git": ["clean -fdx"]},
    ]
    (home / SETTINGS_NAME).write_text(json.dumps({"version": 1, "allow": allow}), "utf-8")

    def decisions():
        policy = settings_policy(str(project))
        return [
            [f.check for f in policy("Bash", {"command": c})]
            for c in ("rm -rf build", "git clean -fdx", "rm -rf src", "git clean -fdx; shred a")
        ]

    before = decisions()
    monkeypatch.setattr(deny_list, "Finding", _Reworded)
    assert _operations("rm -rf build") == ["rm -r"]
    assert [f.message for f in deny_list_policy()("Bash", {"command": "rm -rf b"})] == ["nope"]
    assert decisions() == before
    assert before[0] == [] and before[1] == []
    assert "destructive_command" in before[2] and "destructive_command" in before[3]
