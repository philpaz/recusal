"""Review round eleven of the Codex hook: cmd.exe's `^` read beside main's readings, never in
their place; a wildcard read within a budget; `apply_patch`'s other keys read as main read
them; a trailing dot on a control folder."""

import os
import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy

PATCH = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** End Patch\n"


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


# --- 1: cmd.exe's `^` -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'move ".g"it^. moved',
        'ren ".cl"aude^. moved',
        "cmd /c 'move \".g\"it^. moved'",
        'C:\\PROGRA~1\\Git\\mingw64\\bin^\\git.exe checko""ut -f main',
        'cd ".g"it^. && del hooks\\pre-commit',
        'cd ".cla"ude^. && del settings.json',
    ],
)
def test_a_caret_leaves_mains_readings_whole(command):
    # each was refused by main; real cmd.exe moves `.git`, renames `.claude`, or forces a
    # checkout over uncommitted work
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "cmd /c 'ren \".co\"dex^. moved'",
        "echo x > .co^dex\\hooks.json",
        "Remove-Item .cl^aude\\settings.json",
        "git branch ^-D feature",
        "r^m -rf /tmp/x",  # the verb itself, which only the caret reading names
        "cmd /c co^dex --disable hooks exec hi",
    ],
)
def test_a_caret_is_still_read_beside_them(command):
    assert _refused(command), command


def test_a_caret_in_ordinary_cmd_work_passes():
    assert _passes("echo a^&b")
    assert _passes("dir src^\\lib")


# --- 2: wildcards ----------------------------------------------------------------------


def test_a_drive_wide_wildcard_is_judged_quickly():
    root = os.path.abspath(os.sep).replace("\\", "/")
    command = "rm -rf build " + " ".join([root + "*/*/*/*"] * 10)
    started = time.perf_counter()
    findings = deny_list_policy()("Bash", {"command": command})
    # refused inside the judging limit on any disk: a small one ends at the entry budget, a
    # large or slow one (a CI runner's C:) at the reading deadline, well before Codex's 60 s
    assert time.perf_counter() - started < deny_list._JUDGE_SECONDS
    # refused as unreadable in time: too many names, or readings longer than the limit (which
    # of the two depends on what the disk holds)
    assert {"too_many_names", "command_too_long"} & {f.check for f in findings}


def test_wildcards_past_the_budget_are_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 50)
    (tmp_path / "d").mkdir()
    for i in range(60):
        (tmp_path / "d" / f"f{i}.txt").write_text("x")
    findings = deny_list_policy()("Bash", {"command": "ls d/*"})
    assert [f.check for f in findings] == ["too_many_names"]
    # a line within the budget is read as before
    (tmp_path / "e").mkdir()
    (tmp_path / "e" / "a.txt").write_text("x")
    assert _passes("ls e/*")


def test_a_protected_name_after_a_costly_wildcard_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 50)
    (tmp_path / "d").mkdir()
    for i in range(60):
        (tmp_path / "d" / f"f{i}.txt").write_text("x")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    assert _refused("cat d/* && cp evil .cl*e/settings.json")


def test_wildcards_over_many_project_files_pass(tmp_path, monkeypatch):
    # round 11: each wildcard word grew into every file it matched, so two over large folders
    # made the line too long to judge
    monkeypatch.chdir(tmp_path)
    for folder in ("tests", "src"):
        (tmp_path / folder).mkdir()
        for i in range(150):
            (tmp_path / folder / f"module_number_{i}_with_a_longer_name.py").write_text("x")
    assert _passes("grep -n TODO tests/*.py src/*.py")


def test_a_wildcard_still_finds_a_protected_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    for command in (
        "echo x > .c*x/hooks.json",
        "rm .co?ex/hooks.json",
        "cp evil .[c]laude/settings.json",
        "cd .c*x && rm hooks.json",
    ):
        assert _refused(command), command


@pytest.mark.parametrize("doc", ["README.md", "SECURITY.md", "CHANGELOG.md"])
def test_the_docs_name_the_wildcard_budget_the_code_uses(doc):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, doc), encoding="utf-8") as f:
        text = " ".join(f.read().split())
    assert (
        f"more than {deny_list._MAX_ENTRIES:,} files and folders, or compare more than "
        f"{deny_list._MAX_MATCHES:,} names, is refused"
    ) in text


def test_a_plain_wildcard_matches_dot_names_as_powershell_does(tmp_path, monkeypatch):
    # round 13: PowerShell's `?codex` and `*` reach `.codex`, where bash's glob would not
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude").mkdir()
    (tmp_path / "a.txt").write_text("x")
    assert sorted(deny_list._bounded_glob("*", [100])) == [".claude", "a.txt"]
    assert deny_list._bounded_glob(".*", [100]) == [".claude"]
    assert deny_list._bounded_glob("*/x", [100]) == []
    assert deny_list._bounded_glob("*/", [100]) == [".claude/"]


# --- 3: apply_patch's other keys --------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"path": ".claude/settings.json"},
        {"cmd": "rm -rf /"},
        {"options": {"target": ".git/hooks/pre-commit"}},
    ],
)
def test_apply_patch_reads_its_other_keys_as_main_did(extra):
    for policy in (deny_list_policy(), deny_list_policy(patch_tool=True)):
        assert policy("apply_patch", {"command": PATCH, **extra}), extra


def test_apply_patch_alone_judges_only_its_files():
    # as the Codex gate builds its policy (patch_tool=True): the text is a patch
    codex = deny_list_policy(patch_tool=True)
    assert codex("apply_patch", {"command": PATCH}) == []
    # a patch whose text names a protected path, in a file it may write: its text is not a
    # shell command and not a path the call writes
    notes = PATCH.replace("+hello", "+see .claude/settings.json; rm -rf build")
    assert codex("apply_patch", {"command": notes}) == []
    bad = PATCH.replace("notes.txt", ".claude/settings.json")
    assert codex("apply_patch", {"command": bad})


# --- 4: a trailing dot -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command", ["ren .codex. moved", "ren .git. moved", "move .claude.. x", "rmdir /s recusal."]
)
def test_a_control_folder_with_trailing_dots_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize("command", ["mv .git.bak old", "cp .gitignore.bak .gitignore.old"])
def test_a_name_that_only_starts_like_one_passes(command):
    assert _passes(command), command
