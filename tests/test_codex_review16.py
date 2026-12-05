"""Review round sixteen of the Codex hook: a wildcard word read once every escape a shell
drops is gone, bash's and zsh's dot switches in any spelling, zsh's `(D)` only after a
wildcard, and a long prefix's own `?`."""

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    return tmp_path


# --- 1, 2: escapes a shell drops -------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # PowerShell's backtick (PowerShell 5.1 wrote and deleted each)
        "Set-Content ?c`odex/hooks.json x",
        "Set-Content .c`?dex/hooks.json x",
        "Remove-Item ?g`it/hooks/pre-commit",
        "Copy-Item evil.json ?cl`aude/settings.json",
        # bash's `$'...'` and a backslash-newline (Git Bash overwrote each)
        "cp evil.json .c$'o'?ex/hooks.json",
        "cp evil.json .c$'\\x6f'd?x/hooks.json",
        "cp evil.json .c\\\n?dex/hooks.json",
    ],
)
def test_a_wildcard_with_an_escape_in_it_is_read(project, command, monkeypatch):
    # a leading `?` reaches a dot name under PowerShell's rule only; `.c...` under both
    for dots in (
        (True, False) if command.split()[-1].startswith(".") or "cp " in command else (True,)
    ):
        monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", dots)
        assert _refused(command), (command, dots)


def test_the_loose_reading_drops_each_escape():
    assert deny_list._loose_words("a\\\nb `c $'\\x64' \"e\" 'f'") == "ab c d e f"


# --- 3: dot switches in any spelling ----------------------------------------------------


@pytest.mark.parametrize(
    "switch",
    [
        "shopt -s dot\\glob",
        "shopt -s dotglo\\b",
        "setopt G_LOB_DOTS",
        "setopt _globdots",
        "unsetopt NO_GLOB_DOTS",
        "unsetopt noglobdots",
        "set -4",
        "setopt -m 'globd*'",
    ],
)
def test_a_dot_switch_in_any_spelling_is_read(project, switch, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(f"{switch}; cp evil.json ?codex/hooks.json"), switch


def test_a_long_qualifier_is_read(project, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused("cp evil.json */hooks.json(Dom[1,99999999999999999])")


# --- 4: ordinary parentheses ------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'cp -r * ../backup/ && git commit -m "Add docs (draft)"',
        "mv * old/ && echo $(date)",
        "cp * /tmp/x/ # (Done)",
        "sed -i s/a/b/ * && cd $(pwd)",
        "python -c 'print(len(data))' && cp * out/",
    ],
)
def test_ordinary_parentheses_leave_dot_names_alone(project, command, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    (project / "src").mkdir()
    assert _passes(command), command


# --- 5: a long prefix's own `?` ---------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "rg -n -F '\\\\?\\' src",
        'grep -E "\\\\?\\d+" src/a.py',
        "echo \\??\\",
        "echo \\\\?\\GLOBALROOT\\x",
    ],
)
def test_a_long_prefix_without_a_wildcard_passes(command):
    assert _passes(command), command


def test_a_wildcard_after_a_long_prefix_is_still_refused():
    findings = deny_list_policy()("Bash", {"command": "dir \\\\?\\GLOBALROOT\\Device\\x\\*"})
    assert [f.check for f in findings] == ["too_many_names"]
