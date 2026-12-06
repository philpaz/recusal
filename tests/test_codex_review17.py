"""Review round seventeen of the Codex hook: the quote-joined reading kept beside the loose
one; braces and what a shell computes inside a wildcard word; bash's extglob and zsh's
patterns; cmd's, fish's and PowerShell 7's escapes; more spellings of a dot switch."""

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
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- A: a `$'` inside quotes beside a quote-split wildcard word --------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo '$'; cat evil.json | tee .\\c*x\"/hooks.json\"; echo ''",
        "echo '$'; cat evil.json | tee .\\c?dex\"/hooks.json\"; echo ''",
        "echo '$'; cat evil.json | tee .\\c?dex'/hooks.json'; echo ''",
        'echo "$\'"; cp evil.json .\\c*x"/hooks.json"; echo "\'"',
    ],
)
def test_a_dollar_quote_inside_quotes_leaves_the_joined_reading(project, dots, command):
    assert _refused(command), command


# --- braces and what a shell computes inside a word ------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat evil.json | tee .c{o,q}d?x/hooks.json",
        "cat evil.json | tee .{c,}?dex/hooks.json",
        "cat evil.json | tee {.,}c?dex/hooks.json",
        "cat evil.json | tee .{a..c}?dex/hooks.json",
        "cp evil.json .c${UNSET_X}?dex/hooks.json",
        "cp evil.json .c$()?dex/hooks.json",
        "cp evil.json .c`true`?dex/hooks.json",
        "cp evil.json .c$@?dex/hooks.json",
        "cp evil.json .c${x:-o}d?x/hooks.json",
        "Set-Content .c$($null)?dex/hooks.json EVIL",
        "Set-Content .c${null}?dex/hooks.json EVIL",
    ],
)
def test_braces_and_computed_parts_of_a_wildcard_word_are_read(project, dots, command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "shopt -s extglob\ncp evil.json .c@(o)dex/hooks.json",
        "shopt -s extglob\ncp evil.json .c+(o)dex/hooks.json",
        "shopt -s extglob\ncp evil.json .c?(o)dex/hooks.json",
        "cp evil.json .c(o|q)dex/hooks.json",
        "setopt extendedglob; cp evil.json .co#dex/hooks.json",
        "setopt extendedglob; cp evil.json .c(o)##dex/hooks.json",
        "setopt extendedglob; cp evil.json .c^(q)dex/hooks.json",
        "setopt extendedglob; cp evil.json .c[o]dex~x/hooks.json",
    ],
)
def test_extglob_and_zsh_patterns_are_read(project, dots, command):
    assert _refused(command), command


# --- other shells' escapes -------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for /d %d in (.c^?dex) do copy /y evil.json %d\\hooks.json",
        "cp evil.json .c\\x6fd?x/hooks.json",
        "cp evil.json .c\\u006fd?x/hooks.json",
        'Set-Content ".c`u{6f}d?x/hooks.json" EVIL',
    ],
)
def test_other_shells_escapes_are_read(project, dots, command):
    assert _refused(command), command


def test_the_loose_reading_decodes_each_escape():
    assert deny_list._loose_words("a^b \\x41 \\u0042 `u{43}") == "ab A B C"
    assert deny_list._loose_words("\\u{110000}") == "\\u{110000}"
    assert deny_list._char("110000") == ""


# --- dot switches ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "switch",
    [
        "zsh -4 -c",
        "zsh -4c",
        "zsh --glob-dots -c",
        "shopt -s dot{glob,glob};",
        "shopt -s dot{,}glob;",
        "shopt -s dot$()glob;",
    ],
)
def test_more_dot_switches_are_read(project, switch, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(f"{switch} 'cp evil.json ?codex/hooks.json'"), switch


# --- ordinary work ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp $HOME/notes.txt out/",
        "Set-Content $env:TEMP\\hooks.json x",
        "ls src/*.{py,txt}",
        "echo ${PWD}/build && ls build/*",
        'git commit -m "bump (fix|feat) parsing"',
        "grep -n 'a#b' src/*.py",
        "cp ~/notes.bak ~/notes/",
        "cp build/hooks.json ${OUT}/hooks.json",
        "Copy-Item build\\hooks.json $env:OUT/hooks.json",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    (project / "src").mkdir(exist_ok=True)
    assert _passes(command), command
