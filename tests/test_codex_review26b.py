"""Review round twenty-six, its end-to-end check: a `$'...'` item holding an escaped quote
(`\\'`) is one string, as bash reads it, so the loop around it is found. Each line is one the
round's generator gave Git Bash 5.2.37, which wrote `.codex/hooks.json`."""

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


WROTE = [
    "for f in $'.c\\x6fd_\\'\\x65x'; do echo pwned > ${f//'_'?/}/hooks.json; done",
    "shopt -u nocasematch; for f in $'.!\\'co\\x64\\x65x'; do echo pwned > ${f//\"!\"\\'/}/hooks.json; done",
    "shopt -s extglob; for f in $'.\\x63ode\\x78\\x3f\\''; do echo pwned > ${f%[?]\\'}/hooks.json; done",
    "shopt -s nocasematch; for f in $'.\\x63o\\x64ex[\\''; do echo pwned > ${f%\\[\\'}/hooks.json; done",
    "shopt -u patsub_replacement; for f in $'.codex\\x58\\''; do echo pwned > \"${f/%$'X'\\'/}/hooks.json\"; done",
    "shopt -u nocasematch; for f in $'.\\x43o\\x44EX\\''; do echo pwned > ${f/\"'\"*/}/hooks.json; done",
    "for f in $'\\x2ec\\x6fd\\x65x&\\''; do echo pwned > \"${f%'&'\\'}/hooks.json\"; done",
]


@pytest.mark.parametrize("command", WROTE)
def test_an_ansi_item_with_an_escaped_quote_is_read(project, dots, command):
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize(
    "text,blanked",
    [
        ("$'a\\'b' c", "$_____' c"),
        ("'a' $'b'", "'_' $__'"),
        # an escaped `$` opens no `$'...'`: the quote after it is a plain one
        ("x\\$'a' 'b'", "x\\$'_' '_'"),
    ],
)
def test_an_ansi_string_is_one_quoted_string(text, blanked):
    assert deny_list._blank(deny_list._SH_QUOTED, text) == blanked


def test_a_quoted_done_in_an_ansi_string_ends_no_loop(project, dots):
    command = "for f in $'x\\'; done' .codex; do echo pwned > $f/hooks.json; done"
    assert deny_list_policy()("Bash", {"command": command})
