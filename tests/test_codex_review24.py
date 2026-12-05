"""Review round twenty-four of the Codex hook: a command value too long to judge is refused
without any further reading (an MCP value is not cut to the Bash limit, and two readings
were quadratic on it); bash's `${f////x}`, case on letters outside ASCII, and the patterns
bash 5.2 reads in ways no one rule gives, which are refused rather than read one way. Each
expected value below is bash 5.2.37's own output."""

import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command, tool="Bash"):
    if tool == "Bash":
        return deny_list_policy()("Bash", {"command": command})
    return deny_list_policy()(tool, {"command": command})


def _checks(command, tool="Bash"):
    return [f.check for f in _findings(command, tool)]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".claude").mkdir()
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: a value too long to judge is read no further -------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "rm -rf ~; codex -c" + " " * 100_000 + "x",
        "rm -rf ~; codex" + " -n" * 33_000 + " x",
        "*** Begin Patch\n" + "*** Update File: a\n" * 20_000,
    ],
    ids=["config-blanks", "name-ref-options", "patch-lines"],
)
@pytest.mark.parametrize("tool", ["mcp__sh__run", "Bash"])
def test_a_value_too_long_to_judge_is_refused_at_once(project, line, tool):
    started = time.monotonic()
    assert "command_too_long" in _checks(line, tool)
    assert time.monotonic() - started < 3


# --- 2: bash's own answers ----------------------------------------------------------------

BASH = [
    ("a/b/c", "////x", "axbxc"),
    ("a/b/c", "///x", "a/b/c"),
    ("a/b/c", "///", "abc"),
    ("a/b/c", "///x/y", "a/b/c"),
    ("a/b/c", "/#//x", "/xa/b/c"),
    ("a/b/c", "/%//x", "a/b/c/x"),
    ("abc", "%[!]]", "ab"),
    ("abc", "#[!]x]", "bc"),
    ("abx", "%[!]x]", "abx"),
    ("abc", "^^[!]x]", "ABC"),
    ("a]b", "//[]]/_", "a_b"),
    ("abc", "//[a-b[:digit:]]/Q", "QQc"),
    ("abc", "//[![:alpha:]x]/Q", "abc"),
    ("İ", ",,", "i"),
    ("İ", "@L", "i"),
    ("ß", "^^", "ß"),
    ("ǅ", ",,", "ǆ"),
]


@pytest.mark.parametrize("value,op,expected", BASH)
def test_each_form_gives_what_bash_gives(value, op, expected):
    assert deny_list._bash_parameter(value, op) == expected


@pytest.mark.parametrize(
    "op",
    [
        "//[!]]/_",  # bash: no match anywhere
        "/[!]x]*/Y",  # bash: matches everything
        "//[!x[=a=]]/Q",  # a negated set ending in an equivalence class matches nothing
        "//[[=a=]]/Q",
        "//[[.a.]]/Q",
        "//[]-[.b.]]/Q",  # a range to a `[`
        "//[x-[]/Q",
        "/%[*/",  # a `[` no `]` closes
        "%[ab",
        "/*\\*/",  # `*...\*` matched only to the value's end
        "//*\\?/X",
    ],
)
def test_a_pattern_bash_reads_two_ways_is_refused(op):
    with pytest.raises(deny_list._TooManyNames):
        deny_list._bash_parameter("abc", op)


@pytest.mark.parametrize(
    "command",
    [
        "for f in .c/dex; do cp evil ${f////o}/hooks.json; done",
        "for f in .c/aude; do cp evil ${f////l}/settings.json; done",
        "for f in .codexa; do cp evil ${f%[!]x]}/hooks.json; done",
        "for f in o; do cp evil ${f/[!]x]*/.c&dex}/hooks.json; done",
        "for f in .codex; do cp evil ${f//[!x[=a=]]/Q}/hooks.json; done",
        "for f in .codex; do cp evil ${f//[![=q=]]/Q}/hooks.json; done",
        "for f in .GİT/hooks; do cp evil ${f,,}/pre-commit; done",
        "for f in .GİT/hooks; do echo x > ${f@L}/pre-commit; done",
        "for f in .codex*; do cp evil ${f/*\\*/}/hooks.json; done",
    ],
)
def test_a_name_bash_works_out_is_refused(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "command",
    [
        "for p in a/b c/d; do echo ${p////_}; done",
        "for f in a.c b.h; do echo ${f%.[ch]}; done",
        "for f in a1 b2; do echo ${f//[[:digit:]]/}; done",
        "for f in x y; do echo ${f^^} ${f,,} ${f~~}; done",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
