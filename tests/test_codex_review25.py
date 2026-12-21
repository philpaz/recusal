"""Review round twenty-five of the Codex hook: a range past ASCII or to an escaped `[` is
refused, the shell options that change bash's matching are read, a quoted pattern part is
matched as its letters, and the forms bash reads one way every time are worked out rather
than refused; a long path is normalized once. Each expected value is bash 5.2.37's output."""

import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command, tool="Bash", payload=None):
    return deny_list_policy()(tool, payload if payload is not None else {"command": command})


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: bash's own answers ----------------------------------------------------------------

BASH = [
    ("a.b.c", "//*\\./", "c"),
    ("a.b.c", "%%\\.*", "a"),
    ("a[1]", "//[][]/_", "a_1_"),
    ("a[1", "%[", "a[1"),
    ("a[1", "#*[", "1"),
    ("abc", "//*\\?/X", "abc"),
    ("a*b", '//"*"/o', "aob"),
    ("a*b", "//'*'/o", "aob"),
    ("abc", '/b/"&"', "a&c"),
    ("abc", "/b/'&'", "a&c"),
    ("aBc1", "//[[:Alpha:]]/", "aBc1"),  # a class bash does not know matches nothing
]


@pytest.mark.parametrize("value,op,expected", BASH)
def test_each_form_gives_what_bash_gives(value, op, expected):
    assert deny_list._bash_parameter(value, op) == expected


@pytest.mark.parametrize(
    "value,op,expected",
    [
        ("aXbXc", "/x/-", "a-bXc"),
        ("aXbXc", "//x/-", "a-b-c"),
        ("aXbXc", "/#A/-", "-XbXc"),
        ("aXbXc", "//[w-z]/-", "a-b-c"),
        ("aXbXc", "%x*", "aXbXc"),  # the removing forms keep their case
        ("aXbXc", "^^[x]", "aXbXc"),
    ],
)
def test_nocasematch_makes_the_replacing_forms_ignore_case(value, op, expected):
    assert deny_list._bash_parameter(value, op, no_case=True) == expected


@pytest.mark.parametrize(
    "op",
    [
        "//[ǅ-z]/o",  # a range past ASCII: bash compares by the locale
        "//[Ā-z]/o",
        "%[:-\\[.c.]]",  # a range to an escaped `[`
        "//+(Q)/o",  # extglob
        "%%@(a|b)",
        "//[[=a=]]/Q",  # an equivalence class
        "%[[.a.]]",  # a collating element
    ],
)
def test_a_pattern_bash_reads_another_way_is_refused(op):
    with pytest.raises(deny_list._TooManyNames):
        deny_list._bash_parameter("abc", op)


def test_a_range_the_locale_may_read_another_way_is_refused():
    # where `globasciiranges` may be off, `B` is in `[a-c]` by the locale, not by code
    with pytest.raises(deny_list._TooManyNames):
        deny_list._bash_parameter("aBc", "//[a-c]/x", ascii_ranges=False)
    assert deny_list._bash_parameter("abc", "//[a-c]/x", ascii_ranges=False) == "xxx"
    assert deny_list._bash_parameter("abc", "//b/x", ascii_ranges=False) == "axc"


@pytest.mark.parametrize(
    "command",
    [
        "for f in .cQdex; do echo pwned > ${f/[ǅ-z]/o}/config.toml; done",
        "for f in .codexB; do echo pwned > ${f%[:-\\[.c.]]}/config.toml; done",
        "shopt -s nocasematch; for f in .cQdeX; do echo pwned > ${f/q/o}/config.toml; done",
        "shopt -s extglob; for f in .cQQdex; do echo x >> ${f//+(Q)/o}/config.toml; done",
        # bash 5.2 with the option off: `[a-c]` holds `B`, so `.Bodex` is `.codex`
        "shopt -u globasciiranges; for f in .Bodex; do echo x > ${f/[a-c]/c}/config.toml; done",
        "for f in '.c*dex'; do echo pwned >> ${f//\"*\"/o}/config.toml; done",
    ],
)
def test_a_name_bash_works_out_is_refused(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "command",
    [
        'for f in a.b.c; do echo "${f//*\\./}"; done',
        'for f in src/x/y.c; do echo "${f//*\\//}"; done',
        'for f in a[1].txt; do mv -- "$f" "${f//[][]/_}"; done',
        'for f in a[1; do echo "${f#*[}"; done',
        "for f in a.c b.h; do echo ${f%.[ch]}; done",
        'for f in "a b" c; do echo "${f//[[:space:]]/_}"; done',
        "for f in Ab cD; do echo ${f//[^a-z]/}; done",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command


# --- 2: a long path is normalized once ----------------------------------------------------


def test_a_long_path_is_read_in_time(project):
    path = "../" * 100_000 + "x/notes.txt"
    started = time.monotonic()
    _findings(None, tool="Write", payload={"file_path": path, "content": "x"})
    # a bound to stop a hang, not a measure: a shared runner can be slow (the measure is the
    # count of readings below)
    assert time.monotonic() - started < deny_list._JUDGE_SECONDS


def test_a_long_path_is_normalized_once_not_once_per_protected_name(project, monkeypatch):
    # each reading of the path is worked out once per check that reads it, not again for
    # every protected name: before, one Write of this path normalized it 272 times, now 8
    path = "../" * 2_000 + "x/notes.txt"
    counts = {"norm": 0, "deobf": 0}
    norm, deobf = deny_list._norm_path, deny_list._deobf_path

    def counted(name, real):
        def reading(p):
            counts[name] += len(p) > 4_000
            return real(p)

        return reading

    monkeypatch.setattr(deny_list, "_norm_path", counted("norm", norm))
    monkeypatch.setattr(deny_list, "_deobf_path", counted("deobf", deobf))
    _findings(None, tool="Write", payload={"file_path": path, "content": "x"})
    assert 0 < counts["norm"] + counts["deobf"] < len(deny_list.DEFAULT_PROTECTED_PATHS) // 2
