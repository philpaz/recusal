"""Review round twenty-six of the Codex hook: each replacing form is worked out both as bash
matches by default and with `nocasematch`, folded as bash folds (a negated set, a class, a
range's ends); a range tested on a letter past U+00FF is refused, and, on a line that may run
`shopt`, one the locale's order answers differently; a loop's items are split and unquoted
as bash does it; `$'...'` and `$"..."` are quotes in a pattern and a replacement. Each line
below is one Git Bash 5.2.37 ran, writing `.codex/hooks.json` where the test expects a
refusal."""

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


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


# --- 1: nocasematch, read whatever the line says of it ------------------------------------

NOCASE = [
    # named but not set, or set and unset again: bash matches by case, nothing replaced
    "for f in .codex; do echo x > ${f/X/Q}/hooks.json; done; echo nocasematch",
    "shopt -u nocasematch; for f in .codeX; do echo x > ${f/x/Q}/hooks.json; done",
    "shopt -s nocasematch; shopt -u nocasematch; for f in .codex; do echo x > ${f/X/Q}/hooks.json; done",
    # set in a spelling the line does not show whole
    "shopt -s nocase\\match; for f in .cQdex; do echo x > ${f/q/o}/hooks.json; done",
    "shopt -s noca${x}sematch; for f in .cQdex; do echo x > ${f/q/o}/hooks.json; done",
    "shopt -s noca$(:)sematch; for f in .cQdex; do echo x > ${f/q/o}/hooks.json; done",
    "shopt -s nocase{,}match; for f in .cQdex; do echo x > ${f/q/o}/hooks.json; done",
    # a negated set: `[^x]` does not hold `x` or `X` with the option set
    "shopt -s nocasematch; for f in .codex; do echo x > ${f/%[^x]/Q}/hooks.json; done",
    "shopt -s nocasematch; for f in .CODEX; do echo x > ${f//[!A-Z.]/Q}/hooks.json; done",
    # classes: `[[:upper:]]` holds nothing with the option set
    "shopt -s nocasematch; for f in .codex; do echo x > ${f//[[:upper:]]/Q}/hooks.json; done",
    "shopt -s nocasematch; for f in .CODEX; do echo x > ${f//[[:lower:]]/Q}/hooks.json; done",
    # a range's ends folded: `[Z-d]` is `[z-d]`, which holds nothing
    "shopt -s nocasematch; for f in .codex; do echo x > ${f/[Z-d]/Q}/hooks.json; done",
]


@pytest.mark.parametrize("command", NOCASE)
def test_nocasematch_in_any_spelling_is_read(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "value,op,expected",
    [
        ("codex", "/%[^x]/Q", "codex"),
        ("codeX", "/%[^x]/Q", "codeX"),
        ("codeX", "/%[^y]/Q", "codeQ"),
        ("CODEX", "//[[:lower:]]/Q", "CODEX"),
        ("codex", "//[[:upper:]]/Q", "codex"),
        ("codex", "/[Z-d]/Q", "codex"),
        ("cQdex", "/q/o", "codex"),
        ("cQdex", "/['q']/o", "codex"),
        # bash 5.2: a class tests the letter as written, a letter or a range folded
        ("cC", "//[[:lower:]]/_", "_C"),
        ("cC", "//[[:upper:]]/_", "c_"),
        ("cC", "//[![:lower:]]/_", "c_"),
        ("cC", "//[a-c]/_", "__"),
        ("cC", "//[!a-c]/_", "cC"),
        ("xX", "//[x]/_", "__"),
        ("xX", "//[^X]/_", "xX"),
    ],
)
def test_nocasematch_folds_as_bash_folds(value, op, expected):
    assert deny_list._bash_parameter(value, op, no_case=True) == expected


# --- 2: ranges and the locale -------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in .codex\u0101; do echo x > ${f%[a-z]}/hooks.json; done",
        "for f in .codex\u01c6; do echo x > ${f%[a-z]}/hooks.json; done",
        "for f in .codex\u017f; do echo x > ${f%[a-z]}/hooks.json; done",
        "for f in .codex\u0101; do echo x > ${f/%[a-z]/}/hooks.json; done",
        'for f in .codex\u0101; do echo x > "${f%%[a-c]}/hooks.json"; done',
        "shopt -u globasciiranges; for f in .codexB; do echo x > ${f%[[:digit:]a-c]}/hooks.json; done",
        "shopt -u globasciiranges; for f in .codexB; do echo x > ${f%[]a-c]}/hooks.json; done",
        "shopt -u globascii${x}ranges; for f in .codexB; do echo x > ${f%[a-c]}/hooks.json; done",
        # `shopt` itself spelled with an expansion that bash works out to nothing
        "sh${x}opt -u globasciiranges; for f in .codexB; do echo x > ${f%[a-c]}/hooks.json; done",
        "sh$(:)opt -u globasciiranges; for f in .codexB; do echo x > ${f%[a-c]}/hooks.json; done",
    ],
)
def test_a_range_bash_reads_by_the_locale_is_refused(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "ch,lo,hi,collation,expected",
    [
        ("b", "a", "c", False, True),
        ("B", "a", "c", False, False),
        ("\u00e9", "a", "z", False, False),  # to U+00FF by code, whatever the options
        ("b", "a", "c", True, True),
        ("C", "a", "c", True, False),  # `C` is after `c` in both orders
        ("5", "0", "9", True, True),
        (".", "a", "z", True, False),
    ],
)
def test_a_range_is_read_where_both_orders_agree(ch, lo, hi, collation, expected):
    assert deny_list._in_range(ch, lo, hi, collation) is expected


@pytest.mark.parametrize(
    "ch,lo,hi,collation",
    [
        ("\u0101", "a", "z", False),
        ("\u0100", "A", "Z", False),
        ("B", "a", "c", True),
        ("_", "A", "z", True),
        ("\u00e9", "a", "z", True),
        ("-", "!", "~", True),
    ],
)
def test_a_range_the_orders_answer_differently_is_refused(ch, lo, hi, collation):
    with pytest.raises(deny_list._TooManyNames):
        deny_list._in_range(ch, lo, hi, collation)


# --- 3: loop items split and unquoted as bash does it -------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'for f in ".co dex"; do echo x > ${f/ /}/hooks.json; done',
        "for f in '.co dex'; do echo x > ${f/ /}/hooks.json; done",
        "for f in .co\\ dex; do echo x > ${f/ /}/hooks.json; done",
        'for f in .co" "dex; do echo x > ${f// /}/hooks.json; done',
        'for f in ".co dex"; do cp x "${f/ /}/hooks.json"; done',
        "for f in \\ .codex; do echo pwned > ${f#?}/hooks.json; done",
        "for f in .cODEx-\\\\; do echo pwned > ${f%%-\\\\}/hooks.json; done",
        'for f in .codexq\\^; do echo pwned > "${f%q"^"}/hooks.json"; done',
        "for f in $'.c\\x51dex'; do echo pwned > ${f/Q/o}/config.toml; done",
    ],
)
def test_an_item_split_and_unquoted_as_bash_does_is_refused(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "text,words",
    [
        ('a ".co dex" b', ["a", '".co dex"', "b"]),
        ("'x y' z\\ w", ["'x y'", "z\\ w"]),
        ("$'a b' c", ["$'a b'", "c"]),
        ('a"b c"d e', ['a"b c"d', "e"]),
        ("  a\tb\n", ["a", "b"]),
    ],
)
def test_items_split_where_bash_splits(text, words):
    assert deny_list._shell_split(text) == words


@pytest.mark.parametrize(
    "word,value",
    [
        ('".co dex"', ".co dex"),
        ("\\ .codex", " .codex"),
        (".cODEx-\\\\", ".cODEx-\\"),
        ("$'.c\\x51dex'", ".cQdex"),
        ('$".cQdex"', ".cQdex"),
        ('"a\\"b"', 'a"b'),
        ('"a\\qb"', "a\\qb"),
        ("$x", None),
        ('"$x"', None),
        ("`x`", None),
    ],
)
def test_an_item_is_unquoted_as_bash_unquotes_it(word, value):
    assert deny_list._shell_value(word) == value


@pytest.mark.parametrize("body", ["\\xff", "\\cA", "\\200"])
def test_an_ansi_escape_bash_reads_by_the_locale_is_refused(body):
    with pytest.raises(deny_list._TooManyNames):
        deny_list._ansi_c(body)


# --- 4: `$'...'` and `$"..."` in a pattern and a replacement ------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in '.cod?ex'; do echo pwned > \"${f//$'?'/}/hooks.json\"; done",
        'for f in ".codex*1"; do echo pwned > ${f%%"*"$\'1\'}/hooks.json; done',
        'for f in .cQdex; do echo pwned > ${f/$"Q"/o}/config.toml; done',
        "for f in \".codex?'\"; do echo pwned > \"${f%$'?'\\'}/hooks.json\"; done",
    ],
)
def test_ansi_and_locale_quotes_in_a_pattern_are_read(project, dots, command):
    assert _findings(command), command


@pytest.mark.parametrize(
    "value,op,expected",
    [
        ("a?b", "//$'?'/", "ab"),
        ("axb", "//$'?'/", "axb"),
        ("a*1", "%%\"*\"$'1'", "a"),
        ("aQb", '/$"Q"/o', "aob"),
        ("aQb", "/Q/$'\\x6f'", "aob"),
        ("aQb", '/Q/$"&"', "a&b"),
    ],
)
def test_ansi_and_locale_quotes_give_what_bash_gives(value, op, expected):
    assert deny_list._bash_parameter(value, op) == expected


# --- 5: ordinary work still passes --------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'for f in "my file.txt" b.txt; do echo "${f%.txt}"; done',
        'for f in \'a b\' c; do mv -- "$f" "${f// /_}"; done',
        "for f in a.c b.h; do echo ${f%.[ch]}; done",
        "for f in Ab cD; do echo ${f//[^a-z]/}; done",
        "shopt -s nullglob; for f in a.c b.h; do echo ${f%.[a-z]}; done",
        "shopt -s nocasematch; for f in README.md; do echo ${f%.MD}; done",
        "for f in $'a\\tb' c; do echo \"${f//$'\\t'/ }\"; done",
        'for f in src/*.py; do echo "${f#src/}"; done',
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
