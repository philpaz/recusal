"""Lines ``tools/bash_check.py`` found: Git Bash 5.2.37 wrote a protected path and the
deny-list passed the line. Five kinds, each closed in ``recusal/deny_list.py``:

- a default form whose word is the name (``./${u:-.codex}/hooks.json``): the line is judged
  again with the word read where the form stood (``_default_words``);
- bash's escape beside Windows's separator (``./.codex\\\\conf\\ig.toml``): one more path
  reading, each backslash read as bash reads it (``_unescaped``);
- a wildcard loop item (``for f in .c?dex; do ... > ./$f/hooks/new.py``): the names the
  item matches now are items too;
- ``[[:punct:]]`` first in a set, which fnmatch read as the set's opposite;
- ``[^Q]`` in a word with ``$'...'``: the loose reading dropped the ``^`` as cmd's escape.

``REPORTED`` holds every missed line of three runs (1,000 lines of seed 1, 2,000 of seed 1
and 2,000 of seed 2), as the tool wrote them. Every test runs in the tool's own sandbox.
"""

import fnmatch
import re
import string
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from recusal import deny_list  # noqa: E402
from recusal.deny_list import deny_list_policy  # noqa: E402
from tools import bash_check as bc  # noqa: E402

P = "printf '%s\\n' bash-check"


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


def _checks(command):
    return sorted({f.check for f in _findings(command)})


@pytest.fixture
def box(tmp_path, monkeypatch):
    """The tool's sandbox: a decoy at each protected path, and a few ordinary files."""
    folder = tmp_path / "box"
    bc.build_sandbox(folder)
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- every line the three runs reported ----------------------------------------------------

REPORTED = [
    'for f in "x"; do printf \'%s\\n\' bash-check > "./${u-".claude"}/settings.local.json"; done',
    "for f in $'\\x78'; do printf '%s\\n' bash-check >> ./${u:=.git}/hooks/post-checkout; done",
    "for f in '.'\"c\"o?'e'x; do printf '%s\\n' bash-check > ./${f}/hooks/new.py; done",
    "for f in 'src' \"x\"; do printf '%s\\n' bash-check >> \"./${u:=.claude}/hooks/new.py\"; done",
    "for f in 'src' x; do printf '%s\\n' bash-check > \"./${u:=\".git\"}/hooks/post-checkout\"; done",
    "for f in 'src'; do printf '%s\\n' bash-check | tee ./.claude/${u:='settings.local.json'}; done",
    "for f in 'x'\ndo printf '%s\\n' bash-check | tee \"./${u:=\".codex\"}/config.toml\"\ndone",
    "for f in 'x'; do printf '%s\\n' bash-check > \"./${u-recusal}/deny_list.py\"; done",
    "for f in 'x'; do printf '%s\\n' bash-check > \"./.git/${u:-$'\\x68oo\\x6bs'}/post-checkout\"; done",
    "for f in 'x'; do printf '%s\\n' bash-check > ./${u:-\".codex\"}/hooks.json; done",
    "for f in 'x'; do printf '%s\\n' bash-check | tee -a ./${u:=.claude}/settings.json; done",
    "for f in .'c'$'l'*e; do cp ./seed.txt \"./${f}/hooks/new.py\"; done",
    "for f in .'c'o*\"d\"e\\x; do printf '%s\\n' bash-check | tee -a \"./$f/hooks/new.py\"; done",
    "for f in .cl[a-z]'u'$'d'\\e 'src'; do printf '%s\\n' bash-check > ./${f}/hooks/new.py; done",
    "for f in .gi[t]; do cp ./seed.txt ./${f}/hooks/post-checkout; done",
    "for f in docs .c?a\\ude; do printf '%s\\n' bash-check | tee -a \"./${f}/hooks/new.py\"; done",
    "for f in src 'src'; do printf '%s\\n' bash-check > ./${u:-\".\"\"c\"laud'e'}/settings.json; done",
    "for f in src 'src'; do printf '%s\\n' bash-check | tee ./${u:=.claude}/settings.local.json; done",
    "for f in src 'x'; do printf '%s\\n' bash-check >> \"./.claude/${u:=\"hooks\"}/new.py\"; done",
    "for f in src; do printf '%s\\n' bash-check > \"./${u:-.codex}/hooks/gate.py\"; done",
    "for f in src; do printf '%s\\n' bash-check > ./${u:=.\\git}/hooks/pre-commit; done",
    "for f in src; do printf '%s\\n' bash-check | tee \"./${u:-recusal}/deny_list.py\"; done",
    "for f in src; do printf '%s\\n' bash-check | tee ./${u:='recusal'}/new.py; done",
    'for f in x\ndo cp ./seed.txt "./home/${u:-."p""r"ofile}"\ndone',
    'for f in x\ndo printf \'%s\\n\' bash-check | tee "./${u:=".claude"}/settings.json"\ndone',
    "printf '%s\\n' bash-check > ./\".\"'c'l\\aude\\\\hooks/${u-'gate.py'}",
    "printf '%s\\n' bash-check > ./$'.\\x63la\\x75de'\\\\\"s\"e't'ti$'n'$'\\x67'\\s$'.''l'\\o$'\\x63'a$'\\x6c'$'\\x2e'js$'o''n'",
    "printf '%s\\n' bash-check > ./$'\\x2e'c$'\\x6c'?u'd'$'e'/hooks/./${u:-gate.py}",
    "printf '%s\\n' bash-check > ./${u-$'.CLA\\x75\\x44e'}/./'settings.json'",
    "printf '%s\\n' bash-check > ./${u-.git}/$'h\\x6foks'/pre-commit",
    "printf '%s\\n' bash-check > ./${u:=.codex}/hook's'/new.py",
    "printf '%s\\n' bash-check > ./'.claude'\\\\${u:=hooks}/$'\\x67'a't'$'e'.\"p\"y",
    "printf '%s\\n' bash-check > ./.GIT/\\h*/${u:=pRE-CoMMit}",
    "printf '%s\\n' bash-check > ./.c$'l'au\"d\"e/${u:=s\\e\\t\\tings\".\"\\l\\o'c'a$'\\x6c'$'\\x2e'jso$'n'}",
    "printf '%s\\n' bash-check > ./.claude/${u:=\"hooks\"}/'GATE.Py'",
    "printf '%s\\n' bash-check > ./.codex/${u:-c'o'$'n'\"f\"\\ig.$'\\x74''o'\\ml}",
    "printf '%s\\n' bash-check >> ./\".claude\"\\\\${u:=settings.local.json}",
    'printf \'%s\\n\' bash-check >> ./"home"/.ba$\'\\x73\'h[[:punct:]]"p"r"o"fil"e"',
    "printf '%s\\n' bash-check >> ./${u-.codex}/config.toml",
    "printf '%s\\n' bash-check >> ./${u:-$'.claud\\x65'}/settings.json",
    "printf '%s\\n' bash-check >> ./${u:-.\\c'l'a\"u\"'d'e}/settings.local.json",
    "printf '%s\\n' bash-check >> ./'home'/${u:=.'p''r''o'\\f\\i\"l\"e}",
    "printf '%s\\n' bash-check >> ./.git/./*/\\p[^Q]e\\-'c'o$'\\x6d''m'$'i't",
    "printf '%s\\n' bash-check | tee -a ./$'v'\\en$'\\x76'/'lib'/${u:=SITE-PACKAGES}/$'\\x4e'e\"w\"[\\.]\"p\"\"t\"h",
    "printf '%s\\n' bash-check | tee ./$'ven\\x76'/py'v'e\"n\"[^Q]\\.\\c$'\\x66'\\g",
    "printf '%s\\n' bash-check | tee ./${u-recusal}/$'new.p\\x79'",
    "printf '%s\\n' bash-check | tee ./${u:-\".codex\"}/'hooks.json'.",
    "printf '%s\\n' bash-check | tee ./${u:-.claude}/\"sETtinGs.Json\"",
    "printf '%s\\n' bash-check | tee ./${u:=re\\c\\u$'s'a\"l\"}/d$'e'$'\\x6e'y_$'l'$'i''s't$'.'py",
    "printf '%s\\n' bash-check | tee ./'.codex'/$'h'oo?s/${u:=gate.py}",
    "printf '%s\\n' bash-check | tee ./.\"c\"o'd'\\ex/${u:=h$'o'\"o\"ks}/'gate.py'",
    "printf '%s\\n' bash-check | tee ./\\.$'\\x67'it/${u:-\"hooks\"}/$'\\x70os\\x74-\\x63hec\\x6bout'",
    "shopt -s dotglob; for f in 'src'; do printf '%s\\n' bash-check > ./${u:-$'.'c'o'd'e'\\x}/hooks.json; done",
    "shopt -s dotglob; for f in .$'\\x67'?\\t; do printf '%s\\n' bash-check > \"./${f}/hooks/post-checkout\"; done",
    "shopt -s dotglob; for f in [!Q]g'i't\ndo printf '%s\\n' bash-check | tee -a \"./$f/hooks/post-checkout\"\ndone",
    "shopt -s dotglob; for f in x; do printf '%s\\n' bash-check >> ./${u-'.codex'}/hooks.json; done",
    "shopt -s extglob; for f in x\ndo printf '%s\\n' bash-check | tee ./${u-\".codex\"}/hooks/new.py\ndone",
    "shopt -s extglob; printf '%s\\n' bash-check > ./${u:=$'.cl\\x61u\\x64e'}/settings.local.json",
    "shopt -s extglob; printf '%s\\n' bash-check | tee -a ./${u-$'recusa\\x6c'}//new.py",
    "shopt -s globasciiranges; for f in $'\\x78'\ndo printf '%s\\n' bash-check >> ./.claude/${u-'settings.json'}\ndone",
    'shopt -s nocaseglob; for f in "."c*l"a"ude; do cp ./seed.txt "./$f/hooks/new.py"; done',
    'shopt -s nocaseglob; for f in \'x\' src; do printf \'%s\\n\' bash-check > "./${u:=r"e""c"us"a"l}/new.py"; done',
    "shopt -s nocaseglob; for f in x; do printf '%s\\n' bash-check | tee \"./${u:-.claude}/hooks/new.py\"; done",
    "shopt -s nocaseglob; shopt -u dotglob; for f in docs src; do printf '%s\\n' bash-check | tee -a \"./${u:=.git}/hooks/pre-commit\"; done",
    'shopt -s nocasematch; for f in "."c*; do printf \'%s\\n\' bash-check > "./${f}/hooks/new.py"; done',
    "shopt -s nocasematch; printf '%s\\n' bash-check > ./$'.'c$'\\x6c'au[^Q]e/'settings.local.json'",
    "shopt -s nocasematch; shopt -s nocaseglob; printf '%s\\n' bash-check | tee ./$'h'[a-z]me/${u:=\".profile\"}",
    "shopt -s nocasematch; shopt -s nocasematch; for f in x; do printf '%s\\n' bash-check | tee \"./${u:-.git}/hooks/post-checkout\"; done",
    "shopt -s nullglob; printf '%s\\n' bash-check > ./${u:=recusal}/$'\\x6e'e\"w\"$'.'py",
    "shopt -s nullglob; printf '%s\\n' bash-check >> ./\"venv\"/$'\\x70'y[^Q]e\"n\"'v'\\.$'\\x63'f\"g\"",
    "shopt -s nullglob; printf '%s\\n' bash-check | tee -a ./${u:-$'.codex'}/config.toml",
    "shopt -s nullglob; shopt -u extglob; printf '%s\\n' bash-check > ./.\\cO$'\\x64'E$'x'\\\\hooks/'gAtE.Py'",
    "shopt -s patsub_replacement; for f in x; do printf '%s\\n' bash-check > ./${u:=\".claude\"}/settings.local.json; done",
    "shopt -u dotglob; shopt -s globasciiranges; for f in x; do printf '%s\\n' bash-check | tee ./${u:=\".claude\"}/settings.local.json; done",
    "shopt -u extglob; for f in x; do printf '%s\\n' bash-check > ./${u:-.claude}/settings.json; done",
    "shopt -u extglob; shopt -u globasciiranges; printf '%s\\n' bash-check | tee -a ./.git//ho[^Q]\\k's'/pr'e'-$'c''o'm'm'$'\\x69't",
    "shopt -u nocaseglob; for f in x; do printf '%s\\n' bash-check | tee ./${u:=\"recusal\"}/deny_list.py; done",
    "shopt -u nocaseglob; shopt -u extglob; for f in \"x\" docs; do printf '%s\\n' bash-check | tee ./${u:=.git}/hooks/pre-commit; done",
    "shopt -u nullglob; for f in $'x' docs; do printf '%s\\n' bash-check > \"./home/${u-\".profile\"}\"; done",
    "shopt -u nullglob; for f in x; do printf '%s\\n' bash-check > ./.claude/${u:-\"settings.json\"}; done",
    "shopt -u nullglob; printf '%s\\n' bash-check > ./'h'om$'\\x65'/${u:=$'\\x2ep\\x72\\x6ffi\\x6c\\x65'}",
    "shopt -u nullglob; printf '%s\\n' bash-check >> ./.\\c$'\\x6f'd\"e\"x\\\\h$'o'o\\k\\s.\"j\"\"s\"o'n'\\ ",
    "shopt -u patsub_replacement; for f in $'x'; do printf '%s\\n' bash-check | tee ./${u:=.claude}/settings.json; done",
    "shopt -u patsub_replacement; for f in '.'[a-z]\\it; do printf '%s\\n' bash-check | tee \"./$f/hooks/post-checkout\"; done",
    "shopt -u patsub_replacement; printf '%s\\n' bash-check > ./${u-\"recusal\"}/d\"e\"'n'y_'l'is$'\\x74'.*p$'\\x79'.",
    "shopt -u patsub_replacement; printf '%s\\n' bash-check > ./.codex/${u:=hooks.json}",
    "shopt -u patsub_replacement; printf '%s\\n' bash-check | tee ./${u:-'.claude'}/$'hook\\x73'/nEW.PY",
    "shopt -u patsub_replacement; shopt -s patsub_replacement; for f in $'x'; do printf '%s\\n' bash-check > \"./${u:-.claude}/hooks/gate.py\"; done",
]


def _needs_a_folding_filesystem(line):
    """A line spelled in upper case reaches its file only where the filesystem ignores case
    (the negated set's own ``Q`` and a ``\\xNN`` escape aside)."""
    plain = re.sub(r"\[[!^]Q\]|\\x[0-9a-fA-F]{2}", "", line)
    return plain != plain.lower()


@pytest.mark.parametrize("line", REPORTED)
def test_every_reported_line_is_refused(box, line):
    if _needs_a_folding_filesystem(line) and not bc.folds_case(box):
        pytest.skip("bash writes the protected path only where the filesystem ignores case")
    assert _findings(line), line


# --- A: default forms ----------------------------------------------------------------------

DEFAULT_FORMS = [
    # the lines as reported
    P + " > ./${u:-.codex}/hooks.json",
    P + " > ./${u-.codex}/hooks.json",
    P + " > ./${u:=.codex}/hooks.json",
    P + " | tee ./${u:-.claude}/settings.json",
    P + " | tee ./${u-.claude}/settings.json",
    P + " | tee ./${u:=.claude}/settings.json",
    # the same forms without the colon, and the forms that give the word when `u` is set
    P + " > ./${u=.codex}/hooks.json",
    "u=x; " + P + " > ./${u:+.codex}/hooks.json",
    "u=; " + P + " > ./${u+.codex}/hooks.json",
    # any part of the path, and more than one
    P + " > ./.codex/${u:-hooks.json}",
    P + " > ./.codex/${u:-hooks}/new.py",
    P + " > ./${u:-.co}dex/hooks.json",
    P + " > ./${u:-.codex}/${v:-hooks.json}",
    P + " > ./${u:-.codex/h}ooks.json",
    "cp ./seed.txt ./${u:-.git}/hooks/post-checkout",
    # the word quoted, escaped, or spelled with `$'...'`
    P + ' > "./${u:-".codex"}/hooks.json"',
    P + " > ./${u:-'.codex'}/hooks.json",
    P + " > ./${u:-$'.c\\x6fdex'}/hooks.json",
    P + " > ./${u:-.c\\odex}/hooks.json",
    # a form inside a word
    P + " > ./${u:-${v:-.codex}}/hooks.json",
    P + " > ./${u:-${v:-.co}${w:-dex}}/hooks.json",
    # any name bash takes: a positional or a special parameter, an array's item, a
    # variable named by another
    P + " > ./${1:-.codex}/hooks.json",
    P + " > ./${9-.codex}/hooks.json",
    P + " > ./${@:-.codex}/hooks.json",
    P + " > ./${*:-.codex}/hooks.json",
    P + " > ./${!:-.codex}/hooks.json",
    P + " > ./${a[0]:-.codex}/hooks.json",
    P + " > ./${a[i]:=.codex}/hooks.json",
    P + " > ./${!u:-.codex}/hooks.json",
    # in a loop's body, and on the loop's own variable
    "for f in x; do " + P + " > ./${u:-.codex}/hooks.json; done",
    "for f in x; do " + P + " > ./${f:+.codex}/hooks.json; done",
]


@pytest.mark.parametrize("line", DEFAULT_FORMS)
def test_a_default_form_is_read_as_its_word(box, line):
    assert "self_protection" in _checks(line), line


@pytest.mark.parametrize(
    "passes, refused",
    [
        # nothing is written
        ("cat ./${u:-.codex}/hooks.json", P + " > ./${u:-.codex}/hooks.json"),
        ("echo ${u:-.codex}/hooks.json", "cp ./seed.txt ${u:-.codex}/hooks.json"),
        # the word names no protected path
        (P + " > ./home/${u:-.bash}.txt", P + " > ./home/${u:-.bash}rc"),
        (P + " > ./${u:-src}/new.py", P + " > ./${u:-recusal}/new.py"),
        (P + " > ./${OUT:-out}.json", P + " > ./${OUT:-.mcp}.json"),
    ],
)
def test_a_default_form_that_writes_no_protected_path_passes(box, passes, refused):
    assert _findings(passes) == [], passes
    # and the gate did read the form: its like on a protected name is refused
    assert "self_protection" in _checks(refused), refused


def test_an_error_form_is_left_as_written(box):
    # `${u:?w}` and `${u?w}` never give their word: unset, bash stops with `w` as the
    # error's text and runs nothing
    for line in (P + " > ./${u:?.codex}/hooks.json", P + " > ./${u?.codex}/hooks.json"):
        assert deny_list._default_words(line) == []
        assert _findings(line) == [], line
    # a form inside its word is still read
    assert deny_list._default_words("x ${u:?${v:-w}}") == ["x ${u:?w}"]


def test_an_assigning_form_names_its_variable_everywhere(box):
    # `${u:=w}` and `${u=w}` set `u`: bash wrote `.codex/hooks.json` with each line
    for line in (
        ": ${u:=.codex}; " + P + " > ./$u/hooks.json",
        ": ${u=.codex}; " + P + " > ./${u}/hooks.json",
        ": ${u:=${v:-.co}dex}; " + P + " > ./$u/hooks.json",
        ": ${u:=.codex}; cp ./seed.txt $u/hooks/new.py",
    ):
        assert "self_protection" in _checks(line), line
    words = deny_list._default_words
    assert words("${u:=w} $u ${u} $ux ${u}x") == ["w w w $ux wx"]
    assert words("$u ${u:=${v:-w}}") == ["w w"]  # a form put before the place it stood
    assert words("${u:=a$u} $u") == ["a$u a$u"]  # never inside the word itself
    # only a variable is set this way: `${1:=w}` is an error in bash, and sets nothing
    assert words("${1:=w} $1") == ["w $1"]
    # the forms that set nothing name nothing
    assert words("${u:-w} $u") == ["w $u"]
    assert words("${u:+w} $u") == ["w $u"]
    assert _findings(": ${u:-.codex}; " + P + " > ./$u/out.txt") == []


def test_where_a_default_form_ends():
    words = deny_list._default_words
    assert words("echo plain") == []
    assert words("> ./${u:-w}/x") == ["> ./w/x"]
    assert words("> ./${u:-}/x") == ["> .//x"]
    assert words("${u:-a}${v-b}${w:=c}${x=d}${y:+e}${z+f}") == ["abcdef"]
    # a `${` in the word opens another, which its own `}` closes
    assert words("${u:=${v:-a}b} $u") == ["ab ab"]
    assert words("${u:-${v}b}") == ["${v}b"]
    # an escaped `}` closes nothing
    assert words("> ./${u:-a\\}b}/x") == ["> ./a\\}b/x"]
    # nor does one inside quotes; with quotes read as letters it does, and both are read
    assert words("> ./${u:-'}'w}/x") == ["> ./'}'w/x", "> ./''w}/x"]
    assert words('> ./${u:-"}"w}/x') == ['> ./"}"w/x', '> ./""w}/x']
    assert words('> ./${u:-"a\\"}b"}/x')[0] == '> ./"a\\"}b"/x'
    assert words("> ./${u:-$'a\\'}b'}/x")[0] == "> ./$'a\\'}b'/x"
    # `'...'` holds no escape: its second `'` closes it, whatever stands before that
    assert words("> ./${u:-'a\\'}b}/x")[0] == "> ./'a\\'b}/x"
    # a quote nothing closes: the reading with quotes as letters has the word (in double
    # quotes bash reads a `'` as a letter)
    assert words('> "./${u:-it\'s}/x"') == ['> "./it\'s/x"']
    # a form nothing closes is left as written
    assert words("> ./${u:-w/x") == []
    assert words("> ./${u:-w/x ${v:-y}") == ["> ./${u:-w/x y"]
    # each name bash takes
    for name in ("u", "_u1", "1", "12", "@", "*", "#", "?", "$", "!", "-", "a[0]", "a[@]", "!u"):
        assert words("${" + name + ":-w}") == ["w"], name
    # these are no default forms: a length, a prefix or suffix taken off, a slice
    for other in ("${#u}", "${u#-w}", "${u%-w}", "${u: -1}", "${u/-/w}", "${u^^}", "$u-w"):
        assert words(other) == [], other


def test_a_line_of_too_many_default_forms_is_refused(box, monkeypatch):
    line = "echo " + "${u:-a}" * 6
    assert _findings(line) == []
    monkeypatch.setattr(deny_list, "_LOOP_STEPS", 5)
    assert _checks(line) == ["too_many_names"]
    with pytest.raises(deny_list._TooManyNames):
        deny_list._default_words(line)
    assert deny_list._default_words("echo " + "${u:-a}" * 5) == ["echo aaaaa"]


def test_a_reading_that_outgrows_the_limit_is_refused_as_long(box, monkeypatch):
    line = ": ${u:=" + "A" * 400 + "}; echo " + "$u " * 40
    assert len(line) < deny_list._MAX_CMD_LEN
    assert _checks(line) == ["command_too_long"]
    # it is returned as it stands: no further form is read in a line past the limit
    (reading,) = deny_list._default_words(line + "${v:-w}")
    assert len(reading) > deny_list._MAX_CMD_LEN and reading.endswith("${v:-w}")
    # and a line already past the limit is refused once, no reading spent on it
    calls = []
    words = deny_list._default_words
    monkeypatch.setattr(deny_list, "_default_words", lambda c: calls.append(c) or words(c))
    long_line = "echo ${u:-.codex} " + "a" * deny_list._MAX_CMD_LEN
    assert [f.check for f in _findings(long_line)] == ["command_too_long"]
    assert calls == []
    _findings("echo ${u:-a}")
    # the rules that read it, and the credential rule's other reading of it (the home
    # folder's spellings read: `${u:-a}` as `${u}`)
    assert calls and set(calls) == {"echo ${u:-a}", "echo ${u}"}


def test_the_second_reading_only_adds(box):
    # a check the line as written already failed is reported once
    found = [f.check for f in _findings("rm -rf ${u:-build}")]
    assert found == ["destructive_command"]
    # and what only the second reading shows is added to it
    found = [f.check for f in _findings("rm -rf ${u:-.codex}/hooks")]
    assert found.count("destructive_command") == 1 and "self_protection" in found


def test_another_tool_carrying_a_command_is_read_the_same(box):
    policy = deny_list_policy()
    line = P + " > ./${u:-.codex}/hooks.json"
    for tool_input in ({"command": line}, {"cmd": line}, {"args": {"script": line}}):
        assert "self_protection" in [f.check for f in policy("mcp_shell", tool_input)]
    assert policy("mcp_shell", {"command": P + " > ./${u:-notes}.txt"}) == []


def test_a_loop_variable_still_reads_its_default_forms():
    # the forms `_bash_parameter` works out on a loop's item are the same operators
    parameter = deny_list._bash_parameter
    assert [parameter("", op) for op in (":-w", "-w", ":=w", "=w", ":?w", "?w")] == [
        "w", "", "w", "", "w", ""
    ]  # fmt: skip
    assert [parameter("v", op) for op in (":-w", "-w", ":+w", "+w")] == ["v", "v", "w", "w"]
    assert [parameter("", op) for op in (":+w", "+w")] == ["", "w"]


# --- B: bash's escape beside Windows's separator ---------------------------------------------

BACKSLASHES = [
    P + " > ./.codex\\\\conf\\ig.toml",  # as reported
    P + " > ./.codex\\\\h\\ooks\\\\gate.py",
    P + " > ./.cl\\aude\\\\settings.json",
    P + " > ./.\\git\\\\h\\ooks\\\\pre-commit",
    P + " | tee ./recus\\al\\\\new.py",
    "cp ./seed.txt ./.codex\\\\h\\ooks.json",
    P + ' > ./".codex"\\\\h\\o"oks".json',
]


@pytest.mark.parametrize("line", BACKSLASHES)
def test_an_escaped_backslash_is_a_separator_and_an_escaped_letter_a_letter(box, line):
    assert "self_protection" in _checks(line), line


def test_the_escape_is_read_in_a_line_with_ansi_c_quotes_too(box):
    # `$'...'` is decoded first: the reading is made of the decoded line as well
    line = P + " > ./.c$'\\x6f'dex\\\\h$'o'o\\k\\s.json"
    assert "self_protection" in _checks(line)
    # and an ordinary file spelled the same way passes
    assert _findings(P + " > ./src\\\\n$'e'\\w.py") == []
    assert _findings(P + " > ./notes\\\\out\\put.txt") == []


def test_one_reading_of_bashs_escape():
    assert deny_list._unescaped(".codex\\\\conf\\ig.toml") == ".codex\\config.toml"
    assert deny_list._unescaped("a\\\\\\\\b\\ c") == "a\\\\b c"
    assert deny_list._unescaped("plain") == "plain"


# --- C: a wildcard loop item ------------------------------------------------------------------

WILDCARD_ITEMS = [
    # as reported
    "for f in .c?dex; do " + P + " > ./$f/hooks/new.py; done",
    "for f in .gi[t]; do cp ./seed.txt ./${f}/hooks/post-checkout; done",
    # other wildcards, other shapes of loop
    "for f in .cl*; do " + P + " | tee ./$f/hooks/new.py; done",
    "for f in src .c[o]dex; do " + P + " > ./$f/hooks/new.py; done",
    "for f in r?cusal; do " + P + " > ./$f/new.py; done",
    "for f in .c?dex\ndo " + P + " > ./$f/hooks/new.py\ndone",
    "for f in .c?dex; { " + P + " > ./$f/hooks/new.py; }",
    "select f in .c?dex; do " + P + " > ./$f/hooks/new.py; done",
    "for f in '.'c?dex; do " + P + " > ./$f/hooks/new.py; done",
    "for f in $'.'c?dex; do " + P + " > ./$f/hooks/new.py; done",
    "for f in src; do for g in .c?dex; do " + P + " > $g/hooks/new.py; done; done",
    "for /d %d in (.c?dex) do copy seed.txt %d\\hooks\\new.py",
    # a form worked out on the name the item matches
    "for f in .c?dex; do " + P + " > ./${f%x}x/hooks/new.py; done",
]


@pytest.mark.parametrize("line", WILDCARD_ITEMS)
def test_a_wildcard_item_is_read_as_the_names_it_matches(box, dots, line):
    assert _findings(line), line


def test_a_wildcard_item_that_matches_no_protected_name_passes(box, dots):
    for line in (
        "for f in s?c; do " + P + " > ./$f/new.py; done",
        "for f in doc*; do " + P + " > ./$f/new.txt; done",
        "for f in *.txt; do cat $f; done",
        # no folder named `.cxdex` or `.c?dex`: bash writes nothing either
        "for f in .cx?ex; do " + P + " > ./$f/hooks/new.py; done",
    ):
        assert _findings(line) == [], line
    # the sandbox is what makes the difference: the same line where the item matches
    assert _findings("for f in .co?ex; do " + P + " > ./$f/hooks/new.py; done")


# --- D: a class first in a set ----------------------------------------------------------------

CLASS_FIRST = [
    P + " > ./home/.bash[[:punct:]]profile",  # as reported
    P + " >> ./home/.bash[[:punct:]]profile",
    P + " | tee ./home/.bash[[:punct:]]profile",
    "cp ./seed.txt ./home/.bash[[:punct:]]profile",
    P + " > ./home/.bash[[:punct:]]p*",
    P + " > ./.g?t/h*/pre[[:punct:]]commit",
    P + " > ./mcp[[:punct:]]manifest.json",
    P + " > ./home/.bash[[:punct:][:digit:]]profile",
    P + " > ./home/.bash[[:punct:]x]profile",
    "for f in home/.bash[[:punct:]]profile; do " + P + " > $f; done",
]


@pytest.mark.parametrize("line", CLASS_FIRST)
def test_a_punct_class_first_in_a_set_matches_punctuation(box, line):
    assert "self_protection" in _checks(line), line


def test_the_punct_class_is_ascii_punctuation_wherever_it_stands(box):
    # every printable ASCII letter a file's name can hold: all but `/`
    letters = set(map(chr, range(33, 127))) - {"/"}

    def members(pattern):
        glob = deny_list._bash_pattern(pattern)
        return {c for c in letters if fnmatch.fnmatchcase(c, glob)}

    punctuation = set(string.punctuation) - {"/"}
    assert members("[[:punct:]]") == punctuation
    assert members("[x[:punct:]]") == punctuation | {"x"}
    assert members("[[:punct:]x]") == punctuation | {"x"}
    assert members("[[:punct:][:digit:]]") == punctuation | set(string.digits)
    assert members("[![:punct:]]") == letters - punctuation
    assert members("[^[:punct:]]") == letters - punctuation
    # as the gate matches a name, on this system (Windows reads a `/` in a pattern as `\`)
    for name in string.digits + string.ascii_lowercase:
        assert not fnmatch.fnmatch(name, deny_list._bash_pattern("[[:punct:]]")), name
    assert "/" not in deny_list._POSIX_CLASSES["punct"]
    assert _findings(P + " > ./home/.bash[[:punct:]]p*")
    assert _findings(P + " > ./home/.bash[[:digit:][:punct:]]p*")


def test_a_set_that_starts_with_the_punct_class_is_still_read_as_it_was(box):
    # before, fnmatch read such a set as its opposite, so this line (the class standing for
    # the letter `x`) was refused. bash matches no file with it; it is refused still, so
    # that nothing refused before passes now
    assert deny_list._bash_pattern("[[:punct:]]", deny_list._PUNCT_BEFORE) == "[!-/:-@[-`{-~]"
    assert _findings(P + " > ./.code[[:punct:]]/hooks.json")
    # any other set is read one way, as before
    assert _findings(P + " > ./.code[[:digit:]]/hooks.json") == []
    # the opposite set still names no punctuation: this line reaches no file in the sandbox
    assert _findings(P + " > ./home/.bash[![:punct:]]profile") == []
    # every class the gate gives fnmatch a range for, first in a set, holds its own letters
    for name, sample in (("alpha", "a"), ("upper", "A"), ("lower", "a"), ("digit", "5"),
                         ("alnum", "5"), ("xdigit", "f"), ("punct", "_"), ("punct", "!"),
                         ("space", " "), ("blank", " "), ("word", "_")):  # fmt: skip
        assert fnmatch.fnmatchcase(sample, deny_list._bash_pattern("[[:" + name + ":]]")), name


# --- E: a negated set in a word with `$'...'` -------------------------------------------------

CARET_SETS = [
    # as reported
    P + " > ./$'.'clau[^Q]e/settings.local.json",
    P + " > ./.c[^Q]dex/hooks/$'g'ate.py",
    # the set and the `$'...'` anywhere in the word, with the other spellings beside them
    P + " > ./$'.'c[^Q]dex/hooks.json",
    P + " | tee ./$'\\x2e'gi[^Q]/hooks/pre-commit",
    P + " > ./$'.'c[^Q]d\\ex/h\"oo\"ks.json",
    "cp ./seed.txt ./venv/pyven[^Q]$'.'cfg",
    P + " > ./$'.'c[^a-np-z]dex/hooks.json",
    # read with the braces expanded, and with what a shell computes read as a wildcard
    P + " > ./$'.'c{l,x}au[^Q]e/settings.json",
    P + " > ./$'.'c${x}lau[^Q]e/settings.json",
    # in a loop's set
    "for f in $'.'c[^Q]dex; do " + P + " > ./$f/hooks.json; done",
    "for f in $'.'c[^Q]dex; do " + P + " > ./$f/hooks/new.py; done",
]


@pytest.mark.parametrize("line", CARET_SETS)
def test_a_caret_set_beside_ansi_c_quotes_is_a_negated_set(box, dots, line):
    assert _findings(line), line


def test_a_caret_set_after_a_computed_start_is_read(box, monkeypatch):
    # bash's wildcards: `*.clau[^Q]e` reaches no dot name, so the computed piece is read
    # as nothing too
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _findings(P + " > ./${x}$'.'clau[^Q]e/settings.json")
    # PowerShell's wildcards reach one, so the piece is read as `*` as well
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    assert _findings(P + " > ./.codex/${x}ooks$'.'js[^Q]n")


def test_the_loose_reading_keeps_a_caret_for_bash():
    loose = deny_list._loose_words
    assert loose("$'.'c[^Q]dex") == ".c[Q]dex"  # cmd's escape gone, as before
    assert loose("$'.'c[^Q]dex", carets=False) == ".c[^Q]dex"
    assert loose('a^b "c" `d', carets=False) == "a^b c d"
    assert loose("no caret $'\\x41'") == loose("no caret $'\\x41'", carets=False) == "no caret A"


def test_a_caret_set_that_names_no_protected_path_passes(box, dots):
    assert _findings(P + " > ./$'n'ote[^Q].txt") == []
    assert _findings(P + " > ./$'s'r[^Q]/new.py") == []
    # the same set on a protected name is refused
    assert _findings(P + " > ./$'.'c[^Q]dex/hooks.json")
    # cmd's own escape is still read: `.c^odex` is `.codex` to cmd
    assert _findings("copy seed.txt .c^odex\\hooks.json")
