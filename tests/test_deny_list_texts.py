"""Where the texts of a shell line end, for the gate's reader of credential stores.

The reader (``recusal/_credentials.py``) splits a line at its quotes, and knows no escaped
quote outside quotes, no comment after a command and no here-document, and it takes the word
after ``A= `` for the value. ``deny_list._InStep`` writes the line back with its texts where the
shell has them, and the reader is given that line too, last, where nothing refuses the call.
An ordinary line that 0.23.0 let through is let through as it is written back, too, but for
the costs ``CHANGELOG.md`` states: what one of those quotes or an empty value hid is refused
for what the same line without it is refused for (from the home folder itself, ``echo it\\'s;
cat ../README.md``; behind a quote, a wildcard that could match any item of the root), and a
command in backticks where the same in ``$( )`` is (from the home folder, ``a=`cat
../notes.txt` ``).

Its one rule: where it is not sure where a text or a command ends, it reads on and gives
what it finds, never leaves it out. Locked here, as tables: each form that hid a read in
0.23.0 is refused, and the same line with an ordinary file passes; a text that spells a read
and runs nothing stays a text; what is past its bounds is refused; 0.23.0's reader is given
what it was given in 0.23.0 and nothing more.

No line is run and no store is opened: the gate judges text. HOME, USERPROFILE and
CODEX_HOME point at a temporary folder."""

import builtins
import itertools
import json
import os
import random
import re
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest

from recusal import _credentials, _credentials_0230, deny_list, settings
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

READ = "credential_read"
#: the read each line of the tables holds, and one of an ordinary file
STORE = "cat ~/.aws/credentials"
PS_STORE, PS_FILE = "gc ~/.aws/credentials", "gc README.md"
#: the same by a relative path: ``~`` and a full path were read in some of the lines below
NEAR, NEAR_FILE = "cat ../.npmrc", "cat ../notes.txt"

SHAPES = {
    "bash": lambda line: (deny_list_policy(), "Bash", {"command": line}),
    "codex": lambda line: (
        deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS),
        "Bash",
        {"command": line},
    ),
    "mcp": lambda line: (deny_list_policy(), "mcp__shell__run", {"cmd": line}),
}


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    """A project below the gate's home folder; the tests stand in it."""
    root = tmp_path / "users" / "me" / "proj"
    root.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(root.parent))
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_HOME", str(root.parent / ".codex"))
    monkeypatch.chdir(root)
    return root


def _found(line, shape="bash"):
    policy, tool, payload = SHAPES[shape](line)
    return [f.check for f in policy(tool, payload) if not f.passed]


def _powershell(line):
    return [f.check for f in deny_list_policy()("PowerShell", {"command": line}) if not f.passed]


# --- a quote the reader miscounted ----------------------------------------------------------

#: the one form below whose quote is one to bash too: it never closes
OPENS_A_TEXT = "a `#` after an escaped blank, then an apostrophe"
#: what stands before the read, by what it is: in 0.23.0 each hid the read after it, of any
#: store by any path; the three that give a name nothing hid only ``.npmrc`` by a relative path.
#: Bash runs each but ``OPENS_A_TEXT``
BEFORE_A_READ = {
    "an escaped apostrophe": "echo it\\'s; {}",
    "an apostrophe in a quoted word, bash's way": "echo 'don'\\''t'; {}",
    "an escaped double quote": 'echo \\"; {}',
    "$'...' with an escaped quote": "echo $'\\''; {}",
    "$'...' with one in a word": "printf '%s' $'it\\'s'; {}",
    "an apostrophe in a comment": "ls # it's\n{}",
    "a double quote in a comment": 'ls # say "hi\n{}',
    "an open `${` in a comment": "ls # ${{\n{}",
    OPENS_A_TEXT: "echo a\\ # b'c; {}",
    "an apostrophe, then a `#` after an escaped blank": "echo it\\'s; echo a\\ #; {}",
    "an apostrophe, then a `#` after an escaped blank that begins a word": (
        "echo it\\'s; echo \\ #; {}"
    ),
    "an apostrophe, then a `#` a joined line's word goes on with": "echo it\\'s; ls a\\\n#; {}",
    "an escaped apostrophe, then the `#` of an expansion": "echo it\\'s ${{a/ #/b}}; {}",
    "a value before it": "x=$'\\''; a=$({})",
    "unquoted backticks in what a name is given": "a=`{}`",
    "backticks in quotes in a command another holds": 'echo $(printf %s "`{}`")',
    "the same in a text": 'echo "$(printf %s "`{}`")"',
    "nothing given to a name": "LC_ALL= {}",
    "nothing given on a line of its own": "export A=\n{}",
    "nothing given, then a blank": "a= ; {}",
}
#: and what stands before it where 0.23.0 read on already
ALREADY_READ = {
    "an apostrophe in a here-document": "printf x <<E\nit's\nE\n{}",
    "one in a here-document no shell expands": "printf x <<'E'\nit's\nE\n{}",
    "one in a here-document with tabs": "printf x <<-E\n\tit's\n\tE\n{}",
    "a quote in a command a text runs": 'echo "$(echo \'"\')"; {}',
}
#: a real comment ends with its line: nothing after it on that line is run
COMMENTS = [
    "echo a # b'c; {}",
    "echo a\\\\ # b'c; {}",
    "echo a \\\n# b'c; {}",
    "ls # ${{x}} ${{; {}",
    "ls # {}",
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", COMMENTS)
def test_what_a_comment_holds_is_not_read_and_the_next_line_is(shape, line):
    # written back, the line is there up to its comment, and the comment is not
    for shell in (True, False) if shape == "mcp" else (True,):
        written = deny_list._InStep(line.format(NEAR), shell).written
        assert written.split()[0] == line.split()[0]
        assert "#" not in written and NEAR not in written
    assert _found(line.format("x") + "\n" + NEAR_FILE, shape) == []
    assert _found(line.format("x") + "\n" + NEAR, shape) == [READ]


#: the same for a PowerShell line
BEFORE_A_POWERSHELL_READ = {
    "an apostrophe in a comment": "gci # it's\n{}",
    "a folder's end in a text": 'gci "src\\"; {}',
    "a folder's end in a value": '$d = "C:\\"; {}',
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", BEFORE_A_READ)
def test_a_read_after_a_quote_the_reader_miscounts_is_refused(monkeypatch, shape, form):
    line = BEFORE_A_READ[form]
    assert _found(line.format(NEAR), shape) == [READ]
    assert _found(line.format(NEAR_FILE), shape) == []
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials_0230,))
    assert _found(line.format(NEAR), shape) == []  # what 0.23.0 let through


@pytest.mark.parametrize("after", ["echo 'x'", 'echo "x"', "echo it\\'s", "ls # it's"])
@pytest.mark.parametrize("form", sorted({*BEFORE_A_READ, *ALREADY_READ} - {OPENS_A_TEXT}))
def test_a_read_between_two_such_quotes_is_refused(form, after):
    """A quote after the read could close what the one before it is taken to open. (In
    ``OPENS_A_TEXT`` it does, to bash too: the read is a text there.)"""
    line = {**BEFORE_A_READ, **ALREADY_READ}[form]
    assert _found(line.format(NEAR + "; true") + "\n" + after) == [READ]
    assert _found(line.format(NEAR_FILE + "; true") + "\n" + after) == []


#: a backslash before a line's end joins the two lines: a name goes on, or the command does
JOINED = {
    "in a store's name": ("cat ../.np\\\nmrc", "cat ../no\\\ntes.txt"),
    "before it, after an escaped apostrophe": (
        "echo it\\'s; cat \\\n../.npmrc",
        "echo it\\'s; cat \\\n../notes.txt",
    ),
    "in a move before it": (
        "echo it\\'s; cd .\\\n.; cat .npmrc",
        "echo it\\'s; cd .\\\n.; cat notes.txt",
    ),
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", JOINED)
def test_a_name_that_goes_on_after_an_escaped_line_end_is_read_whole(monkeypatch, shape, form):
    store, ordinary = JOINED[form]
    assert _found(store, shape) == [READ]
    assert _found(ordinary, shape) == []
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials_0230,))
    assert _found(store, shape) == []  # what 0.23.0 let through


@pytest.mark.parametrize("reader", [_credentials_0230, _credentials], ids=["0.23.0's", "own"])
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", ALREADY_READ)
def test_a_read_0230_found_after_such_a_quote_is_still_refused(monkeypatch, shape, form, reader):
    """By each of the two readers alone."""
    monkeypatch.setattr(deny_list, "_STORE_READERS", (reader,))
    assert _found(ALREADY_READ[form].format(NEAR), shape) == [READ]
    assert _found(ALREADY_READ[form].format(NEAR_FILE), shape) == []


#: a here-document that a command may run, or hand to one that does: its lines are commands
GIVEN_TO_A_COMMAND = [
    "bash <<'E'\necho it\\'s\n{}\nE",
    "sudo bash <<'E'\necho it\\'s\n{}\nE",
    "cat <<'E' | ssh host\necho it\\'s\n{}\nE",
    "cat <<'E' | tee run.sh\necho it\\'s\n{}\nE",
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", GIVEN_TO_A_COMMAND)
def test_a_read_in_a_here_document_a_command_is_given_is_refused(monkeypatch, shape, line):
    assert _found(line.format(NEAR), shape) == [READ]
    assert _found(line.format(NEAR_FILE), shape) == []
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials_0230,))
    assert _found(line.format(NEAR), shape) == []  # what 0.23.0 let through


@pytest.mark.parametrize("form", BEFORE_A_POWERSHELL_READ)
def test_a_powershell_read_after_a_quote_the_reader_miscounts_is_refused(form):
    line = BEFORE_A_POWERSHELL_READ[form]
    assert _powershell(line.format(PS_STORE)) == [READ]
    assert _powershell(line.format(PS_FILE)) == []


# --- the line written back --------------------------------------------------------------------

#: a line, whether it is read as bash's, and how it is written back: the same to the shell but
#: for a letter in place of a quote that is one, and a command that no shell would run read on
WRITTEN = [
    ("echo it\\'s \\\"; make", True, "echo it_s _; make"),
    ("ls a\\\nb", True, "ls ab"),
    ("echo $'it\\'s'; make", True, "echo $'it_s'; make"),
    ("ls # it's\nmake", True, "ls \nmake"),
    ('echo "$(ls # x)"; make', True, 'echo "$(ls # x)"; make'),
    ("ls ${a/ #/b}; make", True, "ls ${a/ #/b}; make"),
    ("cat <<E > f; ls\nit's\nE\nmake", True, "cat  > f; ls\n\nmake"),
    ("bash <<-'E'\n\tls 'a'\n\tE\nmake", True, "bash \n\tls 'a'\n\n\nmake"),
    ("cat <<E\nit's", True, "cat \nits"),
    ("cat <<E | sh x\nls 'a'\nE", True, "cat  | sh x\nls 'a'\n\n"),
    ("tee >(sh) <<E\nls 'a'\nE", True, "tee >(sh) \nls 'a'\n\n"),
    ("cat $(ls) <<E\nls 'a'\nE", True, "cat $(ls) \nls 'a'\n\n"),
    ("A= make; export B=; chmod go= f", True, "A='' make; export B=''; chmod go= f"),
    # a value ends where its word does
    ("a=1; (A= make)", True, "a=1; (A='' make)"),
    ("A=1 echo `a`", True, "A=1 echo `a`"),
    ('a=`date`; b="`date +\\"%H\\"`"', True, "a=$(date); b=\"$(date +'%H')\""),
    ('echo "$(grep -r "it\'s $b" src)"', True, "echo \"$(grep -r 'it_s '$b src)\""),
    (
        'echo "$(case $x in a) echo "b";; esac; make)"',
        True,
        "echo \"$(case $x in a; echo 'b';; esac; make)\"",
    ),
    ('echo "$( (ls); echo "c"; make)"', True, "echo \"$( (ls); echo 'c'; make)\""),
    # a command in backticks: written `$( )` only where the reader does not read it as it is
    ("echo it\\'s `a`.", True, "echo it_s `a`."),
    ('echo "use `a`. **`b`.** `c`.d"', True, 'echo "use $(a)_. **$(b)_.** $(c).d"'),
    ("echo `echo \\$a`", True, "echo `echo \\$a`"),
    ("echo `ls it\\'s`", True, "echo $(ls it_s)"),
    ("echo `echo \\`a\\``", True, "echo $(echo $(a))"),
    ("echo $(b `a`)", True, "echo $(b $(a))"),
    ('echo $(b "`a`")', True, 'echo $(b "$(a)")'),
    ('echo "`a "b"`"', True, "echo \"$(a 'b')\""),
    ("a=`b`.c", True, "a=$(b).c"),
    ('a=`b`.; c="`d`."', True, 'a=$(b)_.; c="$(d)_."'),
    ("echo $(cat `a`.*)", True, "echo $(cat $(a).*)"),
    (
        "gh x <<'E'\nIt's `a`/`b`. Set `c` = `d`.\nE",
        True,
        "gh x \nIts `a`/`b`. Set `c` = $(d)_.\n\n",
    ),
    # letters beside a name: bare where they are the same to the shell so
    ('echo "$(x "$PWD/src")"', True, 'echo "$(x $PWD/src)"'),
    ('echo "$(x "~/$a" "$a*" "b")"', True, "echo \"$(x '~/'$a $a'*' 'b')\""),
    ("echo 'x; make", True, "echo x; make"),
    ('echo "x; make', True, "echo x; make"),
    ("echo `x; make", True, "echo x; make"),
    ("a=$(make", True, "a=$(make)"),
    # a comparison gives no name a value
    ("[[ $a =~ `b` ]]; [ $a != `b` ]", True, "[[ $a =~ `b` ]]; [ $a != `b` ]"),
    # nor is this one read as given: `test_deny_list_text_limits.py` pins the gap
    ("x=~`b`", True, "x=~`b`"),
    ("ls `'a`\"; make", False, "ls _a_; make"),
    ("gci <# it's #>; make", False, "gci ; make"),
    ("$a = @'\nit's\n'@; make", False, "$a = ''; make"),
    ('$a = @"\nsay "hi\n"@; make', False, "$a = ''; make"),
    ('gci "src\\"; make', False, "gci 'src\\'; make"),
    ('gci "$d\\"; make', False, 'gci "$d\\\\"; make'),
    ("A= make", False, "A= make"),
    ("gci # it's\nmake", False, "gci \nmake"),
]


@pytest.mark.parametrize(("line", "shell", "written"), WRITTEN)
def test_a_line_is_written_back_with_its_texts_where_the_shell_has_them(line, shell, written):
    """And the reader is given it where it is not the line as it stands."""
    assert deny_list._InStep(line, shell).written == written
    assert (written in deny_list._in_step(line, not shell)) == (written != line)


#: a comment in a command whose text no line's end closes, and PowerShell's two that hold a quote
READ_ALONE = [
    ("Bash", "echo it\\'s; echo \"$(ls # x)\"; {}; echo 'x'"),
    ("Bash", "echo it\\'s; a=$(ls # x); {}; echo 'x'"),
    ("PowerShell", "gci; <# it's #>; {}"),
    ("PowerShell", "$h = @'\nthe gate's own\n'@; gci \"src\\\"; {}; echo 'x'"),
]


@pytest.mark.parametrize(("tool", "line"), READ_ALONE)
def test_the_line_written_back_holds_the_read_by_itself(monkeypatch, tool, line):
    """The line as written may show the read too: here the one written back is read alone."""
    line = line.format(NEAR if tool == "Bash" else "gc ../.npmrc")
    written = deny_list._InStep(line, tool == "Bash").written
    monkeypatch.setattr(deny_list, "_in_step", lambda *line: [])
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    found = deny_list_policy()(tool, {"command": written})
    assert [f.check for f in found if not f.passed] == [READ]


# --- an ordinary line passes ------------------------------------------------------------------

#: each gives a name a value, or holds what the reader miscounts, before ordinary work, and
#: passed in 0.23.0. ``{}`` is a command, an ordinary one or a read
ORDINARY = [
    'a="$((secs / 60))"; {}',
    'n="$((secs / 60))m$((secs % 60))s"; {}',
    'a="$(cd .. && pwd)"; {}',
    'a="$(cd ../.. && pwd)"; {}',
    'a="$(echo $u / 60 | bc)"; {}',
    "export A= B=; {}",
    "make CC= x; {}",
    'n="$(( $(wc -l < n.txt) / 2 ))"; {}',
    'n="$(cat n.txt)"; {}',
    "v=\"$(python -c 'print(1 / 2)')\"; {}",
    'cd "$(dirname "$0")" && {}',
    'R="$(cd "$(dirname "$0")" && pwd)"; {}',
    'R=$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd); {}',
    'b="$(git rev-parse --abbrev-ref HEAD | tr / -)"; {}',
    'sh -c "echo $v=1 >> \\"$t\\""; {}',
    'for v in $l; do ssh host "echo $v=\\"$v\\" >> \\"$t\\""; done; {}',
    'echo "$k=\\"$v\\"" >> settings.txt; {}',
    "chmod u=rw,go= notes.txt; {}",
    "echo it\\'s; {}",
    "LC_ALL= sort n.txt; {}",
]
#: the same for PowerShell, also as Codex sends it, which calls every shell ``Bash``
POWERSHELL_ORDINARY = [
    '$m = "$($f.Length / 1MB) MB"; {}',
    '$m = "$([math]::Round($f.Length / 1MB, 2)) MB"; {}',
    '$m = "$((Get-Item n.txt).Length / 1KB) KB"; {}',
    "$m = (Get-Content n.txt).Count / 2; {}",
    '$m = @"\nit\'s $($s / 1KB) KB\n"@; {}',
    "$n = Get-Content n.txt; {}",
    '$d = "src\\"; {}',
    'bash -c "echo hi >> \\"$f\\""; {}',
    "gci # it's\n{}",
    # only as PowerShell's does the text end where it does there
    '$h = 1; gci "src\\"; {}; echo "x"',
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_line_passes_as_it_is_written_back(shape, line):
    for command in ("cat n.txt", "make", "sed s/a/b/ n.txt", "jq . a.json"):
        assert _found(line.format(command), shape) == [], command
    assert _found(line.format(STORE), shape) == [READ]


@pytest.mark.parametrize(
    "line",
    [
        'b=x; [ $b = README.md ]; grep -c "docs\\" / \\"README" n.txt',
        'sed -i "s/w(\\"\\$HOME = \'\\" + D + \\"\'\\")/w(c)/" n.txt',
    ],
)
def test_a_bash_line_that_sets_no_powershell_name_is_not_read_as_powershell(line):
    """A name stands before ``=`` there, and PowerShell would end the texts elsewhere."""
    assert _found(line) == []
    assert _found(line + "; " + STORE) == [READ]


@pytest.mark.parametrize("tool", ["PowerShell", "Bash"])
@pytest.mark.parametrize("line", POWERSHELL_ORDINARY)
def test_an_ordinary_powershell_line_passes_as_it_is_written_back(tool, line):
    policy = deny_list_policy()
    for command in ("gc n.txt", "npm test", "Get-Content src/a.txt"):
        found = [f.check for f in policy(tool, {"command": line.format(command)}) if not f.passed]
        assert found == [], command
    found = [f.check for f in policy(tool, {"command": line.format(PS_STORE)}) if not f.passed]
    assert found == [READ]


#: where the gate stands in the home folder itself, a lone `.` is that folder: a full stop after
#: a code span is not, nor is a folder's name in one value beside another
IN_THE_HOME_FOLDER = [
    "gh issue comment 9 --body-file - <<'EOF'\nUse `foo`.\nEOF",
    "gh issue comment 9 --body-file - <<'EOF'\nIt's `foo`.\nEOF",
    "gh issue comment 9 --body-file - <<'EOF'\nIt's `foo`/`bar`. Then `baz`.\nEOF",
    "gh issue comment 9 --body-file - <<'EOF'\nSet `x` = `y`.\nEOF",
    "git commit -F - <<'EOF'\nIt's `foo`.\nEOF",
    'python - <<\'E\'\ns = """Uses ``foo``."""\nE',
    'git commit -m "use `foo`."',
    'echo "use `foo`."',
    'echo "**Use `foo`.** Then `bar`, `baz`."',
    "echo it\\'s; echo `foo`.",
    "a=`foo`.; make",
    'P="$(cygpath -w "$PWD");$(cygpath -w "$PWD/src")" make',
    'P="$(cygpath -w "$PWD"):$(cygpath -w "$PWD/src")"; make',
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", IN_THE_HOME_FOLDER)
def test_a_full_stop_or_a_folders_name_is_no_read_of_the_home_folder(
    monkeypatch, project, shape, line
):
    for folder in (project.parent, project):
        monkeypatch.chdir(folder)
        assert _found(line, shape) == [], folder
        assert _found(line + "\n" + STORE, shape) == [READ], folder


@pytest.mark.parametrize("shape", SHAPES)
def test_a_move_to_a_folder_a_command_names_in_quotes_is_read_as_it_was(shape):
    """``cd "$(dirname "$0")/.."``: the quotes round ``$0`` are none of the text's."""
    for inner in ('"$0"', "$0", '"${BASH_SOURCE[0]}"'):
        line = f'cd "$(dirname {inner})/.." && '
        assert _found(line + "jq . a.json", shape) == [], inner
        assert _found(line + STORE, shape) == [READ], inner


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize(
    "line", ['export P="$(pwd)"', 'make X="$(pwd)"', 'P="$(pwd)" make', 'env P="$(pwd)" make']
)
def test_a_folders_name_given_in_quotes_is_no_read_of_it(monkeypatch, project, shape, line):
    """In the home folder itself ``$(pwd)`` is the home: a name, which reads nothing."""
    monkeypatch.chdir(project.parent)
    assert _found(line, shape) == []


@pytest.mark.parametrize("shape", SHAPES)
def test_a_mode_that_takes_a_permission_away_is_no_empty_value(shape):
    for mode in ("go=", "u=rw,go=", "600"):
        for command in ("chmod", "sudo chmod", "{ chmod"):
            end = "; }" if command[0] == "{" else ""
            assert _found(f"{command} {mode} ~/.ssh/id_rsa{end}", shape) == [], (command, mode)
            assert _found(f"{command} {mode} notes.txt{end}", shape) == [], (command, mode)
    for line in (
        "chmod go= ; {}",
        "chmod go= f; a= {}",
        'X="a chmod b" a= {}',
        "X=chmod a= {}",
    ):
        assert _found(line.format(NEAR), shape) == [READ], line
        assert _found(line.format(NEAR_FILE), shape) == [], line


def test_a_folder_that_ends_in_a_backslash_is_still_read():
    """Only a backslash that ends no name is left out of PowerShell's reading."""
    for folder in ("..\\", "~\\", "$HOME\\"):
        assert _powershell(f'Copy-Item "{folder}" D:\\x -Recurse') == [READ], folder
    assert _powershell('Copy-Item "src\\" D:\\x -Recurse') == []


# --- a text stays a text ----------------------------------------------------------------------

#: each spells a read and runs none. The same before and after: none was refused in 0.23.0
TEXTS = [
    'msg=\'a="$(cat $HOME/.npmrc)"\'; echo "$msg"',
    "echo 'a=\"$(cat $HOME/.npmrc)\"' >> notes.md",
    'a="\\`cat $HOME/.npmrc\\`"',
    "cat <<'E' > doc.md\na=\"$(cat $HOME/.npmrc)\"\nE",
    'body="$(cat <<E\nsee $HOME/.npmrc here\nE\n)"; echo "$body"',
    'body="$(cat <<\'E\'\nsee $HOME/.npmrc here\nE\n)"; echo "$body"',
    'ls # a="$(cat $HOME/.npmrc)"',
    'a="<(cat $HOME/.npmrc)"',
    "grep -n 'T=\"$(cat ' deploy.sh",
    'echo "it\'s in ~/.npmrc"',
    'git commit -m "read ~/.npmrc" && ls',
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", TEXTS)
def test_a_text_that_spells_a_read_and_runs_none_passes(shape, line):
    assert _found(line, shape) == []


# --- a name given nothing -----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["A", "LC_ALL", "a1"])
def test_only_a_name_given_nothing_takes_the_next_word_for_its_value(name):
    """``A= cat ../.npmrc`` passed in 0.23.0; after a value that is there, also an empty text,
    it was refused, and so was ``A= cat ~/.npmrc``."""
    for given in ("", "''", '""', "1"):
        assert _found(f"{name}={given} {NEAR}") == [READ], given
        assert _found(f"{name}={given} {NEAR_FILE}") == [], given


#: where a command may begin, and what may stand there before the name
EMPTY = [
    "true; A= {}",
    "true && A= {}",
    "true || A= {}",
    "true | A= {}",
    "(A= {})",
    "{{ A= {}; }}",
    "if A= {}; then true; fi",
    "if true; then A= {}; fi",
    "while A= {}; do true; done",
    "for i in 1; do A= {}; done",
    "! A= {}",
    "time A= {}",
    "A=1 B= {}",
    "A='x y' B= {}",
    'A="x y" B= {}',
    'A="$(date)" B= {}',
    'echo "$(A= {})"',
    "export A=; {}",
    "export A= B=; {}",
    "A=\n{}",
]


@pytest.mark.parametrize("line", EMPTY)
def test_a_name_given_nothing_hides_no_command_wherever_one_may_begin(line):
    assert _found(line.format(NEAR)) == [READ]
    assert _found(line.format(NEAR_FILE)) == []


def test_an_argument_that_ends_in_an_equals_sign_is_left_as_it_is():
    for line in (
        "chmod go= f",
        "make CC= x",
        "git -c a.b= s",
        "dd of= if=x",
        "find . -name x= -o y",
    ):
        assert deny_list._in_step(line, False) == [], line


@pytest.mark.parametrize(
    "line",
    [
        "LC_ALL= sort file",
        "IFS= read -r line",
        "while IFS= read -r line; do echo $line; done < notes.txt",
        "CGO_ENABLED= go build",
        "A=''; echo $A",
        "A=; echo ../.npmrc",
        "[ -z $A ] && A= && make",
        "curl 'http://x.example/?a= b'",
    ],
)
def test_an_ordinary_line_that_gives_a_name_nothing_passes(line):
    assert _found(line) == []


# --- not sure: read on --------------------------------------------------------------------------

#: no shell runs these as they stand; what follows is read all the same
UNSURE = {
    "a quote that never closes": "echo 'x; {}",
    "a double quote that never closes": 'echo "x; {}',
    "a command that never closes": 'a="$(true; {}',
    "a backtick that never closes": 'a="`true; {}',
    "a here-document that never ends": "printf x <<E\nit's\n{}",
}


@pytest.mark.parametrize("form", UNSURE)
def test_where_a_text_may_end_is_unsure_what_follows_is_read(form):
    assert _found(UNSURE[form].format(STORE)) == [READ]


# --- its bounds ------------------------------------------------------------------------------------


def test_a_line_past_the_depth_or_the_letters_is_refused_as_unread(monkeypatch):
    deep = 'a="' + "$(" * 30 + "true" + ")" * 30 + '"'
    with pytest.raises(deny_list._TooManyNames):
        deny_list._in_step(deep, False)
    (refusal,) = deny_list_policy()("Bash", {"command": deep})
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_MANY.key)
    line = 'a="$(date)"; echo "$a"'
    assert _found(line) == []
    monkeypatch.setattr(deny_list, "_TEXT_STEPS", 10)
    (refusal,) = deny_list_policy()("Bash", {"command": line})
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_MANY.key)


@pytest.mark.parametrize("shape", SHAPES)
def test_a_command_24_deep_is_read_and_one_25_deep_is_refused_as_unread(monkeypatch, shape):
    """How deep a command stands here is how many `$( )` it stands in. The name given nothing
    before it hides its store until the line is written back, so what names it is that reading.
    24 is the most: other caps (a line's length written back, the PowerShell reader's own)
    refuse some nests sooner."""

    def stores(depth, command):
        nest = "$(" * depth + "LC_ALL= " + command + ")" * depth
        policy, tool, payload = SHAPES[shape](f'echo "{nest}"')
        return [f.context.get("store") for f in policy(tool, payload) if not f.passed]

    for depth in (1, 23, 24):
        assert (stores(depth, NEAR), stores(depth, NEAR_FILE)) == (["npm"], []), depth
    unread = [_credentials.TOO_MANY.key]
    for depth in (25, 26):
        assert (stores(depth, NEAR), stores(depth, NEAR_FILE)) == (unread, unread), depth
    assert deny_list._TEXT_DEPTH == 24
    monkeypatch.setattr(deny_list, "_in_step", lambda line, powershell: [])
    assert stores(24, NEAR) == []


#: a command in a text of another, as each may hold one: what is written back of the inner one
#: has its quotes escaped once more by each around it
NESTS = {
    "an argument": 'printf %s "$({})"',
    "a value": 'export a="$({})"',
    "a case": 'case "$({})" in a) ls;; esac',
    "a loop's item": 'for f in "$({})"; do ls; done',
    "a default": 'echo "${{a:-$({})}}"',
}
#: what is miscounted before them, so that the line is written back
MISCOUNTED = {"an apostrophe": "echo it\\'s; ", "a here-document": "cat <<E\nit's\nE\n"}
#: a store after the nest, and three before it that only the PowerShell readings name
BESIDE_A_NEST = {
    "after": "{nest}; cat ../.npmrc",
    "added": "$a='../.np'; cat ($a+'mrc'); {nest}",
    "a format": "cat ('{{0}}/.npmrc' -f '..'); {nest}",
    "replaced": "cat ('../.xpmrc' -replace 'x','n'); {nest}",
}


def _nested(form, depth, inner="ls aaaa.py"):
    for _ in range(depth):
        inner = form.format(inner)
    return inner


@pytest.mark.parametrize("readers", ["both readers", "the gate's own alone"])
@pytest.mark.parametrize("before", MISCOUNTED)
@pytest.mark.parametrize("beside", BESIDE_A_NEST)
@pytest.mark.parametrize("tool", ["Bash", "PowerShell", "mcp__shell__run"])
def test_no_depth_of_texts_hides_a_store_beside_them(monkeypatch, readers, before, beside, tool):
    """Written back, a line whose texts stand 11 deep was past the length the PowerShell reader
    reads, which then gave no reading and no refusal: the store beside them passed."""
    if readers != "both readers":
        monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    policy = deny_list_policy()
    named = [["npm"], [_credentials.TOO_MANY.key]]
    if beside == "a format":
        # past an odd apostrophe the format is read outside its quotes: its `-f` is taken for a
        # program's option, and the `..` after it is the home folder. The line is refused, not by
        # the store's name
        named.append(["home"])
    # every depth, by one tool and the shipped readers; by the others, each side of the limits
    every = tool == "Bash" and readers == "both readers"
    for depth in range(1, 25) if every else (1, 4, 10, 11, 16, 24):
        line = BESIDE_A_NEST[beside].format(nest=_nested(NESTS["an argument"], depth))
        found = policy(tool, {"command": MISCOUNTED[before] + line})
        assert [f.context.get("store") for f in found if not f.passed][:1] in named, depth


#: judges each line of its input alone: the seconds it took, and the most memory, in MB, that
#: judging it once more held at one time
MEASURE = """
import json, sys, time, tracemalloc
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import deny_list_policy
policy = deny_list_policy()
for tool, line in json.load(sys.stdin):
    began = time.perf_counter()
    refused = [f.context.get("store") for f in policy(tool, {"command": line}) if not f.passed]
    took = time.perf_counter() - began
    tracemalloc.start()
    policy(tool, {"command": line})
    print(json.dumps([took, tracemalloc.get_traced_memory()[1] / 2**20, refused]), flush=True)
    tracemalloc.stop()
"""


@pytest.mark.parametrize("nest", [*NESTS, "backticks"])
def test_what_is_written_back_stays_within_a_lines_length_at_any_depth(nest):
    """0.05 s for a line whose texts stand 24 deep, not 2 to the 24 letters. Each line is
    judged in a process of its own for all of them, stopped where it does not answer."""
    lines, tools = [], ("Bash", "PowerShell", "mcp__shell__run")
    for depth in (4, 8, 16, 20, 24):
        if nest == "backticks":  # they stand once in a text here: each inner one is escaped
            line = 'a="`' + _nested(NESTS["a value"], depth).replace('"', '\\"') + '`"'
        else:
            line = _nested(NESTS[nest], depth)
        lines += [(tool, "echo it\\'s; " + line, depth) for tool in tools]
    root = os.path.dirname(os.path.dirname(os.path.abspath(deny_list.__file__)))
    ran = subprocess.run(
        [sys.executable, "-c", MEASURE, root],
        input=json.dumps([line[:2] for line in lines]),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    answers = [json.loads(answer) for answer in ran.stdout.splitlines()]
    assert len(answers) == len(lines)
    for (tool, line, depth), (took, held, refused) in zip(lines, answers):
        assert took < 1 and held < 60, (tool, line, took, held)
        # some shallow ones the reader of PowerShell reads to their end, and they pass
        assert refused == [_credentials.TOO_MANY.key] or (depth <= 8 and not refused), (tool, line)


def test_an_escaped_command_is_written_as_it_was_and_in_one_pass(monkeypatch):
    """A run of backslashes is read from its first one alone; from each of them, it wrote the
    same and took the square of the run in steps."""
    monkeypatch.setattr(deny_list, "_TEXT_IN_TWO", re.compile(r"(?!)"))  # the quotes alone
    drawn = random.Random(23)
    for _ in range(4000):
        run = "".join(
            drawn.choice(["\\" * drawn.randrange(1, 9), '"', '"', "a", " ", "\n", "'", "$(", ")"])
            for _ in range(drawn.randrange(24))
        )
        as_it_was = re.sub(r'(\\*)"', lambda m: m.group(1) * 2 + '\\"', run)
        assert deny_list._escaped(run) == as_it_was, run
    began = time.perf_counter()
    assert deny_list._escaped("\\" * 200_000) == "\\" * 200_000  # 20 billion steps, from each
    assert time.perf_counter() - began < 1


def test_a_part_written_back_past_a_lines_length_is_refused_before_it_is_made(monkeypatch):
    made = []
    escaped = deny_list._escaped
    monkeypatch.setattr(deny_list, "_escaped", lambda run: made.append(run) or escaped(run))
    with pytest.raises(deny_list._TooManyNames):
        deny_list._in_step("echo it\\'s; " + _nested(NESTS["an argument"], 24), True)
    assert made and max(map(len, made)) <= deny_list._MAX_CMD_LEN


_WINDOWS_HOME = pytest.mark.skipif(
    os.name != "nt",
    reason="a home on a drive letter cannot exist here; the drive step of _folder runs on "
    "Windows only",
)


@pytest.mark.parametrize("readers", ["both readers", "the gate's own alone"])
@pytest.mark.parametrize(
    "home, root",
    [
        # these two run on every system: a skip here would hide a home the gate does not see
        ("/home/me", "/"),
        ("/root", "/"),
        pytest.param("D:/home/me", "D:/", marks=_WINDOWS_HOME),
        pytest.param("D:/me", "D:/", marks=_WINDOWS_HOME),
    ],
)
def test_a_line_its_drives_make_too_long_is_refused_not_read_without_powershell(
    monkeypatch, readers, home, root
):
    """The folder a drive stands for is written where a line names it: past 4,096 letters the
    line then had no PowerShell reading, and the store only that names passed."""
    if readers != "both readers":
        monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    for name, value in (("HOME", home), ("USERPROFILE", home), ("CODEX_HOME", home + "/.codex")):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(os, "getcwd", lambda: home + "/proj")
    long = root + "srv/" + "a" * 300
    drives = "".join(
        f"New-PSDrive -Name {name} -PSProvider FileSystem -Root {folder}; "
        for name, folder in (("q", long), ("x", root))
    )
    line = drives + "cat ('x:/%s/.{0}' -f 'npmrc')" % home[len(root) :]
    for uses, store in ((0, "npm"), (5, "npm"), (14, "unread"), (20, "unread")):
        (refusal,) = deny_list_policy()("PowerShell", {"command": line + "; ls q:/x" * uses})
        assert (refusal.check, refusal.context["store"]) == (READ, store), uses
    # a line as long as written, with no drive in it to make it longer, passes
    assert deny_list_policy()("PowerShell", {"command": "ls " + "src/a.py " * 400}) == []


def test_the_test_above_runs_eight_cases_on_windows_and_four_elsewhere():
    """Counted from that test's own marks, so that no skip can quietly take its cases."""
    marks = test_a_line_its_drives_make_too_long_is_refused_not_read_without_powershell.pytestmark
    cases = list(itertools.product(*(m.args[1] for m in marks if m.name == "parametrize")))

    def skipped(case):
        own = [mark for value in case for mark in getattr(value, "marks", ())]
        return any(
            mark.name == "skip"
            or (mark.name == "skipif" and any((*mark.args, mark.kwargs.get("condition"))))
            for mark in [*marks, *own]
        )

    left_out = sum(map(skipped, cases))
    assert (len(cases) - left_out, left_out) == ((8, 0) if os.name == "nt" else (4, 4))


def test_a_line_too_long_for_its_powershell_reading_is_never_read_as_having_none():
    longest = "ls " + "a" * (deny_list._MAX_CMD_LEN - 3)
    assert deny_list._powershell_words(longest) == []
    for _ in range(2):
        with pytest.raises(deny_list._TooManyNames):
            deny_list._powershell_words(longest + "a")


@pytest.mark.parametrize("line", ["ls", "echo it\\'s; ls"])
def test_a_word_too_long_to_read_in_a_line_refuses_it(monkeypatch, line):
    """As written, and written back: a word a reading made too long is no path read as none."""
    assert _found(line) == []
    as_written, back = _credentials.named_as_written, line != "ls"

    def named(reading, *asked):
        if ("it_s" in reading) == back:
            _credentials.parts_of("a" * (_credentials.MAX_WORD + 1))
        return as_written(reading, *asked)

    monkeypatch.setattr(_credentials, "named_as_written", named)
    (refusal,) = deny_list_policy()("Bash", {"command": line})
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_LONG.key)


@pytest.mark.parametrize("readers", ["both readers", "the gate's own alone"])
@pytest.mark.parametrize(
    "tool, line",
    [
        ("Bash", "p=" + "./" * 1000 + "; cat $p$p$p../.npmrc"),
        ("Bash", "p=" + "./" * 1000 + "; q=$p$p; cat $q$p../.npmrc"),
        # PowerShell's own `$p = '...'` was refused already, for the length of its readings
        ("PowerShell", "p=" + "./" * 1000 + "; gc $p$p$p../.npmrc"),
        ("mcp__shell__run", "p=" + "./" * 1000 + '; cat "$p$p$p../.npmrc"'),
    ],
)
def test_a_word_its_values_make_too_long_to_read_is_refused(monkeypatch, readers, tool, line):
    if readers != "both readers":
        monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    assert [f.check for f in deny_list_policy()(tool, {"command": line})] == [READ]
    for short in (line.replace("./" * 1000, "./"), line.replace(".npmrc", "x.py", 1)):
        short = short.replace("./" * 1000, "./" * 9)
        found = [f.check for f in deny_list_policy()(tool, {"command": short})]
        assert found == ([READ] if ".npmrc" in short else [])


def test_a_tools_path_whose_target_is_too_long_to_read_is_refused(monkeypatch):
    read = {"file_path": "src/link"}
    assert deny_list_policy()("Read", read) == []
    real = os.path.realpath
    longer = os.path.abspath("a/" * _credentials.MAX_WORD)
    monkeypatch.setattr(
        os.path, "realpath", lambda p, **k: longer if str(p).endswith("link") else real(p, **k)
    )
    (refusal,) = deny_list_policy()("Read", read)
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_LONG.key)


PATCH = "*** Begin Patch\n*** {} File: {}\n+x\n*** End Patch"
#: every place a call can carry a word: the tool, its input, and whether the policy is Codex's
CARRIES_A_WORD = {
    "a Bash command": ("Bash", lambda w: {"command": f"cat {w}"}, False),
    "a Bash command's folder": ("Bash", lambda w: {"command": f"cd {w}; cat x"}, False),
    "a Bash value": ("Bash", lambda w: {"command": f"p={w}; cat $p"}, False),
    "a PowerShell command": ("PowerShell", lambda w: {"command": f"gc {w}"}, False),
    "a PowerShell value": ("PowerShell", lambda w: {"command": f"$p = '{w}'; gc $p"}, False),
    "a Codex command": ("Bash", lambda w: {"command": f"cat {w}"}, True),
    "a Write path": ("Write", lambda w: {"file_path": w, "content": "x"}, False),
    "an Edit path": ("Edit", lambda w: {"file_path": w, "old_string": "a"}, False),
    "a Read path": ("Read", lambda w: {"file_path": w}, False),
    "a notebook path": ("NotebookEdit", lambda w: {"notebook_path": w}, False),
    "a Glob pattern": ("Glob", lambda w: {"pattern": w}, False),
    "a Glob path": ("Glob", lambda w: {"pattern": "*", "path": w}, False),
    "a Grep pattern": ("Grep", lambda w: {"pattern": w, "path": "src"}, False),
    "a Grep path": ("Grep", lambda w: {"pattern": "x", "path": w}, False),
    "a Grep glob": ("Grep", lambda w: {"pattern": "x", "glob": w}, False),
    "a patch's new file": ("apply_patch", lambda w: {"command": PATCH.format("Add", w)}, True),
    "a patch's file": ("apply_patch", lambda w: {"command": PATCH.format("Update", w)}, True),
    "another host's patch": ("apply_patch", lambda w: {"command": PATCH.format("Add", w)}, False),
    "an MCP path": ("mcp__fs__read_file", lambda w: {"path": w}, False),
    "an MCP text": ("mcp__x__do", lambda w: {"note": w}, False),
    "an MCP command": ("mcp__shell__run", lambda w: {"cmd": f"cat {w}"}, False),
    "an MCP argument list": ("mcp__shell__run", lambda w: {"cmd": "cat", "args": [w]}, False),
}


@pytest.mark.parametrize("readers", ["both readers", "the gate's own alone"])
@pytest.mark.parametrize("place", CARRIES_A_WORD)
def test_a_word_too_long_to_read_is_answered_wherever_a_call_carries_it(
    monkeypatch, readers, place
):
    """Refused or passed, never an error: the host is given nothing but an answer."""
    if readers != "both readers":
        monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    tool, given, codex = CARRIES_A_WORD[place]
    policy = deny_list_policy(patch_tool=codex)
    for word in ("a" * 4097, "a" * 20000, "a/" * 2100 + "a", "~/" + "a" * 20000):
        refused = [f.check for f in policy(tool, given(word)) if not f.passed]
        if "patch's" in place:  # the whole path it lands on is longer than the gate reads
            assert refused == [READ], len(word)
        assert all(isinstance(check, str) for check in refused)


def test_a_settings_files_entry_too_long_to_read_is_answered(project):
    """The project's settings file, and the home folder's, each with such an entry."""
    for folder in (project, project.parent):
        for word in ("a" * 4097 + "/", "a" * 20000 + "/"):
            written = json.dumps({"version": 1, "protect": [word]})
            (folder / settings.SETTINGS_NAME).write_text(written, encoding="utf-8")
            policy = settings.settings_policy(str(project))
            for tool, given in (("Bash", {"command": "ls"}), ("Read", {"file_path": "x"})):
                assert all(isinstance(f.check, str) for f in policy(tool, given))
        (folder / settings.SETTINGS_NAME).unlink()


@pytest.mark.parametrize("raised", [deny_list._TooManyNames, deny_list._TooDeep])
def test_a_powershell_reading_not_made_leaves_the_line_unread(monkeypatch, raised):
    """The reading that looks for no name, when it alone is not made: it was passed over, and
    what only it would have named went unsaid."""
    line = "cat 'note's.txt"
    assert _found(line) == []
    as_made = deny_list._powershell_words

    def words(text, deadline=float("inf"), needles=(), *rest):
        if text == line and not needles:
            raise raised
        return as_made(text, deadline, needles, *rest)

    monkeypatch.setattr(deny_list, "_powershell_words", words)
    (refusal,) = deny_list_policy()("Bash", {"command": line})
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_MANY.key)


@pytest.mark.parametrize("before", ["", *MISCOUNTED.values()])
@pytest.mark.parametrize(
    "line",
    [
        'v="$(basename "$(dirname "$PWD")")"',
        'echo "$(basename "$(dirname "$(git rev-parse --git-dir)")")"',
        'echo "$(echo "$(echo "$(echo "$(date)")")")"',
        'if [ "$(wc -l < "$(ls | head -1)")" -gt 3 ]; then ls; fi',
        'for f in "$(basename "$(ls | head -1)")"; do echo "$f"; done',
        # nearly as long as a line may be, and longer written back, by a letter for each quote
        'echo "$(echo "' + "word " * 760 + '")"',
    ],
)
def test_ordinary_commands_in_each_others_texts_pass(before, line):
    assert _found(before + line) == []


def test_the_line_written_back_counts_against_the_lines_one_budget(monkeypatch):
    """The same line with a quote the reader miscounts is read twice: a budget of steps that
    holds the line once does not hold it twice."""
    moves = "cd d0 && cd .. && " * 6 + "make; echo "
    once, twice = moves + "its", moves + "it\\'s"
    spent, counted = [], _credentials.counted_work

    @contextmanager
    def counting():
        with counted() as work:
            yield work
            spent.append(work[0])

    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    monkeypatch.setattr(_credentials, "counted_work", counting)
    assert _found(once) == []
    alone = spent[-1]  # the call's last count holds all the work of its line
    assert alone > 0 and set(spent) == {alone}
    assert _found(twice) == []
    assert spent[-1] >= 2 * alone
    monkeypatch.setattr(_credentials, "WORK_BUDGET", alone * 3 // 2)
    assert _found(once) == []
    assert _found(twice) == ["too_much_work"]


@pytest.mark.parametrize(
    ("seconds", "as_written", "written_back"),
    [
        (14.0, [], []),
        (16.0, [READ], []),
        (29.0, [READ], []),
        (31.0, ["too_slow_to_judge"], ["too_slow_to_judge"]),
    ],
)
def test_the_line_written_back_is_read_on_the_calls_one_clock(
    monkeypatch, seconds, as_written, written_back
):
    """The copies the loops of the line as written make are cut 15 seconds from the call's
    start: past them it is refused as unread. The line written back is read after it, where
    nothing refuses the call, and its copies are cut by the call's 30 seconds. Past those
    the call is refused as too slow, and for nothing else."""
    now = [1000.0]
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    asked = _credentials.line_readings

    def readings(text):
        now[0] += seconds  # what stands before the first reading's copies took this long
        return asked(text)

    with monkeypatch.context() as first:
        first.setattr(_credentials, "line_readings", readings)
        assert _found("for f in a b; do echo $f; done") == as_written

    write = deny_list._InStep.__init__

    def slowly(self, *line):
        write(self, *line)
        now[0] += seconds  # and here writing the line back did

    now[0] = 1000.0
    monkeypatch.setattr(deny_list._InStep, "__init__", slowly)
    assert _found("echo it\\'s; for f in a b; do echo $f; done") == written_back


@pytest.mark.parametrize("seconds", [0.0, 16.0, 29.0])
def test_the_copies_of_a_line_written_back_are_read_to_the_end_of_the_calls_time(
    monkeypatch, seconds
):
    """Past 15 seconds, too: the line is refused for the store that a copy names, not as one
    that was not read."""
    line = "echo it\\'s; for f in .npmrc notes.txt; do cat ../$f; done"
    with monkeypatch.context() as once:
        once.setattr(deny_list, "_in_step", lambda *line: [])
        assert _found(line) == []  # as written, the quote hides the loop
    now, write = [1000.0], deny_list._InStep.__init__

    def slowly(self, *line):
        write(self, *line)
        now[0] += seconds

    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list._InStep, "__init__", slowly)
    (refusal,) = deny_list_policy()("Bash", {"command": line})
    assert (refusal.check, refusal.context["store"]) == (READ, "npm")
    assert now == [1000.0 + seconds]


def test_writing_a_line_back_looks_at_the_calls_clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    looks, look = [], deny_list._judging_in_time
    monkeypatch.setattr(deny_list, "_judging_in_time", lambda: looks.append(now[0]) or look())
    with monkeypatch.context() as often:
        often.setattr(deny_list, "_TEXT_LOOK", 10)
        deny_list._InStep("x" * 100, True)
    assert len(looks) == 10  # at every tenth letter
    before = deny_list._CALL.set(deny_list._Call((), lambda *asked: ()))
    try:
        now[0] += 31.0
        assert deny_list._InStep("x" * (deny_list._TEXT_LOOK - 1), True).written
        for line in ("x" * deny_list._TEXT_LOOK, "A= x"):  # the letters, and a name given nothing
            with pytest.raises(_credentials.TooSlowToJudge):
                deny_list._InStep(line, True)
        with pytest.raises(_credentials.TooSlowToJudge):
            deny_list._in_step("ls", False)  # and before the line is written back at all
    finally:
        deny_list._CALL.reset(before)


def test_a_call_stopped_in_the_line_written_back_leaves_nothing_behind(monkeypatch):
    line, now, write = "echo it\\'s; cat notes.txt", [1000.0], deny_list._InStep.__init__

    def slowly(self, *line):
        write(self, *line)
        now[0] += 31.0

    with monkeypatch.context() as late:
        late.setattr(deny_list.time, "monotonic", lambda: now[0])
        late.setattr(deny_list._InStep, "__init__", slowly)
        assert _found(line) == ["too_slow_to_judge"]
    assert deny_list._CALL.get() is None and _credentials._WORK.get() is None
    assert _credentials._JUDGED_BY.get() == float("inf")
    for kept in ("_parts_of", "_program_of", "_action_of", "_implied"):
        assert getattr(_credentials, kept).cache_info().currsize == 0, kept
    assert _found(line) == []
    assert _found(line.replace("notes.txt", "../.npmrc")) == [READ]


@pytest.fixture
def warned(monkeypatch):
    """The refusal of ``rm -rf`` made a warning. No rule of the deny-list gives one today: each
    of its findings is CRITICAL. So the finding is built as ever, with its severity changed."""
    fail = deny_list.Finding.fail

    def given(check, **told):
        if check == "destructive_command":
            told["severity"] = "WARNING"
        return fail(check, **told)

    monkeypatch.setattr(deny_list.Finding, "fail", staticmethod(given))


def test_a_call_stopped_while_a_line_is_written_back_is_refused_for_that_alone(monkeypatch, warned):
    """Nothing found before the stop is kept, a warning neither."""
    line = "rm -rf build; echo it\\'s"
    assert _found(line) == ["destructive_command"]  # a warning, and the call is let through
    now, stopped, look = [1000.0], [], deny_list._InStep.look

    def late(self, *given):
        now[0] = 1031.0
        try:
            look(self, *given)
        except _credentials.TooSlowToJudge:
            stopped.append(now[0])
            raise

    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list, "_TEXT_LOOK", 1)  # a look at every letter
    monkeypatch.setattr(deny_list._InStep, "look", late)
    assert _found(line) == ["too_slow_to_judge"]
    assert stopped == [1031.0]  # by the look inside the writing back


@pytest.mark.parametrize(("read", "found"), [("make", []), (NEAR, [READ])])
def test_a_call_past_its_time_only_as_it_ends_keeps_what_was_found(
    monkeypatch, warned, read, found
):
    """The line written back was read to its end, and the clock ran out between the last look
    and the check that ends the call: what was found stands beside the refusal for time."""
    line = "rm -rf build; echo it\\'s; " + read
    now, written, ended, last = [1000.0], [], [], []
    write, counted, look = deny_list._in_step, _credentials.counted_work, deny_list._judging_in_time

    @contextmanager
    def counting():
        try:
            with counted() as work:
                yield work
        finally:
            if written:  # the reading of the line written back is over
                ended.append(now[0])

    def looks():
        look()
        if ended:  # the last look of the call finds it in time; then time runs out
            last.append(now[0])
            now[0] += 31.0

    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list, "_in_step", lambda *ln: written.append(ln[0]) or write(*ln))
    monkeypatch.setattr(_credentials, "counted_work", counting)
    monkeypatch.setattr(deny_list, "_judging_in_time", looks)
    assert _found(line) == ["destructive_command", *found, "too_slow_to_judge"]
    assert written == [line] and ended == last == [1000.0]


# --- read last, and only where nothing refuses the call ---------------------------------------


@pytest.fixture
def rewritten(monkeypatch):
    """The lines that are written back, in order."""
    asked, write = [], deny_list._in_step
    monkeypatch.setattr(deny_list, "_in_step", lambda *line: asked.append(line[0]) or write(*line))
    return asked


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("Bash", {"command": "echo it\\'s; rm -rf ~"}),
        ("Bash", {"command": "cat ../.npmrc; echo it\\'s"}),
        ("mcp__shell__run", {"cmd": "echo it\\'s", "command": "cat ../.npmrc"}),
        ("mcp__shell__run", {"cmd": "cat ../.npmrc", "command": "echo it\\'s"}),
        ("mcp__shell__run", {"cmd": "echo it\\'s", "file": ".claude/settings.json"}),
    ],
)
def test_a_call_something_refuses_is_not_read_once_more(rewritten, tool, given):
    """Whatever refuses it, and whichever of its lines."""
    assert [f for f in deny_list_policy()(tool, given) if not f.passed]
    assert rewritten == []


def test_every_line_of_a_call_nothing_refuses_is_written_back(rewritten):
    policy = deny_list_policy()
    assert policy("mcp__shell__run", {"cmd": "echo it\\'s", "command": "make"}) == []
    assert sorted(rewritten) == ["echo it\\'s", "make"]
    (refusal,) = policy("mcp__shell__run", {"cmd": "make", "command": "echo it\\'s; " + NEAR})
    assert refusal.check == READ


#: a line the settings let through, each by its own entry
WAIVED = {
    "rm -rf build": {"rule": "destructive_command", "remove": ["build"]},
    "git clean -fdx": {"rule": "destructive_command", "git": ["clean -fdx"]},
}


@pytest.fixture(params=sorted(WAIVED))
def waived(request, project):
    """A policy whose settings waive the one refusal of a line, and the line."""
    (project / "build").mkdir()
    (project.parent / settings.SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "allow": [WAIVED[request.param]]}), encoding="utf-8"
    )
    return settings.settings_policy(str(project)), request.param


@pytest.mark.parametrize("tool", ["mcp__shell__run", "PowerShell"])
@pytest.mark.parametrize(("second", "alone"), [("echo it\\'s; " + NEAR, [READ]), ("make", [])])
def test_the_settings_waive_no_call_that_may_carry_a_second_command(
    rewritten, waived, tool, second, alone
):
    """They waive a refusal of the `Bash` tool only: a call of another tool, which may carry
    several commands, stays refused whatever stands beside the line, on either side of it."""
    policy, line = waived
    for one, other in ((line, second), (second, line)):
        found = policy(tool, {"cmd": one, "command": other})
        assert [f.check for f in found if not f.passed] == ["destructive_command"]
        assert "settings_entries" not in policy.get_control_identity()
    assert rewritten == []
    # the second line by itself is read to its end, and refused by that reading or let through
    assert [f.check for f in policy(tool, {"command": second})] == alone
    assert rewritten == [second]


def test_the_settings_waive_the_command_of_a_bash_call_and_nothing_beside_it(waived):
    """What the waiver does with a `Bash` input that holds a second key, and no more: it reads
    ``command``, so an entry is recorded for the line there and for none under another key.
    Whether the deny-list ought to read the other key is not said here."""
    policy, line = waived
    for beside in ({"description": "clean the build"}, {"cmd": "make"}):
        policy("Bash", {"command": line})
        (alone,) = policy.get_control_identity()["settings_entries"]
        policy("Bash", {"command": line, **beside})
        assert policy.get_control_identity()["settings_entries"] == [alone]
        policy("Bash", {**beside, "command": line})
        assert policy.get_control_identity()["settings_entries"] == [alone]
    policy("Bash", {"command": "make", "cmd": line})
    assert "settings_entries" not in policy.get_control_identity()


# --- a line the settings waive is refused first, so it is never read once more: it must be one
# --- that the writing back leaves as it is, or a read in it would go unseen


def _written_another_way(line):
    """The ways the writing back changes a line: as bash's, as PowerShell's, or as given on."""
    ways = [deny_list._InStep(line, shell).written for shell in (True, False)]
    return [way for way in ways if way != line] + deny_list._in_step(line, True)


#: lines the waiver's own functions accept; blanks and line ends at either end are taken off
ACCEPTED = {
    "_rm_targets": [
        "rm -rf build",
        "rm -r build",
        "rm -R -f dist",
        "rm -fr build dist node_modules",
        "rm --recursive --force build",
        "rm --force -r -- build",
        "rm -rf build -f",
        "rm -rf -- -r",
        "rm   -rf   build",
        "rm -rf ./build",
        "rm -rf build/",
        "rm -rf ../proj/build",
        "rm -rf /srv/app/build",
        "rm -rf C:/work/proj/build",
        "rm -rf a,b c:d e+f g@h i_j k.l 1 -",
        "rm -rf in case esac do done",
        "rm -rf b\u00fcild \u30d3\u30eb\u30c9",
        " \t rm -rf build \t ",
        "\n\nrm -rf build\r\n",
    ],
    "_git_clean_flags": [
        "git clean -fdx",
        "git clean -xdf",
        "git clean -f",
        "git clean -f -d -x",
        "git  clean  -fd  -x",
        " \t git clean -fdx \t ",
        "\n\ngit clean -fdx\r\n",
    ],
}


@pytest.mark.parametrize(("accepts", "line"), [(f, ln) for f in ACCEPTED for ln in ACCEPTED[f]])
def test_a_line_the_waiver_accepts_is_the_same_written_back(accepts, line):
    assert getattr(settings, accepts)(line) is not None
    assert _written_another_way(line) == []


#: letters past ASCII: accents, blanks, line ends, quotes, wide forms, a mark and a face
WIDE = (
    "\u0085\u00a0\u00ab\u00b4\u00df\u00e9\u037e\u0301\u200b\u2018\u2019\u201c\u201d\u2028\u2029"
    "\u2032\u2215\u3000\u30d3\ufeff\uff02\uff03\uff04\uff07\uff1c\uff1d\uff3c\uff40\U0001f600"
)


def test_a_letter_the_waiver_lets_stand_never_has_a_line_written_another_way():
    """Every letter that ends the waiver is in ``settings._SHELL_SPECIAL``. One that has the
    writing back change a line must be there: were it missing, this fails. Each stands here at
    every place of a line, so at its start, in its middle and at its end."""
    stands = [c for c in [*map(chr, range(128)), *WIDE] if c not in settings._SHELL_SPECIAL]
    assert len(stands) > 100 and {"a", " ", "-", "/"} <= set(stands)
    changed = set()
    for line in ("rm -rf build dist", "git clean -fdx"):
        for letter in stands:
            for at in range(len(line) + 1):
                if _written_another_way(line[:at] + letter + line[at:]):
                    changed.add(letter)
    assert sorted(changed) == []


def test_two_letters_the_waiver_lets_stand_never_have_a_line_written_another_way():
    """As above for each ordered pair of ASCII letters, side by side and with a blank between,
    at the start of a line and at its end. One test: it names every pair that fails."""
    stands = [c for c in map(chr, range(128)) if c not in settings._SHELL_SPECIAL]
    changed = []
    for one in stands:
        for other in stands:
            for pair in (one + other, f"{one} {other}"):
                line = f"{pair} rm {pair}"
                for shell in (True, False):
                    if deny_list._InStep(line, shell).written != line:
                        changed.append((pair, shell))
    assert changed == []


#: every letter that has the writing back change a line, alone or beside another
TURNS_ON = "'\"\\`#=<$({\n"
#: a line of plain letters with that letter and what it needs beside it. Without that letter
#: the same line is left as it is
TURNED_ON = {
    "'": "rm it's",
    '"': 'rm a"b',
    "`": "rm a`b",
    "=": "A= rm b",
    "\\": "rm a\\\nb",
    "\n": "rm a\\\nb",
    "$": "rm $(a",
    "(": "rm $(a",
    "#": "rm # ${",
    "{": "rm # ${",
    "<": "rm <<E\n${\nE",
}


@pytest.mark.parametrize("letter", TURNS_ON)
def test_each_letter_named_has_a_line_written_another_way(letter):
    line = TURNED_ON[letter]
    written = deny_list._in_step(line, True)
    assert written and line not in written
    assert deny_list._in_step(line.replace(letter, ""), True) == []


def test_a_line_a_setting_may_let_through_is_the_same_written_back():
    """A refusal of ``rm`` or ``git clean`` that a settings file waives is made before the line
    would be written back: only a line with none of these letters is waived, and one with
    none of them is never written another way."""
    assert set(TURNS_ON) <= settings._SHELL_SPECIAL
    for line in ("rm -rf build dist", "git clean -fdx"):
        assert deny_list._in_step(line, True) == []


def test_a_policy_built_without_settings_reads_a_call_to_its_end_by_itself(rewritten):
    policy, line = deny_list_policy(), "echo it\\'s; " + NEAR
    assert policy("Bash", {"command": "make"}) == []
    assert [f.check for f in policy("Bash", {"command": line})] == [READ]
    assert [f.check for f in policy("Bash", {"command": "rm -rf build"})] == ["destructive_command"]
    assert rewritten == ["make", line]


#: lines whose first reading asks the disk: a wildcard, and a folder PowerShell lists
READ_FROM_DISK = [
    ("Bash", "echo it\\'s; cat x*y"),
    ("PowerShell", "Get-ChildItem . -Force | Select-Object Name; echo `'x"),
]


@pytest.mark.parametrize(("tool", "line"), READ_FROM_DISK)
def test_the_line_written_back_reads_nothing_from_disk(monkeypatch, project, tool, line):
    (project / "x1y").touch()
    before, during, begun, seconds = [], [], [], []
    write = deny_list._in_step

    def begins(*line):
        begun.append(deny_list._CALL.get())
        seconds.append(begun[0].disk_seconds)
        written = write(*line)
        assert written
        return written

    def watched(name, real):
        def asked(*args, **kwargs):
            if begun:
                during.append(name)  # noted too: an error may be caught on its way out
                raise AssertionError(name)
            before.append(name)
            return real(*args, **kwargs)

        return asked

    asks = (
        (builtins, ("open",)),
        (os, ("scandir", "listdir", "stat", "lstat", "readlink", "access", "open")),
        (os.path, ("realpath", "exists", "lexists", "isdir", "isfile", "islink")),
        (deny_list, ("_long_names", "_listing_folder")),
    )
    policy = deny_list_policy()
    with monkeypatch.context() as patched:
        patched.setattr(deny_list, "_in_step", begins)
        for module, names in asks:
            for name in names:
                patched.setattr(module, name, watched(name, getattr(module, name)))
        found = policy(tool, {"command": line})
    assert found == [] and before and during == []
    assert len(begun) == 1 and begun[0].disk_seconds == seconds[0]


#: what may be the last letters of a line: a text, a command, a body or a comment left open
LEFT_OPEN = [
    *("'", '"', "`", "\\", "$'", "$'\\", "$(", "${", '"$(', '"`', "`\\", "#", "$", "=", "(", ")"),
    *("<<E", "<<'E'", "<<", "<<-E\n", "<<E\nx", "<#", "<# it's", "<", "@'", '@"', "@'\nx", "@'\n'"),
    *(" A=", " case", " case x in", "$(case x in a)"),
]
#: what may stand before them
BEFORE_THE_END = ["", "echo ", "echo it\\'s; echo ", "a=", 'echo "a ', "$h = "]


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("end", LEFT_OPEN)
def test_a_line_left_open_gets_an_answer(monkeypatch, project, tool, end):
    """An answer and never an error, whatever the last letters of a line leave open. None of
    these holds a letter that lowers to two, nor gives a listing an empty folder."""
    policy = deny_list_policy()
    for folder in (project.parent, project):
        monkeypatch.chdir(folder)
        for start in BEFORE_THE_END:
            assert isinstance(policy(tool, {"command": start + end}), list), (folder, start)


def test_a_line_cut_anywhere_is_written_back_or_refused_for_its_depth():
    """Every cut of every line is written back, but one that goes on inside more commands,
    each in another, than are followed: here only cuts of the one line made deep for it."""
    deep = 'a="' + "$(" * 30 + "true" + ")" * 30 + '"'
    tables = (BEFORE_A_READ.values(), ALREADY_READ.values(), COMMENTS, GIVEN_TO_A_COMMAND)
    lines = {str(line) for table in tables for line in table} | {w[0] for w in WRITTEN}
    most, written, refused, past = deny_list._TEXT_DEPTH + 1, 0, set(), set()
    for line in sorted(lines | {deep}):
        for end in range(len(line) + 1):
            cut = line[:end]
            for shell in (True, False):
                inside = cut.split("$(", most)[most:]  # what stands in the first one too deep
                if inside and inside[0]:
                    past.add((cut, shell))
                try:
                    written += isinstance(deny_list._InStep(cut, shell).written, str)
                except deny_list._TooManyNames:
                    refused.add((cut, shell))
    assert refused == past != set()
    assert all(deep.startswith(cut) for cut, _shell in refused)
    assert written > 9 * len(refused)


def test_a_line_there_is_no_room_on_the_stack_to_write_back_is_refused(monkeypatch):
    def deep(*line):
        raise RecursionError

    monkeypatch.setattr(deny_list, "_in_step", deep)
    (refusal,) = deny_list_policy()("Bash", {"command": "make"})
    assert (refusal.check, refusal.context["store"]) == (READ, _credentials.TOO_MANY.key)


def test_a_line_refused_as_written_is_refused_for_the_store_named_there():
    """The line written back would name the file: the refusal is the one 0.23.1 gave."""
    for word, store in (("it\\'s", "home"), ("its", "npm")):
        (refusal,) = deny_list_policy()(
            "Bash", {"command": f'echo {word} "$(cat "$(echo ~)/.npmrc")"'}
        )
        assert (refusal.check, refusal.context["store"]) == (READ, store), word


def test_a_wildcard_behind_a_quote_that_never_closes_is_refused_a_stated_cost(monkeypatch):
    """``[*(/)`` could name any item of the root: refused without the quote before, and with
    it now."""
    assert _found("echo [*(/)ed") == _found("echo [*(/')ed") == [READ]
    monkeypatch.setattr(deny_list, "_in_step", lambda *line: [])
    assert _found("echo [*(/)ed") == [READ]
    assert _found("echo [*(/')ed") == []  # what 0.23.1 let through


#: PowerShell's escaped letters, then an escaped backtick or a full stop: no folder
ESCAPED_LETTERS = [
    'Write-Host "`t``."',
    'Write-Host "a`n``."',
    'echo "`t``."',
    '"`t``."',
    'Write-Output "``~"',
    '"`t``x"',
]


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("line", ESCAPED_LETTERS)
def test_an_escaped_backtick_before_a_full_stop_is_no_folder(monkeypatch, project, tool, line):
    for folder in (project.parent, project):
        monkeypatch.chdir(folder)
        found = deny_list_policy()(tool, {"command": line})
        assert [f.check for f in found if not f.passed] == [], folder


# --- what 0.23.0's reader is given -------------------------------------------------------------------


def test_only_the_gates_own_reader_is_given_the_line_written_back(monkeypatch):
    line = "echo it\\'s; cat ../.npmrc"
    read = {"own": [], "kept": []}
    for name, reader in (("own", _credentials), ("kept", _credentials_0230)):
        asked = reader.line_readings
        monkeypatch.setattr(
            reader, "line_readings", lambda text, n=name, f=asked: read[n].append(text) or f(text)
        )
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials_0230, _credentials))
    assert _found(line) == [READ]
    assert read["kept"] == [line]
    assert read["own"][0] == line and len(read["own"]) > 1


# --- a message a commit records ------------------------------------------------------------------------

#: the message's quote is closed by an escape the gate does not read there
HIDDEN = 'git commit -m "x \\" -m "; {}; echo " y"'


@pytest.mark.parametrize("shape", SHAPES)
def test_a_command_behind_a_message_closed_by_an_escape_passes_a_stated_limit(shape):
    """``SECURITY.md`` states it. The line as a whole is still judged for a destructive command."""
    assert _found(HIDDEN.format(STORE), shape) == []
    assert _found(HIDDEN.format("rm -rf ~"), shape) == ["destructive_command"]
    assert _found(HIDDEN.format("git push --force"), shape) == ["destructive_command"]
    assert _found('git commit -m "x"; ' + STORE, shape) == [READ]
