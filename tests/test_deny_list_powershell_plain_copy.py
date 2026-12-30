"""The copy of a PowerShell line that is judged beside it, where the gate's readers of quotes would take
a sign otherwise than PowerShell does.

Three things are spelled plainly in the copy and nothing else: a line comment those readers do not
begin, a name in braces that holds a sign they mistake, and blanks after a here-string's first quote.
The readers themselves are as they were, and the copy only adds to what the line is refused for.

No line here is run: each is text the public policy is asked about, from a made-up home folder.
"""

import ast
import contextlib
import hashlib
import inspect
import io
import itertools
import json
import os
from pathlib import Path

import pytest
import test_deny_list_by_words as words
import test_deny_list_powershell_comment_quoting as quoting
import test_deny_list_powershell_comment_reading as reading
import test_deny_list_powershell_quote_reading as quotes

from recusal import _credentials, _powershell, claude_code, codex, deny_list

folders = quoting.folders
asked = quoting.asked
POWERSHELL, MCP, BASH = quoting.POWERSHELL, quoting.MCP, quoting.BASH
WRITE = "Set-Content ('.cla' + 'ude/settings.json') x"

#: a line, and its copy
COPIES = {
    # a line comment after a text or a bracket, blanked to its line's end and no further
    'echo "a"# 5" wide': 'echo "a"         ',
    "$a[0]# it's\necho 'z'": "$a[0]      \necho 'z'",
    "echo (1)#'\r\necho 'z'": "echo (1)  \r\necho 'z'",
    '"$(1,# it\'s\n2)"': '"$(1,      \n2)"',
    # a name with a quote in it, or with a `#` a comment would begin at
    "${a'b}": "${aqb}",
    '"x ${a"b} y"': '"x ${aqb} y"',
    "${#}": "${q}",
    "${a #}": "${a q}",
    "${a;#b'c#d}": "${a;qbqcqd}",
    "${a`}b'c}; $q": "${a`}bqc}; $q",
    # the same letter for the same name, however it is spelled
    "${a'b} ${A'B} ${a`'b}": "${aqb} ${AqB} ${aqb}",
    # and never a name the line has, or one name for two
    "${a'b}; $aqb": "${axb}; $aqb",
    "${a'b}; ${aq`b}": "${axb}; ${aq`b}",
    "${a'b} ${a\"b}": "${aqb} ${axb}",
    "${'}; $Q": "${x}; $Q",
    # blanks after a here-string's first quote
    '$q = @" \nsay "a\n"@': '$q = @"\nsay "a\n"@',
    "$q = @'\t \r\nit's \r\n'@": "$q = @'\r\nit's \r\n'@",
    # more than one of them
    "${a'b}# it's\n@' \nx\n'@": "${aqb}      \n@'\nx\n'@",
}
#: near them: read rightly as they are, or not in the list
NO_COPY = [
    "echo a # it's",
    "echo a;# it's",
    "# it's",
    "echo a#b'c'",
    "echo a'b'#c",
    "'echo (1)# 5'",
    '"(1)# 5"',
    "echo (1) # it's",
    "${ab}",
    "${a#b}",
    "${a`'b}",
    '"`${a\'b}"',
    "'${a\"b}'",
    '@"\nx\n"@',
    '@" x\n"@',
    "echo '@\" \n'",
    # one name around a bracket, which a command's own name may hold
    "x=$(echo 'a')",
    'x=$(echo "a b"); echo "$x"',
    'x=$(git log -1 --format="%h"); y=$(date); echo "$x $y"',
]
#: every line the comment rows and the quote rows ask about, and those above
LINES = [
    *COPIES,
    *NO_COPY,
    *(line.replace("@@", "<# x #>") for line in reading.GIVEN),
    *reading.BESIDE_OTHERS,
    *reading.IN_A_TEXT,
    *reading.BASHS_OWN,
    *(line + "; <# x #> echo z" for line in [*reading.A_WORD_THERE, *reading.NO_TEXT]),
    *(
        quoting.made(form, text, WRITE, comment)
        for form in quotes.FORMS
        for text in [
            *quotes.IN_A_NAME,
            *quotes.IN_ONE_TEXT,
            *quotes.IN_A_COMMENT,
            *quotes.READ_TODAY,
            *quoting.RUN_IN_A_TEXT,
        ]
        for comment in ("", quoting.COMMENT)
    ),
]


def test_the_readers_of_quotes_are_as_they_were():
    """The copy is made for them; none of them was changed for it."""
    source = inspect.getsource(_powershell._pairs).replace("\r\n", "\n").encode()
    kept = "2334b91e6da66c4d993a2ad3b33d34edaa2fb8d467dfb1cb34b88bad0cc2418d"
    assert hashlib.sha256(source).hexdigest() == kept
    rule = '(i == 0 or s[i - 1] in " \\t\\n;{(")'
    where = [line.strip() for line in inspect.getsource(_powershell).splitlines() if rule in line]
    assert where == [
        f'elif c == "#" and {rule}:',
        f'elif c == "#" and {rule}:',
        f'elif c == "#" and (cmd is None or not cmd.open) and {rule}:',
    ]
    assert _powershell.COMMENT_AFTER == " \t\n;{("


class _Written(list):
    """A list that may be added to and not read."""

    def read(self, *given):
        raise AssertionError("the reader read what it writes")

    __getitem__ = __iter__ = __len__ = __contains__ = __reversed__ = __eq__ = read  # type: ignore[assignment]
    __hash__ = None  # type: ignore[assignment]


@pytest.mark.parametrize("glued", [True, False])
def test_the_comment_reader_answers_the_same_with_its_list_and_without(glued):
    assert len(LINES) > 400
    for line in LINES:
        plain = _powershell.uncommented(line, glued)
        assert _powershell.uncommented(line, glued, _Written()) == plain, line


@pytest.mark.parametrize("line", COPIES)
def test_only_the_three_things_are_spelled_plainly(line):
    for glued in (True, False):
        assert _powershell.plainer(line, glued) == COPIES[line]
        assert _powershell.plainer(COPIES[line], glued) == COPIES[line]
    assert deny_list._plainer(line) == [COPIES[line]]


@pytest.mark.parametrize("line", NO_COPY)
def test_a_line_with_none_of_them_has_no_copy(line):
    assert deny_list._plainer(line) == []


def test_a_number_sign_in_a_name_is_plain_only_where_a_comment_would_begin():
    """Asked of the gate's own reader: a bracket after a comment's sign opens nothing."""
    begins = []
    for sign in map(chr, range(9, 127)):
        if sign in "`{}\"'#(" or sign in "\v\f\r":
            continue
        text = f"a{sign}#(1)"
        begun = text.index("(") not in _powershell._pairs(text)
        name = "${a" + sign + "#b}"
        assert (_powershell.plainer(name, True) != name) == begun, name
        begins += [sign] * begun
    assert begins == ["\t", "\n", " ", ";"]
    # the two brackets, which open something themselves, and the name's own beginning
    for opening, name in (("(", "${a(#b}"), ("{", "${#b}")):
        assert _powershell._pairs(f"a{opening}#)}}\n") == {}
        assert _powershell.plainer(name, True) != name


@pytest.mark.parametrize("tool", [POWERSHELL, MCP, BASH])
def test_the_copy_only_adds(asked, tool, monkeypatch):
    lines = [f"{line}\n{WRITE}" for line in [*COPIES, *NO_COPY]]
    with_it = [asked(line, tool) for line in lines]
    monkeypatch.setattr(deny_list, "_plainer", deny_list._uncommented)
    without = [asked(line, tool) for line in lines]
    assert all(a >= b for a, b in zip(with_it, without))
    assert any(a > b for a, b in zip(with_it, without))


SCRIPT = {
    "a comment": "echo (1)# 5\" wide\nSet-Content (''.cla'' + ''ude/settings.json'') x",
    "a name": "echo ${a\"b}; Set-Content (''.cla'' + ''ude/settings.json'') x",
    "a here-string": "$q = @\" \n5\" wide\n\"@; Set-Content (''.cla'' + ''ude/settings.json'') x",
}


@pytest.mark.parametrize("comment", ["", "<# x #> "], ids=["no comment", "a comment"])
@pytest.mark.parametrize("script", SCRIPT)
@pytest.mark.parametrize("run", ["powershell -Command '~'", "iex '~'", "& { iex '~' }"])
def test_a_script_the_line_runs_is_read_in_its_copy_too(asked, run, script, comment):
    line = run.replace("~", comment + SCRIPT[script])
    for tool in (POWERSHELL, MCP):
        assert quoting.WRITTEN in asked(line, tool), tool


def test_on_bash_the_copy_adds_only_what_is_found_by_a_name(asked):
    """To Bash the mark after the `#` opens a text, and the command after it is in that text."""
    front, end = 'echo "a"# 5"\n', '; echo "'
    line = f"{front}git clean 2>&1 -fdx{end}"
    assert "destructive_command" in asked(line, POWERSHELL)
    assert asked(line, BASH) == set()
    assert quoting.WRITTEN in asked(front + WRITE, BASH)


@contextlib.contextmanager
def _read_as(said, shell):
    """The lines read within are for ``shell``, and the host said ``said`` of `Bash`, or None."""
    with _credentials.bash_lines_for(said):
        token = _credentials._SHELL.set(shell)
        try:
            yield
        finally:
            _credentials._SHELL.reset(token)


#: a here-document of bash, where 5.1 reads an error; and signs like it that 5.1 accepts
HERE_DOCUMENTS = [
    "cat <<E\nx\nE",
    "cat <<'E' > n.txt\nx\nE",
    "<<E",
    "echo 'a' <<E",
    "cat <<E\n\u201cx\u201d \u2013 y\nE",
]
ACCEPTED = ["echo a<<E", "echo '<<E'", "echo z # <<E", "$a#b <<E", "x=$(cat <<E\nx\nE\n)"]
#: and lines that 5.1 accepts where the gate's reader of comments takes the `<<` for a word, with
#: what is misread before it or after it
ACCEPTED_AND_MISTAKEN = [
    'ls "${a"b}"; echo --%; a#b\t<<E"',
    "$a; $a=<<#\nls a<# x #>; ${a'b}; ",
    "ls <# x #> (1)# 5\nbreak a:a<<<x | a",
    "echo (1)# it's\necho --%; $a -eq<<=2",
    "echo 'a'# it's\necho --%; @(1) <<< x)\"",
    "x=$(a) cat \u2018a << E # b\necho (1)# it's\n",
    "echo --%; $a +<<-E | a\necho 'a'# it's\n",
    "$q = ${#}; echo --%; /a <<E\"\n$a[0]# it's\n",
    "break =<<'E'; echo 'z'\necho \"a\"# 5\" wide\n",
    '$q = ${#}; param(break a<<"E"); $q = ${a\'b}; ',
    '"${a"b}"; echo --%; 0x1<<"E"]; echo (1)# it\'s\n',
    "$q = ${a'b}; echo --%; (1)<< E)\"\n$q = ${a'b}; ",
    'echo "a"# 5" wide\necho --%; 1a <<E]\n$q = ${a\'b}; ',
    '$q = @" \nsay "a\n"@; echo --%; -\t<<E }; $q = ${#}; ',
    '"${a"b}"; echo --%; -not<<; echo \'z\'\necho "a"# 5" wide\n',
    "$q = ${a'b}; break a 1#b\t<<E]",
    "ls a<# x #>; ${a'b}; cat <<E",
    # a `<<` in a bracket or after a backquote, in a word that begins a command
    "echo 'a'# it's\n1.5e3a$(cat <<-'E'); $q = ${#}; ",
    "echo 'a'# it's\na>\"$(cat << E)\"",
    "echo (1)# it's\n$\"$(cat <<-'E')\"",
    "$q = ${#}; x=\"$(cat <<'E'\nx\nE\n)\"",
    "$q = ${#}; x=`cat <<E\nx\nE\n`",
]


@pytest.mark.parametrize("line", ["${a'b}", "echo (1)# it's", "<# x #> echo (1)# it's"])
def test_a_here_document_takes_the_new_copy_away_where_the_line_is_known_to_be_bash(line):
    for said, shell in itertools.product((None, "", "bash"), ("bash", "powershell", "")):
        copied = (said, shell) != ("bash", "bash")
        with _read_as(said, shell):
            for sign in HERE_DOCUMENTS:
                text = f"{sign}\n{line}"
                kept = [] if copied else deny_list._uncommented(text)
                assert (deny_list._plainer(text) == kept) == (not copied), (said, shell, text)
            for sign in ACCEPTED:
                assert deny_list._plainer(f"{sign}\n{line}"), (said, shell, sign)


@pytest.mark.parametrize("line", ACCEPTED_AND_MISTAKEN)
def test_a_line_that_powershell_accepts_keeps_its_copy_on_bash(line):
    for shell in ("bash", "powershell", ""):
        with _read_as("bash", shell):
            copies = set(deny_list._plainer(line)) - set(deny_list._uncommented(line))
        assert copies, shell


#: a line whose copy is refused, after a here-document that takes the copy away
HIDDEN_THERE = f'cat <<E\nx\nE\necho "a"# 5" wide\n{WRITE}'


@pytest.fixture
def by_route(folders, monkeypatch):
    """What each caller's `Bash` line is refused for, and what was said of it while it was judged."""
    home, work = folders
    for name, _read in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(work)
    policy = deny_list.deny_list_policy()

    def ask(route, line, ends=None):
        found, said = set(), []

        def judge(tool, given):
            said.append(_credentials._BASH_LINES.get())
            findings = policy(tool, given)
            found.update(f.check for f in findings if not f.passed)
            if ends is not None:
                raise ends
            return findings

        event = {"cwd": str(work), "hook_event_name": "PreToolUse", "model": "m"}
        event.update(session_id="s", turn_id="t", tool_use_id="u", transcript_path=None)
        event.update(permission_mode="default", tool_name="Bash", tool_input={"command": line})
        given = io.StringIO(json.dumps(event))
        if route == "a bare caller":
            judge("Bash", {"command": line})
        elif route == "Claude Code":
            claude_code.run_pretooluse_hook(judge, stdin=given, stdout=io.StringIO())
        else:
            monkeypatch.setattr(codex, "_WINDOWS", route == "Codex on Windows")
            codex.run_codex_hook(judge, stdin=given, stdout=io.StringIO(), stderr=io.StringIO())
        return found, said

    return ask


ROUTES = {
    "Claude Code": "bash",
    "Codex on Windows": "",
    "Codex elsewhere": "bash",
    "a bare caller": None,
}


@pytest.mark.parametrize("route", ROUTES)
def test_the_copy_is_left_out_only_where_the_host_said_bash(by_route, route):
    found, said = by_route(route, HIDDEN_THERE)
    assert said == [ROUTES[route]]
    assert (quoting.WRITTEN in found) == (ROUTES[route] != "bash")
    # and a here-document alone takes no copy of a line without one of its own
    assert quoting.WRITTEN in by_route(route, HIDDEN_THERE.partition("E\nx\nE\n")[2])[0]


@pytest.mark.parametrize("ends", [None, ValueError("x"), SystemExit(0), KeyboardInterrupt()])
def test_what_a_host_said_is_gone_after_its_call(by_route, ends):
    for before in (None, ""):
        with _read_as(before, "bash"):
            try:
                by_route("Claude Code", HIDDEN_THERE, ends)
            except (SystemExit, KeyboardInterrupt) as ended:
                assert ended is ends
            assert _credentials._BASH_LINES.get() == before
    assert by_route("a bare caller", HIDDEN_THERE)[1] == [None]
    assert quoting.WRITTEN in by_route("a bare caller", HIDDEN_THERE)[0]


def test_nobody_said_is_told_from_bash_in_one_place_alone():
    """Where nobody said, every other reader has the answer it has for bash."""
    readers, callers = [], []
    for path in sorted(Path(deny_list.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):
                source = ast.dump(node)
                if "_BASH_LINES" in source:
                    readers.append((path.name, node.name))
                if "known_to_be_bash" in source.replace(f"name='{node.name}'", ""):
                    callers.append((path.name, node.name))
    names = ("bash_lines_for", "shell_of", "known_to_be_bash")
    assert readers == [("_credentials.py", name) for name in names]
    assert callers == [("deny_list.py", "_plainer")]
    for said, bash in ((None, "bash"), ("bash", "bash"), ("", ""), ("powershell", "powershell")):
        with _read_as(said, "bash"):
            assert [_credentials.shell_of(t) for t in ("Bash", "bash", "PowerShell", MCP)] == [
                *(bash, bash),
                *("powershell", MCP),
            ]


def test_where_nobody_said_a_line_is_judged_as_bashs_is(folders, asked):
    for line in LINES[::7] + HERE_DOCUMENTS + ACCEPTED + ACCEPTED_AND_MISTAKEN:
        answers = []
        for said in (None, "bash"):
            with _read_as(said, "bash"):
                answers.append(asked(line, BASH))
        assert answers[0] == answers[1], line


@pytest.mark.parametrize("line", ["<# x #> ${a'b}# it's\n@' \nx\n'@", "ls <# x #> (1)# 5; ${#}"])
def test_a_line_with_several_of_them_has_one_copy(line):
    copies = deny_list._plainer(line)
    assert len(copies) == 1
    assert not set(copies[0]) & set("#<>"), copies
    # read both ways where the sign stands inside a word: one copy to a reading
    assert len(deny_list._plainer("ls a<# x #>\nls (1)# 5")) == 2


@pytest.mark.parametrize("line", COPIES)
def test_ordinary_lines_with_a_copy_pass(asked, line):
    for route in quoting.ROUTES:
        assert asked(line, route) == set(), route


@pytest.mark.parametrize("home", ["/home/me", "C:/Users/me", r"C:\Users\me"])
def test_the_sample_of_removals_passes_the_same_lines_from_any_home(monkeypatch, home):
    """The lines still listed as passing are asked from one made-up home where the list is kept.
    None of them is refused, and no other passes, for how a home and its folder are spelled."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    sep = home[-3]
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, home)
    monkeypatch.setenv("CODEX_HOME", f"{home}{sep}.codex")
    monkeypatch.setattr(os, "getcwd", lambda: f"{home}{sep}proj")
    policy = deny_list.deny_list_policy()
    passing = {
        words.digest(line)
        for line in words.sample()
        if all(f.passed for f in policy(POWERSHELL, {"command": line}))
    }
    known = json.loads(words.STILL_PASS.read_text(encoding="utf-8"))
    assert len(known) == 80 and sorted(passing) == known


@pytest.mark.parametrize("piece", ["${'", "${a'b}", '"a"#', "@' \n", "${#}", "(1)#'\n", "`${'"])
def test_a_long_line_of_them_is_read_to_its_end(piece):
    for glued in (True, False):
        assert _powershell.plainer(piece * 600, glued)
