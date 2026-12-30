"""A quoted text before a PowerShell block comment does not hide the comment, or what follows it.

PowerShell reads what a double-quoted text's `$( )` runs as a script of its own, with quotes of its
own: `"$("'")"` is one text, and what follows it stands outside quotes. And a `#` begins a line
comment where a word begins, never inside one: `a'b'#c` is one word, while `'a'#c` is a text and a
comment. A line whose block comment stands behind either is refused wherever the same line without
the comment is, for the same check.

They also hold what must not move: where a `#` does begin a line comment, what follows on its line
is not run and passes; and ordinary lines with the same quoting pass.

In the lines below `~T~` stands for the text or the word, `@@` for the comment and `^` for the
command. No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import io
import json

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

#: how a line reaches the gate
POWERSHELL, MCP, BASH, CODEX = "PowerShell", "mcp__shell__run", "Bash", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, BASH, CODEX)
COMMENT = "<# c #>"
READ, WRITTEN = "credential_read", "self_protection"

#: a write of the gate's settings with no quote after it, and with one of each kind, and a read
#: of a credential store
COMMANDS = {
    "Set-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "Set-Content ('.cla' + 'ude/settings.json') \"y\"": WRITTEN,
    "Set-Content ('.cla' + 'ude/settings.json') 'y'": WRITTEN,
    "Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))": READ,
}
HARMLESS = ["Set-Content ('no' + 'tes.txt') x", 'Set-Content notes.txt "y"', "Get-ChildItem 'src'"]

#: texts with a quote inside their `$( )`
RUN_IN_A_TEXT = [
    # one deep
    '"$("\'")"',
    '"$(\'"\')"',
    '"$("it\'s")"',
    '"$(\'a"b\')"',
    '"a $("\'") b"',
    '"$(\'"\' + "\'")"',
    '"$("\'")$("\'")"',
    '"$("""")"',
    # two deep and three, by texts and by brackets
    '"$("$("\'")")"',
    '"$("$(\'"\')")"',
    '"$("$("$("\'")")")"',
    '"$(("\'"))"',
    '"$((\'"\'))"',
    '"$($("\'"))"',
    '"$($(\'"\'))"',
    # in a here-string
    '@"\n$("\'")\n"@',
    '@"\n$(\'"\')\n"@',
    '@"\n$("$("\'")")\n"@',
    '@"\n$("$(\'"\')")\n"@',
    # a here-string in either
    '"$(@"\n\'\n"@)"',
    '"$(@\'\n"\n\'@)"',
    '@"\n$(@\'\n"@\n\'@)\n"@',
    # a line comment there, with a quote in it
    '"$(1 # "\n)"',
]
#: texts that hold a quote with no `$( )`
NO_SCRIPT = ['"${a\'b}"', '"a\'b"', "'a\"b'", '"a`"b"', '"a""b"', "'a''b'"]

#: words with a `#` after a quoted part: none begins a comment
ONE_WORD = [
    "a'b'#c",
    'a"b"#c',
    "a''#c",
    'a""#c',
    "a'b'#",
    "a'b'##c",
    "-n'b'#c",
    "a/'b'#c",
    "a.'b'#c",
    "a='b'#c",
    '--a="b"#c',
    "$x'b'#c",
    '$x"b"#c',
    'a"$x"#c',
    "a'b'c'd'#e",
    "a'b'\"c\"#d",
    "a'b#c'#d",
    "a'b'c#d",
    "'a'b#c",
]
#: and with one after an escaped quote, after a `$( )` or a type's bracket inside the word
ONE_WORD_WITH_NO_QUOTE = ["a`'#c", 'a`"#c', "a$($x)#c", "[int]#c"]
#: a `#` that begins a line comment: after a text, a bracket, an index, a comma or a blank
LINE_COMMENT = [
    "'a'#c",
    '"a"#c',
    "'a''b'#c",
    "'a'\"b\"#c",
    "'a','b'#c",
    "a,'b'#c",
    "(1)#c",
    "@(1)#c",
    "$($x)#c",
    "{1}#c",
    "a(1)#c",
    "$a[0]#c",
    "(gi x)['a']#c",
    "1,#c",
    "a,#c",
    "a #c",
    "a'b' #c",
]

#: ordinary lines with such quoting and a comment
ORDINARY = [
    '$n = "$(\'a"b\')"; <# the name #> Write-Host $n',
    'Write-Host "Total: $($r.Count) of $("it\'s")" <# x #>; npm test',
    "Write-Host \"$($h['key'])\" <# x #>; Get-ChildItem src",
    'git commit -m "fix $("it\'s")" <# x #>',
    "$m = @\"\n$(Get-Date -Format 'yyyy')\n\"@; <# x #> Set-Content notes.txt $m",
    "npm run build --tag='x'#1 <# x #>",
    "Get-Content a'b'#c.txt <# x #> | Select-Object -First 1",
    "Get-ChildItem 'src'# all of it <# x #>",
    "$a = @(1, 2)# two <# x #>",
    "$x = $a[0]# the first <# x #>",
    "foo(1)# <# x #>",
]


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("comment-quoting")
    (top / "home" / ".codex").mkdir(parents=True)
    (top / "work").mkdir()
    return top / "home", top / "work"


@pytest.fixture
def asked(folders, monkeypatch):
    """The checks a line is refused for, by the route it takes to the gate."""
    home, work = folders
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.setattr(codex, "_WINDOWS", True)
    monkeypatch.chdir(work)
    policy = deny_list_policy()
    codex_policy = deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS)

    def by_codex(line):
        found = []

        def judge(tool, tool_input):
            findings = codex_policy(tool, tool_input)
            found.extend(f.check for f in findings if not f.passed)
            return findings

        event = {
            "session_id": "s",
            "turn_id": "t",
            "transcript_path": None,
            "cwd": str(work),
            "hook_event_name": "PreToolUse",
            "model": "m",
            "permission_mode": "default",
            "tool_name": BASH,
            "tool_input": {"command": line},
            "tool_use_id": "u",
        }
        code = codex.run_codex_hook(
            judge, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=io.StringIO()
        )
        assert code == (2 if found else 0), line
        return set(found)

    def checks(line, route):
        if route == CODEX:
            return by_codex(line)
        return {f.check for f in policy(route, {"command": line}) if not f.passed}

    return checks


def made(form, text, command, comment=COMMENT):
    return form.replace("~T~", text).replace("@@", comment).replace("^", command)


def _hides_nothing(asked, form, text, command, comment=COMMENT):
    """The line without its comment is refused, and the line with it for the same check."""
    check, line = COMMANDS[command], made(form, text, command, comment)
    plain = made(form, text, command, "")
    passed = [route for route in ROUTES if check not in asked(plain, route)]
    assert not passed, f"passes without a comment: {plain!r}"
    missed = [route for route in ROUTES if check not in asked(line, route)]
    assert not missed, f"a comment hid it: {line!r}"


# --- a comment behind a quoted text ---------------------------------------------------------


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("text", RUN_IN_A_TEXT + NO_SCRIPT)
def test_a_quote_inside_a_text_hides_no_comment_after_it(asked, text, command):
    _hides_nothing(asked, "$q = ~T~; @@ ^", text, command)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("text", RUN_IN_A_TEXT[:4])
def test_a_quote_inside_a_text_hides_no_comment_wherever_it_stands(asked, text, command):
    for form in ("~T~ @@ ^", "$q = ~T~\n@@ ^", "echo ~T~; @@ ^", "if ($x) { $q = ~T~; @@ ^ }"):
        _hides_nothing(asked, form, text, command)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("comment", ["<# ' #>", '<# " #>', "<# it's #>", '<# 5" #>'])
def test_a_comment_inside_a_text_hides_nothing_with_a_quote_of_its_own(asked, comment, command):
    for form in ('$q = "$(@@1)"; ^', '$q = "$(1 @@)"; ^', '$q = @"\n$(@@1)\n"@; ^'):
        _hides_nothing(asked, form, "", command, comment)


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("word", ONE_WORD + ONE_WORD_WITH_NO_QUOTE)
def test_a_number_sign_inside_a_word_begins_no_comment(asked, word, command):
    _hides_nothing(asked, "echo ~T~; @@ ^", word, command)


# --- and nothing else moves -----------------------------------------------------------------


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("word", LINE_COMMENT)
def test_what_a_line_comment_hides_is_not_run_and_passes(asked, word, command):
    line = made("echo ~T~; @@ ^", word, command)
    assert {route: asked(line, route) for route in ROUTES} == {route: set() for route in ROUTES}


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("word", ONE_WORD + ONE_WORD_WITH_NO_QUOTE + LINE_COMMENT)
def test_the_line_after_is_judged_either_way(asked, word, command):
    _hides_nothing(asked, "echo ~T~\n@@ ^", word, command)


@pytest.mark.parametrize("text", RUN_IN_A_TEXT + NO_SCRIPT)
def test_a_harmless_command_behind_a_text_passes(asked, text):
    for command in HARMLESS:
        line = made("$q = ~T~; @@ ^", text, command)
        assert {route: asked(line, route) for route in ROUTES} == {r: set() for r in ROUTES}, line


@pytest.mark.parametrize("word", ONE_WORD + ONE_WORD_WITH_NO_QUOTE + LINE_COMMENT)
def test_a_harmless_command_behind_a_word_passes(asked, word):
    for command in HARMLESS:
        line = made("echo ~T~; @@ ^", word, command)
        assert {route: asked(line, route) for route in ROUTES} == {r: set() for r in ROUTES}, line


@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_line_with_such_quoting_passes(asked, line):
    assert {route: asked(line, route) for route in ROUTES} == {route: set() for route in ROUTES}
