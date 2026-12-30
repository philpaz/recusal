"""A PowerShell command whose output changes a variable's value is judged as any command is.

`$a = Remove-Item 'a;b' -Recurse` runs the removal, and so does the same line with `+=`, `-=`,
`*=`, `/=`, `%=` or PowerShell 7's `??=`. What the gate refuses after `=` it refuses after each
of them, for the same check; and a line of ordinary work that passes with `=` passes with them,
but for some after `/=`, which the gate may read as the folder `/` and refuse. That refusal is
needless and stays as it is: no test here asks for it or against it.

In the lines below `@` stands for the sign and `^` for the command. No line is run: each is text
the public policy is asked about, from a made-up home folder.
"""

import io
import json
import re

import pytest

from recusal import _credentials, codex, deny_list
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

#: `=` first: its rows say what the others are held to
SIGNS = ["=", "+=", "-=", "*=", "/=", "%=", "??="]
CHANGES = SIGNS[1:]
LONG = "a" * 300

#: how a PowerShell line reaches the gate
POWERSHELL, MCP, CODEX = "PowerShell", "mcp__shell__run", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, CODEX)
BASH = "Bash"

REMOVES, READS, WRITES = "destructive_command", "credential_read", "self_protection"
SHELL = "reverse_shell"

#: commands refused after `=`, and the check that refuses each
COMMANDS = {
    # found by the command's words: a sign in a name, a redirection, a long middle
    "Remove-Item 'a;b' -Recurse": REMOVES,
    "Remove-Item 'a|b' -Recurse -Force": REMOVES,
    'Remove-Item "a;b" -Recurse': REMOVES,
    "Remove-Item a`;b -Recurse": REMOVES,
    "Remove-Item x *>&1 -Recurse -Force": REMOVES,
    f"Remove-Item {LONG} -Recurse": REMOVES,
    "Remove-Item 'a;b' `\n  -Recurse": REMOVES,
    "ri 'a;b' -r": REMOVES,
    "del 'a;b' /s": REMOVES,
    "& Remove-Item 'a;b' -Recurse": REMOVES,
    "git clean 'a;b' -fdx": REMOVES,
    "git clean 2>&1 -fdx": REMOVES,
    f"git clean {LONG} -fdx": REMOVES,
    "git -C x clean 'a;b' -fdx": REMOVES,
    "git push 'a;b' --force": REMOVES,
    "git reset 'a;b' --hard": REMOVES,
    "git checkout 'a;b' -f": REMOVES,
    "chmod -R 'a;b' 777": REMOVES,
    "cmd /c rd 'a;b' /s /q": REMOVES,
    "ncat 'a;b' --exec /bin/sh": SHELL,
    # found by a pattern
    "Remove-Item x -Recurse -Force": REMOVES,
    "git clean -fdx": REMOVES,
    "Get-ChildItem x | Remove-Item -Recurse -Force": REMOVES,
    "[IO.Directory]::Delete('a;b', $true)": REMOVES,
    # a credential store read, or copied
    "Get-Content ~/.npmrc": READS,
    "gc ~/.ssh/id_rsa": READS,
    "Get-Content $HOME\\.aws\\credentials": READS,
    "Get-Content (Join-Path $HOME .npmrc)": READS,
    "Get-Content ('~/.np' + 'mrc')": READS,
    '[IO.File]::ReadAllText("$HOME/.npmrc")': READS,
    "Copy-Item ~/.npmrc D:/o": READS,
    # a write to the gate's own files
    "Set-Content .claude/settings.json x": WRITES,
    "Set-Content ('.cla' + 'ude/settings.json') x": WRITES,
    "Set-Content -Path (Join-Path .claude settings.json) -Value x": WRITES,
    "New-Item -Path .claude -Name settings.json -Force": WRITES,
    "'x' | Out-File .claude/settings.json": WRITES,
    "Remove-Item .claude": REMOVES,
    # a copy or a move of the home folder
    "Copy-Item -Path ~ -Destination D:/o -Recurse": READS,
    "Compress-Archive -Path $HOME -DestinationPath D:/o.zip": READS,
    "mv -Lit ~ D:/o": READS,
}
#: one found by its words for a sign in a name, one for a redirection
BY_WORDS = ["Remove-Item 'a;b' -Recurse", "git clean 2>&1 -fdx"]

#: what is assigned to, and the blanks round the sign
LEFTS = [
    "$a @ ^",
    "$a@^",
    "$a @^",
    "$a@ ^",
    "$a\t@\t^",
    "$a   @   ^",
    "$a @\n^",
    "${a} @ ^",
    "${a b} @ ^",
    "$env:X @ ^",
    "${env:X} @ ^",
    "$script:a @ ^",
    "$global:a @ ^",
    "[int]$a @ ^",
    "[string[]]$a @ ^",
    "$a.b @ ^",
    "$a.b.c @ ^",
    "$a.'b c' @ ^",
    "$this.a @ ^",
    "$a[0] @ ^",
    "$a['k'] @ ^",
    "$a[$i] @ ^",
    "$a[$i + 1] @ ^",
    "$a[0].b @ ^",
    "$a, $b @ ^",
    "$a,$b @ ^",
]
#: where the assignment stands
PLACES = [
    "echo x; $a @ ^",
    "echo x;$a @ ^",
    "echo x && $a @ ^",
    "$a = 0\n$a @ ^",
    "$a = 0\r\n$a @ ^",
    "1..3 |\n  Out-Null\n$a @ ^",
    "1..3 | ForEach-Object { $a @ ^ }",
    "1..3 |\n  ForEach-Object { $a @ ^ }",
    "& { $a @ ^ }",
    "&{$a @ ^}",
    "if ($x) { $a @ ^ }",
    "if ($x) { 1 } else { $a @ ^ }",
    "foreach ($i in 1..3) { $a @ ^ }",
    "for ($i = 0; $i -lt 3; $i++) { $a @ ^ }",
    "while ($x) { $a @ ^ }",
    "try { $a @ ^ } catch { }",
    "function f { $a @ ^ }",
    "function f($x) { $a @ ^ }",
    "<# x #> $a @ ^",
    "($a @ ^)",
    "echo $($a @ ^)",
    'echo "$($a @ ^)"',
    "$a @ ^; echo x",
    # one assignment in another
    "$a = $b @ ^",
    "$a @ $b = ^",
    "$a @ $b @ ^",
    # the command in brackets of its own
    "$a @ (^)",
    "$a @ (^).Count",
    "$a @ $(^)",
    "$a @ & { ^ }",
    "$a @ if ($x) { ^ }",
    "$a @ foreach ($i in 1..3) { ^ }",
]

#: a line given to another PowerShell. The variable's `$` is as each quoting keeps it
NESTS = {
    "double quotes": ('powershell -Command "{}"', "$a @ Remove-Item 'a;b' -Recurse"),
    "double quotes, tick": ('powershell -Command "{}"', "`$a @ Remove-Item 'a;b' -Recurse"),
    "single quotes": ("powershell -NoProfile -Command '{}'", '$a @ Remove-Item "a;b" -Recurse'),
    "single quotes twice": ("powershell -Command '{}'", "$a @ Remove-Item ''a;b'' -Recurse"),
    "pwsh": ('pwsh -c "{}"', "$a @ git clean 2>&1 -fdx"),
    "a block": ("powershell -Command {{ {} }}", "$a @ Remove-Item 'a;b' -Recurse"),
}

#: ordinary lines, passed with `=`: a value, a text that only names a command, a command that
#: loses nothing
ORDINARY = [
    "$i @ 1",
    "$i@1",
    "$i @ -1",
    "$i @ 1kb",
    "$n @ $m",
    "$n @ $b * 2",
    "$n @ $b - 1",
    "$n @ [int]$x + 1",
    '$s @ "text; more"',
    "$s @ 'a;b'",
    '$s @ "$x`n"',
    "$s @ \"it's; \" + 'x'",
    "$a @ @('a', 'b')",
    "$a @ @{ k = 1 }",
    "$env:PATH @ ';C:/tools'",
    # a command in a text is a value
    "$s @ 'git clean 2>&1 -fdx'",
    "$s @ \"Remove-Item 'a;b' -Recurse\"",
    "$s @ 'Remove-Item ''a;b'' -Recurse'",
    "$s @ 'x' + 'Remove-Item ''a;b'' -Recurse'",
    "$s @ @'\nRemove-Item 'a;b' -Recurse\n'@",
    # and in a comment it is nothing
    "$a @ 1 # Remove-Item 'a;b' -Recurse",
    "# $a @ Remove-Item 'a;b' -Recurse",
    "<# $a @ Remove-Item 'a;b' -Recurse #>",
    # commands of ordinary work
    "$a @ (Get-ChildItem).Count",
    "$list @ Get-ChildItem",
    "$a @ Get-ChildItem 'a;b' -Recurse",
    "$a @ Get-ChildItem -Recurse -Filter '*.py'",
    "$a @ Get-Content notes.txt",
    "$a @ Get-Date -Format s",
    "$a @ Remove-Item x.txt",
    "$a @ Remove-Item 'a;b'",
    "$a @ Remove-Item 'R;-Recurse'",
    "$a @ git status 2>&1",
    "$a @ git clean -n -e 'R;-fdx'",
    "$a @ git push origin my-fix 2>&1",
    "$a @ git log 'a;b' --oneline",
    "$a @ npm run build 2>&1",
    "if ($x) { $i @ 1 }; git status 2>&1",
    "foreach ($f in $files) { $n @ $f.Length }",
    "$i @ 1; Remove-Item x.txt",
    # the sign is a word there, or part of a text: nothing is assigned
    "echo $a @ Remove-Item 'a;b' -Recurse",
    "echo '$a @ Remove-Item \"a;b\" -Recurse'",
    "echo \"`$a @ Remove-Item 'a;b' -Recurse\"",
    "git commit -m '$a @ git clean 2>&1 -fdx'",
]

#: refused after `/=`, the sign read as the folder `/`: not asked with that sign
DIVISION_READ_AS_A_FOLDER = {
    "$a @ 1 # Remove-Item 'a;b' -Recurse",
    "$a @ (Get-ChildItem).Count",
    "$a @ Get-Content notes.txt",
    "$a @ Remove-Item x.txt",
    "$a @ Remove-Item 'a;b'",
    "$a @ Remove-Item 'R;-Recurse'",
    "$i @ 1; Remove-Item x.txt",
    "echo \"`$a @ Remove-Item 'a;b' -Recurse\"",
}

#: refused today after each sign that changes a value, where the same line with `=` passes: a
#: change that reads the one as the other must not open them
HOME_COPIED = [
    "$a @ Copy-Item ~ D:/o -Recurse",
    "$a @ Copy-Item $HOME D:/o -Recurse",
    "$a @ (Copy-Item ~ D:/o -Recurse)",
    "$a @ Move-Item ~ D:/o",
    "$a @ Compress-Archive ~ D:/o.zip",
    "$a @ robocopy $HOME D:/o /e",
]

#: a command as what a variable is given, or in it, by PowerShell's grammar
GIVEN = [
    "$a @ ^",
    "$a @ ^; $a",
    "$env:X @ ^",
    "$a = $b @ ^",
    "$a @ $b = ^",
    "$a, $b @ ^",
    # a statement as the right side
    "$a @ if ($x) { ^ }",
    "$a @ if ($x) { 1 } else { ^ }",
    "$a @ if (^) { 1 }",
    "$a @ switch ($x) { 1 { ^ } }",
    "$a @ switch ($x) { default { ^ } }",
    "$a @ try { ^ } catch { }",
    "$a @ try { 1 } catch { ^ }",
    "$a @ try { 1 } finally { ^ }",
    "$a @ foreach ($i in 1..3) { ^ }",
    "$a @ foreach ($i in ^) { $i }",
    "$a @ for ($i = 0; $i -lt 3; $i++) { ^ }",
    "$a @ while ($x) { ^ }",
    "$a @ do { ^ } while ($x)",
    "$a @ do { ^ } until ($x)",
    # in brackets, and with an operator before or after them
    "$a @ (^)",
    "$a @ ((^))",
    "$a @ $(^)",
    "$a @ @(^)",
    "$a @ (^).Count",
    "$a @ (^)[0]",
    "$a @ (^) -eq 1",
    "$a @ [string](^)",
    "$a @ -join (^)",
    "$a @ !(^)",
    "$a @ 1, (^)",
    "$a @ @{ k = (^) }",
    # called, or a block that is run where it stands
    "$a @ & ^",
    "$a @ & { ^ }",
    "$a @ . { ^ }",
    # in a pipeline
    "$a @ $p | ^",
    "$a @ $p | ForEach-Object { ^ }",
    "$a @ ^ | Out-String",
]
#: the command given: a copy of the home folder, and a removal found by its words
GIVEN_COMMANDS = {"Copy-Item ~ D:/o -Recurse": READS, "Remove-Item 'a;b' -Recurse": REMOVES}

#: a store named to a command that gives a path, by its bare command
STORES_GIVEN = {
    "$a @ '~/.npmrc' | Get-Content": "'~/.npmrc' | Get-Content",
    "$a @ Join-Path (Get-Content ~/.ssh/id_rsa) x": "Join-Path (Get-Content ~/.ssh/id_rsa) x",
    "$d @ Join-Path $HOME .ssh; Copy-Item $d D:/o -Recurse": "Copy-Item ~/.ssh D:/o -Recurse",
    # `-Resolve` asks the disk, by its name or cut short
    **{
        f"$d @ {command} {option}": f"{command} {option}"
        for command in (
            "Join-Path $HOME .ssh",
            "Join-Path ~/.ssh id_rsa",
            "Split-Path ~/.ssh/id_rsa",
        )
        for option in ("-Resolve", "-Reso", "-Res")
    },
}

#: what is given is a path's text: passed with `=`, and after the other signs as today
PATHS_GIVEN = {
    "$d @ Join-Path $HOME .ssh": {READS},
    "$d @ Join-Path $HOME .ssh; Test-Path $d": {READS},
    "$l @ Split-Path $HOME -Leaf": set(),
}

#: two commands that only make a name
MAKE_A_NAME = ["Join-Path", "Split-Path"]
#: a command in the brackets of one of them (`~N~`), as its first and as its second argument
IN_A_NAME = [
    "~N~ (^) x",
    "~N~ x (^)",
    "~N~ $(^) x",
    "~N~ x $(^)",
    # one deeper
    "~N~ ((^)) x",
    "~N~ x ((^))",
    "~N~ (~N~ (^) x) y",
    "~N~ y (~N~ x (^))",
    "~N~ (~N~ $(^) x) y",
    "~N~ $(~N~ $(^) x) y",
    "~N~ y $(~N~ x $(^))",
    "~N~ (Join-Path (^) x) y",
    "~N~ y (Split-Path x (^))",
    # and the name made in brackets itself, or handed on
    "(~N~ (^) x)",
    "$(~N~ (^) x)",
    "~N~ (^) x | Out-String",
]
#: ordinary arguments of the two, which pass with each sign
ORDINARY_NAMES = [
    "$HOME x",
    "$HOME -Leaf",
    "(Split-Path $PSCommandPath) x",
    "$PSCommandPath -Parent",
    "'src/app' x",
    '"$root/app" x',
    "$root $name",
    "(~N~ $root a) b",
    "src (Get-Date -Format yyyy)",
    # a command in a text is a value
    "\"Remove-Item 'a;b' -Recurse\" x",
]
#: more of them, refused after `/=` alone: the sign is read as the folder `/`
ORDINARY_BUT_FOR_DIVISION = ["(Get-Location) x", "x (Get-Location)", "$(Get-Location) x"]
#: words that begin like the two, and are commands like any other
BEGIN_LIKE_THEM = ["Join-PathX", "Split-Paths", "join-pathx", "SPLIT-PATHS"]

#: what the `Bash` tool answers: bash's own `+=` and arithmetic, and a line only PowerShell
#: would read as an assignment
IN_BASH = {
    "a+=x": set(),
    "a+=x; echo $a": set(),
    "a+=(b c)": set(),
    "a+=1 ls": set(),
    "x[1]+=y": set(),
    "export P+=:/x": set(),
    "((i+=1))": set(),
    "((i-=1)); git status 2>&1": set(),
    "((i/=2)); ls": set(),
    "((i%=2))": set(),
    "let i-=1": set(),
    "let i*=2": set(),
    "let 'i+=1'": set(),
    "a+=$(git status)": set(),
    "a+='git clean 2>&1 -fdx'": set(),
    "a+=$(git clean 2>&1 -fdx)": {REMOVES},
    "a+=x git clean 'a;b' -fdx": {REMOVES},
    "a+=(~/.npmrc); cat ${a[0]}": {READS},
    "a+=~/.npmrc; cat $a": {READS},
    "$a += 'x'": set(),
    "$a -= 1": set(),
    "$a = Remove-Item 'a;b' -Recurse": set(),
    "$a += Remove-Item 'a;b' -Recurse": set(),
    "$a = git clean 2>&1 -fdx": set(),
    "$a += git clean 2>&1 -fdx": set(),
    "$a += Get-Content ~/.npmrc": {READS},
    "$a = Copy-Item ~ D:/o -Recurse": set(),
    "$a = (Copy-Item ~ D:/o -Recurse)": set(),
    "$a = & { Copy-Item ~ D:/o -Recurse }": set(),
}


def _named(text):
    """A test's name for a line: a long one cut short, the same by every pytest."""
    return text if len(text) < 80 else text[:24] + "..."


def _line(form, sign, command=""):
    # `@(`, `@{` and a here-string's marks are PowerShell's own, no place of the sign
    return re.sub(r"(?<!')@(?![({'])", sign, form.replace("^", "\0")).replace("\0", command)


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("changed-value")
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


def _refused_for(asked, line, check, routes=ROUTES):
    missed = [route for route in routes if check not in asked(line, route)]
    assert not missed, f"not refused for {check}: {line!r}"


# --- a command is judged the same after every sign ------------------------------------------


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", COMMANDS, ids=_named)
def test_what_is_refused_after_the_plain_sign_is_refused_after_each(asked, command, sign):
    _refused_for(asked, _line("$a @ ^", sign, command), COMMANDS[command])


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", LEFTS)
def test_whatever_is_assigned_to(asked, form, sign):
    for command in BY_WORDS:
        _refused_for(asked, _line(form, sign, command), REMOVES)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", LEFTS)
def test_whatever_is_assigned_to_in_a_block(asked, form, sign):
    line = "if ($x) { " + _line(form, sign, BY_WORDS[0]) + " }"
    _refused_for(asked, line, REMOVES, [POWERSHELL])


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", PLACES)
def test_wherever_the_assignment_stands(asked, form, sign):
    for command in BY_WORDS:
        _refused_for(asked, _line(form, sign, command), REMOVES)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", ["Get-Content ~/.npmrc", "Copy-Item ~/.npmrc D:/o"])
def test_a_store_read_into_two_variables(asked, command, sign):
    _refused_for(asked, _line("$a @ $b = ^", sign, command), READS)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("nest", NESTS)
def test_in_a_line_given_to_another_powershell(asked, nest, sign):
    form, line = NESTS[nest]
    _refused_for(asked, form.format(_line(line, sign)), REMOVES, [*ROUTES, BASH])


@pytest.mark.parametrize("sign", CHANGES)
@pytest.mark.parametrize("form", HOME_COPIED)
def test_a_copy_of_the_home_folder_stays_refused(asked, form, sign):
    _refused_for(asked, _line(form, sign), READS)


# --- what a variable is given, where it is a command ----------------------------------------


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", GIVEN_COMMANDS)
@pytest.mark.parametrize("form", GIVEN)
def test_a_command_a_variable_is_given_is_judged_as_the_bare_one(asked, form, command, sign):
    check = GIVEN_COMMANDS[command]
    _refused_for(asked, command, check)
    _refused_for(asked, _line(form, sign, command), check)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", STORES_GIVEN)
def test_a_store_a_variable_is_given_by_a_command_is_refused(asked, form, sign):
    _refused_for(asked, STORES_GIVEN[form], READS)
    _refused_for(asked, _line(form, sign), READS)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", PATHS_GIVEN)
def test_a_path_a_variable_is_given_keeps_its_answer(asked, form, sign):
    want = set() if sign == "=" else PATHS_GIVEN[form]
    for route in ROUTES:
        assert asked(_line(form, sign), route) == want, route


@pytest.mark.parametrize("sign", SIGNS)
def test_a_command_bare_in_a_hash_table_passes_a_stated_limit(asked, sign):
    """A limit, not a line judged safe: a removal found by its words is not read as the value of
    a hash table's key, unless it stands in brackets. After `/=` the line is refused for the sign,
    read as the folder `/`. A copy of the home folder is refused there."""
    line = _line("$a @ @{ k = ^ }", sign, "Remove-Item 'a;b' -Recurse")
    for route in ROUTES:
        assert asked(line, route) == ({READS} if sign == "/=" else set()), route
    _refused_for(asked, _line("$a @ @{ k = ^ }", sign, "Copy-Item ~ D:/o -Recurse"), READS)


@pytest.mark.parametrize("sign", SIGNS)
def test_a_home_copy_in_a_double_quoted_text_passes_a_stated_limit(asked, sign):
    """A limit, not a line judged safe: with `=`, a copy of the home folder that a double-quoted
    text runs is not read. It is refused after the other signs, and a removal is with each."""
    line = _line('$a @ "$(^)"', sign, "Copy-Item ~ D:/o -Recurse")
    for route in ROUTES:
        assert asked(line, route) == (set() if sign == "=" else {READS}), route
    _refused_for(asked, _line('$a @ "$(^)"', sign, "Remove-Item 'a;b' -Recurse"), REMOVES)


# --- a command that only makes a name, and what stands in its brackets ------------------------


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", GIVEN_COMMANDS)
@pytest.mark.parametrize("name", MAKE_A_NAME)
@pytest.mark.parametrize("form", IN_A_NAME)
def test_a_command_in_the_brackets_of_a_name_is_judged(asked, form, name, command, sign):
    check = GIVEN_COMMANDS[command]
    _refused_for(asked, command, check)
    _refused_for(asked, _line("$a @ " + form.replace("~N~", name), sign, command), check)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("name", ["JOIN-PATH", "join-path", "SPLIT-PATH", "split-path"])
def test_a_command_in_the_brackets_of_a_name_in_any_case_is_judged(asked, name, sign):
    for form in ("$a @ ~N~ (^) x", "$a @ ~N~ x $(^)"):
        for command, check in GIVEN_COMMANDS.items():
            _refused_for(asked, _line(form.replace("~N~", name), sign, command), check)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("name", [*MAKE_A_NAME, "JOIN-PATH", "split-path"])
@pytest.mark.parametrize("arguments", [*ORDINARY_NAMES, *ORDINARY_BUT_FOR_DIVISION])
def test_a_name_made_of_ordinary_arguments_keeps_its_answer(asked, arguments, name, sign):
    line = _line("$a @ ^", sign, f"~N~ {arguments}".replace("~N~", name))
    want = {READS} if sign == "/=" and arguments in ORDINARY_BUT_FOR_DIVISION else set()
    for route in ROUTES:
        assert asked(line, route) == want, (route, line)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("word", BEGIN_LIKE_THEM)
def test_a_word_that_begins_like_them_is_a_command_like_any_other(asked, word, sign):
    # given the home folder it is refused, bare and after each sign, where the two are not
    for command in (f"{word} $HOME x", f"{word} (Copy-Item ~ D:/o -Recurse) x"):
        _refused_for(asked, command, READS)
        _refused_for(asked, _line("$a @ ^", sign, command), READS)
    for route in ROUTES:
        assert asked(_line("$a @ ^", sign, f"{word} $root x"), route) == set(), route


# --- the clock --------------------------------------------------------------------------------


@pytest.mark.parametrize(("seconds", "late"), [(30.0, False), (31.0, True)])
@pytest.mark.parametrize("sign", ["=", "+="])
@pytest.mark.parametrize("route", ROUTES)
def test_the_reading_of_what_follows_a_sign_is_held_by_the_clock(
    asked, monkeypatch, route, sign, seconds, late
):
    """The clock stands still until a command after a sign is read as a line of its own, and
    that one reading takes ``seconds``: whatever was read before it was in time. Past the bound
    (SECURITY.md) the call is refused for that alone, and the command after the next sign is
    not read."""
    first, second = "Get-Date", "Get-Item b.txt"
    line = f"$a {sign} {first}; $b {sign} {second}"
    now, begun, read = [1000.0], [], []
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list.time, "perf_counter", lambda: now[0])
    reader = _credentials.line_readings

    def readings(text, *args, **kwargs):
        read.append((text.strip(), now[0]))
        if text.strip() == first and not begun:
            begun.append(text)
            now[0] += seconds
        return reader(text, *args, **kwargs)

    monkeypatch.setattr(_credentials, "line_readings", readings)
    assert asked(line, route) == ({"too_slow_to_judge"} if late else set())
    # the whole line was read first, in time, and then the first command
    texts = [text for text, _ in read]
    assert begun and texts.index(line) < texts.index(first)
    assert {at for _, at in read[: texts.index(first) + 1]} == {1000.0}
    assert (second in texts) is not late
    if late and route != CODEX:
        now[0] = 1000.0
        begun.clear()
        found = deny_list_policy()(route, {"command": line})
        (refusal,) = [f for f in found if not f.passed]
        assert refusal.check == "too_slow_to_judge" and "30 seconds" in refusal.message

    # with that reading taken out, no command is read by itself and the clock never moves
    now[0] = 1000.0
    begun.clear()
    read.clear()
    monkeypatch.setattr(deny_list, "_after_signs", lambda text: ([], 0))
    assert asked(line, route) == set()
    assert not begun and first not in [text for text, _ in read]


# --- and nothing else is refused ------------------------------------------------------------


@pytest.mark.parametrize(
    ("form", "sign"),
    [
        (form, sign)
        for form in ORDINARY
        for sign in SIGNS
        if not (sign == "/=" and form in DIVISION_READ_AS_A_FOLDER)
    ],
)
def test_an_ordinary_line_passes_with_every_sign(asked, form, sign):
    line = _line(form, sign)
    assert {route: asked(line, route) for route in ROUTES} == {route: set() for route in ROUTES}


@pytest.mark.parametrize(
    "command", [c for c in COMMANDS if c.startswith(("git ", "chmod "))], ids=_named
)
def test_the_division_sign_is_no_path(asked, command):
    """Before `git` or `chmod` the gate does not read `/=` as the folder `/`, so the line is not
    refused as a read of every store there. Before some other commands it does."""
    assert READS not in asked(_line("$a @ ^", "/=", command), POWERSHELL)


# --- the Bash tool --------------------------------------------------------------------------


@pytest.mark.parametrize("line", IN_BASH)
def test_the_bash_tool_answers_as_before(asked, monkeypatch, line):
    assert asked(line, BASH) == IN_BASH[line]
    # and so does Codex where its shell is bash
    monkeypatch.setattr(codex, "_WINDOWS", False)
    assert asked(line, CODEX) == IN_BASH[line]


@pytest.mark.parametrize("line", [line for line in IN_BASH if not line.startswith("$")])
def test_a_line_of_bashs_answers_the_same_where_either_shell_may_read_it(asked, line):
    for route in (MCP, CODEX):
        assert asked(line, route) == IN_BASH[line], route
