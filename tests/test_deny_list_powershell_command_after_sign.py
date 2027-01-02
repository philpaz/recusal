"""A command after a sign that sets a PowerShell variable is judged as a line of its own too.

The gate adds that reading to those it makes of a line. Three things are held here: the reading
refuses a line only where the line's command, written bare, is refused without it, or where more
assignments stand one inside another than the gate reads, and then it says so; a copy or a move
of the home folder is refused after `=` as it is bare; and a command in a text stays a value. The
answers without the reading are asked of the same policy with the reading taken out.

In the lines below `@` stands for the sign and `^` for the command. No line is run: each is text
the public policy is asked about, from a made-up home folder.
"""

import pytest

from recusal import _credentials, _powershell, deny_list

SIGNS = ["=", "+=", "-=", "*=", "/=", "%=", "??="]
POWERSHELL, MCP, BASH = "PowerShell", "mcp__shell__run", "Bash"

HOME_COPIES = [
    "Copy-Item ~ D:/o -Recurse",
    "Copy-Item $HOME D:/o -Recurse",
    "Move-Item ~ D:/o",
    "mv ~ D:/o",
    "Compress-Archive ~ D:/o.zip",
    "robocopy $HOME D:/o /E",
]
#: commands the gate refuses bare, and commands it lets pass
COMMANDS = [
    *HOME_COPIES,
    "Copy-Item (Resolve-Path ~) D:/o -Recurse",
    "Remove-Item 'a;b' -Recurse",
    "git clean 2>&1 -fdx",
    "Get-Content ~/.npmrc",
    "Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))",
    "Set-Content ('.cla' + 'ude/settings.json') x",
    "'x' | Out-File .claude/settings.json",
    "Copy-Item notes.txt D:/o",
    "Copy-Item a.txt ~",
    "Get-ChildItem ~",
    "Get-Item ~",
    "Join-Path $HOME proj",
    "Remove-Item 'R;-Recurse'",
    "git status 2>&1",
    "1",
    "$HOME",
    "$b + 2",
    "@{ k = 1 }",
    "@('a', 'b')",
    "if ($x) { 1 } else { 2 }",
]
FORMS = [
    "$a @ ^",
    "$a@^",
    "$a @\n^",
    "$a = $b @ ^",
    "$a @ $b @ $c @ ^",
    "[string]$a @ ^",
    "[X.Y]::Z @ ^",
    "$env:X @ ^",
    "$a.b[$i + 1] @ ^",
    "$a, $b @ ^",
    "$a @ (^)",
    "$a @ & { ^ }",
    "echo x; $a @ ^",
    "if ($x) { $a @ ^ }",
    "<# x #> $a @ ^",
    "$z @ & { $a @ ^ }",
    "[Collections.Generic.Dictionary[string, int[]]]$a @ ^",
    '"$($a @ ^)"',
    "$a @ ^; echo x",
]
#: a form that gives its own command, with another assignment in it, as well as `^`
OUTER = {"$z @ & { $a @ ^ }": "& { $a @ ^ }"}
NESTS = ["powershell -Command {{ {} }}", 'pwsh -c "{}"']

#: a command in a text, and a script in one: a value, whatever sign sets it
TEXTS = [
    "'Copy-Item ~ D:/o -Recurse'",
    '"Copy-Item ~ D:/o -Recurse"',
    "'x' + 'Copy-Item ~ D:/o -Recurse'",
    "'Remove-Item ''a;b'' -Recurse'",
    "\"Remove-Item 'a;b' -Recurse\"",
    "@'\nCopy-Item ~ D:/o -Recurse\n'@",
    '@"\nCopy-Item ~ D:/o -Recurse\n"@',
    "@'\n$a = Copy-Item ~ D:/o -Recurse\n'@",
    "@'\n$a += Remove-Item 'a;b' -Recurse\n'@",
    "'x; $a = Copy-Item ~ D:/o -Recurse'",
    "'x; $a += git clean 2>&1 -fdx'",
    '"x; `$a = Copy-Item ~ D:/o -Recurse"',
    "'~/.npmrc'",
]


def _line(form, sign, command):
    return form.replace("^", "\0").replace("@", sign).replace("\0", command)


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    top = tmp_path_factory.mktemp("after-sign")
    (top / "home" / ".codex").mkdir(parents=True)
    (top / "work").mkdir()
    return top / "home", top / "work"


@pytest.fixture
def asked(folders, monkeypatch):
    """The checks a line is refused for by a tool, with the reading or with it taken out."""
    home, work = folders
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(work)
    policy = deny_list.deny_list_policy()

    def checks(line, tool, reading=True):
        with monkeypatch.context() as patched:
            if not reading:
                patched.setattr(deny_list, "_after_signs", lambda text: ([], 0))
            return {f.check for f in policy(tool, {"command": line}) if not f.passed}

    return checks


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", HOME_COPIES)
def test_a_copy_of_the_home_folder_is_refused_after_each_sign(asked, command, sign):
    for form in FORMS:
        line = _line(form, sign, command)
        for tool in (POWERSHELL, MCP):
            assert "credential_read" in asked(line, tool), (tool, line)
    for nest in NESTS:
        line = nest.format(_line("$a @ ^", sign, command))
        for tool in (POWERSHELL, MCP, BASH):
            assert "credential_read" in asked(line, tool), (tool, line)


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("form", FORMS)
def test_a_line_is_newly_refused_only_where_its_command_is_refused_bare(asked, form, sign):
    newly = 0
    for command in COMMANDS:
        line = _line(form, sign, command)
        for tool in (POWERSHELL, MCP):
            before, after = asked(line, tool, reading=False), asked(line, tool)
            assert before <= after, (tool, line)
            if after and not before:
                newly += 1
                bare = [command]
                if form in OUTER:
                    bare.append(_line(OUTER[form], sign, command))
                assert any(asked(one, tool, reading=False) for one in bare), (tool, line)
    assert newly or sign != "=" or form == "$a = $b @ ^"


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("text", TEXTS)
def test_a_command_in_a_text_stays_a_value(asked, text, sign):
    for form in ("$a @ ^", "$a@^", "$a = 1; $b @ ^", "$a @ ^; echo $a", "if ($x) { $a @ ^ }"):
        line = _line(form, sign, "^").replace("^", text)
        for tool in (POWERSHELL, MCP):
            assert asked(line, tool) == asked(line, tool, reading=False), (tool, line)


@pytest.mark.parametrize("sign", SIGNS)
def test_a_line_of_the_bash_tool_is_not_read_so(asked, sign):
    for command in COMMANDS:
        line = _line("$a @ ^", sign, command)
        assert asked(line, BASH) == asked(line, BASH, reading=False), line


@pytest.mark.parametrize(
    "line",
    [
        "if ($x) { $a = $HOME }",
        "if ($x) { $a = $HOME; $a }",
        "$z = if ($x) { $a = $HOME; $a }",
        "$z = & { $a = Get-Item ~ }",
    ],
)
def test_a_value_set_in_a_block_passes(asked, line):
    for tool in (POWERSHELL, MCP):
        assert asked(line, tool) == set(), tool


@pytest.mark.parametrize(
    ("line", "check"),
    [
        ("$z @ Get-Content (& { $a = Join-Path $HOME .npmrc })", "credential_read"),
        ("$z @ Remove-Item (& { $a = 'a;b' }) -Recurse", "destructive_command"),
    ],
)
@pytest.mark.parametrize("sign", SIGNS)
def test_a_command_is_judged_with_the_assignments_it_holds(asked, line, check, sign):
    for tool in (POWERSHELL, MCP):
        assert check in asked(_line(line, sign, ""), tool), tool


#: a command in a loop's head stands after a variable, and is a command there
LOOP_HEADS = [
    "Remove-Item 'a;b' -Recurse",
    "Remove-Item 'a|b' -Recurse -Force",
    "Remove-Item x *>&1 -Recurse -Force",
    "ri 'a;b' -r",
    "git clean 2>&1 -fdx",
    "git clean 'a;b' -fdx",
    "git push 'a;b' --force",
    "git reset 'a;b' --hard",
    "chmod -R 'a;b' 777",
    "cmd /c rd 'a;b' /s /q",
    "nc 'a;b' -e /bin/sh",
]


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", LOOP_HEADS)
def test_a_command_a_loop_goes_over_is_refused_after_each_sign(asked, command, sign):
    line = _line("$a @ foreach ($i in ^) { 1 }", sign, command)
    for tool in (POWERSHELL, MCP):
        assert asked(line, tool), tool


@pytest.mark.parametrize("sign", SIGNS)
def test_a_store_s_name_handed_on_to_a_command_stays_refused(asked, folders, monkeypatch, sign):
    below = folders[0] / "proj"
    below.mkdir(exist_ok=True)
    monkeypatch.chdir(below)
    for tool in (POWERSHELL, MCP):
        assert "credential_read" in asked(_line("$a @ '../.npmrc' | Get-Content", sign, ""), tool)


def test_a_store_s_folder_looked_for_on_the_disk_stays_refused(asked):
    for tool in (POWERSHELL, MCP):
        assert "credential_read" in asked("$d = Join-Path -Resolve $HOME .ssh", tool), tool


#: everyday assignments, written down before the reading was asked about any of them
ORDINARY = [
    "$p = Join-Path $HOME proj",
    "$cfg = Join-Path $env:USERPROFILE '.ssh/config'",
    "$d = Join-Path $HOME .ssh",
    "$d = ($HOME + '\\.ssh')",
    "$logs = Join-Path (Join-Path $HOME logs) (Get-Date -Format yyyy)",
    "$full = Resolve-Path ~",
    "$full = (Resolve-Path ~/proj).Path",
    "$here = Get-Location",
    "$n = (Get-ChildItem).Count",
    "$items = Get-ChildItem $HOME",
    "$items = Get-ChildItem ~ -Directory | Sort-Object LastWriteTime",
    "$n = (Get-Content n.txt).Count / 2",
    "$mb = (Get-Item x.zip).Length / 1MB",
    "$pct = $done / $total * 100",
    "$sum += $x.Length",
    "$i += 1",
    "$total = ($a + $b) / 2",
    "$when = Get-Date",
    "$when = (Get-Date).AddDays(-7)",
    "$stamp = Get-Date -Format 'yyyy-MM-dd'",
    "$age = ((Get-Date) - $start).TotalDays / 7",
    "$p = $fmt -f $HOME",
    "$msg = '{0} of {1}' -f $i, $n",
    "$opts = @{ Path = '~/proj'; Filter = '*.ps1' }; $f = Get-ChildItem @opts",
    "$ok = Test-Path ~/.ssh/config",
    '$env:PATH += ";$HOME/bin"',
    '$env:PATH = "$HOME/bin;$env:PATH"',
    "$old = $env:HOME",
    "$list = @($HOME, 'D:/o')",
    "$v = if (Test-Path ~/x) { $HOME } else { 'D:/o' }",
    "$parts = $HOME -split '[/\\\\]'",
    "$branch = git rev-parse --abbrev-ref HEAD",
    "$j = Get-Content package.json | ConvertFrom-Json",
    "$users = Get-ChildItem C:/Users | Select-Object -ExpandProperty Name",
    "$e = Test-Path ~/.ssh/id_rsa",
    "$k = Get-Item ~/.ssh/id_rsa",
    "$t = Get-Date",
    "$r = git status",
    '$o = python -c "print(1)"',
]
#: more of them, which another reading refuses with and without this one
REFUSED_ALREADY = [
    "$dir = Split-Path $PROFILE",
    "$name = Split-Path -Leaf $HOME",
    "$n = (Get-ChildItem $HOME).Count",
    "$half = [int]((Get-Content n.txt).Count / 2)",
    "$h = @{ Path = $HOME; Recurse = $true }",
    "$ok = Test-Path (Join-Path $HOME .npmrc)",
]


@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_assignment_passes(asked, line):
    for tool in (POWERSHELL, MCP):
        assert asked(line, tool) == set(), tool


@pytest.mark.parametrize("line", REFUSED_ALREADY)
def test_an_ordinary_assignment_refused_already_is_refused_for_no_more(asked, line):
    for tool in (POWERSHELL, MCP):
        assert asked(line, tool) == asked(line, tool, reading=False) != set(), tool


DEEPEST = deny_list._NESTED_SIGNS
NESTINGS = [
    ("$a @ & { ", " }"),
    ("$a.b @ (", ")"),
    ("if ($x) { $a @ ", " }"),
]


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize(("opens", "closes"), NESTINGS)
def test_assignments_past_the_bound_are_refused_for_that(asked, opens, closes, sign):
    def nested(depth, command):
        return _line(opens, sign, "") * depth + command + closes * depth

    for tool in (POWERSHELL, MCP):
        assert asked(nested(DEEPEST, "Get-Date"), tool) == set()
        assert "credential_read" in asked(nested(DEEPEST, "mv ~ D:/o"), tool)
        over = nested(DEEPEST + 1, "Get-Date")
        assert asked(over, tool, reading=False) == set()
        found = [f for f in deny_list.deny_list_policy()(tool, {"command": over}) if not f.passed]
        assert [f.check for f in found] == ["nested_too_deep"]
        assert f"more than {DEEPEST} assignments one inside another" in found[0].message
    assert asked(over, BASH) == asked(over, BASH, reading=False)


def test_the_slowest_line_found_keeps_its_answer_at_the_bound_and_past_it(asked, monkeypatch):
    for clock in ("_READ_SECONDS", "_JUDGE_SECONDS"):  # its answer, on a machine of any speed
        monkeypatch.setattr(deny_list, clock, float("inf"))
    items, texts = ",".join(f"'{i}'" for i in range(16)), " + ".join(["'n'"] * 350)
    loop = f"foreach ($i in {items}) {{ Get-Content $i, ({texts}) }}"

    def nested(depth):
        return "$a = & { " * depth + loop + " }" * depth

    assert asked(nested(DEEPEST), POWERSHELL) == set()
    assert asked(nested(DEEPEST + 1), POWERSHELL, reading=False) == set()
    assert asked(nested(DEEPEST + 1), POWERSHELL) == {"nested_too_deep"}


@pytest.mark.parametrize(("opens", "closes"), [("Join-Path (", ") x"), ("Split-Path (", ")")])
def test_name_makers_are_judged_down_to_the_brackets_a_line_may_have(
    asked, monkeypatch, opens, closes
):
    # each is judged again with no sign between, so the bound on assignments does not count them
    for clock in ("_READ_SECONDS", "_JUDGE_SECONDS"):
        monkeypatch.setattr(deny_list, clock, float("inf"))
    deepest = _powershell.MAX_DEPTH

    def nested(depth, command):
        return "$a = " + opens * depth + command + closes * depth

    for tool in (POWERSHELL, MCP):
        assert asked(nested(deepest, "Get-Date"), tool) == set()
        assert "credential_read" in asked(nested(deepest, "mv ~ D:/o"), tool)
        for reading in (False, True):
            over = asked(nested(deepest + 1, "Get-Date"), tool, reading=reading)
            assert over == {"too_many_names"}


def test_assignments_that_do_not_stand_in_one_another_have_no_bound(asked):
    side = "; ".join(f"$a{i} = Get-Date" for i in range(100))
    chain = " = ".join(f"$a{i}" for i in range(100)) + " = Get-Date"
    blocks = "; ".join("$a = & { $b = & { Get-Date } }" for _ in range(20))
    for line in (side, chain, blocks):
        assert asked(line, POWERSHELL) == set()


@pytest.mark.parametrize(
    "part", ["[a]", "[a] ", "[a[b]]", "[a[b, c]]", "$a[", "$a,", "<# x #>", '"$(']
)
def test_what_stands_before_a_sign_is_read_in_steps_that_keep_to_its_length(part):
    # one that could be split in many ways would never end here, at a hundred letters already
    for front in ("", "$a = "):
        assert deny_list._after_signs(front + part * 700)[1] <= 1
