"""How a PowerShell block comment is read as a blank: beside a sign that sets a variable, beside
signs that begin no comment, in a text, and in bash.

The line without its comments is judged beside the line as written, so it only adds. No line here
is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest

from recusal import _credentials, _powershell, deny_list

POWERSHELL, MCP, BASH = "PowerShell", "mcp__shell__run", "Bash"
C = "<# x #>"
READ, REMOVED, WRITTEN = "credential_read", "destructive_command", "self_protection"
HOME_COPY = "Copy-Item ~ D:/o -Recurse"
CLEANED = "git clean 2>&1 -fdx"
JOINED = "('.cla' + 'ude/settings.json') x"

#: a comment and a sign that gives a variable a command: `@@` is where the comment stands
GIVEN = {
    f"@@ $a = {HOME_COPY}": READ,
    f"$a = @@ {HOME_COPY}": READ,
    f"$a @@ = {HOME_COPY}": READ,
    f"$a@@ = {HOME_COPY}": READ,
    f"$a =@@ {HOME_COPY}": READ,
    f"$a = @@{HOME_COPY}": READ,
    "$a = Copy-Item @@ ~ D:/o -Recurse": READ,
    "$a = Copy-Item@@ ~ D:/o -Recurse": READ,
    f"$a = (@@ {HOME_COPY})": READ,
    f"$a = @@ $b = {HOME_COPY}": READ,
    f"$a = & {{ @@ $b = @@ {HOME_COPY} }}": READ,
    f"@@ $a += {CLEANED}": REMOVED,
    f"$a += @@ {CLEANED}": REMOVED,
    f"$a@@ += {CLEANED}": REMOVED,
    "$a += git @@ clean 2>&1 -fdx": REMOVED,
    "$a += git@@ clean 2>&1 -fdx": REMOVED,
    f"$a += & {{ $b += @@ {CLEANED} }}": REMOVED,
    f"powershell -Command '$a = @@ {HOME_COPY}'": READ,
    f"powershell -Command '$a += @@ {CLEANED}'": REMOVED,
    f"$a = Join-Path (@@ {HOME_COPY}) x": READ,
}

#: signs that begin no comment, and then a comment: neither may be taken for the other
BESIDE_OTHERS = [
    # `<#` against the end of a word may be the word's own, and the later one is a comment
    f"echo a<# ; Set-Content {C} {JOINED}",
    f"echo a:<# ; Set-Content {C} {JOINED}",
    f"echo a<# ; Set-Content -Path:{C} {JOINED}",
    f"echo a<# ; Set-Content ('.cla' +{C}'ude/settings.json') x",
    f"echo a<# ; $d ={C} '.cla' + 'ude'; Set-Content $d/settings.json x",
    f"echo a<# ; $d={C} '.cla' + 'ude'; Set-Content $d/settings.json x",
    # in a text, a here-string, a line comment, or escaped
    f"'<#'; Set-Content {C} {JOINED}; '#>'",
    f"$a = @'\n<#\n'@; Set-Content {C} {JOINED}",
    f"$a = @'\r\nit's\r\n'@; Set-Content {C} {JOINED}",
    f"# <#\nSet-Content {C} {JOINED}",
    f"1,# <#\nSet-Content {C} {JOINED}",
    f"echo `<# x; Set-Content {C} {JOINED}",
    # after a value made one less, and after an option whose letters hold the signs
    f"$a += $b[0]--% 2kb#'\nSet-Content {C} {JOINED}",
    f"$a = $b++#'\nSet-Content {C} {JOINED}",
    f"echo -a<#x#>#${{b}}$c[0]{C};Set-Content {JOINED}",
    # against a redirection
    f"echo a 2>&1{C}; Set-Content {JOINED}",
]

#: what a text holds is a text, but for what its `$(...)` runs
IN_A_TEXT = {
    f'echo "$({C} Set-Content {JOINED})"': {WRITTEN},
    f'$a = @"\n$({C} Set-Content {JOINED})\n"@': {WRITTEN},
    f"Write-Host '{C} done'": set(),
    f'echo "{C} notes"': set(),
    f"Set-Content notes.txt '{C}'": set(),
}

#: lines the Bash tool passes, since bash does not read the signs as a comment
BASHS_OWN = [
    f"git {C} clean -fdx",
    f"git{C} clean -fdx",
    f"echo 'git {C} clean -fdx'",
    f"iex 'git {C} clean -fdx'",
    f"Remove-Item {C} 'a;b' -Recurse",
    "git clean <# ; #> -fdx",
]

ORDINARY = [
    "<# note #> npm run build",
    "Get-ChildItem src <# all of it #> | Select-Object Name",
    "$a = <# the port #> 8080; echo $a",
    "git status <# x #>",
    "if ($x) <# why #> { npm test }",
    "Copy-Item a.txt <# to #> b.txt",
    "Remove-Item <# old #> build.log",
    "$d = <# x #> Join-Path $HOME proj",
    "$a += <# x #> 1",
    "function f { <#\n.SYNOPSIS\nx\n#>\nparam($a)\nGet-Item $a }",
]


#: what Windows PowerShell 5.1's parser says of the signs against the end of each: they begin a
#: comment there, or they are letters of the word
BEGINS_THERE = [
    *(
        "echo 'a'",
        'echo "a"',
        "echo (a)",
        "echo $a[0]",
        "echo $a.b",
        "echo -a:",
        "echo a >",
        "echo a,",
    ),
    *(
        "$a = $b",
        "$a = 1",
        "$a = [int]",
        "$a = $b -eq 2",
        "$a = $b +",
        "1..2",
        "$a::b",
        "echo $a::'b'",
    ),
    *(
        "break x",
        "class A",
        "class A : B",
        "enum E { A = 1",
        "@{ a = 1; b",
        "[P(M = 1, a",
        "return $a",
    ),
    *(
        "try { a } catch [int]",
        "switch ($a) { 1 { b }",
        "if ($a",
        "foreach ($i in $a",
        "-join 1",
        "a |",
    ),
]
A_WORD_THERE = [
    *(
        "echo a",
        "echo a'b'",
        "echo a$(1)",
        "echo $a",
        "echo 1",
        "echo [int]",
        "echo -a",
        "echo a`'",
        'echo a`"',
    ),
    *(
        "a",
        "$a = b",
        "& $a",
        "switch ($a) { b",
        "@{ a = b",
        "return a",
        "return if",
        "!0x1",
        "echo ${a'b}",
    ),
]

#: a mark that opens no text, and then a comment
NO_TEXT = [
    *(
        "a$(')",
        "$b = a$('); b",
        "a | b$(#')",
        "echo :a'b",
        "echo ${a'b}",
        "echo `'",
        "echo 'a'#'\n",
        "$a#'\n",
    ),
    *(
        "echo a >b#'",
        'echo "$("\'")"',
        'echo "${a\'b}"',
        "echo @'\n'\n'@",
        "echo --% '\n",
        "echo ''''",
    ),
]


@pytest.mark.parametrize("line", BEGINS_THERE)
def test_a_comment_begins_where_a_word_has_ended(line):
    assert _powershell.uncommented(line + C, False) == line + " "
    assert _powershell.uncommented(f"{line}# ' {C}", True) == f"{line}# ' {C}"


@pytest.mark.parametrize("line", ["$a = $b[0]--% 2kb#'\n", "$a = $b++#'\n", '$a = $b--#"\n'])
def test_a_value_made_one_more_or_less_is_a_value_still(line):
    for glued in (True, False):
        assert _powershell.uncommented(f"{line}{C} b", glued) == f"{line}  b"


@pytest.mark.parametrize("line", ["-a<#x#>#${b}$c[0]", "-a<#x#>#$(1)", "echo -a=?<##>#${b}$c[0]"])
def test_an_options_letters_may_hold_the_signs(line):
    """5.1 ends the option before the `${` or the `$(`, so what follows may begin a comment."""
    assert _powershell.uncommented(line + C, False) == line + " "


@pytest.mark.parametrize("line", A_WORD_THERE)
def test_inside_a_word_the_signs_are_read_both_ways(line):
    assert _powershell.uncommented(line + C, False) == line + C
    assert _powershell.uncommented(line + C, True) == line + " "
    assert _powershell.uncommented(f"{line}# {C}", False) == f"{line}#  "


@pytest.mark.parametrize("line", NO_TEXT)
def test_a_mark_that_opens_no_text_hides_no_comment(line):
    if line == "echo a >b#'":
        line += "'"
    for glued in (True, False):
        assert _powershell.uncommented(f"{line}; {C} b", glued) == f"{line};   b"


@pytest.mark.parametrize("piece", ["${", "a$(", '"$(', "(", "{", "a'b'#", ":a'", "[a", "`"])
def test_a_long_line_of_openings_is_read_to_its_end(piece):
    text = piece * 1000
    for glued in (True, False):
        assert _powershell.uncommented(text, glued) == text


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    top = tmp_path_factory.mktemp("comment-reading")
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
                patched.setattr(deny_list, "_uncommented", lambda text: [])
            return {f.check for f in policy(tool, {"command": line}) if not f.passed}

    return checks


@pytest.mark.parametrize("line", GIVEN)
def test_a_comment_beside_a_sign_hides_no_command(asked, line):
    for tool in (POWERSHELL, MCP):
        assert GIVEN[line] in asked(line.replace("@@", ""), tool), tool
        assert GIVEN[line] in asked(line.replace("@@", C), tool), tool


@pytest.mark.parametrize("line", BESIDE_OTHERS)
def test_signs_that_begin_no_comment_hide_none_that_does(asked, line):
    for tool in (POWERSHELL, MCP, BASH):
        assert WRITTEN in asked(line, tool), tool


@pytest.mark.parametrize("line", IN_A_TEXT)
def test_a_comment_in_a_text_is_read_where_the_text_runs_it(asked, line):
    for tool in (POWERSHELL, MCP, BASH):
        assert asked(line, tool) == IN_A_TEXT[line], tool


@pytest.mark.parametrize("line", BASHS_OWN)
def test_the_bash_tool_is_not_widened_to_commands_found_by_their_words(asked, line):
    assert asked(line, BASH) == set()
    for tool in (POWERSHELL, MCP):
        assert REMOVED in asked(line, tool), tool


@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_line_with_a_comment_passes(asked, line):
    for tool in (POWERSHELL, MCP, BASH):
        assert asked(line, tool) == set(), tool


@pytest.mark.parametrize(
    "line", ["$d = <# x #> Join-Path $HOME .ssh", "$d = Join-Path <# x #> $HOME .ssh"]
)
def test_a_line_refused_for_its_comment_already_stays_so_a_stated_cost(asked, line):
    # the line without the comment passes; the reading adds and lifts nothing
    for tool in (POWERSHELL, MCP, BASH):
        assert asked(line.replace(C, ""), tool) == set(), tool
        assert asked(line, tool) == asked(line, tool, reading=False) == {READ}, tool


def test_the_reading_only_adds_what_the_line_without_the_comment_is_refused_for(asked):
    lines = [line.replace("@@", C) for line in GIVEN]
    for line in [*lines, *BESIDE_OTHERS, *IN_A_TEXT, *BASHS_OWN, *ORDINARY]:
        for tool in (POWERSHELL, MCP, BASH):
            before, after = asked(line, tool, reading=False), asked(line, tool)
            assert before <= after, (tool, line)
            assert after - before <= asked(line.replace(C, " "), tool), (tool, line)


@pytest.mark.parametrize("line", ["<# x; git clean -fdx", "git clean -fdx <# x", "Get-Date <# x"])
def test_a_comment_that_never_ends_is_read_as_before(asked, line):
    assert deny_list._uncommented(line) == []
    for tool in (POWERSHELL, MCP, BASH):
        assert asked(line, tool) == asked(line, tool, reading=False), tool


@pytest.mark.parametrize("opened", ['@"\n$(', '"$('])
def test_a_comment_in_texts_opened_one_in_another_is_found_however_deep(asked, opened):
    # more texts than Python's calls go deep: an answer, never an error
    deep = opened * 800
    assert deny_list._uncommented(f"{deep}{C} x") == [f"{deep}  x"]
    for tool in (POWERSHELL, MCP, BASH):
        assert asked(f"{deep}{C} git clean -fdx", tool), tool


@pytest.mark.parametrize("part", ["<#", "#>", "<# ", "<# <# #>", "a<#", '"$(', "-a:", "$a", "="])
def test_comments_are_looked_for_in_steps_that_keep_to_the_line_s_length(part):
    # one that could be split in many ways would never end here, at a hundred letters already
    for front in ("", "<# x #> ", '"'):
        for end in ("", " #>"):
            assert len(deny_list._uncommented(front + part * 800 + end)) <= 2
