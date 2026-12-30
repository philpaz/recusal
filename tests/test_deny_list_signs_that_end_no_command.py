"""A dangerous option belongs to its command until a sign that really ends the command.

`;`, `&` and `|` end a command. In quotes, after an escape or in a redirect they end nothing:
``Remove-Item 'C:\\src\\R&D\\bin' -Recurse -Force`` is one command, and so are
``find . -exec grep x {} \\; -delete`` and ``git clean 2>&1 -fdx``. Each such line is asked beside
its neighbour, the same line without the sign, and has to be refused by the same rule.

Beside them stand lines that must pass. A sign that ends the command does so whatever stood
before it, and an option after it is another program's. A text that names a command is not one.
For an MCP tool, whose shell is not known, a line is read by both shells and refused if either
refuses. The lines that one of them reads otherwise are held apart, in ONE_SHELL_ONLY.

The commands are those of test_deny_list_long_middle.py. Its block with a switch holds more
lines of this kind, `\\;` and `2>&1` behind each wrapper among them; they are not repeated here.

The gate judges text, from a made-up home folder, and a test runs no program. What each line
is to its shell was seen all the same: bash 5.2 cut it into words with no program to be found, and
the parser of Windows PowerShell 5.1 read it. How PowerShell 7 reads it is not checked.
"""

import pytest
import test_deny_list_long_middle as long_middle
from test_deny_list_long_middle import BASH, FORMS, MCP, POWERSHELL

asked = long_middle.asked  # the fixture

SIGNS = ";&|"
#: the sign first in a name, in its middle, and last
FIRST, MIDDLE, LAST = PLACES = ("{}old", "R{}D/bin", "old{}")


def _line(form, word):
    """The line of a form with this word in it. Where the form has quotes of its own, the word
    takes their place, or they give way to it."""
    if "::Delete" in form:
        form = form.replace("'{}'", "{}")
    elif form.startswith("powershell") and '"' in word:
        form = form.replace('"', "'")
    return form.format(word)


def _refused_as_its_neighbour(asked, line, neighbour, tool):
    said, expected = (
        {(check, name) for check, names in asked(one, tool) for name in names or [None]}
        for one in (line, neighbour)
    )
    assert expected
    assert {check for check, _name in expected} <= {"destructive_command", "reverse_shell"}
    assert said == expected


# --- in quotes ----------------------------------------------------------------------------------

#: every sign in every place and quote, by the first tool a form is given to; three by the others
EVERY = [(quote, place, sign) for quote in "'\"" for place in PLACES for sign in SIGNS]
SOME = [("'", MIDDLE, "&"), ('"', FIRST, ";"), ("'", LAST, "|")]


@pytest.mark.parametrize(
    "form, tool, quote, place, sign",
    [
        (form, tool, *how)
        for form, tools in FORMS.items()
        for tool in tools
        for how in (EVERY if tool == tools[0] else SOME)
    ],
)
def test_a_sign_in_quotes_is_a_letter_of_the_name(asked, form, tool, quote, place, sign):
    line, neighbour = (_line(form, quote + place.format(letter) + quote) for letter in (sign, "x"))
    _refused_as_its_neighbour(asked, line, neighbour, tool)


#: where the quotes end takes some reading: one kind inside the other, an escaped one, one that
#: covers a part of the word, a backslash that escapes nothing. The neighbour has `x` for the sign
QUOTES_BESIDE_QUOTES = {
    BASH: (
        """find . -name "it's;old" -delete""",
        """find . -name 'a "b;c' -delete""",
        r"""find . -name "a \";b" -delete""",
        r"""find 'a\' -name 'b;c' -delete""",
        """find ./'R&D'/bin -delete""",
        """find "$SRC/R&D" -delete""",
        """find . -name 'a;b|c&d' -delete""",
        """echo "don't"; find . -name 'R;D' -delete""",
        r"""echo it\'s; find . -name 'R;D' -delete""",
        """# it's here\nfind . -name 'R;D' -delete""",
    ),
    POWERSHELL: (
        "Remove-Item 'it''s;old' -Recurse -Force",
        'Remove-Item "a `";b" -Recurse -Force',
        r"Remove-Item 'C:\old\','C:\R;D' -Recurse -Force",
        r'Remove-Item "C:\old\","C:\R;D" -Recurse -Force',
        """Remove-Item "it's;old" -Recurse -Force""",
        "Write-Host it`'s; Remove-Item 'R;D' -Recurse -Force",
    ),
}


@pytest.mark.parametrize(
    "line, tool",
    [
        (line, tool)
        for shell, lines in QUOTES_BESIDE_QUOTES.items()
        for line in lines
        for tool in (shell, MCP)
    ],
)
def test_a_sign_in_quotes_that_take_some_reading(asked, line, tool):
    start, command = line.rsplit("; ", 1) if "; " in line else ("", line)
    for sign in SIGNS:
        command = command.replace(sign, "x")
    neighbour = f"{start}; {command}" if start else command
    _refused_as_its_neighbour(asked, line, neighbour, tool)


# --- after an escape ----------------------------------------------------------------------------


def _escaped(form, tool):
    """How a sign is made a letter in the shell the line is for: by a backslash in bash, by a
    backtick in PowerShell. A backslash is a letter like any other to PowerShell, and the sign
    after it ends the command: that is held below."""
    return "`" if tool == POWERSHELL or form.startswith("Remove-Item") else "\\"


@pytest.mark.parametrize(
    "form, tool, place, sign",
    [
        (form, tool, place, sign)
        for form, tools in FORMS.items()
        if "::Delete" not in form and not form.startswith("powershell")
        for tool in tools
        for place, sign in (
            [(MIDDLE, sign) for sign in SIGNS] + [(FIRST, ";"), (LAST, "&")]
            if tool == tools[0]
            else [(MIDDLE, "&")]
        )
    ],
)
def test_an_escaped_sign_is_a_letter_of_the_name(asked, form, tool, place, sign):
    line = _line(form, place.format(_escaped(form, tool) + sign))
    _refused_as_its_neighbour(asked, line, _line(form, place.format("x")), tool)


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize(
    "line, neighbour",
    [
        (r"find . -exec grep -l x {} \; -delete", "find . -exec grep -l x {} + -delete"),
        ("find . -exec grep -l x {} ';' -delete", "find . -exec grep -l x {} + -delete"),
        ('find . -exec grep -l x {} ";" -delete', "find . -exec grep -l x {} + -delete"),
        (r"find . -exec ls -l {} \; -exec rm {} \;", "find . -exec ls -l {} + -exec rm {} +"),
        (r"find . -execdir gzip {} \; -delete", "find . -execdir gzip {} + -delete"),
        (r"find . -ok ls {} \; -delete", "find . -name ls -delete"),
        (
            r"find . -exec test -s {} \; -exec grep x {} \; -delete",
            "find . -exec test -s {} + -exec grep x {} + -delete",
        ),
        (
            r"find . -name '*.log' -exec gzip {} \; -o -name '*.tmp' -delete",
            "find . -name '*.log' -exec gzip {} + -o -name '*.tmp' -delete",
        ),
        (r"find 'x' R\&D -delete", "find 'x' RxD -delete"),
    ],
)
def test_the_end_of_an_exec_does_not_end_the_find(asked, line, neighbour, tool):
    _refused_as_its_neighbour(asked, line, neighbour, tool)


# --- in a redirect ------------------------------------------------------------------------------

#: redirects with a sign in them, and the same without it. `>|` writes over a file that is there
WITHOUT_ITS_SIGN = {
    "2>&1": "2>log",
    "1>&2": "1>log",
    ">&2": ">log",
    "&>log": ">log",
    "&>>log": ">>log",
    ">&log": ">log",
    ">|log": ">log",
    "2>&-": "2>log",
    "<&3": "<log",
    "*>&1": "*>log",
}
REDIRECTS = {
    BASH: ("1>&2", ">&2", "&>log", "&>>log", ">&log", ">|log", "2>&-", "<&3"),
    POWERSHELL: ("*>&1",),
    MCP: (">&2",),
}


@pytest.mark.parametrize(
    "form, tool, redirect",
    [
        (form, tool, "2>&1")
        for form, tools in FORMS.items()
        if "::Delete" not in form
        for tool in tools
    ]
    + [
        (form, tool, redirect)
        for form in ("find {} -delete", "git clean {} -fdx", "Remove-Item {} -Recurse -Force")
        for tool in FORMS[form]
        for redirect in REDIRECTS[tool]
        if not (tool == MCP and form.startswith("Remove-Item"))  # `>&2` is bash's
    ],
)
def test_a_redirect_does_not_end_the_command(asked, form, tool, redirect):
    line, neighbour = (
        _line(form, f"old {written}") for written in (redirect, WITHOUT_ITS_SIGN[redirect])
    )
    _refused_as_its_neighbour(asked, line, neighbour, tool)


# --- and a long middle --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "form, tool, sign, first",
    [
        (form, tool, sign, first)
        for form, tools in FORMS.items()
        for tool in tools
        for sign in (SIGNS if tool == tools[0] else "&")
        for first in (True, False)
    ],
    ids=str,
)
def test_a_quoted_sign_and_a_long_middle_hide_no_option(asked, form, tool, sign, first):
    if "::Delete" in form:
        words = [f"C:/R{sign}D/", long_middle._inside_quotes(300)]
        middle = f"'{''.join(words if first else words[::-1])}'"
    else:
        words = [f"'R{sign}D/bin'", long_middle._words(300)]
        middle = " ".join(words if first else words[::-1])
    assert len(middle) > 300
    _refused_as_its_neighbour(asked, _line(form, middle), _line(form, "'RxD/bin'"), tool)


# --- behind a wrapper ---------------------------------------------------------------------------

LONG = " ".join(long_middle.WRITTEN["git clean"][1])
#: a `git clean`, a find, and the neighbour of both by the word that is changed
KINDS = {
    "in quotes": ("git clean -e {} -fdx", "find . -name {} -delete", "'R;D'"),
    "after a backslash": ("git clean -e {} -fdx", "find . -name {} -delete", r"R\&D"),
    "in quotes, and long": (
        f"git clean -e {{}} {LONG} -fdx",
        f"find . -name {{}} -o {long_middle.FIND_NAMES} -delete",
        "'R|D'",
    ),
}


def _behind(kind, plain=False):
    clean, find, word = KINDS[kind]
    word = "RxD" if plain else word
    return long_middle._behind_wrappers(clean.format(word), find.format(word))


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize(
    "line, neighbour",
    [pair for kind in KINDS for pair in zip(_behind(kind), _behind("in quotes", plain=True))]
    + [
        (f"{shell} '{line}'", f"{shell} '{line.replace(sign, 'x')}'")
        for shell in ("sh -c", "bash -c", "sudo -u bob sh -c")
        for line, sign in (
            ('git clean -e "R;D" -fdx', ";"),
            ('find . -name "R|D" -delete', "|"),
            (r"find . -name R\&D -delete", r"\&"),
        )
    ],
)
def test_a_sign_that_ends_nothing_behind_a_wrapper(asked, line, neighbour, tool):
    _refused_as_its_neighbour(asked, line, neighbour, tool)


# --- among other commands -----------------------------------------------------------------------

#: a sign that does end its command stands before or after the dangerous one
AMONG = {
    BASH: ("cd src && {}", "ls; {}", "git fetch | cat; {}", "make & {}", "ls\n{}")
    + ("{}; ls", "{} | tee log", "{} && echo done", "{} 2>&1 | tail -3"),
    POWERSHELL: ("Set-Location src; {}", "Get-Date | Out-Null; {}", "gci\n{}", "{}; gci")
    + ("{} | Out-Null", "{} 2>&1 | Out-String"),
}


@pytest.mark.parametrize(
    "around, form, tool",
    [
        (around, form, tool)
        for shell, forms in (
            (BASH, ("find . -name {} -delete", "git clean -e {} -fdx")),
            (POWERSHELL, ("Remove-Item {} -Recurse -Force", "git clean -e {} -fdx")),
        )
        for around in AMONG[shell]
        for form in forms
        for tool in (shell, MCP)
    ],
)
def test_a_command_among_others_is_read_to_its_own_end(asked, around, form, tool):
    line, neighbour = (around.format(form.format(word)) for word in ("'R;D'", "'RxD'"))
    _refused_as_its_neighbour(asked, line, neighbour, tool)


# --- a word that would excuse the line ----------------------------------------------------------

#: What looks like a dry run, or like some other sign that nothing is lost, and is none: a value, a
#: name, taken back, another command's, or an option that keeps nothing from harm. The lines were
#: run, each in a folder and a repository made for it, by bash or by Windows PowerShell 5.1, and
#: what they delete, empty, write over or set was seen. Not seen: `chmod`, whose effect does not
#: show on Windows. Not run: `nc` and `sudo`
EXCUSES_NOTHING = {
    "a dry run": (
        # a value
        "git clean -e -n -e {} -fdx",
        "git clean --exclude -n -e {} -fdx",
        "git clean --exclude=-n -e {} -fdx",
        "git clean -e --dry-run -e {} -fdx",
        "git push -o -n origin {} --delete b",
        "git push -o --dry-run origin {} --delete b",
        "git push origin {} --delete b -o -n",
        "git push --push-option -n origin {} --delete b",
        "git push --push-option=-n origin {} --delete b",
        "git push --repo -n origin {} --delete b",
        "git push --repo=-n origin {} --delete b",
        "find {} -not -name -n -delete",
        "Remove-Item {} -Exclude '-WhatIf' -Recurse -Force",
        # a name
        "git clean -e {} -fdx -- k -n",
        "git checkout {} -- . -n",
        "truncate {} -s 0 -- -n",
        "Remove-Item {},'-WhatIf' -Recurse -Force",
        # taken back
        "git clean -n --no-dry-run -e {} -fdx",
        "git push -n --no-dry-run origin {} --delete b",
        "Remove-Item {} -Recurse -Force -WhatIf:$false",
        # another command's, a wrapper's, or in a comment
        "git clean -n; git clean -e {} -fdx",
        "git clean -e {} -fdx; git clean -n",
        "grep -n x k; find {} -delete",
        "Remove-Item k -WhatIf; Remove-Item {} -Recurse -Force",
        "nice -n 5 git clean -e {} -fdx",
        "echo k | xargs -n 1 git clean -e {} -fdx",
        "sudo -n git clean -e {} -fdx",
        "git clean -e {} -fdx # -n",
        # no dry run to this program
        "nc -n {} -e /bin/sh",
    ),
    "-- with nothing after it": (
        "git clean -e {} -fdx --",
        "git push origin {} --delete b --",
        "git branch {} -D b --",
        "git checkout -f {} --",
        "truncate {} -s 0 --",
        "chmod 777 {} -R --",
    ),
    "--unset": (
        # the hooks of a project that keeps them in a folder of its own no longer run
        "git config --file {} --unset core.hooksPath",
        "git config --file {} core.hooksPath --unset",
        "git config --comment --unset --file {} core.hooksPath x",
        "git config --unset x.y; git config --file {} core.hooksPath x",
    ),
    "another option": (
        "git clean -e -i -e {} -fdx",
        "git clean -e --help -e {} -fdx",
        "git clean -q -e {} -fdx",
        "git branch --list; git branch {} -D b",
        "find {} -print -delete",
        "truncate -c {} -s 0",
        "Remove-Item {} -Recurse -Force -Confirm:$false",
        "Remove-Item {} -Recurse -Force -ErrorAction SilentlyContinue",
    ),
    # these remove nothing. They are refused all the same, as `git clean -n -fdx` is today
    "a true dry run": (
        "git clean -n -e {} -fdx",
        "git clean --dry-run -e {} -fdx",
        "git push -n origin {} --delete b",
        "git push --dry-run origin {} --delete b",
    ),
    # needless: it only switches the branch, and nothing is lost. Held so because
    # `git checkout axb --` is refused today, and to read a line by its words never concludes less
    # than the search does
    "a switch of the branch": ("git checkout {} --",),
}


def _tools_of(form):
    if "Remove-Item" in form:
        return (POWERSHELL, MCP)
    return (BASH, POWERSHELL, MCP) if form.startswith("git") else (BASH, MCP)


@pytest.mark.parametrize(
    "kind, form, tool",
    [
        (kind, form, tool)
        for kind, forms in EXCUSES_NOTHING.items()
        for form in forms
        for tool in _tools_of(form)
    ],
)
def test_no_word_excuses_the_line(asked, kind, form, tool):
    _refused_as_its_neighbour(asked, form.format("'a;b'"), form.format("'axb'"), tool)


@pytest.mark.parametrize("tool", [BASH, POWERSHELL, MCP])
def test_a_forced_push_that_deletes_is_refused_by_a_part_of_its_neighbours_names(asked, tool):
    # The forced push is refused whatever stands beside it, and where a line is refused already
    # its words are not asked: that it deletes a branch as well may go unnamed. This row alone
    said, expected = (
        {(check, name) for check, names in asked(line, tool) for name in names}
        for line in (
            "git push --force-with-lease origin 'a;b' --delete b",
            "git push --force-with-lease origin 'axb' --delete b",
        )
    )
    assert {check for check, _name in expected} == {"destructive_command"}
    assert said
    assert said <= expected


# --- must pass: a sign that ends the command ------------------------------------------------------

ENDS = (
    "find . -name x; other -delete",
    "find . -name x;ls -delete",
    "find . -name x && ls -delete",
    "find . -name x || echo -delete",
    "find . -name x & wait; ls -delete",
    "find . | xargs grep -delete",
    "find . |& grep -delete x",
    "git status & grep -fdx y f",
    "git clean -n | grep -fdx y",
    "git branch -a; ls -D b",
    "git push origin main; ls --delete b",
    "git checkout main; ls -- .",
    "git config --list; grep core.hooksPath x",
    "chmod 644 a; ls -R 777 x",
    "truncate --help; head -s 0 f",
    # after a sign that ended nothing
    "find . -name 'R;D'; ls -delete",
    'find . -name "R&D" | grep -delete x',
    r"find . -name R\;D; ls -delete",
    r"find . -exec ls {} \; ; ls -delete",
    r"find . -exec ls {} \;; ls -delete",
    "find . 2>&1 | grep -delete x",
    "find . >&2; ls -delete",
    "git clean -n 2>&1 | grep -fdx y",
    "git clean -n &>log; ls -fdx",
    # after a backslash that escapes no sign, and an apostrophe that opens nothing
    r"find a\\; ls -delete",
    r"find 'a\'; ls -delete",
    r'find "a\\"; ls -delete',
    r"echo \"; find . -name x; ls -delete",
    r"echo it\'s; find . -name x; ls -delete",
    "echo \"don't\"; find . -name x; ls 'a' -delete",
    "# it's here\nfind . -name x; ls 'a' -delete",
    "find . -name x # old; -delete",
    # inside a word of the shell, a bracket or a script
    "(find . -name x); ls -delete",
    "echo $(find . -name x); ls -delete",
    "for f in a b; do find $f -name x; done; ls -delete",
    "if find . -name x; then ls -delete; fi",
    "case a in a) find .;; b) ls -delete;; esac",
    "sudo find . -name x; ls -delete",
    "nohup find . -name x & ls -delete",
    'sh -c "find . -name x; ls -delete"',
    "sh -c 'find . -name x'; ls -delete",
)
POWERSHELL_ENDS = (
    "Remove-Item a.txt; Get-ChildItem -Recurse -Force",
    "Remove-Item a.txt 2>&1 | Out-String; Get-ChildItem -Recurse",
    "Remove-Item 'R&D'; Get-ChildItem -Recurse -Force",
    "Remove-Item R`;D; Get-ChildItem -Recurse -Force",
    "Remove-Item a.txt # old; -Recurse",
    "ri a.txt; gci -Recurse -Force",
    "rd a; ls -Recurse -Force",
    "rmdir a; ls -Recurse",
    "del a.txt; dir -Recurse -Force",
    "erase a; ls -Recurse",
    "[IO.Directory]::Delete('a'); f $true",
    "git clean -n; Get-ChildItem -fdx",
    "git clean -n 2>&1 | Select-String -fdx",
    # a backslash is a letter, also before a quote or a sign; a backtick escapes the next letter
    r"Remove-Item 'C:\old\'; Get-ChildItem -Recurse -Force",
    r'Remove-Item "C:\old\"; Get-ChildItem -Recurse -Force',
    r"Remove-Item a\; Get-ChildItem -Recurse -Force",
    "Remove-Item a``; Get-ChildItem -Recurse",
    "Remove-Item 'it''s'; Get-ChildItem -Recurse -Force",
    "Write-Host \"don't\"; Remove-Item a.txt; Get-ChildItem 'b' -Recurse -Force",
    "Write-Host it`'s; Remove-Item a.txt; Get-ChildItem 'b' -Recurse",
)
#: harmless in the shell they are written for, and read otherwise by the other one: it gives the
#: option to the dangerous command, or a quote or backtick stays open to the end of the line. Each
#: is pinned to what an MCP tool answers: the operations it is refused for, or none where it
#: passes. A refusal is a cost of reading for either shell; that an answer changes has to be seen
ONE_SHELL_ONLY = {
    # to bash the sign is a letter, or the last quote or backtick never ends
    r"Remove-Item a\; Get-ChildItem -Recurse -Force": ("destructive",),
    r'Remove-Item "C:\old\"; Get-ChildItem -Recurse -Force': ("destructive",),
    "Remove-Item R`;D; Get-ChildItem -Recurse -Force": ("destructive",),
    "Write-Host it`'s; Remove-Item a.txt; Get-ChildItem 'b' -Recurse": (),
    # to Windows PowerShell 5.1 the quote never ends, or `&` is an error and ends nothing
    r"echo \"; find . -name x; ls -delete": (),
    r"echo it\'s; find . -name x; ls -delete": (),
    "nohup find . -name x & ls -delete": ("destructive",),
    "tee x.md <<'E'\ngit clean & -fdx\nE": ("git clean",),
}


def _asked_in(shell, lines):
    """Each line in the tool of its shell, and in an MCP tool unless one shell alone reads it as
    harmless."""
    return [(line, shell) for line in lines] + [
        (line, MCP) for line in lines if line not in ONE_SHELL_ONLY
    ]


@pytest.mark.parametrize(
    "line, tool", _asked_in(BASH, ENDS) + _asked_in(POWERSHELL, POWERSHELL_ENDS)
)
def test_an_option_after_a_sign_that_ends_the_command_passes(asked, line, tool):
    assert asked(line, tool) == []


@pytest.mark.parametrize(
    "line", [r"Remove-Item a\;b -Recurse -Force", r"git branch a\;b -D x", r"git branch a\|b -D x"]
)
def test_a_backslash_before_a_sign_keeps_no_command_open_in_powershell(asked, line):
    # `b` is the next command there, and the options are its own
    assert asked(line, POWERSHELL) == []
    # a backtick does keep it open
    assert [check for check, _names in asked(line.replace("\\", "`"), POWERSHELL)] == [
        "destructive_command"
    ]


@pytest.mark.parametrize(
    "line, tools",
    [
        # to PowerShell `git clean a\` ends at the sign, and it removes the folder `a`
        (r"git clean a\;b -fdx", (POWERSHELL,)),
        (r"git clean a\|b -fdx", (POWERSHELL,)),
        # the option is a part of a name to leave out, and all else goes
        ("git clean -e 'R;-fdx'", (BASH, POWERSHELL, MCP)),
    ],
)
def test_a_clean_that_is_no_dry_run_is_refused_without_the_option(asked, line, tools):
    for tool in tools:
        assert asked(line, tool) == [("destructive_command", ("git clean",))], tool


# --- must pass: the words as text ---------------------------------------------------------------

#: the text is one word to another program: a sign in it ends nothing, and nothing in it is a
#: command. The option stands after the sign, so a search that goes on past it finds both
TEXTS = (
    'git commit -m "find the file; -delete is not needed"',
    "git commit -m 'git clean; -fdx was too much'",
    'git commit -m "git branch | -D is gone"',
    'git commit -m "find x && ls -delete"',
    "git commit -m 'Remove-Item; -Recurse is left out'",
    'git tag -a v1 -m "git clean 2>&1 -fdx"',
    "git log --grep='git push; --delete'",
    'echo "find | -delete"',
    'echo "git clean & -fdx"',
    'grep -rnE "find .|ls -delete" docs',
    "grep -rnE 'git clean|-fdx' docs",
    "grep -rnE 'Remove-Item|-Recurse' docs",
    'rg "truncate|-s 0" docs',
)
HERE_DOCUMENTS = (
    "cat > notes.md <<'E'\nUse find first; -delete comes later.\nE",
    "cat <<'E'\nIt's git clean; -fdx isn't\nE",
    "cat <<E\nfind | -delete\nE",
    "tee x.md <<'E'\ngit clean & -fdx\nE",
    "git commit -F - <<'E'\nRemove-Item; -Recurse is left out\nE",
    "python - <<'E'\nfind = 1; x = 2 -delete\nE",
    "python - <<'E'\nparts = ['git clean', ';', '-fdx']\nE",
    "python - <<'E'\nx = 'find' + ' -print | sort -delete'\nE",
    "python - <<E\nprint('chmod a | ls -R 777')\nE",
)


HERE_STRINGS = (
    "@'\nUse Remove-Item first; -Recurse comes later.\n'@ | Set-Content notes.md",
    "$text = @'\nIt's git clean; -fdx isn't\n'@",
)


@pytest.mark.parametrize(
    "line, tool",
    [(line, tool) for line in TEXTS for tool in (BASH, POWERSHELL, MCP)]
    + _asked_in(BASH, HERE_DOCUMENTS)
    + _asked_in(POWERSHELL, HERE_STRINGS),
)
def test_a_text_with_the_words_and_a_sign_between_them_passes(asked, line, tool):
    assert asked(line, tool) == []


@pytest.mark.parametrize("line", ONE_SHELL_ONLY)
def test_a_line_that_one_shell_alone_reads_as_harmless_keeps_its_answer_for_mcp(asked, line):
    assert line in ENDS + POWERSHELL_ENDS + HERE_DOCUMENTS  # where it passes in its own shell
    operations = ONE_SHELL_ONLY[line]
    assert asked(line, MCP) == ([("destructive_command", operations)] if operations else [])


# --- must pass: an option that only looks so ------------------------------------------------------

LOOKS_SO = (
    "find . -name 'R;D' -print",
    "find . -name 'R;D' -deleted",
    "find . -name 'R;D-delete'",
    "find . -name 'R|D' -newer x-delete",
    r"find . -name R\&D -print",
    r"find . -exec grep x {} \; -print",
    r"find . -exec ls {} \; -exec cat {} \;",
    "find . 2>&1 -print",
    "git clean -e 'R;D' -n",
    "git clean 2>&1 --dry-run",
    "git push origin 'R;D'",
    "git branch 'R;D' -d",
    "chmod 644 'R;D' -v",
    "truncate -s 10M 'R;D'",
    r"find . -name 'rm*' -exec ls {} \;",
    # no sign in these: the letters of an option stand in a name or in another option
    "ncat --ssl some-host 443",
    "git checkout -b my-feature",
    "git push origin my-branch:refs/heads/x",
    'git tag -l "v*-d"',
    "git branch --list -d",
)
POWERSHELL_LOOKS_SO = (
    r"Remove-Item 'C:\src\R&D\a.txt'",
    "Remove-Item 'R;D' -Force",
    "Remove-Item R`;D -Force",
    "del 'R|D' -Force",
    "Get-ChildItem 'R;D' -Recurse -Force",
    "Copy-Item 'R;D' x -Recurse -Force",
    "[IO.Directory]::Delete('R;D',$false)",
    "git clean -e 'R;D' -n",
)


def _without_signs(line):
    line = line.replace("2>&1", ">log").replace(r"\;", "+")
    for sign in ("`;", r"\&", *SIGNS):
        line = line.replace(sign, "x")
    return line


@pytest.mark.parametrize(
    "line, tool",
    [(line, tool) for line in LOOKS_SO for tool in (BASH, MCP)]
    + [(line, tool) for line in POWERSHELL_LOOKS_SO for tool in (POWERSHELL, MCP)],
)
def test_a_command_without_the_dangerous_option_passes(asked, line, tool):
    assert asked(_without_signs(line), tool) == []  # and so does its neighbour
    assert asked(line, tool) == []


@pytest.mark.parametrize(
    "line, tools",
    [
        # a new line ends the command
        ("find . -name 'R;D'\nls -delete", (BASH, MCP)),
        ("git clean -n 2>&1\nls -fdx", (BASH, MCP)),
        ("Remove-Item 'R&D'\nGet-ChildItem -Recurse -Force", (POWERSHELL, MCP)),
        # the option is a part of a name
        ("git push -o 'R;-f'", (BASH, POWERSHELL, MCP)),
        ("git push -o 'R; -f'", (BASH, POWERSHELL, MCP)),
        ("Remove-Item 'R;-Recurse'", (POWERSHELL, MCP)),
        ("nc -zv 'a;b' my-server 443", (BASH, POWERSHELL, MCP)),
    ],
)
def test_a_line_keeps_passing_though_its_neighbour_is_refused_without_need(asked, line, tools):
    # each does no harm. The neighbour, without the sign, is refused today all the same; that is
    # not held here, and it is no reason to refuse these: the two agree when that is mended
    for tool in tools:
        assert asked(line, tool) == [], tool
