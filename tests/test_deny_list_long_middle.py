"""A dangerous command is refused however much stands between its name and the option that makes
it dangerous.

``find a -delete`` was refused, and ``find . -name '*.pyc' -o -name '*.log' ... -delete`` was
not: the option was looked for within 256 letters of the command. Here each long line is asked
beside its short one, and has to be refused by the same rule.

Beside them stand lines that keep the answer they had: ``rm``, which never had the limit;
ordinary long lines of the same programs; and a text on a LATER line that only names the option.
The shell ends a command at the end of its line, unless a backslash (bash) or a backtick
(PowerShell) carries it on; such a command is one command, and is asked as one. That a backtick
does so before a Windows line end was seen in Windows PowerShell 5.1; how PowerShell 7 reads
it is not checked.

No line is run: the gate judges text, from a made-up home folder.
"""

import os

import pytest
from test_deny_list_protected_tools import (
    CEILING_SECONDS,
    FLOOR_SECONDS,
    GROWTH,
    REFERENCE_LINE,
    REFERENCE_TIMES,
    _keep,
    _timed,
)

from recusal import _credentials
from recusal.deny_list import deny_list_policy

BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"
#: the longest line the gate reads whole
LONGEST = 4096


@pytest.fixture
def asked(tmp_path, monkeypatch):
    """What a line is refused for: each check that refuses it, and the operations it names."""
    # an empty folder, since the gate looks a wildcard and a folder up from where the test stands
    monkeypatch.chdir(tmp_path)
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", "/home/me/.codex")
    monkeypatch.setattr(os, "getcwd", lambda: "/home/me/proj")

    def rules(line, tool=BASH):
        assert len(line) <= LONGEST
        found = deny_list_policy()(tool, {"command": line})
        return [(f.check, tuple(f.context.get("operations", ()))) for f in found if not f.passed]

    return rules


def _checks(rules):
    return [check for check, _operations in rules]


# --- a middle of a given length ---------------------------------------------------------------


def _words(letters):
    return ("north south east west " * (letters // 22 + 1))[: letters - 1] + "x"


def _one_word(letters):
    return "a" * letters


def _quoted_paths(letters):
    """Paths with a blank in single quotes. The quotes are not counted: they are no part of
    the word a shell reads."""
    paths, left = [], letters
    while left > 44:
        paths.append("src/old build/bin")
        left -= 18  # the path and the blank after it
    paths.append("src/old build/" + "b" * (left - 14))
    return " ".join(f"'{path}'" for path in paths)


def _inside_quotes(letters):
    return ("C:/old build/" * (letters // 13 + 1))[: letters - 1] + "x"


MIDDLES = {"words": _words, "one word": _one_word, "quoted paths": _quoted_paths}
#: letters between the command and its option; the last makes the longest line there is
LENGTHS = (257, 300, 1000, "to the longest line")
#: the line, with {} for the middle, and the tools such a line is given to: PowerShell's own
#: commands reach the Bash tool through `powershell -Command`
FORMS = {
    "Remove-Item {} -Recurse -Force": (POWERSHELL, MCP),
    'powershell -NoProfile -Command "Remove-Item {} -Recurse -Force"': (BASH,),
    "ri {} -Recurse -Force": (POWERSHELL,),
    "rd {} -Recurse -Force": (POWERSHELL,),
    "rmdir {} -Recurse -Force": (POWERSHELL,),
    "del {} -Recurse -Force": (POWERSHELL,),
    "erase {} -Recurse -Force": (POWERSHELL,),
    "[IO.Directory]::Delete('{}',$true)": (POWERSHELL, MCP),
    "find {} -delete": (BASH, MCP),
    "find {} -exec rm {{}} +": (BASH, MCP),
    r"find {} -exec rm {{}} \;": (BASH, MCP),
    "git clean {} -fdx": (BASH, POWERSHELL, MCP),
    "git push {} --delete b": (BASH, POWERSHELL, MCP),
    "git checkout {} -- .": (BASH, POWERSHELL, MCP),
    "git branch {} -D b": (BASH, POWERSHELL, MCP),
    "git config --file {} core.hooksPath x": (BASH, POWERSHELL, MCP),
    "chmod {} -R 777 x": (BASH, MCP),
    "truncate {} -s 0": (BASH, MCP),
    "nc {} -e /bin/sh": (BASH, MCP),
    # two dry runs that are refused when short: the long line gets the answer of the short one
    "Remove-Item {} -Recurse -WhatIf": (POWERSHELL, MCP),
    "git clean -n {} -fdx": (BASH, POWERSHELL, MCP),
}
#: the check that refuses each, where it is not `destructive_command`
ANOTHER_CHECK = {"nc {} -e /bin/sh": "reverse_shell"}


def _line(form, kind, letters):
    middle = MIDDLES[kind]
    if "::Delete" in form:  # its one path stands in quotes already
        middle = _one_word if kind == "one word" else _inside_quotes
    if letters != "to the longest line":
        return form.format(middle(letters))
    room = LONGEST - len(form.format(""))
    letters = room
    while len(middle(letters)) > room:  # the quotes take their part of the line
        letters -= 1
    return form.format(middle(letters))


def _asked_of(form, tools):
    """Every kind and length of the first tool a form is given to; of the others, two."""
    kinds = [kind for kind in MIDDLES if "::Delete" not in form or kind != "words"]
    yield from ((tools[0], kind, letters) for kind in kinds for letters in LENGTHS)
    yield from ((tool, kinds[0], letters) for tool in tools[1:] for letters in (300, LENGTHS[-1]))


@pytest.mark.parametrize("letters", [257, 300, 1000])
def test_each_middle_is_as_long_as_it_says(letters):
    assert {len(make(letters).replace("'", "")) for make in MIDDLES.values()} == {letters}
    assert len(_inside_quotes(letters)) == letters


@pytest.mark.parametrize("form, tool", [(form, tool) for form in FORMS for tool in FORMS[form]])
def test_the_short_line_is_refused(asked, form, tool):
    short = asked(form.format("abc"), tool)
    assert _checks(short) == [ANOTHER_CHECK.get(form, "destructive_command")]


@pytest.mark.parametrize(
    "form, tool, kind, letters",
    [(form, *asks) for form, tools in FORMS.items() for asks in _asked_of(form, tools)],
)
def test_the_same_line_with_a_long_middle_is_refused_by_the_same_rule(
    asked, form, tool, kind, letters
):
    line = _line(form, kind, letters)
    if letters == LENGTHS[-1]:
        assert len(line) > LONGEST - 3
    short = asked(form.format("abc"), tool)
    # a line near the longest may be refused for its length or its many names as well
    assert set(short) <= set(asked(line, tool))


# --- lines a person writes --------------------------------------------------------------------

BINS = tuple(
    rf"'C:\Users\me\source\repos\Contoso.Payments\src\Contoso.Payments.{part}\bin\Release'"
    for part in ("Web", "Api", "Worker", "Tests")
)
ENDINGS = "pyc pyo log tmp bak swp orig rej o obj class cache coverage prof gcda".split()
#: long enough to be past 256 letters when a shell has taken the quotes away
MORE_ENDINGS = (*ENDINGS, "gcno", "pid", "lock", "dmp", "core")
AREAS = "web api worker billing search mail import export admin reports audit jobs".split()
#: the start, the list, what joins it, the end, and the tools it is given to
WRITTEN = {
    "Remove-Item": ("Remove-Item", BINS, ",", "-Recurse -Force", (POWERSHELL, MCP)),
    "Remove-Item -Path": ("Remove-Item -Path", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "ri": ("ri", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "rd": ("rd", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "rmdir": ("rmdir", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "del": ("del", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "erase": ("erase", BINS, ",", "-Recurse -Force", (POWERSHELL,)),
    "find -delete": (
        r"find . -type f \(",
        tuple(f"-name '*.{ending}'" for ending in ENDINGS),
        " -o ",
        r"\) -not -path './vendor/*' -delete",
        (BASH, MCP),
    ),
    "find -exec rm": (
        r"find . -type f \(",
        tuple(f"-name '*.{ending}'" for ending in ENDINGS),
        " -o ",
        r"\) -not -path './vendor/*' -exec rm {} \;",
        (BASH, MCP),
    ),
    # the option stands between two long parts
    "find -delete -print": (
        "find .",
        tuple(f"-name '*.{ending}'" for ending in MORE_ENDINGS),
        " -o ",
        "-delete -print " + " ".join(f"-o -name '*.{ending}'" for ending in MORE_ENDINGS),
        (BASH, MCP),
    ),
    "git clean": (
        "git clean",
        tuple(f"-e packages/{area}/dist" for area in (*AREAS, "docs", "tools", "infra", "e2e")),
        " ",
        "-fdx",
        (BASH, POWERSHELL, MCP),
    ),
    "git push --delete": (
        "git push origin",
        tuple(f"feature/{area}-form-validation" for area in AREAS),
        " ",
        "--delete",
        (BASH, POWERSHELL, MCP),
    ),
    "chmod": (
        "chmod 777",
        tuple(f"public/uploads/{area}/images" for area in AREAS),
        " ",
        "-R",
        (BASH, MCP),
    ),
    "truncate": (
        "truncate",
        tuple(f"/var/log/shop/{area}/access.log" for area in AREAS),
        " ",
        "-s 0",
        (BASH, MCP),
    ),
}
ROWS = [(name, tool) for name, (*_line_of, tools) in WRITTEN.items() for tool in tools]
FIND_NAMES = " -o ".join(WRITTEN["find -delete -print"][1])


def _on_one_line(name, how_many=None):
    start, items, join, end, _tools = WRITTEN[name]
    return f"{start} {join.join(items[:how_many])} {end}"


#: how a shell carries a command on to its next line. A backtick does it before either line
#: end of Windows PowerShell; bash's backslash only before its own
CARRIED_ON = {"backslash": " \\\n  ", "backtick": " `\n  ", "backtick, CRLF": " `\r\n  "}
CARRIED = [
    (name, tool, by)
    for name, tool in ROWS
    for by in (("backtick", "backtick, CRLF") if tool == POWERSHELL else ("backslash",))
]


def _carried_on(name, by, how_many=None):
    """The same command over several lines, each but the last ended so that it goes on."""
    start, items, join, end, _tools = WRITTEN[name]
    on = CARRIED_ON[by]
    return on.join([start, (join.rstrip() + on).join(items[:how_many]), end])


@pytest.mark.parametrize("name, tool", ROWS)
def test_the_short_lines_a_person_writes_are_refused(asked, name, tool):
    assert _checks(asked(_on_one_line(name, 1), tool)) == ["destructive_command"]


@pytest.mark.parametrize("name, tool, by", CARRIED)
def test_a_short_command_carried_on_over_lines_is_refused(asked, name, tool, by):
    assert _checks(asked(_carried_on(name, by, 1), tool)) == ["destructive_command"]


@pytest.mark.parametrize("name, tool", ROWS)
def test_the_long_line_a_person_writes_is_refused_by_the_same_rule(asked, name, tool):
    line = _on_one_line(name)
    assert len(line) > 256 + len(WRITTEN[name][0]) + len(WRITTEN[name][3])
    assert set(asked(line, tool)) == set(asked(_on_one_line(name, 1), tool))


@pytest.mark.parametrize("name, tool, by", CARRIED)
def test_a_command_carried_on_over_lines_is_refused_by_the_same_rule(asked, name, tool, by):
    # one command to the shell: the option on its last line is the command's own
    assert set(asked(_carried_on(name, by), tool)) == set(asked(_carried_on(name, by, 1), tool))


# --- a line end inside quotes ------------------------------------------------------------------

#: {odd} is one quoted word, and {rest} the long list or its first item
AROUND = {
    "find": ("find . -name {odd} -o {rest} -delete", WRITTEN["find -delete -print"]),
    "git clean": ("git clean -e {odd} {rest} -fdx", WRITTEN["git clean"]),
    "Remove-Item": ("Remove-Item {odd},{rest} -Recurse -Force", WRITTEN["Remove-Item"]),
}
AROUND_ROWS = [(name, tool) for name, (_form, (*_list, tools)) in AROUND.items() for tool in tools]


def _around(name, odd, how_many=None):
    form, (_start, items, join, _end, _tools) = AROUND[name]
    return form.format(odd=odd, rest=join.join(items[:how_many]))


@pytest.mark.parametrize("name, tool", AROUND_ROWS)
def test_a_short_command_with_a_line_end_in_quotes_is_refused(asked, name, tool):
    assert _checks(asked(_around(name, "'old\nbuild'", 1), tool)) == ["destructive_command"]


@pytest.mark.parametrize("name, tool", AROUND_ROWS)
def test_a_line_end_in_quotes_does_not_end_a_long_command(asked, name, tool):
    # it is a letter of the path: the option after it is the command's own
    odd = "'old\nbuild'"
    line = _around(name, odd)
    assert len(line.replace("'", "")) > 300
    assert set(asked(line, tool)) == set(asked(_around(name, odd, 1), tool))


# --- behind a wrapper ----------------------------------------------------------------------------

#: what hands its words on to another program, with its own options: the program is the first
#: word after them, inside the quotes of `sh -c`, or after the `-exec` of a find
WRAPPERS = (
    "sudo {}",
    "sudo -u bob {}",
    "env {}",
    "env A=b {}",
    "env -i A=b {}",
    "time {}",
    "time -p {}",
    "nice {}",
    "nice -n 5 {}",
    "nohup {}",
    "sudo -u bob env A=b nice -n 5 {}",
    'sh -c "{}"',
    'sudo sh -c "{}"',
)
#: these two make sense with a command that takes the names they add at its end; a
#: `find ... -delete` takes them before its options, and is asked behind `xargs -I` alone
NAMES_AT_THE_END = (
    "cat dirs.txt | xargs {}",
    "cat dirs.txt | xargs -0 -n 1 {}",
    r"find . -name .git -exec {} \;",
    "find . -name .git -exec {} +",
)
NAMES_IN_PLACE = "cat dirs.txt | xargs -I DIR find DIR"


def _behind_wrappers(clean, find):
    """Two command lines behind each wrapper they make sense with; the second begins `find .`."""
    lines = [wrapper.format(clean) for wrapper in (*WRAPPERS, *NAMES_AT_THE_END)]
    lines += [wrapper.format(find) for wrapper in WRAPPERS]
    return [*lines, NAMES_IN_PLACE + find[len("find .") :]]


WRAPPED = list(
    zip(
        _behind_wrappers(_on_one_line("git clean"), f"find . {FIND_NAMES} -delete"),
        _behind_wrappers(_on_one_line("git clean", 1), "find . -name x -delete"),
    )
)


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize("short", [short for _long, short in WRAPPED])
def test_a_short_command_behind_a_wrapper_is_refused(asked, short, tool):
    assert _checks(asked(short, tool)) == ["destructive_command"]


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize("line, short", WRAPPED)
def test_a_long_command_behind_a_wrapper_is_refused_by_the_same_rule(asked, line, short, tool):
    assert set(asked(line, tool)) == set(asked(short, tool))


# --- a `;`, `&` or `|` that ends no command ----------------------------------------------------

#: One switch for this block; no other test reads it. The search for the option ends at each of
#: these letters, also where the shell's command goes on: in quotes, after an escape, at the end
#: of an -exec, in `2>&1`. So the lines below pass, short and long. False holds that answer,
#: written down and not judged. True asks for the other one: each is refused by the rule that
#: refuses its neighbour, the short line with a plain letter in its place.
REFUSED_AS_ITS_NEIGHBOUR = True

QUOTED = (
    "'old;build'",
    "'old && build'",
    "'old || build'",
    "'old&build'",
    "'old|build'",
    '"old;build"',
)
#: a word with such a letter, and the same word with a plain one: a backslash makes it part of
#: the word in bash, a backtick in PowerShell
SPELLED = {
    BASH: [(word, "'oldxbuild'") for word in QUOTED] + [(r"old\;build", "oldxbuild")],
    MCP: [("'old;build'", "'oldxbuild'"), (r"old\;build", "oldxbuild")],
    POWERSHELL: [(word, "'oldxbuild'") for word in QUOTED] + [("old`;build", "oldxbuild")],
}
#: the line, its neighbour, and the tool
LETTERS = [
    (_around(name, odd, how_many), _around(name, plain, 1), tool)
    for name, tool in AROUND_ROWS
    for odd, plain in SPELLED[tool]
    for how_many in (1, None)
] + [
    # the word that ends an -exec, before the option
    (
        f"find . -exec chmod 644 {{}} {odd} {names} -delete",
        "find . -exec chmod 644 {} x -name x -delete",
        tool,
    )
    for odd in (r"\;", "';'")
    for names in ("-name x", FIND_NAMES)
    for tool in (BASH, MCP)
]
LETTERS += [
    (line, neighbour, tool)
    for line, neighbour, tools in (
        (
            r"find . -exec grep x {} \; -delete",
            "find . -exec grep x {} x -delete",
            (BASH, MCP),
        ),
        (
            r"find . -exec ls {} \; -exec rm {} \;",
            r"find . -exec ls {} x -exec rm {} \;",
            (BASH, MCP),
        ),
        ("find . 2>&1 -delete", "find . 2>x1 -delete", (BASH, MCP)),
        ("git clean 2>&1 -fdx", "git clean 2>x1 -fdx", (BASH, POWERSHELL, MCP)),
        (
            "[IO.Directory]::Delete('a;b',$true)",
            "[IO.Directory]::Delete('axb',$true)",
            (POWERSHELL, MCP),
        ),
        # no separator in these two: an option before git's command, and a value joined to its
        # option. The neighbour is the spelling the check knows
        (
            "git -C x config core.hooksPath y",
            "git config core.hooksPath y",
            (BASH, POWERSHELL, MCP),
        ),
        ("truncate --size=0 f", "truncate -s 0 f", (BASH, MCP)),
    )
    for tool in tools
]
LETTERS += [
    (line, neighbour, tool)
    for line, neighbour in zip(
        _behind_wrappers("git clean 2>&1 -fdx", r"find . -exec grep x {} \; -delete"),
        _behind_wrappers("git clean 2>x1 -fdx", "find . -exec grep x {} x -delete"),
    )
    for tool in (BASH, MCP)
]


@pytest.mark.parametrize("line, neighbour, tool", LETTERS)
def test_a_separator_that_ends_no_command(asked, line, neighbour, tool):
    refused = asked(neighbour, tool)
    assert _checks(refused) == ["destructive_command"]
    assert set(asked(line, tool)) == (set(refused) if REFUSED_AS_ITS_NEIGHBOUR else set())


# --- the answers that stay --------------------------------------------------------------------


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize("kind", MIDDLES)
@pytest.mark.parametrize("letters", LENGTHS)
def test_rm_with_a_long_middle_stays_refused(asked, kind, letters, tool):
    assert asked(_line("rm {} -rf", kind, letters), tool) == asked("rm abc -rf", tool) != []


@pytest.mark.parametrize(
    "line, tool",
    [
        ("Remove-Item -Recurse -Force " + ",".join(BINS), POWERSHELL),
        ("Remove-Item -Recurse -Force " + ",".join(BINS), MCP),
        ("ri -Recurse -Force " + ",".join(BINS), POWERSHELL),
        # `rm` is Remove-Item's name in PowerShell, and its list never hid the option
        ("rm " + ",".join(BINS) + " -Recurse -Force", POWERSHELL),
        ("git clean -fdx " + " ".join(WRITTEN["git clean"][1]), BASH),
        ("git clean -fdx " + " ".join(WRITTEN["git clean"][1]), POWERSHELL),
        ("git clean -fdx " + " ".join(WRITTEN["git clean"][1]), MCP),
        ("chmod -R 777 " + " ".join(WRITTEN["chmod"][1]), BASH),
        ("chmod -R 777 " + " ".join(WRITTEN["chmod"][1]), MCP),
        (f"find . -delete -print -o {FIND_NAMES}", BASH),
        (f"find . -delete -print -o {FIND_NAMES}", MCP),
    ],
)
def test_a_long_list_that_never_hid_the_option_stays_refused(asked, line, tool):
    assert _checks(asked(line, tool)) == ["destructive_command"]


#: refused today by the operation beside each, and every one stays refused. Most run nothing
#: dangerous: they hold the command in a text, in a file they write, in a comment, or spelled so
#: that no word of the line is the command. A judgment by the line's words may be added to
#: today's search; it may not take its place
FOUND_IN_THE_TEXT = [
    ("echo 'find . -delete'", "destructive", (BASH, POWERSHELL, MCP)),
    ("git commit -m 'find x -delete'", "destructive", (BASH, POWERSHELL, MCP)),
    ("cat > n.sh <<'E'\nfind . -delete\nE", "destructive", (BASH, MCP)),
    ("python - <<'E'\nfind . -delete\nE", "destructive", (BASH, MCP)),
    ('bash -c "find x -delete"', "destructive", (BASH, MCP)),
    ("find . # -delete", "destructive", (BASH, MCP)),
    ("find${IFS}x${IFS}-delete", "destructive", (BASH, MCP)),
    ("git config core.hooksPath", "git hooksPath redirect", (BASH, POWERSHELL, MCP)),
    # a false refusal, kept as it is: `rm` takes one file, and the `-r` is grep's
    ("rm a.txt && grep -rn x src", "rm -r", (BASH, MCP)),
]


@pytest.mark.parametrize(
    "line, operation, tool",
    [(line, operation, tool) for line, operation, tools in FOUND_IN_THE_TEXT for tool in tools],
)
def test_what_a_judgment_by_words_would_miss_stays_refused(asked, line, operation, tool):
    assert asked(line, tool) == [("destructive_command", (operation,))]


#: lines a person writes in which the name of such a program is a plain word: what is searched
#: for, a package, a file, a folder, a branch, a container, an argument. Most have an option after
#: it that looks like the one that makes the program dangerous, and is the other program's own. A
#: judgment by words has to ask which word is the program
ONLY_NAMED = {
    BASH: (
        'grep -rn "find" src',
        "grep -rn find scripts -e delete",
        "grep -R chmod docs -e 777",
        "git log --grep=clean -f",
        "git log --grep clean -f",
        "git fetch origin clean -f",
        "git worktree add clean -f",
        "git add clean -f",
        "git diff checkout -- .",
        "git diff branch -D",
        "git fetch push --delete",
        "git grep -n config core.hooksPath",
        "apt-get install -f git",
        "apt-get install nc -f",
        "brew install findutils git",
        "brew install truncate --force",
        "pip install find -e .",
        "npm run clean -- -f",
        "make clean -f Makefile.ci",
        "mvn clean install -f backend/pom.xml",
        "docker run --rm --name find -e DEBUG=1 web",
        "docker rm find -f",
        "docker build -t truncate -f Dockerfile .",
        "kubectl logs rm -f",
        "aws s3 sync find s3://bucket/find --delete",
        "rsync -a find backup --delete",
        "tar -xf truncate.tar",
        "ls -R find",
        "ls chmod -R",
        "cp chmod backup -R",
        "sort find -r",
        "man find",
        "man -k truncate -s 2",
        "which find rm chmod",
        "python tools/find.py --delete",
    ),
    POWERSHELL: (
        "Get-Help Remove-Item -Full",
        "Get-Command rm, del, rd",
        "Get-ChildItem find -Recurse",
        "Copy-Item clean dist -Recurse -Force",
        "New-Item del -ItemType Directory -Force",
        "Compress-Archive rd rd.zip -Force",
        "git log --grep clean -f",
        "git fetch origin clean -f",
    ),
}


@pytest.mark.parametrize(
    "line, tool", [(line, tool) for tool, lines in ONLY_NAMED.items() for line in lines]
)
def test_a_line_that_only_names_the_program_passes(asked, line, tool):
    assert asked(line, tool) == []


SOURCES = " ".join(f"services/{area}/src/index" for area in AREAS)
FOLDERS = " ".join(f"-v ./services/{area}/data:/data/{area}" for area in AREAS)


@pytest.mark.parametrize(
    "line, tool",
    [
        (f"docker run --name nc {FOLDERS} -e PORT=8080 web", BASH),
        (f"python find.py {SOURCES} -delete", BASH),
        (f"python tools/find.py {SOURCES} -delete", BASH),
        ("Get-ChildItem del," + ",".join(BINS) + " -Recurse", POWERSHELL),
        ("Get-ChildItem rd," + ",".join(BINS) + " -Recurse -Force", POWERSHELL),
        ("Copy-Item del," + ",".join(BINS) + " dist -Recurse -Force", POWERSHELL),
    ],
)
def test_a_long_line_that_only_names_the_program_passes(asked, line, tool):
    # the short forms are refused today without need; the long ones pass and keep passing; the
    # two agree when the short ones are mended
    assert asked(line, tool) == []


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize(
    "line",
    [
        "sudo man find",
        'sudo grep -rn "find" src',
        "sudo apt-get install nc -f",
        "sudo -u bob git fetch origin clean -f",
        "sudo -u bob which find rm chmod",
        "env git log --grep=clean -f",
        "env A=b git log --grep=clean -f",
        "env A=b git log --grep clean -f",
        "env -i A=b which find rm chmod",
        "time ls -R find",
        "time -p rsync -a find backup --delete",
        "nice tar -xf truncate.tar",
        "nice -n 5 make clean -f Makefile.ci",
        "nohup python tools/find.py --delete",
        "sudo -u bob env A=b nice -n 5 git add clean -f",
        "cat names.txt | xargs grep -n find",
        "cat names.txt | xargs -0 -n 1 git log --grep clean -f",
        "cat names.txt | xargs git add clean -f",
        'sh -c "man find"',
        'sh -c "git log --grep clean -f"',
        'sudo sh -c "docker rm find -f"',
        r"find docs -name '*.md' -exec grep -n chmod {} \;",
        "find docs -name '*.md' -exec grep -n chmod {} +",
        r"find . -name .git -exec git add clean -f \;",
    ],
)
def test_a_line_that_only_names_the_program_passes_behind_a_wrapper(asked, line, tool):
    # the wrapper hands on another program, and the name is a plain word of that one
    assert asked(line, tool) == []


@pytest.mark.parametrize(
    "line",
    [
        "./find -delete",  # a script of the folder, or the program copied there: not told apart
        "git checkout clean -- .",  # a branch named clean, whose files take the folder's place
    ],
)
def test_two_lines_in_doubt_are_refused_as_they_were(asked, line):
    # the answers of today, written down and not judged
    assert asked(line) == [("destructive_command", ("destructive",))]


def _listed(form, items):
    return form.format(" ".join(items))


LONG_LISTS = {
    "find": _on_one_line("find -delete").replace(" -delete", ""),
    "files": tuple(f"docs/{area}/{page}.md" for area in AREAS for page in ("index", "notes")),
    "branches": tuple(f"feature/{area}-form-validation" for area in AREAS),
    "kept": WRITTEN["git clean"][1],
}


@pytest.mark.parametrize(
    "line, tools",
    [
        (LONG_LISTS["find"], (BASH, MCP)),
        (LONG_LISTS["find"] + " -print", (BASH, MCP)),
        (LONG_LISTS["find"] + r" -exec grep -l key {} \;", (BASH, MCP)),
        (_listed("git clean -n {}", LONG_LISTS["kept"]), (BASH, POWERSHELL, MCP)),
        (_listed("git clean -n -d {}", LONG_LISTS["kept"]), (BASH, POWERSHELL, MCP)),
        (_listed("git clean {} --dry-run", LONG_LISTS["kept"]), (BASH, POWERSHELL, MCP)),
        (_listed("git push origin {}", LONG_LISTS["branches"]), (BASH, POWERSHELL, MCP)),
        (_listed("git push origin {} --dry-run", LONG_LISTS["branches"]), (BASH, POWERSHELL)),
        (_listed("git branch --list {}", LONG_LISTS["branches"]), (BASH, POWERSHELL, MCP)),
        (_listed("git branch {} -d", LONG_LISTS["branches"]), (BASH, POWERSHELL)),
        (f"git checkout -b {'a' * 300}", (BASH, POWERSHELL)),
        (f"git config --file {'a' * 300} user.name x", (BASH, POWERSHELL)),
        ("Remove-Item " + ",".join(BINS), (POWERSHELL, MCP)),
        ("Remove-Item " + ",".join(BINS) + " -Force", (POWERSHELL, MCP)),
        ("Remove-Item " + ",".join(BINS) + " -WhatIf", (POWERSHELL, MCP)),
        (_listed("chmod 644 {}", LONG_LISTS["files"]), (BASH, MCP)),
        (_listed("chmod 644 {} -v", LONG_LISTS["files"]), (BASH, MCP)),
        (_listed("truncate {} -s 10M", LONG_LISTS["files"]), (BASH, MCP)),
        (f"[IO.Directory]::Delete('{'a' * 300}',$false)", (POWERSHELL,)),
        ("nc example.org 80 " + "-v " * 90 + "-z", (BASH, MCP)),
    ],
)
def test_an_ordinary_long_line_of_the_same_programs_passes(asked, line, tools):
    assert len(line) > 256
    assert {tool: asked(line, tool) for tool in tools} == {tool: [] for tool in tools}


@pytest.mark.parametrize("names", ["-name x", FIND_NAMES], ids=["short", "long"])
@pytest.mark.parametrize("tool", [BASH, MCP])
def test_a_list_of_files_piped_into_rm_stays_refused(asked, names, tool):
    line = f"find . {names} -print0 | xargs -0 rm -rf"
    assert asked(line, tool) == [("destructive_command", ("rm -r",))]


#: a long line that takes nothing, a short one that does, and a tool both are given to
SIDE_BY_SIDE = [
    (LONG_LISTS["find"], "find a -delete", BASH),
    (LONG_LISTS["find"], "git clean -fdx", MCP),
    (_listed("git clean -n {}", LONG_LISTS["kept"]), "git clean -fdx", BASH),
    (_listed("git clean -n {}", LONG_LISTS["kept"]), "git clean -fdx", POWERSHELL),
    (_listed("chmod 644 {}", LONG_LISTS["files"]), "chmod -R 777 a", BASH),
    ("Remove-Item " + ",".join(BINS), "Remove-Item a -Recurse -Force", POWERSHELL),
    ("Remove-Item " + ",".join(BINS), "Remove-Item a -Recurse -Force", MCP),
]


@pytest.mark.parametrize("long, short, tool", SIDE_BY_SIDE)
def test_a_short_command_on_the_line_of_a_long_harmless_one_stays_refused(asked, long, short, tool):
    assert asked(long, tool) == []
    assert _checks(asked(short, tool)) == ["destructive_command"]
    assert set(asked(f"{long}; {short}", tool)) == set(asked(short, tool))
    assert set(asked(f"{short}; {long}", tool)) == set(asked(short, tool))


#: a command that takes nothing, the option a later line names, and the tools it is given to
FIRST_LINES = {
    "find . -name x": ("-delete", (BASH, MCP)),
    "find . -name x > found.txt": ("-delete", (BASH,)),
    "git clean -n": ("-fdx", (BASH, POWERSHELL, MCP)),
    "Remove-Item notes.txt": ("-Recurse -Force", (POWERSHELL, MCP)),
    "git push origin main": ("--delete", (BASH, POWERSHELL)),
    "git branch --list": ("-D", (BASH, POWERSHELL)),
    "chmod 644 a.txt": ("-R 777", (BASH,)),
}
#: what stands on the lines after it: {between} is long or short, and the option is only named
LATER_LINES = {
    "a printed text": "echo '{between}'\necho 'Do not use {option} here.'",
    "a comment": "# {between}\n# Do not use {option} here.\nls",
    "a commit message": 'git commit -m "Tidy up\n\n{between}\nDo not use {option} here."',
    "a here-document": "cat > NOTES.md <<'EOF'\n{between}\nDo not use {option} here.\nEOF",
    "a here-string": "Set-Content NOTES.md @'\n{between}\nDo not use {option} here.\n'@",
    "a here-string, a line carried on": (
        "Set-Content NOTES.md @'\n{between}\nNever write this `\n  {option} by hand.\n'@"
    ),
    "another program's option": "echo '{between}'\nmytool {option}",
}
FAR = "The build leaves its files in the folders below, and a person looks at each of them. " * 4
LATER = [
    (f"{first}\n{rest}", option, tool)
    for first, (option, tools) in FIRST_LINES.items()
    for tool in tools
    for kind, rest in LATER_LINES.items()
    if (tool == POWERSHELL or not kind.startswith("a here-string"))
    and (tool != POWERSHELL or kind != "a here-document")
]


@pytest.mark.parametrize("lines, option, tool", LATER)
def test_a_text_far_down_that_names_the_option_passes(asked, lines, option, tool):
    assert asked(lines.format(between=FAR.strip(), option=option), tool) == []


@pytest.mark.parametrize("lines, option, tool", LATER)
def test_a_text_close_by_that_names_the_option_is_refused_as_it_was(asked, lines, option, tool):
    # the answer of 0.23.1, written down and not judged: the line takes nothing
    line = lines.format(between="A note.", option=option)
    assert _checks(asked(line, tool)) == ["destructive_command"]


@pytest.mark.parametrize("between", ["a", FAR.strip()])
@pytest.mark.parametrize("join", ["; ", " && ", " || "])
@pytest.mark.parametrize("first", ["find . -name x", "git clean -n", "Remove-Item notes.txt"])
def test_a_text_after_the_command_on_its_own_line_passes(asked, first, join, between):
    option, (tool, *_others) = FIRST_LINES[first]
    texts = (f"echo '{between}'", f"echo 'Do not use {option} here.'")
    assert asked(join.join((first, *texts)), tool) == []


@pytest.mark.parametrize("tool", [BASH, MCP])
@pytest.mark.parametrize("between", ["a", FAR.strip()])
@pytest.mark.parametrize("text", ["'{between} Do not use -delete here.'", "'{between}' -delete"])
def test_a_text_after_a_pipe_that_names_the_option_passes(asked, text, between, tool):
    line = "find . -name x | xargs echo " + text.format(between=between)
    assert asked(line, tool) == []


# --- time -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["find ", "git clean ", "git push ", "git checkout ", "Remove-Item ", "truncate "]
)
def test_a_line_of_the_programs_name_repeated_is_judged_in_time(name, request):
    """Each name could begin the command an option far on belongs to, so a search that goes on
    from every name to the end of the line takes four times as long for twice the names. Judged
    as the long lines of tests/test_deny_list_protected_tools.py are: in a process of its own,
    the smallest of its runs, its growth against its length, and its last guard. The bound on
    what a line costs beside a reference is not asked: it rests on readings of each system,
    and there are none of these lines."""
    lines = {n: (name * (n // len(name) + 1))[:n] for n in (LONGEST, 2048, 1024)}
    took = _timed(
        [["line", REFERENCE_LINE, REFERENCE_TIMES]] + [["line", x, 1] for x in lines.values()], name
    )
    reference, full, *shorter = took
    growths = {
        n: (full / t) / (LONGEST / n) for n, t in zip((2048, 1024), shorter) if t >= FLOOR_SECONDS
    }
    figures = (
        f"{name}repeated: full {full:.4f}s, 2048 {shorter[0]:.4f}s, 1024 {shorter[1]:.4f}s, growth "
        + (", ".join(f"{n}: {growth:.2f}" for n, growth in growths.items()) or "-")
        + f", reference {reference:.4f}s, cost {full / reference:.2f}"
    )
    _keep(request, figures)
    assert all(growth <= GROWTH for growth in growths.values()), "grows too fast: " + figures
    assert full < CEILING_SECONDS, "over the ceiling: " + figures
