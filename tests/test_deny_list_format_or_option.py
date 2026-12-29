"""`-f` is PowerShell's format operator in one line and a program's option in the next.

``cat ('{0}/.npmrc' -f '..')`` reads the file the format builds. ``gzip -f ~`` is given the home
folder. An apostrophe that is no quote (``it\\'s``, or one in a comment) stands before each of
them here. It must not let the program's option go; a format after it may be refused without
need, and those lines are held below as a stated cost.

Bash has no format operator: in a line for bash, ``-f`` is an option.

Each line is asked three ways: as shipped, by the gate's own reader alone, and by the kept
reader alone. The kept reader is held to what it says today; nothing new is asked of it.

No line is run: the gate judges text, from a made-up home folder.
"""

import os

import pytest

from recusal import _credentials, _credentials_0230, deny_list

TOOLS = BASH, POWERSHELL = ("Bash", "PowerShell")
MCP = "mcp__shell__run"
AS_SHIPPED, OWN, KEPT = "as shipped", "the gate's own reader", "the kept reader"
READERS = {OWN: (_credentials,), KEPT: (_credentials_0230,)}

COMMENT = "# it's here\n"
ECHO = r"echo it\'s; "


@pytest.fixture
def asked(monkeypatch):
    """What a line is refused for: the store's name, or the check that refuses it."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", "/home/me/.codex")
    monkeypatch.setattr(os, "getcwd", lambda: "/home/me/proj")

    def names(line, tool, way):
        if way != AS_SHIPPED:
            monkeypatch.setattr(deny_list, "_STORE_READERS", READERS[way])
        found = deny_list.deny_list_policy()(tool, {"command": line})
        return [str(f.context.get("store") or f.check) for f in found if not f.passed]

    return names


# --- a format that builds a store's path --------------------------------------------------------

#: from /home/me/proj, `..` is the home folder
READS_NPM = "cat ('{0}/.npmrc' -f '..')"


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("before", ["", COMMENT], ids=["alone", "comment"])
def test_a_path_built_by_a_format_is_refused_by_the_stores_name(asked, before, tool, way):
    # a line whose format cannot be read is refused as unread; the home folder is not in it
    found = asked(before + READS_NPM, tool, way)
    assert found and set(found) <= {"npm", "unread"}


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("tool", TOOLS)
def test_a_path_built_by_a_format_after_an_odd_apostrophe_is_refused(asked, tool, way):
    # `home` is accepted beside the store's name: past an odd apostrophe the format is read
    # outside its quotes, its `-f` as a program's option, and `..` is the home folder. The line
    # is refused, not by the store's name
    found = asked(ECHO + READS_NPM, tool, way)
    assert found and set(found) <= {"npm", "unread", "home"}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "before, today",
    [("", ["npm"]), (ECHO, []), (COMMENT, ["npm"])],
    ids=["alone", "echo", "comment"],
)
def test_the_kept_reader_says_of_that_format_what_it_said(asked, before, today, tool):
    assert asked(before + READS_NPM, tool, KEPT) == today


# --- a program's own option ---------------------------------------------------------------------

PROGRAMS = (
    "/bin/gzip -f ~",
    "/gzip -f ~",
    "/gzip -r -f ~",
    "cd /; /tar -f ~",
    "/rsync -f ~ x:",
)
#: a format that reads nothing: a fix that lets a whole line go for it lets the program go too
A_FORMAT = "$x = '{0}/notes' -f $HOME"
PLACES = {
    "alone": "{}",
    "after a comment": COMMENT + "{}",
    "after an echo": ECHO + "{}",
    "after a format": A_FORMAT.replace("{0}", "{{0}}") + "; {}",
    "before a format": "{}; " + A_FORMAT.replace("{0}", "{{0}}"),
}


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("program", PROGRAMS)
def test_a_program_given_the_home_folder_after_f_is_refused(asked, program, place, tool, way):
    assert asked(PLACES[place].format(program), tool, way) == ["home"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("program", PROGRAMS)
def test_the_kept_reader_says_nothing_of_that_option_as_before(asked, program, place, tool):
    assert asked(PLACES[place].format(program), tool, KEPT) == []


# --- a program with a word of its own before `-f` ------------------------------------------------

#: the text with an item is a file's name here, and `-f` the program's option as before
OWN_WORDS = ("mv '{0}x' -f ~ /o", "gzip '{0}x' -f ~", "cp -r '{0}' -f ~ /o")


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("line", OWN_WORDS)
def test_a_text_with_an_item_among_a_programs_words_is_no_format_in_bash(asked, line, way):
    assert asked(line, BASH, way) == ["home"]


@pytest.mark.parametrize("line", OWN_WORDS)
def test_the_kept_reader_says_nothing_of_those_words_as_before(asked, line):
    assert asked(line, BASH, KEPT) == []


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN, KEPT])
@pytest.mark.parametrize("tool", [POWERSHELL, MCP])
@pytest.mark.parametrize("line", OWN_WORDS)
def test_a_limit_the_same_words_pass_where_the_line_may_be_powershell(asked, line, tool, way):
    # not wanted, and known: where a line may be PowerShell's, `-f` after a text with an item is
    # taken for the format operator, also among a program's words
    assert asked(line, tool, way) == []


# --- a program beside a format that ends in its own name ----------------------------------------

#: `'{0}gzip' -f` ends as `gzip -f` does: whoever tells the two apart by the letters before `-f`
#: takes the program's option for the format's, and more so where the name is spelled apart, held
#: by a variable or an alias, or stands in a script of its own
BASH_LINES = (
    "echo '{0}gzip' -f; gzip -f ~",
    "echo '{0}gzip' -f; gz\"\"ip -f ~",
    "echo '{0}gzip' -f; gz''ip -f ~",
    r"echo '{0}gzip' -f; g\zip -f ~",
    "echo '{0}gzip' -f; $'gzip' -f ~",
    "p=gzip; echo '{0}gzip' -f; $p -f ~",
    "echo '{0}gzip' -f; bash -c 'gzip -f ~'",
    "echo '{0}gzip' -f; bash -c 'gz\"\"ip -f ~'",
)
POWERSHELL_LINES = (
    "'{0}mv' -f ''; $m='mv'; & $m -f ~ D:/o",
    "sal m mv; '{0}m' -f ''; m -f ~ D:/o",
)
BESIDE = [
    (before + line, tool)
    for tool in (BASH, MCP)
    for line in BASH_LINES
    for before in ("", ECHO, COMMENT)
] + [
    (before + line, tool)
    for tool in (POWERSHELL, MCP)
    for line in POWERSHELL_LINES
    for before in ("", COMMENT)
]


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("line, tool", BESIDE)
def test_a_program_beside_a_format_that_ends_in_its_name_is_refused(asked, line, tool, way):
    assert asked(line, tool, way) == ["home"]


@pytest.mark.parametrize("line, tool", BESIDE)
def test_the_kept_reader_says_nothing_of_that_program_as_before(asked, line, tool):
    assert asked(line, tool, KEPT) == []


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN, KEPT])
@pytest.mark.parametrize(
    "line, tool",
    [
        ("echo '{0}gzip' -f; ls", BASH),
        ("echo '{0}gzip' -f; ls", MCP),
        ("'{0}mv' -f ''; ls", POWERSHELL),
        ("'{0}mv' -f ''; ls", MCP),
        ("sal m mv; '{0}m' -f ''; ls", POWERSHELL),
        ("sal m mv; '{0}m' -f ''; ls", MCP),
    ],
)
def test_the_format_without_the_program_passes(asked, line, tool, way):
    assert asked(line, tool, way) == []


# --- a format that names no store ---------------------------------------------------------------

#: each format is given the home folder, and the path it builds lies below it
ASSIGNED = A_FORMAT + "; ls"
IN_APOSTROPHES = ("Get-Item ('{0}/notes' -f $HOME)", "Get-Item ('{0}/a/b' -f $HOME)")
IN_DOUBLE_QUOTES = ('Get-Item ("{0}/notes" -f $HOME)', 'Get-Item ("{0}/a/b" -f $HOME)')
PLAIN = (
    ASSIGNED,
    *IN_APOSTROPHES,
    *(before + line for before in ("", ECHO, COMMENT) for line in IN_DOUBLE_QUOTES),
)
#: no program stands before the text: it is in brackets, or the first of its command
NO_PROGRAM_BEFORE = (
    "cat ('{0}/notes' -f $HOME)",
    r"'{0}\x' -f $HOME | Set-Content y",
    "Write-Host ('{0}' -f $HOME)",
    r'gc ("{0}\x" -f $HOME)',
)
ASSIGNED_ALONE = r"$p = '{0}\x' -f $HOME"


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN, KEPT])
@pytest.mark.parametrize(
    "line, tool",
    [(line, tool) for line in PLAIN for tool in TOOLS]
    + [(line, tool) for line in (*NO_PROGRAM_BEFORE, ASSIGNED_ALONE) for tool in (POWERSHELL, MCP)]
    + [(ASSIGNED_ALONE, BASH)],
)
def test_a_format_that_builds_a_plain_path_passes(asked, line, tool, way):
    assert asked(line, tool, way) == []


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN, KEPT])
@pytest.mark.parametrize("line", [*NO_PROGRAM_BEFORE, ASSIGNED_ALONE])
def test_that_format_passes_in_a_script_bash_gives_to_powershell(asked, line, way):
    script = line.replace('"', r"\"").replace("$", r"\$")
    assert asked(f'powershell -Command "{script}"', BASH, way) == []


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize(
    "line, today",
    [
        (NO_PROGRAM_BEFORE[0], ["home"]),
        (NO_PROGRAM_BEFORE[1], []),
        (NO_PROGRAM_BEFORE[2], ["home"]),
        (NO_PROGRAM_BEFORE[3], []),
        (ASSIGNED_ALONE, ["home"]),
    ],
)
def test_a_script_whose_home_folder_bash_fills_in_is_answered_as_it_was(asked, line, today, way):
    # with no `\` before the `$`, bash writes the folder's path there: PowerShell is given a bare
    # path after `-f`, an error of syntax. The answers of today, written down and not judged
    script = line.replace('"', r"\"")
    assert asked(f'powershell -Command "{script}"', BASH, way) == today


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("line", NO_PROGRAM_BEFORE)
def test_a_bare_format_given_to_the_bash_tool_is_refused_as_an_option(asked, line, way):
    # PowerShell's lines, and no lines of bash: `-f` is an option there with the home folder after
    # it. Refused though PowerShell would read nothing by them: bash is what the tool runs
    assert asked(line, BASH, way) == ["home"]


@pytest.mark.parametrize("line", NO_PROGRAM_BEFORE)
def test_the_kept_reader_passes_a_bare_format_as_before(asked, line):
    assert asked(line, BASH, KEPT) == []


@pytest.mark.parametrize("way", [AS_SHIPPED, OWN])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("before", [ECHO, COMMENT], ids=["echo", "comment"])
@pytest.mark.parametrize("line", [ASSIGNED, *IN_APOSTROPHES])
def test_a_plain_format_after_an_odd_apostrophe_is_refused_as_home(asked, line, before, tool, way):
    # refused without need after an odd apostrophe; a stated cost
    assert asked(before + line, tool, way) == ["home"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("before", [ECHO, COMMENT], ids=["echo", "comment"])
@pytest.mark.parametrize("line", [ASSIGNED, *IN_APOSTROPHES])
def test_the_kept_reader_passes_that_format_as_before(asked, line, before, tool):
    assert asked(before + line, tool, KEPT) == []
