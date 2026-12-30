"""Where the gate stops reading a line, it says so; and what it reads further it reads as before.

`test_deny_list_reading_limits.py` holds that a line past a limit is refused. Here are the words
of the refusal, the last line that is still read, and that the patterns which now read a whole
line find in short ones what they found before.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import itertools
import re

import pytest

from recusal import _credentials, _powershell, deny_list
from recusal.deny_list import deny_list_policy

POWERSHELL, BASH = "PowerShell", "Bash"


@pytest.fixture(scope="module")
def home(tmp_path_factory):
    folder = tmp_path_factory.mktemp("limits-said")
    (folder / "proj").mkdir()
    return folder


@pytest.fixture
def refused(home, monkeypatch):
    """The checks a line is refused for, each with its message."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home / "proj")
    policy = deny_list_policy()

    def asked(line, tool=BASH):
        return {f.check: f.message for f in policy(tool, {"command": line}) if not f.passed}

    return asked


def nest(line, times):
    """The line in one text after another, by quotes of each kind in turn."""
    for n in range(times):
        if n % 2:
            line = "sh -c '" + line.replace("'", "'\"'\"'") + "'"
        else:
            escaped = re.sub(r'([\\"$`])', r"\\\1", line)
            line = f'bash -c "{escaped}"'
    return line


# -- a text in a text -------------------------------------------------------------------


def test_a_text_is_read_eight_deep(refused):
    # the word of the line itself is the first text, so a line in eight shells is read
    assert _credentials.MAX_TEXT_DEPTH == 8
    assert refused(nest("ls src", 8)) == {}
    found = refused(nest("cat ../.npmrc", 8))
    assert ".npmrc" in found["credential_read"]


def test_a_text_deeper_than_that_is_refused_in_words(refused):
    for line in (nest("ls src", 9), nest("cat ../.npmrc", 9)):
        assert "inside more texts than the gate reads" in refused(line)["credential_read"]


def test_a_deep_text_that_is_only_printed_passes(refused):
    assert refused("echo " + nest("ls src", 9)) == {}


@pytest.mark.parametrize(
    "line",
    [
        'mv "$f" "${f#Notes of the meeting - }"',
        ': "${DATABASE_URL:?DATABASE_URL is not set, see docs/configuration.md}"',
        'echo "version ${APP_VERSION:-$(git describe --tags --always)}"',
        nest('mv "$f" "${f#Notes of the meeting - }"', 6),
        "ls src |\u2000sort",  # blanks that part no words in bash, and stay in the word
        "echo a;\xa0echo b",
        "echo a; echo b\x85",
    ],
)
def test_a_word_that_is_its_own_whole_line_is_not_deep(refused, line):
    assert refused(line) == {}


# -- the values of a line's variables ---------------------------------------------------


def chain(times, first=".npmrc"):
    given = "".join(f"a{k}=$a{k - 1}; " for k in range(1, times + 1))
    return f"a0={first}; {given}cat ../$a{times}"


def test_a_chain_of_eight_names_is_read(refused):
    assert _credentials.MAX_CHAIN == 8
    assert refused(chain(8, "notes.txt")) == {}
    assert ".npmrc" in refused(chain(8))["credential_read"]


def test_a_longer_chain_is_refused_in_words(refused):
    for line in (chain(9), chain(9, "notes.txt")):
        assert "more values of a line's variables than the gate reads" in "".join(
            refused(line).values()
        )


def test_many_names_beside_one_another_are_no_chain(refused):
    names = [f"n{k}" for k in range(30)]
    line = "".join(f"{n}=x; " for n in names) + 'echo "' + " ".join(f"${n}" for n in names) + '"'
    assert refused(line) == {}


def pairs(each):
    given = "".join(f"{name}={k}; " for name in "ab" for k in range(each))
    return given + "cat $a/$b"


def test_the_readings_of_a_word_are_followed_to_a_number_and_refused_past_it(refused):
    assert _credentials.MAX_READINGS == 1024
    assert refused(pairs(32)) == {}
    assert "than the gate reads" in refused(pairs(33))["credential_read"]


def test_the_readings_of_a_lines_words_together_are_bounded_and_a_word_is_read_once(refused):
    given = "".join(f"b={k}; " for k in range(100))
    assert refused(given + "cat " + " ".join(f"$b/{k}" for k in range(20))) == {}
    assert refused(given + "cat " + " ".join(["$b/x"] * 200)) == {}
    many = given + "cat " + " ".join(f"$b/{k}" for k in range(200))
    assert "than the gate reads" in refused(many)["credential_read"]


def test_values_that_multiply_are_refused_before_they_are_made(refused):
    line = "a0=xxxxxxxx; " + "".join(f"a{k}={f'$a{k - 1}' * 20}; " for k in range(1, 8))
    assert "longer than the gate reads" in refused(line + "echo $a7")["credential_read"]


@pytest.mark.parametrize(
    "line",
    [
        "p=src; p=$p/a; p=$p/b; p=$p/c; p=$p/d; p=$p/e; p=$p/f; p=$p/g; p=$p/h; p=$p/i; ls $p",
        "t=$a; a=$b; b=$t; echo $a",
        "a=1; b=2; t=$a; a=$b; b=$t; echo $a $b",
        "a=x; b=$c; c=$b; d=$c; e=$d; f=$e; g=$f; h=$g; i=$h; j=$i; echo $j",
    ],
)
def test_a_name_that_is_given_itself_is_read_as_before(refused, line):
    """Such a name has no last value, by itself or through others: no number of steps ends it, and
    it is no reason to refuse a line."""
    assert refused(line) == {}
    word = line.rsplit(" ", 1)[1]
    assert _credentials._read_on(word, _credentials._lex(line)[1]) == []


# -- options before a package tool's verb ------------------------------------------------


@pytest.mark.parametrize("options", [0, 1, 7, 70, 400])
def test_a_removal_is_read_after_any_number_of_options(refused, options):
    line = "pip " + "-q " * options + "uninstall -y recusal"
    assert "package_self_protection" in refused(line)


@pytest.mark.parametrize("options", [0, 7, 70])
def test_a_name_far_behind_a_package_command_is_no_argument_of_it(refused, options):
    """A reading that joins a line's lines puts the later ones behind the command."""
    install = "python -m pip " + "-q " * options + "install -r requirements.txt"
    later = "\n".join(f"echo step number {k} of the notes for this release" for k in range(9))
    assert refused(install + "\n" + later + "\ngrep -c recusal notes.txt") == {}


# -- brace groups -----------------------------------------------------------------------


def test_a_brace_group_is_written_out_to_a_number_of_letters_and_refused_past_it(refused):
    assert refused("echo " + "x" * 60 + "{" + ",".join(["y"] * 700) + "}") == {}
    found = refused("echo " + "x" * 2000 + "{" + "," * 2000 + "}")
    assert "too many to be read" in found["command_too_long"]
    with pytest.raises(deny_list._TooManyNames):
        deny_list._braced("x" * 2000 + "{" + "," * 2000 + "}")


#: a group as it was read before, but for the numbers in it
OLD_BRACES = re.compile(r"([^\s{},;&|<>]*)\{([^\s{}]*,[^\s{}]*)\}([^\s{},;&|<>]*)")


def test_a_brace_group_is_found_where_it_was():
    for size in range(1, 8):
        for letters in itertools.product("a{,} ", repeat=size):
            text = "".join(letters)
            old = OLD_BRACES.sub(
                lambda m: " ".join(m.group(1) + p + m.group(3) for p in m.group(2).split(",")),
                text,
            )
            assert deny_list._braced(text) == old, text


# -- loops ------------------------------------------------------------------------------

OLD_CMD_FOR = re.compile(
    r"(?i)\bfor\s+(?:/\w{1,8}\s+(?:\"[^\"\n]{0,256}\"\s+|(?!%%?\w\s+in\b)[^\s\"]{1,256}\s+)?){0,4}"
    r"(%%?\w)\s+in\s*\(([^()\n]{0,4096})\)"
    r"\s*do\s+([^\n]{0,4096})"
)


def test_cmds_loop_is_found_where_it_was():
    words = ("/d", "/r", "/path/x", "folder", '"tokens=1"', "%x")
    for size in range(5):
        for options in itertools.product(words, repeat=size):
            line = " ".join(["for", *options, "%f in (a b) do echo %f"])
            old, new = OLD_CMD_FOR.search(line), deny_list._CMD_FOR.search(line)
            assert not old or (new and new.span() == old.span() and new.groups() == old.groups())
            assert old or not new or len(options) > 4, line


@pytest.mark.parametrize("times", [1, 4, 5, 40])
def test_cmds_loop_is_read_after_any_number_of_options(refused, times):
    line = "for " + "/d " * times + "%f in (.npmrc) do type ..\\%f"
    assert "credential_read" in refused(line)


# -- PowerShell's formats, patterns and tables -------------------------------------------


def test_a_width_makes_no_more_letters_than_a_value_may_hold(refused):
    assert _powershell.format_text("{0,0008}|{0,-0008}|", ["ab"]) == "      ab|ab      |"
    assert len(_powershell.format_text("{0,4096}", ["ab"])) == 4096
    for width in ("4097", "-4097", "9" * 400):
        with pytest.raises(_powershell.TooMuch):
            _powershell.format_text("{0," + width + "}", ["ab"])
    assert "a value longer than" in "".join(
        refused("sc ('{0," + "9" * 400 + "}' -f 'x') y", POWERSHELL).values()
    )


def test_an_item_that_is_not_there_is_no_value():
    for number in ("1", "0001", "9" * 400):
        with pytest.raises(_powershell.Unread):
            _powershell.format_text("{" + number + "}", ["ab"])


def test_a_pattern_of_too_many_parts_is_refused_in_words(refused):
    replace = _powershell.replace_regex
    assert replace("xxa", "x{0,4000}", "") == "a"
    assert replace("xxa", "z{0,300}x", "n") == "nna"
    for pattern in ("x{0,5000}", "x{5000}", "x{" + "9" * 400 + "}", "x{0,3000}" * 2):
        with pytest.raises(_powershell.TooMuch):
            replace("xxa", pattern, "")
    found = refused("cat ('xxa' -replace 'x{0,5000}','')", POWERSHELL)
    assert "pattern of more than 4096 parts" in found["too_many_names"]


def test_a_long_table_is_read_where_it_is_given_and_makes_no_line_too_long(refused):
    table = "Path='src';Filter='" + "a" * 2100 + "'"
    read = _powershell.canonical("$h=@{" + table + "}; gci @h")
    assert read == "$h=@{}; gci -Path 'src' -Filter '" + "a" * 2100 + "'"
    assert refused("$h=@{" + table + "}; gci @h", POWERSHELL) == {}
    # one that leaves the line within its length stays where it is set
    assert _powershell.canonical("$h=@{" + table + "}; gci .").startswith("$h=@{Path")
