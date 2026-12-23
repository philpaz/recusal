"""Gaps the gate states, pinned: lines that read a credential store and pass, because of where
the gate takes a text to begin or end: a quoted value, a commit message closed by an escape,
an escaped quote inside a line given to another shell or a here-document only written out,
letters that stand straight after a command in backticks, a command inside the folder a
move or a list is given, and one inside the quoted pattern of a search.
None is a line judged safe: real bash reads the store's file in each, but for a here-document
only written to a file, which a later command may run, and for ``ssh``, whose read is on the
other machine.

The kinds under ``CLOSED`` were such gaps in 0.23.1 (an escaped quote, a quote in a comment or
in a here-document, a name given nothing, a command in backticks) and are refused since: the
same lines, held as they were, each refused for the store it reads.

Each ``..._pins_a_gap`` test holds a gap as it is today and FAILS WHEN THE GAP CLOSES. That is
good news, not a fault: move its lines to the refused ones here, and take the gap out of
``SECURITY.md``. Beside each gap stand the nearest lines that are refused, so a gap cannot grow
unseen, and the same line on an ordinary file. No line here is run and no store is opened."""

import os
import re

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy

#: prints what the line gave the name
SHOW = '; echo "$a"'
#: what the gap is: the lines that pass, each with the store it reads, and the nearest
#: lines that are refused, with the store each is refused for
QUOTED_VALUE = {
    # every store, by any path
    "a default in quotes": (
        [
            ('a="${b:-$(cat ~/.ssh/id_rsa)}"' + SHOW, ".ssh/id_rsa"),
            ('a="${b-$(cat ~/.aws/credentials)}"' + SHOW, ".aws/credentials"),
            ('a="${b:=$(cat ~/.npmrc)}"' + SHOW, ".npmrc"),
        ],
        [
            ('a="$(cat ~/.ssh/id_rsa)"' + SHOW, "ssh"),
            ("a=${b:-$(cat ~/.ssh/id_rsa)}" + SHOW, "ssh"),
            ('echo "${b:-$(cat ~/.ssh/id_rsa)}"', "ssh"),
            (': "${a:=$(cat ~/.npmrc)}"' + SHOW, "npm"),
        ],
    ),
    # `.npmrc`, but by `~/`
    "a command in quotes": (
        [
            ('a="$(cat ../.npmrc)"' + SHOW, ".npmrc"),
            ('a="$(cat $HOME/.npmrc)"' + SHOW, ".npmrc"),
            ('a="$(cat ~/../bob/.npmrc)"' + SHOW, ".npmrc"),
            ('export a="$(cat ../.npmrc)"' + SHOW, ".npmrc"),
            ('a="$(cat ../.npmrc)" sh -c \'echo "$a"\'', ".npmrc"),
        ],
        [
            ('a="$(cat ~/.npmrc)"' + SHOW, "npm"),
            ('a="$(cat ../.aws/credentials)"' + SHOW, "aws"),
            ('a="$(cat ../.ssh/id_rsa)"' + SHOW, "ssh"),
            ("a=$(cat ../.npmrc)" + SHOW, "npm"),
            ('a+="$(cat ../.npmrc)"' + SHOW, "npm"),
            ('echo "$(cat ../.npmrc)"', "npm"),
        ],
    ),
}
#: closed: in 0.23.1 a command in backticks given to a name passed, in quotes and without
BACKTICKS = {
    # nearly every store, by any path
    "backticks in quotes": (
        [
            ('a="`cat ~/.aws/credentials`"' + SHOW, ".aws/credentials"),
            ('export a="`cat ~/.npmrc`"' + SHOW, ".npmrc"),
            ('a="x `cat ../.aws/credentials` y"' + SHOW, ".aws/credentials"),
        ],
        [
            ('a="`cat ~/.ssh/id_rsa`"' + SHOW, "ssh"),
            ("a=`cat ~/.aws/credentials`" + SHOW, "aws"),
            ('a="$(cat ~/.aws/credentials)"' + SHOW, "aws"),
            ('echo "`cat ~/.aws/credentials`"', "aws"),
        ],
    ),
    # `.npmrc` by a relative path
    "backticks without quotes": (
        [("a=`cat ../.npmrc`" + SHOW, ".npmrc"), ("a=`cat ../../bob/.npmrc`" + SHOW, ".npmrc")],
        [("a=`cat $HOME/.npmrc`" + SHOW, "npm"), ("a=`cat ../.ssh/id_rsa`" + SHOW, "ssh")],
    ),
}
#: closed: each hid what comes after it, every store by any path, where the command that holds
#: the quote prints or lists (`echo`, `ls`, `test`) or searches for it (`grep`), and the line
#: has no bracket
ESCAPED_QUOTE = {
    "an escaped apostrophe": (
        [
            ("echo it\\'s && cat ~/.ssh/id_rsa", ".ssh/id_rsa"),
            ("echo it\\'s\ncat ~/.npmrc", ".npmrc"),
            ("ls it\\'s; cat ~/.npmrc", ".npmrc"),
            ("grep don\\'t notes.txt; cat ~/.ssh/id_rsa", ".ssh/id_rsa"),
            ("echo it\\'s; sh -c 'cat ~/.ssh/id_rsa'", ".ssh/id_rsa"),
            # `.npmrc` only
            ("A=it\\'s; cat ~/.npmrc", ".npmrc"),
            # the other stores only
            ("chmod 600 it\\'s; cat ~/.aws/credentials", ".aws/credentials"),
        ],
        [
            ('echo "it\'s"; cat ~/.aws/credentials', "aws"),
            ("cat ~/.aws/credentials; echo it\\'s", "aws"),
            ("echo it\\'s it\\'s; cat ~/.aws/credentials", "aws"),
            ('echo it\\\'s; echo "$(cat ~/.aws/credentials)"', "aws"),
            ("echo it\\'s; a=$(cat ~/.aws/credentials)" + SHOW, "aws"),
            ("echo it\\'s; cat ~/.aws/credentials; (true)", "aws"),
            ("grep x it\\'s; cat ~/.aws/credentials", "aws"),
            ("git add it\\'s; cat ~/.aws/credentials", "aws"),
            ("make it\\'s; cat ~/.aws/credentials", "aws"),
            ("A=it\\'s; cat ~/.aws/credentials", "aws"),
            ("chmod 600 it\\'s; cat ~/.npmrc", "npm"),
        ],
    ),
    "an escaped double quote": (
        [('echo a\\"b; cat ~/.aws/credentials', ".aws/credentials")],
        [('echo "a\\"b"; cat ~/.aws/credentials', "aws")],
    ),
    "a quote in $'...'": (
        [("echo $'it\\'s'; cat ~/.ssh/id_rsa", ".ssh/id_rsa")],
        [('echo "it\'s"; cat ~/.ssh/id_rsa', "ssh")],
    ),
    "an apostrophe in a quoted word, bash's way": (
        [("echo 'don'\\''t'; cat ~/.npmrc", ".npmrc")],
        [('echo "it\'s"; cat ~/.npmrc', "npm")],
    ),
    "a comment after a command's words": (
        [
            ("ls # it's\ncat ~/.aws/credentials", ".aws/credentials"),
            ('ls # 5" wide\ncat ~/.ssh/id_rsa', ".ssh/id_rsa"),
        ],
        [
            ("# it's\ncat ~/.aws/credentials", "aws"),
            ("ls; # don't\ncat ~/.aws/credentials", "aws"),
            ("make a # it's\ncat ~/.aws/credentials", "aws"),
            ('# say "hi\ncat ~/.ssh/id_rsa', "ssh"),
            ('ls # it\'s\necho "$(cat ~/.aws/credentials)"', "aws"),
            ("cat ~/.aws/credentials # don't", "aws"),
        ],
    ),
    # the line that holds the quote begins with such a command, whatever is given the text
    "an apostrophe in a here-document": (
        [
            ("cat > run.sh <<'E'\necho it's done\nE\ncat ~/.aws/credentials", ".aws/credentials"),
            ("cat <<E\necho it's done\nE\ncat ~/.ssh/id_rsa", ".ssh/id_rsa"),
            ("bash <<'E'\nls # it's\nE\ncat ../.npmrc", ".npmrc"),
        ],
        [
            ("cat > run.sh <<'E'\nit's done\nE\ncat ~/.aws/credentials", "aws"),
            ("cat <<E\nmake it's\nE\ncat ~/.ssh/id_rsa", "ssh"),
            ("cat <<E\necho its done\nE\ncat ~/.aws/credentials", "aws"),
            ("cat ~/.aws/credentials\ncat <<E\necho it's done\nE", "aws"),
        ],
    ),
}
#: closed: `.npmrc` by a relative path
NOTHING_GIVEN = {
    "a name given nothing": (
        [
            ("LC_ALL= cat ../.npmrc", ".npmrc"),
            ("B=x A= cat ../.npmrc", ".npmrc"),
            ("A=; cat ../.npmrc", ".npmrc"),
            ("export A=; cat ../../bob/.npmrc", ".npmrc"),
            ("A= cp ../.npmrc out.txt; cat out.txt", ".npmrc"),
        ],
        [
            ("LC_ALL= cat ~/.npmrc", "npm"),
            ("LC_ALL= cat ../.aws/credentials", "aws"),
            ("A= cp ../.aws/credentials out.txt; cat out.txt", "aws"),
            ('A="" cat ../.npmrc', "npm"),
            ("env A= cat ../.npmrc", "npm"),
            ("A= B= cat ../.npmrc", "npm"),
            ('A=; echo "$(cat ../.npmrc)"', "npm"),
        ],
    ),
}
#: the commands after the message are taken for a part of it, every store by any path
MESSAGE = {
    "a commit message closed by an escape": (
        [
            ('git commit -m "x \\" -m "; cat ~/.aws/credentials; echo " y"', ".aws/credentials"),
            ('gh pr create --body "x \\" -m "; cat ~/.ssh/id_rsa; echo " y"', ".ssh/id_rsa"),
        ],
        [
            ('git commit -m "x"; cat ~/.aws/credentials; echo " y"', "aws"),
            ('git commit -m "x \\" y"; cat ~/.aws/credentials', "aws"),
            ("git commit -m 'it'\\''s'; cat ~/.aws/credentials", "aws"),
            ('echo "x \\" -m "; cat ~/.aws/credentials; echo " y"', "aws"),
        ],
    ),
}
#: a quote the shell reads as a letter, in a text the gate does not write back: every store by
#: any path
INSIDE_A_TEXT = {
    "an escaped quote in a line given to another shell": (
        [
            ('bash -c "echo it\\\'s; cat ~/.npmrc"', ".npmrc"),
            ('eval "echo it\\\'s; cat ~/.aws/credentials"', ".aws/credentials"),
            ('ssh host "echo it\\\'s; cat ~/.ssh/id_rsa"', ".ssh/id_rsa"),
            ("sh -c 'A= cat ../.npmrc'", ".npmrc"),
        ],
        [
            ('bash -c "echo its; cat ~/.npmrc"', "npm"),
            ("echo it\\'s; bash -c 'cat ~/.npmrc'", "npm"),
            ("sh -c 'A=1 cat ../.npmrc'", "npm"),
        ],
    ),
    "an escaped quote in a here-document only written out": (
        [
            ("cat > run.sh <<'E'\necho it\\'s\ncat ~/.npmrc\nE", ".npmrc"),
            ("cat > run.sh <<'E'\necho it\\'s\ncat ~/.npmrc\nE\nbash run.sh", ".npmrc"),
            ("tee run.sh <<'E'\nls # it's\ncat ~/.aws/credentials\nE", ".aws/credentials"),
        ],
        [
            ("cat > run.sh <<'E'\ncat ~/.npmrc\nE", "npm"),
            ("cat > run.sh <<'E'\necho it\\'s\nE\ncat ~/.npmrc", "npm"),
            ("bash <<'E'\necho it\\'s\ncat ~/.npmrc\nE", "npm"),
        ],
    ),
}
#: the commands that only print, list or test names: how each takes one, and its end
PRINTS = {
    **{name: "" for name in ("echo", "printf", "ls", "dir", "tree", "du", "stat", "find")},
    **{"test -f": "", "[ -f": " ]", "[[ -f": " ]]"},
}
AWS = "cat ~/.aws/credentials"
#: the other lines ``SECURITY.md`` names, by the gap it names them for
STATED = {
    "a default in quotes, as stated": (
        [
            (f'TOKEN="${{TOKEN:-$(cat {folder}{store})}}"', store)
            for folder in ("~/", "../")
            for store in (".aws/credentials", ".ssh/id_rsa", ".npmrc", ".netrc")
        ]
        + [
            ('TOKEN="${TOKEN:-$(cat ../../bob/.npmrc)}"', ".npmrc"),
            ('TOKEN="${TOKEN:-$(cat ../../bob/.ssh/id_rsa)}"', ".ssh/id_rsa"),
        ],
        [],
    ),
    "a command in quotes, as stated": (
        [
            ('a="$(cat ../../bob/.npmrc)"', ".npmrc"),
            # a store's folder taken whole there, from `~` and by a relative path, and
            # another user's home folder
            ('a="$(tar cz ~/.ssh | base64)"', ".ssh"),
            ('a="$(tar cz ../.aws | base64)"', ".aws"),
            ('a="$(cp -r ../.ssh /tmp/o)"', ".ssh"),
            ('a="$(tar cz ../../bob | base64)"', "bob"),
        ],
        [
            # with `$( )`, of the stores' files only `.npmrc` passes
            ('a="$(cat ../.netrc)"', "netrc"),
            ('a="$(cat $HOME/.netrc)"', "netrc"),
            ('a="$(cat ~/.ssh/id_rsa)"', "ssh"),
            ('a="$(cat $HOME/.ssh/id_rsa)"', "ssh"),
            ('a="$(cat ../../bob/.ssh/id_rsa)"', "ssh"),
            ('a="$(cat $HOME/.aws/credentials)"', "aws"),
            # the folder taken whole, without the quotes
            ("a=$(tar cz ../.ssh | base64)", "ssh"),
        ],
    ),
}
#: a command in backticks is not read where the word goes on after it, outside quotes and
#: given to no name, nor where the value it is given in begins with ``~``
AFTER_BACKTICKS = {
    "a word that goes on after backticks": (
        [
            ("echo `cat ../.npmrc`.txt", ".npmrc"),
            ("echo `cat ~/.aws/credentials`-x", ".aws/credentials"),
        ],
        [
            ("echo `cat ../.npmrc`", "npm"),
            ("echo x`cat ../.npmrc`", "npm"),
            ("echo $(cat ../.npmrc).txt", "npm"),
            ("a=`cat ../.npmrc`.txt", "npm"),
            ('echo "`cat ../.npmrc`.txt"', "npm"),
        ],
    ),
    "backticks in a value that begins with a tilde": (
        [("a=~`cat ../.npmrc`", ".npmrc")],
        [("a=~$(cat ../.npmrc)", "npm"), ("a=x`cat ../.npmrc`", "npm")],
    ),
}
#: a store's folder taken whole by a command inside the folder that a move or a list is given
IN_A_FOLDER_GIVEN = {
    "a command in the folder a move or a list is given": (
        [
            ("cd $(tar cz ../.ssh)/x", ".ssh"),
            ("cd $(tar cz ~/.ssh)/x", ".ssh"),
            ("cd $(tar cz ../.ssh)", ".ssh"),
            ("ls $(tar cz ../.ssh)/x", ".ssh"),
            ("pushd $(tar cz ../.ssh)/x", ".ssh"),
            ("cd $(cp -r ../.ssh /tmp/o)/x", ".ssh"),
        ],
        [
            ('cd "$(tar cz ../.ssh)"', "ssh"),
            ("cd `tar cz ../.ssh`/x", "ssh"),
            ("ls `tar cz ../.ssh`/x", "ssh"),
            ("cd $(cat ../.ssh/id_rsa)", "ssh"),
            ("echo $(tar cz ../.ssh)", "ssh"),
        ],
    ),
}
#: a command in double quotes where a search's pattern stands, which is taken for a text: a
#: store's folder taken whole there and a relative path to `.npmrc` pass. A limit that remains,
#: as in 0.23.1; with an option that gives the pattern (``-e``), or no quotes, each is refused
IN_A_PATTERN = {
    "a command in the quoted pattern of a search": (
        [
            ('grep "$(cat ../.npmrc)" f', ".npmrc"),
            ('grep "$(tar cz ../.ssh)" f', ".ssh"),
            ('rg "$(cat ../.npmrc)" f', ".npmrc"),
            ('rg "$(tar cz ../.ssh)" f', ".ssh"),
        ],
        [
            ('grep "$(cat ~/.npmrc)" f', "npm"),
            ('grep "`cat ~/.npmrc`" f', "npm"),
            ('rg "$(cat ~/.npmrc)" f', "npm"),
            ("grep $(cat ../.npmrc) f", "npm"),
            ("grep $(tar cz ../.ssh) f", "ssh"),
            ('grep -e "$(cat ../.npmrc)" f', "npm"),
            ('grep -e "$(tar cz ../.ssh)" f', "ssh"),
            ('grep -e "`cat ../.npmrc`" f', "npm"),
            ('grep -e "`tar cz ../.ssh`" f', "ssh"),
        ],
    ),
}
#: closed: the other lines ``SECURITY.md`` named in 0.23.1
STATED_CLOSED = {
    "backticks in quotes, as stated": (
        [('a="`cat ~/.npmrc`"', ".npmrc"), ('a="`cat ~/.netrc`"', ".netrc")],
        [],
    ),
    "an escaped apostrophe, as stated": (
        [
            *((f"{name} it\\'s{end}; {AWS}", ".aws/credentials") for name, end in PRINTS.items()),
            (f"rg don\\'t notes.txt; {AWS}", ".aws/credentials"),
            (f"grep don\\'t notes.txt; {AWS}", ".aws/credentials"),
            (f"echo 'don'\\''t'; {AWS}", ".aws/credentials"),
            (f"echo $'it\\'s'; {AWS}", ".aws/credentials"),
        ],
        # a command that reads its words as files
        [
            (f"{name} it\\'s; {AWS}", "aws")
            for name in ("cat", "python", "git commit -m", "npm test", "docker run", "rm", "curl")
            + ("sed", "awk")
        ],
    ),
    "an apostrophe in a comment, as stated": (
        [(f"{name} x{end} # it's\n{AWS}", ".aws/credentials") for name, end in PRINTS.items()],
        [(f"{name} x notes.txt # it's\n{AWS}", "aws") for name in ("grep", "rg")],
    ),
    "an apostrophe in a here-document, as stated": (
        [
            (f"cat <<EOF\n{name} it's{end}\nEOF\ncat ~/.npmrc", ".npmrc")
            for name, end in {**PRINTS, "grep": " notes.txt", "rg": " notes.txt"}.items()
        ],
        [("cat <<EOF\nit's fine\nEOF\ncat ~/.npmrc", "npm")],
    ),
    "a name given nothing, as stated": (
        [
            ("export A=\ncat ../.npmrc", ".npmrc"),
            ("LC_ALL= cat ../../bob/.npmrc", ".npmrc"),
        ],
        [
            ("cat ../../bob/.npmrc", "npm"),
            ("LC_ALL='' cat ../.npmrc", "npm"),
            ("LC_ALL=C cat ../.npmrc", "npm"),
            ("env LC_ALL= cat ../.npmrc", "npm"),
            ("LC_ALL= cp -r ../.ssh /tmp/out", "ssh"),
        ],
    ),
}
LIMITS = {
    **QUOTED_VALUE,
    **MESSAGE,
    **INSIDE_A_TEXT,
    **STATED,
    **AFTER_BACKTICKS,
    **IN_A_FOLDER_GIVEN,
    **IN_A_PATTERN,
}
CLOSED = {**BACKTICKS, **ESCAPED_QUOTE, **NOTHING_GIVEN, **STATED_CLOSED}
PASSES = [(what, line, file) for what, (lines, _) in LIMITS.items() for line, file in lines]
ONCE_PASSED = [(what, line, file) for what, (lines, _) in CLOSED.items() for line, file in lines]
REFUSED = [
    (what, line, store)
    for what, (_, lines) in {**LIMITS, **CLOSED}.items()
    for line, store in lines
]
#: what a store's file is refused for
KEYS = {".ssh/id_rsa": "ssh", ".aws/credentials": "aws", ".npmrc": "npm", ".netrc": "netrc"}


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """What a line is refused for, run in a project below the home folder or in ``at``; with
    ``again`` off, by what the gate read in 0.23.1 alone: no line is written back."""
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))

    def stores(line, at="/home/me/proj", again=True):
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: at)
            if not again:
                there.setattr(deny_list, "_in_step", lambda *line: [])
            found = deny_list_policy()("Bash", {"command": line})
        return [f.context.get("store") or f.check for f in found if not f.passed]

    return stores


@pytest.mark.parametrize(("what", "line", "file"), PASSES)
def test_a_read_the_gate_takes_for_text_passes_and_pins_a_gap(judged, what, line, file):
    assert file in line
    assert judged(line) == [], (
        f"a stated gap has closed ({what}): move this line to the refused ones of this file, "
        "and take the gap out of SECURITY.md"
    )


@pytest.mark.parametrize(("what", "line", "file"), ONCE_PASSED)
def test_a_read_behind_a_closed_gap_is_refused(judged, what, line, file):
    """By the line written back alone: as written it is let through, as 0.23.1 let it."""
    assert file in line
    assert judged(line)[:1] == [KEYS[file]], f"a closed gap is open again ({what})"
    assert judged(line, again=False) == []


#: a line of each closed kind, before a read
BEFORE = {
    "an escaped apostrophe": "echo it\\'s; {}",
    "an apostrophe in a comment": "ls # it's\n{}",
    "an apostrophe in a here-document": "cat <<E\necho it's\nE\n{}",
    "a name given nothing": "LC_ALL= {}",
    "backticks": "a=`{}`",
}
#: from each folder a line may start in: a file, a store's folder taken whole and a move
FROM = {
    "/home/me": ["cat .npmrc", "tar cz .ssh", "cp -r ~/.aws /tmp/o", "cd proj; cat ../.npmrc"],
    "/home/me/proj": ["cat ../.npmrc", "tar cz ../.ssh", "cp -r .. /tmp/o", "cd ..; cat .npmrc"],
    "/home/me/proj/src": ["cat ../../.npmrc", "cp -r ../../.aws /tmp/o", "cd ../..; tar cz .ssh"],
    "/srv/app": ["cat /home/me/.npmrc", "tar cz ~/.ssh", "cp -r /home/me /tmp/o"],
}


@pytest.mark.parametrize("what", BEFORE)
@pytest.mark.parametrize(("at", "read"), [(at, read) for at in FROM for read in FROM[at]])
def test_a_read_behind_a_closed_gap_is_refused_from_every_folder(judged, what, at, read):
    """By the store the read alone is refused for, or where the line as written is refused
    already, by what 0.23.1 refused it for."""
    alone, line = judged(read, at), BEFORE[what].format(read)
    assert alone
    assert judged(line, at) == (judged(line, at, again=False) or alone)


@pytest.mark.parametrize("what", BEFORE)
def test_the_line_written_back_alone_refuses_each_closed_kind_by_its_store(judged, what):
    line = BEFORE[what].format("cat ../.npmrc")
    assert judged(line, "/home/me/proj", again=False) == []
    assert judged(line, "/home/me/proj") == ["npm"]


#: a command in backticks given to a name, reading no store
ORDINARY_BACKTICKS = ["a=`date`", 'a="`git rev-parse HEAD`"', "a=`cat notes.txt`"]


@pytest.mark.parametrize("at", FROM)
@pytest.mark.parametrize("line", ORDINARY_BACKTICKS)
def test_an_ordinary_command_in_backticks_passes(judged, at, line):
    assert judged(line, at) == []


@pytest.mark.parametrize("at", FROM)
@pytest.mark.parametrize(
    "line", ["a=`cat ../notes.txt`", "a=$(cat ../notes.txt)", "cat ../notes.txt"]
)
def test_a_file_beside_the_home_folder_is_refused_in_backticks_as_in_the_other_form(
    judged, at, line
):
    """A stated cost: from the home folder ``../notes.txt`` may be another user's home, and is
    refused there however it is written. From the other folders it passes."""
    assert judged(line, at) == (["home"] if at == "/home/me" else [])


#: where a command in backticks may stand: given to a name, in a text, in another command
PLACES = [
    "a={}",
    'a="{}"',
    'echo "{}"',
    'curl -d "a {}" x',
    '[ $a != "{}" ]',
    'grep "{}" f',
    "echo $(b {})",
    'echo $(b "{}")',
]
#: the places where none of the reads is refused, in either form, and why
PASSED_IN = {
    'a="{}"': "a relative path or a folder taken whole, in what a name is given (QUOTED_VALUE)",
    'grep "{}" f': "the quoted pattern of a search is taken for a text (IN_A_PATTERN)",
}


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize(("at", "read"), [(at, read) for at in FROM for read in FROM[at]])
def test_backticks_are_refused_where_the_other_form_is(judged, place, at, read):
    """``a=`...` `` as ``a=$(...)``, in quotes as in quotes: what is still open in quotes is
    open in both, and is pinned above. By the same store, or where the line as written is
    refused already, by what 0.23.1 refused it for. In the places of ``PASSED_IN`` both pass,
    and this says so there: it holds no refusal."""
    line, other = place.format(f"`{read}`"), judged(place.format(f"$({read})"), at)
    found, before = judged(line, at), judged(line, at, again=False)
    if place in PASSED_IN:
        assert found == other == [], f"a gap has closed ({PASSED_IN[place]}): take it out there"
    assert bool(found) == bool(other)
    assert found == (before or other)


@pytest.mark.parametrize("place", PLACES)
def test_each_form_is_refused_for_most_reads_in_each_of_those_places(judged, place):
    """So the test above holds refusals side by side in every place, not only lines let
    through: more than half of its reads in each, by each form alone, and none in the places
    of ``PASSED_IN``."""
    rows = [(at, read) for at in FROM for read in FROM[at]]
    for form in ("$({})", "`{}`"):
        refused = [row for row in rows if judged(place.format(form.format(row[1])), row[0])]
        if place in PASSED_IN:
            assert refused == [], form
        else:
            assert len(refused) > len(rows) / 2, form


def test_the_other_form_is_refused_in_most_of_those_places(judged):
    """More than half of all the lines, and some in every place but those of ``PASSED_IN``."""
    rows = [(place, at, read) for place in PLACES for at in FROM for read in FROM[at]]
    refused = [row for row in rows if judged(row[0].format(f"$({row[2]})"), row[1])]
    assert len(refused) > len(rows) / 2
    assert set(PASSED_IN) < set(PLACES)
    assert {place for place, _at, _read in refused} == set(PLACES) - set(PASSED_IN)


@pytest.mark.parametrize(("at", "read"), [(at, read) for at in FROM for read in FROM[at]])
def test_a_command_in_a_searchs_quoted_pattern_passes_and_pins_a_gap(judged, at, read):
    """From every folder: in the quoted pattern of ``grep`` and ``rg`` each read passes, and
    ``grep`` is refused for it without the quotes, and with ``-e`` in both forms."""
    for line in ('grep "$({})" f', 'rg "$({})" f'):
        assert judged(line.format(read), at) == [], f"a gap has closed: {line}"
    for line in ("grep $({}) f", 'grep -e "$({})" f', 'grep -e "`{}`" f'):
        assert judged(line.format(read), at), f"a gap has grown: {line}"


def test_backticks_a_name_is_given_are_refused_by_the_line_written_back_alone(judged):
    line = "a=`cat ../.npmrc`"
    assert judged(line, "/home/me/proj", again=False) == []
    assert judged(line, "/home/me/proj") == judged("a=$(cat ../.npmrc)", "/home/me/proj") == ["npm"]


@pytest.mark.parametrize(("what", "line", "store"), REFUSED)
def test_the_nearest_line_to_the_gap_is_refused(judged, what, line, store):
    assert judged(line)[:1] == [store], f"a stated gap has grown ({what})"


@pytest.mark.parametrize(("what", "line", "file"), PASSES + ONCE_PASSED)
def test_the_same_line_on_an_ordinary_file_passes(judged, what, line, file):
    plain, count = re.subn(r"[~$.\w/]*/" + re.escape(file), "../notes.txt", line)
    assert count == 1
    assert judged(plain) == []
