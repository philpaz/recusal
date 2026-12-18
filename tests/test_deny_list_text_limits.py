"""Gaps the gate states, pinned: lines that read a credential store and pass, because of where
the gate takes a text to begin or end: a quoted value, an escaped quote, an apostrophe in a
comment or in a here-document, a name given nothing, a commit message closed by an escape.
None is a line judged safe: real bash reads the store's file in each.

Each ``..._pins_a_gap`` test holds a gap as it is today and FAILS WHEN THE GAP CLOSES. That is
good news, not a fault: move its lines to the refused ones here, and take the gap out of
``SECURITY.md``. Beside each gap stand the nearest lines that are refused, so a gap cannot grow
unseen, and the same line on an ordinary file. No line here is run and no store is opened."""

import os
import re

import pytest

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
    # `.npmrc` by a relative path
    "backticks without quotes": (
        [("a=`cat ../.npmrc`" + SHOW, ".npmrc"), ("a=`cat ../../bob/.npmrc`" + SHOW, ".npmrc")],
        [("a=`cat $HOME/.npmrc`" + SHOW, "npm"), ("a=`cat ../.ssh/id_rsa`" + SHOW, "ssh")],
    ),
}
#: each hides what comes after it, every store by any path, where the command that holds the
#: quote prints or lists (`echo`, `ls`, `test`) or searches for it (`grep`), and the line has
#: no bracket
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
#: `.npmrc` by a relative path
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
            ('a="`cat ~/.npmrc`"', ".npmrc"),
            ('a="`cat ~/.netrc`"', ".netrc"),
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
LIMITS = {**QUOTED_VALUE, **ESCAPED_QUOTE, **NOTHING_GIVEN, **MESSAGE, **STATED}
PASSES = [(what, line, file) for what, (lines, _) in LIMITS.items() for line, file in lines]
REFUSED = [(what, line, store) for what, (_, lines) in LIMITS.items() for line, store in lines]


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """What a line run in a project below the home folder is refused for."""
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))

    def stores(line):
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: "/home/me/proj")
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


@pytest.mark.parametrize(("what", "line", "store"), REFUSED)
def test_the_nearest_line_to_the_gap_is_refused(judged, what, line, store):
    assert judged(line)[:1] == [store], f"a stated gap has grown ({what})"


@pytest.mark.parametrize(("what", "line", "file"), PASSES)
def test_the_same_line_on_an_ordinary_file_passes(judged, what, line, file):
    plain, count = re.subn(r"[~$.\w/]*/" + re.escape(file), "../notes.txt", line)
    assert count == 1
    assert judged(plain) == []
