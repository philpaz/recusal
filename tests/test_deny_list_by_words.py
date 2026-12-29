"""A destructive command judged by its words, beside the patterns.

A pattern's look ends at a long path, at a `;`, `|` or `&` in a name, at `find`'s `\\;` and at
`2>&1`. The words of the command go on. They only add: what the patterns refuse on a line stays
refused, and letters inside a name are no option.

No line is run: the gate judges text, from a made-up home folder.
"""

import hashlib
import io
import itertools
import json
import os
from pathlib import Path

import pytest

from recusal import _credentials, _sessions, claude_code, codex, deny_list

BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"
LONG = "a" * 300

#: refused, `@` read as each of the signs that ended a pattern's look
LOST = [
    "git clean @ -fdx",
    "git clean -n @ -f",
    "git push @ --force",
    "git push origin @ +main",
    "git push @ --delete x",
    "git reset @ --hard",
    "git checkout @ -f",
    "git restore @ .",
    "git worktree remove @ --force",
    "git branch @ -D x",
    "git tag @ -d v1",
    "git -C x clean @ -fdx",
    "sudo -u me git clean @ -fdx",
    "find . @ -delete",
    "find . -name x @ -exec rm {} +",
    "chmod -R @ 777",
    "truncate @ -s 0 x",
    "rd @ /s /q",
    "del @ /s",
    "Remove-Item @ -Recurse -Force",
    "nc @ -e /bin/sh",
    "ncat @ --exec /bin/sh",
    "socat @ exec:sh",
]
SIGNS = ["2>&1", "'a;b'", "'a|b'", '"R&D"', LONG]

#: refused in bash, where the sign is no end of the command
LOST_IN_BASH = [
    r"find . -exec ls {} \; -delete",
    r"find . -exec ls {} \; -exec rm {} \;",
    r"git clean R\&D -fdx",
    r'sh -c "git clean -e R\&D -fdx"',
    "bash -lc 'git clean 2>&1 -fdx'",
    "echo $(git clean 2>&1 -fdx)",
    "git reset -q --hard x",
    "git checkout 'a;b' --",
    "git clean -n 2>&1 -fdx",
]

#: refused in PowerShell
LOST_IN_POWERSHELL = [
    "Remove-Item x *>&1 -Recurse -Force",
    "git clean *>$null -fdx",
    "git clean a`;b -fdx",
    "[IO.Directory]::Delete('a;b', $true)",
    "git gc 2>&1 --prune=now",
    "powershell -Command \"Remove-Item 'a;b' -Recurse\"",
    "git clean <# ; #> -fdx",
    # a redirection's target may hold an escaped sign, or a sign in quotes
    "echo x >a`'b; Remove-Item 'a;b' -Recurse -Force",
    "echo x >a`\"b; Remove-Item 'a;b' -Recurse -Force",
    'echo x >"a`"b"; Remove-Item \'a;b\' -Recurse -Force',
    "Remove-Item 'a;b' >c`;d -Recurse -Force",
    "Remove-Item 'a;b' >c`|d -Recurse -Force",
    "Remove-Item 'a;b' >c';'d -Recurse -Force",
    "Remove-Item 'a;b' -Recurse -Force" + ";1>a`(" * 65,
    # `<#` begins a comment where a word begins, or after a quoted text; not inside a word
    "echo a<# ; Remove-Item 'a;b' -Recurse -Force",
    "echo a`<# ; Remove-Item 'a;b' -Recurse -Force #>",
    "Remove-Item 'a;b'<# ; #> -Recurse",
    "Remove-Item 'a;b' <# x #><# ; #> -Recurse",
    # an option may stand against the end of a quoted text, or of a value
    "Remove-Item 'a;b'-Recurse",
    "Remove-Item (Get-Item 'a;b')-Recurse",
]

#: ordinary, and passed in every shell: an option's letters inside a name are no option
KEPT = [
    "git clean -n -e 'R;-fdx'",
    "Remove-Item 'R;-Recurse'",
    "nc 'R;-e' 80",
    "socat - 'FILE:R;exec:x'",
    "git push 'R;-f'",
    "git switch --force-create x",
    "git push origin my-fix 2>&1",
    "git checkout -b my-feature 2>&1",
    "git tag -l 'v*;-d'",
    "git stash push -m drop 2>&1",
    "git worktree add ../x -b fix-f 2>&1",
    "find . -name 'rm;x' -exec ls {} +",
    "rmdir my-repo 2>&1",
    "Remove-Item my-report.txt 2>&1",
    "git status && ls -f",
    "git commit -m 'find x; y -delete'",
    "# git clean 2>&1 -fdx",
    "echo 'git clean 2>&1 -fdx'",
    "git push origin feature/'a;b'-f",
    "git stash > drop",
]

#: passed in PowerShell: a comment there, and in bash the end of a command
KEPT_IN_POWERSHELL = [
    "<# Remove-Item 'a;b' -Recurse #> echo x",
    "Remove-Item 'a;b' <# -Recurse #>",
    "echo 'x;y' # git clean 'a;b' -fdx",
    "echo `'x; git push 'a;b' origin",
    "git commit -m ('a;{0}'-f $x)",
]

#: passed in bash alone
KEPT_IN_BASH = [
    r"find . -exec ls {} \; -name 'my-rm-list'",
    "cat <<'E' > n.md\ngit clean 2>&1 -fdx\nE",
    "find . -name x; other -delete",
]


@pytest.fixture
def refused(monkeypatch):
    """The checks a line is refused for, and no exception met inside the words' own reading: one
    there refuses the line by a name of its own, which is not what these lines are asked for."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", "/home/me/.codex")
    monkeypatch.setattr(os, "getcwd", lambda: "/home/me/proj")
    met = []
    for name in ("_lines_lose", "_powershell_lines_lose"):

        def told(*given, read=getattr(deny_list, name)):
            try:
                return read(*given)
            except Exception as raised:
                met.append((type(raised).__name__, given[0]))
                raise

        monkeypatch.setattr(deny_list, name, told)
    policy = deny_list.deny_list_policy()

    def checks(line, tool):
        found = {f.check for f in policy(tool, {"command": line}) if not f.passed}
        assert not met, "a line the words' own reading could not read"
        return found

    return checks


@pytest.mark.parametrize("sign", SIGNS, ids=["2>&1", "semicolon", "bar", "ampersand", "long"])
@pytest.mark.parametrize("line", LOST)
def test_a_sign_or_a_long_name_hides_no_option(refused, line, sign):
    for tool in (BASH, POWERSHELL, MCP):
        assert refused(line.replace("@", sign), tool), tool


@pytest.mark.parametrize("line", LOST_IN_BASH)
def test_refused_in_bash(refused, line):
    assert refused(line, BASH) and refused(line, MCP)


@pytest.mark.parametrize("line", LOST_IN_POWERSHELL)
def test_refused_in_powershell(refused, line):
    assert refused(line, POWERSHELL) and refused(line, MCP)


@pytest.mark.parametrize("line", KEPT)
def test_an_ordinary_line_passes(refused, line):
    for tool in (BASH, POWERSHELL, MCP):
        assert not refused(line, tool), tool


@pytest.mark.parametrize("line", KEPT_IN_BASH)
def test_an_ordinary_line_passes_in_bash(refused, line):
    assert not refused(line, BASH)


@pytest.mark.parametrize("line", KEPT_IN_POWERSHELL)
def test_an_ordinary_line_passes_in_powershell(refused, line):
    assert not refused(line, POWERSHELL)


#: What stands before the removal, on the same line or the line above it.
BEFORE = [
    "",
    "echo `'s; ",
    "# it's\n",
    "<# it's; #> ",
    "echo $x<# ; ",
    "echo x >a`'b; ",
    'echo x >"a`"b"\n',
    "@'\n'<#'\n'@; ",
    "echo \"$('a;b')\"; ",
    "echo ${it's}; ",
]
#: What stands beside the name, and whether an option against its end is still an option.
BESIDE = {
    "": True,
    " 2>&1": True,
    " 2>&1<# ; #>": True,
    " *>$null": False,
    " >c`;d": False,
    " >c';'d": False,
    ' 2>> "c;`"d"': True,
    " <# ; #>": True,
    " <# ' #>": True,
    " <# x #><# ; #>": True,
    " 'c'<# ; #>": True,
    " (1)": True,
    " @(1;2)": True,
    " $x[0]": True,
    " 'c;'": True,
    ' "it\'s"': True,
    " 'c`'": True,
    " >@'\na;b\n'@": True,
    " @'\nit's;\n'@": True,
    " \"$('a;b')\"": True,
    " ${a;b}": False,
}
#: The lines of the sample that pass, one SHA-256 for each, sorted, so that no ready list of them
#: is printed. Which they are can be worked out from the sample below. The commit that closes a
#: line takes its digest out: one left behind would let the line open again unseen. None is put
#: in.
STILL_PASS = Path(__file__).parent / "fixtures" / "powershell_lines_still_passing.json"


def sample():
    """Lines made of the pieces above. In each, PowerShell's own parser finds a removal of
    `a;b` with `-Recurse`: it was asked once, when the sample was made, and is not run here."""
    for before, (beside, against) in itertools.product(BEFORE, BESIDE.items()):
        for option in (" -Recurse", "-Recurse", "-r") if against else (" -Recurse",):
            yield f"{before}Remove-Item 'a;b'{beside}{option}"
        for option in (" -Recurse", "-Recurse"):
            yield f"{before}Remove-Item{beside} 'a;b'{option} -Force"


def digest(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def test_the_words_powershell_reads_lose_no_ground(refused):
    """The words of a PowerShell line are read through a pattern. It closes the shapes found and
    leaves others, so this holds which lines pass, exactly: each line that passes has a digest,
    and no line that is refused has one."""
    lines = list(dict.fromkeys(sample()))
    assert len(lines) == 970
    known = json.loads(STILL_PASS.read_text(encoding="utf-8"))
    assert known == sorted(set(known)), "the digests are not sorted, or one stands twice"
    made = {digest(line) for line in lines}
    assert set(known) <= made, "a digest of no line that the sample makes"
    passing = {line for line in lines if not refused(line, POWERSHELL)}
    listed = {line for line in lines if digest(line) in known}
    opened, closed = sorted(passing - listed), sorted(listed - passing)
    said = []
    if opened:
        said.append(f"{len(opened)} passes and has no digest: {opened[:20]}")
    if closed:
        said.append(
            f"{len(closed)} has a digest and is refused now: take its digest out: {closed[:20]}"
        )
    assert not said, "; ".join(said)


def test_nested_past_the_depth_is_refused_by_its_own_name(refused):
    # seven substitutions, one in the other: six are read
    def nested(depth, line="git status 2>&1"):
        for _ in range(depth):
            line = f"echo $({line})"
        return line

    assert not refused(nested(6), BASH)
    assert refused(nested(6, "git clean 2>&1 -fdx"), BASH) == {"destructive_command"}
    assert refused(nested(7), BASH) == {"nested_too_deep"}


def test_a_line_that_cannot_be_split_into_its_words_is_refused_by_its_own_name(
    refused, monkeypatch
):
    policy = deny_list.deny_list_policy()

    def checks(line, tool):
        return {f.check for f in policy(tool, {"command": line}) if not f.passed}

    line = "Remove-Item 'a;b' -Recurse -Force;" + "a(" * 65  # more open brackets than are read
    with pytest.raises(AssertionError, match="could not read"):
        refused(line, POWERSHELL)
    assert "words_not_read" in checks(line, POWERSHELL)

    def unread(*_given):
        raise ValueError

    monkeypatch.setattr(_sessions, "_lex", unread)
    monkeypatch.setattr(deny_list._powershell, "_Names", unread)
    # a line that names none of the programs is not split, and is not refused for it
    assert deny_list._worded_findings("ls -l") == []
    assert [f.check for f in deny_list._worded_findings("git status")] == ["words_not_read"]


def test_a_reason_already_given_is_not_given_again(refused):
    policy = deny_list.deny_list_policy()
    for line in ("find . -delete", "git clean -fdx", "git clean 2>&1 -fdx"):
        found = [f.check for f in policy(BASH, {"command": line}) if not f.passed]
        assert found == ["destructive_command"], line


def test_what_the_other_readers_unmask_is_unchanged():
    # the backslash the words keep is turned back by the words alone
    assert _sessions._UNMASK == {v: k for k, v in _sessions._MASK.items()}
    assert _sessions._unmask(_sessions._BACKSLASH) == _sessions._BACKSLASH
    for dialect in ("sh", "pwsh"):
        for line in (r"a\\b", r'"R\&D"', r"$'a\\b'"):
            assert _sessions._BACKSLASH not in _sessions._lex(line, dialect)[0]


def _event(line):
    return io.StringIO(
        json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s",
                "turn_id": "t",
                "tool_use_id": "u",
                "cwd": os.getcwd(),
                "model": "m",
                "permission_mode": "default",
                "tool_name": BASH,
                "tool_input": {"command": line},
            }
        )
    )


def _claude_code(policy, line):
    answer = claude_code.run_pretooluse_hook(policy, stdin=_event(line), stdout=io.StringIO())
    return bool(answer) and answer["hookSpecificOutput"]["permissionDecision"] == "deny"


def _codex(policy, line):
    code = codex.run_codex_hook(
        policy, stdin=_event(line), stdout=io.StringIO(), stderr=io.StringIO()
    )
    assert code in (0, 2)
    return code == 2


@pytest.mark.parametrize(
    ("line", "in_bash", "in_either"),
    [
        ("git clean 2>&1 -fdx", True, True),
        ("Remove-Item 'a;b' -Recurse -Force", True, True),
        ("git clean <# ; #> -fdx", False, True),  # a comment of PowerShell's
        ("Remove-Item x <# ; #> -Recurse", False, True),
        ("git status 2>&1", False, False),
        ("git clean -n -e 'R;-fdx'", False, False),
    ],
)
def test_each_host_asks_in_the_shell_its_line_is_for(monkeypatch, line, in_bash, in_either):
    policy = deny_list.deny_list_policy()
    assert _claude_code(policy, line) is in_bash
    for windows, want in ((True, in_either), (False, in_bash)):
        monkeypatch.setattr(codex, "_WINDOWS", windows)
        assert _codex(policy, line) is want, windows
    for tool, want in ((BASH, in_bash), (MCP, in_either)):
        found = policy(tool, {"command": line})
        assert any(not f.passed for f in found) is want, tool
