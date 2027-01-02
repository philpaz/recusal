"""Who asks about a line of the tool `Bash` decides how a here-document in it is read.

Claude Code runs that tool's lines in a POSIX shell, and so does Codex off Windows. There a `<<`
that begins a word is a here-document, PowerShell runs nothing of the line, and a quote or a number
sign in the body is not read as PowerShell reads it. Codex on Windows gives the same name to a tool
that runs PowerShell, and a bare call of the policy says nothing of the shell: for both the line is
read as PowerShell reads it too.

That has a cost, stated here: a here-document that only writes down a command, after a quote or a
number sign that PowerShell reads otherwise, is refused for those two and passes for the others.

And where a `<<` is no here-document to PowerShell, a command in the line is refused whoever asks.

No line is run: each is text the gate is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_powershell_here_document_sign as sign
import test_deny_list_powershell_script_in_here_document as handed

folders = handed.folders
asked_by = handed.asked_by
CALLERS, WRITTEN = handed.CALLERS, handed.WRITTEN
IN_A_POSIX_SHELL = (handed.CLAUDE, handed.CODEX_ELSEWHERE)
IN_EITHER = (handed.UNKNOWN, handed.CODEX_ON_WINDOWS)

#: a body with a `#` and an apostrophe, and no command that is refused
PASSES = [
    "cat <<'EOF' > notes.md\nIt's done # today\nEOF",
    "cat <<'EOF' > notes.md\nThe \"a\"# line isn't read\nEOF\nnpm test",
    "cat <<EOF > size.txt\n${#NAME} letters, it's 5\" wide # about\nEOF",
    *sign.ORDINARY,
]
#: notes that hold a command and never run it: the stated cost
COST = {
    f'cat <<\'EOF\' > notes.md\necho "a"# 5" wide\n{handed.WRITE}\nEOF': WRITTEN,
    f"cat <<'EOF' > notes.md\n${{#}} isn't a comment\n{handed.WRITE}\nEOF": WRITTEN,
    'cat <<\'EOF\' > a.md\n"q"# it\'s\nGet-Content (Join-Path ~ (".np{0}" -f "mrc"))\nEOF': (
        handed.quoting.READ
    ),
}


@pytest.mark.parametrize("line", PASSES)
def test_an_ordinary_here_document_passes_whoever_asks(asked_by, line):
    assert {c: asked_by(line, c) for c in CALLERS} == {c: set() for c in CALLERS}


@pytest.mark.parametrize("caller", IN_A_POSIX_SHELL)
@pytest.mark.parametrize("line", COST)
def test_a_command_only_written_down_passes_in_a_posix_shell(asked_by, line, caller):
    assert asked_by(line, caller) == set()


@pytest.mark.parametrize("caller", IN_EITHER)
@pytest.mark.parametrize("line", COST)
def test_a_command_only_written_down_is_refused_where_the_shell_may_be_powershell(
    asked_by, line, caller
):
    assert asked_by(line, caller) == {COST[line]}


@pytest.mark.parametrize("front", sign.FRONTS)
@pytest.mark.parametrize("place", sign.PLACES)
def test_a_sign_that_powershell_accepts_hides_no_command_whoever_asks(asked_by, place, front):
    line = sign.made(place, sign.FRONTS[front], sign.WRITE)
    missed = [caller for caller in CALLERS if WRITTEN not in asked_by(line, caller)]
    assert not missed, f"passes for {missed}: {line!r}"


@pytest.mark.parametrize("place", sign.IN_THE_FRONT)
def test_a_sign_in_what_is_misread_hides_no_command_whoever_asks(asked_by, place):
    line = sign.made(place, "", sign.WRITE)
    missed = [caller for caller in CALLERS if WRITTEN not in asked_by(line, caller)]
    assert not missed, f"passes for {missed}: {line!r}"
