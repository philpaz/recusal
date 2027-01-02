"""A folder the gate runs from is left out of a command only where the command leaves it out.

`Copy-Item a D:/x -Exclude .git` does not touch the folder, and passes. The same words are no
option after `--`, where a command takes all that follows as names: `mv a -- -exclude .claude /tmp/x`
moves the folder away. `git clean -X -e .claude` removes the folder it names, since `-X` removes
what is ignored and `-e` adds to that.

Beside them stand PowerShell's calls that go over a line break, a semicolon or a pipe: after a
comma, and inside brackets. Each is one call that is given the folder.

Every line here has a long name in it, so that nothing is refused for standing near the folder.
No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_control_folder_named_late as late

folders = late.folders
asked = late.asked

LONG = "a" * 300
DESTRUCTIVE = "destructive_command"

#: the words that leave a folder out, where they are names
AFTER_THE_OPTIONS = [
    "mv <x> -- -exclude .claude /tmp/x",
    "mv <x> -- -exc .git /tmp/x",
    "mv <x> -- -exclude x,.claude /tmp/x",
    "mv <x> -- '-exclude' .claude /tmp/x",
    'mv <x> "--" -exclude .claude /tmp/x',
    "mv -- <x> -exclude .claude /tmp/x",
    "mv -t /tmp/x <x> -- -exclude .claude",
    "cp -r <x> -- -exclude .codex /tmp/x",
    "cp -r -- <x> -exclude .codex /tmp/x",
    "install <x> -- -exclude .claude",
    "install -t /tmp/x <x> -- -exclude .claude",
    "ln -s <x> -- -exclude .claude",
    "rmdir <x> -- -exclude .claude",
    "Move-Item -- <x> -exclude .claude",
    "git mv <x> -- -exclude .claude",
    "git stash push <x> -- -exclude .claude",
    "git stash push -- <x> -exclude .claude",
    "git -c clean.requireForce=false clean -d -- <x> -e .claude",
    "git -c clean.requireForce=false clean -d -- <x> --exclude=.claude",
]
#: `-X` removes what is ignored, and `-e` names more of it
IGNORED_ARE_REMOVED = [
    "git -c clean.requireForce=false clean -d -X -e <x> -e .claude",
    "git -c clean.requireForce=false clean -d -X -e <x> --exclude=.claude",
]
AFTER_A_COMMA = [
    "Move-Item <x>,\n.claude D:/x",
    "Move-Item <x>, \n.claude D:/x",
    "Move-Item <x>,\n  .claude D:/x",
    "Move-Item <x>,\n\n.claude D:/x",
    "Move-Item <x>,\n'.claude' D:/x",
    "Move-Item <x>, # more\n.claude D:/x",
    "Copy-Item <x>,\n.claude D:/x -Recurse",
    "Remove-Item <x>,\n.claude",
    "Remove-Item <x>,\n.claude -Recurse",
    "Get-Item <x>,\n.claude | Remove-Item",
]
IN_BRACKETS = [
    "('.claude',\n'<x>').Delete()",
    "@('.claude'\n'<x>').Delete()",
    "@('.claude'; '<x>').Delete()",
    "$('.claude'; '<x>').Delete()",
    "('.claude', '<x>' | Get-Item).Delete()",
    "[IO.Directory]::Move('<x>', (& {'.claude'}))",
    "[IO.Directory]::Move('<x>', $(1; '.claude'))",
    "[IO.Directory]::Move('<x>', $(\n1\n'.claude'))",
    "[IO.Directory]::Move('<x>', (1 | % { '.claude' }))",
    "[IO.Directory]::Move($(1; '<x>'), '.claude')",
    "[IO.Directory]::Move(('<x>' | % { $_ }), '.claude')",
]

#: refused already, and held so
STILL_REFUSED = [
    "mv <x> ./-exclude .claude /tmp/x",
    "git clean -f -X -e .claude <x>",
    "Move-Item <x>, .claude D:/x -Exclude @('zzz')",
    "Move-Item -Exclude 'zzz' <x>, .claude D:/x",
    "[IO.Directory]::Move('<x>',\n'.claude')",
]
#: an array that is left out, before the folder that is not: PowerShell's own way to write it
AN_ARRAY_LEFT_OUT = "Move-Item -Exclude @('zzz') <x>, .claude D:/x"

LEFT_OUT = [
    "Move-Item <x> D:/x -Exclude .git",
    "Copy-Item <x> D:/x -Recurse -Exclude .git, .claude",
    "Remove-Item <x> -Exclude .git",
    "Move-Item <x> -Exclude .git -- D:/x",
]
PASSES = [
    "mv <x> other /tmp/x",
    "mv <x> -- -exclude other /tmp/x",
    "git stash push <x> -- -exclude other",
    "robocopy <x> D:/x /E /XD .git .claude",
    "Move-Item <x>,\nother D:/x",
    "Move-Item <x> D:/x\nls .claude",
    "('other',\n'<x>').Delete()",
    "[IO.Directory]::Move('<x>', (& {'other'}))",
    "[IO.Directory]::Move('<x>', 'b'); ls '.claude'",
    "[IO.Directory]::Move('<x>', (& {'other'})); ls .claude",
]


def answers(asked, form, routes=late.ROUTES):
    line = form.replace("<x>", LONG)
    return {route: asked(line, route) for route in routes}


def refused_everywhere(asked, form, routes=late.ROUTES):
    said = answers(asked, form, routes)
    return [route for route, checks in said.items() if DESTRUCTIVE not in checks] == []


@pytest.mark.parametrize("form", AFTER_THE_OPTIONS)
def test_nothing_after_the_end_of_the_options_leaves_the_folder_out(asked, form):
    assert refused_everywhere(asked, form)


@pytest.mark.parametrize("form", IGNORED_ARE_REMOVED)
def test_the_folder_is_named_to_a_clean_that_removes_what_is_ignored(asked, form):
    assert refused_everywhere(asked, form)


@pytest.mark.parametrize("form", AFTER_A_COMMA)
def test_a_list_goes_on_after_a_comma_and_a_line_break(asked, form):
    assert refused_everywhere(asked, form)


@pytest.mark.parametrize("form", IN_BRACKETS)
def test_a_call_goes_on_to_the_end_of_its_brackets(asked, form):
    assert refused_everywhere(asked, form)


@pytest.mark.parametrize("form", STILL_REFUSED)
def test_what_is_refused_already_stays_refused(asked, form):
    assert refused_everywhere(asked, form)


def test_an_array_that_is_left_out_does_not_take_the_folder_with_it(asked):
    routes = (late.POWERSHELL, late.MCP, late.CODEX)
    assert refused_everywhere(asked, AN_ARRAY_LEFT_OUT, routes)


@pytest.mark.parametrize("form", LEFT_OUT)
def test_powershell_s_own_option_leaves_the_folder_out(asked, form):
    assert answers(asked, form, (late.POWERSHELL,)) == {late.POWERSHELL: set()}


@pytest.mark.parametrize("form", PASSES)
def test_a_line_that_does_not_move_or_remove_the_folder_passes(asked, form):
    assert answers(asked, form) == dict.fromkeys(late.ROUTES, set())
