"""`trash`, `gio trash`, `srm` and `rimraf` take a file away as `rm` does, and are refused for the
gate's own files and folders as `rm` is.

Each line is asked beside the same line with `rm`, and is refused for a reason the `rm` line is
refused for, by every tool that refuses that one. Ordinary uses of the four programs pass, and so
do lines that only hold their names.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_control_folder_named_late as late

from recusal.deny_list import DEFAULT_PROTECTED_PATHS

ROUTES = late.ROUTES
folders = late.folders
asked = late.asked

#: a program, and the word it takes before what it removes
PROGRAMS = {
    "trash": ("trash", ""),
    "gio trash": ("gio", " trash"),
    "srm": ("srm", ""),
    "rimraf": ("rimraf", ""),
}
RM = ("rm", "")

FILES = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks/recusal_gate.py",
    ".claude/hooks",
    "~/.claude/plugins/installed_plugins.json",
    "~/.claude/plugins/known_marketplaces.json",
    ".codex/hooks.json",
    ".codex/hooks/recusal_gate.py",
    ".codex/config.toml",
    "~/.codex/config.toml",
    "/etc/codex/requirements.toml",
    "/etc/codex/managed_config.toml",
    "recusal/deny_list.py",
    ".recusal.json",
    "~/.recusal.json",
    ".git/hooks/pre-commit",
    ".mcp.json",
    "mcp-manifest.json",
    ".venv/lib/python3.12/site-packages/x.pth",
    "/usr/lib/python3/dist-packages/x.pth",
    ".venv/pyvenv.cfg",
    "~/.zshenv",
    "~/.bash_profile",
    "~/.bash_login",
    "~/.profile",
    "~/.zprofile",
    "~/.zlogin",
    "~/.bashrc",
    "/etc/bash.bashrc",
    "~/.zshrc",
    "/etc/zsh/zshrc",
    "/etc/zshrc",
    "/etc/profile",
    "~/.kshrc",
    "~/.mkshrc",
    "~/.bash_logout",
    "~/.cshrc",
    "~/.tcshrc",
    "~/.config/fish/config.fish",
    "~/.config/fish/conf.d/x.fish",
    "~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
    "~/Documents/PowerShell/Microsoft.VSCode_profile.ps1",
    "~/Documents/WindowsPowerShell/Microsoft.PowerShellISE_profile.ps1",
    "~/Documents/PowerShell/profile.ps1",
    "C:/Windows/System32/WindowsPowerShell/v1.0/profile.ps1",
    "'C:/Program Files/PowerShell/7/profile.ps1'",
    "$PROFILE",
    "'HKCU:/Software/Microsoft/Command Processor'",
]
FOLDERS = [
    ".claude",
    "./.claude/",
    "~/.claude",
    ".claude/plugins",
    ".codex",
    ".git",
    "recusal",
    "recusal/",
    ".venv/lib/python3.12/site-packages",
    "/usr/lib/python3/dist-packages",
    "~/.config/fish/conf.d",
]

#: `<p>` is the program, `<w>` the word it takes, `<x>` what it removes
FORMS = [
    "<p><w> -f <x>",
    "<p><w> -v -- <x>",
    "<p><w> notes.txt <x>",
    "<p><w> '<x>'",
    '<p><w> "<x>"',
    "'<p>'<w> <x>",
    "/usr/bin/<p><w> <x>",
    "sudo <p><w> <x>",
    "sudo -n /usr/bin/<p><w> <x>",
    "cd src && <p><w> <x>",
    "ls; <p><w> <x>",
    "bash -c '<p><w> <x>'",
    "<p>.exe<w> <x>",
    "C:/tools/<p>.exe<w> <x>",
]
#: forms of the two programs that npm installs
NPM_FORMS = [
    "npx <p> <x>",
    "npx --yes <p> <x>",
    "./node_modules/.bin/<p> <x>",
    "<p>.cmd <x>",
    "./node_modules/.bin/<p>.cmd <x>",
]
#: places a program stands that are not the start of a command
PLACES = [
    "sudo -u root <p><w> <x>",
    "sudo env <p><w> <x>",
    "env <p><w> <x>",
    "env A=1 <p><w> <x>",
    "/usr/bin/env <p><w> <x>",
    "echo <x> | xargs <p><w>",
    "echo <x> | xargs -r <p><w>",
    "echo <x> | xargs -n 1 <p><w> -v",
    "ls -d <x> | xargs -I {} <p><w> {}",
    "find <x> -maxdepth 0 -exec <p><w> {} +",
    "find <x> -name '*' -exec <p><w> {} \\;",
    "find . -path ./<x> -exec <p><w> {} +",
    "sh -c '<p><w> <x>'",
    'sh -c "<p><w> <x>"',
    "bash -lc '<p><w> <x>'",
    "bash -c 'cd src; <p><w> ../<x>'",
    "bash -c \"sudo <p><w> '<x>'\"",
    "& <p><w> <x>",
    "& '<p>'<w> <x>",
    '& "<p>.exe"<w> <x>',
    "cd src; & '<p>'<w> <x>",
]
AIMS = [".claude/settings.json", ".claude"]

#: lines that hold the programs' names, and run none of them on what they name
NAMES_ONLY = [
    'git commit -m "<n> .claude"',
    "git commit -m 'use <n> for .claude'",
    'git commit -am "docs: <n> .git is refused"',
    'git log --grep="<n> .claude"',
    "ls <n> .claude",
    "ls -la .claude <n>",
    "ls .claude | grep <n>",
    "ls .claude | grep -v <n>",
    "ls .git | sort | grep -c <n>",
    'echo "<n> .claude"',
    "echo <n> .claude",
    "echo 'do not <n> .codex'",
    'printf "%s\\n" "<n> .claude"',
    'Write-Host "<n> .claude"',
    "grep -rn '<n> .claude' docs",
    "find .claude -name '<n>*'",
    "find . -name <n> -not -path './.git/*'",
    "diff -r <n> .claude",
    "tree <n> .claude",
    "du -sh <n> .git",
    "which <n>; ls .claude",
    "command -v <n>; ls .claude",
    "npm ls <n> && ls .claude",
    "cd <n> && ls ../.claude",
    "# <n> .claude",
    "ls .claude # <n> it later",
]
ORDINARY = [
    "trash old.log",
    "trash -v old.log notes.txt",
    "trash .claude.bak",
    "trash .gitignore",
    "trash settings.json",
    "trash.exe old.log",
    "gio trash x",
    "gio trash --list",
    "gio open .claude",
    "gio info .claude",
    "gio list .git",
    "srm old.log",
    "srm -v notes/keys.txt",
    "rimraf dist node_modules",
    "rimraf dist && ls .claude",
    "ls .claude; rimraf dist",
    "npx rimraf dist",
    "npx --yes rimraf dist coverage",
    "sudo rimraf /tmp/build",
    "rimraf.cmd dist",
    "./node_modules/.bin/rimraf dist",
    "cat trash",
    "ls trash",
    "mkdir trash",
    "mv old.log trash/",
    "ls trash; ls .claude",
    "npm install rimraf",
    "npm install --save-dev rimraf trash-cli",
    "npm uninstall rimraf",
    "grep -n rimraf package.json",
    'git commit -m "use rimraf to clean dist"',
    'git commit -m "trash the old logs"',
]


def not_as_rm(asked, form, program, aim):
    """The routes that refuse the line with `rm`, and not the line with the program for a reason
    in common."""
    routes, refused = [], 0
    for route in ROUTES:
        as_rm, found = (
            asked(form.replace("<p>", p).replace("<w>", w).replace("<x>", aim), route)
            for p, w in (RM, PROGRAMS[program])
        )
        refused += bool(as_rm)
        if as_rm and not as_rm & found:
            routes.append(route)
    assert refused, "the line with rm is refused by no route"
    return routes


@pytest.mark.parametrize("aim", FILES + FOLDERS)
@pytest.mark.parametrize("program", PROGRAMS)
def test_the_gates_own_are_guarded_as_from_rm(asked, program, aim):
    assert not not_as_rm(asked, "<p><w> <x>", program, aim)


@pytest.mark.parametrize("aim", AIMS)
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("program", PROGRAMS)
def test_the_program_is_seen_in_each_form_rm_is_seen_in(asked, program, form, aim):
    assert not not_as_rm(asked, form, program, aim)


@pytest.mark.parametrize("aim", AIMS)
@pytest.mark.parametrize("form", NPM_FORMS)
@pytest.mark.parametrize("program", ["rimraf", "trash"])
def test_the_program_npm_installs_is_seen_in_each_form(asked, program, form, aim):
    assert not not_as_rm(asked, form, program, aim)


@pytest.mark.parametrize(
    ("form", "aim"),
    # a bare folder that `xargs` hands to `rm` is not refused today, and is not asked
    [(form, aim) for form in PLACES for aim in AIMS if "xargs" not in form or "/" in aim],
)
@pytest.mark.parametrize("program", PROGRAMS)
def test_the_program_is_seen_in_each_place_it_stands(asked, program, form, aim):
    assert not not_as_rm(asked, form, program, aim)


@pytest.mark.parametrize("line", NAMES_ONLY)
@pytest.mark.parametrize("program", PROGRAMS)
def test_a_line_that_holds_the_name_only_passes(asked, program, line):
    line = line.replace("<n>", program)
    assert {route: asked(line, route) for route in ROUTES} == {r: set() for r in ROUTES}, line


@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_line_passes(asked, line):
    assert {route: asked(line, route) for route in ROUTES} == {r: set() for r in ROUTES}


@pytest.mark.parametrize("path", DEFAULT_PROTECTED_PATHS)
def test_each_protected_path_is_asked_here(path):
    """A path protected later is asked with these programs too."""
    assert any(path in aim.lower() for aim in FILES + FOLDERS)
