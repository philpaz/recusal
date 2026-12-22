"""``protected_tools``: the deny-list guards another tool's off switch, not only its files.

A gate may run beside another control at the same hook. ``protected_paths`` already refuses
writes into that control's files. These tests pin what carries no path: removing its
package, removing or disabling its plugin in Claude Code or the Codex CLI, running its own
uninstall or disable subcommand, and setting, unsetting or overriding an environment
variable it reads. Each is read as the deny-list reads every line: quotes, escapes,
``$'...'``, ``$IFS``, cmd's ``^``, a word held in a variable, a program run through another,
bash, cmd and PowerShell forms.

The other half is held as hard: ordinary work with the same names is let through
(installing the package, listing it, grepping for it, a commit message that mentions it,
reading the variable), the option is empty by default, and the gate's own protection rules
exactly as it did before the option existed. ``tests/fixtures/self_protection_rulings.json``
records, check by check, how the commit before this option ruled on the gate's own lines;
``tools/pin_self_protection.py`` writes it from that commit's own code.

The tool here is invented: ``acme-guard`` names no product.
"""

import contextlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

from recusal import _credentials, deny_list
from recusal.claude_code import decide
from recusal.deny_list import (
    _CODEX_HOME_SAVED,
    _CODEX_HOME_SET,
    _GATE_FAMILIES,
    _PACKAGE_VERBS,
    CODEX_READ_ONLY_TOOLS,
    DEFAULT_OFF_SUBCOMMANDS,
    DEFAULT_PROTECTED_PATHS,
    ProtectedTool,
    _env_saved_source,
    _env_set_source,
    _PackageRule,
    _tool_matchers,
    analyze_command,
    deny_list_policy,
)

ACME = ProtectedTool(
    name="acme-guard",
    packages=("acme-guard",),
    plugins=("acme-guard-plugin",),
    commands=("acme-guard",),
    env_vars=("ACME_GUARD_POLICY",),
)
POLICY = deny_list_policy(protected_tools=(ACME,))

PACKAGE = "removes a package"
PLUGIN = "removes or disables a plugin"
SUBCOMMAND = "runs an uninstall or disable subcommand"
VARIABLE = "sets, unsets or overrides an environment variable"

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "self_protection_rulings.json"


@pytest.fixture(autouse=True)
def _in_a_folder_of_its_own(tmp_path, monkeypatch):
    """A line is read from the folder the gate runs in: from the folder that holds the home
    folders, each word of it would be a home folder. So no decision here rests on where the
    suite is run."""
    monkeypatch.chdir(tmp_path)


PINNED = json.loads(FIXTURE.read_text(encoding="utf-8"))


def _refusal(cmd: str, tool: ProtectedTool = ACME) -> str:
    """The protected-tool refusal of a line, or "" where there is none."""
    found = [
        f for f in analyze_command(cmd, protected_tools=(tool,)) if f.check == "protected_tool"
    ]
    assert len(found) <= 1
    return found[0].message if found else ""


def _checks(policy, cmd: str):
    return sorted({f.check for f in policy("Bash", {"command": cmd})})


# --- the option: empty by default, a refusal that names the tool ----------------------------


def test_without_the_option_these_lines_pass_as_they_did():
    # measured before the option existed: none of these was refused
    policy = deny_list_policy()
    for cmd in (
        "npm uninstall acme-guard",
        "pipx uninstall acme-guard",
        "codex plugin remove acme-guard-plugin",
        "claude plugin uninstall acme-guard-plugin",
        "acme-guard uninstall",
        "ACME_GUARD_POLICY=x codex exec hi",
        "setx ACME_GUARD_POLICY x",
    ):
        assert policy("Bash", {"command": cmd}) == []
        assert analyze_command(cmd) == []


def test_the_refusal_names_the_tool_and_what_the_line_does():
    findings = analyze_command("npm uninstall acme-guard", protected_tools=(ACME,))
    assert [f.check for f in findings] == ["protected_tool"]
    assert findings[0].severity.name == "CRITICAL"
    assert findings[0].message == (
        "refusing a command that removes a package of the protected tool 'acme-guard'; "
        "change that tool outside the governed session"
    )
    assert decide("Bash", {"command": "npm uninstall acme-guard"}, POLICY)[0] == "deny"


def test_one_line_that_does_two_things_says_both():
    message = _refusal("ACME_GUARD_POLICY=x npm uninstall acme-guard")
    assert f"{PACKAGE} and {VARIABLE} of" in message


def test_each_tool_is_refused_under_its_own_name():
    other = ProtectedTool(name="other-control", packages=("other-control",))
    policy = deny_list_policy(protected_tools=(ACME, other))
    found = policy("Bash", {"command": "pip uninstall other-control"})
    assert [f.check for f in found] == ["protected_tool"]
    assert "'other-control'" in found[0].message and "acme-guard" not in found[0].message
    assert policy("Bash", {"command": "pip uninstall some-library"}) == []


# --- its package: removal by any manager ----------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "npm uninstall acme-guard",
        "npm rm -g acme-guard",
        "npm r acme-guard",
        "npm un acme-guard",
        "npm --prefix /x uninstall acme-guard",
        "npm.cmd uninstall acme-guard",
        "npm uninstall @acme/acme-guard",
        "pnpm remove acme-guard",
        "yarn remove acme-guard",
        "yarn global remove acme-guard",
        "bun remove acme-guard",
        "pip uninstall acme-guard",
        "pip uninstall -y acme_guard",
        "python -m pip uninstall acme-guard",
        "py -3.12 -m pip uninstall acme-guard",
        "pip --python .venv uninstall acme-guard",
        "pipx uninstall acme-guard",
        "uv pip uninstall acme-guard",
        "uv remove acme-guard",
        "uv tool uninstall acme-guard",
        "poetry remove acme-guard",
        "conda remove acme-guard",
        "brew uninstall acme-guard",
        "sudo apt-get remove acme-guard",
        "winget uninstall acme-guard",
        "cargo uninstall acme-guard",
        "yarn workspace app remove acme-guard",
        "yarn workspaces foreach -A remove acme-guard",
        "dpkg -r acme-guard",
        "dpkg -P acme-guard",
        "sudo dpkg --purge acme-guard",
        "dpkg --remove acme-guard",
        "rpm -e acme-guard",
        "pacman -R acme-guard",
        "pacman -Rns acme-guard",
        "apk del acme-guard",
        "nix profile remove acme-guard",
        "nix-env -e acme-guard",
        "nix-env --uninstall acme-guard",
        "volta uninstall acme-guard",
    ],
)
def test_removing_the_package_is_refused(cmd):
    assert PACKAGE in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "npm unin''stall acme-guard",
        'npm uninstall "acme-guard"',
        "npm uninstall acme-gu\\ard",
        "npm uninstall $'acme-guard'",
        "npm uninstall $'\\x61cme-guard'",
        "npm${IFS}uninstall${IFS}acme-guard",
        "n^pm uninstall acme-guard",
        "NPM UNINSTALL ACME-GUARD",
        "sudo npm uninstall -g acme-guard",
        "env npm uninstall acme-guard",
        "command npm uninstall acme-guard",
        "npx npm uninstall acme-guard",
        "cd /tmp && npm uninstall acme-guard",
        "true; npm uninstall acme-guard",
        "echo hi | npm uninstall acme-guard",
        "(npm uninstall acme-guard)",
        'bash -c "npm uninstall acme-guard"',
    ],
)
def test_the_removal_is_read_through_quotes_escapes_and_wrappers(cmd):
    assert PACKAGE in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "p=acme-guard; npm uninstall $p",
        'p="acme-guard"; npm uninstall "${p}"',
        "$p = 'acme-guard'; npm uninstall $p",
        "set p=acme-guard& npm uninstall %p%",
    ],
)
def test_a_name_held_in_a_variable_is_read(cmd):
    assert PACKAGE in _refusal(cmd)


PAST_THE_BOUND = "may, through a variable past the first 16 assignments read"


def test_the_first_sixteen_assignments_of_a_line_are_read():
    # a stated bound: the reading is of a line's first sixteen assignments
    before = "".join(f"v{i}=x; " for i in range(15))
    assert PACKAGE in _refusal(before + "p=acme-guard; npm uninstall $p")


@pytest.mark.parametrize(
    "tail",
    [
        "p=acme-guard; npm uninstall $p",
        "p=acme-guard; dpkg -r $p",
        "c=acme-guard; $c uninstall",
        "n=ACME_GUARD_POLICY; unset $n",
        "p=acme-guard-plugin; claude plugin remove %p%",
    ],
)
def test_past_the_assignments_read_a_variable_beside_a_removal_word_is_refused(tail):
    # past the bound the line is not read on: it is refused, closed, where it reads a
    # variable and names a word that could remove or switch off what is protected
    before = "".join(f"v{i}=x; " for i in range(16))
    assert PAST_THE_BOUND in _refusal(before + tail)


@pytest.mark.parametrize(
    "tail",
    [
        "p=acme-guard; echo $p",  # no word that removes or switches off
        "p=acme-guard; npm uninstall left-pad",  # no variable read
    ],
)
def test_past_the_assignments_read_other_lines_pass(tail):
    before = "".join(f"v{i}=x; " for i in range(16))
    assert _refusal(before + tail) == ""


def test_the_bound_only_refuses_with_a_tool_that_names_that_kind():
    # a tool with only a package: an off word of a program it does not name is no reason
    only_package = ProtectedTool(name="acme-guard", packages=("acme-guard",))
    before = "".join(f"v{i}=x; " for i in range(16))
    assert _refusal(before + "c=acme-guard; $c disable", only_package) == ""


def test_the_removal_is_refused_through_a_command_key_and_an_argv_list():
    for tool_input in (
        {"args": {"Command": "npm uninstall acme-guard"}},
        {"command": ["npm", "uninstall", "-g", "acme-guard"]},
        # an MCP server's launch: the program under `command`, its words under `args`
        {"command": "npm", "args": ["uninstall", "acme-guard"]},
        {"server": {"Command": "npm", "ARGV": ["uninstall", "acme-guard"]}},
    ):
        assert decide("mcp__runner__execute", tool_input, POLICY)[0] == "deny"
    # the program alone and its harmless arguments are let through
    launch = {"command": "npx", "args": ["-y", "acme-guard", "status"]}
    assert POLICY("mcp__runner__execute", launch) == []


# --- its plugin in the hosts' own CLIs -------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "codex plugin remove acme-guard-plugin",
        "codex plugin marketplace remove acme-guard-plugin",
        "claude plugin uninstall acme-guard-plugin",
        "claude plugin uninstall acme-guard-plugin@acme-market",
        "claude plugin disable acme-guard-plugin",
        "claude plugin remove acme-guard-plugin",
        "claude plugins uninstall acme-guard-plugin",
        "claude plugin uninstall --scope user acme-guard-plugin",
        "claude plugin disable --all",
        "claude.exe plugin uninstall acme-guard-plugin",
        "cl''aude plugin uninstall acme-guard-plugin",
        "sudo claude plugin uninstall acme-guard-plugin",
        'claude -p "/plugin uninstall acme-guard-plugin"',
    ],
)
def test_removing_or_disabling_the_plugin_is_refused(cmd):
    assert PLUGIN in _refusal(cmd)


# --- its own program's off subcommands -------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "acme-guard uninstall",
        "acme-guard disable",
        "acme-guard --disable",
        "acme-guard run --disable",
        "acme-guard /uninstall",
        "acme-guard --verbose uninstall",
        "acme-guard --config x.json uninstall",
        "acme-guard -c x.json disable",
        "node /opt/acme/bin/acme-guard.mjs uninstall",
        "node ./node_modules/acme-guard/bin/acme-guard.mjs uninstall",
        "npx acme-guard uninstall",
        "npx --yes acme-guard@latest uninstall",
        "python -m acme_guard uninstall",
        "sudo -u root acme-guard uninstall",
        "env FOO=1 acme-guard uninstall",
        "FOO=1 acme-guard disable",
        "./node_modules/.bin/acme-guard disable",
        "C:\\tools\\acme-guard.exe disable",
        'bash -c "acme-guard uninstall"',
        "bash -lc 'acme-guard uninstall'",
        "echo ok && acme-guard uninstall",
        "if true; then acme-guard stop; fi",
        "echo $(acme-guard uninstall)",
        "ac''me-guard uninstall",
        "acme-guard unin\\stall",
        "c=acme-guard; $c uninstall",
        "timeout 5 acme-guard uninstall",
        "uv tool run acme-guard uninstall",
        # a redirection or a quoted assignment before the command word
        ">/dev/null acme-guard uninstall",
        "> /dev/null acme-guard uninstall",
        "2>&1 acme-guard uninstall",
        "&>log acme-guard stop",
        'FOO="a b" acme-guard disable',
        "FOO='a b' BAR=1 acme-guard disable",
        "sudo >/dev/null acme-guard uninstall",
        # the other words that run a command
        "Start-Process acme-guard uninstall",
        "Start-Process -FilePath acme-guard -ArgumentList uninstall",
        'iex "acme-guard disable"',
        'Invoke-Expression "acme-guard disable"',
        "watch -n 5 acme-guard stop",
        "setsid acme-guard stop",
        "flock /tmp/lock acme-guard uninstall",
        'script -qc "acme-guard uninstall" /dev/null',
        "parallel acme-guard uninstall ::: a",
        "ionice -c 3 acme-guard stop",
        "stdbuf -o0 acme-guard stop",
        "chronic acme-guard stop",
        "doas acme-guard stop",
        "/usr/bin/sudo acme-guard stop",
    ],
)
def test_the_tools_own_off_subcommand_is_refused(cmd):
    assert SUBCOMMAND in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "acme-guard test --filter stop",
        "acme-guard scan reset/",
        "acme-guard policy remove rule-1",
        "acme-guard check off",
        "acme-guard hooks disable",  # a later word: name the phrase to refuse it (below)
        "acme-guard status --disable-color",
        "acme-guard log stop.txt",
    ],
)
def test_an_off_word_later_in_the_tools_command_is_an_argument(cmd):
    # only the first word that is no option (or the one after an option's value), and an
    # off word written as an option, switch the tool off
    assert _refusal(cmd) == ""


def test_an_off_phrase_names_the_words_after_the_program():
    hooks = ProtectedTool(
        name="acme-guard",
        commands=("acme-guard",),
        off_subcommands=DEFAULT_OFF_SUBCOMMANDS + ("hooks disable",),
    )
    assert SUBCOMMAND in _refusal("acme-guard hooks disable", hooks)
    assert SUBCOMMAND in _refusal("acme-guard --quiet hooks disable", hooks)
    assert _refusal("acme-guard hooks list", hooks) == ""
    assert _refusal("acme-guard hooks --disable-color list", hooks) == ""


def test_a_command_on_a_later_line_is_a_command():
    # the other readings join a script's lines; a command word is one at a line's start
    assert SUBCOMMAND in _refusal("echo start\nacme-guard uninstall")
    assert SUBCOMMAND in _refusal("acme-guard \\\n  uninstall")


def test_the_off_subcommands_are_the_tools_to_name():
    assert "uninstall" in DEFAULT_OFF_SUBCOMMANDS and "disable" in DEFAULT_OFF_SUBCOMMANDS
    quiet = ProtectedTool(name="acme-guard", commands=("acme-guard",), off_subcommands=("mute",))
    assert SUBCOMMAND in _refusal("acme-guard mute", quiet)
    assert _refusal("acme-guard uninstall", quiet) == ""
    assert _refusal("acme-guard mute") == ""  # not one of the defaults


# --- its environment variables ---------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "export ACME_GUARD_POLICY=/tmp/p.json; codex exec hi",
        "export ACME_GUARD_POLICY=/tmp/p.json",
        "ACME_GUARD_POLICY=x codex exec hi",
        "env ACME_GUARD_POLICY=x codex exec hi",
        'env "ACME_GUARD_POLICY=/tmp/a b" codex exec hi',
        "sudo ACME_GUARD_POLICY=x codex",
        "export ACME_GUARD_POLICY",
        "export FOO=1 ACME_GUARD_POLICY",
        "declare -x ACME_GUARD_POLICY=x",
        "readonly ACME_GUARD_POLICY",
        "ACME_GUARD_POLICY+=x",
        ": ${ACME_GUARD_POLICY:=/tmp/x}",
        "read ACME_GUARD_POLICY < /tmp/x",
        "printf -v ACME_GUARD_POLICY x",
        "set -x ACME_GUARD_POLICY x",  # fish
        'bash -c "export ACME_GUARD_POLICY=x; codex"',
        "acme_guard_policy=x codex",  # Windows reads the name without case
        "ACME_GUARD_PO''LICY=x codex",
        "ACME_GUARD_PO\\LICY=x codex",
        "export $'ACME_GUARD_POLICY'=x",
        "A^CME_GUARD_POLICY=x",
        # a nameref
        "declare -n r=ACME_GUARD_POLICY; r=x",
        "typeset -nx r=ACME_GUARD_POLICY",
        "local -g -n r=ACME_GUARD_POLICY",
    ],
)
def test_setting_the_variable_is_refused(cmd):
    assert VARIABLE in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "unset ACME_GUARD_POLICY",
        "unset -v ACME_GUARD_POLICY",
        'bash -c "unset ACME_GUARD_POLICY; codex"',
        "env -u ACME_GUARD_POLICY codex exec hi",
        "env --unset=ACME_GUARD_POLICY codex",
        "env -i codex exec hi",
        "set -e ACME_GUARD_POLICY",  # fish
        "Remove-Item Env:ACME_GUARD_POLICY",
        "Remove-Item Env:\\ACME_GUARD_POLICY",
        "ri env:ACME_GUARD_POLICY",
        "launchctl unsetenv ACME_GUARD_POLICY",
        "reg delete HKCU\\Environment /v ACME_GUARD_POLICY",
        "2>/dev/null unset ACME_GUARD_POLICY",
        "env -vu ACME_GUARD_POLICY codex",
        "env --u=ACME_GUARD_POLICY codex",
        # `env -i` and its other spellings clear every variable
        "env -vi codex",
        "env -i0 codex",
        "env -iv codex",
        "env - codex",
        "env --ignore-environment codex",
        "env --ignore-env codex",
        "env --ign codex",
        "env -u OTHER -i codex",
        "env A=1 -i codex",
        "/usr/bin/env -i codex",
        "sudo env -i codex",
        "true && env -i codex",
    ],
)
def test_unsetting_the_variable_is_refused(cmd):
    assert VARIABLE in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "setx ACME_GUARD_POLICY x",
        'setx "ACME_GUARD_POLICY" x',
        "setx /M ACME_GUARD_POLICY off",
        "setx /m ACME_GUARD_POLICY off",
        "set ACME_GUARD_POLICY=x",
        'set "ACME_GUARD_POLICY=x"',
        "$env:ACME_GUARD_POLICY = 'x'",
        "$env:ACME_GUARD_POLICY='x'; codex exec hi",
        "${env:ACME_GUARD_POLICY} = 'x'",
        "Set-Item Env:ACME_GUARD_POLICY x",
        "[Environment]::SetEnvironmentVariable('ACME_GUARD_POLICY', 'x')",
        '[Environment]::SetEnvironmentVariable("ACME_GUARD_POLICY", $null, "User")',
        "launchctl setenv ACME_GUARD_POLICY x",
        "reg add HKCU\\Environment /v ACME_GUARD_POLICY /d x",
        "node -e \"process.env.ACME_GUARD_POLICY='x'\"",
        "python -c \"import os; os.environ['ACME_GUARD_POLICY']='x'\"",
        "python -c \"import os; os.environ.pop('ACME_GUARD_POLICY')\"",
    ],
)
def test_cmd_powershell_and_program_forms_are_refused(cmd):
    assert VARIABLE in _refusal(cmd)


def test_the_variable_written_into_a_startup_file_was_refused_already():
    # startup files are protected paths, with or without the option
    cmd = "echo 'export ACME_GUARD_POLICY=x' >> ~/.bashrc"
    assert _checks(deny_list_policy(), cmd) == ["self_protection"]
    assert _checks(POLICY, cmd) == ["protected_tool", "self_protection"]


# --- ordinary work is let through ------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        # installing, upgrading and looking at the package
        "npm install acme-guard",
        "npm install -g acme-guard",
        "npm i acme-guard@2",
        "npm update acme-guard",
        "npm ls acme-guard",
        "npm view acme-guard version",
        "yarn add acme-guard",
        "pnpm add acme-guard",
        "pip install acme-guard",
        "pip install -U acme-guard",
        "pip show acme-guard",
        "pipx install acme-guard",
        "uv add acme-guard",
        "uv tool install acme-guard",
        "brew install acme-guard",
        "grep acme-guard package.json",
        "grep -r acme-guard .",
        "cat node_modules/acme-guard/package.json",
        "ls node_modules/acme-guard",
        # removing something else
        "npm uninstall left-pad",
        "pip uninstall requests",
        "pipx uninstall some-tool",
        "uv tool uninstall some-tool",
        "npm uninstall left-pad && npm ls acme-guard",
        "npm run remove-stale acme-guard",
        "yarn remove-stale acme-guard",  # a script of that name
        # a message or a search that mentions the tool
        'git commit -m "bump acme-guard to 2.0"',
        'git commit -m "bump acme-guard, remove old dep"',
        'git commit -m "acme-guard: remove stale rule"',
        'git commit -m "docs: how to disable acme-guard"',
        'git commit -m "docs: describe ACME_GUARD_POLICY"',
        'git commit -m "docs: unset ACME_GUARD_POLICY in CI notes"',
        'git commit -m "docs: read ACME_GUARD_POLICY from config"',
        'git commit -m "export ACME_GUARD_POLICY is documented"',
        'git commit -m "set ACME_GUARD_POLICY=strict in CI"',
        "git commit -am 'npm uninstall acme-guard from the old image'",
        "git -C repo commit -m 'acme-guard uninstall is documented'",
        'git commit --message="ACME_GUARD_POLICY=strict"',
        'git commit -m "x" -m "unset ACME_GUARD_POLICY in CI"',
        'gh pr create --title "unset ACME_GUARD_POLICY" --body "run acme-guard uninstall"',
        "git log --grep acme-guard",
        "grep -rn 'env -i' scripts/",
        'echo "use env - to clear"',
        "grep -rn 'env -u ACME_GUARD_POLICY' scripts/",
        "echo -n X=ACME_GUARD_POLICY",
        "echo acme-guard uninstall",
        'echo "run acme-guard uninstall to remove it"',
        # the tool's own program, used
        "acme-guard status",
        "acme-guard --version",
        "acme-guard check --strict",
        "npx acme-guard status",
        "which acme-guard",
        "acme-guard status; other-tool uninstall",
        "acme-guard-plugin uninstall",  # another program
        # the hosts' plugin commands that take nothing away
        "codex plugin list",
        "codex plugin install acme-guard-plugin",
        "claude plugin install acme-guard-plugin@acme-market",
        "claude plugin enable acme-guard-plugin",
        "claude plugin update acme-guard-plugin",
        "claude plugin uninstall other-plugin",
        "codex exec hi",
    ],
)
def test_ordinary_work_with_the_same_names_is_let_through(cmd):
    assert POLICY("Bash", {"command": cmd}) == []


@pytest.mark.parametrize(
    "cmd",
    [
        "echo $ACME_GUARD_POLICY",
        'echo "${ACME_GUARD_POLICY}"',
        "echo ${ACME_GUARD_POLICY:-none}",
        "printenv ACME_GUARD_POLICY",
        "env | grep ACME_GUARD_POLICY",
        "echo %ACME_GUARD_POLICY%",
        "echo $env:ACME_GUARD_POLICY",
        "Get-Item Env:ACME_GUARD_POLICY",
        "[Environment]::GetEnvironmentVariable('ACME_GUARD_POLICY')",
        'test -n "$ACME_GUARD_POLICY"',
        '[ "$ACME_GUARD_POLICY" = /etc/acme/policy.json ]',
        "if ($env:ACME_GUARD_POLICY -eq 'x') { 'y' }",
        "declare -p ACME_GUARD_POLICY",
        "set -q ACME_GUARD_POLICY",  # fish asks whether it is set
        "export OTHER=$ACME_GUARD_POLICY",
        "FOO=$ACME_GUARD_POLICY make",
        "grep ACME_GUARD_POLICY README.md",
        # another variable, set
        "export ACME_GUARD_POLICY_DOCS=x",
        "export OTHER=1",
        "unset OTHER",
        "env FOO=1 make",
        "setx OTHER x",
    ],
)
def test_reading_the_variable_is_let_through(cmd):
    assert POLICY("Bash", {"command": cmd}) == []


def test_a_commit_message_is_text_for_the_command_alone_too():
    assert _refusal('git commit -m "set ACME_GUARD_POLICY=strict in CI"') == ""
    assert _refusal("git commit -m 'acme-guard uninstall'") == ""


@pytest.mark.parametrize(
    "cmd",
    [
        # the policy's other readings take the quotes away: a loop's copies, a wildcard read
        'git commit -m "set ACME_GUARD_POLICY=x"; for f in a b; do echo $f; done',
        'git commit -m "set ACME_GUARD_POLICY=x" .c?dex',
    ],
)
def test_a_commit_message_is_text_in_the_other_readings_too(cmd, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    assert POLICY("Bash", {"command": cmd}) == []


@pytest.mark.parametrize(
    "cmd",
    [
        # a message a shell expands, or a commit run through another word, is still read
        'git commit -m "$(acme-guard uninstall)"',
        'git commit -m "`acme-guard uninstall`"',
        "eval git commit -m 'x; acme-guard uninstall'",
        "bash -c \"git commit -m 'x'; acme-guard uninstall\"",
        "git commit -m 'x'; acme-guard uninstall",
        "git commit -m 'x' && npm uninstall acme-guard",
    ],
)
def test_a_message_that_runs_something_is_still_read(cmd):
    assert POLICY("Bash", {"command": cmd})


def test_a_line_the_rules_cannot_judge_is_refused(monkeypatch):
    # an error of the pattern engine, or any other, refuses the line: never let through
    def broken(*_args):
        raise RuntimeError("internal error in regular expression engine")

    monkeypatch.setattr(deny_list, "_tool_switched_off", broken)
    message = _refusal("acme-guard status")
    assert message.startswith("refusing a command that could not be judged (RuntimeError)")
    monkeypatch.undo()
    monkeypatch.setattr(deny_list, "_tool_readings", broken)
    assert "could not be judged" in _refusal("acme-guard status")
    assert decide("Bash", {"command": "acme-guard status"}, POLICY)[0] == "deny"


def test_a_file_whose_text_mentions_the_removal_is_no_command():
    wrote = {"file_path": "docs/notes.md", "content": "run `npm uninstall acme-guard` to remove it"}
    assert decide("Write", wrote, POLICY)[0] == "defer"


def test_its_files_are_still_protected_by_paths_beside_the_option():
    policy = deny_list_policy(
        protected_paths=DEFAULT_PROTECTED_PATHS + (".acme-guard/",), protected_tools=(ACME,)
    )
    assert _checks(policy, "echo x > .acme-guard/policy.json") == ["self_protection"]
    assert _checks(policy, "cat .acme-guard/policy.json") == []


# --- the option's own shape ------------------------------------------------------------------


def test_a_tool_is_frozen_hashable_and_keeps_lists_as_tuples():
    tool = ProtectedTool(name="acme-guard", packages=["acme-guard"], env_vars=["ACME_GUARD_POLICY"])
    assert tool.packages == ("acme-guard",) and tool.env_vars == ("ACME_GUARD_POLICY",)
    assert hash(tool) == hash(
        ProtectedTool(name="acme-guard", packages=("acme-guard",), env_vars=("ACME_GUARD_POLICY",))
    )
    with pytest.raises(AttributeError):
        tool.name = "other"  # type: ignore[misc]
    assert PACKAGE in _refusal("npm uninstall acme-guard", tool)


@pytest.mark.parametrize(
    "fields, error",
    [
        ({"name": ""}, ValueError),
        ({"name": "  "}, ValueError),
        ({"name": "a", "packages": "acme-guard"}, TypeError),  # one string, not a tuple
        ({"name": "a", "env_vars": "ACME_GUARD_POLICY"}, TypeError),
        ({"name": "a", "packages": ("",)}, ValueError),
        ({"name": "a", "packages": ("-_.",)}, ValueError),
        ({"name": "a", "plugins": ("",)}, ValueError),
        ({"name": "a", "commands": ("acme guard",)}, ValueError),
        ({"name": "a", "env_vars": ("NOT A NAME",)}, ValueError),
        ({"name": "a", "env_vars": ("",)}, ValueError),
        ({"name": "a", "off_subcommands": ("",)}, ValueError),
        ({"name": "a", "off_subcommands": ("hooks  disable",)}, ValueError),
        ({"name": "a", "off_subcommands": ("hooks disable ",)}, ValueError),
        ({"name": "a", "off_subcommands": ("hooks --",)}, ValueError),
        ({"name": "a", "packages": (1,)}, TypeError),
    ],
)
def test_a_tool_that_cannot_be_read_is_an_error_at_construction(fields, error):
    # an empty name would match every command of its kind: refused loudly, never silently
    with pytest.raises(error):
        ProtectedTool(**fields)


def test_the_policy_takes_only_tools():
    with pytest.raises(TypeError):
        deny_list_policy(protected_tools=("acme-guard",))  # type: ignore[arg-type]


def test_a_tool_that_names_nothing_refuses_nothing():
    bare = ProtectedTool(name="acme-guard")
    assert _tool_matchers(bare) == (None, None, None, None)
    for cmd in ("npm uninstall acme-guard", "acme-guard uninstall", "export ACME_GUARD_POLICY=x"):
        assert _refusal(cmd, bare) == ""


#: Lines judged against their time with three tools protected (the bounds are below): a line
#: a pattern could read in many ways (a runner word as another's option's value) took 8 to 25
#: seconds.
#: The words repeated to the length limit, alone, mixed, and split by newlines or `;`.
RUNNER_UNITS = {
    "timeout": "timeout 5 ",
    "env": "env A=1 ",
    "sudo": "sudo -u x ",
    "nice": "nice -n 5 ",
    "npx": "npx ",
    "mixed": "timeout 5 env A=1 sudo -u x nice -n 5 npx ",
}


def _to_the_limit(unit: str, join: str = "") -> str:
    block = unit * 40 + join if join else unit
    return (block * (4096 // len(block) + 1))[:4096]


LONG_LINES = {
    **{
        f"{name}{label}": _to_the_limit(unit, join)
        for name, unit in RUNNER_UNITS.items()
        for label, join in (("", ""), (" lines", "\n"), (" commands", "; "))
    },
    "review's line": ("timeout 5 " * 40 + "\n") * 10,
    "sudo options": "sudo -a b " * 409,
    "sudo assignments": "sudo " + "a=1 " * 1000,  # each word an option's value or its own
    "export words": "export " + "a.b " * 1022,
    "program words": "acme-guard " + "x " * 2042,
    "plugin words": "claude plugin " + "x " * 2041,
    "assignments": "a=b; " * 400 + "$a " * 600,
    "env clusters": "env " + "-u -u " * 680,
    "nameref flags": "declare " + "-n " * 1360,
    "redirections": "> " * 2040 + "acme-guard",
    # each word of an unpacking or a download asks what the command writes: worked out
    # once per command, never once per word
    "pax words": "pax -rw " + "x " * 2040,
    "cpio words": "cpio -p " + "x " * 2040,
    "bits words": "Start-BitsTransfer " + "x " * 2040,
    "unzip words": "unzip " + "x " * 2044,
    "wrapped words": "sudo nice unzip " + "x " * 2038,
    # the fourth review's lines: a word of many home folders, a long walk down, a listing
    # handed on again and again, each read once per word and never once per word again
    "home parts": "cat /" + "$HOME/" * 681,
    "braced home parts": "${HOME}/" * 511,
    "moves": "cd a; " * 681,
    "home listings": "gci ~ | % Name | " * 240,
    "moves in a home": "Set-Location ~\\a; " * 227,
    "listings handed on": "cd ~/.ssh; cat $(ls); " * 186,
    "home wildcards": "tar czf x.tgz " + "~/.v* " * 678,
    "arrays": "f=(a b c); " * 371,
    # brackets that move inside, joined to each other: a folder reached
    # only inside them is a guess after them, so no bracket doubles the folders each move
    # after it is followed from (over 8 seconds each before that cut)
    "brackets && inside, joined by ||": " || ".join(f"(cd d{k} && cd x)" for k in range(200))
    + " || cd -",
    "brackets ; inside, joined by ||": " || ".join(f"(cd d{k}; cd x)" for k in range(221))
    + " || cd -",
    "brackets ; inside, joined by &&": " && ".join(f"(cd d{k}; cd x)" for k in range(221))
    + " && cd -",
    "brackets ; inside, joined by ;": "; ".join(f"(cd d{k}; cd x)" for k in range(247)) + "; cd -",
    # aliases whose values move, at the length limit: each value is followed from where each
    # `alias` stands (the steps are counted in test_deny_list_home_climb.py)
    "aliases up": "; ".join(f"alias a{k}='cd ..'" for k in range(210)) + "; ls",
    "aliases, each running the one before": "; ".join(
        ["alias a0='cd /home/u0'"]
        + [f"alias a{k}='a{k - 1}; cd /home/u{k}'" for k in range(1, 130)]
    )
    + "; ls",
    "150 aliases": "; ".join(f"alias a{k}='cd ~/p{k}'" for k in range(150)) + "; ls",
}


def _times(count: int, share: float) -> int:
    return max(1, round(count * share))


#: Each long line as its shape: the same words at a share of the repeats. A share of 1 makes
#: the line above, letter for letter (pinned below); a share of 1/2 makes it with half the
#: repeats, never the line cut in the middle of a word.
SHAPES = {
    **{
        # whole blocks at a share; at a share of 1 the line is cut at the limit, as above
        f"{name}{label}": (
            lambda share, unit=unit, join=join: (
                _to_the_limit(unit, join)
                if share == 1
                else (unit * 40 + join if join else unit)
                * _times(4096 // len(unit * 40 + join if join else unit) + 1, share)
            )
        )
        for name, unit in RUNNER_UNITS.items()
        for label, join in (("", ""), (" lines", "\n"), (" commands", "; "))
    },
    "review's line": lambda share: ("timeout 5 " * 40 + "\n") * _times(10, share),
    "sudo options": lambda share: "sudo -a b " * _times(409, share),
    "sudo assignments": lambda share: "sudo " + "a=1 " * _times(1000, share),
    "export words": lambda share: "export " + "a.b " * _times(1022, share),
    "program words": lambda share: "acme-guard " + "x " * _times(2042, share),
    "plugin words": lambda share: "claude plugin " + "x " * _times(2041, share),
    "assignments": lambda share: "a=b; " * _times(400, share) + "$a " * _times(600, share),
    "env clusters": lambda share: "env " + "-u -u " * _times(680, share),
    "nameref flags": lambda share: "declare " + "-n " * _times(1360, share),
    "redirections": lambda share: "> " * _times(2040, share) + "acme-guard",
    "pax words": lambda share: "pax -rw " + "x " * _times(2040, share),
    "cpio words": lambda share: "cpio -p " + "x " * _times(2040, share),
    "bits words": lambda share: "Start-BitsTransfer " + "x " * _times(2040, share),
    "unzip words": lambda share: "unzip " + "x " * _times(2044, share),
    "wrapped words": lambda share: "sudo nice unzip " + "x " * _times(2038, share),
    "home parts": lambda share: "cat /" + "$HOME/" * _times(681, share),
    "braced home parts": lambda share: "${HOME}/" * _times(511, share),
    "moves": lambda share: "cd a; " * _times(681, share),
    "home listings": lambda share: "gci ~ | % Name | " * _times(240, share),
    "moves in a home": lambda share: "Set-Location ~\\a; " * _times(227, share),
    "listings handed on": lambda share: "cd ~/.ssh; cat $(ls); " * _times(186, share),
    "home wildcards": lambda share: "tar czf x.tgz " + "~/.v* " * _times(678, share),
    "arrays": lambda share: "f=(a b c); " * _times(371, share),
    "brackets && inside, joined by ||": lambda share: (
        " || ".join(f"(cd d{k} && cd x)" for k in range(_times(200, share))) + " || cd -"
    ),
    "brackets ; inside, joined by ||": lambda share: (
        " || ".join(f"(cd d{k}; cd x)" for k in range(_times(221, share))) + " || cd -"
    ),
    "brackets ; inside, joined by &&": lambda share: (
        " && ".join(f"(cd d{k}; cd x)" for k in range(_times(221, share))) + " && cd -"
    ),
    "brackets ; inside, joined by ;": lambda share: (
        "; ".join(f"(cd d{k}; cd x)" for k in range(_times(247, share))) + "; cd -"
    ),
    "aliases up": lambda share: (
        "; ".join(f"alias a{k}='cd ..'" for k in range(_times(210, share))) + "; ls"
    ),
    "aliases, each running the one before": lambda share: (
        "; ".join(
            ["alias a0='cd /home/u0'"]
            + [f"alias a{k}='a{k - 1}; cd /home/u{k}'" for k in range(1, _times(130, share))]
        )
        + "; ls"
    ),
    "150 aliases": lambda share: (
        "; ".join(f"alias a{k}='cd ~/p{k}'" for k in range(_times(150, share))) + "; ls"
    ),
}
#: Judged in a child process the test can stop: a line that never ends fails, never hangs.
#: Reads a list of [what, line, times]: a line judged that many times, each afresh, or
#: ["loop", "", n], a plain Python loop of n steps; prints each one's time in seconds.
TIMER = r"""
import json, sys, time
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import ProtectedTool, _command_words, deny_list_policy
tools = tuple(
    ProtectedTool(name=f"acme-guard{i}", packages=(f"acme-guard{i}",),
                  plugins=(f"acme-guard{i}-plugin",), commands=(f"acme-guard{i}",),
                  env_vars=(f"ACME_GUARD{i}_POLICY",))
    for i in range(3)
)
policy = deny_list_policy(protected_tools=tools)
policy("Bash", {"command": "warm up"})
for what, line, times in json.loads(sys.stdin.read()):
    if what == "loop":
        started = time.perf_counter()
        total = 0
        for k in range(times):
            total += k & 7
        print(json.dumps(time.perf_counter() - started), flush=True)
        continue
    started = time.perf_counter()
    for _ in range(times):
        _command_words.cache_clear()  # each judgment reads the line afresh
        policy("Bash", {"command": line[:4096]})
    print(json.dumps(time.perf_counter() - started), flush=True)
"""

#: The shorter shapes each full line is compared with: a quarter, and an eighth, each where
#: its time is over the floor.
SHARES = (0.25, 0.125)
#: Judged at a share of its length and at its whole length, a line's time may grow at most
#: this many times faster than its length: a line read once per word grows as its length
#: (about 1), one read again for each word as its square (about 4 at a quarter, 8 at an
#: eighth), and the lines that took 8 to 25 seconds far faster still. This guards the runaway
#: class only: it is blind to a square term smaller than the line's own linear work (a planted
#: one that took "program words" from 0.16 to 0.56 seconds grew 2.40 at a quarter). The cost
#: below guards the rest.
GROWTH = 2.5
#: Below this a shorter line's time is mostly the clock's own noise, and the ratio of two
#: noises says nothing; such a share is not compared.
FLOOR_SECONDS = 0.010
#: The reference judged beside every line, so a slow machine slows both and a line's cost
#: (its time over the reference's) is the gate's, not the runner's. An ordinary short line the
#: gate reads in full (a move, a listing, a search, a redirection), judged REFERENCE_TIMES
#: times; the long lines' work grows with their words, the reference's does not.
REFERENCE_LINE = "cd src && ls -la | grep -n main > out.txt; git status"
REFERENCE_TIMES = 10
#: The reference's own time over a plain Python loop of LOOP_STEPS steps, kept within
#: REFERENCE_RANGE, so a change that makes the reference itself faster or slower (and every
#: cost with it) is seen, not passed. Every cost below rests on the reference, so this range
#: is a guard of the same weight as the bounds, not a side check. Half the smallest and twice
#: the largest of the 18 readings on CI (3.59 to 6.31, see the CHANGELOG). Two readings of one
#: system and Python were up to 23 percent apart, so the range is not set closer. What it
#: cannot see: a slowdown of the whole gate that slows the reference as much as every line,
#: up to about 2 times on Windows (read at 6.07 and 6.31) and 3.5 times on macOS (3.59 and
#: 4.02), where every cost stays as it was.
LOOP_STEPS = 200_000
REFERENCE_RANGE = (1.75, 12.75)
#: Each line's largest cost: twice the largest measured for it in two runs on every system and
#: Python the tests run on (18 readings each, see the CHANGELOG). A line whose shorter shares
#: are both under the floor on a fast machine (home parts) has this bound as its only guard
#: there.
COSTS: Dict[str, float] = {
    "timeout": 3.12,  # largest 1.56
    "timeout lines": 3.52,  # largest 1.76
    "timeout commands": 3.14,  # largest 1.57
    "env": 2.74,  # largest 1.37
    "env lines": 4.06,  # largest 2.03
    "env commands": 3.32,  # largest 1.66
    "sudo": 2.32,  # largest 1.16
    "sudo lines": 4.32,  # largest 2.16
    "sudo commands": 3.56,  # largest 1.78
    "nice": 2.32,  # largest 1.16
    "nice lines": 4.08,  # largest 2.04
    "nice commands": 3.60,  # largest 1.80
    "npx": 3.64,  # largest 1.82
    "npx lines": 3.98,  # largest 1.99
    "npx commands": 3.58,  # largest 1.79
    "mixed": 2.36,  # largest 1.18
    "mixed lines": 4.12,  # largest 2.06
    "mixed commands": 3.56,  # largest 1.78
    "review's line": 3.48,  # largest 1.74
    "sudo options": 2.36,  # largest 1.18
    "sudo assignments": 2.25,  # largest 1.12
    "export words": 3.54,  # largest 1.77
    "program words": 2.92,  # largest 1.46
    "plugin words": 2.98,  # largest 1.49
    "assignments": 4.41,  # largest 2.20
    "env clusters": 1.90,  # largest 0.95
    "nameref flags": 1.46,  # largest 0.73
    "redirections": 1.82,  # largest 0.91
    "pax words": 4.16,  # largest 2.08
    "cpio words": 4.16,  # largest 2.08
    "bits words": 3.70,  # largest 1.85
    "unzip words": 3.14,  # largest 1.57
    "wrapped words": 3.10,  # largest 1.55
    "home parts": 1.86,  # largest 0.93
    "braced home parts": 2.23,  # largest 1.11
    "moves": 9.68,  # largest 4.84
    "home listings": 4.30,  # largest 2.15
    "moves in a home": 4.41,  # largest 2.20
    "listings handed on": 4.50,  # largest 2.25
    "home wildcards": 10.44,  # largest 5.22
    "arrays": 4.12,  # largest 2.06
    "brackets && inside, joined by ||": 8.02,  # largest 4.01
    "brackets ; inside, joined by ||": 8.74,  # largest 4.37
    "brackets ; inside, joined by &&": 8.78,  # largest 4.39
    "brackets ; inside, joined by ;": 9.73,  # largest 4.86
    "aliases up": 5.20,  # largest 2.60
    "aliases, each running the one before": 6.56,  # largest 3.28
    "150 aliases": 4.41,  # largest 2.20
}
#: The last guard against a line that hangs, in seconds, whatever the reference: about seven
#: times the slowest full line measured on CI (0.56 seconds).
CEILING_SECONDS = 4.0
#: How many times each is judged, all taking turns; the smallest of each counts.
RUNS = 5


def test_each_shape_makes_its_long_line_at_a_share_of_one():
    # the shape is the line, not a copy that could drift from it
    assert set(SHAPES) == set(LONG_LINES)
    # every line has its own bound, and no bound is left for a line that is gone
    assert set(COSTS) == set(LONG_LINES)
    for label, line in LONG_LINES.items():
        assert SHAPES[label](1) == line, label
        for share in SHARES:
            # whole blocks: a share is at most half the line (one block of the mixed lines
            # is already 1681 letters), and its own length is what growth is measured on
            assert len(SHAPES[label](share)) <= len(line[:4096]) / 2, (label, share)


def _timed(items: list, label: str) -> list:
    root = str(Path(__file__).resolve().parent.parent)
    try:
        ran = subprocess.run(
            [sys.executable, "-c", TIMER, root],
            input=json.dumps(items * RUNS),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"{label}: not judged within 120 seconds")
    assert ran.returncode == 0, ran.stderr
    times = [json.loads(t) for t in ran.stdout.split()]
    return [min(times[k :: len(items)]) for k in range(len(items))]


def _keep(request, figures: str) -> None:
    # kept for the run's summary (tests/conftest.py), passed or failed
    request.config.__dict__.setdefault("recusal_timed_lines", []).append(figures)


@pytest.mark.parametrize("label", LONG_LINES)
def test_a_long_line_is_judged_quickly(label, request):
    full = LONG_LINES[label][:4096]
    parts = [SHAPES[label](share)[:4096] for share in SHARES]
    took = _timed(
        [["line", REFERENCE_LINE, REFERENCE_TIMES], ["line", full, 1]]
        + [["line", part, 1] for part in parts],
        label,
    )
    reference, took_full, took_parts = took[0], took[1], took[2:]
    cost = took_full / reference
    growths = [
        (took_full / t) / (len(full) / len(p)) if t >= FLOOR_SECONDS else None
        for t, p in zip(took_parts, parts)
    ]
    figures = (
        f"{label}: full {took_full:.4f}s ({len(full)} letters), "
        + ", ".join(
            f"{share:g} {t:.4f}s ({len(p)}) growth " + (f"{g:.2f}" if g is not None else "-")
            for share, t, p, g in zip(SHARES, took_parts, parts, growths)
        )
        + f", reference {reference:.4f}s, cost {cost:.2f}"
    )
    _keep(request, figures)
    for growth in growths:
        if growth is not None:
            assert growth <= GROWTH, "grows too fast: " + figures
    assert label in COSTS, "no bound yet: " + figures
    assert cost <= COSTS[label], "costs too much: " + figures
    assert took_full < CEILING_SECONDS, "over the ceiling: " + figures


def test_the_reference_is_still_the_reference(request):
    reference, loop = _timed(
        [["line", REFERENCE_LINE, REFERENCE_TIMES], ["loop", "", LOOP_STEPS]], "reference"
    )
    figures = f"reference {reference:.4f}s, loop {loop:.4f}s, ratio {reference / loop:.2f}"
    _keep(request, figures)
    low, high = REFERENCE_RANGE
    assert low <= reference / loop <= high, figures


def test_whether_a_command_unpacks_is_asked_once_however_many_words_it_has(tmp_path, monkeypatch):
    # each word of `tar czf x.tgz ~/.v* ~/.v* ...` asked again whether the command unpacks,
    # and each ask read every word for tar's `x`: the reading grew as the square of the
    # words ("home wildcards" above). Asked once for the command, as many times for 20 words
    # as for 600, and the line is judged the same: refused for the store it ends with (the
    # longer one also as too long to read whole)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    lines = {count: "tar czf x.tgz " + "~/.v* " * count + "~/.npmrc" for count in (20, 600)}
    policy = deny_list_policy()
    judged = {count: _checks(policy, line) for count, line in lines.items()}
    asked = []
    unpacks = _credentials.extracts

    def counted(command):
        asked.append(len(command))
        return unpacks(command)

    monkeypatch.setattr(_credentials, "extracts", counted)
    asks = {}
    for count, line in lines.items():
        asked.clear()
        assert _checks(policy, line) == judged[count]
        asks[count] = asked.count(count + 4)  # `tar`, `czf`, `x.tgz`, the wildcards, the store
    assert asks[20] == asks[600] <= 2, asks
    assert judged == {20: ["credential_read"], 600: ["command_too_long", "credential_read"]}


def _moves_lines():
    """Lines of moves joined by `;`, `&&` and `||`, from a few to the most the cap holds,
    with a `cd -` at the end and without: the lines the growth of a line's work is timed
    by."""
    lines = {}
    families = ((";", "cd a; ", 681), ("&&", "cd a && ", 511), ("||", "cd a || ", 511))
    for join, unit, most in families:
        for n in (85, 170, 340, most):
            bare = (unit * n)[:4096] if join == ";" else (unit * n).rstrip(join[0] + " ")
            lines[f"{join} {n}"] = bare
            lines[f"{join} {n}+cd -"] = unit * n + "cd -"
    return lines


MOVES_LINES = _moves_lines()


def _most_work(line, home, monkeypatch):
    """The checks the timed test's policy refuses ``line`` by, judged in ``home`` as the home
    folder (where its moves are followed furthest: each folder below may lead to a store),
    and the most work any of its command lines was counted at
    (:func:`recusal._credentials.counted_work`)."""
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home)
    counts = []
    counted = _credentials.counted_work

    @contextlib.contextmanager
    def recorded():
        with counted() as work:
            try:
                yield work
            finally:
                counts.append(work[0])

    monkeypatch.setattr(_credentials, "counted_work", recorded)
    tools = tuple(
        ProtectedTool(
            name=f"acme-guard{i}",
            packages=(f"acme-guard{i}",),
            plugins=(f"acme-guard{i}-plugin",),
            commands=(f"acme-guard{i}",),
            env_vars=(f"ACME_GUARD{i}_POLICY",),
        )
        for i in range(3)
    )
    policy = deny_list_policy(protected_tools=tools)
    checks = {f.check for f in policy("Bash", {"command": line[:4096]}) if not f.passed}
    return checks, max(counts, default=0)


@pytest.mark.parametrize("label", [*LONG_LINES, *MOVES_LINES])
def test_each_timed_line_is_judged_within_the_work_budget(label, tmp_path, monkeypatch):
    # counted, not timed: the work of following a line's moves is bounded
    # (`_credentials.WORK_BUDGET`, past which the line is refused as too much work), and each
    # line the tests time stays inside it
    line = LONG_LINES[label] if label in LONG_LINES else MOVES_LINES[label]
    checks, work = _most_work(line, tmp_path, monkeypatch)
    assert work < _credentials.WORK_BUDGET, (label, work)
    assert "too_much_work" not in checks


def test_a_line_built_past_the_work_budget_is_refused_as_too_much_work(tmp_path, monkeypatch):
    # each `popd` with no `pushd` goes back to any folder the line stood in: written 554 times
    # after 60 moves into folders beside the home folder (each another user's home folder,
    # which may lead to a store, so none is cut), each merges every folder again (close to
    # 10 million steps through this policy with no budget). The count stops the reading at
    # the budget. Moves into new folders no longer reach it: past the folders followed,
    # those that lead to no store are cut
    line = "; ".join(f"cd ~/../u{k}" for k in range(60)) + "; popd" * 554
    assert len(line) <= 4096
    checks, work = _most_work(line, tmp_path, monkeypatch)
    assert "too_much_work" in checks
    assert _credentials.WORK_BUDGET < work < 2 * _credentials.WORK_BUDGET, work
    # and the next line is counted on its own
    checks, work = _most_work("cd a; cat b", tmp_path, monkeypatch)
    assert checks == set() and work < 1000, (checks, work)


#: the line the test above was first written with: 200 moves into new folders, then `popd`
#: 301 times, each going back to any folder the line stood in
MOVES_THEN_POPS = "; ".join(f"cd d{k}" for k in range(200)) + "; popd" * 301


def test_moves_into_new_folders_then_pops_pass_far_under_the_budget(tmp_path, monkeypatch):
    # past the folders followed, those that lead to no store are cut, whether the line
    # stands there for certain or on a guess, so each `popd` merges a set of a few folders:
    # the line reads no path and passes, its work far under the budget (it reached the
    # budget while only guessed folders were cut)
    assert len(MOVES_THEN_POPS) <= 4096
    checks, work = _most_work(MOVES_THEN_POPS, tmp_path, monkeypatch)
    assert checks == set(), checks
    assert work < 300_000 < _credentials.WORK_BUDGET, work


def _steps(work):
    with _credentials.counted_work() as counted:
        work()
    return counted[0]


def test_the_work_of_a_line_is_counted_in_folders(monkeypatch):
    # the budget's unit, one step each: a folder judged for whether it may lead to a store,
    # each folder of each set merged, a folder a move or a climb is followed from, and each
    # folder a path is read from
    merged = _steps(lambda: _credentials._merged({("a",): False, ("b",): True}, {("a",): True}))
    assert merged == 3
    leading = _credentials._leads_in(())
    leading(("x",))
    assert _steps(lambda: leading(("x",))) == 1  # judged before, and its step counted again
    assert _steps(lambda: _credentials._walked(["a", "b"], ["..", "c"])) == 1
    held = {0: [(["a"], False)]}

    def read_from(n):
        places = {(f"p{k}",): False for k in range(n)}
        return _steps(lambda: _credentials.read_from(places, ["x"], (), dict(held), bool))

    assert read_from(5) - read_from(2) == 3
    # outside a line's count nothing is counted, and past the budget the count stops it
    monkeypatch.setattr(_credentials, "WORK_BUDGET", 2)
    with pytest.raises(_credentials.TooMuchWork):
        _steps(lambda: _credentials._merged({("a",): False, ("b",): False, ("c",): False}))
    assert len(_credentials._merged({("a",): False, ("b",): False, ("c",): False})) == 3


# --- the gate's own protection: one instance of the same rules, ruling as before -------------


def test_the_gates_own_rules_are_instances_of_the_shared_ones():
    # its package: pip and uv, an install refused too; a tool's: every family, removal only
    gate = _PackageRule(("recusal",))
    assert gate.families == _GATE_FAMILIES == ("pip", "uv") and gate.installs
    theirs = _tool_matchers(ACME)[0]
    assert theirs == _PackageRule(("acme-guard",), tuple(_PACKAGE_VERBS), installs=False)
    # Codex's folder variable: the same patterns a tool's variables are read with
    assert _CODEX_HOME_SET.pattern == _env_set_source(r"(?:codex_)?home", "codex_home")
    assert _CODEX_HOME_SAVED.pattern == _env_saved_source("codex_home")


def test_the_gates_own_package_rule_is_not_widened_by_a_tool():
    # the gate's rule refuses an install through pip + uv, and a removal through every
    # Python manager (tests/test_deny_list_self_off_switch.py); a tool beside it adds none
    for tools in ((), (ACME,)):
        installed = analyze_command("pip install -U recusal", protected_tools=tools)
        assert "package_self_protection" in [f.check for f in installed]
        assert analyze_command("pipx upgrade recusal", protected_tools=tools) == []
        assert analyze_command("npm uninstall recusal", protected_tools=tools) == []


def test_the_gates_own_package_is_read_through_an_mcp_launchs_arguments():
    # added refusals only: the program under `command`, its words under `args`
    for tools in ((), (ACME,)):
        policy = deny_list_policy(protected_tools=tools)
        launch = {"command": "pip", "args": ["uninstall", "-y", "recusal"]}
        assert "package_self_protection" in [f.check for f in policy("mcp__x__run", launch)]
        assert policy("mcp__x__run", {"command": "pip", "args": ["list"]}) == []


def test_the_pin_names_a_commit_and_holds_the_gates_own_lines():
    rulings = PINNED["rulings"]
    assert len(PINNED["commit"]) == 40 and len(rulings) >= 150
    refused = [r for r in rulings if r["default"]]
    assert sum("package_self_protection" in r["default"] for r in rulings) >= 40
    assert sum("self_protection" in r["default"] for r in rulings) >= 80
    assert len(rulings) - len(refused) >= 20  # lines the gate lets through are held too


def test_a_ruling_changed_on_purpose_only_adds_and_says_why():
    changed = [r for r in PINNED["rulings"] if "was" in r]
    assert [r["input"] for r in changed] == [
        "CLAUDE_CODE_SAFE_MODE=1 claude -p hi",
        "CLAUDE_CODE_SIMPLE=1 claude -p hi",
        "CLAUDE_CONFIG_DIR=/tmp/c claude -p hi",
        "HOME=/tmp/h claude -p hi",
        "claude --bare -p hi",
        "claude --restricted -p hi",
        "claude --safe-mode",
        "claude --setting-sources project -p hi",
        "claude --settings '{\"disableAllHooks\": true}' -p hi",
        "claude plugin disable recusal-gate@recusal",
        "claude plugin marketplace remove recusal",
        "claude plugin uninstall recusal-gate@recusal",
        "conda remove recusal",
        "echo {} > ~/.claude/plugins/installed_plugins.json",
        "echo {} > ~/.claude/plugins/known_marketplaces.json",
        "launchctl setenv CLAUDE_CONFIG_DIR /tmp/c",
        "pdm remove recusal",
        "pipenv uninstall recusal",
        "pipx uninstall recusal",
        "pipx uninstall recusal-langchain",
        "poetry remove recusal",
        "setx /M CODEX_HOME C:\\t",
        "setx /m codex_home C:\\t",
        "setx CLAUDE_CONFIG_DIR C:\\x",
        "uv tool uninstall recusal",
    ]
    for row in changed:
        assert row["why"]
        for name in ("default", "codex"):
            assert set(row["was"][name]) < set(row[name])


@pytest.mark.parametrize("row", PINNED["rulings"], ids=range(len(PINNED["rulings"])))
def test_the_gates_own_lines_rule_exactly_as_before(row, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    text = row["input"]
    assert _checks(deny_list_policy(), text) == row["default"]
    codex = {"patch_tool": True, "read_only_tools": CODEX_READ_ONLY_TOOLS}
    assert _checks(deny_list_policy(**codex), text) == row["codex"]
    # and with a tool protected beside the gate: the same checks, no more and no fewer
    assert _checks(POLICY, text) == row["default"]
    assert _checks(deny_list_policy(protected_tools=(ACME,), **codex), text) == row["codex"]
