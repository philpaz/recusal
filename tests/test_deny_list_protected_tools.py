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

import json
import time
from pathlib import Path

import pytest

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


def test_the_first_sixteen_assignments_of_a_line_are_read():
    # a stated bound: the reading is of a line's first sixteen assignments
    before = "".join(f"v{i}=x; " for i in range(15))
    assert PACKAGE in _refusal(before + "p=acme-guard; npm uninstall $p")
    assert _refusal(before + "q=x; p=acme-guard; npm uninstall $p") == ""


def test_the_removal_is_refused_through_a_command_key_and_an_argv_list():
    for tool_input in (
        {"args": {"Command": "npm uninstall acme-guard"}},
        {"command": ["npm", "uninstall", "-g", "acme-guard"]},
    ):
        assert decide("mcp__runner__execute", tool_input, POLICY)[0] == "deny"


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
        "acme-guard hooks disable",
        "acme-guard --verbose uninstall",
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
    ],
)
def test_the_tools_own_off_subcommand_is_refused(cmd):
    assert SUBCOMMAND in _refusal(cmd)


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
    ],
)
def test_unsetting_the_variable_is_refused(cmd):
    assert VARIABLE in _refusal(cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        "setx ACME_GUARD_POLICY x",
        'setx "ACME_GUARD_POLICY" x',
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
        "git log --grep acme-guard",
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


def test_a_long_line_is_judged_quickly():
    lines = (
        "sudo -a b " * 409,
        "sudo " + "a=1 " * 1000,  # each word an option's value or a word of its own
        "export " + "a.b " * 1022,
        "acme-guard " + "x " * 2042,
        "claude plugin " + "x " * 2041,
        "a=b; " * 400 + "$a " * 600,
    )
    started = time.monotonic()
    for line in lines:
        analyze_command(line[:4096], protected_tools=(ACME,))
    assert time.monotonic() - started < 10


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
    # the gate's rule stays the documented pip + uv one, and still refuses an install
    for tools in ((), (ACME,)):
        installed = analyze_command("pip install -U recusal", protected_tools=tools)
        assert "package_self_protection" in [f.check for f in installed]
        assert analyze_command("pipx uninstall recusal", protected_tools=tools) == []
        assert analyze_command("npm uninstall recusal", protected_tools=tools) == []


def test_the_pin_names_a_commit_and_holds_the_gates_own_lines():
    rulings = PINNED["rulings"]
    assert len(PINNED["commit"]) == 40 and len(rulings) >= 150
    refused = [r for r in rulings if r["default"]]
    assert sum("package_self_protection" in r["default"] for r in rulings) >= 40
    assert sum("self_protection" in r["default"] for r in rulings) >= 80
    assert len(rulings) - len(refused) >= 20  # lines the gate lets through are held too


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
