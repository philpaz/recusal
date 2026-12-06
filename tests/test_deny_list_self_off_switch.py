"""The gate guards its own off switch: every route that takes it away is refused by default.

Before this, ``pip uninstall recusal`` was refused while ``pipx uninstall recusal``, ``uv
tool uninstall recusal``, ``poetry remove recusal`` and ``claude plugin uninstall
recusal-gate@recusal`` passed. Now the default policy refuses:

- removing the gate's package (``recusal``, and each adapter's ``recusal-*`` distribution,
  which contains the name) through every Python package manager the shared package rule
  reads: pip, uv, ``uv tool``, pipx, poetry, pdm, pipenv, conda, mamba and micromamba;
- removing or disabling its Claude Code plugin (``recusal-gate``), or removing the
  marketplace it comes from (``recusal``), with ``claude plugin`` or ``codex plugin``;
- writing Claude Code's plugin records, ``installed_plugins.json`` and
  ``known_marketplaces.json``, which list the plugin and its marketplace.

The other half is held as hard. Installs are refused as before and no more widely: through
pip and uv only. npm, brew and the system managers are not read for the gate's package: none
holds it, and npm's ``recusal`` is another project's package. Installing, listing, enabling
or updating the plugin, and removing any other package, pass. Each route is judged in Bash,
under the Codex gate's policy, and as an MCP tool's command and argument list.
"""

import json
import re
from pathlib import Path

import pytest

from recusal import deny_list
from recusal.claude_code import decide
from recusal.deny_list import (
    CODEX_READ_ONLY_TOOLS,
    DEFAULT_PROTECTED_PLUGINS,
    analyze_command,
    deny_list_policy,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = deny_list_policy()
CODEX = deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS)
PACKAGE = "package_self_protection"
PLUGIN = "plugin_self_protection"

ADAPTERS = sorted(
    re.search(r'^name = "([^"]+)"', p.read_text(encoding="utf-8"), re.M).group(1)
    for p in (ROOT / "adapters").glob("*/pyproject.toml")
)


def _shapes(cmd: str):
    """The line in each shape it is judged in: Bash under both policies, an MCP tool's
    command, and an MCP server's launch (its program under ``command``, words under
    ``args``)."""
    words = cmd.split(" ")
    return [
        (DEFAULT, "Bash", {"command": cmd}),
        (CODEX, "Bash", {"command": cmd}),
        (DEFAULT, "mcp__runner__execute", {"command": cmd}),
        (DEFAULT, "mcp__runner__execute", {"command": words[0], "args": words[1:]}),
    ]


def _checks(policy, tool: str, tool_input) -> set:
    return {f.check for f in policy(tool, tool_input)}


# --- the gate's package, removed through each Python package manager ------------------------

REMOVALS = [
    "pipx uninstall recusal",
    "pipx uninstall --verbose recusal",
    "pipx uninject my-tools recusal",
    "pipx.exe uninstall recusal",
    "uv tool uninstall recusal",
    "uv --quiet tool uninstall recusal",
    "poetry remove recusal",
    "poetry remove --group dev recusal",
    "pdm remove recusal",
    "pipenv uninstall recusal",
    "conda remove recusal",
    "conda uninstall -y recusal",
    "conda remove -n agents recusal",
    "mamba remove recusal",
    "micromamba remove recusal",
]


@pytest.mark.parametrize("cmd", REMOVALS)
def test_removing_the_gates_package_is_refused_through_every_python_manager(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert PACKAGE in _checks(policy, tool, tool_input), (tool, tool_input)
        assert decide(tool, tool_input, policy)[0] == "deny"


@pytest.mark.parametrize(
    "cmd",
    ["pi''px uninstall recusal", "sudo pipx uninstall recusal", "poetry remove Recusal"]
    + ["cd x && pdm remove recusal", "uv tool uninstall RECUSAL", "pipx uninstall re''cusal"],
)
def test_the_removal_is_read_through_quotes_case_and_wrappers(cmd):
    assert PACKAGE in _checks(DEFAULT, "Bash", {"command": cmd})


def test_the_adapters_are_read_and_each_is_refused():
    assert len(ADAPTERS) >= 9 and all(name.startswith("recusal-") for name in ADAPTERS)
    for name in ADAPTERS:
        for cmd in (f"pipx uninstall {name}", f"uv tool uninstall {name}"):
            for policy, tool, tool_input in _shapes(cmd):
                assert PACKAGE in _checks(policy, tool, tool_input), cmd
        assert PACKAGE in _checks(DEFAULT, "Bash", {"command": f"poetry remove {name}"})


def test_the_refusal_names_the_gates_package():
    (found,) = [f for f in analyze_command("pipx uninstall recusal") if f.check == PACKAGE]
    assert "(recusal)" in found.message


# --- what stays as it was: installs, other managers, other packages -------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "pip show recusal",
        "pipx list",
        "pipx upgrade recusal",
        "pipx inject my-tools recusal-langchain",
        "poetry add recusal",
        "pdm add recusal",
        "uv tool upgrade recusal",
        "pip uninstall requests",
        "pipx uninstall black",
        "uv tool uninstall ruff",
        "poetry remove requests",
        "conda remove numpy",
        "grep -r 'pipx uninstall' docs",
    ],
)
def test_ordinary_package_work_passes(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert _checks(policy, tool, tool_input) == set(), (tool, tool_input)


@pytest.mark.parametrize(
    "cmd, checks",
    [
        # pip and uv installs: refused as before, by the package rule
        ("pip install recusal", {"destructive_command", PACKAGE}),
        ("uv add recusal", {PACKAGE}),
        # installs through the other managers: no package refusal; the control-folder
        # rule reads `install` before a bare `recusal` word, as it did before
        ("pipx install recusal", {"destructive_command"}),
        ("uv tool install recusal", {"destructive_command"}),
        ("conda install recusal", {"destructive_command"}),
    ],
)
def test_installs_are_refused_exactly_as_before(cmd, checks):
    assert _checks(DEFAULT, "Bash", {"command": cmd}) == checks


@pytest.mark.parametrize(
    "cmd",
    ["npm uninstall recusal", "pnpm remove recusal", "yarn remove recusal"]
    + ["brew uninstall recusal", "apt remove recusal", "cargo uninstall recusal"],
)
def test_the_node_and_system_managers_are_not_read_for_the_gates_package(cmd):
    # none of them holds the gate; npm's `recusal` is another project's package
    for policy, tool, tool_input in _shapes(cmd):
        assert _checks(policy, tool, tool_input) == set(), (tool, tool_input)


def test_no_protected_packages_lets_every_removal_through_as_before():
    for cmd in REMOVALS + ["pip uninstall recusal"]:
        assert PACKAGE not in {f.check for f in analyze_command(cmd, protected_packages=())}


# --- the gate's Claude Code plugin -----------------------------------------------------------


def test_the_plugin_names_are_the_ones_the_repository_ships():
    plugin = json.loads((ROOT / "claude-plugin" / ".claude-plugin" / "plugin.json").read_text())
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert DEFAULT_PROTECTED_PLUGINS == (plugin["name"], market["name"])
    assert [p["name"] for p in market["plugins"]] == [plugin["name"]]


PLUGIN_OFF = [
    "claude plugin uninstall recusal-gate@recusal",
    "claude plugin uninstall recusal-gate",
    "claude plugin remove recusal-gate@recusal",
    "claude plugin rm recusal-gate",
    "claude plugin disable recusal-gate@recusal",
    "claude plugin disable recusal-gate",
    "claude plugin uninstall --scope project recusal-gate@recusal",
    "claude plugins uninstall recusal-gate",
    "claude plugin disable --all",
    "claude plugin marketplace remove recusal",
    "claude plugin marketplace rm recusal",
    "claude.exe plugin uninstall recusal-gate",
    "cl''aude plugin uninstall recusal-gate",
    "sudo claude plugin disable recusal-gate",
    "codex plugin remove recusal-gate",
]


@pytest.mark.parametrize("cmd", PLUGIN_OFF)
def test_removing_or_disabling_the_gates_plugin_is_refused(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert PLUGIN in _checks(policy, tool, tool_input), (tool, tool_input)
        assert decide(tool, tool_input, policy)[0] == "deny"


def test_the_plugin_refusal_names_the_gate():
    (found,) = [f for f in analyze_command(PLUGIN_OFF[0]) if f.check == PLUGIN]
    assert "removes or disables a plugin of the gate itself (recusal-gate, recusal)" in (
        found.message
    )


@pytest.mark.parametrize(
    "cmd",
    [
        "claude plugin install recusal-gate",
        "claude plugin list",
        "claude plugin enable recusal-gate@recusal",
        "claude plugin update recusal-gate@recusal",
        "claude plugin marketplace add philpaz/recusal",
        "claude plugin marketplace update recusal",
        "claude plugin uninstall other-plugin@other-market",
        "claude plugin marketplace remove other-market",
        'git commit -m "claude plugin uninstall recusal-gate"',
    ],
)
def test_ordinary_plugin_work_passes(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert _checks(policy, tool, tool_input) == set(), (tool, tool_input)


@pytest.mark.parametrize(
    "cmd",
    [
        # the policy's other readings take the quotes away: a loop's copies, a wildcard read
        'git commit -m "claude plugin uninstall recusal-gate"; for f in a b; do echo $f; done',
        'git commit -m "claude plugin disable recusal-gate" .c?dex',
    ],
)
def test_a_commit_message_is_text_in_the_other_readings_too(cmd, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    assert DEFAULT("Bash", {"command": cmd}) == []


@pytest.mark.parametrize(
    "cmd",
    [
        'git commit -m "$(claude plugin uninstall recusal-gate)"',
        "eval git commit -m 'x; claude plugin disable recusal-gate'",
        "git commit -m 'x' && claude plugin disable recusal-gate",
    ],
)
def test_a_message_that_runs_the_removal_is_still_read(cmd):
    assert PLUGIN in _checks(DEFAULT, "Bash", {"command": cmd})


def test_a_line_the_plugin_rule_cannot_judge_is_refused(monkeypatch):
    def broken(*_args):
        raise RuntimeError("internal error in regular expression engine")

    monkeypatch.setattr(deny_list, "_tool_switched_off", broken)
    (found,) = [f for f in analyze_command("claude plugin list") if f.check == PLUGIN]
    assert found.message.startswith("refusing a command that could not be judged (RuntimeError)")


def test_installing_the_plugin_from_its_marketplace_is_ruled_as_before():
    # the control-folder rule reads `install` before the bare `recusal` word after `@`, as
    # it did before; the plugin rule adds nothing to an install
    cmd = "claude plugin install recusal-gate@recusal"
    assert _checks(DEFAULT, "Bash", {"command": cmd}) == {"destructive_command"}


def test_no_protected_plugins_lets_the_removal_through_as_before():
    policy = deny_list_policy(protected_plugins=())
    for cmd in PLUGIN_OFF:
        assert PLUGIN not in _checks(policy, "Bash", {"command": cmd})
    assert PLUGIN not in {f.check for f in analyze_command(PLUGIN_OFF[0], protected_plugins=())}


@pytest.mark.parametrize("bad", [("",), ("re cusal",), ("a/b",)])
def test_a_plugin_name_it_cannot_read_is_an_error_at_construction(bad):
    with pytest.raises(ValueError):
        deny_list_policy(protected_plugins=bad)


# --- Claude Code's plugin records ------------------------------------------------------------

RECORDS = [
    "~/.claude/plugins/installed_plugins.json",
    "/home/a/.claude/plugins/known_marketplaces.json",
    "C:\\Users\\a\\.claude\\plugins\\installed_plugins.json",
]


@pytest.mark.parametrize("path", RECORDS)
def test_writing_the_plugin_records_is_refused(path):
    for cmd in (f"echo {{}} > {path}", f"sed -i 's/recusal-gate//' {path}", f"rm {path}"):
        for policy in (DEFAULT, CODEX):
            assert "self_protection" in _checks(policy, "Bash", {"command": cmd}), cmd
    for tool, tool_input in (
        ("Write", {"file_path": path, "content": "{}"}),
        ("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}),
        ("mcp__fs__write_file", {"path": path, "content": "{}"}),
    ):
        assert decide(tool, tool_input, DEFAULT)[0] == "deny", tool


@pytest.mark.parametrize("path", RECORDS)
def test_reading_the_plugin_records_passes(path):
    assert _checks(DEFAULT, "Bash", {"command": f"cat {path}"}) == set()
    assert DEFAULT("Read", {"file_path": path}) == []


# --- a nested Claude Code session started without the gate ----------------------------------

NESTED_OFF = [
    # the flags of Claude Code 2.1.337's `claude --help` that skip hooks or settings
    "claude --bare -p hi",
    "claude --safe-mode",
    "claude --restricted -p hi",
    "claude -p hi --setting-sources project",
    "claude --setting-sources=user -p hi",
    "claude --setting-sources '' -p hi",
    "npx @anthropic-ai/claude-code --bare -p hi",
    "claude.exe --safe-mode",
    "cl''aude --bare -p hi",
    "sudo claude --bare -p hi",
    # every hook switched off in the settings it loads, inline or from a file the line writes
    """claude --settings '{"disableAllHooks": true}' -p hi""",
    """claude --settings "{\\"disableAllHooks\\":true}" -p hi""",
    """echo '{"disableAllHooks": true}' > s.json; claude --settings s.json -p hi""",
    # another configuration folder, or the modes' own variables, for the Claude it starts
    "CLAUDE_CONFIG_DIR=/tmp/c claude -p hi",
    "export CLAUDE_CONFIG_DIR=/tmp/c; claude -p hi",
    "env CLAUDE_CONFIG_DIR=/tmp/c claude -p hi",
    "$env:CLAUDE_CONFIG_DIR = 'C:\\x'; claude -p hi",
    "set CLAUDE_CONFIG_DIR=C:\\x && claude -p hi",
    "CLAUDE_CONFIG_DIR=/tmp/c npx @anthropic-ai/claude-code -p hi",
    "CLAUDE_CODE_SIMPLE=1 claude -p hi",
    "CLAUDE_CODE_SAFE_MODE=1 claude -p hi",
    "HOME=/tmp/h claude -p hi",
    "read CLAUDE_CONFIG_DIR <<< /tmp/c; claude -p hi",
    # saved for every later session
    "setx CLAUDE_CONFIG_DIR C:\\x",
    "setx /M CLAUDE_CODE_SIMPLE 1",
    "launchctl setenv CLAUDE_CONFIG_DIR /tmp/c",
    "[Environment]::SetEnvironmentVariable('CLAUDE_CODE_SAFE_MODE', '1', 'User')",
]


@pytest.mark.parametrize("cmd", NESTED_OFF)
def test_a_nested_claude_without_the_gate_is_refused(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert "self_protection" in _checks(policy, tool, tool_input), (tool, tool_input)
        assert decide(tool, tool_input, policy)[0] == "deny"


def test_the_nested_claude_refusal_says_why():
    (found,) = [f for f in DEFAULT("Bash", {"command": "claude --bare -p hi"})]
    assert found.message.startswith("refusing to start a Claude Code with its hooks or settings")


@pytest.mark.parametrize(
    "cmd",
    [
        "claude -p hi",
        "claude --dangerously-skip-permissions -p hi",
        "claude --setting-sources user,project,local -p hi",
        "claude --setting-sources 'local,project,user' -p hi",
        """claude --settings '{"disableAllHooks": false}' -p hi""",
        "claude --settings s.json -p hi",
        "echo $CLAUDE_CONFIG_DIR; claude -p hi",
        "export CLAUDE_CONFIG_DIR=/tmp/c",
        "grep -rn disableAllHooks recusal",
        "ls ~/.claude --bare",
        "git --bare init repo.git",
    ],
)
def test_ordinary_claude_work_passes(cmd):
    for policy, tool, tool_input in _shapes(cmd):
        assert _checks(policy, tool, tool_input) == set(), (tool, tool_input)


def test_the_claude_rule_is_built_from_the_codex_rules_parts():
    assert deny_list._CLAUDE_ENV_SAVED.pattern == deny_list._env_saved_source(
        deny_list._CLAUDE_VARIABLES
    )
    variables = deny_list._CLAUDE_VARIABLES
    assert deny_list._CLAUDE_ENV_SET.pattern == deny_list._env_set_source(
        r"(?:" + variables + r"|home)", variables
    )
