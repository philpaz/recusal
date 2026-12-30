"""Two rules read the same words of a command, and neither takes the other's answer away.

The rule for the environment a gate runs from and the rule for a control folder both read what
PowerShell's `-Exclude` leaves out. A `git clean` that would take a control folder is refused for
the folder and for the clean, each by itself.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import pytest

from recusal import _credentials, _environment, deny_list

POWERSHELL, MCP, BASH = "PowerShell", "mcp__shell__run", "Bash"


@pytest.fixture
def refused(tmp_path, monkeypatch):
    """The checks a line is refused for, where the gate runs from `.venv` of the project."""
    project = tmp_path / "proj"
    (project / ".git").mkdir(parents=True)
    (project / ".venv").mkdir()
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.setattr(_environment, "gate_environments", lambda: [str(project / ".venv")])
    monkeypatch.chdir(project)
    policy = deny_list.deny_list_policy()

    def asked(line, tool):
        return {f.check: f.context for f in policy(tool, {"command": line}) if not f.passed}

    return asked


@pytest.mark.parametrize("tool", [POWERSHELL, MCP])
@pytest.mark.parametrize(
    "line",
    [
        "Copy-Item src D:/x -Recurse -Exclude .venv",
        "Copy-Item src D:/x -Recurse -Exclude .venv, node_modules",
        "Copy-Item src D:/x -Recurse -Exclude node_modules, .venv",
        "Copy-Item -Path src -Destination D:/x -Recurse -Exclude .venv",
        "Move-Item src D:/x -Exclude .venv",
    ],
)
def test_the_environment_left_out_of_a_copy_or_a_move_passes(refused, line, tool):
    assert refused(line, tool) == {}


@pytest.mark.parametrize("tool", [POWERSHELL, MCP])
@pytest.mark.parametrize(
    "line",
    [
        "Copy-Item evil .venv -Recurse -Exclude notes",
        "Copy-Item -Exclude notes, more evil .venv -Recurse",
        "Move-Item .venv old -Exclude notes",
        "Move-Item -Exclude notes -Path .venv -Destination old",
    ],
)
def test_the_environment_beside_what_is_left_out_is_refused(refused, line, tool):
    assert "self_protection" in refused(line, tool)


@pytest.mark.parametrize("tool", [POWERSHELL, MCP, BASH])
def test_a_clean_that_takes_a_control_folder_is_refused_by_each_rule_alone(
    refused, tool, monkeypatch
):
    line = "git -c clean.requireForce=false clean -d -X -e .claude"
    assert "destructive_command" in refused(line, tool)
    with monkeypatch.context() as alone:
        alone.setattr(deny_list, "_worded_findings", lambda command: [])
        assert refused(line, tool)["destructive_command"]["operations"] == ["git clean"]
    with monkeypatch.context() as alone:
        alone.setattr(deny_list, "_git_clean_unforced", lambda raw: set())
        operations = refused(line, tool)["destructive_command"]["operations"]
        assert "control-directory move/remove" in operations
