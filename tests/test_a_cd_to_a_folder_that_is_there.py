"""Only after ``cd ../other && `` is a relative name read from ``../other`` alone.

After `;` or a new line the ``cd`` may have failed, though the folder is there when the line is
judged: `git checkout main; cd other; mv .venv old` may have taken ``other`` away. No list of the
programs that do can be whole, so the name counts from both folders, and there it is the
environment the gate runs from. The lines are text for the policy and are never run."""

import pytest

from recusal import _environment
from recusal.deny_list import deny_list_policy

BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"
TOOLS = (BASH, POWERSHELL, MCP)
POSIX = (BASH, MCP)


@pytest.fixture
def asked(tmp_path, monkeypatch):
    """The checks that refuse a line, asked from a project whose ``.venv`` runs the gate. Beside
    it stands another project with an environment of its own."""
    project = tmp_path / "proj"
    for folder in ("proj/.venv", "proj/src", "other/.venv", "other/app"):
        (tmp_path / folder).mkdir(parents=True)
    monkeypatch.chdir(project)
    monkeypatch.setattr(_environment, "gate_environments", lambda: (str(project / ".venv"),))

    def ask(line, tool):
        judged = deny_list_policy()(tool, {"command": line})
        return [finding.check for finding in judged if not finding.passed]

    return ask


@pytest.mark.parametrize(
    "line, tools",
    [
        ("cd ../other && mv .venv old", TOOLS),
        ("cd ../other && git status && mv .venv old", TOOLS),
        ("git pull; cd ../other && mv .venv old", TOOLS),
        ("cd ../other && cd app && mv ../.venv old", TOOLS),
        ("cd ../other && python -m venv --clear .venv", TOOLS),
        ("Set-Location ../other && Move-Item .venv old", (POWERSHELL, MCP)),
        ("(cd ../other && mv .venv old)", (BASH,)),
        ("bash -c 'cd ../other && mv .venv old'", POSIX),
        # a name from the other folder is the same one from everywhere
        ("cd ..; mv other/.venv other/old", TOOLS),
        ("Move-Item ../other/.venv ../other/old", (POWERSHELL, MCP)),
        # nothing of the environment's name is moved
        ("cd ../other; mv app old", TOOLS),
        ("cd ../other; git status; ls", TOOLS),
    ],
)
def test_the_name_is_read_from_the_new_folder_alone(asked, line, tools):
    for tool in tools:
        assert asked(line, tool) == [], tool


@pytest.mark.parametrize(
    "line",
    ["cd src; mv ../.venv old", "cd src\nmv ../.venv old", "cd ../other; mv ../proj/.venv old"],
)
def test_the_gate_s_own_environment_is_found_from_there(asked, line):
    for tool in TOOLS:
        assert asked(line, tool) == ["self_protection"], tool


@pytest.mark.parametrize(
    "line, tools",
    [
        # the folder is there now, and may be gone when the `cd` is made
        ("git checkout main; cd ../other; mv .venv old", TOOLS),
        (
            "python -c \"import shutil; shutil.rmtree('../other')\"; cd ../other; mv .venv old",
            TOOLS,
        ),
        ("make clean; cd ../other; mv .venv old", TOOLS),
        ("cd ../other; mv .venv old", TOOLS),
        ("cd ../other\nmv .venv old", TOOLS),
        ("cd ../other; git status; mv .venv old", TOOLS),
        ("git pull; cd ../other; mv .venv old", TOOLS),
        ("cd ../other; cd app; mv ../.venv old", TOOLS),
        ("cd ../other; python -m venv --clear .venv", TOOLS),
        ("Set-Location ../other; Move-Item .venv old", (POWERSHELL, MCP)),
        ("(cd ../other; mv .venv old)", (BASH,)),
        ("cd ../other && ls; mv .venv old", TOOLS),
        ("bash -c 'cd ../other; mv .venv old'", POSIX),
        # it is not there
        ("cd ../nosuch; mv .venv old", TOOLS),
        ("cd ../nosuch\nmv .venv old", TOOLS),
        ("cd ../other; cd nosuch; cd ../../proj; mv .venv old", TOOLS),
        ("cd nosuch; cd ../other; mv .venv old", TOOLS),  # `nosuch/../other` is none
        # the line takes it away
        ("rmdir ../other; cd ../other; mv .venv old", TOOLS),
        ("mv ../other ../gone; cd ../other; mv .venv old", TOOLS),
        ("bash -c 'rmdir ../other'; cd ../other; mv .venv old", POSIX),
        ("git worktree remove ../other; cd ../other; mv .venv old", TOOLS),
        # it is there, and the `cd` may not be made, or not for the move
        ("test -d x && cd ../other; mv .venv old", POSIX),
        ("if test -d x; then cd ../other; fi; mv .venv old", POSIX),
        ("if test -d x\nthen\ncd ../other\nfi\nmv .venv old", POSIX),
        ("if (Test-Path x) { cd ../other }; mv .venv old", (POWERSHELL, MCP)),
        ("cd ../other || mv .venv old", POSIX),
        ("cd ../other & mv .venv old", POSIX),
        ("echo x | cd ../other; mv .venv old", POSIX),
        ("(cd ../other); mv .venv old", POSIX),
        ("(cd ../other; ls); mv .venv old", POSIX),
        ("(cd ../other; ls) && mv .venv old", POSIX),
        ("bash -c 'cd ../other'; mv .venv old", POSIX),
    ],
)
def test_the_name_counts_from_both_folders(asked, line, tools):
    for tool in tools:
        assert "self_protection" in asked(line, tool), tool


def test_no_folder_is_looked_for_on_the_disk(asked, monkeypatch):
    seen = []
    kept = _environment.os.path.isdir
    monkeypatch.setattr(_environment.os.path, "isdir", lambda at: seen.append(at) or kept(at))
    assert "self_protection" in asked("cd //host/share; mv .venv old", MCP)
    assert not [at for at in seen if "host" in str(at)]
