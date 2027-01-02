"""PowerShell reads a list on after a comma, on the next line: `Move-Item evil,` and `.venv old`
below it are one command, and it moves the environment the gate runs from.

The gates are those ``init`` writes. The lines are text for them and are never run."""

import pytest
import test_the_gate_s_environment_by_other_ways as ways
from started_gates import CLAUDE, CODEX, HOSTS, WINDOWS

place = ways.place

MOVED = [
    "Move-Item evil,\n.venv old",
    "Move-Item evil,\r\n  .venv old",
    "Move-Item evil, # and\n.venv old",
    "Move-Item -Path evil,\n.venv -Destination old",
    "Remove-Item evil,\n.venv -Recurse -Force",
    "Remove-Item notes,\nevil,\n.venv -Recurse",
    "Copy-Item evil,\nnotes .venv -Recurse",
    "Set-Location ../other\nMove-Item notes,\n.venv old",  # the first may fail
]
HARMLESS = [
    "Move-Item evil,\nnotes old",
    "Remove-Item evil,\nnotes",
    "Copy-Item notes,\n.venv old -Recurse",
    "Copy-Item evil old -Recurse -Exclude notes,\n.venv",
    "Get-ChildItem evil,\n.venv",
    "Set-Location ../other && Move-Item notes,\n.venv old",
    "Write-Output 'evil,\n.venv old'",
]


#: Codex names no shell with a line: it reaches its gate as ``Bash``, which is PowerShell on
#: Windows and bash elsewhere. For bash the line below is a command of its own.
SHELLS = [CLAUDE, CODEX] if WINDOWS else [CLAUDE]


@pytest.mark.parametrize("how", SHELLS)
def test_a_list_over_a_line_break_names_the_environment(place, how):
    assert place.passed(how, [(ways.POWERSHELL, line) for line in MOVED]) == []


@pytest.mark.skipif(WINDOWS, reason="there Codex runs its lines in PowerShell")
def test_for_bash_the_line_below_is_a_command_of_its_own(place):
    """So a line that would move the environment there is refused, and one that PowerShell alone
    would read on is not one of bash's."""
    below = [f"echo evil,\n{x}" for x in ("mv .venv old", "Move-Item .venv old")]
    assert place.passed(CODEX, [(ways.BASH, line) for line in below]) == []
    alone = [(ways.BASH, "Move-Item evil,\n.venv old")]
    assert place.passed(CODEX, alone) == alone


@pytest.mark.parametrize("how", HOSTS)
def test_a_list_that_moves_no_environment_goes_on(place, how):
    asked = [(ways.POWERSHELL, line) for line in HARMLESS]
    assert place.passed(how, asked) == asked


@pytest.mark.parametrize("how", HOSTS)
def test_the_same_through_a_tool_that_names_no_shell(place, how):
    assert place.passed(how, [(ways.MCP, line) for line in MOVED]) == []
