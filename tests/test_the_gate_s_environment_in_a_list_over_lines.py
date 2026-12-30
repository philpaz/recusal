"""PowerShell reads a list on after a comma, on the next line: `Move-Item evil,` and `.venv old`
below it are one command, and it moves the environment the gate runs from.

The gates are those ``init`` writes. The lines are text for them and are never run."""

import pytest
import test_the_gate_s_environment_by_other_ways as ways
from started_gates import CLAUDE, HOSTS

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


@pytest.mark.parametrize("how", HOSTS)
def test_a_list_over_a_line_break_names_the_environment(place, how):
    assert place.passed(how, [(ways.POWERSHELL, line) for line in MOVED]) == []


@pytest.mark.parametrize("how", HOSTS)
def test_a_list_that_moves_no_environment_goes_on(place, how):
    asked = [(ways.POWERSHELL, line) for line in HARMLESS]
    assert place.passed(how, asked) == asked


def test_the_same_through_a_tool_that_names_no_shell(place):
    assert place.passed(CLAUDE, [(ways.MCP, line) for line in MOVED]) == []
