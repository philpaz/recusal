"""A line past what the gate reads costs little to judge, and so does an ordinary long line.

Each line is judged in a process of its own for the group, which measures the seconds one
judging takes and the most memory a second one holds. The bounds are far above what a line needs
today. They are there for a reader that follows a line further than before, whose work can
double with each name it follows.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_deny_list_reading_limits import BASH, LIMITS, MCP, ORDINARY, POWERSHELL

from recusal import _credentials

SECONDS, MEGABYTES = 10, 64

#: the longest line the gate judges
LONGEST = 4096


def to_the_end(start, word, end=""):
    """A line of the longest length: the word again and again, and the last filled with `x`."""
    room = LONGEST - len(start) - len(end)
    return start + (word * (room // len(word))).ljust(room, "x") + end


GROUPS = {
    **{
        f"past the limit of {limit}": [make(n) for n in counts[2:]]
        for limit, (make, _short, *counts) in LIMITS.items()
    },
    "a value of the name ten times": ["a=.npmrc; a=" + "$a" * 10 + "; cat $a"],
    **{f"ordinary lines near {kind}": lines for kind, lines in ORDINARY.items()},
    "ordinary lines of the longest length": [
        to_the_end("ls ", "src/app/main.py "),
        to_the_end('git commit -m "', "the notes of the release, ", '"'),
        to_the_end("PATH=$PATH:/opt/a; PATH=$PATH:/opt/b; echo ", "$PATH and more "),
        to_the_end("python -c \"print('", "all of it is done. ", "')\""),
        to_the_end("Remove-Item ", "build/part.txt,", "z"),
    ],
}

#: judges each line of its input: the seconds it took, and the most memory, in MB, that judging
#: it once more held at one time
MEASURE = """
import json, sys, time, tracemalloc
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import deny_list_policy
policy = deny_list_policy()
policy("Bash", {"command": "ls"})
for tool, line in json.load(sys.stdin):
    began = time.perf_counter()
    policy(tool, {"command": line})
    took = time.perf_counter() - began
    tracemalloc.start()
    policy(tool, {"command": line})
    print(json.dumps([took, tracemalloc.get_traced_memory()[1] / 2**20]), flush=True)
    tracemalloc.stop()
"""


def over_the_bounds(lines, tmp_path):
    """The lines that take longer to judge, or hold more, than is stated."""
    work = tmp_path / "home" / "proj"
    work.mkdir(parents=True)
    moved = {name for name, _read_as in _credentials.MOVED}
    env = {name: value for name, value in os.environ.items() if name not in moved}
    env.update(HOME=str(work.parent), USERPROFILE=str(work.parent), PYTHONIOENCODING="utf-8")
    assert max(map(len, lines)) <= LONGEST
    asked = [(tool, line) for line in lines for tool in (BASH, POWERSHELL, MCP)]
    done = subprocess.run(
        [sys.executable, "-c", MEASURE, str(Path(__file__).resolve().parents[1])],
        input=json.dumps(asked),
        capture_output=True,
        encoding="utf-8",
        cwd=str(work),
        env=env,
        timeout=300,
    )
    assert done.returncode == 0, done.stderr
    measured = [json.loads(row) for row in done.stdout.splitlines()]
    assert len(measured) == len(asked)
    return [
        (tool, line[:60], len(line), round(took, 2), round(held, 1))
        for (tool, line), (took, held) in zip(asked, measured)
        if took > SECONDS or held > MEGABYTES
    ]


@pytest.mark.parametrize("group", GROUPS)
def test_a_line_is_judged_within_a_stated_time_and_memory(group, tmp_path):
    assert not over_the_bounds(GROUPS[group], tmp_path)
