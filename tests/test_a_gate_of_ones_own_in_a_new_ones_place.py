"""A gate file of the person's own where ``recusal init`` had written one: the registered
launcher asks the gate file itself for recusal, and this one knows nothing of that question. A
call it refuses is refused, and ``init --repair-launcher`` and ``doctor`` name the way out."""

import json
import subprocess
import sys

import pytest
from started_gates import ALL, CODEX, PASSES, REFUSED, World
from test_gate_start_kept import (  # noqa: F401 - the fixture is used by the tests on the files
    HOSTS,
    Project,
    no_interpreter_is_asked,
)

#: Gates as people write them, on the standard library alone: an event they cannot read is
#: nothing to them. They differ in how they refuse.
OWN = """\
import json
import sys

try:
    event = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
if "rm -rf" in str(event):
"""
REFUSES = {
    "by its exit": '    sys.stderr.write("refused by my own gate")\n    sys.exit(2)\n',
    "by JSON": (
        '    said = {"hookEventName": "PreToolUse", "permissionDecision": "deny",\n'
        '            "permissionDecisionReason": "refused by my own gate"}\n'
        '    print(json.dumps({"hookSpecificOutput": said}))\n'
    ),
}
#: Which commands the launcher finds; all are one interpreter, as in an environment.
FOUND = {"one": ["python3"], "two": ["python3", "python"]}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("own"), base=False)
    world.put(world.env.site, "0.0.1")
    world.init(world.project("project"))
    return world


@pytest.mark.parametrize("commands", FOUND)
@pytest.mark.parametrize("refuses", REFUSES)
@pytest.mark.parametrize("how", [how for how in ALL if how != CODEX])
def test_a_call_that_a_gate_of_ones_own_refuses_is_not_let_through(world, how, refuses, commands):
    """An event is there to be read once. A look that hands it to the gate file leaves nothing
    for the start that judges."""
    project = world.top / "project"
    gate = project / ".claude" / "hooks" / "recusal_gate.py"
    gate.write_text(OWN + REFUSES[refuses], encoding="utf-8")
    for what, wanted in ((PASSES, False), (REFUSED, True)):
        event = json.dumps({"tool_name": "Bash", "tool_input": what})
        ran = subprocess.run(
            [sys.executable, str(gate)], input=event, capture_output=True, text=True
        )
        assert ("refused by my own gate" in ran.stdout + ran.stderr) == wanted, "the set-up"
    name = "-".join([how[8:12], refuses.split()[-1], commands])
    shims = world.shims(name, how, **{command: world.env.exe for command in FOUND[commands]})
    answer = world.ask(how, project, REFUSED, path=[shims])
    assert answer.kind in ("refused", "deny"), (answer.kind, world.started())


@pytest.mark.parametrize("host", HOSTS)
def test_the_words_for_a_gate_of_ones_own_lead_out(tmp_path, host):
    """Both say to move it aside, to write a new one and to repair; doing so ends it, and the
    person's file is as it was."""
    project = Project(tmp_path, host)
    project.init()
    mine = OWN + REFUSES["by its exit"]
    project.gate.write_text(mine, encoding="utf-8")
    registered = project.registration.read_bytes()
    code, said = project.repair()
    now = project.start()
    assert code != 0 and now is not None, (code, said, now)
    for words in (said, now[1]):
        assert "move it aside" in words and "put your policy into the new file" in words, words
    assert project.registration.read_bytes() == registered
    assert project.gate.read_text(encoding="utf-8") == mine
    aside = project.gate.with_name("my_gate.py")
    project.gate.rename(aside)
    project.init()
    code, said = project.repair()
    assert code == 0, said
    assert project.start() is None, project.start()
    assert aside.read_text(encoding="utf-8") == mine
