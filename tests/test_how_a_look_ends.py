"""How the launcher's look ends, and what the launcher then does.

The launcher starts the gate file twice: a look with no event, and the run that judges. A gate of
the person's own does not know the look and may end it in any way. Whatever it does there, the
launcher ends with 0 only where the run that was given the event did."""

import json
import subprocess
import sys

import pytest
import started_gates
from started_gates import PASSES, POSIX, POWERSHELL, REFUSED, WINDOWS, World
from test_gate_start_kept import (  # noqa: F401 - the fixture is used by the tests on the files
    HOSTS,
    Project,
    no_interpreter_is_asked,
)

from recusal import codex
from recusal._gate_start import CLAUDE, CODEX

LAUNCHERS = (POSIX, POWERSHELL) if WINDOWS else (POSIX,)
ALLOWS = json.dumps(
    {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
)
#: What the gate does where it is given no event.
LOOKS = {
    "ends 0": "sys.exit(0)",
    "ends 1": "sys.exit(1)",
    "ends 2": "sys.exit(2)",
    "ends 3": "sys.exit(3)",
    "is killed": "os._exit(0xC0000005 if os.name == 'nt' else 139)",
    "raises": "raise RuntimeError('no event')",
    "allows by JSON and ends 0": f"print({ALLOWS!r}); sys.exit(0)",
    "allows by JSON and ends 1": f"print({ALLOWS!r}); sys.exit(1)",
    "closes its output and ends 0": "sys.stdout.close(); sys.stderr.close(); os._exit(0)",
}
#: Where the run that judges comes after it.
GOES_ON = {name for name in LOOKS if name.endswith("ends 0")}
GATE = """\
import os
import sys

event = sys.stdin.read()
with open(SEEN, "a") as fh:
    fh.write("an event\\n" if event.strip() else "none\\n")
if not event.strip():
    LOOK
if "rm -rf" in event:
    sys.stderr.write("refused by my own gate")
    sys.exit(2)
"""


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("looks"), base=False)
    world.put(world.env.site, "0.0.1")
    world.init(world.project("project"))
    return world


def _judged(world, how, look, what, path=None):
    """The launcher's answer, and what each start of the gate was given."""
    seen = world.top / "seen"
    if seen.exists():
        seen.unlink()
    gate = world.top / "project" / ".claude" / "hooks" / "recusal_gate.py"
    text = GATE.replace("SEEN", repr(str(seen))).replace("LOOK", look)
    gate.write_text(text, encoding="utf-8")
    answer = world.ask(how, world.top / "project", what, path=path)
    return answer, seen.read_text(encoding="utf-8").split("\n")[:-1]


@pytest.mark.parametrize("look", LOOKS)
@pytest.mark.parametrize("how", LAUNCHERS)
def test_a_launcher_ends_0_only_where_the_run_with_the_event_did(world, how, look):
    name = f"{how[8:12]} {list(LOOKS).index(look)}"
    shims = world.shims(name, how, python3=world.env.exe)
    refused, given = _judged(world, how, LOOKS[look], REFUSED, [shims])
    assert refused.kind == "refused", (refused, given)
    assert ("refused by my own gate" in refused.words) == (look in GOES_ON), refused.words
    passes, given = _judged(world, how, LOOKS[look], PASSES, [shims])
    # `pass` is an end of 0 with nothing on stdout: what a look says is not passed on
    if look in GOES_ON:
        assert (passes.kind, given) == ("pass", ["none", "an event"]), (passes, given)
    else:
        assert passes.kind == "refused" and set(given) == {"none"}, (passes, given)


#: Starts a program in a console of its own that has the code page given.
_IN_A_CONSOLE = """
import ctypes, subprocess, sys
page, console = int(sys.argv[1]), ctypes.windll.kernel32
if not (console.SetConsoleCP(page) and console.SetConsoleOutputCP(page)):
    sys.exit("the console did not take the code page")
sys.exit(subprocess.run(sys.argv[2:]).returncode)
"""


@pytest.mark.skipif(not WINDOWS, reason="a console's code page is Windows'")
@pytest.mark.parametrize("shimmed", [False, True], ids=["python itself", "a script before it"])
@pytest.mark.parametrize("page", [437, 1252, 65001])
def test_the_look_is_given_nothing_whatever_the_console_s_code_page(
    world, monkeypatch, page, shimmed
):
    """65001 is UTF-8, as Windows' own setting for it and hosted runners have it. Windows
    PowerShell begins what it pipes to a program with a byte order mark there."""
    run = started_gates._run

    def in_a_console(argv, **kwargs):
        if str(argv[0]) != "powershell":
            return run(argv, **kwargs)
        flags = subprocess.CREATE_NO_WINDOW
        return run(
            [sys.executable, "-c", _IN_A_CONSOLE, page, *argv], creationflags=flags, **kwargs
        )

    path = None
    if shimmed:
        path = [world.shims(f"page {page}", POWERSHELL, python3=world.env.exe)]
    monkeypatch.setattr(started_gates, "_run", in_a_console)
    for look, wanted in (("ends 0", ["none", "an event"]), ("ends 1", ["none"])):
        for what, kind in ((PASSES, "pass"), (REFUSED, "refused")):
            answer, given = _judged(world, POWERSHELL, LOOKS[look], what, path)
            # one start for each name the launcher asks that is there
            assert list(dict.fromkeys(given)) == wanted, (page, look, given)
            assert answer.kind == (kind if look == "ends 0" else "refused"), (page, look, answer)


@pytest.mark.parametrize("how", LAUNCHERS)
def test_an_interpreter_that_is_gone_after_the_look_judges_nothing(world, how):
    """The look ended 0, and the program for the run is no longer there."""
    exe = world.env.exe
    folder = world.top / f"gone {how[8:12]}"
    folder.mkdir()
    if how == POWERSHELL:
        quoted = str(exe).replace("'", "''")
        text = f"$input | & '{quoted}' @args\nRemove-Item -LiteralPath $PSCommandPath\nexit 0\n"
        (folder / "python3.ps1").write_text(text, encoding="utf-8")
    else:
        shim = folder / "python3"
        shim.write_bytes(f'#!/bin/sh\n"{exe.as_posix()}" "$@"\nrm -- "$0"\nexit 0\n'.encode())
        shim.chmod(0o755)
    answer, given = _judged(world, how, LOOKS["ends 0"], PASSES, [folder])
    assert (answer.kind, given) == ("refused", ["none"]), (answer, given)


@pytest.mark.parametrize("how", LAUNCHERS)
def test_the_recusal_in_its_place_judges_whatever_was_loaded_before(world, how):
    """Under a command that reads the site module, a path file can load another `recusal` first.
    The start loads the one its look finds all the same."""
    project = world.project(f"by its place {how[8:12]}")
    world.init(project)
    command = world.registered(how, project).replace(" -I -S -u ", " -u ")
    assert " -S" not in command
    early = world.env.site / "early.pth"
    early.write_text("import sys, types; sys.modules['recusal'] = types.ModuleType('recusal')\n")
    try:
        for what, kind in ((PASSES, "pass"), (REFUSED, "deny")):
            event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": what}
            env = world.variables([world.env.exe.parent], CLAUDE_PROJECT_DIR=project.as_posix())
            answer = world.start(how, command, json.dumps(event), env, project)
            assert (answer.kind, answer.loaded) == (kind, {"0.0.1"}), answer
    finally:
        early.unlink()


# --- what is said of a gate file ---------------------------------------------------------------------


@pytest.fixture(params=HOSTS)
def project(request, tmp_path):
    project = Project(tmp_path, request.param)
    project.init()
    return project


def test_doctor_says_that_every_call_is_refused_only_where_it_is(project):
    """A gate of one's own on the standard library judges calls beside the new command."""
    project.gate.write_text("import sys\nsys.exit(2)\n", encoding="utf-8")
    _, message = project.start()
    assert "every call is refused" not in message and "needs any package" in message
    assert ("without the event" in message) == (project.host == CLAUDE)


def test_a_start_without_its_marked_lines_is_named_as_that(project):
    lines = project.gate.read_text(encoding="utf-8").split("\n")
    kept = [line for line in lines if not line.startswith("# --- ")]
    assert len(lines) - len(kept) == 2, "the set-up"
    project.gate.write_text("\n".join(kept), encoding="utf-8")
    code, said = project.repair()
    severity, message = project.start()
    assert code == 1 and severity == "ERROR"
    for words in (said, message):
        assert "marked lines" in words and "del _recusal_start" in words, words
        assert "importlib" not in words
    # what they say to do ends it
    first = next(i for i, line in enumerate(kept) if line.startswith(("_RECUSAL", "# The int")))
    last = kept.index("del _recusal_start")
    text = "\n".join(kept[:first] + kept[last + 1 :])
    project.gate.write_text(text, encoding="utf-8")
    code, said = project.repair()
    assert code == 0, said
    assert project.start() is None


def test_a_repair_says_that_text_between_the_marked_lines_is_replaced(project):
    project.edit_gate("import importlib.util\n", "import importlib.util\n    # my note\n")
    _, message = project.start()
    assert "between the two marked lines is replaced" in message
    code, said = project.repair()
    assert code == 0 and "between its two marked lines is replaced" in said, said


@pytest.mark.parametrize("text", ["", "# nothing\n"])
def test_doctor_finds_a_codex_gate_that_holds_no_code(tmp_path, text):
    project = Project(tmp_path, CODEX)
    project.init()
    project.gate.write_text(text, encoding="utf-8")
    found = [f for f in codex.doctor_findings(str(tmp_path)) if f.check == "codex_gate_decides"]
    assert [(f.passed, f.severity.value) for f in found] == [(False, "CRITICAL")]


def test_a_codex_gate_file_that_is_missing_is_named_with_the_way_to_a_new_one(tmp_path):
    project = Project(tmp_path, CODEX)
    project.init()
    project.gate.unlink()
    code, said = project.repair()
    found = [f.message for f in codex.doctor_findings(str(tmp_path)) if f.check == "codex_gate"]
    assert code == 1
    for words in (said, found[0]):
        assert str(project.gate) in words and "run `recusal init --host codex`" in words, words
