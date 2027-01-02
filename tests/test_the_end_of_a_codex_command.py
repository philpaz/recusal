"""How the command line ends that ``recusal init --host codex`` registers.

Codex refuses a call on exit 2 with words on stderr. On any other end it goes by the handler's
failure policy, and a host that does not read that field lets the call through. So the line ends
with 2 and words where the interpreter is gone, cannot start, or finds no gate file, and still
with the gate's own answer where the gate runs. Each row in the shells of this system: a POSIX
one for ``command`` and, on Windows, PowerShell for ``commandWindows`` with the lines the host
puts behind it."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import installed_recusal
import pytest
from started_gates import PASSES, REFUSED, WINDOWS, World
from test_codex import PS_WRAP

from recusal import codex

SHELLS = ("sh", "powershell") if WINDOWS else ("sh",)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("ends"), base=False)
    world.put(world.env.site, "0.0.1")
    world.init(world.project("project"), world.env)
    return world


def _run(world, line, what):
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "turn_id": "t",
        "model": "m",
        "permission_mode": "default",
        "cwd": str(world.top / "project"),
        "tool_name": "Bash",
        "tool_input": what,
    }
    return subprocess.run(
        line,
        input=json.dumps(event).encode("utf-8"),
        capture_output=True,
        timeout=120,
        cwd=str(world.top / "project"),
        env=world.variables(),
    )


def _ask(world, shell, what=PASSES):
    """The exit and the words of the registered line, in ``shell``."""
    said = json.loads((world.top / "project" / ".codex" / "hooks.json").read_text("utf-8"))
    handler = said["hooks"]["PreToolUse"][0]["hooks"][0]
    if shell == "powershell":
        line = ["powershell", "-NoProfile", "-Command", handler["commandWindows"] + PS_WRAP]
    else:
        sh = installed_recusal.git_bash() if WINDOWS else "/bin/sh"
        if sh is None:
            pytest.skip("no POSIX shell for the line")
        line = [sh, "-c", handler["command"]]
    ran = _run(world, line, what)
    return ran.returncode, ran.stderr.decode("utf-8", "replace")


def _away(file):
    """Takes ``file`` away; gives what puts it back."""
    kept = file.with_name(file.name + ".kept")
    os.replace(str(file), str(kept))
    return lambda: os.replace(str(kept), str(file))


def _no_interpreter(world):
    return _away(world.env.exe)


def _no_gate_file(world):
    return _away(world.top / "project" / ".codex" / "hooks" / codex.GATE_FILENAME)


def _an_interpreter_that_ends_1(world):
    """In its place a program that ends with exit 1 and says nothing, whatever it is given."""
    back = _away(world.env.exe)
    if WINDOWS:
        system = Path(os.environ["SYSTEMROOT"]) / "System32"
        shutil.copyfile(str(system / "hostname.exe"), str(world.env.exe))
    else:
        world.env.exe.write_bytes(b"#!/bin/sh\nexit 1\n")
        world.env.exe.chmod(0o755)
    ran = _run(world, [str(world.env.exe), "-I", "-S", "-u", "gate"], PASSES)
    if (ran.returncode, ran.stderr) != (1, b""):
        back()
        pytest.fail(f"the set-up: {ran}")
    return back


BROKEN = {
    "interpreter gone": _no_interpreter,
    "interpreter ends 1": _an_interpreter_that_ends_1,
    "gate file gone": _no_gate_file,
}


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("broken", BROKEN)
def test_a_line_that_starts_no_gate_ends_with_2_and_words(world, shell, broken):
    back = BROKEN[broken](world)
    try:
        code, words = _ask(world, shell)
    finally:
        back()
    assert code == 2, (code, words)
    assert words.strip()


@pytest.mark.parametrize("shell", SHELLS)
def test_an_allowed_call_still_ends_with_0(world, shell):
    code, words = _ask(world, shell)
    assert code == 0, words


@pytest.mark.parametrize("shell", SHELLS)
def test_a_refused_call_still_ends_with_2_and_the_gate_s_own_reason(world, shell):
    gate = world.top / "project" / ".codex" / "hooks" / codex.GATE_FILENAME
    itself = _run(world, [str(world.env.exe), *codex.interpreter_flags(), str(gate)], REFUSED)
    reason = itself.stderr.decode("utf-8", "replace")
    assert itself.returncode == 2 and "recusal" in reason.lower(), reason
    code, words = _ask(world, shell, REFUSED)
    assert code == 2, (code, words)
    # a shell may break the line elsewhere, never leave a word out
    assert "".join(reason.split()) in "".join(words.split())
