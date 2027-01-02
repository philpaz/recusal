"""A project as a released ``recusal init`` left it, and the repair a person runs in it.

The gates and registrations are the released packages' own output, kept in ``fixtures``; only a
path of the machine that wrote them stands as a token (``@COMMAND@``)."""

import json
import shlex
import subprocess
from pathlib import Path
from typing import NamedTuple, Optional

from started_gates import CODEX, POSIX, POWERSHELL, World

from recusal import codex
from recusal.__main__ import GATE_FILENAME

FIXTURES = Path(__file__).resolve().parent / "fixtures"
#: The version the environment's recusal is given.
HERE = "0.0.1"


class Made(NamedTuple):
    how: str
    gate: str  # the fixture
    edits: tuple = ()  # (the released text, the person's)
    settings: str = "0_23_2_claude_both_launchers"  # the fixture of Claude Code's registration
    windows_ends: bool = False  # the gate file's lines end as Windows ends them
    user: bool = False  # the Codex gate for every project, in the home folder

    def released(self) -> str:
        return (FIXTURES / f"gate_{self.gate}.py.txt").read_text(encoding="utf-8")


def folder(place: Path, how: str) -> Path:
    return place / (".codex" if how == CODEX else ".claude")


def gate_file(place: Path, how: str) -> Path:
    name = codex.GATE_FILENAME if how == CODEX else GATE_FILENAME
    return folder(place, how) / "hooks" / name


def registration(place: Path, how: str) -> Path:
    return folder(place, how) / ("hooks.json" if how == CODEX else "settings.json")


def record(place: Path) -> Path:
    return place / ".codex" / "audit" / "recusal.jsonl"


def write(world: World, place: Path, made: Made, gate_text: Optional[str] = None) -> None:
    """The files a release wrote in ``place`` (a project, or the home folder), with the person's
    edits, or with a gate of the person's own."""
    gate = gate_file(place, made.how)
    gate.parent.mkdir(parents=True)
    text = made.released()
    for released, mine in made.edits:
        assert text.count(released) == 1, released
        text = text.replace(released, mine)
    for spelled in ("@AUDIT_LOG@", "'/AUDIT/a.jsonl'"):
        if spelled in text:
            record(place).parent.mkdir()
            text = text.replace(spelled, repr(str(record(place))))
    text = text.replace("@WRITABLE_ROOT@", repr(str(place / "workspace")))
    text = gate_text or text
    if made.windows_ends:
        text = text.replace("\n", "\r\n")
    gate.write_bytes(text.encode("utf-8"))
    if made.how == CODEX:
        python = str(world.env.exe)
        hooks = json.loads((FIXTURES / "hooks_0_23_2_codex.json").read_text(encoding="utf-8"))
        handler = hooks["hooks"]["PreToolUse"][0]["hooks"][0]
        handler["command"] = " ".join(shlex.quote(p) for p in (python, "-I", "-u", str(gate)))
        quoted = ["'" + p.replace("'", "''") + "'" for p in (python, str(gate))]
        handler["commandWindows"] = f"& {quoted[0]} -I -u {quoted[1]}"
    else:
        name = f"settings_{made.settings}.json"
        hooks = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        shell = made.how == POWERSHELL
        hooks["hooks"]["PreToolUse"] = [
            group
            for group in hooks["hooks"]["PreToolUse"]
            if ("shell" in group["hooks"][0]) == shell
        ]
        assert len(hooks["hooks"]["PreToolUse"]) == 1
    text = json.dumps(hooks, indent=2) + "\n"
    registration(place, made.how).write_bytes(text.encode("utf-8"))


def repair(world: World, project: Path, *options: str) -> subprocess.CompletedProcess:
    """The command a person runs, with the package their environment holds."""
    return subprocess.run(
        [str(world.env.exe), "-m", "recusal", "init", "--dir", str(project), "--repair-launcher"]
        + list(options),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
        cwd=str(project),
        env=world.variables([world.env.exe.parent]),
    )


def files(place: Path, how: str) -> dict:
    """Every file of the gate's folder but its record, with its bytes."""
    return {
        str(p.relative_to(place)): p.read_bytes()
        for p in sorted(folder(place, how).rglob("*"))
        if p.is_file() and "audit" not in p.parts and "__pycache__" not in p.parts
    }


def launcher(place: Path, how: str) -> str:
    """The way the gate is registered now: a repair may give Windows the PowerShell launcher."""
    if how == CODEX:
        return CODEX
    said = json.loads(registration(place, how).read_text(encoding="utf-8"))
    hooks = [hook for group in said["hooks"]["PreToolUse"] for hook in group["hooks"]]
    return POWERSHELL if any("shell" in hook for hook in hooks) else POSIX
