"""Codex names its shell tool ``Bash`` whatever shell it runs. On Windows that is PowerShell,
unless the model named another for one command, and the event does not say which: a line there
is read for either shell. Off Windows it is bash's. Every answer here is the hook's, to an event
as Codex sends it, except where a plain call of the policy is what is asked."""

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from recusal import _credentials, codex, deny_list
from recusal.claude_code import run_pretooluse_hook
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parent.parent
#: a copy or a move of the home folder in PowerShell, whose `-Lit` is `-LiteralPath` cut short.
#: To bash the cluster ends in `-t`: the home folder is where `D:/o` goes
MOVES_HOME = [
    "mv -Lit ~ D:/o",
    "cp -Lit ~ D:/o",
    "cp -r -Lit ~ D:/o",
    "mv -Lit $HOME D:/o",
    "cp -Rec -Lit ~ D:/o",
    "mv -What ~ D:/o",
]
FORMATS = [
    "cat ('{0}/notes' -f $HOME)",
    r"gc ('{0}\.ssh\{1}' -f $HOME,'authorized_keys')",
]
#: refused by the shipped readers together only where the line may be PowerShell's
RESOLVED = "mv -Lit (Resolve-Path ~) D:/o"


def _event(folder, command, tool_name="Bash"):
    return {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(folder),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": {"command": command},
        "tool_use_id": "u",
    }


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    (folder / ".codex").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setenv("CODEX_HOME", str(folder / ".codex"))
    return folder


@pytest.fixture
def work(tmp_path, home):
    folder = tmp_path / "work"
    folder.mkdir()
    return folder


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(codex, "_WINDOWS", True, raising=False)


@pytest.fixture
def elsewhere(monkeypatch):
    monkeypatch.setattr(codex, "_WINDOWS", False, raising=False)


@pytest.fixture
def alone(monkeypatch):
    """The gate's own reader alone: the kept one refuses some of these for it."""
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))


def _hook(folder, command, policy=None, tool_name="Bash"):
    """What the hook answers Codex, and the checks or stores its policy named."""
    named = []
    judge = policy or deny_list_policy(patch_tool=True)

    def kept(tool, tool_input):
        findings = judge(tool, tool_input)
        named.extend(f.context.get("store") or f.check for f in findings if not f.passed)
        return findings

    out, err = io.StringIO(), io.StringIO()
    event = io.StringIO(json.dumps(_event(folder, command, tool_name)))
    code = codex.run_codex_hook(kept, stdin=event, stdout=out, stderr=err)
    return code, named


def _plain(command):
    findings = deny_list_policy()("Bash", {"command": command})
    return [f.context.get("store") or f.check for f in findings if not f.passed]


# --- which shell a line is read for -----------------------------------------------------


@pytest.mark.parametrize("line", MOVES_HOME)
def test_on_windows_the_home_folder_powershell_moves_is_refused(work, windows, alone, line):
    assert _hook(work, line) == (2, ["home"])


@pytest.mark.parametrize("line", MOVES_HOME)
def test_elsewhere_the_line_is_bashs(work, elsewhere, alone, line):
    assert _hook(work, line) == (0, [])


def test_the_shipped_readers_refuse_it_too(work, windows):
    assert _hook(work, RESOLVED) == (2, ["home"])


def test_a_cluster_is_read_for_either_shell_on_windows(work, windows, alone):
    # the model may name bash for one command, and the event does not say so
    assert _hook(work, "cp -rt D:/o ~") == (2, ["home"])
    assert _hook(work, "cp -rt ~ D:/o") == (2, ["home"])


def test_a_cluster_is_read_as_bash_reads_it_elsewhere(work, elsewhere, alone):
    assert _hook(work, "cp -rt D:/o ~") == (2, ["home"])
    assert _hook(work, "cp -rt ~ D:/o") == (0, [])


@pytest.mark.parametrize("line", FORMATS)
@pytest.mark.parametrize("own", [False, True], ids=["shipped readers", "the gate's own alone"])
def test_a_format_of_powershells_passes_on_windows(work, windows, monkeypatch, line, own):
    if own:
        monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))
    assert _hook(work, line) == (0, [])


def test_the_system_decides():
    assert codex._WINDOWS is (os.name == "nt")


# --- a patch ------------------------------------------------------------------------------


def test_a_patch_is_judged_by_its_files_on_either_system(work, monkeypatch):
    def patch(path):
        lines = ["*** Begin Patch", f"*** Update File: {path}", "@@"]
        # its text holds lines no shell runs
        return "\n".join([*lines, "-mv -Lit ~ D:/o", "+cp -rt D:/o ~", "*** End Patch"])

    for on_windows in (True, False):
        monkeypatch.setattr(codex, "_WINDOWS", on_windows, raising=False)
        assert _hook(work, patch("src/a.py"), tool_name="apply_patch") == (0, [])
        assert _hook(work, patch("~/.ssh/id_rsa"), tool_name="apply_patch") == (2, ["ssh"])


# --- one call's answer is not another's ------------------------------------------------------


def _raises(tool_name, tool_input):
    raise RuntimeError("no")


def _leaves(tool_name, tool_input):
    sys.exit(0)


@pytest.mark.parametrize(
    "policy, line, code",
    [(None, "ls", 0), (None, MOVES_HOME[0], 2), (_raises, "ls", 2), (_leaves, "ls", 2)],
    ids=["a pass", "a refusal", "a policy that raises", "a policy that exits"],
)
def test_the_shell_is_put_back_after(work, windows, alone, policy, line, code):
    assert _plain(MOVES_HOME[0]) == []
    assert _hook(work, line, policy)[0] == code
    # a policy called outside the hook reads `Bash` as bash, before a Codex event and after
    assert _plain(MOVES_HOME[0]) == []
    assert _plain("cp -rt D:/o ~") == ["home"]
    assert _hook(work, MOVES_HOME[0]) == (2, ["home"])


def test_claude_codes_hook_in_the_same_process_is_not_touched(work, windows, alone):
    def claude(command, tool_name="Bash"):
        event = io.StringIO(json.dumps(_event(work, command, tool_name)))
        return run_pretooluse_hook(deny_list_policy(), stdin=event, stdout=io.StringIO())

    for _ in range(2):
        assert claude(MOVES_HOME[0]) is None
        assert claude(MOVES_HOME[0], "PowerShell") is not None
        assert _hook(work, MOVES_HOME[0]) == (2, ["home"])


def test_the_watchdogs_thread_judges_nothing(work, windows, alone, monkeypatch):
    """``_Watchdog`` runs :meth:`_fire` in a ``threading.Timer`` of its own. The policy is asked
    in the hook's thread alone, so the shell it is told is that thread's."""
    fired, asked = threading.Event(), []
    judge = deny_list_policy(patch_tool=True)

    def fire(self):
        asked.append(("watchdog", threading.current_thread()))
        fired.set()

    def policy(tool_name, tool_input):
        assert fired.wait(30)
        asked.append(("policy", threading.current_thread()))
        return judge(tool_name, tool_input)

    monkeypatch.setattr(codex, "_GATE_SECONDS", 0.01)
    monkeypatch.setattr(codex._Watchdog, "_fire", fire)
    # the watchdog runs only where the hook reads the process's own stdin
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(_event(work, MOVES_HOME[0]))))
    out, err = io.StringIO(), io.StringIO()
    assert codex.run_codex_hook(policy, stdout=out, stderr=err) == 2
    (first, timer), (second, judging) = asked
    assert (first, second) == ("watchdog", "policy")
    assert isinstance(timer, threading.Timer)
    assert judging is threading.current_thread()
    assert _plain(MOVES_HOME[0]) == []


# --- the gate as Codex starts it --------------------------------------------------------------


def test_the_started_gate_reads_the_line_for_its_system(tmp_path, home, work):
    """The gate ``recusal init --host codex`` writes, in a process of its own."""
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(tmp_path / "v")], check=True)
    site = next((tmp_path / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    windows = os.name == "nt"
    python = tmp_path / "v" / ("Scripts/python.exe" if windows else "bin/python")
    assert codex.init(str(work), python=str(python), stdout=io.StringIO()) == 0
    hooks = json.loads((work / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    handler = hooks["hooks"]["PreToolUse"][0]["hooks"][0]
    if windows:
        ends = "\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 0"
        start = ["powershell", "-NoProfile", "-Command", handler["commandWindows"] + ends]
    else:
        start = ["/bin/sh", "-c", handler["command"]]

    def ask(command):
        event = json.dumps(_event(work, command)).encode()
        ran = subprocess.run(start, input=event, capture_output=True, cwd=work)
        return ran.returncode, ran.stderr.decode("utf-8", "replace")

    code, said = ask(RESOLVED)
    assert code == (2 if windows else 0), said
    assert ("home folder" in said) is windows, said
    assert ask("ls -la")[0] == 0
