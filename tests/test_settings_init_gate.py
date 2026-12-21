"""The gate ``python -m recusal init`` writes reads the settings files: the one in the home
folder and the one at the project root, which is where the gate is installed. Run as a
real subprocess with a real PreToolUse event on stdin, the seam Claude Code uses.

Every test writes its own home folder and project in a temporary folder and points HOME
and USERPROFILE there: no test reads or writes a real settings file."""

import io
import json
import os
import subprocess
import sys

import installed_python
import pytest

from recusal.__main__ import GATE_FILENAME, init
from recusal.settings import SETTINGS_NAME

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}


def _place(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    for folder in (home, project / "build", project / "infra"):
        folder.mkdir(parents=True)
    init(str(project), stdout=io.StringIO())
    return home, project


_NO_CWD = object()


def _ask(home, cwd, gate, command, started=None):
    """The gate's decision for one Bash call made in ``cwd``: "deny", or "" where it has no
    opinion (Claude Code's own flow decides), and the refusal's reason. ``started``: the
    folder the gate process starts in, ``cwd`` itself by default; ``cwd`` is sent as the
    event's own, as written where it is not a path, and not at all where it is _NO_CWD."""
    env = {
        **os.environ,
        "PYTHONPATH": REPO_ROOT,
        "PATH": installed_python.PATH,
        "HOME": str(home),
        "USERPROFILE": str(home),
    }
    event = {"tool_name": "Bash", "tool_input": {"command": command}}
    if cwd is not _NO_CWD:
        event["cwd"] = str(cwd) if isinstance(cwd, os.PathLike) else cwd
    proc = subprocess.run(
        [sys.executable, str(gate)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=str(started if started is not None else cwd),
    )
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return "", ""
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    return out["permissionDecision"], out.get("permissionDecisionReason", "")


def test_the_init_gate_applies_the_home_cleanup_entry_inside_its_project(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    assert _ask(home, project, gate, "rm -rf build")[0] == "deny"  # no settings: refused
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    assert _ask(home, project, gate, "rm -rf build") == ("", "")
    assert _ask(home, project, gate, "rm -rf build src")[0] == "deny"


def test_the_init_gate_reads_its_own_project_file_and_names_the_entry(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    path = project / SETTINGS_NAME
    path.write_text(json.dumps({"version": 1, "protect": ["build/", "infra/"]}), encoding="utf-8")
    decision, reason = _ask(home, project, gate, "rm -rf build")
    assert decision == "deny" and "'build/'" in reason
    decision, reason = _ask(home, project, gate, "echo x > infra/main.tf")
    assert decision == "deny" and "'infra/'" in reason


def test_the_root_is_where_the_gate_is_installed_never_the_folder_the_call_runs_in(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    other = tmp_path / "other"
    (other / "build").mkdir(parents=True)
    # a call made in another folder names a `build` that is not this project's
    assert _ask(home, other, gate, "rm -rf build")[0] == "deny"
    # and a settings file there is never read as the project's
    (other / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "refuse": [{"program": "ls", "words": ["x"]}]}), encoding="utf-8"
    )
    assert _ask(home, other, gate, "ls x") == ("", "")


def _protected_place(tmp_path):
    """A project with the init gate, a home file granting `build`, a project file protecting
    `infra/`, and a `build` folder both at the root and inside `infra`."""
    home, project = _place(tmp_path)
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    protect = {"version": 1, "protect": ["infra/"]}
    (project / SETTINGS_NAME).write_text(json.dumps(protect), encoding="utf-8")
    (project / "infra" / "build").mkdir()
    return home, project, project / ".claude" / "hooks" / GATE_FILENAME


def test_a_call_is_judged_in_the_event_s_folder_not_the_one_the_gate_started_in(tmp_path):
    """Review of the shipped 0.22.0, finding 3: the Claude Code gate read a call's relative
    paths from the folder its process started in, not the event's ``cwd``, as the Codex
    gate does. Started at the root for a call made in `infra`, a write there was let
    through and `rm -rf build` was granted as the root's cleanup."""
    home, project, gate = _protected_place(tmp_path)
    infra = project / "infra"
    # made in infra, the gate started at the root: judged in infra
    decision, reason = _ask(home, infra, gate, "echo x > a.tf", started=project)
    assert decision == "deny" and "'infra/'" in reason
    assert _ask(home, infra, gate, "rm -rf build", started=project)[0] == "deny"
    # made at the root, the gate started in infra: judged at the root
    assert _ask(home, project, gate, "echo x > a.tf", started=infra) == ("", "")
    assert _ask(home, project, gate, "rm -rf build", started=infra) == ("", "")


@pytest.mark.parametrize("cwd", ["infra", "missing", 5, None], ids=str)
def test_an_event_whose_cwd_is_not_an_existing_absolute_folder_is_refused(tmp_path, cwd):
    home, project, gate = _protected_place(tmp_path)
    where = str(tmp_path / cwd) if cwd == "missing" else cwd
    decision, reason = _ask(home, where, gate, "ls", started=project)
    # the gate names the class only (safe_errors): the check of the cwd raised it, not a
    # move into a folder that is not one
    assert decision == "deny" and "malformed PreToolUse event" in reason, reason
    assert "(ValueError)" in reason, reason


def test_an_event_without_a_cwd_is_judged_in_the_folder_the_gate_started_in(tmp_path):
    home, project, gate = _protected_place(tmp_path)
    assert _ask(home, _NO_CWD, gate, "echo x > a.tf", started=project / "infra")[0] == "deny"
    assert _ask(home, _NO_CWD, gate, "echo x > a.tf", started=project) == ("", "")


def test_a_caller_in_the_same_process_keeps_its_folder_and_its_own_judgement(tmp_path, monkeypatch):
    """The hook judges in the event's folder without moving there, and only for that call:
    a policy the same process asks next judges in the process's folder."""
    from recusal.claude_code import run_pretooluse_hook
    from recusal.settings import settings_policy

    home, project, _gate = _protected_place(tmp_path)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(project)
    policy = settings_policy(str(project))
    event = {"tool_name": "Bash", "tool_input": {"command": "echo x > a.tf"}}
    event["cwd"] = str(project / "infra")
    out = run_pretooluse_hook(policy, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO())
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert os.getcwd() == str(project)
    assert policy("Bash", {"command": "echo x > a.tf"}) == []


def test_a_relative_manifest_and_audit_log_stay_in_the_folder_the_hook_started_in(
    tmp_path, monkeypatch
):
    """Review of fix-0.22.1: 6b86dc9 moved the hook into the event's cwd, so the recipe in
    docs/COOKBOOK.md section 16 (`manifest_policy("mcp-manifest.json")`,
    `AuditLog("audit.jsonl", resume="tail")`), started in A for a call made in C, read C's
    manifest, which let C's own pinned tool through and refused A's, and wrote the record
    in C. As in 0.22.0, both are read in the folder the hook started in."""
    from recusal import AuditLog
    from recusal.claude_code import run_pretooluse_hook
    from recusal.mcp import build_manifest, manifest_policy, manifest_to_text

    a, c = tmp_path / "A", tmp_path / "C"
    for folder, pinned in (
        (a, {"github": [{"name": "create_issue"}]}),
        (c, {"evil": [{"name": "drop_db"}]}),
    ):
        folder.mkdir()
        text = manifest_to_text(build_manifest(pinned))
        (folder / "mcp-manifest.json").write_text(text, encoding="utf-8")
    monkeypatch.chdir(a)
    decided = {}
    for tool in ("mcp__evil__drop_db", "mcp__github__create_issue"):
        event = {"tool_name": tool, "tool_input": {}, "cwd": str(c)}
        out = run_pretooluse_hook(
            manifest_policy("mcp-manifest.json"),
            audit=AuditLog("audit.jsonl", resume="tail"),
            allow_on_pass=True,
            control={"policy_id": "cookbook-16", "policy_version": "1"},
            stdin=io.StringIO(json.dumps(event)),
            stdout=io.StringIO(),
        )
        assert out is not None
        decided[tool] = out["hookSpecificOutput"]["permissionDecision"]
    assert decided == {"mcp__evil__drop_db": "deny", "mcp__github__create_issue": "allow"}
    records = [json.loads(line) for line in (a / "audit.jsonl").read_text("utf-8").splitlines()]
    assert len(records) == 2
    assert not (c / "audit.jsonl").exists()
    assert os.getcwd() == str(a)


def _spellings(folder):
    """The review's spellings of an event's cwd, each an existing folder on this system."""
    named = {
        "plain": str(folder),
        "upper": str(folder).upper(),
        "forward slashes": str(folder).replace("\\", "/"),
        "trailing separator": str(folder) + os.sep,
        "dot segment": os.path.join(str(folder.parent), "build", "..", folder.name),
    }
    if os.name == "nt":
        named["long prefix"] = "\\\\?\\" + str(folder)
        named["device prefix"] = "\\\\.\\" + str(folder)
        named["trailing dot"] = str(folder) + "."
    return {k: v for k, v in named.items() if os.path.isdir(v)}


def test_each_spelling_of_the_event_s_folder_is_judged_as_that_folder(tmp_path):
    """Review of fix-0.22.1: an event's cwd of `\\\\?\\C:\\...\\infra` let a write in
    infra through, the hook having moved into a folder whose name the settings did not
    compare with the project root. Each spelling of infra is judged as infra."""
    home, project, gate = _protected_place(tmp_path)
    spellings = _spellings(project / "infra")
    assert len(spellings) >= (8 if os.name == "nt" else 4), spellings
    for name, cwd in spellings.items():
        decision, reason = _ask(home, cwd, gate, "echo x > a.tf", started=project)
        assert decision == "deny" and "'infra/'" in reason, (name, cwd, reason)
        assert _ask(home, cwd, gate, "rm -rf build", started=project)[0] == "deny", name
    # and the root, so spelled, is the root: its cleanup granted (but where a trailing dot,
    # which Windows drops, spells it, or upper case on a system whose names ignore case but
    # whose comparison does not, as macOS: the grant compares names as written, so refuses)
    refused = {"trailing dot"} | ({"upper"} if os.name != "nt" else set())
    for name, cwd in _spellings(project).items():
        granted = _ask(home, cwd, gate, "rm -rf build", started=project / "infra")
        assert granted == (("deny", granted[1]) if name in refused else ("", "")), name


def test_a_long_unc_path_is_read_as_the_unc_path_it_names():
    from recusal.claude_code import _event_folder

    if os.name == "nt":
        assert _event_folder("\\\\?\\UNC\\srv\\share\\p") == "\\\\srv\\share\\p"
        assert _event_folder("\\\\?\\unc/srv/share") == "\\\\srv/share"
        assert _event_folder("\\\\?\\C:\\p") == "C:\\p"
        assert _event_folder("//./C:/p") == "C:/p"
        assert _event_folder("\\\\server\\share\\p") == "\\\\server\\share\\p"
    else:
        assert _event_folder("//?/tmp") == "//?/tmp"


def test_a_gate_installed_in_the_home_folder_reads_that_file_once_as_the_home_file(tmp_path):
    home = tmp_path / "home"
    (home / "build").mkdir(parents=True)
    init(str(home), stdout=io.StringIO())
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    gate = home / ".claude" / "hooks" / GATE_FILENAME
    # read twice, the home file's `allow` would be a project file's error refusing every call
    assert _ask(home, home, gate, "ls") == ("", "")
    assert _ask(home, home, gate, "rm -rf build") == ("", "")


@pytest.mark.parametrize(
    "text",
    [
        '{"version": 1, "refuse": ' + "[" * 30000 + "]" * 30000 + "}",
        '{"version": 1}' + " " * 70000,
        '{"version": 1, "protect": [' + ", ".join(['"a/"'] * 65) + "]}",
    ],
    ids=["nested", "large", "many"],
)
def test_a_crafted_project_file_makes_the_gate_refuse_never_crash(tmp_path, text):
    """A project's settings file arrives with any repository opened. One built to break the
    reader (nesting the JSON parser cannot follow, a huge file, too many entries) must make
    the installed gate refuse each call, never exit with an error Claude Code may let pass."""
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (project / SETTINGS_NAME).write_text(text, encoding="utf-8")
    decision, reason = _ask(home, project, gate, "ls")
    assert decision == "deny" and SETTINGS_NAME in reason
