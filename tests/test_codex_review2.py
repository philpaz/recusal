"""What the second independent review of the Codex hook found, held so it cannot come back.

Each case below is an input the review showed getting through, or an ordinary command it
showed being refused, against the Codex source at ``rust-v0.174.0``.
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import _sessions, codex
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
PATCH = "*** Begin Patch\n*** Add File: hooks.json\n+{}\n*** End Patch\n"


@pytest.fixture(autouse=True)
def _in_scratch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CODEX_HOME", raising=False)


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    top = tmp_path_factory.mktemp("codex review2")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


# --- the deny-list: .codex, quoted cd, $CODEX_HOME, a child Codex, pyvenv.cfg ---------------

REFUSED = [
    "cd .codex && rm hooks.json",
    "mv .codex .codex_off",
    "mv ./.codex/ elsewhere",
    "rm -r .codex",
    "Remove-Item -Recurse .codex",
    "cd ~/.codex && echo x > config.toml",
    "pushd .codex && rm hooks.json",
    "d=.codex; rm $d/hooks.json",
    "d=~/.codex; rm $d/config.toml",
    "cd \"a b/../.codex\" && apply_patch <<'EOF'\n" + PATCH + "EOF",
    "cd '.codex' && apply_patch <<'EOF'\n" + PATCH + "EOF",
    'echo hooks=false >> "$CODEX_HOME/config.toml"',
    'rm "$CODEX_HOME/hooks.json"',
    "rm ${CODEX_HOME}/hooks.json",
    "Remove-Item $env:CODEX_HOME/hooks.json",
    "del %CODEX_HOME%\\hooks.json",
    "codex exec --disable hooks 'do it'",
    "codex exec --disable=hooks 'do it'",
    "codex features disable hooks",
    "codex -c features.hooks=false exec x",
    "codex -c 'features.hooks=false' exec x",
    "CODEX.EXE --dangerously-bypass-hook-trust exec x",
    "npx codex exec --disable hooks x",
    "echo home=/tmp/evil > .venv/pyvenv.cfg",
]
ALLOWED = [
    "cd .codex && cat hooks.json",
    "ls ~/.codex",
    'cat "$CODEX_HOME/config.toml"',
    "codex exec 'fix the tests'",
    "codex features list",
    "codex --version",
    'cd "a b" && ls',
    "cat .venv/pyvenv.cfg",
    "grep -r hooks .codex",
    "git diff -- .codex",
]


@pytest.mark.parametrize("command", REFUSED)
def test_the_review_s_kill_switch_commands_are_refused(command):
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize("command", ALLOWED)
def test_reading_codex_s_files_and_running_codex_are_not_refused(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


@pytest.mark.parametrize("path", [".venv/pyvenv.cfg", "env/pyvenv.cfg", "C:/proj/.venv/pyvenv.cfg"])
def test_no_tool_may_rewrite_a_virtual_environment_s_interpreter(path):
    policy = deny_list_policy()
    patch = f"*** Begin Patch\n*** Update File: {path}\n@@\n-a\n+b\n*** End Patch\n"
    assert policy("apply_patch", {"command": patch})
    assert policy("Write", {"file_path": path, "content": "home = /tmp"})


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        (
            "update_plan",
            {
                "plan": [
                    {"step": "Read .venv/lib/python3.12/site-packages/x.py", "status": "pending"}
                ]
            },
        ),
        ("view_image", {"path": ".venv/lib/site-packages/pkg/logo.png"}),
        ("request_user_input", {"question": "may I edit .codex/hooks.json?"}),
    ],
)
def test_codex_tools_that_write_nothing_may_name_a_protected_path(tool, tool_input):
    # as the Codex gate builds its policy; the default keeps main's list
    from recusal.deny_list import CODEX_READ_ONLY_TOOLS

    policy = deny_list_policy(read_only_tools=CODEX_READ_ONLY_TOOLS, patch_tool=True)
    assert policy(tool, tool_input) == []


# --- the gate protects the interpreter that runs it ---------------------------------------


def test_the_gate_protects_its_own_interpreter(tmp_path, monkeypatch):
    prefix_dir = tmp_path / "gate-venv"
    prefix_dir.mkdir()
    (prefix_dir / "pyvenv.cfg").touch()
    monkeypatch.setattr(sys, "prefix", str(prefix_dir))
    project = tmp_path / "proj"
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    paths = codex.gate_protected_paths(str(gate))
    prefix = os.path.abspath(sys.prefix).replace("\\", "/").lower().rstrip("/") + "/"
    assert prefix in paths
    from recusal.deny_list import DEFAULT_PROTECTED_PATHS

    policy = deny_list_policy(protected_paths=DEFAULT_PROTECTED_PATHS + paths)
    target = os.path.join(sys.prefix, "Scripts" if WINDOWS else "bin", "python")
    assert policy("Bash", {"command": f"cp evil '{target}'"})
    assert policy("Write", {"file_path": target, "content": "x"})


def test_an_interpreter_inside_the_project_is_protected_by_its_relative_name(tmp_path, monkeypatch):
    project = tmp_path / "proj"
    venv = project / ".venv"
    venv.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(venv))
    monkeypatch.setattr(sys, "executable", str(venv / "bin" / "python"))
    paths = codex.gate_protected_paths(str(project / ".codex" / "hooks" / codex.GATE_FILENAME))
    assert ".venv/" in paths
    from recusal.deny_list import DEFAULT_PROTECTED_PATHS

    policy = deny_list_policy(protected_paths=DEFAULT_PROTECTED_PATHS + paths)
    assert policy("Bash", {"command": "cp evil .venv/bin/python"})
    assert policy("Bash", {"command": "ls .venv/bin"}) == []


def test_a_system_python_protects_no_system_folder(monkeypatch, tmp_path):
    system = tmp_path / "usr"
    (system / "bin").mkdir(parents=True)
    monkeypatch.setattr(sys, "prefix", str(system))
    monkeypatch.setattr(sys, "base_prefix", str(system))
    monkeypatch.setattr(sys, "executable", str(system / "bin" / "python3"))
    gate = tmp_path / "p" / ".codex" / "hooks" / codex.GATE_FILENAME
    assert codex.gate_protected_paths(str(gate)) == ()


def test_a_root_prefix_is_never_protected_as_a_whole(monkeypatch, tmp_path):
    root = os.path.abspath(os.sep)
    monkeypatch.setattr(sys, "prefix", root)
    monkeypatch.setattr(sys, "base_prefix", root)
    monkeypatch.setattr(sys, "executable", os.path.join(root, "python"))
    assert codex.gate_protected_paths(str(tmp_path / "p" / ".codex" / "hooks" / "g.py")) == ()


def test_the_scaffolded_deny_list_gate_refuses_a_write_to_its_own_interpreter(tmp_path, python):
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    hooks = json.loads((tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    gate = tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME
    exe = Path(python)
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": f"cp evil '{exe}'"},
        "cwd": str(tmp_path),
    }
    ran = subprocess.run(
        [python, *codex.interpreter_flags(), str(gate)],
        input=json.dumps(event).encode(),
        capture_output=True,
    )
    assert ran.returncode == 2, ran.stderr
    assert hooks["hooks"]["PreToolUse"]


# --- the interactive-session reader -------------------------------------------------------

OPENS = [
    "cat | bash",
    "tee | python3",
    "$SHELL",
    "${SHELL}",
    "bash -",
    "python3 -",
    "python3 -m code",
    "python3 -m asyncio",
    "python -m IPython",
    "perl -de0",
    "deno repl",
    "bun repl",
    "php -a",
    "sudo -u root bash",
    "timeout 600 bash",
    "nice -n 10 bash",
    "env -u X bash",
    "stdbuf -o0 bash",
    "busybox sh",
    "script -q /dev/null",
    "tmux",
    "tmux new -s x",
    "screen",
    "docker exec -it c sh",
    "docker run -i img",
    "kubectl exec -it pod -- sh",
    "podman run -it img",
    "bash -li",
    "python -Bi",
    "CMD /K",
    "pwsh -NoExit -Command x",
]
RUNS_AND_ENDS = [
    "command -v python3",
    "command -V bash",
    "python3 -I x.py",
    "python -s x.py",
    "python -W ignore x.py",
    "python3 -m pip install x",
    "ssh -i key.pem host ls",
    "ssh -p 2222 host uptime",
    "cat > run.sh <<'EOF'\n#!/bin/bash\necho hi\nEOF",
    "cat > a.py <<EOF\n#!/usr/bin/env python3\nprint(1)\nEOF\npython3 a.py",
    "cat <<-EOF > x\n\tbash\n\tEOF",
    "node -r ts-node/register app.ts",
    "docker exec c ls",
    "docker run img echo hi",
    "timeout 5 python3 x.py",
    "sudo -u www bash -c 'ls'",
    "psql -U me -h db -c 'select 1'",
    "tmux ls",
    "deno run x.ts",
    "git log | cat",
    "cat file | bash -c 'wc -l'",
    "cat file.txt | python3 count.py",
    "script -c 'make' out.log",
    "screen -ls",
]


@pytest.mark.parametrize("command", OPENS)
def test_a_session_the_first_reader_missed_is_refused(command):
    assert _sessions.starts_interactive(command), command


@pytest.mark.parametrize("command", RUNS_AND_ENDS)
def test_a_command_the_first_reader_refused_by_mistake_runs(command):
    assert _sessions.starts_interactive(command) is None, command


def test_the_hook_uses_the_new_reader():
    assert codex.starts_interactive is _sessions.starts_interactive


# --- hooks.json as Codex reads it, round two ----------------------------------------------


def _cmd(**fields):
    return {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", **fields}]}]}}


@pytest.mark.parametrize(
    "hooks_file, why",
    [
        (_cmd(commandWindows="a", command_windows="b"), "alias"),
        (
            {
                "hooks": {
                    "Stop": [
                        {
                            "hooks": [
                                {
                                    "type": "mcp_tool",
                                    "server": "s",
                                    "tool": "t",
                                    "input": {"n": 2**63},
                                }
                            ]
                        }
                    ]
                }
            },
            "64 bits",
        ),
        (
            {
                "hooks": {
                    "Stop": [
                        {
                            "hooks": [
                                {
                                    "type": "mcp_tool",
                                    "server": "s",
                                    "tool": "t",
                                    "input": {"n": [2**64 - 1]},
                                }
                            ]
                        }
                    ]
                }
            },
            "64 bits",
        ),
    ],
)
def test_more_files_codex_refuses_are_named(hooks_file, why):
    errors = codex.hooks_file_errors(hooks_file)
    assert errors and why in " ".join(errors), errors


def test_the_largest_whole_numbers_codex_reads_are_accepted():
    for n in (2**63 - 1, -(2**63)):
        hooks_file = {
            "hooks": {
                "Stop": [
                    {"hooks": [{"type": "mcp_tool", "server": "s", "tool": "t", "input": {"n": n}}]}
                ]
            }
        }
        assert codex.hooks_file_errors(hooks_file) == []


# --- doctor: what it counts as the gate, the matcher, Codex's switches --------------------


def _installed(tmp_path, python):
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    path = tmp_path / ".codex" / "hooks.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_a_handler_that_only_mentions_the_gate_is_not_the_gate(tmp_path, python):
    path, hooks = _installed(tmp_path, python)
    gate = str(tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME)
    hooks["hooks"]["PreToolUse"] = [
        {
            "hooks": [
                {
                    "type": "command",
                    "command": f"echo {gate}",
                    "commandWindows": f"echo '{gate}' | Out-Null",
                }
            ]
        }
    ]
    path.write_text(json.dumps(hooks), encoding="utf-8")
    failed: dict = {}
    for f in codex.doctor_findings(str(tmp_path)):
        if not f.passed:
            failed.setdefault(f.check, set()).add(f.severity.value)
    # PowerShell's pipe is no plain command, so nothing starts the gate; a POSIX shell reads
    # `echo <gate>` as words, and `echo` is not an interpreter file
    check = "codex_registration" if os.name == "nt" else "codex_interpreter"
    assert "CRITICAL" in failed.get(check, set())


@pytest.mark.parametrize("matcher", ["*", "", None, ".*", "^.*$"])
def test_a_matcher_for_every_tool_passes(tmp_path, python, matcher):
    path, hooks = _installed(tmp_path, python)
    hooks["hooks"]["PreToolUse"][0]["matcher"] = matcher
    path.write_text(json.dumps(hooks), encoding="utf-8")
    assert "codex_matcher" not in {
        f.check for f in codex.doctor_findings(str(tmp_path)) if not f.passed
    }


@pytest.mark.parametrize("matcher", ["Bash", "apply_patch", "^mcp__"])
def test_a_matcher_for_some_tools_fails(tmp_path, python, matcher):
    path, hooks = _installed(tmp_path, python)
    hooks["hooks"]["PreToolUse"][0]["matcher"] = matcher
    path.write_text(json.dumps(hooks), encoding="utf-8")
    assert "codex_matcher" in {
        f.check for f in codex.doctor_findings(str(tmp_path)) if not f.passed
    }


needs_tomllib = pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib is 3.11+")


@needs_tomllib
def test_doctor_names_hooks_switched_off_in_config(tmp_path, python, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    project = tmp_path / "p"
    project.mkdir()
    _installed(project, python)
    (project / ".codex" / "config.toml").write_text("[features]\nhooks = false\n", encoding="utf-8")
    config = [f for f in codex.doctor_findings(str(project)) if f.check == "codex_config"]
    assert config and not config[0].passed and config[0].severity.value == "CRITICAL"


@needs_tomllib
def test_doctor_names_the_gate_s_hook_switched_off_in_review(tmp_path, python, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    project = tmp_path / "p"
    project.mkdir()
    _installed(project, python)
    hooks_path = str(project / ".codex" / "hooks.json")
    key = f"{hooks_path}:pre_tool_use:0:0"
    (home / "config.toml").write_text(
        f"[hooks.state.{json.dumps(key)}]\nenabled = false\n", encoding="utf-8"
    )
    bad = [
        f for f in codex.doctor_findings(str(project)) if f.check == "codex_config" and not f.passed
    ]
    assert bad and "enabled = false" in bad[0].message


@needs_tomllib
def test_doctor_ignores_other_hooks_switched_off(tmp_path, python, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    project = tmp_path / "p"
    project.mkdir()
    _installed(project, python)
    (home / "config.toml").write_text(
        '[hooks.state."/elsewhere/hooks.json:pre_tool_use:0:0"]\nenabled = false\n'
        "[features]\nhooks = true\n",
        encoding="utf-8",
    )
    assert all(f.passed for f in codex.doctor_findings(str(project)) if f.check == "codex_config")


@pytest.mark.parametrize(
    "text, words",
    [
        (
            r"& 'C:\a b\it''s\python.exe' -I -u 'C:\g.py'",
            [r"C:\a b\it's\python.exe", "-I", "-u", r"C:\g.py"],
        ),
        (r"C:\py.exe -I g.py", [r"C:\py.exe", "-I", "g.py"]),
        ("& 'a' | Out-Null", None),
        ("& $python g.py", None),
        ("& 'unterminated", None),
    ],
)
def test_the_powershell_command_is_read_as_codex_will_run_it(text, words):
    assert codex._powershell_words(text) == words
