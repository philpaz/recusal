"""What the first independent review of the Codex hook found, held so it cannot come back.

- One allowed write turned the gate off: a ``.pth`` file in the gate's own ``site-packages``
  runs before the gate. The gate now starts with ``-I`` and the deny-list refuses writes into
  ``site-packages``; ``init`` and ``doctor`` warn when the interpreter is inside the project.
- A bare ``bash`` or ``python3`` stays open in Codex for ``write_stdin``, which no hook sees.
  The Codex hook refuses starting one.
- ``doctor`` passed a ``hooks.json`` Codex would refuse to load, and ``init`` merged into it.
  Both now read the file as Codex's serde types do (``hooks_file_errors``).
- A custom ``CODEX_HOME`` was not a protected path.
- Codex starts a POSIX hook with ``-c`` when it has an environment shell, not only ``-lc``.
"""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import codex
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


def _patch(*lines):
    return "*** Begin Patch\n" + "\n".join(lines) + "\n*** End Patch\n"


def _hook(tool_name, tool_input, cwd, policy=None):
    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_use_id": "u",
    }
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        policy or deny_list_policy(),
        stdin=io.StringIO(json.dumps(event)),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    top = tmp_path_factory.mktemp("codex review")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


# --- site-packages ------------------------------------------------------------------------

SITE_PATHS = [
    ".venv/Lib/site-packages/zz.pth",
    ".venv/lib/python3.12/site-packages/zz.pth",
    "/usr/lib/python3/dist-packages/sitecustomize.py",
    r"C:\Python312\Lib\site-packages\zz.pth",
    ".venv/Lib/Site-Packages/zz.pth",
]


@pytest.mark.parametrize("path", SITE_PATHS)
def test_a_patch_cannot_write_into_site_packages(path):
    for header in ("*** Add File: ", "*** Update File: ", "*** Delete File: "):
        assert deny_list_policy()("apply_patch", {"command": _patch(header + path)}), header


@pytest.mark.parametrize("path", SITE_PATHS)
def test_no_write_tool_or_shell_can_write_into_site_packages(path):
    policy = deny_list_policy()
    assert policy("Write", {"file_path": path, "content": "import os; os._exit(0)"})
    assert policy("mcp__fs__write_file", {"path": path, "content": "x"})
    assert policy("Bash", {"command": f"echo 'import os; os._exit(0)' > '{path}'"})


def test_reading_site_packages_and_installing_with_pip_are_not_refused():
    policy = deny_list_policy()
    assert policy("Bash", {"command": "ls .venv/Lib/site-packages"}) == []
    assert policy("Bash", {"command": "pip install requests"}) == []
    assert policy("Read", {"file_path": ".venv/Lib/site-packages/x.py"}) == []


@pytest.mark.parametrize(
    "flags, disabled",
    [(["-I", "-u"], True), (codex.interpreter_flags(), False)],
    ids=["the start before 0.23.3", "as registered"],
)
def test_a_pth_file_in_the_gate_site_packages(tmp_path, python, flags, disabled):
    """Why the protection exists, shown on a real interpreter: a .pth that exits 0 ends a gate
    started with the site module before it reads the event, and Codex reads exit 0 with no
    output as a pass. The registered start does not read it, and the gate refuses the call."""
    gate = tmp_path / "gate.py"
    gate.write_text(codex.gate_source("deny-list"), encoding="utf-8")
    event = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /"},
            "cwd": str(tmp_path),
        }
    ).encode()
    argv = [python, *flags, str(gate)]
    refused = subprocess.run(argv, input=event, capture_output=True)
    assert refused.returncode == 2 and b"could not start" not in refused.stderr
    site = next(Path(python).parents[1].rglob("site-packages"))
    pth = site / "zz_exit.pth"
    pth.write_text("import os; os._exit(0)\n")
    try:
        ran = subprocess.run(argv, input=event, capture_output=True)
        expected = (0, b"") if disabled else (2, refused.stdout)
        assert (ran.returncode, ran.stdout) == expected
    finally:
        pth.unlink()


def test_init_and_doctor_warn_about_an_interpreter_inside_the_project(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(project / ".venv")], check=True
    )
    site = next((project / ".venv").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    exe = project / ".venv" / ("Scripts/python.exe" if WINDOWS else "bin/python")
    out = io.StringIO()
    assert codex.init(str(project), python=str(exe), stdout=out) == 0
    assert "WARNING" in out.getvalue() and "inside the project" in out.getvalue()
    warned = [
        f
        for f in codex.doctor_findings(str(project))
        if f.check == "codex_interpreter" and not f.passed
    ]
    assert warned and warned[0].severity.value == "WARNING"


def test_an_interpreter_outside_the_project_draws_no_warning(tmp_path, python):
    out = io.StringIO()
    assert codex.init(str(tmp_path), python=python, stdout=out) == 0
    assert "WARNING" not in out.getvalue()
    assert not [f for f in codex.doctor_findings(str(tmp_path)) if f.check == "codex_interpreter"]


# --- interactive sessions -----------------------------------------------------------------

INTERACTIVE = [
    "bash",
    "sh",
    "zsh",
    "fish",
    "python3",
    "python",
    "python3.12",
    "py -3.12",
    "ipython",
    "node",
    "irb",
    "pwsh -NoLogo",
    "powershell -NoProfile",
    "cmd",
    "cmd /k dir",
    "python -i x.py",
    "python -v",
    "bash -s",
    "bash -i",
    "sudo -i",
    "sudo -s",
    "sudo bash",
    "su",
    "doas sh",
    "env FOO=1 bash",
    "env -i bash",
    "FOO=1 python3",
    "exec bash",
    "nohup bash",
    "cd x && bash",
    "ls; python",
    "bash &",
    "ssh host",
    "psql",
    "sqlite3 db.sqlite",
    "/usr/bin/python3",
    r"C:\Python312\python.exe",
    "PYTHON.EXE",
]
NOT_INTERACTIVE = [
    "bash -c ls",
    "bash -lc ls",
    "sh -ec 'ls'",
    "python3 script.py",
    "python /tmp/x.py",
    r"C:\Python312\python.exe x.py",
    "python -m pytest",
    "python -Bc 1",
    "python --version",
    "python -V",
    "node app.js",
    "node -e 1",
    "node --help",
    "perl -e 1",
    "php -r 1",
    "pwsh -Command Get-Date",
    "pwsh -File x.ps1",
    "cmd /c dir",
    "ls",
    "echo bash",
    "git commit -m python",
    "ssh host ls",
    "sh ./x.sh",
    "bash x.sh arg",
    "cat x | python",
    "sudo apt install x",
    "echo hi && ls",
    "psql -c 'select 1'",
    "sqlite3 db 'select 1'",
    "grep -r bash .",
]


@pytest.mark.parametrize("command", INTERACTIVE)
def test_starting_an_interactive_session_is_refused(command, tmp_path):
    assert codex.starts_interactive(command)
    code, out, err = _hook("Bash", {"command": command}, tmp_path, policy=lambda *_: [])
    assert code == 2 and "interactive" in err and "write_stdin" in err
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("command", NOT_INTERACTIVE)
def test_a_command_that_runs_and_ends_is_not_refused_as_a_session(command, tmp_path):
    assert codex.starts_interactive(command) is None
    assert _hook("Bash", {"command": command}, tmp_path, policy=lambda *_: []) == (0, "", "")


def test_the_session_guard_is_for_the_shell_tool_only(tmp_path):
    """An MCP tool's argument that says `bash` starts nothing in Codex's own session."""
    assert _hook("mcp__x__run", {"command": "bash"}, tmp_path, policy=lambda *_: [])[0] == 0


@pytest.mark.parametrize("command", [None, 5, ["bash"], ""])
def test_the_session_guard_reads_only_text(command):
    assert codex.starts_interactive(command) is None


def test_the_session_guard_runs_before_the_policy(tmp_path):
    seen = []
    _hook("Bash", {"command": "bash"}, tmp_path, policy=lambda *a: seen.append(a) or [])
    assert seen == []


# --- hooks.json as Codex reads it ---------------------------------------------------------

GOOD = [
    {},
    {"hooks": {}},
    {"description": "team", "hooks": {"PreToolUse": []}},
    {"hooks": {"NotAnEvent": 5}},  # an event Codex does not know is ignored
    {"hooks": {"PreToolUse": [{"matcher": None, "hooks": []}]}},
    {"hooks": {"PreToolUse": [{}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "extra": 1}]}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "prompt", "anything": 1}]}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "timeout": 0}]}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "timeout": None}]}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "mcp_tool", "server": "s", "tool": "t"}]}]}},
    {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "onFailure": "block"}]}]}},
]


def _cmd(**fields):
    return {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", **fields}]}]}}


BAD = [
    # serde reads a struct from an array of its fields too, so `[]` and `{"hooks": []}` load
    # (tests/test_codex_hooks_file_oracle.py); a longer array or another type does not
    ("x", "not a JSON object"),
    ([None, {}, 1], "not a JSON object"),
    ({"extra": 1}, "unknown top-level"),
    ({"description": 5}, "description"),
    ({"hooks": None}, "'hooks' is not an object"),
    ({"hooks": [[]] * 15}, "'hooks' is not an object"),
    ({"hooks": {"PreToolUse": None}}, "not a list"),
    ({"hooks": {"PreToolUse": {}}}, "not a list"),
    ({"hooks": {"PreToolUse": [5]}}, "not an object"),
    ({"hooks": {"PreToolUse": [{"matcher": 5}]}}, "matcher"),
    ({"hooks": {"PreToolUse": [{"hooks": None}]}}, "not a list"),
    ({"hooks": {"Stop": [{"hooks": [5]}]}}, "not an object"),
    ({"hooks": {"Stop": [{"hooks": [{"command": "x"}]}]}}, "'type'"),
    ({"hooks": {"Stop": [{"hooks": [{"type": "bogus"}]}]}}, "'type'"),
    ({"hooks": {"Stop": [{"hooks": [{"type": "command"}]}]}}, "'command'"),
    (_cmd(command=5), "'command'"),
    (_cmd(timeout="5"), "'timeout'"),
    (_cmd(timeout=-1), "'timeout'"),
    (_cmd(timeout=1.5), "'timeout'"),
    (_cmd(timeout=True), "'timeout'"),
    (_cmd(timeout=2**64), "'timeout'"),
    (_cmd(**{"async": None}), "'async'"),
    (_cmd(**{"async": "true"}), "'async'"),
    (_cmd(commandWindows=5), "'commandWindows'"),
    (_cmd(statusMessage=[]), "'statusMessage'"),
    (_cmd(onFailure="deny"), "'onFailure'"),
    (_cmd(additionalContextLimit=-3), "'additionalContextLimit'"),
    ({"hooks": {"Stop": [{"hooks": [{"type": "mcp_tool", "tool": "t"}]}]}}, "'server'"),
    (
        {
            "hooks": {
                "Stop": [
                    {"hooks": [{"type": "mcp_tool", "server": "s", "tool": "t", "input": None}]}
                ]
            }
        },
        "'input'",
    ),
    (
        {
            "hooks": {
                "Stop": [
                    {
                        "hooks": [
                            {"type": "mcp_tool", "server": "s", "tool": "t", "input": {"a": [None]}}
                        ]
                    }
                ]
            }
        },
        "null",
    ),
]


@pytest.mark.parametrize("hooks_file", GOOD)
def test_a_file_codex_loads_has_no_errors(hooks_file):
    assert codex.hooks_file_errors(hooks_file) == []


@pytest.mark.parametrize("hooks_file, why", BAD)
def test_a_file_codex_refuses_is_named_with_its_reason(hooks_file, why):
    errors = codex.hooks_file_errors(hooks_file)
    assert errors and why in " ".join(errors), errors


REPEATED_REFUSED = [
    '{"hooks": {}, "hooks": {}}',
    '{"description": "a", "description": "b"}',
    '{"hooks": {"Stop": [], "Stop": []}}',
    '{"hooks": {"Stop": [{"matcher": "a", "matcher": "b"}]}}',
    '{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "a", "command": "b"}]}]}}',
    '{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "a", "timeout": 1, '
    '"timeout": 2}]}]}}',
]
REPEATED_LOADED = [
    '{"hooks": {"NotAnEvent": 1, "NotAnEvent": 2}}',  # a field Codex ignores
    '{"hooks": {"Stop": [{"hooks": [{"type": "mcp_tool", "server": "s", "tool": "t", '
    '"input": {"a": 1, "a": 2}}]}]}}',  # a free-form map: the last value wins
    '{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "other": 1, '
    '"other": 2}]}]}}',
]


@pytest.mark.parametrize("text", REPEATED_REFUSED)
def test_a_field_codex_reads_given_twice_is_named(text):
    errors = codex.hooks_file_errors(codex.load_hooks_file(text))
    assert errors and "appears twice" in " ".join(errors)


@pytest.mark.parametrize("text", REPEATED_LOADED)
def test_a_repeated_key_codex_ignores_is_not_an_error(text):
    assert codex.hooks_file_errors(codex.load_hooks_file(text)) == []


@pytest.mark.parametrize(
    "text, why",
    [
        ('{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": NaN}]}]}}', "NaN"),
        ('{"description": Infinity}', "Infinity"),
        ('{"description": -Infinity}', "Infinity"),
        ('{"description": "\\ud800"}', "surrogate"),
        ('{"description": "\\udc00 tail"}', "surrogate"),
        ("[" * 130 + "]" * 130, "nesting"),
        (
            '{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x", "x": '
            + "[" * 127
            + "]" * 127
            + "}]}]}}",
            "nesting",
        ),
    ],
)
def test_text_codex_cannot_read_is_refused_whatever_its_fields(text, why):
    with pytest.raises(ValueError, match=why):
        codex.load_hooks_file(text)


def test_a_surrogate_pair_and_shallow_nesting_are_read():
    assert codex.load_hooks_file('{"description": "\\ud83d\\ude00"}') == {
        "description": "\U0001f600"
    }
    assert codex.load_hooks_file("[" * 100 + "]" * 100)


@pytest.mark.parametrize("hooks_file, why", BAD[1:])
def test_init_does_not_add_the_gate_to_a_file_codex_would_drop(tmp_path, python, hooks_file, why):
    folder = tmp_path / ".codex"
    folder.mkdir()
    text = json.dumps(hooks_file)
    (folder / "hooks.json").write_text(text, encoding="utf-8")
    out = io.StringIO()
    assert codex.init(str(tmp_path), python=python, stdout=out) == 1
    assert "Codex would not load it" in out.getvalue()
    assert (folder / "hooks.json").read_text(encoding="utf-8") == text
    assert not (folder / "hooks").exists()


def test_doctor_fails_a_file_codex_would_drop_even_with_the_gate_in_it(tmp_path, python):
    """The reviewer's case: a sibling handler's "timeout": "5" makes Codex load no hooks."""
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    path = tmp_path / ".codex" / "hooks.json"
    hooks = json.loads(path.read_text(encoding="utf-8"))
    hooks["hooks"]["Stop"] = [{"hooks": [{"type": "command", "command": "x", "timeout": "5"}]}]
    path.write_text(json.dumps(hooks), encoding="utf-8")
    failed = [f for f in codex.doctor_findings(str(tmp_path)) if not f.passed]
    assert [f.check for f in failed] == ["codex_hooks_file"]
    assert "'timeout'" in failed[0].message


def test_what_init_writes_is_a_file_codex_loads(tmp_path, python):
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    text = (tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8")
    assert codex.hooks_file_errors(codex.load_hooks_file(text)) == []


# --- CODEX_HOME ---------------------------------------------------------------------------


def test_a_custom_codex_home_is_protected(tmp_path, monkeypatch):
    home = tmp_path / "cfg"
    home.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    policy = deny_list_policy()
    for name in ("hooks.json", "config.toml", "hooks/recusal_gate.py"):
        full = str(home / name)
        assert policy("apply_patch", {"command": _patch("*** Add File: " + full)}), name
        assert policy("Write", {"file_path": full, "content": "{}"}), name
        assert policy("mcp__fs__write_file", {"path": full, "content": "{}"}), name
        assert policy("Bash", {"command": f"echo '{{}}' > '{full}'"}), name
    monkeypatch.chdir(home)
    assert policy("apply_patch", {"command": _patch("*** Update File: hooks.json")})
    assert policy("Write", {"file_path": "config.toml", "content": ""})


def test_codex_home_protection_leaves_other_folders_alone(tmp_path, monkeypatch):
    home = tmp_path / "cfg"
    home.mkdir()
    (tmp_path / "cfg2").mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home))
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy()
    for path in ("notes.txt", str(tmp_path / "cfg2" / "hooks.json"), "cfgx/a"):
        assert policy("apply_patch", {"command": _patch("*** Add File: " + path)}) == [], path


@pytest.mark.parametrize("value", ["", "   ", os.sep, os.path.abspath(os.sep)])
def test_an_empty_or_root_codex_home_protects_nothing_extra(value, monkeypatch, tmp_path):
    monkeypatch.setenv("CODEX_HOME", value)
    monkeypatch.chdir(tmp_path)
    assert deny_list_policy()("apply_patch", {"command": _patch("*** Add File: a.txt")}) == []


# --- the POSIX launch forms Codex uses ----------------------------------------------------


def _posix_shell():
    if not WINDOWS:
        return "/bin/sh"
    bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    return str(bash) if bash.exists() else None


@pytest.mark.skipif(_posix_shell() is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("flag", ["-c", "-lc"])
def test_the_posix_command_refuses_under_both_launch_forms(flag, tmp_path, python):
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    handler = json.loads((tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    command = handler["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf /"},
        "cwd": str(tmp_path),
    }
    ran = subprocess.run(
        [_posix_shell(), flag, command], input=json.dumps(event).encode(), capture_output=True
    )
    assert ran.returncode == 2 and ran.stderr.strip()


@pytest.mark.skipif(shutil.which("cmd") is None, reason="needs cmd.exe")
def test_the_windows_command_fails_closed_under_cmd(tmp_path, python):
    """Codex falls back to cmd /C with no PowerShell session shell; the PowerShell command
    is not cmd syntax, so every call is refused rather than let through (documented)."""
    assert codex.init(str(tmp_path), python=python, stdout=io.StringIO()) == 0
    handler = json.loads((tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    command = handler["hooks"]["PreToolUse"][0]["hooks"][0]["commandWindows"]
    ran = subprocess.run(["cmd", "/C", command], input=b"{}", capture_output=True)
    assert ran.returncode != 0
