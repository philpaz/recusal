"""The control-folder guard both hooks share (``recusal._control_cwd``), held through each
host's hook function and through the gate ``recusal init`` writes for each host.

Claude Code keeps the folder a ``cd`` moved its shell to (observed on 2.1.346): after
``cd .claude`` every later event's ``cwd`` is ``<project>/.claude``, so ``echo x >
settings.json`` writes ``.claude/settings.json`` and names no protected path. Inside a
folder that controls the gate, only a read-only tool, a shell line that is exactly one
``cd``, ``pwd``, ``ls``, ``cat``, ``head``, ``tail`` or ``grep``, and a PowerShell line that
is one ``cd`` or ``Set-Location`` to a literal path, get past the guard to the policy.

Every test writes its own home folder and project in a temporary folder and points HOME,
USERPROFILE and CODEX_HOME there: no test reads or writes a real settings file."""

import io
import json
import os
import subprocess
import sys

import installed_python
import pytest

from recusal import _control_cwd, claude_code, codex
from recusal.__main__ import GATE_FILENAME, NO_SITE, init
from recusal.claude_code import allowlist_policy
from recusal.deny_list import deny_list_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINDOWS = sys.platform == "win32"

#: The folders each line is tried from: a control folder, git's, and git's hooks.
FOLDERS = [".claude", ".git", ".git/hooks"]

#: Lines that get past the guard, and that the deny-list then lets run too.
PASS = [
    "cd ..",
    "pwd",
    "ls",
    "ls -la",
    "cat NOTE.txt",
    "grep x NOTE.txt",
    "head -n 3 NOTE.txt",
]

#: Lines the guard refuses inside a control folder.
REFUSED = [
    "echo x > settings.json",
    "cp x settings.js?n",
    "python -c \"open('settings.json', 'w').write('x')\"",
    "cat NOTE.txt > x",
    "cat NOTE.txt > settings.json",
    "cat NOTE.txt | tee settings.json",
    "ls; echo x > settings.json",
    "ls\necho x > settings.json",
    "cd .. && echo x > .claude/settings.json",
    "cat NOTE.txt | grep x",
    "head -n 3 NOTE.txt; tail -n 3 NOTE.txt",
    "git log",
    "git -c core.pager=x log",
    "git log --output=x",
    "find . -delete",
    "find . -fls out",
    "\\cat NOTE.txt",
    '"cat" NOTE.txt',
    "command cat NOTE.txt",
    "builtin cd ..",
    "X=1 cat NOTE.txt",
    "/bin/cat NOTE.txt",
    "$X NOTE.txt",
    "c?t NOTE.txt",
    "cat <<EOF",
    "cat <<< x",
    "cat NOTE.txt &",
    "cat $(echo NOTE.txt)",
    "cat `echo NOTE.txt`",
    "cat <(echo x)",
    "cat NOTE.txt 2>&1",
    "cat NOTE.txt || rm settings.json",
    "(cat NOTE.txt)",
    "cat $'a\\'b' ; rm settings.json",
    "cat ${X:=y}",
    # a substitution inside double quotes: one word to the reader, run by bash all the same
    'cat "$(rm settings.json)"',
    'cat "${X:=y}"',
    # programs that write, plainly named
    "echo x",
    "rm settings.json",
    "touch settings.json",
]


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A decoy home and a project with each control folder, a NOTE.txt in each."""
    home = tmp_path / "home"
    project = tmp_path / "project"
    for folder in [home / ".codex"] + [project / f for f in FOLDERS + [".codex"]]:
        folder.mkdir(parents=True, exist_ok=True)
    for folder in FOLDERS + [""]:
        (project / folder / "NOTE.txt").write_text("x\n", encoding="utf-8")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(tmp_path)
    return home, project


# --- the hook functions ---------------------------------------------------------------


def _claude(tool, tool_input, cwd, policy=None):
    """The Claude Code hook's decision: "deny" or "" (deferred), and the reason."""
    event = {"tool_name": tool, "tool_input": tool_input, "session_id": "s"}
    if cwd is not None:
        event["cwd"] = str(cwd)
    out = claude_code.run_pretooluse_hook(
        policy or deny_list_policy(), stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO()
    )
    if out is None:
        return "", ""
    answer = out["hookSpecificOutput"]
    return answer["permissionDecision"], answer["permissionDecisionReason"]


def _codex(tool, tool_input, cwd, policy=None):
    """The Codex hook's decision: "deny" or "" (deferred), and the reason."""
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(cwd),
        "session_id": "s",
    }
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        policy or deny_list_policy(),
        stdin=io.StringIO(json.dumps(event)),
        stdout=out,
        stderr=err,
    )
    if code == 0:
        assert out.getvalue() == "", out.getvalue()
        return "", ""
    assert code == 2
    return "deny", err.getvalue()


HOSTS = {"claude": _claude, "codex": _codex}

#: What every refusal of the guard says, on either host; the records name the check.
GUARD = "where a bare file name reaches the gate's own control files"


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("line", PASS)
def test_a_read_or_move_alone_passes_inside_a_control_folder(place, host, folder, line):
    _, project = place
    ask = HOSTS[host]
    assert ask("Bash", {"command": line}, project / folder) == ("", ""), (host, folder, line)


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("line", REFUSED)
def test_anything_else_is_refused_by_the_guard_inside_a_control_folder(place, host, folder, line):
    _, project = place
    ask = HOSTS[host]
    # a policy with no opinion: the refusal is the guard's own, in every posture
    decision, reason = ask("Bash", {"command": line}, project / folder, policy=lambda t, i: [])
    assert decision == "deny" and GUARD in reason, (host, folder, line, reason)


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("line", ["echo x > settings.json", "cp x settings.js?n", "git log"])
def test_from_the_project_root_the_guard_refuses_nothing(place, host, line):
    _, project = place
    ask = HOSTS[host]
    decision, reason = ask("Bash", {"command": line}, project, policy=lambda t, i: [])
    assert decision == "" and GUARD not in reason, (host, line, reason)


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_the_guard_runs_before_an_allowlist_policy_too(place, host):
    _, project = place
    ask = HOSTS[host]
    policy = allowlist_policy(writable_root=str(project))
    decision, reason = ask(
        "Bash", {"command": "echo x > settings.json"}, project / ".claude", policy
    )
    assert decision == "deny" and GUARD in reason, reason
    # and a line the guard passes is still the policy's to judge
    assert ask("Bash", {"command": "ls"}, project / ".claude", policy) == ("", "")


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_a_line_the_guard_passes_is_still_judged_by_the_deny_list(place, host):
    """``cat`` passes the guard inside Codex's folder; the deny-list's credential check
    still refuses reading the store by its path."""
    home, _ = place
    ask = HOSTS[host]
    (home / ".codex" / "auth.json").write_text("{}", encoding="utf-8")
    for cwd in (home / ".codex", home):
        decision, reason = ask("Bash", {"command": "cat .codex/auth.json"}, cwd)
        assert decision == "deny" and "auth file" in reason and GUARD not in reason, reason


def test_the_codex_hook_refuses_a_bare_credential_read_from_inside_codex_s_folder(place):
    """The Codex hook moves into the call's folder, so a bare `auth.json` there is the
    store: the guard lets `cat` by, and credential_read refuses it."""
    home, _ = place
    (home / ".codex" / "auth.json").write_text("{}", encoding="utf-8")
    decision, reason = _codex("Bash", {"command": "cat auth.json"}, home / ".codex")
    assert decision == "deny" and "auth file" in reason, reason
    assert "codex_protected_cwd" not in reason


def test_the_claude_code_hook_refuses_a_relative_write_and_passes_a_read(place):
    _, project = place
    inside = project / ".claude"
    decision, reason = _claude("Write", {"file_path": "settings.json", "content": "x"}, inside)
    assert decision == "deny" and GUARD in reason, reason
    assert _claude("Read", {"file_path": str(inside / "NOTE.txt")}, inside) == ("", "")
    # every other tool is refused there, an absolute path elsewhere included
    decision, _ = _claude("Write", {"file_path": str(project / "a.txt"), "content": "x"}, inside)
    assert decision == "deny"
    decision, _ = _claude("mcp__fs__write_file", {"path": "x"}, inside, policy=lambda t, i: [])
    assert decision == "deny"


def test_an_event_without_a_cwd_is_judged_in_the_process_folder(place, monkeypatch):
    _, project = place
    monkeypatch.chdir(project / ".claude")
    decision, reason = _claude("Bash", {"command": "echo x > settings.json"}, None)
    assert decision == "deny" and GUARD in reason, reason
    assert _claude("Bash", {"command": "cat NOTE.txt"}, None) == ("", "")
    monkeypatch.chdir(project)
    assert _claude("Bash", {"command": "echo x > settings.json"}, None) == ("", "")


def _mark(folder, mark):
    """Make ``folder`` a project top with ``mark``: a ``.git`` folder or a pyproject.toml."""
    folder.mkdir(parents=True, exist_ok=True)
    if mark == ".git":
        (folder / mark).mkdir()
    else:
        (folder / mark).write_text("", encoding="utf-8")


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("mark", [".git", "pyproject.toml"])
def test_a_plain_folder_named_recusal_above_a_project_is_not_the_package(place, host, mark):
    """A CI runner checks a repository named recusal out to ``.../recusal/recusal``, and a
    person may keep projects in a folder named recusal: a folder named recusal with no
    ``__init__.py`` that keeps a project top below it refuses nothing."""
    home, _ = place
    ask = HOSTS[host]
    outer = home / "work" / "recusal"
    for top in (outer / "recusal", outer / "proj"):
        _mark(top, mark)
        (top / "docs").mkdir()
        for cwd in (top, top / "docs"):
            assert _control_cwd.protected_cwd(str(cwd)) is None, cwd
            decision, reason = ask("Bash", {"command": "rm -rf build"}, cwd)
            assert decision == "deny" and GUARD not in reason, (cwd, reason)
            assert ask("Bash", {"command": "git log"}, cwd) == ("", ""), cwd


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("mark", [".git", "pyproject.toml"])
def test_a_marker_planted_inside_the_package_does_not_open_it(place, host, mark):
    """``git init recusal/sub`` from the project root leaves ``recusal/sub/.git``: the walk
    goes on past it to the package, so a write to ``../deny_list.py`` from there is still
    refused. The package inside a checkout, its folders and an installed one are refused
    too."""
    home, _ = place
    ask = HOSTS[host]
    checkout = home / "work" / "recusal" / "recusal"
    _mark(checkout, mark)
    package = checkout / "recusal"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "deny_list.py").write_text("", encoding="utf-8")
    planted = package / "sub"
    _mark(planted, mark)
    deeper = planted / "deeper"
    deeper.mkdir()
    installed = home / "venv" / "lib" / "site-packages" / "recusal"
    installed.mkdir(parents=True)
    for cwd in (package, planted, deeper, installed):
        assert _control_cwd.protected_cwd(str(cwd)) is not None, cwd
        for line in ("echo x > ../deny_list.py", "echo x > x.py", "rm ../deny_list.py", "git log"):
            decision, reason = ask("Bash", {"command": line}, cwd)
            assert decision == "deny" and GUARD in reason, (cwd, line, reason)


def test_the_folder_the_gate_imported_recusal_from_is_refused_whatever_it_holds(
    tmp_path, monkeypatch
):
    """The package folder of the running gate is refused by where it is, not by its name
    or its markers."""
    package = tmp_path / "pkg"
    _mark(package, ".git")
    (package / "pyproject.toml").write_text("", encoding="utf-8")
    (package / "sub").mkdir()
    monkeypatch.setattr(_control_cwd, "__file__", str(package / "_control_cwd.py"))
    for cwd in (package, package / "sub"):
        assert _control_cwd.protected_cwd(str(cwd)) is not None, cwd
    assert _control_cwd.protected_cwd(str(tmp_path)) is None


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_powershell_inside_a_control_folder_is_one_literal_cd_or_nothing(place, host):
    _, project = place
    ask = HOSTS[host]
    inside = project / ".claude"
    for line in ("cd ..", "Set-Location ..", "set-location 'C:\\a b'", "cd C:\\project"):
        assert ask("PowerShell", {"command": line}, inside) == ("", ""), line
    for line in (
        "Get-Content NOTE.txt",
        "ls",
        "cd ..; Remove-Item settings.json",
        "cd $env:TEMP",
        "cd (Get-Location)",
        "cd -Path ..",
        "cd ..\nRemove-Item settings.json",
        'cd ".."',
        "Set-Content settings.json x",
    ):
        decision, reason = ask("PowerShell", {"command": line}, inside, policy=lambda t, i: [])
        assert decision == "deny" and GUARD in reason, (line, reason)


#: PowerShell reads each of these as a single quote, so one closes a path a plain ' opened
#: (Windows PowerShell 5.1 ran the second command of `cd 'a<U+2019>;Write-Output X #'`).
CURLY_QUOTES = ["\u2018", "\u2019", "\u201a", "\u201b"]

#: PowerShell lines the guard refuses for holding a character past printable ASCII.
POWERSHELL_PAST_ASCII = [f"cd 'a{q};Set-Content settings.json x #'" for q in CURLY_QUOTES] + [
    "cd \u2013PassThru ..",
    "cd ..\u200b",
    "Set-Location 'caf\u00e9'",
]


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("line", POWERSHELL_PAST_ASCII)
def test_a_powershell_line_past_printable_ascii_is_refused_inside_a_control_folder(
    place, host, folder, line
):
    _, project = place
    decision, reason = HOSTS[host](
        "PowerShell", {"command": line}, project / folder, policy=lambda t, i: []
    )
    assert decision == "deny" and GUARD in reason, (line, reason)


def test_the_codex_record_keeps_its_finding_and_names_the_guard(place):
    from recusal.audit import AuditLog

    _, project = place
    log = project / "audit.jsonl"
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "echo x > hooks.json"},
        "cwd": str(project / ".git"),
    }
    code = codex.run_codex_hook(
        deny_list_policy(),
        audit=AuditLog(str(log)),
        stdin=io.StringIO(json.dumps(event)),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    action = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])["action"]
    assert code == 2 and action["decided_by"] == "gate:codex_protected_cwd"


def test_the_claude_code_record_names_its_own_check(place):
    from recusal.audit import AuditLog

    _, project = place
    log = project / "audit.jsonl"
    event = {
        "tool_name": "Bash",
        "tool_input": {"command": "echo x > settings.json"},
        "cwd": str(project / ".claude"),
    }
    out = claude_code.run_pretooluse_hook(
        deny_list_policy(),
        audit=AuditLog(str(log)),
        stdin=io.StringIO(json.dumps(event)),
        stdout=io.StringIO(),
    )
    entry = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
    assert out is not None and entry["action"]["decision"] == "deny"
    assert [f["check"] for f in entry["failures"]] == ["claude_code_protected_cwd"]


def test_the_codex_name_for_the_folder_check_still_imports():
    assert codex.protected_cwd is _control_cwd.protected_cwd


# --- the gates `recusal init` writes ---------------------------------------------------


@pytest.fixture(scope="module")
def codex_python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, importable under ``-I``."""
    top = tmp_path_factory.mktemp("guard python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    installed_python.install(top / "v")
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


@pytest.fixture
def gates(place, codex_python):
    """Both installed gates in one project: Claude Code's and Codex's."""
    home, project = place
    assert init(str(project), stdout=io.StringIO()) == 0
    assert codex.init(str(project), python=codex_python, stdout=io.StringIO()) == 0
    return home, project


def _installed(host, home, project, cwd, tool, tool_input, codex_python, started=None):
    """An installed gate's decision for one call: "deny" or "" (no opinion), and its reason."""
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    env["CODEX_HOME"] = str(home / ".codex")
    event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input}
    if cwd is not None:
        event["cwd"] = str(cwd)
    if host == "claude":
        env.update(PATH=installed_python.PATH)
        gate = project / ".claude" / "hooks" / GATE_FILENAME
        argv = [installed_python.EXE, *NO_SITE.split(), str(gate)]
    else:
        event.update(session_id="s", turn_id="t", model="m", permission_mode="default")
        gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
        argv = [codex_python, *codex.interpreter_flags(), str(gate)]
    ran = subprocess.run(
        argv,
        input=json.dumps(event),
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=str(started or cwd),
    )
    if not ran.stdout.strip():
        assert ran.returncode == 0, ran.stderr
        return "", ""
    out = json.loads(ran.stdout)["hookSpecificOutput"]
    return out["permissionDecision"], out.get("permissionDecisionReason", "")


@pytest.mark.parametrize("host", sorted(HOSTS))
@pytest.mark.parametrize("folder", FOLDERS)
def test_the_installed_gate_passes_a_read_alone_and_refuses_the_rest(
    gates, codex_python, host, folder
):
    home, project = gates
    cwd = project / folder
    for line in PASS:
        answer = _installed(host, home, project, cwd, "Bash", {"command": line}, codex_python)
        assert answer == ("", ""), (host, folder, line, answer)
    for line in REFUSED:
        decision, reason = _installed(
            host, home, project, cwd, "Bash", {"command": line}, codex_python
        )
        assert decision == "deny" and GUARD in reason, (host, folder, line, reason)
    for line in POWERSHELL_PAST_ASCII:
        decision, reason = _installed(
            host, home, project, cwd, "PowerShell", {"command": line}, codex_python
        )
        assert decision == "deny" and GUARD in reason, (host, folder, line, reason)


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_the_installed_gate_lets_the_root_write_the_guard_refuses_inside(gates, codex_python, host):
    home, project = gates
    line = {"command": "echo x > settings.json"}
    assert _installed(host, home, project, project, "Bash", line, codex_python) == ("", "")
    decision, reason = _installed(
        host, home, project, project / ".claude", "Bash", line, codex_python
    )
    assert decision == "deny" and GUARD in reason, reason


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_the_installed_gate_still_refuses_a_credential_read_the_guard_passes(
    gates, codex_python, host
):
    home, project = gates
    (home / ".codex" / "auth.json").write_text("{}", encoding="utf-8")
    line = {"command": "cat .codex/auth.json"}
    decision, reason = _installed(host, home, project, home / ".codex", "Bash", line, codex_python)
    assert decision == "deny" and "auth file" in reason and GUARD not in reason, reason
    if host == "codex":
        line = {"command": "cat auth.json"}
        decision, reason = _installed(
            host, home, project, home / ".codex", "Bash", line, codex_python
        )
        assert decision == "deny" and "auth file" in reason and GUARD not in reason, reason


def test_the_installed_claude_code_gate_reads_write_and_read_tools(gates, codex_python):
    home, project = gates
    inside = project / ".claude"
    write = {"file_path": "settings.json", "content": "x"}
    decision, reason = _installed("claude", home, project, inside, "Write", write, codex_python)
    assert decision == "deny" and GUARD in reason, reason
    read = {"file_path": str(inside / "NOTE.txt")}
    assert _installed("claude", home, project, inside, "Read", read, codex_python) == ("", "")


def test_the_installed_claude_code_gate_judges_an_event_without_a_cwd_where_it_runs(
    gates, codex_python
):
    home, project = gates
    line = {"command": "echo x > settings.json"}
    decision, reason = _installed(
        "claude", home, project, None, "Bash", line, codex_python, started=project / ".claude"
    )
    assert decision == "deny" and GUARD in reason, reason
    answer = _installed("claude", home, project, None, "Bash", line, codex_python, started=project)
    assert answer == ("", "")
