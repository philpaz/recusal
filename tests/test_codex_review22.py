"""Review round twenty-two of the Codex hook: the gate process refuses a call it has not
judged in its time and ends, whatever the policy is still doing; a loop copy past the length
limit is refused, not read; one deadline for every command value of a call; a quote the
shell does not read as one opens no blank; bash's `${f%x}`, `${f#x}` and `${f/x/y}` are
worked out on each item."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy

ROOT = str(Path(__file__).resolve().parents[1])


def _findings(command, tool="Bash", payload=None):
    return deny_list_policy()(tool, payload if payload is not None else {"command": command})


def _refused(command):
    return bool(_findings(command))


def _checks(command):
    return [f.check for f in _findings(command)]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: the gate process answers in its time ---------------------------------------------

_GATE = """
import sys, time
sys.path.insert(0, {root!r})
from recusal import codex
codex._GATE_SECONDS = {seconds}
def policy(tool_name, tool_input):
    time.sleep({sleep})
    return []
sys.exit(codex.run_codex_hook(policy))
"""


def _run_gate(tmp_path, seconds, sleep):
    gate = tmp_path / "gate.py"
    gate.write_text(_GATE.format(root=ROOT, seconds=seconds, sleep=sleep), encoding="utf-8")
    event = {
        "session_id": "s",
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
    started = time.monotonic()
    ran = subprocess.run(
        [sys.executable, str(gate)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
        timeout=60,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    return ran, time.monotonic() - started


def test_a_call_not_judged_in_time_is_refused_and_the_gate_ends(tmp_path):
    ran, took = _run_gate(tmp_path, seconds=1.0, sleep=30)
    assert ran.returncode == 2, ran.stderr
    out = json.loads(ran.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "not judged within 1 seconds" in out["permissionDecisionReason"]
    assert took < 20


def test_a_call_judged_in_time_is_answered_once_and_not_held(tmp_path):
    ran, took = _run_gate(tmp_path, seconds=8.0, sleep=0)
    assert ran.returncode == 0 and ran.stdout == "", (ran.stdout, ran.stderr)
    assert took < 5  # the watchdog's timer does not hold the process open


def test_the_gate_time_is_inside_codexs_hook_limit():
    from recusal import codex

    assert codex._GATE_SECONDS + 10 <= codex.HOOK_TIMEOUT


# --- 2: a loop copy past the limit --------------------------------------------------------


def test_a_loop_copy_past_the_limit_is_refused_quickly(project, dots):
    command = "rm -rf ~; for f in " + "a" * 140 + "; do : " + "$f" * 1000 + "x{; done"
    started = time.monotonic()
    checks = _checks(command)
    assert "destructive_command" in checks and "too_many_names" in checks
    assert time.monotonic() - started < 10


# --- 3: one deadline for every command value of a call -------------------------------------


def test_every_command_value_of_a_call_shares_one_judging_time(project, monkeypatch):
    # a clock that moves only when a reading is judged: each value alone stays inside the
    # judging time, three of them together do not
    now, read = [1000.0], []
    judge = deny_list.analyze_command

    def slow_judge(*args, **kwargs):
        now[0] += 1.0
        read.append(args[0])
        return judge(*args, **kwargs)

    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list, "analyze_command", slow_judge)
    monkeypatch.setattr(deny_list, "_JUDGE_SECONDS", 4.5)
    one = {"jobs": [{"command": "for f in a b; do echo $f; done"}]}
    assert [f.check for f in _findings(None, tool="mcp__sh__run", payload=one)] == []
    three = {"jobs": [{"command": f"for f in a b; do echo $f{i}; done"} for i in range(3)]}
    checks = [f.check for f in _findings(None, tool="mcp__sh__run", payload=three)]
    assert checks == ["too_slow_to_judge"]
    # stopped at a look while the second is judged: the third is never read, as it would be
    # with a clock of its own for each value and the call's looked at only as judging ends
    assert any("$f1" in line for line in read) and not any("$f2" in line for line in read)


# --- 4: quotes the shell does not read as quotes ----------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'echo \\"; for f in x";"y .c?dex; do cp evil.json $f/hooks.json; done #\\"',
        "echo \\'; for f in x';'y .c?dex; do cp evil.json $f/hooks.json; done #\\'",
    ],
)
def test_an_escaped_quote_opens_no_blank(project, dots, command):
    assert _refused(command), command


def test_cmd_reads_no_single_quote_as_a_quote(project, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    line = "echo it's & for /d %d in (\"a)b\" .c?dex) do copy /y evil.json %d\\hooks.json & rem '"
    assert any(".c?dex\\hooks.json" in c for c in deny_list._loop_words(line))


# --- 5: bash's parameter operators --------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in .cXdex; do cp evil.json ${f/X/o}/hooks.json; done",
        "for f in .codexX; do cp evil.json ${f%X}/hooks.json; done",
        "for f in .codexXX; do cp evil.json ${f%%X*}/hooks.json; done",
        "for f in .cXoXdex; do cp evil.json ${f//X}/hooks.json; done",
        "for f in X.codex; do cp evil.json ${f#X}/hooks.json; done",
        "for f in XY.codex; do cp evil.json ${f##*Y}/hooks.json; done",
        "for f in .CODEX; do cp evil.json ${f,,}/hooks.json; done",
    ],
)
def test_bash_parameter_operators_are_worked_out(project, dots, command):
    assert _refused(command), command


def test_the_parameter_operators_on_their_own():
    word = deny_list._bash_parameter
    assert word("a.cXdex", "/X/o") == "a.codex"
    assert word("aXbXc", "//X") == "abc"
    assert word("aXbXc", "/X/-") == "a-bXc"  # one `/`: the first match only
    assert word("file.tar.gz", "%.*") == "file.tar"
    assert word("file.tar.gz", "%%.*") == "file"
    assert word("a/b/c", "#*/") == "b/c"
    assert word("a/b/c", "##*/") == "c"
    assert word("Ab", "^^") == "AB" and word("Ab", ",,") == "ab"
    assert word("abc", ":1") == "bc" and word("abc", ":1:1") == "b"
    assert word("abc", ":-x") == "abc"


# --- ordinary lines pass ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in *.tar.gz; do tar xzf $f -C ${f%%.*}; done",
        "for f in src/*.py; do cp $f ${f/src/build}; done",
        'echo "it\'s fine"; for i in 1 2; do echo $i; done',
        "for f in a b; do echo ${f^^}; done",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
