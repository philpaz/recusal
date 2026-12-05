"""Review round twenty-three of the Codex hook: a bash pattern is matched without
backtracking, so no single match can hold the gate past its time; bash's `${f/x/y}` and the
other parameter forms are worked out as bash 5.2 works them out (each expected value below is
bash's own output); the gate's time covers the audit record too."""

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


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


def _checks(command):
    return [f.check for f in _findings(command)]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".codex").mkdir()
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: no match backtracks -------------------------------------------------------------


@pytest.mark.parametrize("kind", ["%", "%%", "#", "##", "/", "//", "/#", "/%"])
def test_a_pattern_of_many_stars_is_matched_in_linear_time(kind):
    op = kind + "*a" * 31 + "b" + ("/X" if kind.startswith("/") else "")
    started = time.monotonic()
    assert deny_list._bash_parameter("a" * 1024, op) == "a" * 1024
    assert time.monotonic() - started < 2


def test_a_replacing_form_on_a_value_past_the_limit_is_refused():
    with pytest.raises(deny_list._TooManyNames):
        deny_list._bash_parameter("a" * (deny_list._PARAMETER_CHARS + 1), "//a/b")
    # prefix and suffix forms are linear and read any length
    assert deny_list._bash_parameter("a" * 4096 + "b", "%b") == "a" * 4096


def test_a_replacing_form_past_its_deadline_is_refused():
    with pytest.raises(deny_list._TooManyNames):
        deny_list._bash_parameter("abc", "//b/x", deadline=time.monotonic() - 1)


def test_many_long_replacing_copies_stop_at_the_lines_deadline(project, monkeypatch):
    # 240 copies, each a replacing form on a 1,000-letter item: read in turn they would take
    # far past the deadline; each one checks it
    monkeypatch.setattr(deny_list, "_READ_SECONDS", 1.0)
    long = "a" * 1000
    line = (
        "for g in "
        + " ".join(str(i) for i in range(80))
        + f"; do for f in {long} {long} {long}; do echo $g ${{f//*a*a*a*a*a*a*a*a*b/X}}; done; done"
    )
    started = time.monotonic()
    assert "too_many_names" in _checks(line)
    assert time.monotonic() - started < 8


def test_the_line_that_stalled_the_regex_is_refused_at_once(project, dots):
    line = "rm -rf ~; for f in " + "a" * 60 + "; do echo ${f%" + "*a" * 7 + "b}; done"
    started = time.monotonic()
    assert "destructive_command" in _checks(line)
    assert time.monotonic() - started < 10


_GATE = """
import sys, time
sys.path.insert(0, {root!r})
from recusal import codex
from recusal.deny_list import deny_list_policy
codex._GATE_SECONDS = {seconds}
{patch}
sys.exit(codex.run_codex_hook(deny_list_policy(){audit}))
"""


def _run_gate(tmp_path, command, seconds=45.0, patch="", audit=""):
    gate = tmp_path / "gate.py"
    gate.write_text(
        _GATE.format(root=ROOT, seconds=seconds, patch=patch, audit=audit), encoding="utf-8"
    )
    event = {
        "session_id": "s",
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }
    started = time.monotonic()
    ran = subprocess.run(
        [sys.executable, str(gate)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
        timeout=120,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    return ran, time.monotonic() - started


def test_the_gate_refuses_the_stalling_line_well_inside_its_time(tmp_path):
    line = "rm -rf ~; for f in " + "a" * 60 + "; do echo ${f%" + "*a" * 8 + "b}; done"
    ran, took = _run_gate(tmp_path, line)
    assert ran.returncode == 2, ran.stderr
    assert "destructive" in json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert took < 20


def test_the_gates_time_covers_the_audit_record(tmp_path):
    # an audit record that cannot be written (a lock held elsewhere) is refused at the
    # gate's time, not after the lock's own wait
    patch = "codex._record = lambda *a, **k: time.sleep(60)"
    audit = f", audit=__import__('recusal.audit').audit.AuditLog({str(tmp_path / 'a.jsonl')!r})"
    ran, took = _run_gate(tmp_path, "ls", seconds=1.0, patch=patch, audit=audit)
    assert ran.returncode == 2, ran.stderr
    reason = json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "not judged within 1 seconds" in reason
    assert took < 20


# --- 2: bash's own answers ----------------------------------------------------------------

# (value, operator, bash 5.2.37's output)
BASH = [
    ("aa", "//*/X", "X"),
    ("", "/*/X", "X"),
    ("", "/#/X", "X"),
    ("abc", "//x*/Y", "abc"),
    ("abc", "/b/[&]", "a[b]c"),
    ("abc", "/b/\\&", "a&c"),
    ("abc", "/b/\\\\", "a\\c"),
    ("abc", "/b/\\x", "axc"),
    ("abc", "//?/&&", "aabbcc"),
    ("a/b", "/\\//_", "a_b"),
    ("a/b", "//\\//", "ab"),
    ("abc", "/%/X", "abcX"),
    ("abc", "/#/X", "Xabc"),
    ("abc", "/", "abc"),
    ("abc", "//", "abc"),
    ("a1b2", "//[[:digit:]]/_", "a_b_"),
    ("a1b2", "//[![:digit:]]/_", "_1_2"),
    ("aB-", "//[[:upper:]-]/_", "a__"),
    ("a]b", "//[]]/_", "a_b"),
    ("a]b", "//[!]]/_", "a]b"),
    ("abc", ":-1", "abc"),
    ("abc", ": -1", "c"),
    ("abc", ":(-1)", "c"),
    ("abc", ":1:-1", "b"),
    ("abc", ": -9", ""),
    ("", ":-x", "x"),
    ("", ":+x", ""),
    ("", "-x", ""),
    ("v", "+x", "x"),
    ("aBc", "@U", "ABC"),
    ("aBc", "@u", "ABc"),
    ("aBc", "@L", "abc"),
    ("aBc", "~", "ABc"),
    ("aBc", "~~", "AbC"),
    ("abc", "^^[ab]", "ABc"),
    ("abc", "^b", "abc"),
    ("abc", "^a", "Abc"),
    ("ABC", ",,[AB]", "abC"),
    (".git", "@Q", "'.git'"),
    ("aXbXc", "/X*/-", "a-"),
    ("aXbXc", "%X*", "aXb"),
    ("aXbXc", "%%X*", "a"),
    ("aXbXc", "#*X", "bXc"),
    ("aXbXc", "##*X", "c"),
    ("aXbXc", "/%X*/-", "a-"),
    ("aXbXc", "/#*X/-", "-c"),
    ("abc", "//[a-b]/&&", "aabbc"),
    ("a.b", "/\\./&", "a.b"),
    ("a*b", "/\\*/-", "a-b"),
    ("abc", "/b/x/y", "ax/yc"),
]


@pytest.mark.parametrize("value,op,expected", BASH)
def test_each_form_gives_what_bash_gives(value, op, expected):
    assert deny_list._bash_parameter(value, op) == expected


@pytest.mark.parametrize(
    "command",
    [
        "for f in .gi; do cp a ${f/i/&t}/hooks/pre-commit; done",
        "for f in .gt; do cp a ${f/g/&i}/hooks/pre-commit; done",
        "for f in g; do cp a .${f/g/&it}/hooks/pre-commit; done",
        "for f in .g/it; do cp a ${f/\\//}/hooks/pre-commit; done",
        "for f in .gi; do cp a ${f/%/t}/hooks/pre-commit; done",
        "for f in it; do cp a ${f/#/.g}/hooks/pre-commit; done",
        "for f in .g1t; do cp a ${f//[[:digit:]]/i}/hooks/pre-commit; done",
        "for f in .git; do cp a ${f:-1}/hooks/pre-commit; done",
        "for f in .GIT; do cp a ${f@L}/hooks/pre-commit; done",
        "for f in .GIT; do cp a ${f~~}/hooks/pre-commit; done",
    ],
)
def test_a_name_bash_works_out_is_refused(project, dots, command):
    assert "self_protection" in _checks(command) or _findings(command), command


@pytest.mark.parametrize(
    "command",
    [
        "for f in *.tar.gz; do tar xzf $f -C ${f%%.*}; done",
        "for f in src/*.py; do cp $f ${f/src/build}; done",
        "for f in a.txt b.txt; do mv $f ${f/%.txt/.md}; done",
        "for f in a b; do echo ${f:-none} ${f@U}; done",
        "for d in 1 2 3; do echo ${d//[[:digit:]]/n}; done",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
