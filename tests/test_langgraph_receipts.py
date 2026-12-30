"""An error reply alone cannot tell a caller whether to retry."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "langgraph_receipts.py"


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60
    )


def test_read_without_sdk_never_starts_the_graph():
    proc = subprocess.run(
        [sys.executable, "-S", str(SCRIPT), "--read", "missing"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "optional Hexagon Python SDK" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_missing_graph_explains_what_to_install():
    proc = subprocess.run(
        [sys.executable, "-S", str(SCRIPT)], capture_output=True, text=True, timeout=30
    )
    assert proc.returncode != 0
    assert "langgraph" in proc.stderr.lower()
    assert "Traceback" not in proc.stderr


@pytest.mark.skipif(
    sys.version_info < (3, 10) or importlib.util.find_spec("langgraph") is None,
    reason="requires the optional LangGraph example dependencies on Python 3.10+",
)
def test_two_errors_have_different_receipts():
    result = run()
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        {"case": "normal", "decision": "defer", "reply": "success", "committed": True},
        {"case": "over_limit", "decision": "deny", "reply": "error", "committed": False},
        {"case": "late", "decision": "defer", "reply": "error", "committed": True},
    ]


@pytest.mark.skipif(
    os.environ.get("RECUSAL_TEST_LOCAL_RECEIPTS") != "1",
    reason="requires the optional Hexagon SDK and a disposable local control plane",
)
def test_reopen_recording():
    record = run("--record")
    assert record.returncode == 0, record.stderr
    first = run("--read", record.stdout.strip())
    again = run("--read", record.stdout.strip())
    assert first.returncode == again.returncode == 0, first.stderr + again.stderr
    assert json.loads(first.stdout) == json.loads(again.stdout) == json.loads(run().stdout)
