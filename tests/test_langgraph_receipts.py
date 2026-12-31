"""An error reply alone cannot tell a caller whether to retry."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "langgraph_receipts.py"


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
    result = subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        {"case": "normal", "decision": "defer", "reply": "success", "committed": True},
        {"case": "over_limit", "decision": "deny", "reply": "error", "committed": False},
        {"case": "late", "decision": "defer", "reply": "error", "committed": True},
    ]
