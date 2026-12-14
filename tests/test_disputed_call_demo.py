"""examples/disputed_call_demo.py (0.23 ruling D-W2): the one run, from the hook through a
witness outage and reconnection to the customer's check, here against this checkout. The
script checks each of its 25 results against its story and exits 1 if any differs; the test
holds it to every one, to its nine steps in order, and to leaving no private key behind."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import _signing

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "disputed_call_demo.py"
needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")


def _run(tmp_path, *args):
    temp = tmp_path / "temp"
    temp.mkdir()
    env = dict(os.environ, TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp), PYTHONPATH=str(ROOT))
    run = subprocess.run([sys.executable, "-B", str(DEMO), *args], cwd=tmp_path, env=env,
                         capture_output=True, text=True, encoding="utf-8", timeout=300)  # fmt: skip
    return run, temp


@needs_signing
def test_the_story_runs_and_every_result_is_as_expected(tmp_path):
    out = tmp_path / "run"
    run, temp = _run(tmp_path, str(out))
    assert run.returncode == 0, run.stdout[-4000:] + run.stderr
    assert "NOT AS EXPECTED" not in run.stdout and run.stdout.count("[as expected]") == 25
    steps = [line.split(".")[0] for line in run.stdout.splitlines() if line.startswith("=== ")]
    assert steps == [f"=== {n}" for n in range(1, 10)] + ["=== result"]
    assert f"imported from {ROOT / 'recusal'}" in run.stdout
    assert run.stdout.rstrip().endswith(
        "every result as expected; the private keys are removed with their temporary folder"
    )
    for page in ("during-outage.html", "after-reconnection.html"):
        assert (out / page).is_file()
    for path in out.rglob("*"):
        if path.is_file():
            assert b"PRIVATE+KEY" not in path.read_bytes(), path.name
    assert list(temp.iterdir()) == []


def _module(monkeypatch):
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec = importlib.util.spec_from_file_location("recusal_disputed_call_demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_result_not_as_expected_is_named_and_fails_the_run(monkeypatch, capsys, tmp_path):
    """The script's own check, shown able to fail: a result not as expected is named, and
    the run exits 1."""
    demo = _module(monkeypatch)
    run = demo.Demo(tmp_path, tmp_path)
    run.expect("held", True)
    run.expect("not held", False)
    assert run.failures == ["not held"]
    assert demo._result(run.failures) == 1
    out = capsys.readouterr().out
    assert (
        "[NOT AS EXPECTED] not held" in out and "1 result(s) not as expected:\n  - not held" in out
    )
    assert demo._result([]) == 0
    assert capsys.readouterr().out.endswith(
        "every result as expected; the private keys are removed with their temporary folder\n"
    )


def test_an_existing_folder_is_left_as_it_was(tmp_path):
    (tmp_path / "run").mkdir()
    run, _ = _run(tmp_path, str(tmp_path / "run"))
    assert run.returncode == 2 and "exists" in run.stdout
    assert list((tmp_path / "run").iterdir()) == []


def test_without_a_folder_it_says_how_to_run(tmp_path):
    run, _ = _run(tmp_path)
    assert run.returncode == 2 and "python examples/disputed_call_demo.py NEW_FOLDER" in run.stdout
