"""examples/proof-vector (0.23 ruling D-T1): a vector anyone can check.

Its files are the committed spike fixture byte for byte, with no private key among them. The
three commands its README gives print what ``expected/`` holds at the clock ``expected/``
names, 61 minutes after the witness's time; run as the README gives them, on this computer's
clock, they differ from it only where they say how old the witness's cosignature is: the age
line, and the first line of run 3, which says OVERDUE (ruling D-B1). Run 2's first line says
NOT WITNESSED, and its history's MATCHES CHECKPOINT (ruling D-H1). ``sign_your_own.py`` makes
a vector that the same check reads as witnessed under the keys it made, and not under the
published ones."""

import io
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import _signing
from recusal.__main__ import audit_check_command, main

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "examples" / "proof-vector"
FIXTURES = Path(__file__).parent / "fixtures"
KEYS = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
WITNESS_TIME = 1797121126  # the witness's cosignature time in tlog_spike_pq_C31.cosigned
NOW = WITNESS_TIME + 61 * 60
DASH = chr(0x2014)
needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")

FILES = {
    "README.md",
    "audit.jsonl",
    "checkpoint.cosigned",
    "checkpoint.log-signed",
    "log.vkey",
    "witness.vkey",
    "sign_your_own.py",
    "expected/1-witnessed.txt",
    "expected/2-witness-missing.txt",
    "expected/3-overdue.txt",
}
EXPECTED = ["1-witnessed.txt", "2-witness-missing.txt", "3-overdue.txt"]
CODES = [0, 2, 2]


def test_the_vector_holds_these_files_and_no_private_key():
    found = {
        path.relative_to(VECTOR).as_posix()
        for path in VECTOR.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    assert found == FILES
    for name in FILES:
        assert b"PRIVATE+KEY" not in (VECTOR / name).read_bytes(), name


def test_the_files_are_the_committed_fixture_byte_for_byte():
    assert (VECTOR / "audit.jsonl").read_bytes() == (
        FIXTURES / "tlog_spike_pq_audit.jsonl"
    ).read_bytes()
    cosigned = (FIXTURES / "tlog_spike_pq_C31.cosigned").read_bytes()
    assert (VECTOR / "checkpoint.cosigned").read_bytes() == cosigned
    lines = cosigned.decode("utf-8").split("\n")
    witness = [line for line in lines if line.startswith(f"{DASH} customer.example/witness-mldsa ")]
    assert len(witness) == 1
    log_signed = "\n".join(line for line in lines if line != witness[0]).encode("utf-8")
    assert (VECTOR / "checkpoint.log-signed").read_bytes() == log_signed
    assert (VECTOR / "log.vkey").read_bytes() == (KEYS["log_pq"] + "\n").encode("ascii")
    assert (VECTOR / "witness.vkey").read_bytes() == (KEYS["w_mldsa"] + "\n").encode("ascii")


def _readme_runs():
    """The README's bash commands, each with the comment line above it."""
    text = (VECTOR / "README.md").read_text(encoding="utf-8")
    lines = text.split("```bash\n", 1)[1].split("```", 1)[0].splitlines()
    return [(lines[i - 1], line) for i, line in enumerate(lines) if line.startswith("recusal ")]


def _argv(command):
    """A README command's arguments as bash passes them: "$(cat FILE)" is FILE's text, its
    line end dropped."""
    words = []
    for word in shlex.split(command)[1:]:
        cat = re.fullmatch(r"\$\(cat (\S+)\)", word)
        words.append(
            (VECTOR / cat.group(1)).read_text(encoding="utf-8").rstrip("\n") if cat else word
        )
    return words


def _given(argv):
    """The same arguments for audit_check_command, which takes a clock."""
    assert argv[:2] == ["audit", "check"]
    given = {"keys": [], "witnesses": []}
    flags = {"--checkpoint-file": "checkpoint_file", "--key": "keys", "--witness": "witnesses",
             "--max-age": "max_age"}  # fmt: skip
    for flag, value in zip(argv[3::2], argv[4::2]):
        name = flags[flag]
        if isinstance(given.get(name), list):
            given[name].append(value)
        else:
            given[name] = value
    assert len(argv) % 2 == 1
    return argv[2], given


def test_the_readme_gives_three_runs_and_the_exit_code_of_each():
    runs = _readme_runs()
    assert len(runs) == 3
    for (comment, _), code in zip(runs, CODES):
        assert comment.startswith("# ") and comment.endswith(f"exit {code}")


@needs_signing
@pytest.mark.parametrize("index", [0, 1, 2])
def test_each_run_prints_what_expected_holds_at_its_clock(monkeypatch, capsys, index):
    monkeypatch.chdir(VECTOR)
    log, given = _given(_argv(_readme_runs()[index][1]))
    code = audit_check_command(log, now=NOW, **given)
    out = capsys.readouterr().out
    assert code == CODES[index]
    assert out.encode("utf-8") == (VECTOR / "expected" / EXPECTED[index]).read_bytes()


@needs_signing
@pytest.mark.parametrize("index", [0, 1, 2])
def test_each_run_on_this_computer_s_clock_differs_only_where_it_says_the_age(
    monkeypatch, capsys, index
):
    monkeypatch.chdir(VECTOR)
    code = main(_argv(_readme_runs()[index][1]))
    out = capsys.readouterr().out.splitlines()
    expected = (VECTOR / "expected" / EXPECTED[index]).read_text(encoding="utf-8").splitlines()
    assert code == CODES[index] and len(out) == len(expected)
    assert expected[0].startswith("OVERDUE: ") == (index == 2)  # run 3 leads with it (D-B1)
    # run 2's witness did not cosign: NOT WITNESSED leads, and its history is never VERIFIED
    assert expected[0].startswith("NOT WITNESSED: ") == (index == 1)  # (D-H1)
    assert expected[1].startswith("MATCHES CHECKPOINT: ") == (index == 1)
    for line, held in zip(out, expected):
        if held.startswith("age: ") and "old by the time given" in held:
            stem = held.split(" old by the time given")[0].rsplit(": ", 1)[0]
            assert line.startswith(stem + ": ") and " old by this computer's clock" in line
            assert line.endswith(held.rsplit("; ", 1)[1])
        elif held.startswith("OVERDUE: ") and " old by the time given" in held:
            stem, tail = held.split(" old by the time given")
            assert line.startswith(stem.rsplit(", ", 1)[0] + ", ")
            assert line.endswith(" old by this computer's clock" + tail)
        else:
            assert line == held


@needs_signing
def test_without_the_keys_named_nothing_is_trusted(monkeypatch, capsys):
    monkeypatch.chdir(VECTOR)
    code = main(["audit", "check", "audit.jsonl", "--checkpoint-file", "checkpoint.cosigned"])
    first = capsys.readouterr().out.splitlines()[0]
    assert code == 2 and "checkpoint not_checked" in first


def _sign_your_own(tmp_path, *python):
    temp = tmp_path / "temp"
    temp.mkdir()
    env = dict(os.environ, TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp))
    out = tmp_path / "mine"
    run = subprocess.run([sys.executable, "-B", *python, str(VECTOR / "sign_your_own.py"),
                          str(out)], capture_output=True, text=True, env=env, timeout=120)  # fmt: skip
    return run, out, temp


@needs_signing
def test_a_vector_of_your_own_is_witnessed_under_your_keys_and_no_others(tmp_path):
    run, out, temp = _sign_your_own(tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "checkpoint witnessed" in run.stdout and run.stderr == ""
    assert sorted(p.name for p in out.iterdir()) == [
        "audit.jsonl",
        "audit.jsonl.lock",
        "checkpoint.cosigned",
        "log.vkey",
        "witness.vkey",
    ]
    for path in out.iterdir():
        assert b"PRIVATE+KEY" not in path.read_bytes(), path.name
    assert list(temp.iterdir()) == []  # the disposable keys are gone
    mine = [
        (out / f"{name}.vkey").read_text(encoding="utf-8").strip() for name in ("log", "witness")
    ]
    cp = str(out / "checkpoint.cosigned")
    code = audit_check_command(str(out / "audit.jsonl"), checkpoint_file=cp, keys=mine[:1],
                               witnesses=mine[1:], as_json=True, stdout=io.StringIO())  # fmt: skip
    assert code == 0
    published = audit_check_command(str(out / "audit.jsonl"), checkpoint_file=cp,
                                    keys=[KEYS["log_pq"]], witnesses=[KEYS["w_mldsa"]],
                                    stdout=io.StringIO())  # fmt: skip
    assert published == 2


_BLOCKED = (
    "import runpy, sys\n"
    "class Refuse:\n"
    "    def find_spec(self, name, path=None, target=None):\n"
    "        if name == 'cryptography' or name.startswith('cryptography.'):\n"
    "            raise ImportError('blocked: ' + name)\n"
    "sys.meta_path.insert(0, Refuse())\n"
    "sys.argv = sys.argv[1:]\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)


def test_without_the_extra_nothing_is_made(tmp_path):
    run, out, temp = _sign_your_own(tmp_path, "-c", _BLOCKED)
    assert run.returncode == 2, run.stdout + run.stderr
    assert 'pip install "recusal[witness]"' in run.stdout
    assert not out.exists() and list(temp.iterdir()) == []


def test_an_existing_folder_is_left_as_it_was(tmp_path):
    (tmp_path / "mine").mkdir()
    (tmp_path / "mine" / "keep.txt").write_text("mine\n", encoding="utf-8")
    run, out, _ = _sign_your_own(tmp_path)
    assert run.returncode == 2 and "exists" in run.stdout
    assert [p.name for p in out.iterdir()] == ["keep.txt"]
