"""``recusal key generate`` (0.23): a new key file, its verifier key printed on the last line,
nothing written when it is refused, and the private key never printed. A log's key and a
witness's key made by the command carry a checkpoint through delivery to ``audit check
--witness`` (the keys of tests/test_checkpoint_witness.py, made here by the command)."""

import io
import json
import os
import sys
from pathlib import Path

import pytest

from recusal import _signing
from recusal.__main__ import audit_check_command, main
from recusal.audit import AuditLog
from recusal.evidence import Finding, compute_verdict
from recusal.tlog_deliver import deliver_checkpoint
from recusal.tlog_witness import TreeWitness

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")
LOG = "acme.example/recusal-audit/v1/agents-eu1"
WITNESS = "customer.example/w1"
PASS = compute_verdict([Finding.ok("ok")])


@pytest.fixture
def no_cryptography(monkeypatch):
    """cryptography made unimportable, as on an install without the witness extra."""
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "cryptography", None)


def _generate(capsys, *argv):
    code = main(["key", "generate", *argv])
    return code, capsys.readouterr().out


def _seed_text(path):
    """The base64 part of a key file's line: the type byte and the private seed."""
    return Path(path).read_text(encoding="utf-8").rstrip("\n").split("+", 4)[4]


@needs_signing
@pytest.mark.parametrize(
    "flags, algorithm, type_",
    [((), "ML-DSA-44", 0x06), (("--algorithm", "Ed25519"), "Ed25519", 0x01)],
)
def test_a_new_key_file_and_its_verifier_key_on_the_last_line(
    tmp_path, capsys, flags, algorithm, type_
):
    path = tmp_path / "log.key"
    code, out = _generate(capsys, LOG, "--out", str(path), *flags)
    lines = out.splitlines()
    vkey = lines[-1]
    key = _signing.parse_key(vkey)
    assert code == 0 and (key.name, key.type) == (LOG, type_)
    assert _signing.load_key(str(path)).vkey == vkey  # the file holds the key it names
    assert lines[0] == f"made a new {algorithm} key named {LOG}, key ID {key.key_id.hex()}"
    if os.name == "nt":
        assert "Windows does not enforce" in lines[1] and "neither sets nor checks" in lines[1]
    else:
        assert "owner-only (mode 0600)" in lines[1]
        assert path.stat().st_mode & 0o777 == 0o600
    assert lines[1].startswith(f"private key: in {path}, a new file, ")
    assert lines[2].startswith("verifier key (public: ") and len(lines) == 4
    assert _seed_text(path) not in out


@needs_signing
def test_the_json_names_the_key_and_carries_no_private_part(tmp_path, capsys):
    path = tmp_path / "w.key"
    code, out = _generate(capsys, WITNESS, "--out", str(path), "--json")
    payload = json.loads(out)
    assert code == 0 and set(payload) == {
        "name",
        "algorithm",
        "key_id",
        "key_file",
        "key_file_access",
        "verifier_key",
        "exit_code",
    }
    key = _signing.parse_key(payload["verifier_key"])
    if os.name == "nt":
        assert payload["key_file_access"].startswith("made with mode 0600, which Windows does")
    else:
        assert payload["key_file_access"] == "owner-only (mode 0600)"
    assert (payload["name"], payload["algorithm"], payload["key_id"], payload["exit_code"]) == (
        WITNESS,
        "ML-DSA-44",
        key.key_id.hex(),
        0,
    )
    assert payload["key_file"] == str(path)
    assert _signing.load_key(str(path)).vkey == payload["verifier_key"]
    assert _seed_text(path) not in out


@needs_signing
def test_an_existing_file_is_never_written_over(tmp_path, capsys):
    path = tmp_path / "log.key"
    path.write_bytes(b"what was there\n")
    code, out = _generate(capsys, LOG, "--out", str(path))
    assert code == 2 and path.read_bytes() == b"what was there\n"
    assert out == (
        f"FAIL (failed closed) - no key was made: {path} exists, and a key file is never "
        "written over\n"
    )


@needs_signing
def test_a_folder_that_is_not_there_is_refused(tmp_path, capsys):
    path = tmp_path / "absent" / "log.key"
    code, out = _generate(capsys, LOG, "--out", str(path))
    assert code == 2 and "no key was made: cannot create" in out
    assert not path.parent.exists()


def test_without_the_extra_it_fails_closed_and_writes_nothing(no_cryptography, tmp_path, capsys):
    path = tmp_path / "log.key"
    code, out = _generate(capsys, LOG, "--out", str(path), "--json")
    payload = json.loads(out)
    assert code == 2 and payload["failed_closed"] is True and payload["exit_code"] == 2
    assert payload["message"].startswith("no key was made: ")
    assert 'pip install "recusal[witness]"' in payload["message"]
    assert not path.exists()


@pytest.mark.parametrize("name", ["", "acme example/log", "acme+example/log", "x" * 256])
def test_a_name_no_log_or_witness_may_have_is_refused(tmp_path, capsys, name):
    path = tmp_path / "log.key"
    code, out = _generate(capsys, name, "--out", str(path))
    assert code == 2 and out.startswith("FAIL (failed closed) - no key was made: the key name ")
    assert not path.exists()


def test_the_key_file_is_named_and_the_algorithm_is_one_recusal_makes(tmp_path, capsys):
    for argv in ([LOG], [LOG, "--out", str(tmp_path / "k"), "--algorithm", "RSA"]):
        with pytest.raises(SystemExit) as stopped:
            main(["key", "generate", *argv])
        assert stopped.value.code == 2
    assert not (tmp_path / "k").exists()
    assert main(["key"]) == 2


@needs_signing
def test_keys_the_command_made_carry_a_checkpoint_to_witnessed(tmp_path, capsys):
    """The log's key signs through delivery, the witness's key cosigns, and audit check with
    the two printed verifier keys reads the checkpoint as witnessed."""
    keys = {}
    for role, name in (("log", LOG), ("w", WITNESS)):
        path = str(tmp_path / f"{role}.key")
        code, out = _generate(capsys, name, "--out", path)
        assert code == 0
        keys[role] = (path, out.splitlines()[-1])
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for i in range(5):
        log.append(PASS, action={"tool": "Bash", "n": i})
    witness = TreeWitness(
        str(tmp_path / "witness"),
        sign=_signing.load_key(keys["w"][0]).sign,
        logs={LOG: _signing.trusts([keys["log"][1]])},
    )
    done = deliver_checkpoint(
        str(tmp_path / "audit.jsonl"), LOG, witness.add_checkpoint, key_files=[keys["log"][0]]
    )
    checkpoint = tmp_path / "cosigned.checkpoint"
    checkpoint.write_text(done.note + done.cosignature, encoding="utf-8", newline="\n")
    out = io.StringIO()
    code = audit_check_command(str(tmp_path / "audit.jsonl"), checkpoint_file=str(checkpoint),
                               keys=[keys["log"][1]], witnesses=[keys["w"][1]], as_json=True,
                               stdout=out)  # fmt: skip
    payload = json.loads(out.getvalue())
    assert payload["anchor"]["status"] == "witnessed" and code == 0
    assert [(r["name"], r["status"]) for r in payload["anchor"]["required"]] == [
        (WITNESS, "verified")
    ]
    assert _signing.parse_key(keys["log"][1]).type == 0x06
