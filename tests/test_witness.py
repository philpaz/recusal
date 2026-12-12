"""0.23 design, section 4 (`_internal/recusal-023-design-2026-12-12.md`): the witness signs a
checkpoint only for a submission that EXTENDS the last one it accepted for that deployment,
so its statement shows continuity, not mere receipt. A retry of the same submission gets the
same statement; a fork, a rewrite, a gap or a replay is refused and the refusal is kept; the
customer fetches the latest checkpoint from the witness, not from the operator.

The signature scheme is open for Sunday's review: the witness takes a ``sign`` function, and
these tests use a stand-in that marks what was signed. Written before the code."""

import json

import pytest

from recusal.audit import GENESIS, AuditLog, load
from recusal.checkpoint import Checkpoint, verify_through
from recusal.evidence import Finding, compute_verdict
from recusal.witness import Witness, WitnessRefusal

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])


def _sign(statement: bytes) -> str:
    return "signed:" + str(len(statement))


def _entries(folder, n, verdict=PASS):
    folder.mkdir(exist_ok=True)
    log = AuditLog(str(folder / "audit.jsonl"))
    for i in range(n):
        log.append(verdict, action={"call": i})
    return load(str(folder / "audit.jsonl"))


@pytest.fixture
def witness(tmp_path):
    return Witness(str(tmp_path / "witness"), sign=_sign)


def test_a_new_deployment_starts_at_the_empty_chain(witness):
    latest = witness.latest("d1")
    assert (latest.length, latest.last_hash) == (0, GENESIS) and latest.statement is None


def test_a_submission_that_extends_the_chain_is_signed_and_becomes_the_latest(witness, tmp_path):
    entries = _entries(tmp_path / "log", 3)
    signed = witness.submit("d1", entries)
    assert (signed.length, signed.last_hash) == (3, entries[2]["hash"])
    statement = json.loads(signed.statement)
    assert statement["deployment"] == "d1" and statement["length"] == 3
    assert statement["previous"] is None and signed.signature == _sign(signed.statement)
    assert witness.latest("d1") == signed
    # the customer's verifier reads it as a checkpoint
    check = verify_through(entries, Checkpoint(signed.length, signed.last_hash))
    assert check.status == "verified" and check.through == 3


def test_the_next_submission_must_continue_from_the_last_accepted_entry(witness, tmp_path):
    entries = _entries(tmp_path / "log", 5)
    first = witness.submit("d1", entries[:3])
    second = witness.submit("d1", entries[3:])  # only the new entries
    assert second.length == 5 and json.loads(second.statement)["previous"] == first.checkpoint_id


def test_a_retry_of_the_same_submission_gets_the_same_statement(witness, tmp_path):
    entries = _entries(tmp_path / "log", 3)
    first = witness.submit("d1", entries)
    assert witness.submit("d1", entries) == first


def test_a_rewritten_history_is_refused_and_the_refusal_kept(witness, tmp_path):
    entries = _entries(tmp_path / "log", 3)
    witness.submit("d1", entries)
    other = _entries(tmp_path / "forged", 4, FAIL)  # a different chain from genesis
    with pytest.raises(WitnessRefusal, match="does not extend"):
        witness.submit("d1", other)
    assert witness.latest("d1").length == 3
    assert [r["reason"] for r in witness.refusals("d1")] == ["does not extend"]


def test_a_gap_is_refused(witness, tmp_path):
    entries = _entries(tmp_path / "log", 5)
    witness.submit("d1", entries[:2])
    with pytest.raises(WitnessRefusal, match="does not extend"):
        witness.submit("d1", entries[3:])


def test_a_broken_submission_is_refused(witness, tmp_path):
    entries = [dict(e) for e in _entries(tmp_path / "log", 3)]
    entries[1]["action"] = {"call": "edited"}
    with pytest.raises(WitnessRefusal, match="chain"):
        witness.submit("d1", entries)
    assert witness.latest("d1").length == 0


def test_an_empty_submission_is_refused(witness):
    with pytest.raises(WitnessRefusal, match="no entries"):
        witness.submit("d1", [])


def test_deployments_are_kept_apart(witness, tmp_path):
    entries = _entries(tmp_path / "log", 2)
    witness.submit("d1", entries)
    assert witness.latest("d2").length == 0
    assert witness.submit("d2", entries).length == 2


def test_the_state_survives_a_restart(tmp_path):
    entries = _entries(tmp_path / "log", 3)
    first = Witness(str(tmp_path / "witness"), sign=_sign).submit("d1", entries)
    again = Witness(str(tmp_path / "witness"), sign=_sign)
    assert again.latest("d1") == first
    with pytest.raises(WitnessRefusal):
        again.submit("d1", _entries(tmp_path / "forged", 4, FAIL))


@pytest.mark.parametrize("name", ["", "../escape", "a/b", "a\\b", ".", "x" * 200])
def test_a_deployment_name_that_could_leave_the_store_is_refused(witness, name):
    with pytest.raises(ValueError):
        witness.latest(name)


def test_a_submission_missing_an_entry_in_the_middle_is_refused(witness, tmp_path):
    entries = _entries(tmp_path / "log", 3)
    with pytest.raises(WitnessRefusal, match="broken chain link"):
        witness.submit("d1", [entries[0], entries[2]])  # each hash valid, the link is not
    assert witness.latest("d1").length == 0


def test_a_chain_that_does_not_start_from_genesis_is_refused(witness, tmp_path):
    from recusal.audit import _digest

    entry = dict(_entries(tmp_path / "log", 1)[0])
    entry["prev_hash"] = "a" * 64
    entry.pop("hash")
    entry["hash"] = _digest(entry)
    with pytest.raises(WitnessRefusal, match="does not extend"):
        witness.submit("d1", [entry])
