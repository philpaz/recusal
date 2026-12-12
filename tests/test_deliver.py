"""0.23 design, section 3 (`_internal/recusal-023-design-2026-12-12.md`): delivery is its own
step, outside the append path. It reads committed entries from the log file, asks the
witness how far it has accepted, and submits only what follows. After a restart it resumes
from the witness's acknowledgment, never from local memory. A witness outage leaves an
unwitnessed suffix and never changes a decision; a log that no longer holds what the
witness accepted is reported, not submitted. Written before the code."""

import pytest

from recusal.audit import AuditLog, load
from recusal.checkpoint import Checkpoint, verify_through
from recusal.deliver import DeliveryConflict, deliver
from recusal.evidence import Finding, compute_verdict
from recusal.witness import Witness

PASS = compute_verdict([Finding.ok("ok")])


def _sign(statement: bytes) -> str:
    return "signed:" + str(len(statement))


class Recording(Witness):
    """The reference witness, recording what each submission held."""

    def __init__(self, folder):
        super().__init__(folder, sign=_sign)
        self.sent = []

    def submit(self, deployment, entries):
        self.sent.append([e["seq"] for e in entries])
        return super().submit(deployment, entries)


class Down(Witness):
    def submit(self, deployment, entries):
        raise ConnectionError("witness unreachable")


def _append(path, n):
    log = AuditLog(str(path))
    for i in range(n):
        log.append(PASS, action={"call": i})


@pytest.fixture
def setup(tmp_path):
    return tmp_path / "audit.jsonl", Recording(str(tmp_path / "witness"))


def test_delivery_submits_the_committed_entries_and_returns_the_checkpoint(setup):
    path, witness = setup
    _append(path, 3)
    signed = deliver(str(path), "d1", witness)
    assert signed.length == 3 and witness.sent == [[0, 1, 2]]
    check = verify_through(load(str(path)), Checkpoint(signed.length, signed.last_hash))
    assert check.status == "verified" and check.through == 3


def test_the_next_delivery_sends_only_what_follows_the_acknowledgment(setup):
    path, witness = setup
    _append(path, 2)
    deliver(str(path), "d1", witness)
    _append(path, 2)
    assert deliver(str(path), "d1", witness).length == 4
    assert witness.sent == [[0, 1], [2, 3]]


def test_nothing_new_submits_nothing(setup):
    path, witness = setup
    _append(path, 2)
    first = deliver(str(path), "d1", witness)
    assert deliver(str(path), "d1", witness) == first and witness.sent == [[0, 1]]


def test_an_empty_or_missing_log_submits_nothing(setup):
    path, witness = setup
    assert deliver(str(path), "d1", witness).length == 0 and witness.sent == []


def test_delivery_resumes_from_the_witness_not_from_local_memory(setup, tmp_path):
    path, witness = setup
    _append(path, 3)
    deliver(str(path), "d1", witness)
    _append(path, 1)
    # a fresh process: nothing remembered locally
    again = Recording(str(tmp_path / "witness"))
    assert deliver(str(path), "d1", again).length == 4 and again.sent == [[3]]


def test_a_witness_outage_leaves_the_log_unchanged_and_the_next_delivery_catches_up(
    setup, tmp_path
):
    path, witness = setup
    _append(path, 2)
    before = path.read_bytes()
    with pytest.raises(ConnectionError):
        deliver(str(path), "d1", Down(str(tmp_path / "witness"), sign=_sign))
    assert path.read_bytes() == before
    _append(path, 1)  # the gate keeps recording during the outage
    assert deliver(str(path), "d1", witness).length == 3


def test_a_log_shorter_than_the_acknowledgment_is_reported_not_submitted(setup, tmp_path):
    path, witness = setup
    _append(path, 3)
    deliver(str(path), "d1", witness)
    rolled_back = tmp_path / "older.jsonl"
    _append(rolled_back, 2)
    with pytest.raises(DeliveryConflict, match="3"):
        deliver(str(rolled_back), "d1", witness)
    assert witness.sent == [[0, 1, 2]]


def test_a_log_whose_acknowledged_entry_differs_is_reported_not_submitted(setup, tmp_path):
    path, witness = setup
    _append(path, 2)
    deliver(str(path), "d1", witness)
    other = tmp_path / "other.jsonl"
    log = AuditLog(str(other))
    for i in range(3):
        log.append(PASS, action={"call": "different", "i": i})
    with pytest.raises(DeliveryConflict, match="differs"):
        deliver(str(other), "d1", witness)
    assert witness.sent == [[0, 1]]


def test_a_batch_limit_delivers_in_order_in_several_submissions(setup):
    path, witness = setup
    _append(path, 5)
    assert deliver(str(path), "d1", witness, batch=2).length == 5
    assert witness.sent == [[0, 1], [2, 3], [4]]


@pytest.mark.parametrize("batch", [0, -1])
def test_a_batch_that_could_send_nothing_is_refused(setup, batch):
    path, witness = setup
    with pytest.raises(ValueError):
        deliver(str(path), "d1", witness, batch=batch)
