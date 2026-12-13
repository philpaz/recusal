"""Delivery over C2SP (recusal.tlog_deliver): from a log file to a witness's cosignature,
outside the append path, with no state of its own. Driven against the reference witness
(recusal.tlog_witness) over the 0.23 spike's own log: what is delivered at 40, 65 and 68
entries must carry the roots omniwitness cosigned (40) and transparency-dev/merkle computed (65,
68), and the extension 40 to 65 the five-hash proof the spike's witness accepted. The
signatures are stand-ins, as in tests/test_tlog_witness.py, except in the last section: there
the log's own test-only key files sign (recusal._signing) and the witness cosigns through the
same module."""

import base64
import hashlib
import io
import json
import threading
from pathlib import Path

import pytest

from recusal import _signing
from recusal.__main__ import audit_check_command
from recusal._atomic import Changed
from recusal.audit import AuditLog, load
from recusal.checkpoint import Anchor, check_log
from recusal.deliver import DeliveryConflict
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import (
    EMPTY_ROOT,
    SIZE_CONTENT_TYPE,
    WitnessAnswer,
    parse_add_checkpoint,
    parse_checkpoint,
    split_note,
)
from recusal.tlog_deliver import (
    Delivered,
    Record,
    WitnessError,
    deliver_and_record,
    deliver_checkpoint,
    keep_delivering,
    read_record,
)
from recusal.tlog_witness import TreeWitness

SPIKE_LOG = Path(__file__).parent / "fixtures" / "tlog_spike_audit.jsonl"
ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
ROOT_40 = "BR5I18mf23WbHYyHgH6SEKliCJeiw+ezkx1bOWq8F8w="
ROOT_65 = "xVWoopsW7GDoF7fieAX1e8JUg+6mnRLs2s/KstYuuyI="
ROOT_68 = "kBW+CtN7ea8MPBnBfE3XdmK3oZWQrzKQDanK8sIHTwQ="
DASH = chr(0x2014)
LINES = SPIKE_LOG.read_bytes().splitlines(keepends=True)
PASS = compute_verdict([Finding.ok("ok")])


def log_sign(text, key=b"log-key"):
    digest = hashlib.sha256(key + text).digest()
    return f"{DASH} {ORIGIN} " + base64.b64encode(digest[:4] + digest).decode() + "\n"


def trusts(text, signatures):
    return log_sign(text.encode()).rstrip("\n") in signatures


def witness_sign(text):
    digest = hashlib.sha256(b"witness" + text).digest()
    return f"{DASH} witness.example/w1 " + base64.b64encode(b"\0\0\0\1" + digest).decode() + "\n"


class Recorder:
    """The reference witness, recording each request as (old size, size, proof length)."""

    def __init__(self, folder):
        self.witness = TreeWitness(str(folder), sign=witness_sign, logs={ORIGIN: trusts})
        self.sent = []

    def __call__(self, body):
        request = parse_add_checkpoint(body)
        self.sent.append((request.old_size, request.checkpoint.size, len(request.proof)))
        return self.witness.add_checkpoint(body)


def _log(path, n):
    path.write_bytes(b"".join(LINES[:n]))
    return str(path)


def _deliver(path, submit, **kw):
    return deliver_checkpoint(path, ORIGIN, submit, sign=log_sign, **kw)


def _b64(raw):
    return base64.b64encode(raw).decode()


@pytest.fixture
def world(tmp_path):
    return tmp_path / "audit.jsonl", Recorder(tmp_path / "witness")


def test_the_first_delivery_is_the_checkpoint_omniwitness_cosigned(world):
    path, witness = world
    done = _deliver(_log(path, 40), witness)
    assert (done.size, _b64(done.root), done.old_size) == (40, ROOT_40, 0)
    assert witness.sent == [(0, 40, 0)]
    assert witness.witness.latest(ORIGIN)[1:3] == (40, done.root)


def test_delivery_resumes_from_the_witness_s_size_with_no_memory_of_its_own(world):
    path, witness = world
    _deliver(_log(path, 40), witness)
    done = _deliver(_log(path, 65), witness)  # a fresh process: old size 0 by default
    # the witness answers 409 with 40; the proof is built again from 40: the spike's 5 hashes
    assert witness.sent == [(0, 40, 0), (0, 65, 0), (40, 65, 5)]
    assert (done.size, _b64(done.root), done.old_size) == (65, ROOT_65, 40)


def test_a_known_old_size_takes_one_request(world):
    path, witness = world
    first = _deliver(_log(path, 65), witness)
    done = _deliver(_log(path, 68), witness, old_size=first.size)
    assert witness.sent == [(0, 65, 0), (65, 68, 4)]
    assert (done.size, _b64(done.root), done.old_size) == (68, ROOT_68, 65)


def test_nothing_new_is_cosigned_again_in_one_request(world):
    path, witness = world
    _deliver(_log(path, 40), witness)
    again = _deliver(str(path), witness, old_size=40)
    assert again.size == 40 and witness.sent == [(0, 40, 0), (40, 40, 0)]


def test_what_is_returned_is_the_cosigned_checkpoint(world):
    path, witness = world
    done = _deliver(_log(path, 40), witness)
    assert isinstance(done, Delivered) and done.origin == ORIGIN
    text, signatures = split_note(done.note + done.cosignature)
    assert parse_checkpoint(text)[:3] == (ORIGIN, 40, done.root)
    assert len(signatures) == 2 and done.cosignature == witness.witness.latest(ORIGIN).cosignature


def _fork(path, shared=30, total=70):
    _log(path, shared)
    log = AuditLog(str(path))
    for i in range(shared, total):
        log.append(PASS, action={"tool": "Bash", "command": f"B call {i}"})
    return str(path)


def test_a_fork_is_a_conflict_and_nothing_more_is_sent(world, tmp_path):
    path, witness = world
    _deliver(_log(path, 65), witness)
    fork = _fork(tmp_path / "fork.jsonl")
    with pytest.raises(DeliveryConflict, match="does not extend"):
        _deliver(fork, witness, old_size=65)
    with pytest.raises(DeliveryConflict, match="does not extend"):
        _deliver(fork, witness)  # 409 65, then the fork's own proof from 65: 422
    assert witness.sent[1:] == [(65, 70, 5), (0, 70, 0), (65, 70, 5)]
    assert witness.witness.latest(ORIGIN).size == 65


def test_a_rolled_back_log_is_a_conflict(world, tmp_path):
    path, witness = world
    _deliver(_log(path, 65), witness)
    older = _log(tmp_path / "older.jsonl", 30)
    with pytest.raises(DeliveryConflict, match="cosigned 65 entries"):
        _deliver(older, witness)  # the 409 says 65; the log holds 30: no second request
    with pytest.raises(DeliveryConflict, match="cosigned 65 entries"):
        _deliver(older, witness, old_size=65)  # known beforehand: no request at all
    assert witness.sent == [(0, 65, 0), (0, 30, 0)]


def test_an_absent_log_is_the_empty_tree(world, tmp_path):
    path, witness = world
    done = _deliver(str(tmp_path / "absent.jsonl"), witness)
    assert (done.size, done.root) == (0, EMPTY_ROOT)
    _deliver(_log(path, 40), witness)
    with pytest.raises(DeliveryConflict):
        _deliver(str(tmp_path / "absent.jsonl"), witness)


def test_a_log_that_does_not_verify_is_not_delivered(world):
    path, witness = world
    damaged = LINES[:5] + [b"{not json\n"] + LINES[5:10]
    path.write_bytes(b"".join(damaged))
    with pytest.raises(ValueError, match="does not verify"):
        _deliver(str(path), witness)
    assert witness.sent == []


def test_an_unreachable_witness_changes_nothing_in_the_log(world):
    path, witness = world
    before = Path(_log(path, 40)).read_bytes()

    def down(body):
        raise ConnectionError("witness unreachable")

    with pytest.raises(ConnectionError):
        _deliver(str(path), down)
    assert path.read_bytes() == before
    assert _deliver(str(path), witness).size == 40  # the next delivery catches up


def _answers(*answers):
    queue = list(answers)
    return lambda body: queue.pop(0)


PLAIN = "text/plain; charset=utf-8"


@pytest.mark.parametrize(
    "answers, status",
    [
        ([WitnessAnswer(403, PLAIN, b"no valid signature")], 403),
        ([WitnessAnswer(404, PLAIN, b"not configured")], 404),
        ([WitnessAnswer(400, PLAIN, b"bad")], 400),
        ([WitnessAnswer(500, None, b"")], 500),
        ([WitnessAnswer(409, PLAIN, b"40\n")], 409),  # not text/x.tlog.size
        ([WitnessAnswer(409, SIZE_CONTENT_TYPE, b"forty\n")], 409),
        (
            [WitnessAnswer(409, SIZE_CONTENT_TYPE, b"20\n")] * 2,  # its size moved again
            409,
        ),
        ([WitnessAnswer(200, PLAIN, b"not signature lines\n")], 200),
        ([WitnessAnswer(200, PLAIN, b"\xff\n")], 200),
    ],
)
def test_an_answer_delivery_cannot_act_on_is_a_witness_error(world, answers, status):
    path, _ = world
    with pytest.raises(WitnessError) as raised:
        _deliver(_log(path, 40), _answers(*answers))
    assert raised.value.status == status


def test_a_second_size_answer_says_the_witness_moved(world):
    path, _ = world
    moved = _answers(*[WitnessAnswer(409, SIZE_CONTENT_TYPE, b"20\n")] * 2)
    with pytest.raises(WitnessError, match="its size changed between two requests: 20"):
        _deliver(_log(path, 40), moved)


def test_a_size_answer_is_followed_once(world):
    path, _ = world
    sent = []
    good = WitnessAnswer(200, PLAIN, witness_sign(b"x").encode())

    def submit(body):
        sent.append(parse_add_checkpoint(body).old_size)
        return WitnessAnswer(409, SIZE_CONTENT_TYPE, b"20\n") if len(sent) == 1 else good

    assert _deliver(_log(path, 40), submit).old_size == 20
    assert sent == [0, 20]


@pytest.mark.parametrize("old", [-1, True, "1", 1.0])
def test_the_old_size_must_be_a_size(world, tmp_path, old):
    path, witness = world
    with pytest.raises(ValueError, match="an old size is a whole number of entries"):
        _deliver(_log(path, 40), witness, old_size=old)
    # refused before the log is read: an absent log (size 0) is no conflict to report
    with pytest.raises(ValueError, match="an old size is a whole number of entries"):
        _deliver(str(tmp_path / "absent.jsonl"), witness, old_size=old)
    assert witness.sent == []


def test_the_log_key_signs_the_checkpoint_text(world):
    path, witness = world
    seen = []

    def sign(text):
        seen.append(text)
        return log_sign(text)

    deliver_checkpoint(_log(path, 40), ORIGIN, witness, sign=sign)
    entries = load(str(path))
    assert len(entries) == 40
    assert seen == [f"{ORIGIN}\n40\n{ROOT_40}\n".encode()]


# ---- the log's own key files (recusal[witness]) -----------------------------------------------

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")


@pytest.fixture
def keyed(tmp_path):
    """A test-only log key pair (ML-DSA-44, and Ed25519 as the opt-in second line) and a
    witness ML-DSA-44 key, all made in this test's folder; the reference witness trusts the
    log's ML-DSA-44 key and cosigns with its own."""
    keys = tmp_path / "keys"
    keys.mkdir()
    log_ml = _signing.generate_key(ORIGIN, str(keys / "log-ml.key"))
    log_ed = _signing.generate_key(ORIGIN, str(keys / "log-ed.key"), algorithm="Ed25519")
    w = _signing.generate_key("witness.example/w1", str(keys / "w.key"))
    witness = TreeWitness(
        str(tmp_path / "witness"),
        sign=_signing.load_key(str(keys / "w.key")).sign,
        logs={ORIGIN: _signing.trusts([log_ml])},
    )
    return keys, witness, {"log_ml": log_ml, "log_ed": log_ed, "w": w}


@needs_signing
def test_the_log_s_key_files_sign_and_the_witness_cosigns_through_the_same_module(keyed, tmp_path):
    keys, witness, vkeys = keyed
    files = [str(keys / "log-ed.key"), str(keys / "log-ml.key")]
    path = _log(tmp_path / "audit.jsonl", 40)
    done = deliver_checkpoint(path, ORIGIN, witness.add_checkpoint, key_files=files)
    assert (done.size, _b64(done.root)) == (40, ROOT_40)
    found = _signing.check_note(*split_note(done.note + done.cosignature), list(vkeys.values()))
    assert [(s.name, s.algorithm, s.role, s.status) for s in found] == [
        (ORIGIN, "ML-DSA-44", "log", "verified"),
        (ORIGIN, "Ed25519", "log", "verified"),
        ("witness.example/w1", "ML-DSA-44", "cosigner", "verified"),
    ]
    # the extension to 65: the witness checks the log's signature again, then the proof
    done = deliver_checkpoint(_log(tmp_path / "audit.jsonl", 65), ORIGIN, witness.add_checkpoint,
                              key_files=files)  # fmt: skip
    assert (done.size, done.old_size, _b64(done.root)) == (65, 40, ROOT_65)


@needs_signing
def test_a_note_signed_by_another_key_is_refused_by_the_witness(keyed, tmp_path):
    keys, witness, _ = keyed
    other = tmp_path / "other.key"
    _signing.generate_key(ORIGIN, str(other))  # same name, another key: not the one trusted
    with pytest.raises(WitnessError) as refused:
        deliver_checkpoint(_log(tmp_path / "audit.jsonl", 40), ORIGIN, witness.add_checkpoint,
                           key_files=[str(other)])  # fmt: skip
    assert refused.value.status == 403
    assert witness.latest(ORIGIN).size == 0 and witness.latest(ORIGIN).note is None


@needs_signing
def test_key_files_that_cannot_sign_for_the_log_send_nothing(keyed, tmp_path):
    keys, _, _ = keyed
    sent = []
    path = _log(tmp_path / "audit.jsonl", 40)
    for files, why in [
        ([str(keys / "log-ed.key")], "Ed25519 is only a second line"),
        ([str(keys / "w.key")], "signs no checkpoint of"),
        ([str(keys / "log-ml.key")] * 2, "given twice"),
    ]:
        with pytest.raises(ValueError, match=why):
            deliver_checkpoint(path, ORIGIN, sent.append, key_files=files)
    with pytest.raises(FileNotFoundError):
        deliver_checkpoint(path, ORIGIN, sent.append, key_files=[str(keys / "absent.key")])
    assert sent == []


def test_a_signer_is_given_one_way(world):
    path, witness = world
    log = _log(path, 40)
    for kw in ({}, {"sign": log_sign, "key_files": ["log.key"]}):
        with pytest.raises(ValueError, match="one of the two"):
            deliver_checkpoint(log, ORIGIN, witness, **kw)
    with pytest.raises(ValueError, match="not one string"):
        deliver_checkpoint(log, ORIGIN, witness, key_files="log.key")
    assert witness.sent == []


# ---- resuming from a record, outside the log's lock (0.23 design, section 10, item 4) --------


def _record(world_or_path):
    return str(Path(world_or_path).parent / "cosigned.checkpoint")


def _again(path, submit, record):
    return deliver_and_record(path, ORIGIN, submit, record, sign=log_sign)


def test_the_first_delivery_records_the_cosigned_checkpoint_the_verifier_reads(world):
    path, witness = world
    record = _record(path)
    done = _again(_log(path, 40), witness, record)
    assert witness.sent == [(0, 40, 0)]
    text = Path(record).read_text(encoding="utf-8")
    assert text == done.note + done.cosignature
    assert read_record(record, ORIGIN) == Record(ORIGIN, 40, done.root, text)
    # the record is a checkpoint file: the history verified through it
    check = check_log(str(path), Anchor.c2sp(text))
    assert (check.history.status, check.history.through) == ("verified", 40)


def test_the_next_delivery_starts_from_the_record_in_one_request(world):
    path, witness = world
    record = _record(path)
    _again(_log(path, 40), witness, record)
    done = _again(_log(path, 65), witness, record)
    assert witness.sent == [(0, 40, 0), (40, 65, 5)]
    assert (done.old_size, read_record(record, ORIGIN).size) == (40, 65)


def test_a_crash_between_the_witness_s_answer_and_the_record_resumes_from_the_witness(world):
    """The witness cosigned 65, the record still says 40: the next delivery sends 40, the
    witness answers 409 with 65, and delivery follows it (its acknowledgment decides)."""
    path, witness = world
    record = _record(path)
    _again(_log(path, 40), witness, record)
    before = Path(record).read_bytes()

    def answers_then_crashes(body):
        witness(body)
        raise RuntimeError("the process stopped here")

    with pytest.raises(RuntimeError):
        _again(_log(path, 65), answers_then_crashes, record)
    assert Path(record).read_bytes() == before  # nothing recorded
    assert witness.witness.latest(ORIGIN).size == 65  # but the witness cosigned
    done = _again(_log(path, 68), witness, record)
    assert witness.sent[:2] == [(0, 40, 0), (40, 65, 5)]
    assert [sent[:2] for sent in witness.sent[2:]] == [(40, 68), (65, 68)]  # 409, followed
    assert witness.sent[3] == (65, 68, 4)
    assert (done.old_size, done.size, read_record(record, ORIGIN).size) == (65, 68, 68)


def test_a_witness_outage_leaves_the_record_and_the_log_goes_on(world):
    path, witness = world
    record = _record(path)
    _again(_log(path, 40), witness, record)
    before = Path(record).read_bytes()

    def down(body):
        raise ConnectionRefusedError("witness unreachable")

    with pytest.raises(ConnectionRefusedError):
        _again(str(path), down, record)
    AuditLog(str(path)).append(PASS, action={"tool": "Bash", "command": "during the outage"})
    assert Path(record).read_bytes() == before and len(load(str(path))) == 41
    done = _again(str(path), witness, record)  # the witness back: the suffix is covered
    assert (done.old_size, done.size, read_record(record, ORIGIN).size) == (40, 41, 41)


def test_a_retry_with_nothing_new_is_cosigned_again_from_the_record(world):
    path, witness = world
    record = _record(path)
    _again(_log(path, 40), witness, record)
    again = _again(str(path), witness, record)
    assert witness.sent == [(0, 40, 0), (40, 40, 0)]
    assert again.size == 40 and read_record(record, ORIGIN).size == 40


def test_a_witness_holding_more_than_the_log_is_a_conflict_and_nothing_is_recorded(world, tmp_path):
    path, witness = world
    record = _record(path)
    _again(_log(path, 65), witness, record)
    held = Path(record).read_bytes()
    older = _log(tmp_path / "older.jsonl", 30)
    with pytest.raises(DeliveryConflict, match="cosigned 65 entries"):
        _again(older, witness, record)  # the record says 65; the log holds 30: no request
    fresh = str(tmp_path / "fresh.checkpoint")
    with pytest.raises(DeliveryConflict, match="cosigned 65 entries"):
        _again(older, witness, fresh)  # no record: old size 0, and the 409 says 65
    assert witness.sent == [(0, 65, 0), (0, 30, 0)]
    assert Path(record).read_bytes() == held and not Path(fresh).exists()


def test_a_fork_is_a_conflict_and_the_record_stays(world, tmp_path):
    path, witness = world
    record = _record(path)
    _again(_log(path, 65), witness, record)
    held = Path(record).read_bytes()
    with pytest.raises(DeliveryConflict, match="does not extend"):
        _again(_fork(tmp_path / "fork.jsonl"), witness, record)
    assert Path(record).read_bytes() == held and witness.witness.latest(ORIGIN).size == 65


@pytest.mark.parametrize(
    "text, why",
    [
        ("not a checkpoint\n", "is not a cosigned checkpoint"),
        (f"{ORIGIN}\n1\n{base64.b64encode(EMPTY_ROOT).decode()}\n", "is not a cosigned checkpoint"),
        (
            f"other.example/log\n0\n{base64.b64encode(EMPTY_ROOT).decode()}\n\n{DASH} x AAAAAAAAAAAA\n",
            "is a checkpoint of other.example/log",
        ),
    ],
)
def test_a_record_that_is_not_one_sends_nothing(world, text, why):
    path, witness = world
    record = _record(path)
    Path(record).write_text(text, encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match=why):
        _again(_log(path, 40), witness, record)
    assert witness.sent == [] and Path(record).read_text(encoding="utf-8") == text


def test_a_record_another_deliverer_wrote_meanwhile_is_not_overwritten(world):
    """Two deliverers on one record: the one that read the older record does not write over
    the newer one (compared with what it read), and says so."""
    path, witness = world
    record = _record(path)
    _again(_log(path, 40), witness, record)

    def other_deliverer_first(body):
        answer = witness(body)
        Path(record).write_text("written by the other deliverer\n", encoding="utf-8")
        return answer

    with pytest.raises(Changed):
        _again(_log(path, 65), other_deliverer_first, record)
    assert Path(record).read_text(encoding="utf-8") == "written by the other deliverer\n"


def test_delivery_never_holds_the_log_s_lock_while_the_witness_answers(world):
    """An append while the witness is being asked goes through at once: the deliverer read
    the file and holds no lock. What it delivers is what it read; the append waits as an
    unwitnessed suffix."""
    path, witness = world
    record = _record(path)
    _log(path, 40)
    appended = []

    def slow_witness(body):
        writer = threading.Thread(
            target=lambda: appended.append(
                AuditLog(str(path)).append(PASS, action={"tool": "Bash", "command": "meanwhile"})
            )
        )
        writer.start()
        writer.join(timeout=10)
        assert not writer.is_alive() and len(appended) == 1, "the append waited on delivery"
        return witness(body)

    done = _again(str(path), slow_witness, record)
    assert done.size == 40 and len(load(str(path))) == 41


# ---- rounds at the operator's interval (ruling D-F1) -----------------------------------------


def test_each_round_submits_the_head_new_entries_or_none(world):
    path, witness = world
    record = _record(path)
    _log(path, 40)
    slept, seen = [], []
    keep_delivering(str(path), ORIGIN, witness, record, every=600, rounds=3, sign=log_sign,
                    report=seen.append, sleep=slept.append)  # fmt: skip
    assert witness.sent == [(0, 40, 0), (40, 40, 0), (40, 40, 0)]
    assert slept == [600, 600] and [d.size for d in seen] == [40, 40, 40]


def test_an_outage_is_reported_and_the_next_round_catches_up(world):
    """Two rounds the witness does not answer; the gate goes on recording meanwhile; the
    round after covers everything."""
    path, witness = world
    record = _record(path)
    _log(path, 40)
    up = {"now": True}

    def flaky(body):
        if not up["now"]:
            raise ConnectionRefusedError("witness unreachable")
        return witness(body)

    plan = iter([False, False, True])

    def between(seconds):
        up["now"] = next(plan)
        AuditLog(str(path)).append(PASS, action={"tool": "Bash", "command": "still deciding"})

    seen = []
    keep_delivering(str(path), ORIGIN, flaky, record, every=60, rounds=4, sign=log_sign,
                    report=seen.append, sleep=between)  # fmt: skip
    assert [type(o).__name__ for o in seen] == [
        "Delivered",
        "ConnectionRefusedError",
        "ConnectionRefusedError",
        "Delivered",
    ]
    assert seen[-1].size == 43 and read_record(record, ORIGIN).size == 43


def test_a_witness_error_is_reported_and_a_conflict_stops_the_rounds(world, tmp_path):
    path, witness = world
    record = _record(path)
    seen = []
    answers = iter([WitnessAnswer(503, "text/plain", b"busy")])

    def busy_once(body):
        return next(answers, None) or witness(body)

    keep_delivering(_log(path, 40), ORIGIN, busy_once, record, every=1, rounds=2,
                    sign=log_sign, report=seen.append, sleep=lambda s: None)  # fmt: skip
    assert isinstance(seen[0], WitnessError) and seen[0].status == 503
    assert seen[1].size == 40
    with pytest.raises(DeliveryConflict):
        keep_delivering(_log(tmp_path / "older.jsonl", 30), ORIGIN, witness, record, every=1,
                        rounds=3, sign=log_sign, report=seen.append,
                        sleep=lambda s: None)  # fmt: skip
    assert len(seen) == 2


@pytest.mark.parametrize("every", [0, -1, True, "60", None])
def test_the_interval_is_the_operator_s_and_has_no_default(world, every):
    path, witness = world
    with pytest.raises(ValueError, match="an interval is a number of seconds above 0"):
        keep_delivering(_log(path, 40), ORIGIN, witness, _record(path), every=every, rounds=1,
                        sign=log_sign)  # fmt: skip
    with pytest.raises(TypeError):
        keep_delivering(_log(path, 40), ORIGIN, witness, _record(path), rounds=1, sign=log_sign)
    assert witness.sent == []


@needs_signing
def test_rounds_below_the_customer_s_limit_keep_the_witness_s_time_fresh(keyed, tmp_path):
    """The witness's cosignature time is its clock's at each round. Rounds every 10 minutes,
    a customer limit of 15: the record is fresh at every round; the record from two rounds
    before is overdue. The witness's key is required, so its time dates it (D-F1)."""
    keys, _, vkeys = keyed
    clock = {"now": 1797200000}
    witness = TreeWitness(str(tmp_path / "w2"),
                          sign=_signing.load_key(str(keys / "w.key"), now=lambda: clock["now"]).sign,
                          logs={ORIGIN: _signing.trusts([vkeys["log_ml"]])})  # fmt: skip
    path = _log(tmp_path / "audit.jsonl", 40)
    record = str(tmp_path / "cosigned.checkpoint")
    kept = []

    def tick(seconds):
        kept.append(Path(record).read_text(encoding="utf-8"))
        clock["now"] += int(seconds)

    keep_delivering(path, ORIGIN, witness.add_checkpoint, record, every=600, rounds=3,
                    key_files=[str(keys / "log-ml.key")], sleep=tick)  # fmt: skip
    given = {"keys": [vkeys["log_ml"]], "witnesses": [vkeys["w"]], "max_age": "15m"}
    for text, status in [(Path(record).read_text(encoding="utf-8"), "fresh"), (kept[0], "overdue")]:
        cp = tmp_path / f"{status}.checkpoint"
        cp.write_text(text, encoding="utf-8", newline="\n")
        out = io.StringIO()
        code = audit_check_command(path, checkpoint_file=str(cp), as_json=True,
                                   now=clock["now"] + 30, stdout=out, **given)  # fmt: skip
        age = json.loads(out.getvalue())["age"]
        assert (age["status"], age["source"]) == (status, "witness")
        assert code == (0 if status == "fresh" else 2)
