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
from pathlib import Path

import pytest

from recusal import _signing
from recusal.audit import AuditLog, load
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
from recusal.tlog_deliver import Delivered, WitnessError, deliver_checkpoint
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
