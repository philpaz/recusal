"""The reference C2SP witness (recusal.tlog_witness), driven through the requests of the 0.23
spike, whose answers an unmodified transparency-dev omniwitness gave (commit beb422d; the
transcript is quoted beside each step). The log is the spike's own (tests/fixtures), its roots
at 65 and 68 the ones transparency-dev/merkle computed, at 40 the one omniwitness cosigned. Where
the spike did not go, the cases follow c2sp.org/tlog-witness@v1.1.0.

The signatures are stand-ins (no signature algorithm is in the standard library): a line
carrying a SHA-256 over a key and the text. What these tests show is which tree heads the
witness cosigns, refuses and keeps, not any signature scheme."""

import base64
import hashlib
import os
import shutil
import sys
import threading
from pathlib import Path

import pytest

from recusal import _signing
from recusal.audit import AuditLog, load
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import (
    EMPTY_ROOT,
    Tree,
    add_checkpoint_body,
    checkpoint_text,
    entry_leaves,
    split_note,
)
from recusal.tlog_deliver import WitnessError, deliver_checkpoint
from recusal.tlog_witness import Cosigned, TreeWitness

FIXTURES = Path(__file__).parent / "fixtures"
SPIKE_LOG = FIXTURES / "tlog_spike_audit.jsonl"
ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
ROOT_40 = "BR5I18mf23WbHYyHgH6SEKliCJeiw+ezkx1bOWq8F8w="  # cosigned by omniwitness (T1)
ROOT_65 = "xVWoopsW7GDoF7fieAX1e8JUg+6mnRLs2s/KstYuuyI="  # transparency-dev/merkle
ROOT_68 = "kBW+CtN7ea8MPBnBfE3XdmK3oZWQrzKQDanK8sIHTwQ="  # transparency-dev/merkle
DASH = chr(0x2014)
PASS = compute_verdict([Finding.ok("ok")])


def _log_signature(text, key=b"log-key", name=ORIGIN):
    """A stand-in for the log's signature line over ``text``."""
    digest = hashlib.sha256(key + text.encode("utf-8")).digest()
    return f"{DASH} {name} " + base64.b64encode(digest[:4] + digest).decode()


def _trusts(key=b"log-key"):
    def verify(text, signatures):
        return _log_signature(text, key) in signatures

    return verify


def _note(text, key=b"log-key"):
    return text + "\n" + _log_signature(text, key) + "\n"


class Cosigner:
    """A stand-in for the witness key: a fresh line each time, as a timestamped cosignature
    is, so a second cosignature of one tree head is not the same bytes."""

    def __init__(self):
        self.calls = 0

    def __call__(self, text):
        self.calls += 1
        digest = hashlib.sha256(text + str(self.calls).encode()).digest()
        return (
            f"{DASH} witness.example/w1 " + base64.b64encode(b"\0\0\0\1" + digest).decode() + "\n"
        )


def _checkpoint(tree, size, origin=ORIGIN):
    return checkpoint_text(origin, size, tree.root(size))


def _request(old, tree, size, *, key=b"log-key", origin=ORIGIN):
    """The request an honest log sends: the proof from ``old`` to ``size`` of its own tree."""
    proof = tree.consistency_proof(old, size)
    return add_checkpoint_body(old, proof, _note(_checkpoint(tree, size, origin), key))


@pytest.fixture(scope="module")
def tree():
    return Tree(entry_leaves(load(str(SPIKE_LOG))))


@pytest.fixture(scope="module")
def fork(tmp_path_factory):
    """The spike's fork B: the log's first 30 entries, then 40 others, re-chained (every hash
    valid, as recusal's verify sees it)."""
    path = tmp_path_factory.mktemp("fork") / "audit.jsonl"
    lines = SPIKE_LOG.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:30]))
    log = AuditLog(str(path))
    for i in range(40):
        log.append(PASS, action={"tool": "Bash", "command": f"B call {30 + i}"})
    return Tree(entry_leaves(load(str(path))))


def _witness(folder, cosigner=None, **logs):
    return TreeWitness(str(folder), sign=cosigner or Cosigner(), logs=logs or {ORIGIN: _trusts()})


def _b64(raw):
    return base64.b64encode(raw).decode()


def test_the_spike_sequence_gets_the_answers_omniwitness_gave(tmp_path, tree, fork):
    store = tmp_path / "witness"
    cosigner = Cosigner()
    witness = _witness(store, cosigner)
    assert len(tree.consistency_proof(40, 65)) == 5  # "consistency proof 40->65: 5 hashes"

    # "T1 old 0 -> C40: HTTP 200"
    first = witness.add_checkpoint(_request(0, tree, 40))
    assert first.status == 200
    assert split_note(_checkpoint(tree, 40) + "\n" + first.body.decode())[1]
    assert (witness.latest(ORIGIN).size, _b64(witness.latest(ORIGIN).root)) == (40, ROOT_40)

    # "T2 old 40 + proof -> C65: HTTP 200"
    second = witness.add_checkpoint(_request(40, tree, 65))
    assert second.status == 200 and _b64(witness.latest(ORIGIN).root) == ROOT_65

    # "R old 65 -> C65 again (idle re-submission): HTTP 200", "byte-identical=False"
    again = witness.add_checkpoint(_request(65, tree, 65))
    assert again.status == 200 and again.body != second.body
    assert witness.latest(ORIGIN)[:3] == (ORIGIN, 65, tree.root(65))

    # "T3a fork: old 65 + fork's proof -> F70: HTTP 422"
    assert witness.add_checkpoint(_request(65, fork, 70)).status == 422
    # "T3b fork: old 65 -> F65 (same size, other root): HTTP 422"
    assert witness.add_checkpoint(_request(65, fork, 65)).status == 422
    # "T3c fork, lying about old size: old 30 + proof -> F70: HTTP 409;
    #  Content-Type='text/x.tlog.size'", body "65"
    lying = witness.add_checkpoint(_request(30, fork, 70))
    assert (lying.status, lying.content_type, lying.body) == (409, "text/x.tlog.size", b"65\n")

    # "T4a older: old 65 -> C40: HTTP 400" (a body the honest writer refuses to make)
    older = b"old 65\n\n" + _note(_checkpoint(tree, 40)).encode()
    assert witness.add_checkpoint(older).status == 400
    # "T4b older: old 40 -> C40: HTTP 409", body "65"
    assert witness.add_checkpoint(_request(40, tree, 40))[::2] == (409, b"65\n")
    # "T4c replay of the first request: old 0 -> C40: HTTP 409", body "65"
    assert witness.add_checkpoint(_request(0, tree, 40))[::2] == (409, b"65\n")

    # restart: "T4d after restart: old 40 -> C40: HTTP 409" body "65";
    # "T4e after restart: fork F70 again: HTTP 422"
    witness = _witness(store, cosigner)
    assert witness.add_checkpoint(_request(40, tree, 40))[::2] == (409, b"65\n")
    assert witness.add_checkpoint(_request(65, fork, 70)).status == 422

    # "X1 staging origin, same key, not configured: HTTP 404"
    staging = "acme.example/recusal-audit/v1/agents-staging"
    assert witness.add_checkpoint(_request(65, tree, 68, origin=staging)).status == 404
    # "X2 checkpoint signed by a key the witness does not trust: HTTP 403"
    assert witness.add_checkpoint(_request(65, tree, 68, key=b"rogue")).status == 403

    # "T2b old 65 + proof -> C68: HTTP 200"
    assert witness.add_checkpoint(_request(65, tree, 68)).status == 200
    latest = witness.latest(ORIGIN)
    assert (latest.size, _b64(latest.root)) == (68, ROOT_68)

    # every refusal after the log's signature checked out is kept, in order; 404 and 403 not
    kept = [(r["status"], r["reason"], r["old_size"], r["size"]) for r in witness.refusals(ORIGIN)]
    assert kept == [
        (422, "inconsistent", 65, 70),
        (422, "inconsistent", 65, 65),
        (409, "old size mismatch", 30, 70),
        (400, "old size too large", 65, 40),
        (409, "old size mismatch", 40, 40),
        (409, "old size mismatch", 0, 40),
        (409, "old size mismatch", 40, 40),
        (422, "inconsistent", 65, 70),
    ]
    assert {r["held_size"] for r in witness.refusals(ORIGIN)} == {65}
    assert witness.refusals(ORIGIN)[0]["root"] == _b64(fork.root(70))


def test_what_the_customer_reads_is_the_cosigned_checkpoint(tmp_path, tree):
    witness = _witness(tmp_path)
    answer = witness.add_checkpoint(_request(0, tree, 40))
    latest = witness.latest(ORIGIN)
    assert latest.note == _note(_checkpoint(tree, 40))
    assert latest.cosignature == answer.body.decode()
    text, signatures = split_note(latest.note + latest.cosignature)
    assert text == _checkpoint(tree, 40) and len(signatures) == 2
    assert answer.content_type == "text/plain; charset=utf-8"


def test_a_log_it_has_cosigned_nothing_for_is_the_empty_tree(tmp_path):
    assert _witness(tmp_path).latest(ORIGIN) == Cosigned(ORIGIN, 0, EMPTY_ROOT, None, None)
    assert _witness(tmp_path).refusals(ORIGIN) == []


@pytest.mark.parametrize("size", [1, 40, 68])
def test_a_first_submission_from_old_size_zero_is_cosigned(tmp_path, tree, size):
    # D-A7 (6): tlog-witness, the old size "matches the size of the latest checkpoint it
    # cosigned for the checkpoint's origin (or zero if it never cosigned a checkpoint for that
    # origin)"; the spike, against an unmodified omniwitness: "T1 old 0 -> C40: HTTP 200"
    witness = _witness(tmp_path / "new")
    answer = witness.add_checkpoint(_request(0, tree, size))
    assert (answer.status, answer.content_type) == (200, "text/plain; charset=utf-8")
    text, signatures = split_note(_checkpoint(tree, size) + "\n" + answer.body.decode())
    assert text == _checkpoint(tree, size) and len(signatures) == 1
    assert witness.latest(ORIGIN)[:3] == (ORIGIN, size, tree.root(size))
    assert witness.refusals(ORIGIN) == []


def test_a_request_whose_origin_is_not_a_name_is_400_and_not_kept(tmp_path, tree):
    # tlog-cosignature: a log's name holds no space, plus or control character (sign-off 4.11)
    bad = "acme+x.example/log"
    witness = _witness(tmp_path, **{bad: _trusts()})
    text = f"{bad}\n40\n{_b64(tree.root(40))}\n"
    answer = witness.add_checkpoint(b"old 0\n\n" + _note(text).encode())
    assert answer.status == 400 and b"origin" in answer.body
    assert list(tmp_path.iterdir()) == []


def test_a_first_request_from_a_wrong_old_size_gets_size_zero(tmp_path, tree):
    # the spec's answer; the spike's omniwitness answered HTTP 200 here (its open question 4)
    witness = _witness(tmp_path / "new")
    answer = witness.add_checkpoint(_request(7, tree, 40))
    assert (answer.status, answer.content_type, answer.body) == (409, "text/x.tlog.size", b"0\n")
    assert witness.latest(ORIGIN).size == 0
    assert [(r["status"], r["held_size"]) for r in witness.refusals(ORIGIN)] == [(409, 0)]


def test_the_empty_tree_is_cosigned_only_with_its_own_root(tmp_path):
    witness = _witness(tmp_path)
    other = checkpoint_text(ORIGIN, 0, hashlib.sha256(b"x").digest())
    assert witness.add_checkpoint(add_checkpoint_body(0, [], _note(other))).status == 422
    empty = checkpoint_text(ORIGIN, 0, EMPTY_ROOT)
    assert witness.add_checkpoint(add_checkpoint_body(0, [], _note(empty))).status == 200
    assert witness.latest(ORIGIN)[1:3] == (0, EMPTY_ROOT)


def test_a_proof_from_old_size_zero_is_refused(tmp_path, tree):
    witness = _witness(tmp_path)
    proof = tree.consistency_proof(40, 65)
    body = add_checkpoint_body(0, proof, _note(_checkpoint(tree, 65)))
    assert witness.add_checkpoint(body).status == 422
    assert witness.latest(ORIGIN).size == 0


def test_the_same_tree_head_with_a_proof_is_refused(tmp_path, tree):
    witness = _witness(tmp_path)
    witness.add_checkpoint(_request(0, tree, 40))
    stray = tree.consistency_proof(39, 40)
    body = add_checkpoint_body(40, stray, _note(_checkpoint(tree, 40)))
    assert witness.add_checkpoint(body).status == 422


def test_a_proof_for_other_sizes_is_refused(tmp_path, tree):
    witness = _witness(tmp_path)
    witness.add_checkpoint(_request(0, tree, 40))
    wrong = tree.consistency_proof(41, 65)
    body = add_checkpoint_body(40, wrong, _note(_checkpoint(tree, 65)))
    assert witness.add_checkpoint(body).status == 422
    assert witness.latest(ORIGIN).size == 40


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"old 0\n",
        b"old 00\n\n" + _note(f"{ORIGIN}\n0\n{ROOT_40}\n").encode(),
        b"old 0\n\n" + f"{ORIGIN}\n0\n{ROOT_40}\n".encode(),  # no signature
        b"\xff",
    ],
)
def test_a_body_that_is_not_a_request_is_400_and_not_kept(tmp_path, body):
    witness = _witness(tmp_path / "w")
    answer = witness.add_checkpoint(body)
    assert answer.status == 400 and answer.body.startswith(b"not an add-checkpoint request")
    assert witness.refusals(ORIGIN) == [] and not os.path.exists(tmp_path / "w")


def test_unknown_origins_and_untrusted_keys_are_not_kept(tmp_path, tree):
    witness = _witness(tmp_path / "w")
    assert witness.add_checkpoint(_request(0, tree, 40, origin="other.example/log")).status == 404
    assert witness.add_checkpoint(_request(0, tree, 40, key=b"rogue")).status == 403
    assert witness.refusals(ORIGIN) == [] and not (tmp_path / "w").exists()
    with pytest.raises(ValueError):
        witness.latest("other.example/log")
    with pytest.raises(ValueError):
        witness.refusals("other.example/log")


def test_each_log_is_kept_apart(tmp_path, tree):
    other = "acme.example/recusal-audit/v1/agents-us1"
    witness = _witness(tmp_path, **{ORIGIN: _trusts(), other: _trusts()})
    assert witness.add_checkpoint(_request(0, tree, 40)).status == 200
    assert witness.latest(other).size == 0
    assert witness.add_checkpoint(_request(0, tree, 65, origin=other)).status == 200
    assert (witness.latest(ORIGIN).size, witness.latest(other).size) == (40, 65)


def test_an_origin_never_names_a_path(tmp_path, tree):
    escape = "a/../../../escape"
    witness = _witness(tmp_path / "store", **{escape: _trusts()})
    assert witness.add_checkpoint(_request(0, tree, 3, origin=escape)).status == 200
    written = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert written and all(p.parent == tmp_path / "store" for p in written)
    assert witness.latest(escape).size == 3


def test_a_cosignature_that_is_not_signature_lines_records_nothing(tmp_path, tree):
    for bad in ("", "not a signature\n", Cosigner()(b"x").rstrip("\n")):
        witness = TreeWitness(
            str(tmp_path), sign=lambda text, bad=bad: bad, logs={ORIGIN: _trusts()}
        )
        with pytest.raises(ValueError):
            witness.add_checkpoint(_request(0, tree, 40))
        assert witness.latest(ORIGIN).size == 0


def test_what_is_cosigned_is_the_checkpoint_text(tmp_path, tree):
    seen = []

    def sign(text):
        seen.append(text)
        return Cosigner()(text)

    TreeWitness(str(tmp_path), sign=sign, logs={ORIGIN: _trusts()}).add_checkpoint(
        _request(0, tree, 40)
    )
    assert seen == [_checkpoint(tree, 40).encode()]


def test_checking_and_recording_are_one_step(tmp_path, tree):
    # tlog-witness: "checking the old size against the latest checkpoint and persisting the
    # new checkpoint must be performed atomically". A second request arriving while the first
    # is being cosigned waits, then sees the first one's size.
    answers = {}
    blocked = []

    def sign(text):
        if not answers:
            answers["second"] = None
            other = threading.Thread(
                target=lambda: answers.update(second=witness.add_checkpoint(_request(0, tree, 40)))
            )
            other.start()
            other.join(0.5)
            blocked.append(other.is_alive())
            answers["thread"] = other
        return Cosigner()(text)

    witness = TreeWitness(str(tmp_path), sign=sign, logs={ORIGIN: _trusts()})
    assert witness.add_checkpoint(_request(0, tree, 40)).status == 200
    answers["thread"].join(10)
    assert blocked == [True]
    assert answers["second"][::2] == (409, b"40\n")


def test_the_store_survives_a_copy_of_its_folder(tmp_path, tree):
    witness = _witness(tmp_path / "a")
    witness.add_checkpoint(_request(0, tree, 40))
    shutil.copytree(tmp_path / "a", tmp_path / "b")
    assert _witness(tmp_path / "b").latest(ORIGIN) == witness.latest(ORIGIN)


# ---- a witness from its key file (the witness extra) -----------------------------------------

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")
W = "customer.example/w1"


@pytest.fixture
def key_files(tmp_path):
    """Test-only keys made here: the log's (named after ORIGIN) and the witness's."""
    if not _signing.available():
        pytest.skip(f"needs {_signing.INSTALL}")
    keys = tmp_path / "keys"
    keys.mkdir()
    return {
        "log": (str(keys / "log.key"), _signing.generate_key(ORIGIN, str(keys / "log.key"))),
        "w": (str(keys / "w.key"), _signing.generate_key(W, str(keys / "w.key"))),
    }


def _ten(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for i in range(10):
        log.append(PASS, action={"tool": "Bash", "n": i})
    return str(path)


@needs_signing
def test_a_witness_from_its_key_file_cosigns_under_its_verifier_key(tmp_path, key_files):
    log_file, log_vkey = key_files["log"]
    witness = TreeWitness.from_key_file(str(tmp_path / "state"), key_files["w"][0],
                                        logs={ORIGIN: [log_vkey]})  # fmt: skip
    done = deliver_checkpoint(_ten(tmp_path), ORIGIN, witness.add_checkpoint, key_files=[log_file])
    found = _signing.check_note(
        *split_note(done.note + done.cosignature), [log_vkey, key_files["w"][1]]
    )
    assert [(s.name, s.role, s.status) for s in found] == [
        (ORIGIN, "log", "verified"),
        (W, "cosigner", "verified"),
    ]
    assert witness.latest(ORIGIN).size == 10


@needs_signing
def test_a_witness_from_its_key_file_trusts_only_the_keys_given(tmp_path, key_files):
    other = str(tmp_path / "other.key")
    _signing.generate_key(ORIGIN, other)  # the log's name, another key
    witness = TreeWitness.from_key_file(str(tmp_path / "state"), key_files["w"][0],
                                        logs={ORIGIN: [key_files["log"][1]]})  # fmt: skip
    with pytest.raises(WitnessError) as refused:
        deliver_checkpoint(_ten(tmp_path), ORIGIN, witness.add_checkpoint, key_files=[other])
    assert refused.value.status == 403 and witness.latest(ORIGIN).size == 0


@needs_signing
def test_a_witness_key_named_after_a_log_it_cosigns_is_refused(tmp_path, key_files):
    log_file, log_vkey = key_files["log"]
    with pytest.raises(ValueError, match="a log it cosigns: its lines would read as that log"):
        TreeWitness.from_key_file(str(tmp_path / "state"), log_file, logs={ORIGIN: [log_vkey]})


def test_keys_trusted_for_a_log_are_a_list_not_one_string(tmp_path):
    with pytest.raises(ValueError, match="are a list, not one string"):
        TreeWitness.from_key_file(str(tmp_path / "state"), str(tmp_path / "w.key"),
                                  logs={ORIGIN: "acme.example+00000000+AA=="})  # fmt: skip


def test_without_the_extra_no_witness_is_made(tmp_path, monkeypatch):
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    key = tmp_path / "w.key"
    key.write_text(
        f"PRIVATE+KEY+{W}+00000000+{base64.b64encode(bytes([6]) + bytes(32)).decode()}\n"
    )
    os.chmod(key, 0o600)
    with pytest.raises(_signing.SigningUnavailable, match=r'pip install "recusal\[witness\]"'):
        TreeWitness.from_key_file(str(tmp_path / "state"), str(key), logs={ORIGIN: []})
    assert not (tmp_path / "state").exists()
