"""One result, read once (recusal.checkpoint.check_log and Check): the architecture ruling of
2026-12-13 and the verifier sign-off's corrections, as tests.

- One read: the log's bytes are read once, strictly; the history, every call and the exit code
  come from the entries of that read, and the result names the bytes (SHA-256, size).
- A C2SP checkpoint matches where the log's Merkle root over its first ``size`` entries is the
  checkpoint's root, and then stands for the chain checkpoint at that size. Grounded in the
  0.23 spike's log: the roots at 65 and 68 transparency-dev/merkle computed, and checkpoint
  C40 exactly as the log signed it and omniwitness cosigned it.
- Never plain VERIFIED: the checkpoint's status (``as_given``, ``not_checked``,
  ``authenticated``, ``signature_failed``) stands beside the history, in words and JSON, with
  each signature line named; a signed checkpoint whose log signature was not checked against
  a key given exits 2; one whose signature fails under a key given verifies nothing (exit 1).
  The signed cases use the 0.23 spike's real notes (tests/test_signing.py says what they are).
- A ``short`` history verifies nothing (``through`` 0) and no call is judged from it.
- ``allowed`` names its boundary; a call that is provisional or not established exits 3.
- Only a permit is superseded or provisional (the sign-off's 4.8).
- The result names the log by its file name and SHA-256, never its folders (D-V1)."""

import base64
import hashlib
import io
import json
import os
import re
import sys
from pathlib import Path

import pytest

import recusal
from recusal import _signing
from recusal.__main__ import audit_check_command, main
from recusal._signing import Signature
from recusal.audit import GENESIS, AuditLog, load, verify_file
from recusal.checkpoint import (
    ANCHOR_STATUSES,
    CALL_STATUSES,
    HISTORY_STATUSES,
    RESULT_FORMAT,
    Anchor,
    Checkpoint,
    ExtensionLines,
    History,
    Source,
    check_log,
    disposition,
    verify_through,
)
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import EMPTY_ROOT, Tree, checkpoint_text, entry_leaves

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
RETRY = compute_verdict([Finding.fail("flaky", severity="ERROR", message="try again")])

SPIKE_LOG = Path(__file__).parent / "fixtures" / "tlog_spike_audit.jsonl"
ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
ROOT_40 = "BR5I18mf23WbHYyHgH6SEKliCJeiw+ezkx1bOWq8F8w="
ROOT_65 = "xVWoopsW7GDoF7fieAX1e8JUg+6mnRLs2s/KstYuuyI="
ROOT_68 = "kBW+CtN7ea8MPBnBfE3XdmK3oZWQrzKQDanK8sIHTwQ="
DASH = chr(0x2014)
# checkpoint C40 as the spike's log key signed it (the transcript); omniwitness cosigned it
C40_SIGNED = (
    f"{ORIGIN}\n40\n{ROOT_40}\n\n{DASH} {ORIGIN} +4PmKLMOQ5q1xWYt9OPBV+5JLIQM6I3CH5yxCclc8Wc7F4Hj7"
    "2ZkKi8LrfmscmBsxcnWBMpTkm6kw7sXl6NBdBYn6AY=\n"
)
AS_GIVEN = (
    "checkpoint as_given (checked against a checkpoint you supplied; it carries no signature, "
    "so nothing shows who made it)"
)


def _allowed(first):
    """The allowed detail for a checkpoint over ``first`` (0.23 sign-off, 4.2)."""
    return (
        f"as of the checkpoint ({first}), the gate let it through (Recusal deferred to the "
        "host), not that it ran, and no refusal inside the checkpoint names it. A correction "
        "recorded after the checkpoint, or left out of the log handed over, would not appear here"
    )


def _log(tmp_path, decisions, name="audit.jsonl"):
    path = tmp_path / name
    log = AuditLog(str(path))
    for i, verdict in enumerate(decisions):
        log.append(verdict, action={"call": i})
    return str(path), load(str(path))


def _head(entries, n):
    return Anchor.count_hash(n, entries[n - 1]["hash"] if n else GENESIS)


def _c2sp(size, root_b64, origin=ORIGIN):
    return Anchor.c2sp(f"{origin}\n{size}\n{root_b64}\n")


# ---- one read, one result -----------------------------------------------------------------


def test_a_check_names_the_bytes_it_judged(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, PASS])
    check = check_log(path, _head(entries, 3))
    data = Path(path).read_bytes()
    assert check.format == RESULT_FORMAT == 1 and check.recusal_version == recusal.__version__
    # the log by its file name and SHA-256, never its folders (D-V1)
    assert check.source == Source("audit.jsonl", hashlib.sha256(data).hexdigest(), len(data), 3)
    assert check.history == History("verified", 3, 0, []) and check.calls == ()
    assert check.exit_code == 0


def test_the_json_carries_every_field_and_keeps_the_existing_keys(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS])
    payload = check_log(path, _head(entries, 1), calls=entries[0]["hash"]).to_dict()
    assert set(payload) == {
        "format",
        "recusal_version",
        "headline",
        "source",
        "anchor",
        "age",
        "status",
        "through",
        "entries",
        "unwitnessed",
        "problems",
        "calls",
        "exit_code",
    }
    assert (payload["format"], payload["recusal_version"]) == (1, recusal.__version__)
    assert payload["headline"] == payload["status"] == "verified"  # no limit: the history leads
    data = Path(path).read_bytes()
    assert payload["source"] == {
        "name": "audit.jsonl",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "entries": 2,
    }
    assert payload["anchor"] == {
        "form": "count_hash",
        "size": 1,
        "head": entries[0]["hash"],
        "origin": None,
        "deployment": None,
        "status": "as_given",
        "signatures": [],
        "required": [],
    }
    # a COUNT:HASH carries no time: no clock is read, and no limit applies
    assert payload["age"] == {
        "status": "no_limit",
        "source": None,
        "signer": None,
        "signed": None,
        "limit": None,
        "clock": None,
        "now": None,
        "seconds": None,
    }
    assert payload["calls"] == [
        {
            "hash": entries[0]["hash"],
            "position": 0,
            "recorded": "PASS",
            "status": "allowed",
            "detail": _allowed("the first entry"),
            "covered": True,
            "corrected_by": None,
            "shown": {},  # the entry's action names no field SHOWN_FIELDS carries
        }
    ]
    assert json.loads(json.dumps(payload)) == payload


def test_calls_are_one_hash_or_several(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL])
    both = check_log(path, _head(entries, 2), calls=[e["hash"] for e in entries])
    assert [c.status for c in both.calls] == ["allowed", "refused"]
    assert "call" not in both.to_dict() and len(both.to_dict()["calls"]) == 2
    one = check_log(path, _head(entries, 2), calls=entries[1]["hash"])
    assert [c.status for c in one.calls] == ["refused"]


# ---- the checkpoint's status beside every history -----------------------------------------


def test_a_checkpoint_as_given_is_named_beside_verified(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    lines = check_log(path, _head(entries, 2)).lines()
    assert lines == [
        f"VERIFIED: the first 2 of 3 entries (seq 0 to 1); 1 later entry (seq 2) unwitnessed; "
        f"{AS_GIVEN}"
    ]


@pytest.mark.parametrize("status", ["short", "conflict", "broken"])
def test_the_checkpoint_s_status_is_named_beside_every_history(tmp_path, status):
    path, entries = _log(tmp_path, [PASS, PASS])
    anchor = {
        "short": Anchor.count_hash(5, "a" * 64),
        "conflict": Anchor.count_hash(2, "a" * 64),
        "broken": _head(entries, 2),
    }[status]
    if status == "broken":
        with open(path, "a", encoding="utf-8") as f:
            f.write("{not json\n")
    check = check_log(path, anchor)
    label = {"short": "SHORT OF CHECKPOINT", "conflict": "CONFLICT", "broken": "BROKEN"}[status]
    assert check.lines()[0] == f"{label}: nothing verified; {AS_GIVEN}"
    assert check.lines()[1:] == [f"  {p}" for p in check.history.problems]
    assert check.history.problems and check.exit_code == 1


# ---- C2SP checkpoints, against the spike's log ---------------------------------------------


def test_the_c2sp_checkpoint_at_65_verifies_the_spike_log_through_65():
    check = check_log(str(SPIKE_LOG), _c2sp(65, ROOT_65))
    assert check.history == History("verified", 65, 3, [])
    assert check.anchor == Anchor(
        "c2sp", 65, base64.b64decode(ROOT_65).hex(), ORIGIN, "as_given", ()
    )
    payload = check.to_dict()
    assert (payload["anchor"]["origin"], payload["anchor"]["size"]) == (ORIGIN, 65)
    assert payload["anchor"]["head"] == base64.b64decode(ROOT_65).hex()
    assert check.lines() == [
        "VERIFIED: the first 65 of 68 entries (seq 0 to 64); 3 later entries (seq 65 to 67) "
        f"unwitnessed; {AS_GIVEN}",
        f"checkpoint: C2SP, origin {ORIGIN}, size 65, root {ROOT_65}, deployment agents-eu1",
        _no_time(65),
    ]
    assert check.exit_code == 0


def _no_time(n):
    """The age line of a C2SP checkpoint over ``n`` entries that no signed time dates."""
    return (
        f"age: no signed time dates the first {n} entries (seq 0 to {n - 1}): no log signature "
        "with a time verifies under a key you gave; no freshness limit configured"
    )


@pytest.mark.parametrize("size", [0, 1, 2, 3, 40, 64, 65, 67, 68])
def test_a_matching_c2sp_checkpoint_is_the_chain_checkpoint_at_its_size(size):
    entries = load(str(SPIKE_LOG))
    root = Tree(entry_leaves(entries)).root(size)
    check = check_log(str(SPIKE_LOG), Anchor.c2sp(checkpoint_text(ORIGIN, size, root)))
    last = entries[size - 1]["hash"] if size else GENESIS
    assert check.history == verify_through(entries, Checkpoint(size, last))
    assert check.history.status == "verified" and check.history.through == size


NOT_CHECKED = (
    "checkpoint not_checked (checked against a checkpoint you supplied; it carries signatures, "
    "but none by its log was checked against a key you gave (--key), so nothing shows who made "
    "it)"
)
C40_LINE = f"signature by {ORIGIN}, key ID fb83e628: unknown, log, not_checked"


def test_a_signed_checkpoint_is_named_not_checked():
    check = check_log(str(SPIKE_LOG), Anchor.c2sp(C40_SIGNED))
    assert check.anchor.status == "not_checked"
    assert check.anchor.signatures == (
        Signature(ORIGIN, "fb83e628", None, "unknown", "log", "not_checked", None),
    )
    assert check.history == History("verified", 40, 28, [])
    assert check.lines()[0] == (
        "VERIFIED: the first 40 of 68 entries (seq 0 to 39); 28 later entries (seq 40 to 67) "
        f"unwitnessed; {NOT_CHECKED}"
    )
    assert check.lines()[2:] == [C40_LINE, _no_time(40)] and check.exit_code == 2
    assert check.to_dict()["anchor"]["status"] == "not_checked"
    assert check.to_dict()["anchor"]["signatures"] == [
        {
            "name": ORIGIN,
            "key_id": "fb83e628",
            "type": None,
            "algorithm": "unknown",
            "role": "log",
            "status": "not_checked",
            "time": None,
        }
    ]
    # the same checkpoint unsigned is as_given; the history is the same
    unsigned = check_log(str(SPIKE_LOG), _c2sp(40, ROOT_40))
    assert unsigned.anchor.status == "as_given" and unsigned.history == check.history


def test_a_root_that_is_not_the_log_s_is_a_conflict():
    check = check_log(str(SPIKE_LOG), _c2sp(64, ROOT_65))
    assert (check.history.status, check.history.through, check.exit_code) == ("conflict", 0, 1)
    ours = base64.b64encode(Tree(entry_leaves(load(str(SPIKE_LOG)))).root(64)).decode()
    assert check.history.problems == [
        f"the Merkle root of the log's first 64 entries is {ours}; the checkpoint's is {ROOT_65}"
    ]


def test_a_c2sp_checkpoint_past_the_log_is_short():
    # the specification's own example checkpoint: far larger than this log
    spec = "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
    check = check_log(str(SPIKE_LOG), Anchor.c2sp(spec))
    assert check.history == History(
        "short", 0, 0, ["the log holds 68 entries; the checkpoint covers 20852163"]
    )
    assert check.source.entries == 68 and check.exit_code == 1


def test_the_empty_tree_needs_the_empty_root():
    empty = check_log(str(SPIKE_LOG), Anchor.c2sp(checkpoint_text(ORIGIN, 0, EMPTY_ROOT)))
    assert empty.history == History("verified", 0, 68, [])
    other = check_log(str(SPIKE_LOG), _c2sp(0, ROOT_40))
    assert other.history.status == "conflict"


BODY = f"{ORIGIN}\n65\n{ROOT_65}\n"


@pytest.mark.parametrize(
    "text",
    [
        chr(0xFEFF) + BODY,  # a byte order mark
        BODY.replace("\n", "\r\n"),
        BODY + "\n",  # an empty line and no signature
        BODY + "\nnot a signature\n",
        f"{ORIGIN}\n065\n{ROOT_65}\n",
        f"{ORIGIN}\n65\n",
        "",
    ],
)
def test_what_is_not_a_c2sp_checkpoint_is_refused(text):
    with pytest.raises(ValueError):
        Anchor.c2sp(text)


@pytest.mark.parametrize(
    "text, lines",
    [
        (BODY + "ext\n", ("ext",)),
        (BODY + "one\ntwo\n", ("one", "two")),
        (C40_SIGNED.replace(f"{ROOT_40}\n\n", f"{ROOT_40}\nnote: trusted\n\n"), ("note: trusted",)),
    ],
)
def test_a_checkpoint_with_extension_lines_is_refused_and_they_are_named(text, lines):
    # 0.23 sign-off, 4.12: tlog-checkpoint, "Extension lines are ignored and not covered by the
    # signature", so nothing read from one may stand under a verified result
    with pytest.raises(ExtensionLines) as refused:
        Anchor.c2sp(text)
    assert refused.value.lines == lines and isinstance(refused.value, ValueError)
    assert all(repr(line) in str(refused.value) for line in lines)
    assert "no signature covers" in str(refused.value)


def test_a_count_must_be_a_count():
    for bad in (-1, True, "3"):
        with pytest.raises(ValueError):
            Anchor.count_hash(bad, "a" * 64)


# ---- a short history verifies nothing (the sign-off's 4.3) --------------------------------


def test_a_rolled_back_log_verifies_nothing_and_judges_no_call(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 5)
    older = entries[:3]
    history = verify_through(older, Checkpoint(5, entries[4]["hash"]))
    assert (history.status, history.through, history.unwitnessed) == ("short", 0, 0)
    assert disposition(older, older[0]["hash"], history) == (
        "not_established",
        "the history did not verify",
    )
    assert disposition(older, older[0]["hash"], history.through).status == "not_established"
    Path(path).write_bytes(b"".join(Path(path).read_bytes().splitlines(keepends=True)[:3]))
    check = check_log(path, _head(entries, 5), calls=older[0]["hash"])
    assert check.history.through == 0 and check.source.entries == 3
    assert check.calls[0][:4] == (older[0]["hash"], None, None, "not_established")
    assert check.exit_code == 1
    payload = check.to_dict()  # the entries held have their own field; through stays 0
    assert (payload["status"], payload["through"], payload["entries"]) == ("short", 0, 3)


# ---- every call status, its words and its exit code ----------------------------------------


def _every_call(tmp_path):
    """A log holding each call status against a checkpoint at 7: allowed, refused, retry,
    superseded (corrected inside), provisional (corrected past), not established (past)."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    allowed = log.append(PASS, action={"call": "a"})
    refused = log.append(FAIL, action={"call": "r"})
    retry = log.append(RETRY, action={"call": "t"})
    superseded = log.append(PASS, action={"call": "s"})
    log.append(FAIL, action={"supersedes_hash": superseded["hash"]})
    provisional = log.append(PASS, action={"call": "p"})
    log.append(PASS, action={"call": "filler"})
    log.append(FAIL, action={"supersedes_hash": provisional["hash"]})  # entry 7, past
    past = log.append(PASS, action={"call": "late"})
    entries = load(str(path))
    calls = {
        "allowed": allowed["hash"],
        "refused": refused["hash"],
        "retry": retry["hash"],
        "superseded": superseded["hash"],
        "provisional": provisional["hash"],
        "not_established": past["hash"],
    }
    return str(path), entries, calls


def test_every_call_status_has_a_scenario_and_its_exit_code(tmp_path):
    path, entries, calls = _every_call(tmp_path)
    seen = {}
    for status, entry_hash in calls.items():
        check = check_log(path, _head(entries, 7), calls=entry_hash)
        assert check.calls[0].status == status
        seen[status] = check.exit_code
    assert set(seen) == set(CALL_STATUSES)
    assert seen == {
        "allowed": 0,
        "refused": 0,
        "retry": 0,
        "superseded": 0,
        "provisional": 3,
        "not_established": 3,
    }
    unknown = check_log(path, _head(entries, 7), calls="f" * 64)
    assert (unknown.calls[0].status, unknown.calls[0].position, unknown.exit_code) == (
        "not_established",
        None,
        3,
    )


def test_a_call_carries_where_it_is_and_what_corrects_it(tmp_path):
    path, entries, calls = _every_call(tmp_path)
    check = check_log(path, _head(entries, 7), calls=list(calls.values()))
    got = {c.status: (c.position, c.recorded, c.covered, c.corrected_by) for c in check.calls}
    assert got == {
        "allowed": (0, "PASS", True, None),
        "refused": (1, "FAIL", True, None),
        "retry": (2, "RETRY", True, None),
        "superseded": (3, "PASS", True, 4),
        "provisional": (5, "PASS", True, 7),
        "not_established": (8, "PASS", False, None),
    }
    assert check.exit_code == 3
    # the first entry past the checkpoint (entry 7, the unwitnessed correction) is not covered
    edge = check_log(path, _head(entries, 7), calls=entries[7]["hash"]).calls[0]
    assert (edge.position, edge.covered, edge.status) == (7, False, "not_established")
    last = check_log(path, _head(entries, 7), calls=entries[6]["hash"]).calls[0]
    assert (last.position, last.covered, last.status) == (6, True, "allowed")


def test_a_call_says_the_checkpoint_covers_it_never_that_a_witness_did(tmp_path):
    """0.23 sign-off review 2, B2: the JSON said ``"witnessed": true`` for a call under a
    checkpoint taken as given, and under one a witness required did not confirm. The field is
    ``covered``: the call's place lies inside the checkpoint, whoever made it. No call says
    witnessed, in the JSON or on the page: the checkpoint's status alone says who saw it."""
    from recusal import _audit_html
    from recusal.checkpoint import Required

    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    asked = [entries[0]["hash"], entries[2]["hash"]]
    root = base64.b64encode(Tree(entry_leaves(entries[:2])).root()).decode("ascii")
    missing = Required("customer.example/witness", "01020304", "missing", None)
    unconfirmed = _c2sp(2, root)._replace(status="witness_missing", required=(missing,))
    for anchor, status, headline in (
        (_head(entries, 2), "as_given", "verified"),
        (unconfirmed, "witness_missing", "witness_missing"),
    ):
        check = check_log(path, anchor, calls=asked)
        result = check.to_dict()
        assert (result["anchor"]["status"], result["headline"]) == (status, headline)
        assert [(c["position"], c["covered"]) for c in result["calls"]] == [(0, True), (2, False)]
        assert not any("witnessed" in call for call in result["calls"])
        page = _audit_html.render(check)
        assert '<dd data-field="calls.0.covered">yes</dd>' in page
        assert '<dd data-field="calls.1.covered">no</dd>' in page
        assert "calls.0.witnessed" not in page and "calls.1.witnessed" not in page


def test_allowed_names_where_the_checkpoint_ends(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    check = check_log(path, _head(entries, 2), calls=entries[0]["hash"])
    detail = check.calls[0].detail
    assert detail == _allowed("the first 2 entries")
    # the review's case (4.2): the correction cut from the log handed over still reads
    # allowed, so the words carry the boundary the cut hides
    whole = tmp_path / "whole.jsonl"
    log = AuditLog(str(whole))
    permit = log.append(PASS, action={"call": "deploy"})
    log.append(FAIL, action={"supersedes_seq": 0, "supersedes_hash": permit["hash"]})
    cut = tmp_path / "cut.jsonl"
    cut.write_bytes(whole.read_bytes().splitlines(keepends=True)[0])
    head = Anchor.count_hash(1, permit["hash"])
    assert check_log(str(whole), head, calls=permit["hash"]).calls[0].status == "provisional"
    shown = check_log(str(cut), head, calls=permit["hash"]).calls[0]
    assert shown.status == "allowed" and shown.detail == _allowed("the first entry")
    assert check.lines()[-1] == f"call {entries[0]['hash']}: allowed: {detail}"


def test_refused_and_retry_name_where_the_checkpoint_ends_as_allowed_does(tmp_path):
    # 0.23 sign-off, 4.2: "the allowed detail (and refused, retry) names the boundary every time"
    path, entries, calls = _every_call(tmp_path)
    head = _head(entries, 7)
    found = {c.status: c.detail for c in check_log(path, head, calls=list(calls.values())).calls}
    assert found["refused"] == (
        "as of the checkpoint (the first 7 entries), the gate refused it. What was recorded "
        "after the checkpoint, or left out of the log handed over, would not appear here"
    )
    assert found["retry"] == (
        "as of the checkpoint (the first 7 entries), the gate asked for a retry. A retry "
        "recorded after the checkpoint, as a new entry, or left out of the log handed over, "
        "would not appear here"
    )
    assert found["allowed"] == _allowed("the first 7 entries")


# ---- only a permit is superseded (the sign-off's 4.8) ----------------------------------------

REFUSED_AT_3 = (
    "as of the checkpoint (the first 3 entries), the gate refused it. What was recorded after "
    "the checkpoint, or left out of the log handed over, would not appear here"
)


def _named_by_a_refusal(tmp_path, decision, inside):
    """A call recorded as ``decision`` (seq 0), then a refusal naming it, inside a checkpoint
    at 3 (seq 1) or past it (seq 3)."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    call = log.append(decision, action={"call": "named"})
    if inside:
        log.append(FAIL, action={"supersedes_seq": 0, "supersedes_hash": call["hash"]})
    log.append(PASS, action={"call": "filler"})
    log.append(PASS, action={"call": "filler 2"})
    if not inside:
        log.append(FAIL, action={"supersedes_seq": 0, "supersedes_hash": call["hash"]})
    return str(path), load(str(path)), call["hash"]


@pytest.mark.parametrize("inside", [True, False], ids=["inside", "past"])
def test_a_refusal_named_by_a_later_refusal_stays_refused(tmp_path, inside):
    # the review's input: "a FAIL entry inside the checkpoint, then a FAIL past it whose
    # action.supersedes_hash names it" read "provisional ... the final authorization is not
    # established"; and inside, it read "superseded"
    path, entries, named = _named_by_a_refusal(tmp_path, FAIL, inside)
    head = _head(entries, 3)
    check = check_log(path, head, calls=named)
    call = check.calls[0]
    assert (call.status, call.detail, call.corrected_by) == ("refused", REFUSED_AT_3, None)
    assert check.exit_code == 0 and check.lines()[-1] == f"call {named}: refused: {REFUSED_AT_3}"
    assert disposition(entries, named, check.history) == ("refused", REFUSED_AT_3)


@pytest.mark.parametrize("inside", [True, False], ids=["inside", "past"])
def test_a_retry_named_by_a_later_refusal_stays_retry(tmp_path, inside):
    path, entries, named = _named_by_a_refusal(tmp_path, RETRY, inside)
    call = check_log(path, _head(entries, 3), calls=named).calls[0]
    assert (call.status, call.corrected_by) == ("retry", None)


@pytest.mark.parametrize("inside, status", [(True, "superseded"), (False, "provisional")])
def test_a_permit_named_by_a_later_refusal_is_still_superseded_or_provisional(
    tmp_path, inside, status
):
    path, entries, named = _named_by_a_refusal(tmp_path, PASS, inside)
    call = check_log(path, _head(entries, 3), calls=named).calls[0]
    assert (call.status, call.corrected_by) == (status, 1 if inside else 3)


def test_every_covered_call_is_judged_by_its_own_decision(tmp_path):
    # the listing (covered=True) shares the index: a refusal named twice is still refused
    path, entries, named = _named_by_a_refusal(tmp_path, FAIL, True)
    check = check_log(path, _head(entries, 4), covered=True)
    assert [(c.status, c.corrected_by) for c in check.calls] == [
        ("refused", None),
        ("refused", None),
        ("allowed", None),
        ("allowed", None),
    ]


# ---- the log by its file name and SHA-256, never its folders (D-V1) --------------------------

PRIVATE = "operator-private-folder"


@pytest.mark.parametrize("given", ["verified", "short", "conflict", "broken", "missing",
                                   "not utf-8", "a folder"])  # fmt: skip
def test_no_word_or_json_of_a_check_names_the_log_s_folders(tmp_path, given):
    folder = tmp_path / PRIVATE
    folder.mkdir()
    path, entries = _log(folder, [PASS, FAIL])
    anchor = {"short": Anchor.count_hash(5, "a" * 64), "conflict": Anchor.count_hash(2, "a" * 64)}
    if given == "broken":
        with open(path, "a", encoding="utf-8") as f:
            f.write("{not json\n")
    if given == "missing":
        path = str(folder / "absent.jsonl")
    if given == "not utf-8":
        Path(path).write_bytes(b"\xff\xfe not text\n")
    if given == "a folder":  # the operating system's error names the path it could not read
        path = str(folder / "dir.jsonl")
        Path(path).mkdir()
    check = check_log(path, anchor.get(given, _head(entries, 2)), covered=True)
    said = "\n".join(check.lines()) + json.dumps(check.to_dict())
    assert PRIVATE not in said and str(tmp_path) not in said
    assert check.source.name == os.path.basename(path)
    if given == "verified":
        assert check.history.status == "verified" and len(check.calls) == 2
    elif given in ("short", "conflict"):
        assert check.history.status == given
    else:
        assert check.history.status == "broken" and os.path.basename(path) in said


@pytest.mark.parametrize("given", ["missing", "a folder"])
def test_the_command_names_a_checkpoint_file_by_its_file_name(tmp_path, given):
    folder = tmp_path / PRIVATE
    folder.mkdir()
    cp = folder / "cp.txt"
    if given == "a folder":
        cp.mkdir()
    for as_json in (False, True):
        code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp), "as_json": as_json})
        assert code == 2 and "cannot read --checkpoint-file 'cp.txt': " in text
        assert PRIVATE not in text and str(tmp_path).replace("\\", "\\\\") not in text


# ---- one numbering: counts are entries, places are seq (the sign-off's 4.6) ------------------

BARE_ENTRY = re.compile(r"\bentry \d")


def test_the_review_s_own_case_reads_as_a_count_then_a_seq(tmp_path):
    # "five entries, checkpoint at 3, --call hash of the fourth entry": it printed
    # "VERIFIED through entry 3 of 5" and then "the call is entry 3"
    path, entries = _log(tmp_path, [PASS] * 5)
    check = check_log(path, _head(entries, 3), calls=entries[3]["hash"])
    assert check.lines() == [
        "VERIFIED: the first 3 of 5 entries (seq 0 to 2); 2 later entries (seq 3 to 4) "
        f"unwitnessed; {AS_GIVEN}",
        f"call {entries[3]['hash']}: not_established: the call is seq 3, past the "
        "checkpoint, which covers seq 0 to 2",
    ]


def test_every_place_in_a_message_is_a_seq(tmp_path):
    path, entries, calls = _every_call(tmp_path)
    check = check_log(path, _head(entries, 7), calls=list(calls.values()))
    found = {c.status: c.detail for c in check.calls}
    assert found["superseded"] == "seq 4, inside the checkpoint, refuses it and names it"
    assert found["provisional"] == (
        "the checkpoint covers this PASS decision; seq 7, past the checkpoint and so "
        "unwitnessed, refuses it: the final authorization is not established"
    )
    assert found["not_established"] == (
        "the call is seq 8, past the checkpoint, which covers seq 0 to 6"
    )
    # the genesis checkpoint covers no entry, and says so, never VERIFIED (sign-off review 2,
    # section 6, item 3); one entry is one seq
    empty = check_log(path, Anchor.count_hash(0, GENESIS), calls=entries[0]["hash"])
    assert empty.lines()[0].startswith(
        "NOTHING COVERED: the first 0 of 9 entries; 9 later entries (seq 0 to 8) unwitnessed; "
    )
    assert (empty.headline, empty.history.status, empty.exit_code) == (
        "nothing_covered",
        "verified",
        3,
    )
    assert empty.calls[0].detail == "the call is seq 0, past the checkpoint, which covers no entry"
    one = check_log(path, _head(entries, 8), calls=entries[8]["hash"])
    assert one.lines()[0].startswith(
        "VERIFIED: the first 8 of 9 entries (seq 0 to 7); 1 later entry (seq 8) unwitnessed; "
    )


def test_an_anchor_built_directly_with_a_hash_that_is_not_one_is_refused(tmp_path):
    """Sign-off review 3, change 3 (its run B9): an Anchor built directly, not through
    Anchor.count_hash, with a hash in capitals read CONFLICT, exit 1. check_log holds it to
    the same form, before the log is read: a ValueError. A C2SP anchor's root is held to the
    same 64 lowercase hex digits; its size 0 is not tied to the genesis hash (its root is the
    empty tree's, compared as any root is)."""
    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    h = entries[2]["hash"]
    for anchor, said in (
        (Anchor("count_hash", 3, h.upper(), None, "as_given", ()), "64 lowercase hex digits"),
        (Anchor("count_hash", 0, h, None, "as_given", ()), "names the genesis hash"),
        (Anchor("count_hash", -1, h, None, "as_given", ()), "a whole number of entries"),
        (Anchor("c2sp", 3, "zz" * 32, ORIGIN, "as_given", ()), "64 lowercase hex digits"),
        (Anchor("c2sp", 3, "AB" * 32, ORIGIN, "as_given", ()), "64 lowercase hex digits"),
    ):
        with pytest.raises(ValueError, match=said):
            check_log(path, anchor)
    # the controls: the same anchors well formed
    direct = Anchor("count_hash", 3, h, None, "as_given", ())
    assert check_log(path, direct).history.status == "verified"
    other = Anchor("count_hash", 3, entries[1]["hash"], None, "as_given", ())
    assert check_log(path, other).history.status == "conflict"
    root = Tree(entry_leaves(entries)).root().hex()
    assert check_log(path, Anchor("c2sp", 3, root, ORIGIN, "as_given", ())).exit_code == 0
    empty = check_log(path, Anchor("c2sp", 0, EMPTY_ROOT.hex(), ORIGIN, "as_given", ()))
    assert (empty.headline, empty.exit_code) == ("nothing_covered", 0)


def test_a_conflict_names_the_seq_it_differs_at_or_before(tmp_path):
    # 0.23 sign-off, 4.9: two logs that differ only at seq 0; a head shows only that the
    # difference is at or before the checkpoint's last entry
    _, real = _log(tmp_path, [PASS, PASS, PASS], "real.jsonl")
    other, _ = _log(tmp_path, [FAIL, PASS, PASS], "other.jsonl")
    check = check_log(other, _head(real, 3))
    assert check.history.problems == [
        "seq 2 does not carry the checkpoint's hash: the log through seq 2 is not the history "
        "the checkpoint covers, and it differs at or before seq 2"
    ]


def test_no_line_says_entry_and_a_number(tmp_path):
    path, entries, calls = _every_call(tmp_path)
    checks = [
        check_log(path, head, calls=list(calls.values()))
        for head in (_head(entries, n) for n in (0, 1, 7, 9))
    ]
    checks += [
        check_log(path, Anchor.count_hash(12, "a" * 64)),  # short
        check_log(path, Anchor.count_hash(3, "a" * 64)),  # conflict
        check_log(str(SPIKE_LOG), _c2sp(64, ROOT_65)),  # a Merkle root conflict
        check_log(str(SPIKE_LOG), _c2sp(65, ROOT_65), calls=load(str(SPIKE_LOG))[66]["hash"]),
    ]
    said = [line for check in checks for line in check.lines()]
    assert len(said) > 30 and [line for line in said if BARE_ENTRY.search(line)] == []
    assert BARE_ENTRY.search("VERIFIED through entry 3 of 5")  # the lock sees the old words


def test_every_history_status_has_a_scenario(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS])
    seen = {
        check_log(path, _head(entries, 2)).history.status,
        check_log(path, Anchor.count_hash(3, "a" * 64)).history.status,
        check_log(path, Anchor.count_hash(1, "a" * 64)).history.status,
        check_log(str(tmp_path / "absent"), _head(entries, 2)).history.status,
    }
    # a failed signature needs the witness extra to be found: its own tests, below
    assert seen == set(HISTORY_STATUSES) - {"signature_failed"} and len(HISTORY_STATUSES) == 5
    assert set(ANCHOR_STATUSES) == {
        "as_given",
        "not_checked",
        "authenticated",
        "witnessed",
        "witness_missing",
        "signature_failed",
    }


# ---- signatures checked against the keys given (recusal[witness]) -----------------------------

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")
FIXTURES = Path(__file__).parent / "fixtures"
KEYS = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
C65_NOTE = (FIXTURES / "tlog_spike_C65.cosigned").read_text(encoding="utf-8")
PQ_LOG = FIXTURES / "tlog_spike_pq_audit.jsonl"
PQ = "acme.example/recusal-audit/v1/agents-pq"
C31_NOTE = (FIXTURES / "tlog_spike_pq_C31.cosigned").read_text(encoding="utf-8")
W_ML = "customer.example/witness-mldsa"


def _tampered(note, line_index, at=100):
    """``note`` with one byte of its ``line_index``-th signature changed."""
    text, _, block = note.partition("\n\n")
    lines = block.rstrip("\n").split("\n")
    name, signature = lines[line_index].split(" ")[1:]
    raw = bytearray(base64.b64decode(signature))
    raw[4 + at] ^= 1
    lines[line_index] = f"{DASH} {name} {base64.b64encode(bytes(raw)).decode('ascii')}"
    return text + "\n\n" + "\n".join(lines) + "\n"


@needs_signing
def test_an_ml_dsa_log_signature_under_the_key_given_is_authenticated():
    keys = [KEYS["log_pq"], KEYS["w_mldsa"]]
    # the age is read against the time given, so the words are the same on every run
    check = check_log(str(PQ_LOG), Anchor.c2sp(C31_NOTE, keys), now=1797121126 + 600)
    assert check.anchor.status == "authenticated" and check.exit_code == 0
    assert check.history == History("verified", 31, 0, [])
    assert check.lines() == [
        "VERIFIED: the first 31 of 31 entries (seq 0 to 30); checkpoint authenticated (checked "
        "against a checkpoint you supplied with no witness required (--witness), so nothing "
        "shows a witness of yours saw it; its log's signature verifies under a key you gave "
        "(ML-DSA-44))",
        f"checkpoint: C2SP, origin {PQ}, size 31, root {C31_NOTE.splitlines()[2]}, "
        "deployment agents-pq",
        f"signature by {PQ}, key ID 690e874c: ML-DSA-44, log, verified, "
        "time 1797121126 (2026-12-13T00:18:46Z)",
        f"signature by {W_ML}, key ID 37cfd0b3: ML-DSA-44, cosigner, verified, "
        "time 1797121126 (2026-12-13T00:18:46Z)",
        f"age: {PQ} signed the first 31 entries (seq 0 to 30) at time 1797121126 "
        "(2026-12-13T00:18:46Z), in the log's own signature, its operator's claim: 10 minutes "
        "(600 seconds) old by the time given, which read time 1797121726 (2026-12-13T00:28:46Z); "
        "no freshness limit configured",
    ]
    signatures = check.to_dict()["anchor"]["signatures"]
    assert [(s["type"], s["status"], s["time"]) for s in signatures] == [
        (6, "verified", 1797121126),
        (6, "verified", 1797121126),
    ]


@needs_signing
def test_an_ed25519_log_signature_alone_is_authenticated_and_said_to_be_classical():
    check = check_log(str(SPIKE_LOG), Anchor.c2sp(C65_NOTE, [KEYS["log_eu1"]]))
    assert check.anchor.status == "authenticated" and check.exit_code == 0
    assert check.words().anchor.endswith(
        "(Ed25519); Ed25519 only: a classical signature, not a post-quantum one"
    )
    assert [s.status for s in check.anchor.signatures] == ["verified", "unknown_key", "unknown_key"]
    assert check.lines()[2] == (
        f"signature by {ORIGIN}, key ID fb83e628: Ed25519, log, verified"
    )  # an Ed25519 log signature carries no time
    assert check.lines()[3] == (
        "signature by customer.example/witness-ed25519, key ID 62143b3b: unknown, cosigner, "
        "unknown_key"
    )


@needs_signing
def test_a_witness_s_key_alone_leaves_the_log_s_signature_not_checked_exit_2():
    check = check_log(str(PQ_LOG), Anchor.c2sp(C31_NOTE, [KEYS["w_mldsa"]]))
    assert check.anchor.status == "not_checked" and check.exit_code == 2
    assert [(s.role, s.status) for s in check.anchor.signatures] == [
        ("log", "unknown_key"),
        ("cosigner", "verified"),
    ]
    assert check.history.status == "verified"  # the history is told, the exit says not checked


@needs_signing
@pytest.mark.parametrize("line, role", [(0, "log"), (1, "cosigner")])
def test_a_signature_that_fails_under_its_key_verifies_nothing_exit_1(line, role):
    keys = [KEYS["log_pq"], KEYS["w_mldsa"]]
    entry = load(str(PQ_LOG))[3]["hash"]
    check = check_log(str(PQ_LOG), Anchor.c2sp(_tampered(C31_NOTE, line), keys), calls=entry)
    assert check.anchor.status == "signature_failed" and check.exit_code == 1
    name, key = [(PQ, "690e874c"), (W_ML, "37cfd0b3")][line]
    assert check.history == History(
        "signature_failed",
        0,
        0,
        [
            f"the {role} signature by {name} (key ID {key}, ML-DSA-44) does not verify under "
            "the key you gave for it: the checkpoint is refused whole, and no entry is compared "
            "with it"
        ],
    )
    assert check.lines()[0] == (
        "SIGNATURE FAILED: nothing verified; checkpoint signature_failed (a signature on the "
        "checkpoint you supplied does not verify under the key you gave for it, so the "
        "checkpoint is refused whole and nothing is verified)"
    )
    assert [(c.status, c.detail) for c in check.calls] == [
        ("not_established", "the history did not verify")
    ]
    assert check.to_dict()["status"] == "signature_failed"


@needs_signing
def test_a_broken_log_is_broken_whatever_the_checkpoint_s_signature(tmp_path):
    damaged = tmp_path / "audit.jsonl"
    damaged.write_bytes(PQ_LOG.read_bytes() + b"{not json\n")
    anchor = Anchor.c2sp(_tampered(C31_NOTE, 0), [KEYS["log_pq"]])
    check = check_log(str(damaged), anchor)
    assert (check.history.status, check.anchor.status, check.exit_code) == (
        "broken",
        "signature_failed",
        1,
    )


def test_a_history_that_did_not_verify_exits_1_beside_a_checkpoint_not_checked(tmp_path):
    """Exit 2 says a signed checkpoint was not checked; a history that did not verify says
    more, and is said first."""
    damaged = tmp_path / "audit.jsonl"
    damaged.write_bytes(SPIKE_LOG.read_bytes() + b"{not json\n")
    for log in (str(damaged), str(tmp_path / "absent.jsonl")):
        check = check_log(log, Anchor.c2sp(C40_SIGNED))
        assert (check.history.status, check.anchor.status, check.exit_code) == (
            "broken",
            "not_checked",
            1,
        )
    short = check_log(str(SPIKE_LOG), Anchor.c2sp(C40_SIGNED.replace("\n40\n", "\n90\n")))
    assert (short.history.status, short.exit_code) == ("short", 1)


@needs_signing
def test_the_command_checks_each_key_given_and_exits_as_the_result_says(tmp_path, capsys):
    cp = tmp_path / "c31.cosigned"
    cp.write_bytes(C31_NOTE.encode())
    log_key, w_key = KEYS["log_pq"], KEYS["w_mldsa"]
    args = ["audit", "check", str(PQ_LOG), "--checkpoint-file", str(cp)]
    assert main([*args, "--key", log_key, "--key", w_key, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["anchor"]["status"] == "authenticated" and payload["exit_code"] == 0
    assert [s["status"] for s in payload["anchor"]["signatures"]] == ["verified", "verified"]
    assert main(args) == 2  # signed, and no key given
    assert NOT_CHECKED in capsys.readouterr().out
    bad = tmp_path / "bad.cosigned"
    bad.write_bytes(_tampered(C31_NOTE, 1).encode())
    assert main(["audit", "check", str(PQ_LOG), "--checkpoint-file", str(bad), "--key", w_key]) == 1
    assert capsys.readouterr().out.startswith("SIGNATURE FAILED: nothing verified")


def test_keys_the_command_cannot_use_are_an_error_exit_2(tmp_path):
    signed = tmp_path / "c40.txt"
    signed.write_bytes(C40_SIGNED.encode())
    plain = tmp_path / "c65.txt"
    plain.write_bytes(BODY.encode())
    key = KEYS["log_eu1"]
    for given, keys, why in [
        ({"checkpoint_file": str(signed)}, ["not a key"], "--key is not a verifier key you can use"),
        ({"checkpoint_file": str(signed)}, key, "--key is not a verifier key you can use"),
        ({"checkpoint": "0:" + GENESIS}, [key], "COUNT:HASH has none"),
        ({"checkpoint_file": str(plain)}, [key], "--key checks nothing: --checkpoint-file carries "
         "no signature"),
    ]:  # fmt: skip
        code, text = _cli(str(SPIKE_LOG), {**given, "keys": keys})
        assert code == 2 and text.startswith("FAIL (failed closed)") and why in text, why


def test_without_the_extra_a_key_given_is_an_error_naming_the_install(tmp_path, monkeypatch):
    """cryptography blocked, as on an install without recusal[witness]: a key that matches a
    line cannot be checked, so the command says how to install, and exits 2."""
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    signed = tmp_path / "c40.txt"
    signed.write_bytes(C40_SIGNED.encode())
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(signed), "keys": [KEYS["log_eu1"]]})
    assert code == 2 and "--key cannot be checked here" in text
    assert 'pip install "recusal[witness]"' in text
    # without a key, nothing needs the extra: not checked, exit 2, the history still told
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(signed)})
    assert code == 2 and text.startswith("VERIFIED: the first 40 of 68") and C40_LINE in text


# ---- what cannot be read -------------------------------------------------------------------


def test_a_log_that_cannot_be_read_is_broken_and_named_by_its_file_name(tmp_path):
    # verify_file's words carry the path; the check's name the file alone (D-V1)
    absent = str(tmp_path / "absent.jsonl")
    check = check_log(absent, Anchor.count_hash(0, GENESIS), calls="f" * 64)
    assert check.source == Source("absent.jsonl", None, None, None)
    assert check.history == History(
        "broken", 0, 0, ["no audit log named 'absent.jsonl': a missing log is not an intact log"]
    )
    assert not verify_file(absent)[0] and tmp_path.name in verify_file(absent)[1][0]
    assert tmp_path.name not in "\n".join(check.lines()) + json.dumps(check.to_dict())
    assert check.calls[0].detail == "the history did not verify" and check.exit_code == 1


def test_a_damaged_log_is_broken_and_still_names_its_bytes(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS])
    with open(path, "a", encoding="utf-8") as f:
        f.write("{not json\n")
    check = check_log(path, _head(entries, 2))
    data = Path(path).read_bytes()
    assert check.source == Source("audit.jsonl", hashlib.sha256(data).hexdigest(), len(data), None)
    assert check.history == History("broken", 0, 0, verify_file(path)[1])


# ---- the command line ------------------------------------------------------------------------


def _cli(*args):
    out = io.StringIO()
    code = audit_check_command(*args[:1], **args[1], stdout=out)
    return code, out.getvalue()


def test_the_command_reads_a_c2sp_checkpoint_file(tmp_path, capsys):
    cp = tmp_path / "c65.txt"
    cp.write_bytes(BODY.encode())
    assert main(["audit", "check", str(SPIKE_LOG), "--checkpoint-file", str(cp)]) == 0
    out = capsys.readouterr().out
    assert out == (
        "VERIFIED: the first 65 of 68 entries (seq 0 to 64); 3 later entries (seq 65 to 67) "
        f"unwitnessed; {AS_GIVEN}\n"
        f"checkpoint: C2SP, origin {ORIGIN}, size 65, root {ROOT_65}, deployment agents-eu1\n"
        f"{_no_time(65)}\n"
    )
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp), "as_json": True})
    payload = json.loads(text)
    assert code == 0 and payload["anchor"]["origin"] == ORIGIN and payload["anchor"]["size"] == 65
    assert payload["through"] == 65 and payload["exit_code"] == 0


def test_a_signed_checkpoint_file_says_its_signatures_are_not_checked(tmp_path):
    cp = tmp_path / "c40.txt"
    cp.write_bytes(C40_SIGNED.encode())
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp)})
    assert code == 2 and text == (
        "VERIFIED: the first 40 of 68 entries (seq 0 to 39); 28 later entries (seq 40 to 67) "
        f"unwitnessed; {NOT_CHECKED}\n"
        f"checkpoint: C2SP, origin {ORIGIN}, size 40, root {ROOT_40}, deployment agents-eu1\n"
        f"{C40_LINE}\n"
        f"{_no_time(40)}\n"
    )
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp), "as_json": True})
    payload = json.loads(text)
    assert code == 2 == payload["exit_code"] and payload["anchor"]["status"] == "not_checked"


def test_the_command_exits_3_for_a_call_it_cannot_settle(tmp_path):
    path, entries, calls = _every_call(tmp_path)
    head = f"7:{entries[6]['hash']}"
    for status, expected in [("allowed", 0), ("provisional", 3), ("not_established", 3)]:
        code, text = _cli(path, {"checkpoint": head, "call": calls[status]})
        assert code == expected and f": {status}: " in text.splitlines()[-1]
        code, text = _cli(path, {"checkpoint": head, "call": calls[status], "as_json": True})
        assert code == expected == json.loads(text)["exit_code"]


@pytest.mark.parametrize(
    "content, why",
    [
        (None, "cannot read --checkpoint-file"),
        (b"\xff\xfe", "--checkpoint-file is not a C2SP checkpoint: 'utf-8' codec"),
        (BODY.encode("utf-16"), "--checkpoint-file is not a C2SP checkpoint: 'utf-8' codec"),
        (b"\xef\xbb\xbf" + BODY.encode(), "byte order mark"),
        (BODY.replace(f"\n{ROOT_65}", f"\n{ROOT_65}\n\tx").encode(), "control character"),
        (b"not a checkpoint\n", "--checkpoint-file is not a C2SP checkpoint"),
        (BODY.replace("\n", "\r\n").encode(), "carriage return"),
    ],
)
def test_a_checkpoint_file_that_is_not_one_is_an_error_exit_2(tmp_path, content, why):
    cp = tmp_path / "cp.txt"
    if content is not None:
        cp.write_bytes(content)
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp)})
    assert code == 2 and text.startswith("FAIL (failed closed)") and why in text


def test_the_command_refuses_a_checkpoint_file_with_an_extension_line(tmp_path):
    cp = tmp_path / "cp.txt"
    cp.write_bytes((BODY + "ext\n").encode())
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp)})
    assert code == 2 and text == (
        "FAIL (failed closed) - --checkpoint-file is refused: it carries an extension line "
        "('ext'), which no signature covers; recusal reads no checkpoint that has one\n"
    )
    code, text = _cli(str(SPIKE_LOG), {"checkpoint_file": str(cp), "as_json": True})
    assert code == 2 and json.loads(text)["failed_closed"] is True


def test_one_checkpoint_is_given_exactly(tmp_path, capsys):
    cp = tmp_path / "cp.txt"
    cp.write_bytes(BODY.encode())
    code, text = _cli(str(SPIKE_LOG), {})
    assert code == 2 and "one checkpoint" in text
    code, text = _cli(str(SPIKE_LOG), {"checkpoint": "0:" + GENESIS, "checkpoint_file": str(cp)})
    assert code == 2 and "one checkpoint" in text
    with pytest.raises(SystemExit) as both:
        main(["audit", "check", str(SPIKE_LOG), "--checkpoint", "0:x", "--checkpoint-file", "f"])
    assert both.value.code == 2
    with pytest.raises(SystemExit) as neither:
        main(["audit", "check", str(SPIKE_LOG)])
    assert neither.value.code == 2
