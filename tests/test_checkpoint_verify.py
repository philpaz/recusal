"""0.23 design, section 5 (`_internal/recusal-023-design-2026-12-12.md`): checking a log
against a checkpoint gives TWO results, never one green "verified".

History: how much of the log a checkpoint the customer obtained independently covers
(verified through N, with later entries unwitnessed; short of the checkpoint; a conflict at
or below it; a broken chain). Disposition: what that verified prefix establishes for one
call (allowed, refused, superseded by a later refusal, provisional where the correction lies
past the checkpoint, not established where the call does). Written before the code, against
logs built by the real AuditLog. The existing exact-head ``verify`` is not changed."""

import json

import pytest

from recusal.audit import GENESIS, AuditLog, load, verify
from recusal.checkpoint import Checkpoint, disposition, verify_through
from recusal.evidence import Finding, compute_verdict

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])


def _log(tmp_path, decisions):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for i, verdict in enumerate(decisions):
        log.append(verdict, action={"tool": "Bash", "call": i})
    return path, load(str(path))


def _head(entries, n):
    return Checkpoint(length=n, last_hash=entries[n - 1]["hash"] if n else GENESIS)


def test_the_log_the_checkpoint_covers_exactly_is_verified_through_its_count(tmp_path):
    _, entries = _log(tmp_path, [PASS, FAIL, PASS])
    result = verify_through(entries, _head(entries, 3))
    assert (result.status, result.through, result.unwitnessed) == ("verified", 3, 0)
    assert result.problems == []


def test_entries_past_the_checkpoint_are_counted_as_unwitnessed_never_verified(tmp_path):
    _, entries = _log(tmp_path, [PASS] * 5)
    result = verify_through(entries, _head(entries, 3))
    assert (result.status, result.through, result.unwitnessed) == ("verified", 3, 2)


def test_a_shorter_valid_history_is_short_of_the_checkpoint(tmp_path):
    _, entries = _log(tmp_path, [PASS] * 5)
    checkpoint = _head(entries, 5)
    older = entries[:3]
    assert verify(older)[0]  # internally valid: only the checkpoint shows the rollback
    result = verify_through(older, checkpoint)
    # a short history verifies nothing (0.23 sign-off, 4.3); the entries held are in the words
    assert (result.status, result.through) == ("short", 0)
    assert "5" in result.problems[0] and "3" in result.problems[0]


def test_a_rewritten_entry_inside_the_checkpoint_is_a_conflict(tmp_path):
    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    checkpoint = _head(entries, 3)
    # rewrite the tail suffix and recompute its hashes: today's verify passes it
    other = tmp_path / "other"
    other.mkdir()
    _, forged = _log(other, [PASS, PASS, FAIL])
    assert verify(forged)[0]
    result = verify_through(forged, checkpoint)
    assert result.status == "conflict" and result.through == 0


def test_a_broken_chain_is_broken_whatever_the_checkpoint(tmp_path):
    _, entries = _log(tmp_path, [PASS, PASS, PASS])
    checkpoint = _head(entries, 3)
    tampered = [dict(e) for e in entries]
    tampered[1]["decision"] = "FAIL"
    result = verify_through(tampered, checkpoint)
    assert result.status == "broken" and result.through == 0 and result.problems


def test_an_empty_checkpoint_verifies_nothing_and_counts_the_rest(tmp_path):
    _, entries = _log(tmp_path, [PASS, PASS])
    result = verify_through(entries, Checkpoint(0, GENESIS))
    assert (result.status, result.through, result.unwitnessed) == ("verified", 0, 2)


def _supersede(tmp_path, entries):
    """Append the deny that follows a committed permit whose sink failed, as the hook does."""
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    first = entries[0]
    log.append(
        FAIL,
        action={
            "tool": "Bash",
            "decision": "deny",
            "supersedes_seq": first["seq"],
            "supersedes_hash": first["hash"],
        },
    )
    return load(str(tmp_path / "audit.jsonl"))


def test_a_permit_inside_the_checkpoint_reads_as_allowed_deferred_never_ran(tmp_path):
    _, entries = _log(tmp_path, [PASS, FAIL])
    through = verify_through(entries, _head(entries, 2)).through
    allowed = disposition(entries, entries[0]["hash"], through)
    assert allowed.status == "allowed" and "not that it ran" in allowed.detail
    assert disposition(entries, entries[1]["hash"], through).status == "refused"


def test_a_correction_inside_the_checkpoint_supersedes_the_permit(tmp_path):
    _, entries = _log(tmp_path, [PASS])
    entries = _supersede(tmp_path, entries)
    through = verify_through(entries, _head(entries, 2)).through
    assert disposition(entries, entries[0]["hash"], through).status == "superseded"


def test_a_correction_past_the_checkpoint_leaves_the_permit_provisional(tmp_path):
    # the design's release test: the witnessed prefix ends at the permit, the correction is
    # local only; every hash is valid, and "verified approval" would mislead
    _, entries = _log(tmp_path, [PASS])
    entries = _supersede(tmp_path, entries)
    result = verify_through(entries, _head(entries, 1))
    assert (result.status, result.through, result.unwitnessed) == ("verified", 1, 1)
    found = disposition(entries, entries[0]["hash"], result.through)
    assert found.status == "provisional"
    assert "unwitnessed" in found.detail and "not established" in found.detail


def test_a_call_past_the_checkpoint_is_not_established(tmp_path):
    _, entries = _log(tmp_path, [PASS, PASS, PASS])
    found = disposition(entries, entries[2]["hash"], 2)
    assert found.status == "not_established"


def test_a_call_not_in_the_log_is_not_established(tmp_path):
    _, entries = _log(tmp_path, [PASS])
    assert disposition(entries, "f" * 64, 1).status == "not_established"


@pytest.mark.parametrize("count", [-1, 2])
def test_a_checkpoint_that_cannot_describe_this_log_is_refused_not_guessed(tmp_path, count):
    _, entries = _log(tmp_path, [PASS])
    if count < 0:
        with pytest.raises(ValueError):
            verify_through(entries, Checkpoint(count, GENESIS))
    else:
        result = verify_through(entries, Checkpoint(count, entries[0]["hash"]))
        assert result.status == "short"


def test_the_file_round_trip_is_what_is_checked(tmp_path):
    path, _ = _log(tmp_path, [PASS, PASS])
    lines = path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines]
    assert verify_through(entries, _head(entries, 2)).status == "verified"


def test_only_a_refusal_that_names_the_call_supersedes_it(tmp_path):
    _, entries = _log(tmp_path, [PASS])
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    first = entries[0]
    log.append(PASS, action={"supersedes_seq": first["seq"], "supersedes_hash": first["hash"]})
    entries = load(str(tmp_path / "audit.jsonl"))
    assert disposition(entries, first["hash"], 2).status == "allowed"


def test_a_checkpoint_that_is_not_one_is_refused_never_a_conflict(tmp_path):
    """Sign-off review 3, change 3 (its runs B6 to B8): verify_through read a hash in
    capitals, a hash that is not one, and a count of 0 naming an entry's hash as a conflict
    with the log. Each describes no log, so each raises ValueError, as Anchor.count_hash
    does; a well-formed hash that is not the entry's is still a conflict, and the genesis
    hash at count 0 verifies."""
    _, entries = _log(tmp_path, [PASS, PASS, PASS])
    h = entries[2]["hash"]
    for count, head, said in (
        (3, h.upper(), "a checkpoint's hash is 64 lowercase hex digits"),
        (3, "not-a-hash", "a checkpoint's hash is 64 lowercase hex digits"),
        (3, h[:63], "a checkpoint's hash is 64 lowercase hex digits"),
        (3, h + "\n", "a checkpoint's hash is 64 lowercase hex digits"),
        (3, None, "a checkpoint's hash is 64 lowercase hex digits"),
        (0, entries[0]["hash"], "a checkpoint of no entries names the genesis hash"),
        (True, h, "a checkpoint's count is a whole number of entries"),
    ):
        with pytest.raises(ValueError, match=said):
            verify_through(entries, Checkpoint(count, head))
    # the controls: a well-formed hash that is not the entry's is a real disagreement
    assert verify_through(entries, Checkpoint(3, entries[1]["hash"])).status == "conflict"
    assert verify_through(entries, Checkpoint(3, h)).status == "verified"
    assert verify_through(entries, Checkpoint(0, GENESIS)).status == "verified"


def test_the_covered_check_refuses_a_checkpoint_that_is_not_one_itself(tmp_path):
    """Sign-off review 3, round 4: the check that compares a verified chain with a
    checkpoint returned a verified history for a count of 0 on the promise that every caller
    had refused any other hash first. It refuses it itself now, by the one rule: a fourth
    caller that does not check first, here the private function and the anchor path that
    reaches it without check_log, gets the same ValueError, never a verified history."""
    from recusal.checkpoint import Anchor, History, _against, _covered

    _, entries = _log(tmp_path, [PASS, PASS])
    h = entries[1]["hash"]
    for count, head, said in (
        (0, entries[0]["hash"], "a checkpoint of no entries names the genesis hash"),
        (0, "0" * 63, "a checkpoint's hash is 64 lowercase hex digits"),
        (2, h.upper(), "a checkpoint's hash is 64 lowercase hex digits"),
        (-1, GENESIS, "a checkpoint's count is a whole number of entries"),
    ):
        with pytest.raises(ValueError, match=said):
            _covered(entries, Checkpoint(count, head))
        with pytest.raises(ValueError, match=said):
            _against(entries, Anchor("count_hash", count, head, None, "as_given", ()))
    # the controls: the genesis hash at 0, and the last entry's hash at 2
    assert _covered(entries, Checkpoint(0, GENESIS)) == History("verified", 0, 2, [])
    assert _covered(entries, Checkpoint(2, h)) == History("verified", 2, 0, [])
