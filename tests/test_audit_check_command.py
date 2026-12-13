"""0.23 design, section 3.4: the one verifier command the customer runs.

``recusal audit check LOG --checkpoint COUNT:HASH [--call HASH] [--json]``: the checkpoint is
the one the customer fetched from their own witness. Two results, never one green
"verified": how far the history is verified (exit 0 only for verified, with any later
entries named as unwitnessed), and, for a call, what that verified prefix establishes. The
log is read strictly, as ``audit verify`` reads it: an unreadable line is a break, never
skipped. ``audit verify`` and its exact ``--expect-head`` are unchanged. Written before the
code."""

import io
import json

import pytest

from recusal.__main__ import audit_check_command, main
from recusal.audit import GENESIS, AuditLog, load
from recusal.evidence import Finding, compute_verdict

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])


def _log(tmp_path, decisions, name="audit.jsonl"):
    path = tmp_path / name
    log = AuditLog(str(path))
    for i, verdict in enumerate(decisions):
        log.append(verdict, action={"call": i})
    return str(path), load(str(path))


def _run(*args):
    out = io.StringIO()
    code = audit_check_command(*args[:1], **args[1], stdout=out)
    return code, out.getvalue()


def _check(path, checkpoint, **kw):
    return _run(path, {"checkpoint": checkpoint, **kw})


def test_verified_exactly_exits_0_and_says_how_far(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, PASS])
    code, out = _check(path, f"3:{entries[2]['hash']}")
    assert code == 0
    assert out.startswith("VERIFIED: the first 3 of 3 entries (seq 0 to 2); checkpoint as_given")
    assert "unwitnessed" not in out


def test_later_entries_are_named_unwitnessed_never_verified(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 5)
    code, out = _check(path, f"3:{entries[2]['hash']}")
    assert code == 0
    assert out.startswith(
        "VERIFIED: the first 3 of 5 entries (seq 0 to 2); 2 later entries (seq 3 to 4) unwitnessed;"
    )


def test_a_rolled_back_log_is_short_and_exits_1(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 2)
    code, out = _check(path, f"5:{'a' * 64}")
    assert code == 1 and out.startswith("SHORT OF CHECKPOINT")


def test_a_rewritten_log_is_a_conflict_and_exits_1(tmp_path):
    _, real = _log(tmp_path, [PASS] * 3, "real.jsonl")
    forged, _ = _log(tmp_path, [FAIL] * 3, "forged.jsonl")
    code, out = _check(forged, f"3:{real[2]['hash']}")
    assert code == 1 and out.startswith("CONFLICT")


def test_an_unreadable_line_is_a_break_never_skipped(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 3)
    with open(path, "a", encoding="utf-8") as f:
        f.write("{not json\n")
    code, out = _check(path, f"3:{entries[2]['hash']}")
    assert code == 1 and out.startswith("BROKEN")


def test_a_missing_log_is_not_verified(tmp_path):
    code, out = _check(str(tmp_path / "absent.jsonl"), f"0:{GENESIS}")
    assert code == 1 and out.startswith("BROKEN")


@pytest.mark.parametrize("bad", ["", "3", "x:abc", "-1:abc", "3:"])
def test_a_malformed_checkpoint_is_an_error_exit_2(tmp_path, bad):
    path, _ = _log(tmp_path, [PASS])
    code, out = _check(path, bad)
    assert code == 2 and "COUNT:HASH" in out


def test_a_call_reports_its_disposition_from_the_verified_prefix(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    log = AuditLog(path)
    log.append(FAIL, action={"supersedes_seq": 0, "supersedes_hash": entries[0]["hash"]})
    code, out = _check(path, f"1:{entries[0]['hash']}", call=entries[0]["hash"])
    # a provisional call does not exit 0 (0.23 sign-off, 4.5): exit 3
    assert code == 3
    assert "provisional" in out and "final authorization is not established" in out


def test_a_call_is_not_judged_from_a_history_that_failed(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 2)
    code, out = _check(path, f"5:{'a' * 64}", call=entries[0]["hash"])
    assert code == 1 and "not_established" in out


def test_json_carries_both_results(tmp_path):
    path, entries = _log(tmp_path, [PASS] * 3)
    code, out = _check(path, f"2:{entries[1]['hash']}", call=entries[0]["hash"], as_json=True)
    payload = json.loads(out)
    assert code == 0 and payload["exit_code"] == 0
    assert (payload["status"], payload["through"], payload["entries"]) == ("verified", 2, 3)
    assert payload["unwitnessed"] == 1 and payload["problems"] == []
    # allowed names where the checkpoint ends (0.23 sign-off, 4.2); the calls are a list, one
    # element for one call (D-A7: no separate "call" key)
    assert "call" not in payload
    assert payload["calls"] == [
        {
            "hash": entries[0]["hash"],
            "position": 0,
            "recorded": "PASS",
            "status": "allowed",
            "detail": "as of the checkpoint (the first 2 entries), the gate let it through "
            "(Recusal deferred to the host), not that it ran, and no refusal inside the "
            "checkpoint names it. A correction recorded after the checkpoint, or left out of "
            "the log handed over, would not appear here",
            "witnessed": True,
            "corrected_by": None,
            "shown": {},
        }
    ]


def test_the_command_line_reaches_it(tmp_path, capsys):
    path, entries = _log(tmp_path, [PASS] * 2)
    code = main(["audit", "check", path, "--checkpoint", f"1:{entries[0]['hash']}"])
    assert code == 0
    assert capsys.readouterr().out.startswith(
        "VERIFIED: the first 1 of 2 entries (seq 0); 1 later entry (seq 1) unwitnessed;"
    )


def test_audit_verify_is_unchanged_by_it(tmp_path, capsys):
    path, entries = _log(tmp_path, [PASS] * 2)
    # the exact anchor still fails a log with entries past it
    assert main(["audit", "verify", path, "--expect-head", f"1:{entries[0]['hash']}"]) == 1
