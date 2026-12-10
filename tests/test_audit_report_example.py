"""Tests for the verified audit refusal report example."""

import json

from examples import audit_report
from recusal import AuditLog, Finding, __version__
from recusal.audit import verify_file
from recusal.claude_code import decide


def _policy(tool, arguments):
    if tool == "Write" and arguments.get("path") == "/protected":
        return [Finding.fail("protected_path", severity="CRITICAL", message="protected")]
    return []


def test_report_summarizes_real_audited_decisions(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path=path)
    decide(
        "Write",
        {"path": "/protected"},
        _policy,
        audit=log,
        surface="example.writer",
        control={"policy_id": "safe-writes", "version": 1},
    )
    decide(
        "Write",
        {"path": "/review"},
        _policy,
        audit=log,
        surface="example.writer",
        control={"version": 1, "policy_id": "safe-writes"},
    )
    decide(
        "Read",
        {},
        _policy,
        audit=log,
        surface="example.reader",
        allow_on_pass=True,
        control={"version": 1, "policy_id": "reader"},
    )

    result = audit_report.report(path)
    assert result["verified"] is True
    assert result["problems"] == []
    summary = result["summary"]
    assert summary["total_entries"] == 3
    assert summary["decisions"] == {"deny": 1, "defer": 1, "allow": 1}
    assert summary["refusals"] == {
        "by_tool": {"Write": 1},
        "by_check": {"protected_path": 1},
    }
    assert summary["controls"] == [
        {"policy_id": "reader", "recusal_version": __version__, "version": 1},
        {"policy_id": "safe-writes", "recusal_version": __version__, "version": 1},
    ]


def test_tampered_log_has_no_summary_and_is_not_loaded(tmp_path, monkeypatch):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path=path)
    decide("Write", {"path": "/protected"}, _policy, audit=log, surface="example.writer")
    record = json.loads(open(path, encoding="utf-8").read())
    record["actor"] = "rewritten"
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")

    def unexpected_load(_path):
        raise AssertionError("load must not run after failed verification")

    monkeypatch.setattr(audit_report, "load", unexpected_load)
    result = audit_report.report(path)
    assert result["verified"] is False
    assert result["problems"]
    assert result["summary"] is None


def test_empty_log_has_valid_empty_summary(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    result = audit_report.report(str(path))
    assert verify_file(str(path)) == (True, [])
    assert result == {
        "verified": True,
        "problems": [],
        "summary": {
            "total_entries": 0,
            "decisions": {"deny": 0, "defer": 0, "allow": 0},
            "refusals": {"by_tool": {}, "by_check": {}},
            "controls": [],
        },
    }


def test_missing_action_counts_without_inventing_a_refusal(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path=path)
    from recusal import compute_verdict

    log.append(compute_verdict([]))
    result = audit_report.report(path)
    assert result["verified"] is True
    assert result["summary"]["total_entries"] == 1
    assert result["summary"]["decisions"] == {"deny": 0, "defer": 0, "allow": 0}
    assert result["summary"]["refusals"] == {"by_tool": {}, "by_check": {}}


def test_expected_head_mismatch_fails_without_summary(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path=path)
    decide("Write", {"path": "/protected"}, _policy, audit=log, surface="example.writer")
    result = audit_report.report(path, expected_head=(99, "0" * 64))
    assert result["verified"] is False
    assert any("anchor" in problem or "mismatch" in problem for problem in result["problems"])
    assert result["summary"] is None


def test_summarize_defensive_deduplicated_and_deterministic():
    controls = [{"b": 2, "a": 1}, {"a": 1, "b": 2}]
    entries = [
        {
            "action": {"decision": "deny", "tool": "Z", "control": controls[0]},
            "failures": [{"check": "z"}, {"check": "a"}, {"check": "a"}],
        },
        {
            "action": {"decision": "deny", "tool": "A", "control": controls[1]},
            "failures": "malformed",
        },
        {"action": {"decision": "defer", "tool": "Z"}, "failures": [{"check": "ignored"}]},
        {"action": {"decision": "allow", "tool": "Z"}},
        {"action": {"decision": ["deny"], "tool": ["malformed"]}},
        {"action": None},
        {"failures": []},
    ]
    before = json.dumps(entries, sort_keys=True)
    result = audit_report.summarize(entries)
    assert result["total_entries"] == 7
    assert result["decisions"] == {"deny": 2, "defer": 1, "allow": 1}
    assert result["refusals"] == {"by_tool": {"A": 1, "Z": 1}, "by_check": {"a": 2, "z": 1}}
    assert result["controls"] == [{"a": 1, "b": 2}]
    assert json.dumps(entries, sort_keys=True) == before
    assert result == audit_report.summarize(list(reversed(entries)))
