"""The append race (0.23 architecture review, probe D): ``recusal audit check`` on a log that
grows while it is being checked must judge one length of it, never a mix of two.

Before 0.23's one read, the command read the log three times (the strict verdict, the entries
for the history, the entries again for the call): a gate appending between those reads gave
a history over one length and a call judged over another (an entry the verified count did
not include cited as past the checkpoint). This test drives the command itself, so it runs
unchanged against the code before the fix, and fails there."""

import io
import json
import re

import pytest

from recusal import audit
from recusal.__main__ import audit_check_command
from recusal.audit import AuditLog
from recusal.evidence import Finding, compute_verdict

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])


@pytest.mark.parametrize("at_once", [False, True], ids=["a line per read", "the rest at once"])
def test_a_log_that_grows_while_it_is_checked_is_judged_on_one_read(tmp_path, monkeypatch, at_once):
    # three lines written in advance: a permit, a plain entry, then the hook's refusal that
    # corrects the permit. The log holds only the permit when the check starts; each time
    # any reader finishes reading the log, the next line is appended, as a gate would (or,
    # at_once, every line left, so that any second read at all sees the correction).
    scratch = tmp_path / "scratch.jsonl"
    log = AuditLog(str(scratch))
    permit = log.append(PASS, action={"call": "deploy"})
    log.append(PASS, action={"call": "other"})
    log.append(FAIL, action={"supersedes_seq": 0, "supersedes_hash": permit["hash"]})
    lines = scratch.read_bytes().splitlines(keepends=True)
    path = tmp_path / "audit.jsonl"
    path.write_bytes(lines[0])
    pending = lines[1:]
    real = audit._lines

    def then_it_grows(fh):
        yield from real(fh)
        while pending:
            with open(path, "ab") as f:
                f.write(pending.pop(0))
            if not at_once:
                break

    monkeypatch.setattr(audit, "_lines", then_it_grows)
    out = io.StringIO()
    code = audit_check_command(
        str(path), checkpoint=f"1:{permit['hash']}", call=permit["hash"], as_json=True, stdout=out
    )
    payload = json.loads(out.getvalue())
    # one length throughout: the counts add up, and no entry the call cites lies past them
    assert payload["entries"] == payload["through"] + payload["unwitnessed"]
    cited = [int(n) for n in re.findall(r"seq (\d+), past the checkpoint", str(payload))]
    assert all(n < payload["entries"] for n in cited), (cited, payload["entries"])
    # and that length is the log's when the check began: the permit alone
    assert (payload["status"], payload["entries"], payload["through"]) == ("verified", 1, 1)
    assert [call["status"] for call in payload["calls"]] == ["allowed"] and code == 0
    assert len(path.read_bytes().splitlines()) > 1  # the log did grow during the check
