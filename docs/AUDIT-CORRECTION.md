# When the audit log said allow and the caller was told deny

An engineering note on a defect fixed in `recusal` 0.19.0 (2026-12-03).

**What happened.** Recusal writes its decision to the local audit log, then sends the entry to each
sink you have configured. If a sink fails, the call is denied, because the record is part of the
control. Up to 0.18.2 the entry already written stayed as it was. The call was refused, and the log
said it could go ahead.

**What changed.** An entry is never edited, since the log is a hash chain. From 0.19.0 a second entry
follows the first, with the deny, the reason and `supersedes_seq`, the number of the entry it
corrects. From 0.19.2 it also has `supersedes_hash`, that entry's hash: a log renamed between the two
starts its numbers again, and the hash still names the one entry.

```python
from recusal import AuditLog, decide
from recusal.audit import load


class Down:
    def write(self, entry):
        raise OSError("unavailable")


log = AuditLog("audit.jsonl", sinks=[Down()])
decision, _ = decide("refund", {"order": "A-17"}, lambda name, args: [], audit=log, surface="app")
print("caller:", decision)
for entry in load("audit.jsonl"):
    action = entry["action"]
    print("log:", entry["seq"], action["decision"], action.get("supersedes_seq"))
```

```text
caller: deny
log: 0 defer None
log: 1 deny 0
```

`defer` means the policy had no objection. On 0.18.2 the last line is missing.

**What can still happen.**

- If the second entry cannot be written either, the call is still denied and the first entry stands
  alone.
- The sink that failed is not asked again, so it may hold the first entry alone.
- If only the disk sync of the second entry fails, that entry is in the local log and in no sink.

**If you read these logs.** Treat an entry that a later `supersedes_hash` names as corrected, or
`supersedes_seq` in a log written by 0.19.0 or 0.19.1. In a log
written by 0.18.2 or earlier, with sinks or `fsync=True`, an entry that let a call go ahead may
belong to a call that was refused.
