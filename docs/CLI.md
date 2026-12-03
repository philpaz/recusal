# Command line reference

## Verify an audit log

`recusal audit verify LOG` strictly checks every JSONL record and the hash chain.
It exits 0 for an intact log, 1 for a broken or tampered log, and 2 when the log
cannot be read or the verification request is invalid. A missing log is an error.

Use `--print-head` to print the verified head as `COUNT:HASH`, with no other
output. Save that value as an external anchor and pass it to a later verification
with `--expect-head`:

```bash
anchor=$(recusal audit verify audit.jsonl --print-head)
recusal audit verify audit.jsonl --expect-head "$anchor"
```

The expected head detects truncation and changes to the chain after the anchor was
recorded. An existing empty log has the anchor `0:` followed by the GENESIS hash.
`--print-head` and `--json` cannot be used together.
