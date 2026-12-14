# A proof vector anyone can check

An audit log, its checkpoint cosigned by a witness, and the two PUBLIC keys that check it.
Run the three commands below and compare what they print with `expected/`. Then make a
vector of your own with keys of your own (`sign_your_own.py`).

| File | What it is |
|---|---|
| `audit.jsonl` | An audit log of 31 gate decisions, recorded by recusal in the 0.23 C2SP spike (2026-12-13). Synthetic: no one's real history. The same bytes as `tests/fixtures/tlog_spike_pq_audit.jsonl`. |
| `checkpoint.cosigned` | Its C2SP checkpoint (size 31) as a signed note: signed by the log's ML-DSA-44 key, then cosigned by a test witness, omniwitness (the Go reference witness, run locally in the spike), with its ML-DSA-44 key. The same bytes as `tests/fixtures/tlog_spike_pq_C31.cosigned`. |
| `checkpoint.log-signed` | The same checkpoint with the witness's line taken out: what the log can show without its witness. |
| `log.vkey` | The log's public verifier key, in the C2SP signed-note form. |
| `witness.vkey` | The test witness's public verifier key. |
| `expected/` | What each run prints with the clock 61 minutes after the witness's time: 1797124786 (2026-12-13T01:19:46Z). `tests/test_proof_vector.py` runs the three commands from this page at that clock and compares. |
| `sign_your_own.py` | Makes a vector of your own with disposable keys (below). |

No private key is here. The keys are test keys: the spike's operator ran both the log and the
witness, so this vector shows the formats and the check, not an independent witness. Trust
them for nothing but this example. recusal trusts no key by default: a key counts only when
you name it on the command line, with `--key` or `--witness`.

## Check it

You need recusal with the witness extra. From a checkout, at the repository root:
`pip install ".[witness]"`. Then, in this folder (bash):

```bash
# 1. the log's key, and the witness you require: witnessed, the first 31 entries, exit 0
recusal audit check audit.jsonl --checkpoint-file checkpoint.cosigned --key "$(cat log.vkey)" --witness "$(cat witness.vkey)"

# 2. the checkpoint the log signed alone, the same witness required: NOT WITNESSED, exit 2
recusal audit check audit.jsonl --checkpoint-file checkpoint.log-signed --key "$(cat log.vkey)" --witness "$(cat witness.vkey)"

# 3. both keys and a one-hour limit: the 31 entries match, OVERDUE, exit 2
recusal audit check audit.jsonl --checkpoint-file checkpoint.cosigned --key "$(cat log.vkey)" --witness "$(cat witness.vkey)" --max-age 1h
```

In PowerShell, write `--key (Get-Content log.vkey) --witness (Get-Content witness.vkey)`.

Your runs read your computer's clock. Run 2 prints exactly `expected/2-witness-missing.txt`;
runs 1 and 3 differ from `expected/` only where they say how old the witness's cosignature is
by your clock: the age line, and the first line of run 3. Run 1 has no limit and exits 0 at any
time. Run 3 is overdue on any clock later than an hour after the witness's time, and its first
line says so: OVERDUE, the entries the witness confirmed, how old that is, and your limit. The
history's own line, VERIFIED, follows it. Run 2's first line says NOT WITNESSED: the witness
you required did not cosign the checkpoint, so the entries are checked only against the
log's own signature, the operator's. The history's line follows it as MATCHES CHECKPOINT,
never VERIFIED, and a call you ask about with `--call` is not established, never allowed or
refused.

Without `--key` and `--witness`, the same command does not authenticate the checkpoint: it
says the signatures were not checked and exits 2.

What a witnessed checkpoint shows: the witness saw a log whose first 31 entries have this
Merkle root, at the time in its cosignature. What it does not show: whether a newer
checkpoint exists. A checkpoint that travels with the log cannot say that; it needs a source
for the witness's latest state other than the log's operator.

## Make your own

```bash
python examples/proof-vector/sign_your_own.py NEW_FOLDER
```

It makes two disposable ML-DSA-44 keys (`recusal key generate`) in a temporary folder,
records five gate decisions, signs the checkpoint with the log's key, has the reference
witness, run in the same process, cosign it, and writes the log, the cosigned checkpoint and
the two public keys to NEW_FOLDER. The temporary folder, with both private keys, is removed
before it exits. It prints the command that checks the new vector and runs it. That witness
is a stand-in run by the same process as the log, so it shows the files and the check, not
independence.
