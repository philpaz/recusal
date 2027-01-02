# Command line reference

Every command and flag of `python -m recusal` (also installed as `recusal`), as
`--help` prints them. `tests/test_cli_reference.py` reads the parser and fails if a
flag is missing here, so this page cannot fall behind the code.

```text
python -m recusal [--version] {init,verdict,audit,key,mcp,doctor,demo} ...
```

| Flag | What it does |
|---|---|
| `--version` | Prints the installed version. |

## `init`

Scaffolds a Claude Code PreToolUse gate (`.claude/hooks` and `settings.json`), or with
`--host codex` a Codex CLI one (`.codex/hooks` and `hooks.json`).

Codex setup verifies that the chosen interpreter can initialize the selected starter policy.
On a repeat install, it checks the existing registration's launcher, interpreter path,
matcher, synchronous execution and failure behavior. A custom launcher needs manual review.
The hook contract is tested with Codex CLI 0.174.0. Codex CLI 0.147.0 ignores `onFailure`.

| Flag | What it does |
|---|---|
| `--dir DIR` | The project directory to scaffold into. Default: the current directory. |
| `--posture {deny-list,allowlist}` | `deny-list` refuses what is known to be bad and defers the rest (broad channels). `allowlist` denies by default: nothing runs unless it is named (high-stakes channels). |
| `--writable-root WRITABLE_ROOT` | Allowlist posture only: the directory subtree that writes are confined to. |
| `--launcher {auto,posix,powershell,both}` | Which fail-closed launcher to register. `auto` (the default) is PowerShell on Windows and POSIX elsewhere; `both` suits a `settings.json` shared across operating systems, at the cost of the gate running twice per call on Windows hosts with Git Bash. |
| `--repair-launcher` | Brings a gate from an earlier release to the start `init` writes now. It writes the start part into the gate file, between two marked lines, and replaces the canonical recusal launchers in `settings.json` with the right ones for this host (a Windows install from before 0.4.2 has a POSIX launcher that fails open under the PowerShell fallback). With `--host codex`, and `--scope user` for the gate of every project, it does the same for a Codex gate, whose interpreter stays. Your policy, every other line of the gate file and custom hooks are never touched, and run again it changes nothing. A gate file it cannot write the start into is left as it is, with the reason and what to do: one that imports a package other than recusal and Python's standard library, for example. Exit 1 where it leaves the gate file for such a reason and there is no launcher to replace either. For a Codex gate it is used without `--python`, `--audit` and `--allow-cleanup`. |
| `--host {claude-code,codex}` | Which agent to scaffold for. `claude-code` (the default) writes `.claude/`; `codex` writes `.codex/hooks/recusal_gate.py` and registers it in `.codex/hooks.json` for every tool, with `"onFailure": "block"`. Codex runs the hook only once you trust it in its hooks review. In a linked git worktree, where Codex reads project hooks from the root checkout, `init` refuses a project hook. `--launcher` is for Claude Code only. |
| `--scope {project,user}` | Codex only: register in the project's `.codex` folder (the default), or in your Codex folder (`CODEX_HOME`, else `~/.codex`) for every project. |
| `--python PYTHON` | Codex only: the interpreter the hook starts the gate with, named by absolute path. Default: the one running `init`. It must have recusal and be able to initialize the policy when it is started isolated (no `PYTHONPATH`, no user site folder), or `init` refuses; `init` warns when it is inside the project. |
| `--audit PATH` | Codex only: writes an audited gate, which records its decisions to this hash-chained audit log. A call whose decision cannot be recorded is refused, and stderr says when that refusal is not on record (the README's audited gate section lists when). A relative `PATH` is resolved against `--dir` when `init` runs (a leading `~` is your home folder), and the gate holds the absolute path, with `--scope user` too. The log's folder is created if it is missing; the first record creates the log. `init` refuses a log it cannot write, and refuses to leave in place an existing gate that does not record to this log. |
| `--allow-cleanup {yes,no}` | Answers the one-time cleanup question. `yes` asks you to confirm at a terminal, and on a typed yes adds an `allow` entry for `build`, `dist` and `node_modules` to `.recusal.json` in your home folder, so the gate stops refusing a recursive `rm` of one of those folders directly under a project's root (the host's own permission checks still decide whether it runs); entries already in the file are kept, and the separate `git clean` consent is never written. Where stdin and stdout are not both a terminal (on Windows, a console), `yes` writes nothing and exits 1, however `recusal` was started: for a setup with no one at a terminal, a person adds `{"rule": "destructive_command", "remove": ["build", "dist", "node_modules"]}` to the `allow` list of the home `.recusal.json` by hand. `no` writes nothing. Without the flag, `init` asks only when run at a terminal, and anywhere else writes nothing; it asks only where the gate it leaves reads settings files and has a project root, and a `yes` elsewhere still asks, then writes the entry and says that gate does not use it. It writes only a file the gate reads, or nothing (exit 1). An operator's command: it writes with the permissions of whoever runs it. A program that can type into a terminal it gave `init` can answer the confirmation; run by an agent under the gate, `init` without `--allow-cleanup no` is also refused (`consent_self_grant`) in its plain forms. Not asked for an allowlist gate, which reads no settings file, or when `init` did not write its gate. |

## `verdict`

Adjudicates a findings JSON file to PASS, RETRY or FAIL (exit 0, 1 or 2): the CI
primitive. Its argument is a JSON array of findings, or an object with a `findings`
array; `-` reads standard input, as UTF-8. Evidence that names a key twice is refused. So, unless
`--lenient` is given, is a failure that names no severity, which would not count, and a
finding whose `status` and `passed` disagree.

| Flag | What it does |
|---|---|
| `--json` | Writes the verdict as JSON instead of text. |
| `--lenient` | Accepts findings that omit `status` or `passed` as passing. The strict default rejects them, so a failure cannot pass silently. |

## `audit verify`

Verifies a JSONL audit log's hash chain: exit 0 intact, 1 broken, 2 error. Its
argument is the path to the log. A line it cannot read, and one that names the same key
twice, is a broken log. A log that is being written to while it is read is read again before
it is called broken.

Rotate a log by renaming it. Do not copy it and then truncate it: an entry being written at
that moment would be left at the start of the new log with a number from the old one, and the
new log would not verify. On Windows the rename is refused while an entry is being written;
try it again.

| Flag | What it does |
|---|---|
| `--expect-head COUNT:HASH` | An anchor for the head kept outside the log; catches truncation, a rewritten tail and forged appends. |
| `--json` | Writes the result as JSON instead of text. |
| `--print-head` | On successful verification, prints the head as `COUNT:HASH` followed by one newline, with no other output. Cannot be combined with `--json`. |

On Python 3.11 and older, an entry nested nearly as deeply as the interpreter can parse can be read
by one caller and not by another that runs deeper in its own stack. The next append may then miss
it, and this command reports the chain as broken.

## `audit check`

Checks a JSONL audit log against a checkpoint you supply, and gives two results, never one:
how far the history is verified, and, for a call, what that verified part shows. The command
cannot tell where a checkpoint came from: it counts as your witness's only when it is checked
with `--witness` and that witness's key. Beside the two results it names what is known of who
made the checkpoint:
`as_given` (taken as supplied, with no signature), `not_checked` (it carries signatures, but
none by its log was checked against a key you gave), `authenticated` (its log's signature
verifies under a key you gave with `--key`, and no signature by a key you gave fails; no
witness was required), `witnessed` (that, and every witness you required with `--witness`
cosigned it), `witness_missing` (a witness you required has no cosignature on it under the
key you gave) or `signature_failed` (a signature by a key you gave does not verify: the checkpoint is refused
whole, and the history is `SIGNATURE FAILED`, verifying nothing). Each signature line is named
with its signer, key ID, algorithm, role (`log` where its name is the checkpoint's origin,
`cosigner` otherwise), status (`verified`, `failed`, `unknown_key` for a line by no key you
gave, `not_checked` where you gave none) and, where it verified and carries one, its time. Exit
0 verified, 1 short of the checkpoint, a conflict, broken or a signature failed, 2 no
checkpoint it can read (or one it refuses), a signed checkpoint whose log signature was not
checked against a key you gave, one a witness you required did not cosign, a checkpoint past the limit you set with `--max-age`
(freshness not established; the history still verified), a key it cannot use, or an `--html`
file it cannot write, 3 verified but a call is provisional or not established. Where more than
one applies, the lowest above 0 is given. Exit 0 with `VERIFIED` does not mean a witness of
yours saw the history: beside an `as_given` checkpoint or an `authenticated` one the command
exits 0 too, and only `witnessed`, with `--witness` and that witness's key, says a witness of
yours cosigned it. Read the qualifier after the semicolon: `VERIFIED: the first 3 of 5 entries
(seq 0 to 2); 2 later entries (seq 3 to 4) unwitnessed; checkpoint as_given (checked against a
checkpoint you supplied; it carries no signature, so nothing shows who made it)`.

A C2SP checkpoint's line names its deployment: the last part of an origin in the form recusal
writes, `NAME/recusal-audit/v1/DEPLOYMENT`, or `no deployment` for any other origin. Its age
follows the signature lines: whose signed time dates the entries it covers, that time, and how
old it is by this computer's clock; then the limit you set and whether the checkpoint is
`fresh` or `overdue`, or `no freshness limit configured`. With `--witness` the time is the
cosignature's of the witness you required (the oldest, where you name more than one, unless
one is dated ahead of this computer's clock: then that one, named, and the checkpoint is
`overdue` under a limit, however recent the others), and
the words say the witness cosigned the checkpoint of the entries covered; without it the time
is the log's own signature's, and the words call it its operator's claim. Where the history
verified and the checkpoint is `overdue`, the first line says so: `OVERDUE:`, who cosigned the
checkpoint of the entries covered (or signed it, with no witness required), how old that is,
your limit, and `freshness not
established`; the history's own line, `VERIFIED: ...`, follows it unchanged. A history that did
not verify leads with its own line, whatever the age. Where a witness you required with
`--witness` did not confirm the checkpoint (its cosignature missing or failed), that leads
instead, whatever the history and the age: `NOT WITNESSED:` (`witness_missing`) or `SIGNATURE
FAILED:` (`signature_failed`), each such witness by name and key ID, and what the entries are
then checked against: `the operator's own signature (the log's key)` where the log's signature
verified under a key you gave, and the cosignature of any witness that did confirm it; where a
signature failed, that the checkpoint is refused whole and no entry is checked against it.
OVERDUE, where it applies, comes next. A history that verified then follows as `MATCHES
CHECKPOINT: the first 6 of 6 entries (seq 0 to 5) match the checkpoint the log's own key
signed`, never `VERIFIED`, which would read as your own verdict on the operator's word alone,
and each call is `not_established` (`no witness you required confirmed this checkpoint`, or
`not every witness ...` where another did), never allowed or refused. The exit code is as
above: 2 for a witness missing, 1 for a failed signature or a history that did not verify.
The clock is read only where a signed time
verified, and the JSON's `age` names it (`clock`: `system`) with its reading (`now`). A
checkpoint may travel with the log; a recent time in it does not show that no newer checkpoint
exists, which needs a source for the witness's latest state other than the checkpoint handed
over, nor that your witness was shown every entry: an operator can have the old head cosigned
again. Its
argument is the path to the log. The log is read once, as `audit verify` reads it: a line it
cannot read is a broken log, and every result comes from that one read. Entries after the
checkpoint are named as unwitnessed, never verified. A history short of the checkpoint verifies
nothing, and a call is never judged from a history that did not verify. A count is always a
number of entries and a place in the log always its `seq`, counted from 0: `VERIFIED: the first
3 of 5 entries (seq 0 to 2); 2 later entries (seq 3 to 4) unwitnessed`. A checkpoint of no
entries covers none of a log that holds some, and the history's line then says so, never
`VERIFIED`: `NOTHING COVERED: the first 0 of 5 entries; 5 later entries (seq 0 to 4)
unwitnessed` (`nothing_covered`; the exit code is as for a history that verified, 0 where no
call listed is unsettled). An empty log against a checkpoint of no entries is `VERIFIED`.

| Flag | What it does |
|---|---|
| `--checkpoint COUNT:HASH` | A checkpoint you supply, as a count and the last entry's hash. It carries no signature, so it is checked as given (`as_given`): nothing shows who made it. The count is the digits 0 to 9 and the hash 64 lowercase hex digits (for a count of 0, the genesis hash, 64 zeros); anything else is a usage error, exit 2 (`FAIL (failed closed)`), never read as a conflict with the log. Give this or `--checkpoint-file`. |
| `--checkpoint-file FILE` | A checkpoint you supply as a C2SP checkpoint (origin, size, Merkle root), alone or as a signed note. It counts as your witness's only when it is checked with `--witness` and that witness's key. It matches where the Merkle root of the log's first entries, as many as its size, is its root. A signed one exits 2 unless `--key` checks its log's signature. One with extension lines is refused (exit 2), with the lines named: no signature covers them. |
| `--key KEYSTRING` | A verifier key (`name+keyid+key`, C2SP signed-note) you obtained yourself, to check the checkpoint's signatures: the log's (ML-DSA-44, or Ed25519) and any witness's. Repeat it for each key. A line whose name and key ID match a key given is verified; any other is `unknown_key`. A key proves who signed only if you obtained its full key string yourself. Needs `pip install "recusal[witness]"` (cryptography 48.0.0 or later) where a line is by a key given; without it the command says so and exits 2. A key given with `--checkpoint COUNT:HASH`, or with a checkpoint that carries no signature, exits 2. |
| `--witness KEYSTRING` | The verifier key of a witness you require, obtained yourself (the C2SP signed-note form, as `--key` takes). Its cosignature on the checkpoint, by that name and key ID, must verify: where every witness you name has one, and the log's signature verifies under a key you gave, the checkpoint is `witnessed`. A witness with no such line (absent, or a line under another key) makes it `witness_missing`, exit 2, and one whose cosignature fails `signature_failed`, exit 1; either way the first line leads with it (`NOT WITNESSED` or `SIGNATURE FAILED`), and no call is allowed or refused. Each witness required is named in a line of its own. Its age is then measured from the witnesses' cosignatures (the oldest, where you name more than one, unless one is dated ahead of this computer's clock: then that one, and under `--max-age` the checkpoint is `overdue`), never from the log's own time. A key named after the checkpoint's origin is the log's own, not a witness, and is refused with exit 2; so is a key of type 0x01, an Ed25519 log key, which C2SP gives the log alone and which carries no time (a witness cosigns with type 0x04, Ed25519, or 0x06, ML-DSA-44). Repeat it for each witness you require. Without it, a checkpoint whose log signature verifies is `authenticated`, and the words say no witness was required. Needs `pip install "recusal[witness]"`; given with `--checkpoint COUNT:HASH` it exits 2. |
| `--call HASH` | The hash of a call's entry: reports it as allowed (deferred to the host, not that it ran), refused or retry, each as of the checkpoint (a correction recorded after it, or left out of the log handed over, would not appear), superseded, provisional (its correction lies past the checkpoint) or not established. Only a permit is superseded or provisional: a refusal or retry that a later refusal names stays refused or retry. Beside a checkpoint that a witness you required did not confirm, every call is not established; the JSON and the page still give the decision the log records for it. |
| `--json` | Writes the result as JSON instead of text, with the bytes it read (their SHA-256 and size), the checkpoint (its deployment too), its age and each call. `headline` is what the first line leads with: `witness_missing` or `signature_failed` where a witness you required did not confirm the checkpoint, else `overdue` where the history verified and the checkpoint is past `--max-age`, else `nothing_covered` where the history verified against a checkpoint of no entries while the log holds some, and otherwise the history's `status`, which stays as it is. `status` is the history's alone: beside a checkpoint a witness you required did not confirm, it can be `verified` where the first line says `NOT WITNESSED` and the history `MATCHES CHECKPOINT`, so read `headline` and `anchor.status` before it. |
| `--max-age DURATION` | A freshness limit you set for a C2SP checkpoint: a whole number above 0 and one unit, `s`, `m`, `h` or `d` (written as `90m`, say). There is no default: without the flag the age is shown with the words `no freshness limit configured`. With it, the checkpoint is `fresh` where its signed time is within the limit by this computer's clock, and otherwise `overdue`, as it is where no signed time verifies under a key you gave, and where the signed time is ahead of this computer's clock (one of the two clocks is wrong, so no age is established; no allowance is made): the history is still checked and shown, and the command exits 2, freshness not established. Given with `--checkpoint COUNT:HASH`, which carries no time, it exits 2. |
| `--origin ORIGIN` | The log origin you expect, in full. A C2SP checkpoint of any other origin is refused with exit 2, its origin and deployment named beside the one you gave: a checkpoint of another deployment verifies nothing. Given with `--checkpoint COUNT:HASH`, which names no origin, it exits 2. Without it, a log key you gave still names its origin (a key's name is its log's origin), and the deployment is printed for you to read. |
| `--html FILE` | Also writes the result as one offline HTML page, to a new file only (an existing file, the log itself included, is refused with exit 2 and left as it was). Without `--call` it lists every entry the checkpoint covers, as calls, in the page and in what is printed alike, up to 5,000 (a page of about 11 MB); past that it writes nothing and exits 2, and `--call HASH` writes one call's page. |

### The `--html` page

The page is written only from the result the command prints: it reads nothing else, computes
nothing, and carries no script, font file, image or link, with a Content-Security-Policy that
lets it fetch nothing, so opening it tells no one. Every value in it is escaped. It shows:

- where a witness you required did not confirm the checkpoint, a `NOT WITNESSED` or `SIGNATURE
  FAILED` box first, with the command's first line, and that first in the page's title;
- where the history verified and the checkpoint is `overdue`, an `OVERDUE` box next, with the
  command's line for it, and `OVERDUE` next in the page's title;
- the history (`VERIFIED`, `NOTHING COVERED`, `MATCHES CHECKPOINT`, `SHORT OF CHECKPOINT`,
  `CONFLICT`, `BROKEN` or `SIGNATURE FAILED`),
  the command's line for it, each problem, the `headline`, and what the exit code means;
- the checkpoint and what is known of who made it, in words (`as_given`, `not_checked`,
  `authenticated`, `witnessed`, `witness_missing` or `signature_failed`; an authenticated or
  witnessed checkpoint names its log signature's algorithm, and says where it is Ed25519
  only, a classical signature), its deployment, each of its signature lines (its status, the
  command's line for it, and its fields), each witness you required (`verified`, `failed` or
  `missing`, with its line and fields), and its age (`no_limit`, `fresh` or `overdue`) with its fields;
- each call: its status, its `seq`, the decision recorded, whether the checkpoint covers it, the
  refusal that names it, and the command's words for it, each ending at the checkpoint's
  boundary. Beside a call only the entry's tool, the entry a refusal names, and what decided it
  (the recusal version and the policy digests recorded with the decision) are shown, never its
  arguments;
- what the check does not cover: whether a call ran, anything after the checkpoint, an entry
  left out of the log handed over, who made the checkpoint unless its log's signature
  verifies under a key you gave, that a witness of yours saw it unless you required that
  witness, how old it is beyond the signed time named (the log's own
  time is its operator's claim), whether a newer checkpoint exists, records held back from
  your witness and left out of the log handed over (a fresh cosignature shows your witness
  was asked recently, not that it was shown everything), and arguments;
- the bytes judged (the log's file name, SHA-256 and size; never the folders it is in, here,
  in the JSON or in what is printed) and the command that gives the result again from the
  log and the checkpoint you hold;
- the result twice as the command gives it: its lines, and its JSON (`audit check --json`), in
  `<pre id="recusal-check">`.

Each field the page shows names its place in the JSON (`data-field="calls.0.status"`), and
each line the command prints is on the page, in order, marked `class="words"`, so a page can be
read back against the JSON it carries. Each status is said in words beside its colour. The
history is green only beside a `witnessed` checkpoint that is not `overdue` and covers some
entry; beside any other (`authenticated` with no witness required among them), an overdue
one, or one that covers no entry of a log that holds some (`NOTHING COVERED`, where the age is
not green either), it is neutral, with the same words. Where a witness you required did not
confirm the checkpoint, nothing on the page is green: not the history, not a signature line
that verified, not a witness that did confirm it. The page is a view of one run, not evidence:
the log and your own checkpoint are. [`examples/audit_check_html_demo.py`](../examples/audit_check_html_demo.py)
writes three pages from a synthetic log.

### When the operator is the one you check

The operator runs the gate, writes the log and holds the log's key, so it can sign any
checkpoint as the log. What tells you more than its word is a witness you run, with a key of
your own, named with `--witness`. [`tests/test_operator_boundary.py`](../tests/test_operator_boundary.py)
runs each attempt below against `audit check LOG --checkpoint-file FILE --key LOG-KEY
--witness WITNESS-KEY`, with ML-DSA-44 keys and the reference witness:

| The operator | What `audit check` gives |
|---|---|
| Signs a rewritten history with the log's key, cosigned by no witness, or by a witness whose key you did not give | `NOT WITNESSED` first, naming your witness: the entries are checked only against the operator's own signature; the history `MATCHES CHECKPOINT`, never `VERIFIED`; every call `not_established`, never allowed; `witness_missing`, exit 2 |
| Hands over the checkpoint your witness cosigned beside a log rewritten under it, or with one entry inside it forged and the chain recomputed | `CONFLICT`, exit 1 |
| Edits an entry inside the checkpoint in place | `BROKEN`, exit 1 |
| Appends a forged entry after the checkpoint | counted as unwitnessed, never verified; `--call` on it: `not_established`, exit 3 |
| Writes a cosignature line under your witness's name and key ID that its key did not make, or copies your witness's cosignature from another checkpoint (an earlier size, another history of the same size, another log's) | `SIGNATURE FAILED` first, naming your witness: the checkpoint is refused whole, nothing verified; `signature_failed`, exit 1 |
| Writes a line under your witness's name by another key | `NOT WITNESSED` first, as above; `witness_missing`, exit 2 |
| Holds entries back from your witness | counted as unwitnessed where they are in the log handed over; `--max-age` shows only how long ago your witness last cosigned (`OVERDUE` on the first line, exit 2, once that is past your limit), and an operator that holds entries back can still have the old head cosigned again, freshly, which then reads `fresh` |
| Cuts the log below the size your witness cosigned | `SHORT OF CHECKPOINT`, exit 1 |
| Asks your witness to cosign an older tree, or another history (one log shown to you, another to someone else) | your witness refuses it (409, 400 or 422), keeps the refusal, and cosigns only a tree that extends the last one it cosigned |

What the check cannot show:

- a record the operator never writes;
- records written, then held back from your witness and left out of the log handed over:
  nothing shows them. A fresh cosignature shows your witness was asked recently, not that it
  was shown everything: the operator can have the old head cosigned again. `OVERDUE` under
  `--max-age` shows only that your witness has cosigned nothing within your limit, as in an
  outage with nothing held back; it never shows a held-back record;
- an entry written false when it is appended, then delivered: your witness cosigns the tree it
  is shown, so the check shows that the history has not changed since, not that an entry is
  what the gate decided;
- a witness that colludes with the operator, or cosigns again from a state that holds nothing
  of the log: it can cosign a rewritten history, which then reads `witnessed`. The command
  reads one checkpoint, so it does not compare it with another the same witness made;
- a witness key the operator gave you rather than one you obtained yourself: a witness the
  operator runs then passes as yours;
- without `--witness`, the log's own key is the operator vouching for itself: a rewritten
  history reads `authenticated`, exit 0.

## `audit repair`

Backs up an incomplete final JSON record, truncates at its framing offset, then
strictly verifies the remaining JSONL audit log. A healthy log or complete final
record is left untouched. Exit 0 means the tail was removed and verification passed;
exit 1 means the log was ineligible or verification failed; exit 2 means an
operational error. The backup is written in full before anything is removed. On POSIX
it takes the log's group and mode (not its access list); on Windows it takes its folder's
access list. If verification fails after truncation, the backup and truncated log remain in
place for investigation. A symbolic link is refused: a writer's lock is named for the path
the writer was given, so stop every writer and then repair the file the link points to. Do
the same for a log that is written under two names.

| Flag | What it does |
|---|---|
| `--json` | Writes the offset, backup path, repair status and verification result as JSON. |

## `key generate`

`recusal key generate NAME --out FILE` makes a new private key named NAME in a new file and
prints its verifier key, the public half, on the last line. A log's key is named after the
log's origin (`<domain>/recusal-audit/v1/<deployment>`); a witness's key after the witness.
Give the verifier key to whoever checks the signatures (`audit check --key`, or `--witness`
for a witness's key); give the key file to no one, and the private key is never printed. Exit
0 made; exit 2 refused, with nothing written: without `pip install "recusal[witness]"`, where
FILE exists (a key file is never written over), where its folder cannot take it, or for a
name a log or witness may not have (empty, over 255 bytes, or holding a space, a plus or a
control character).

The file is one line, `PRIVATE+KEY+<name>+<key ID>+base64(type || seed)`, with a 32-byte
seed: the layout in which Go's note package (`golang.org/x/mod/sumdb/note`) writes a signer
key, for Ed25519 (type 1) and ML-DSA-44 (type 6). `tests/test_signing.py` reads that
package's documented example key, an Ed25519 one, and gets its documented verifier key, and
checks that a key file recusal writes is the line Go's code builds from the same seed. For
ML-DSA-44, the key file's compatibility with Go is tested by layout only: no ML-DSA-44 key file
that Go's code wrote has been read, so what is checked is the line's form, its type byte, its
32-byte seed and its key ID, not that Go derives the same verifier key from the seed. (An
ML-DSA-44 verifier key of omniwitness, the Go reference witness, and its cosignature are read
and verify: `tests/fixtures/tlog_spike_keys.json`.) On POSIX the file is
made owner-only (mode 0600). On Windows the mode is not enforced: the file takes its folder's
access list, which recusal neither sets nor checks, so keep it in a folder only its owner can
open; the command says so when it runs there.

| Flag | What it does |
|---|---|
| `--out FILE` | The new key file. Required. An existing file is never written over. |
| `--algorithm {ML-DSA-44,Ed25519}` | ML-DSA-44, the default, for a log or a witness. Ed25519 makes a log's opt-in second signature line: a key of its own beside the ML-DSA-44 one, which signs only the log's own checkpoints. |
| `--json` | Writes the name, algorithm, key ID, key file, its access and the verifier key as JSON. |

## `mcp pin` and `mcp verify`

`mcp pin` pins the observed catalog to a deterministic manifest: exit 0 pinned or
nothing to do, 1 when tool declarations or server instructions need review, 2 refused.
`mcp verify` checks the observed sources, server instructions and tool declarations
against the pinned manifest: exit 0 match, 2 drift, unpinned, unobserved or error.
[MCP](MCP.md) explains both in full.

Both commands take these flags:

| Flag | What it does |
|---|---|
| `--from FILE` | A JSON observation, the way in for HTTP servers. The rich shape, `{server: {"instructions": str or null, "tools": [...]}}`, pins instructions too. The legacy shapes (a `{server: [tools]}` mapping, or one server's raw `tools/list` result with `--server`) do not establish server-instruction coverage and are recorded as `observed: false`. |
| `--server SERVER` | The server's name when `--from` holds one server's observation. |
| `--stdio NAME COMMAND` | Observes a stdio MCP server live by executing this command, for example `--stdio github 'npx -y @modelcontextprotocol/server-github'`. Repeatable. |
| `--claude-config PATH` | Observes every stdio server in a Claude Code `.mcp.json` by executing its declared commands. Treat the file as executable code and review it first. |
| `--timeout TIMEOUT` | Seconds to wait for each stdio server request. Default 30. |
| `--minimal-env` | The default since 0.5.0, kept for compatibility: stdio servers start with a minimal environment (`PATH` and the like, plus the config's own `env`) instead of the full shell environment. |
| `--inherit-env` | Opts out of the minimal environment and hands stdio servers the full parent environment, as Claude Code launches them. A server being pinned is not yet trusted with your API keys, so this is an explicit, named trade. |
| `--json` | Writes the result as JSON instead of text. |

`mcp pin` only:

| Flag | What it does |
|---|---|
| `--out OUT` | The manifest to write. Default: `mcp-manifest.json`. |
| `--approve-server-launch` | Required with `--stdio` or `--claude-config`: records that a person reviewed the configured commands and approves executing them to observe their catalogs. `verify` then compares each launch spec before launching. |
| `--update` | Allows replacing an existing manifest whose content differs. A pin is approved truth, so replacing it is a deliberate step. |
| `--claude-plugin NAME` | Declares this server key as a Claude plugin runtime segment (repeatable): callable names are derived by Claude's documented normalization, and two raw names that normalize to one callable refuse the pin. Never inferred from the key's spelling. |
| `--resolve-executable` | Also pins the path and sha256 of the file each launched stdio command resolves to, so `verify` refuses a swapped executable behind an unchanged command. Requires `--stdio` or `--claude-config`. Covers the first process image only. |
| `--scope LABEL` | A label for what this pin observed (a project config, a machine, an environment), stored verbatim and shown by `verify`. A changed scope under `--update` is a review warning, never a refusal. The label's truth is never verified. |
| `--force` | Pins even when the screen flags tool declarations, server instructions or source configuration, recording that a person reviewed and accepted them. |

`mcp verify` only:

| Flag | What it does |
|---|---|
| `--manifest MANIFEST` | The pinned manifest to verify against. Default: `mcp-manifest.json`. |
| `--removed NAME` | Acknowledges that this pinned server was deliberately removed (repeatable). Without it, a pinned server absent from the whole observation refuses. To remove every MCP server, remove or replace the manifest itself. |

## `doctor`

Health-checks a scaffolded gate. Exit 0: healthy, warnings included. Exit 1: degraded, a line
that has to be put right. Exit 2: not installed, or the gate would not judge calls as it should,
as where every call is refused. It reads the gate and the project's settings and runs nothing
from the project, so it does not show which calls the gate refuses.

These lines say how the gate starts and what it reads:

| Line | What it says |
|---|---|
| `gate_start` | Whether the gate starts without Python's site module. A warning (exit 0) where its command still reads that module, as every gate from before 0.23.3 does until `recusal init --repair-launcher`, or where the gate file imports something this start may not find. An error (exit 1) where the start part of the gate file was changed, or is missing beside a command that needs it. |
| `gate_python` | Claude Code only: whether the gate's start finds recusal with the Python that runs `doctor`. It starts that Python once, from an empty folder. A warning names what is wrong, a recusal installed in editable mode among them. |
| `gate_recusal` | Which recusal the gate runs with. It passes where that one is like `doctor`'s own. It is critical (exit 2) where it is older than the gate file or cannot read settings files, since every call is refused. Else it says that this "could not be established", which is no failure: a warning where a settings file exists, plain information where Windows' `py` chooses the Python. For Claude Code the Python is worked out from this `PATH`, and the host's own may differ. |
| `settings_file` | `settings in force:` only where `doctor` knows that the gate reads them, else `settings found:` and that it was not checked whether the gate applies them. |
| `settings_unread` | A warning: the Codex gate for every project has no project root, so it does not read this project's `.recusal.json`. |

| Flag | What it does |
|---|---|
| `--dir DIR` | The project directory to inspect. Default: the current directory. |
| `--json` | Writes the result as JSON instead of text. |
| `--host {claude-code,codex}` | Which agent's registration to check. With `codex` it reads `.codex/hooks.json` and the gate: the handler must cover every tool, run synchronously and carry `"onFailure": "block"`, and the interpreter it names must exist. On Python 3.11 and later it also reads Codex's `config.toml` for `[features] hooks = false` (or its older name `codex_hooks`) and for the hook switched off in `[hooks.state]`: the Codex folder's `config.toml` and the profile it selects, each `<name>.config.toml` profile file there, and the project's `.codex/config.toml`, whose hook state Codex ignores. It reports a linked git worktree, where Codex does not read the project hook. It reports whether the gate is audited and where its log is, and checks, as the system's permissions say, that the gate could write the log and its `.lock` file; it creates neither. Whether Codex trusts the hook cannot be read from outside Codex and is reported as not checked. |
| `--scope {project,user}` | Codex only: check the project's `.codex` folder (the default) or your Codex folder. |

## `demo`

Shows the gate refusing, offline. Exit 0 means the demo ran; it is not a verdict.

| Flag | What it does |
|---|---|
| `--scenario {all,wrong-subject,destructive-shell,mcp-drift,expired-authorization}` | Which scenario to run. Default: all four, in order. |
| `--list` | Lists the scenarios and what each demonstrates. |
