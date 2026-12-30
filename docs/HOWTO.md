# How to use Recusal

Recusal is one idea applied three ways. The mental model is always the same:

> **gather evidence → compute a verdict → act on the verdict (allow / retry / refuse).**

```bash
pip install recusal
```

---

## 1. Claude Code, drop-in `PreToolUse` hook (the main path)

Register a hook in `.claude/settings.json` and Recusal refuses unsafe tool calls before
Claude Code runs them, even under `bypassPermissions` (a `PreToolUse` `deny` overrides it):

```json
{ "hooks": { "PreToolUse": [
  { "matcher": ".*", "hooks": [
    { "type": "command", "command": "[ -n \"$CLAUDE_PROJECT_DIR\" ] || { echo 'gate: CLAUDE_PROJECT_DIR is empty, so the gate script cannot be found; failing closed' >&2; exit 2; }; unset PYTHONPATH; for p in python3 python py; do \"$p\" -c 'import sys; sys.path[:] = filter(None, sys.path); sys.version_info >= (3, 9) or sys.exit(1); import recusal' 2>/dev/null && { \"$p\" -u \"$CLAUDE_PROJECT_DIR/.claude/hooks/my_gate.py\"; rc=$?; [ \"$rc\" = 0 ] || { echo 'gate: hook did not run cleanly; failing closed' >&2; exit 2; }; exit 0; }; done; echo 'gate: no python>=3.9 that can import recusal; failing closed' >&2; exit 2", "onFailure": "block" } ]}
]}}
```

**Why `"onFailure": "block"`:** Claude Code (2.1.295 and later) otherwise runs the tool
call when a hook times out, cannot start, or exits with a code other than 0 or 2. With the
field, those failures block. Older versions do not honor it; there the launcher's `exit 2`
below is the only block. Keep the hook synchronous: an `async` hook's result never gates
the call, and a `matcher` narrower than `".*"` leaves every other tool ungated.
`python -m recusal doctor` checks all three on an installed gate.

**Why the interpreter loop, and why `exit 2`:** the exit-code semantics, stated
exactly: Recusal's normal refusal exits `0` with valid `permissionDecision: "deny"`
JSON, which Claude honors as a block; a clean verdict exits `0` with no output and
defers to Claude's normal permission flow; exit `2` is Claude's **blocking failure**
signal; and any *other* nonzero exit is a **non-blocking** error, the tool call
proceeds. That last rule is the trap: a hook whose command fails to *launch*
(`python3` not found, the default on Windows, where only `python` or the `py`
launcher exists) or launches but *crashes* (a Python 2 `python`, a syntax/import
error in the hook) is nonzero-but-not-2, so the gate silently disables. The loop runs
the first `python3` → `python` → `py` that is `>=3.9` and can import recusal (an
interpreter without the package is skipped), executes the hook, and coerces
**any** nonzero exit into `exit 2`. Stated precisely: the launcher closes the
missing-interpreter, wrong-interpreter, import-error, and nonzero gate-process
failure modes; it does not cover Claude-level hook cancellation, the hook timeout
(fail-open: Claude Code documents that a `PreToolUse` command hook canceled at its
timeout "doesn't block the tool call", [hooks reference](https://code.claude.com/docs/en/hooks#timeouts); an Agent SDK callback
hook that times out does block), or a broken gate that exits 0 with irrelevant output. (Deny and defer both exit `0`, so any nonzero genuinely means
"the hook did not run.")
The first clause, `[ -n "$CLAUDE_PROJECT_DIR" ] || ...`, covers an empty project
directory, which has been reported in hook environments: the gate path would collapse to
`/.claude/hooks/my_gate.py`, outside your project, so the launcher refuses the call and
says which variable is empty instead. It never guesses another folder.
On Windows, Claude Code runs shell-form hooks under Git Bash when it is installed and
**falls back to PowerShell when it is not**, where this POSIX one-liner is a parse error
with a non-blocking exit code - the gate silently disables. `recusal init` registers a
PowerShell-native launcher (explicit `"shell": "powershell"`) on Windows instead; use
`--launcher both` for a settings.json shared across operating systems. `recusal doctor` says
when a launcher that `recusal init` registers is not the one for this system; it reads the
launcher and does not run it. An EXISTING install with an
older launcher (POSIX-only, or one from 0.12.0 or earlier without the empty-directory
check) migrates with `recusal init --repair-launcher`, which replaces
exactly the canonical launcher and touches nothing else (plain `init` sees the existing
gate and deliberately changes nothing). Verify your install end-to-end before trusting
it:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | python .claude/hooks/my_gate.py
# Windows (py launcher): ... | py .claude/hooks/my_gate.py
# expect: {"hookSpecificOutput": {..., "permissionDecision": "deny", ...}}
```

The hook must run under the **same interpreter `recusal` is installed in**. The launcher
picks the first `python3`/`python`/`py` on `PATH`; if that is a system Python while you
`pip install`ed `recusal` into a venv, the hook raises `ImportError` and (correctly) fails
closed, blocking *every* tool call. For a venv, point the command at the venv's interpreter
explicitly (e.g. `.venv/bin/python` / `.venv\Scripts\python.exe`) instead of the bare probe.

```python
# my_gate.py
from recusal import Finding
from recusal.claude_code import run_pretooluse_hook


def policy(tool_name, tool_input):
    if tool_name == "Bash" and "rm -rf" in tool_input.get("command", ""):
        return [Finding.fail("destructive_bash", severity="CRITICAL", message="refusing rm -rf")]
    return []  # no opinion → defer to Claude Code's normal flow


run_pretooluse_hook(policy)
```

A clean verdict **defers** (the gate adds refusals; it never strips Claude Code's own
prompts). A non-clean verdict **denies**, with the reasons. See `examples/claude_code_gate.py`.

### Two postures, two claims

The policy above is a hand-written **deny-list**: refuse known-bad calls, defer the rest.
It stops the accidental and common cases and its `deny` holds even in auto mode, but a
literal matcher can be obfuscated past, and `python script.py` runs code no string check
ever reads. Never read a deny-list as "cannot be subverted."

Rather than hand-roll one, use the hardened reference deny-list that governs this repo:

```python
from recusal.claude_code import run_pretooluse_hook
from recusal.deny_list import DEFAULT_PROTECTED_PATHS, deny_list_policy

# protected_paths REPLACES the defaults: add your gate's paths to them, never instead of them
run_pretooluse_hook(
    deny_list_policy()
)  # or protected_paths=DEFAULT_PROTECTED_PATHS + (".mygate/",)
```

`deny_list_policy` refuses known destructive shell, common writes to secret files, reads of
credential
stores (`credential_reads=False` turns that off; `env_file_reads=True` also refuses reading
a project `.env`; see SECURITY.md, "credential_read"), and edits *or deletions* of the
gate's own control paths, with de-obfuscation, and coverage of a pipe into a common shell or
interpreter, reverse shells, `cd` and variable indirection and, best-effort, symlinks. It
is the engine behind `.claude/hooks/recusal_gate.py`, versioned and unit-tested in the
package (`tests/test_deny_list.py`), so a fix reaches you via `pip install -U`.

It also guards its own off switch where no path is named. Removing the `recusal` package
(or an adapter, `recusal-*`) is refused through pip, uv, `uv tool`, pipx, poetry, pdm,
pipenv, conda, mamba and micromamba; installing or shadowing it is refused through pip and
uv, as before.
Uninstalling or disabling the `recusal-gate` plugin, or removing the `recusal`
marketplace, with `claude plugin` or `codex plugin` is refused, and so are writes to
Claude Code's `installed_plugins.json` and `known_marketplaces.json`. Listing, enabling or
updating the plugin is not refused. Installing `recusal-gate` is refused, on purpose, by
the `destructive_command` check.
`protected_plugins=()` turns the plugin rule off; `protected_packages=()` turns the
package rule off. Not read: a removal that names no package (`pipx uninstall-all`, `uv
tool uninstall --all`), and npm, brew and the system managers, none of which holds the
gate (npm's `recusal` is another project's package).

A nested Claude Code started without the gate is refused as a nested Codex is: `claude`
with `--bare`, `--safe-mode`, `--restricted`, a `--setting-sources` list that leaves out
`user`, `project` or `local`, or `"disableAllHooks": true` in the line (inline in
`--settings`, or in a file the same line writes); and `CLAUDE_CONFIG_DIR`,
`CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_SAFE_MODE` or `HOME` set for the `claude` the same line
starts, or the first three saved for later sessions. A `--settings` file the line does not
write is not read.

If another control runs beside this gate at the same hook, `protected_paths` keeps the agent
out of that control's files, and `protected_tools` refuses the ways to switch it off that
name no file. The tool below is invented:

```python
from recusal.deny_list import DEFAULT_PROTECTED_PATHS, ProtectedTool, deny_list_policy

other = ProtectedTool(
    name="acme-guard",
    packages=("acme-guard",),  # npm, pip, pipx, uv, brew ... uninstall or remove
    plugins=("acme-guard-plugin",),  # claude plugin / codex plugin uninstall, remove, disable
    commands=("acme-guard",),  # acme-guard uninstall, disable, stop ...
    env_vars=("ACME_GUARD_POLICY",),  # set, export, unset, env -u, setx, $env:NAME =
)
policy = deny_list_policy(
    protected_paths=DEFAULT_PROTECTED_PATHS + (".acme-guard/",),
    protected_tools=(other,),
)
```

Installing or upgrading the package, listing it, reading the variable, and a quoted
`git commit` or `gh pr` message, title or body that mentions any of it are let through. The
tool's own program is refused where its first word that is no option is an off word
(`acme-guard uninstall`, `acme-guard --config f uninstall`) or an off word is written as an
option (`acme-guard --disable`); a later word is an argument (`acme-guard test --filter
stop` passes). Where the off word comes after a word of the tool's own, name both as one
entry: `off_subcommands=DEFAULT_OFF_SUBCOMMANDS + ("hooks disable",)`. `env -i` and its
other spellings are refused as a command while any variable is protected, since they clear
them all. A line the rules cannot judge (an error raised while reading it) is refused.

The option is empty by default. Its limits are a deny-list's:

- It does not read a removal that names no package (`pip uninstall -r file`), a package
  manager it does not list, a package folder deleted by a path you have not protected, a
  name or command a program works out when it runs (`xargs` reading a name from a file),
  or a setting changed inside the tool's own files.
- A name held in a variable is read for a line's first 16 assignments. Past them, a line
  that reads a variable and names a word that may remove or switch off what the tool
  names (`uninstall`, `rm`, an off word, `unset`, `export` and the like) is refused, not
  read on.
- Quoted text other than a commit's or a pull request's message is read like the rest of
  the line. A package's removal is refused wherever the line spells it out, quoted or not
  (`echo "npm uninstall acme-guard"` is refused like the command). The tool's own off
  command and a variable's keywords count only as a command word, so `echo "run
  acme-guard uninstall"` and `grep -rn 'env -i' scripts/` pass, while the same text run by
  a shell's `-c` or `eval` is refused. A commit message a shell expands (`-m "$(...)"`) is
  read too. A heredoc's body is read as commands, so a heredoc that only writes text
  naming an off command is refused.
- Its off words are read in lower case, as the whole line is: `dpkg -P` (purge) and
  `dpkg -p` (print) are one spelling to it, and both are refused.

Tested in `tests/test_deny_list_protected_tools.py`.

For high-stakes channels, flip to **allowlist mode** (default-deny), shipped as a factory:

```python
from recusal.claude_code import allowlist_policy, run_pretooluse_hook

run_pretooluse_hook(allowlist_policy(writable_root="./workspace"))
```

Nothing runs unless affirmatively named: unlisted tools, shell metacharacters, and **bare
interpreters** (`python script.py`) are refused, closing the write-a-script-then-run-it
bypass no deny-list can see (pinned in `tests/test_claude_code_allowlist.py`). The claim,
stated precisely: within a correctly registered routed tool channel, an unapproved
capability is refused by default rather than inferred safe. It says nothing about channels
outside Claude Code's tool loop.
The trade-off is maintenance: you add binaries, roots, and per-tool predicates
(`safe_binaries=`, `writable_root=`, `allow={...}`) as the agent legitimately needs them,
and it fails *toward* refusal in the meantime. A vetted call still defers to Claude Code's
normal permission flow, allowlist mode, too, only ever adds refusals. See
`examples/allowlist_gate.py` for the deny-list-vs-allowlist comparison, and
`docs/COOKBOOK.md` recipe 11 for tuning.

### The same gate as a Codex CLI hook

Codex CLI runs a `PreToolUse` hook before a shell command, a file edit (`apply_patch`), an
MCP tool call or a sub-agent starts. One command installs the gate there:

```bash
python -m recusal init --host codex
```

It scaffolds `.codex/hooks/recusal_gate.py` (the same deny-list starter; `--posture
allowlist` for default-deny) and registers it in `.codex/hooks.json`. `--audit PATH` writes
a gate that records each decision to a hash-chained audit log, and `python -m recusal doctor
--host codex` checks the install. Codex runs a new hook only after you trust it: start
`codex` in the project and approve the hook when it asks. The gate script ends with
`sys.exit(run_codex_hook(policy))` (from `recusal.codex`), and the policy is the same
`(tool_name, tool_input)` function as above; Codex names a file edit `apply_patch`, not
`Write` or `Edit`. What the hook cannot see, and the Codex version it was tested with, are
in the README's [Codex CLI section](../README.md#codex-cli-pretooluse-hook).

## 2. Claude Messages API, manual loop

Use the **manual** agent loop (not the auto tool-runner) so you can adjudicate each
tool call before it executes. Gather whatever evidence proves the call is safe, get a
verdict, and on a non-PASS verdict hand Claude an `is_error` tool_result, it self-corrects.

```python
import os
from recusal import Finding
from recusal.claude import gate_tool_use

SAFE_ROOT = os.path.abspath("/workspace/tmp")


def gather_evidence(tool):
    # Whatever proves THIS call is safe: preconditions, policy, a dry-run, an allowlist.
    # commonpath, not startswith: "/workspace/tmp_evil" would slip past startswith.
    if tool.name == "delete_file":
        target = os.path.abspath(tool.input["path"])
        try:
            inside = os.path.commonpath([SAFE_ROOT, target]) == SAFE_ROOT
        except ValueError:  # different drives on Windows
            inside = False
        if not inside:
            return [
                Finding.fail(
                    "path_allowlist",
                    severity="CRITICAL",
                    message=f"{tool.input['path']} is outside {SAFE_ROOT}",
                )
            ]
    return [Finding.ok("path_allowlist", severity="CRITICAL")]


# inside the manual loop, for each tool_use block:
allow, refusal = gate_tool_use(tool.id, gather_evidence(tool), tool_name=tool.name)
if not allow:
    results.append(refusal)  # tool_result, is_error=True → Claude adapts
else:
    results.append(
        {
            "type": "tool_result",
            "tool_use_id": tool.id,
            "content": execute_tool(tool.name, tool.input),
        }
    )
```

Runnable: `examples/claude_agent_live.py` (real API) and `examples/claude_refusal.py`
(offline, no key).

## 3. Gate a Managed Agent (`always_ask`)

For agents running `permission_policy: {"type": "always_ask"}` (beta header
`managed-agents-2026-04-01`), the session emits an `agent.tool_use` or
`agent.mcp_tool_use` event, then idles with `stop_reason.type: "requires_action"` until
it receives a `user.tool_confirmation` for each blocking event. Make Recusal the decider.
The event shape below is the one Anthropic documents
([permission policies](https://platform.claude.com/docs/en/managed-agents/permission-policies#respond-to-confirmation-requests)); `tool_confirmation` only
builds the dict and carries no SDK dependency. Pass the **event ID** of the tool-use
event (listed in `stop_reason.event_ids`), not a Messages API `tool_use` block id:

```python
from recusal.claude import tool_confirmation

event = tool_confirmation(tool_use_event.id, gather_evidence(tool_use_event))
# → {"type": "user.tool_confirmation", "tool_use_id": ..., "result": "allow"|"deny",
#    "deny_message": "..."}
client.beta.sessions.events.send(session.id, events=[event])
```

Recusal decides only the calls that reach a confirmation. Under the `auto` policy the
server runs the calls it judges safe and denies the ones it judges high-risk without
asking, and a server denial cannot be overridden; only the calls it reaches no
determination on pause for a confirmation. For a tool every call of which must be
adjudicated, set that tool to `always_ask`. Custom tools are outside permission
policies entirely: your application decides before sending `user.custom_tool_result`,
which is where `gate_tool_use`-style adjudication belongs.

## 4. Adjudicate data / a work product directly

Use the built-in checks to turn data into evidence, then decide:

```python
from recusal import compute_verdict
from recusal.checks import date_range, null_rate, referential_integrity, row_count

verdict = compute_verdict(
    [
        row_count(users, min_rows=1),
        null_rate(users, "email", max_rate=0.10),
        referential_integrity(orders, users, fk="user_id", pk="id"),
        date_range(orders, "created_at", min_date="2026-01-01", max_date="2026-12-31"),
    ]
)

if verdict.refused:
    raise RuntimeError(verdict.reasons())  # don't ship it
```

## 5. Staged release gate (CI)

```python
from recusal import Finding, GateAdjudicator

gate = GateAdjudicator()
# Each gate folds its findings into a typed Verdict via the shared kernel.
g5 = gate.adjudicate(
    "G5", [Finding.fail("coverage_floor", severity="CRITICAL", message="coverage 61% < 75%")]
)
release = gate.release("run-001", [g5])
assert not release.release_ready  # G5 failed, so the release is refused
print([r.gate_id for r in release.blocking])  # ['G5']
```

---

## 6. Audit every decision (tamper-evident)

Pair the gate with an append-only, hash-chained log so every verdict is on the record and
an in-place edit or reordering of any entry with a surviving successor is detectable:

```python
from recusal import compute_verdict, AuditLog, verify

audit = AuditLog(path="audit.jsonl")  # omit path for in-memory
verdict = compute_verdict(findings)
audit.append(verdict, action={"tool": tool.name, "input": tool.input}, actor=session_id)

ok, problems = verify(
    audit.entries
)  # (False, [...reasons]) if an entry with a later entry was edited
```

Each entry carries the SHA-256 of the entry before it, so editing or reordering a record
that still has an untampered successor breaks the chain. Tail-truncation, a tail-suffix
rewrite (in the limit just the last entry), or a forged append by a write-access attacker
needs an external anchor (`verify(..., expected_head=(count, last_hash))`), the chain is
tamper-evident, not tamper-proof. See `examples/audit_demo.py`.

To record a tool-call gate's decisions, pass the log to the evaluator instead of
appending by hand: `decide(tool_name, tool_input, policy, audit=audit,
surface="my_runtime.tool_gate", tool_use_id=call_id, safe_errors=True)` writes the entry
before it returns,
with a SHA-256 fingerprint of the input in place of the input, and turns an unwritable
log into a deny. `run_pretooluse_hook(policy, audit=audit)` does the same for Claude Code.
Every framework gate under `examples/` has an audited companion that does this for you:

| Runtime | Audited example | Surface on the entry | Call id on the entry |
|---|---|---|---|
| LangGraph `ToolNode` | `examples/langgraph_audit.py` | `langgraph.toolnode` | the tool call id |
| LangChain `create_agent` | `examples/langchain_agent_audit.py` | `langchain.create_agent` | the tool call id |
| OpenAI Agents SDK, function tools | `examples/openai_agents_audit.py` | `openai_agents.tool_input_guardrail` | the tool call id |
| OpenAI Agents SDK, local MCP server | `examples/openai_agents_mcp_audit.py` | `openai_agents.mcp.call_tool` | none: the SDK hands `call_tool` no id; the server is `control.mcp_server` |
| OpenAI Agents SDK, hosted MCP | `examples/openai_agents_mcp_audit.py` | `openai_agents.hosted_mcp.approval` | the approval request id |
| OpenAI Responses API, your own loop | `examples/openai_responses_audit.py` | `openai.responses.function_call` | the `call_id` |
| OpenAI Chat Completions, your own loop | `examples/openai_responses_audit.py` | `openai.chat_completions.tool_call` | the tool call id |
| Google ADK | `examples/google_adk_audit.py` | `google_adk.before_tool_callback` | the function call id |
| CrewAI | `examples/crewai_audit.py` | `crewai.before_tool_call` | none: the hook context has no id; the agent's role is `control.crewai_agent` |
| LlamaIndex | `examples/llamaindex_audit.py` | `llamaindex.function_tool` | none: LlamaIndex passes the tool no id |
| Pydantic AI | `examples/pydantic_ai_audit.py` | `pydantic_ai.before_tool_execute` | the tool call id |

A judged call is bound to the invocation the tool runs with; a call the gate refuses
before judgment is still one deny entry, bound to the arguments as proposed. Each
companion's docstring names what its hook never sees and so cannot record.

## 7. Classify and route a failure

When the gate refuses or an action fails, decide *what kind* of failure it is and where it
goes, deterministically, no model:

```python
from recusal import classify_failure, classify_verdict

c = classify_failure(error_text)  # or classify_verdict(verdict)
if c.route == "retry":
    ...  # transient, try again
elif c.route == "refuse":
    ...  # policy violation, don't retry as-is
elif c.route == "ask-human":
    ...  # ambiguous, escalate
```

Default classes (order is precedence, security-critical first): `policy_violation`,
`prompt_injection`, `transient`, `code_bug`, `data_shape`, `data_missing`, `spec_ambiguity`.
Unmatched failures fall back to
`ask-human`, it never guesses. See `examples/classify_demo.py`.

## 8. Authorize one exact action (0.9.0)

The deny-list and the allowlist decide whether a call *looks* acceptable. This decides
whether the agent holds authority for *this* call: bound principal, active subject,
granted tool and operation, argument constraints, expiry, call budget, replay, and the
policy and manifest the grant was approved under. Every input is evidence you supply,
each with a provenance label; the adjudicator reads no clock and keeps no counter.

```python
from recusal import (
    ActionRequest,
    AuthorizationContext,
    Constraints,
    DecisionReceipt,
    Supplied,
    certify_authorization,
)

request = ActionRequest(
    principal="agent:invoice-assistant",  # a label; bound to a principal only below
    tool="crm.update_record",
    operation="update",
    resource="customer:456",
    arguments={"status": "resolved", "notes": "invoice 456 paid"},
    nonce="n-002",
)

context = AuthorizationContext(
    trusted_principals=Supplied({"agent:invoice-assistant": "svc:invoice"}, "operator_config"),
    active_subject=Supplied("customer:456", "session_store"),
    allowed_operations=Supplied({"crm.update_record": ["update"]}, "delegation_grant"),
    constraints=Supplied(
        Constraints(
            fields=("status", "notes"), max_calls=3, expires_at="2026-08-26T20:00:00+00:00"
        ),
        "delegation_grant",
    ),
    now=Supplied("2026-08-26T19:00:00+00:00", "adopter_clock"),  # supplied, never read
    calls_so_far=Supplied(1, "adopter_counter"),  # supplied, never kept
    used_nonces=Supplied(["n-001"], "adopter_nonce_store"),
    approval=Supplied({"policy_version": "crm-writes-v3"}, "delegation_grant"),
    policy_version=Supplied("crm-writes-v3", "operator_config"),
)

decision = certify_authorization(request, context)
if not decision.authorized:
    raise PermissionError(decision.verdict.reasons())
receipt = DecisionReceipt.build(decision)  # derived from the decision, nothing else
print(receipt.digest)  # the same evidence yields the same digest, every time
```

Three things to hold onto. **A required dimension with no evidence refuses**: pass nothing
for `active_subject` and `authorization.subject` fails CRITICAL; there is no way to pass
by omission, and an unrelated passing finding cannot stand in for a missing one
(`certify_dimensions` synthesizes `authorization.dimension_missing`). **A runtime label
is a claim.** The Claude Code hook records the event's `agent_id`, `agent_type` and
`permission_mode` as `runtime_*` keys with provenance `claude_pretooluse_event`; the
principal dimension passes only through the `trusted_principals` rule you supply. **State
is yours.** Expiry, budget and replay verify the `now`, `calls_so_far` and `used_nonces`
you hand in; nothing here reserves a slot or consumes a nonce, so make the counter update
atomic in your own store before you execute. Every built-in dimension is always required
and cannot be switched off; `additional_required=` adds custom dimensions you evidence
with your own `authorization.<name>` findings (a custom finding may not reuse a built-in
name). **Malformed evidence is rejected, not normalized**: a non-string key, a set, an
arbitrary object, NaN or infinity raises at construction, and a value bound compares
JSON numbers only, so `"100"`, `True` and `"nan"` refuse rather than coerce.
`recusal demo --scenario expired-authorization` runs this exact shape offline.

## Patterns & choices

- **Where evidence comes from is yours.** Recusal doesn't gather evidence, it adjudicates it. Preconditions, dry-runs, policy checks, an allowlist, the output of your existing validators (Great Expectations, pytest, a linter): anything that produces `Finding`s.
- **Pick severity by consequence, not by check.** The *same* check can be `CRITICAL` in one context and `WARNING` in another. Severity is a parameter, set it where you call the check.
- **`RETRY` is a real signal.** An `ERROR`-severity failure returns `RETRY`; in an agent loop that means "let the model try once more with `verdict.reasons()` as context," not "give up."
- **The gate refuses; it does not act.** It returns a verdict (and, for Claude, a tool_result). *You* decide what your loop/pipeline does with it. That separation is deliberate, see CONSTITUTION.md.
