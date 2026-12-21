# FAQ

Short, direct answers to the questions people actually ask before adopting Recusal.
For the long-form version of the "why," read [`WHY.md`](WHY.md) and
[`../CONSTITUTION.md`](../CONSTITUTION.md).

---

## Why do I need this? My agent already works.

It works *until it doesn't*, and the failure is no longer a wrong sentence a human
reads, it's an **executed action**: a `DELETE` without a `WHERE`, an `rm -rf` outside
the intended directory, a write staged against the wrong customer, a runaway loop that
burns a budget overnight. The moment an agent *acts* through tool calls, the consequence
lands before anyone reviews it. Recusal is the deterministic check that sits in that
action path and can **refuse before the irreversible thing happens**. If your agent only
drafts text a human approves, you may not need it yet. If it takes real actions on real
systems, you do.

See [`WHY.md` §1-2](WHY.md) for the full argument.

## Does it replace Claude Code's own permission modes?

No, it runs alongside them. Recusal plugs into Claude Code as a `PreToolUse` hook, which
fires before a tool runs. The hook is deterministic code: it puts **no model in the
decision path**: the same normalized evidence and policy inputs, under the same recusal
version, produce the same verdict. A
`PreToolUse` `deny` from Recusal is honored **even under `bypassPermissions`** (see
[REFERENCES](REFERENCES.md) §5), so switching permission modes does not turn it off.
Claude Code's permission modes and rules keep working as they always do.

## What does "the autonomous agent flow needs this" actually mean?

An autonomous loop is *generate → act → observe → repeat*, often dozens of tool calls
deep with no human between steps. Without a separate check, the thing generating each
action is also the only thing judging whether it's safe. That's a builder grading its own work,
a common and well-documented way autonomous agents fail (they declare success, confidently, on
work that doesn't hold; see the Anthropic `sys.exit(0)` study and the UC Berkeley 100%-by-
cheating result in [`WHY.md` §2](WHY.md)). Recusal inserts an **independent, deterministic
gate** into that loop:

> gather evidence → compute a verdict → allow / retry / refuse

On `RETRY` the agent gets the failure reasons as context and tries again; on `FAIL` the
action is refused terminally. The loop keeps its autonomy; it just can't certify itself.

## Isn't a deterministic gate too rigid? Why not an LLM judge?

An LLM judge is a *probabilistic* verifier: it can give different answers to the same
input on a different day, and it can be prompt-injected. A logged model evaluation can
be rerun, but the same output is not guaranteed across model versions, prompts,
sampling settings, or service behavior. For the thing empowered to **refuse**, that's
the wrong trade. A deterministic verdict can be unit-tested, diffed, logged, and
explained to an auditor or an on-call engineer at 3am: the same normalized evidence
and policy inputs, under the same recusal version, produce the same verdict. You can
still use a model **upstream** to gather evidence; you just don't let it sit
**inside** the decision.

## Where does the "evidence" come from? Does Recusal gather it?

No, and that separation is deliberate. Recusal **adjudicates** evidence; it doesn't
collect it. Evidence is anything that produces a `Finding`: preconditions, an allowlist, a
dry-run, a policy check, or the output of validators you already run (Great Expectations,
pytest, a linter, a schema check). You decide *what proves this action is safe*; Recusal
folds those findings into one verdict. See [`HOWTO.md`](HOWTO.md) and
[`EXTENDING.md`](EXTENDING.md).

## What if there are no findings at all? Is that a pass?

It depends on what your findings *mean*, and Recusal makes you say which, because a gate
that guesses here is the classic way an empty evidence set becomes a vacuous approval.
`evaluate_policy(findings)` treats findings as **objections**: an empty list means
nothing objected, so it passes (this is exactly `compute_verdict`, unchanged).
`certify_evidence(findings)` treats them as **proof**: an empty list proves nothing, so
it refuses with a synthesized `no_evidence` CRITICAL failure, and its `strict` default
also rejects evidence entries that carry no outcome rather than defaulting them to a
pass. Both export from the package root. The full contract, with the reasoning:
[`EVIDENCE.md`](EVIDENCE.md).

## Where does Recusal sit in my stack?

In the live action path. Recusal runs when a tool call is proposed, before the tool runs:
it turns the evidence you give it into one verdict, `PASS`, `RETRY`, or `FAIL`, by
explicit rules, with no model in the decision path. When the adapter's refusal is
honored, a `FAIL` stops the call. It works alongside whatever else a team runs (content
filters, evaluation suites, observability), and replaces none of it; the output of those
tools can become evidence for a verdict.

## Is it ready to use? What's the maturity?

Twenty seconds settles most of this question: `pip install recusal && recusal demo` shows
the gate refusing, offline, with no key and no clone.

It's `0.x` and Beta as of 0.8.0, and honest about scope. What's proven end-to-end **today**: the
enforcement path on the real wire format, a real Claude Code hook, the real `PreToolUse`
JSON, a real `deny` Claude Code honors, and it governs *this* repository's own
development. See [`PROVEN.md`](PROVEN.md). What it does not yet claim: fleet-scale
deployment. The enforcement core is implemented with the Python standard library, no
third-party runtime dependencies, and its verdict objects are frozen/immutable by
design.

## What are the dependencies? What Python versions?

**Zero runtime dependencies**, standard library only (no third-party runtime packages;
the kernel uses `dataclasses` + `enum`, other modules add `hashlib`/`json`/`re`/`shlex`/
`os`). Python
**3.9+**, tested in CI on 3.9-3.15 on Linux and on 3.12 on macOS and Windows. The dev extras (`pytest`, `ruff`, `mypy`, `hypothesis`
for the kernel property tests) are only for contributing.

## What happens if my policy code crashes?

The Claude Code hook **fails closed**: a policy that raises becomes a `deny`, not a silent
allow. You can opt into fail-open (`fail_closed=False`) only if you understand the
trade-off. See [`../SECURITY.md`](../SECURITY.md).

By default the deny reason quotes the exception, and the audit record stores it. If an
exception in your policy could carry something the model or a log reader must not see (a
database error with its connection string, say), pass `safe_errors=True` to `decide` or
`run_pretooluse_hook`: the reason and the record then carry a stable code and the
exception's class, such as `RECUSAL_POLICY_ERROR (OperationalError)`, and never its text.
The decision is the same in both modes.

### How do I receive errors hidden by `safe_errors=True`?

When `safe_errors=True`, Recusal keeps the original exception text out of model-facing refusal reasons and audit reasons. This prevents sensitive exception details from being exposed through normal gate responses.

You can still receive the original exception through the operator error channel.

Use `on_error` with `decide()` to provide a callback directly:

```python
from recusal import ErrorEvent, decide


def report_error(event: ErrorEvent) -> None:
    print(event.category)
    print(event.tool_name)
    print(repr(event.exception))


decision, reason = decide(
    "run_sql",
    {"sql": "SELECT 1"},
    policy,
    safe_errors=True,
    on_error=report_error,
)
```

For framework adapters, use `operator_error_handler()` to configure the callback around agent execution:

```python
from recusal import ErrorEvent, operator_error_handler


def report_error(event: ErrorEvent) -> None:
    print(event.category, event.tool_name, event.tool_use_id)


with operator_error_handler(report_error):
    agent.run(...)
```

The callback is best-effort. If it raises an exception, Recusal intentionally ignores that failure so it does not change the gate's decision, refusal reason, or audit behavior.

**Security note:** The original exception may contain credentials, tokens, or other sensitive information. Route operator error events only to a protected logging or monitoring destination, and apply appropriate access controls to stored events.

## If I install the hook, can the agent still get around it?

Depends on the posture, and the docs refuse to blur the two:

- **Deny-list** (the drop-in examples): stops the accidental and common cases and holds even
  under `bypassPermissions`, but a literal matcher can be obfuscated past, and `python
  script.py` runs code no string check ever reads (write an innocent script, then run it).
  That limit is pinned as a test, not hidden. Never read a deny-list as "cannot be
  subverted." A deny-list also only guards what you write into it: the minimal README
  `my_gate.py` snippet refuses `rm -rf` but not edits to its own config. The hardened
  reference policy `recusal.deny_list.deny_list_policy()` (the engine behind the repo's own
  dogfood hook, [`.claude/hooks/recusal_gate.py`](../.claude/hooks/recusal_gate.py)) adds the
  kill-switch guard that refuses edits to its config, hook, and enforcement package, use it
  as your baseline, or use allowlist mode, if you need that protection.
- **Allowlist mode** (`recusal.claude_code.allowlist_policy`, default-deny): nothing runs
  unless affirmatively named; shell metacharacters, runtime-constructed names, and bare
  interpreters are refused, which closes the documented command-construction and
  bare-interpreter bypass classes (also pinned as tests). Stated precisely: within a
  correctly registered routed tool channel, an unapproved capability is refused by default
  rather than inferred safe. It still says nothing about what happens outside that loop (a
  human pasting a suggested command, an unrouted side channel, a bug in your predicates).

An absolute "cannot be subverted," unscoped, is never true, and a governance library that
claimed it would be doing the exact thing it exists to prevent.

## How do I add my own rules?

A check is just a function that returns `Finding`s; a policy is just a function that
returns a list of them. You never touch the core. Severity is the policy dial
(`CRITICAL→FAIL`, `ERROR→RETRY`, `WARNING/INFO→PASS`), chosen per call site. Full guide:
[`EXTENDING.md`](EXTENDING.md).

## The failure classifier is just keyword matching. Isn't that brittle?

It's deliberate, and the design owns the trade. `classify_failure` routes a failure by
explicit, ordered markers, *transparent, deterministic, and replaceable*, the same
properties the gate has. A model-based classifier would be the thing this project exists
to avoid in the decision path: non-reproducible and un-auditable. The classifier is built
to fail safe: anything unmatched falls through to `ask-human`, and it never *invents* a
class. The honest caveat runs the other way, though, a substring marker can still be a false
positive, and because precedence puts the security classes first, an over-broad security
marker could mis-escalate an ordinary error. So the default markers are deliberately narrow,
and you should tighten them for your domain. The taxonomy is plain data (`DEFAULT_TAXONOMY`):
adjust a marker, reorder precedence, or supply your own classes without touching the core.
If you need fuzzy classification, run a model *upstream* to produce the failure text; the
routing of it stays deterministic.

## Does it only work with Claude?

No. The Claude adapters are conveniences; the enforcement core (`compute_verdict`,
`Finding`, the checks, the audit log) is zero-dependency and framework-neutral. See
[`../examples/agent_loop.py`](../examples/agent_loop.py), a complete gate in a plain
agent loop whose only import is `recusal`, no Claude and no SDK. The same `compute_verdict`
seam fits any runtime that lets you check a call before the tool runs. The README's
[Works with](../README.md#works-with) table lists what is tested today and what is coming.

## What does `recusal.authorization` decide?

It decides on the *authority* behind a call. `recusal.authorization` (0.9.0) checks
whether the runtime label is bound to a
configured principal, whether the target is the subject this session is about, whether the
tool, operation and arguments are inside the grant, whether the grant has expired or its
budget is spent, whether the nonce was used, and whether the policy and MCP manifest are
the ones the grant was approved under. Each is one named finding, a missing one refuses,
and the decision can be bound into a digest-bound receipt. It does that as a small,
standard-library module that reads no clock and keeps no state, so it drops into a
framework's own tool-call seam alongside whatever that framework already checks. It does
not establish identity, issue delegation,
or sign anything; [`../SECURITY.md`](../SECURITY.md) states each of those limits.

## Why the name "Recusal"?

A judge **recuses** themselves from a case they can't impartially decide. The same
principle governs autonomous agents: the thing that *generates* the work must never be the
thing that *certifies* it.
