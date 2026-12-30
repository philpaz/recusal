# Examples

Runnable demos of Recusal. The offline ones need **no API key** and are exactly what CI
runs (capture any of them for a demo screenshot); run any of them straight from a clone:

```bash
git clone https://github.com/philpaz/recusal && cd recusal
python examples/claude_refusal.py
```

**Just want to see it refuse?** `recusal demo` ships inside the package and needs no clone:
`pip install recusal && recusal demo` runs four scenarios back to back, three of them
short versions of these narratives. These
files are the long form, annotated and adaptable; the shipped demo is the thirty-second one.

## Start here, see the refusal (offline, no key)

| Example | What it shows |
|---|---|
| [`claude_refusal.py`](claude_refusal.py) | A Claude agent stages a write to the **wrong customer**; the gate refuses *before the tool runs* and hands Claude a reason it can act on. The signature demo. |
| [`gallery.py`](gallery.py) | The same gate across the common autonomous-agent failure modes, mapped to the **OWASP Top 10 for Agentic Applications** (refuse / retry / allow). |
| [`quickstart.py`](quickstart.py) | The kernel directly: collect evidence → `compute_verdict` → PASS/RETRY/FAIL, then a staged release gate that refuses to ship. |

## Plug it into an agent

| Example | What it shows |
|---|---|
| [`composed_policies.py`](composed_policies.py) | **Cookbook recipe 10:** combine the existing shell, workspace and egress policies in one offline, test-backed gate. A clean call defers; a policy exception fails closed. No shell or network call is run. |
| [`claude_code_gate.py`](claude_code_gate.py) | A drop-in Claude Code **`PreToolUse` hook**, refuses known destructive bash and common secret-file writes even under `bypassPermissions`; defers on anything it has no opinion on. |
| [`allowlist_gate.py`](allowlist_gate.py) | **Default-deny** (the stronger posture), wiring the shipped `recusal.claude_code.allowlist_policy`: the same runtime-constructed `rm` that a deny-list *defers*, the allowlist *refuses*, bare interpreters (`python script.py`) included, while a vetted binary still runs. Shows the ceiling a deny-list cannot clear. Runs as a demo or a hook. |
| [`mcp_governance.py`](mcp_governance.py) | **MCP calls through the same gate**: `mcp__<server>__<tool>` names hit the same `PreToolUse` policy seam as native tools, so approved-server pinning, destructive-verb refusal, repo/path scope, and allowlist mode (MCP tools refused unless affirmatively named) all apply with no MCP-specific adapter. Honest about the boundary: call-time, not discovery-time. Runs as a demo or a hook. |
| [`mcp_manifest_rugpull.py`](mcp_manifest_rugpull.py) | **The MCP discovery boundary**: pin a reviewed `tools/list` catalog (`recusal.mcp`), then watch a post-approval description rewrite (the **rug pull**) and an unreviewed tool both refuse deterministically, and the same pin refuse an unpinned `mcp__` call at call time (`manifest_policy`, "no pin, no MCP"). |
| [`mcp_security_demo.py`](mcp_security_demo.py) | **The executable MCP launch-command proof**: pin a real local MCP process, change its configured command to a marker-writing program, and watch `verify` refuse before the substituted command runs; then refuse instructions-only drift and an unpinned call. Offline, no key. |
| [`mcp_full_stack.py`](mcp_full_stack.py) | **All three MCP boundaries composed** (cookbook recipe 15): one `manifest_policy(policy=...)` gate runs discovery (unpinned tools refuse) then invocation (your argument-level rules), and a separate output screen quarantines a poisoned tool *response*. Offline. |
| [`claude_agent_live.py`](claude_agent_live.py) | The **live** version (real Anthropic SDK, manual agent loop): Claude proposes a wrong-subject write, Recusal refuses, Claude self-corrects. Needs `pip install anthropic` + a key. |
| [`customer_support_agent.py`](customer_support_agent.py) | A scripted customer-support loop that allows an active-customer update and refuses a wrong-customer update and an email to an unapproved domain. Offline; email is simulated. |
| [`agent_loop.py`](agent_loop.py) | **Framework-neutral**, a full gate in a plain `propose → gate → act` loop whose only import is `recusal`. No Claude, no SDK. Proof it works in any agent loop. |

## Cookbook recipe modules (offline, no key)

These are the standalone policy implementations from the [cookbook](../docs/COOKBOOK.md).
Some are imported by other examples rather than run directly.

| Recipe | Example | What it refuses |
|---|---|---|
| 1 | [`destructive_shell_policy.py`](destructive_shell_policy.py) | Destructive shell commands, protected file operations and extra local deny-list markers. |
| 2 | [`sql_scope_policy.py`](sql_scope_policy.py) | `DELETE` or `UPDATE` without a top-level `WHERE`, including nested mutations; it is a lexical guard, not a SQL parser. |
| 3 | [`workspace_policy.py`](workspace_policy.py) | Explicit writes outside the allowed workspace or to protected credential paths. |
| 4 | [`subject_guard.py`](subject_guard.py) | Record writes without a bound subject or to a different subject. |
| 5 | [`egress_allowlist.py`](egress_allowlist.py) | Email or HTTP destinations missing from the configured allowlist (only literal tool arguments are inspected). |
| 7 | [`action_budget.py`](action_budget.py) | Actions beyond a persisted hard attempt budget (returns a RETRY verdict; the soft limit only warns). |
| 8 | [`quality_gate.py`](quality_gate.py) | Missing or invalid quality measurements, low coverage and failing tests (RETRY, without starting a deployment). |
| 9 | [`approved_tool_policy.py`](approved_tool_policy.py) | Unnamed, malformed or unapproved tool names; approved names still need argument checks. |
| 23 | [`tenant_http_policy.py`](tenant_http_policy.py) | Named HTTP tools whose literal URL host is outside the trusted active tenant's exact host set. |
| 24 | [`audit_operations.py`](audit_operations.py) | Demonstrates incomplete-tail, integrity and external-head refusals, preserving damaged logs before operator recovery. |
| 25 | [`audit_report.py`](audit_report.py) | Verifies and summarizes an existing audit log, including refusal counts by tool and failing check. |
| 26 | [`amount_limit_policy.py`](amount_limit_policy.py) | Refunds or payments above a whole-cent limit, or with an unreadable amount, require human approval. |
| 27 | [`bulk_change_policy.py`](bulk_change_policy.py) | One call that names more records than the limit (RETRY), or a list the policy cannot read (refused). |

## Framework adapters (offline, optional pinned SDKs)

Each adapter uses scripted calls, not a live model or API key. Install the versions shown
in its module docstring before running it; the Recusal core itself has no SDK dependencies.

| Example | Tested dependencies | What it shows |
|---|---|---|
| [`langgraph_gate.py`](langgraph_gate.py) | `langgraph==1.2.20`, `langchain-core==1.7.7` | A LangGraph `ToolNode` gate refuses unsafe sync and async tool calls before execution. |
| [`langgraph_audit.py`](langgraph_audit.py) | `langgraph==1.2.20`, `langchain-core==1.7.7` | The same gate writes an audit record for allowed and refused calls, and denies a call if recording fails. |
| [`langgraph_receipts.py`](langgraph_receipts.py) | `langgraph==1.2.20`, `langchain-core==1.7.7` | Two tool errors, one refund. Compare the gate decision with the row in SQLite. |
| [`langchain_agent_gate.py`](langchain_agent_gate.py) | `langchain==1.4.10`, `langgraph==1.2.20`, `langchain-core==1.7.7` | A LangChain `create_agent` middleware gates calls from a scripted model without a provider connection. |
| [`langchain_agent_audit.py`](langchain_agent_audit.py) | `langchain==1.4.10`, `langgraph==1.2.20`, `langchain-core==1.7.7` | The same middleware writes an audit record for allowed and refused calls, and denies a call if recording fails. |
| [`openai_agents_gate.py`](openai_agents_gate.py) | `openai-agents==0.24.0`, `openai==3.49.0` | An Agents SDK input guardrail refuses unsafe function tools and unsupported tool surfaces. |
| [`openai_agents_audit.py`](openai_agents_audit.py) | `openai-agents==0.24.0`, `openai==3.49.0` | The same gate writes an audit record for allowed and refused function tool calls, and denies a call if recording fails. |
| [`openai_agents_mcp_gate.py`](openai_agents_mcp_gate.py) | `openai-agents==0.24.0`, `openai==3.49.0` | A gate on a local MCP server's own `call_tool`, judging the tool name and arguments the server runs, and the approval callback as the gate for hosted MCP. |
| [`openai_agents_mcp_audit.py`](openai_agents_mcp_audit.py) | `openai-agents==0.24.0`, `openai==3.49.0` | The same gate writes an audit record for allowed and refused local MCP calls and hosted approvals, and denies a call if recording fails. |
| [`openai_responses_gate.py`](openai_responses_gate.py) | `openai==3.49.0` | An application-controlled Responses or Chat Completions loop refuses malformed, unknown or unsafe function calls. |
| [`openai_responses_audit.py`](openai_responses_audit.py) | `openai==3.49.0` | The same loop writes an audit record for run and refused calls, and denies a call if recording fails. |
| [`google_adk_gate.py`](google_adk_gate.py) | `google-adk==2.14.0`, `google-genai==2.34.0` | A Google ADK before-tool callback denies calls judged unsafe, including those in nested agents. |
| [`google_adk_audit.py`](google_adk_audit.py) | `google-adk==2.14.0`, `google-genai==2.34.0` | The same gate writes an audit record for allowed and refused calls, and denies a call if recording fails. |
| [`crewai_gate.py`](crewai_gate.py) | `crewai==1.15.44` | CrewAI before/after hooks stop refused tool calls and return the gate's reason to the scripted model. |
| [`crewai_audit.py`](crewai_audit.py) | `crewai==1.15.44` | The same hooks write an audit record for allowed and refused calls, and block a call if recording fails. |
| [`llamaindex_gate.py`](llamaindex_gate.py) | `llama-index-core==0.14.25` | Each function tool of a LlamaIndex agent judges its call first and answers a refusal with the reason. |
| [`llamaindex_prepared_call.py`](llamaindex_prepared_call.py) | `llama-index-core==0.14.25` | The same policy asked about a model's proposal and about the call that would run: only the second sees the tool's default. |
| [`llamaindex_audit.py`](llamaindex_audit.py) | `llama-index-core==0.14.25` | The same tools write an audit record for allowed and refused calls, and refuse a call if recording fails. |
| [`pydantic_ai_gate.py`](pydantic_ai_gate.py) | `pydantic-ai-slim==2.67.0` | A Pydantic AI capability judges each call in `before_tool_execute` and answers a refusal as a failed tool result; a delegated agent needs its own gate. The gate is the [`recusal-pydantic-ai`](../adapters/pydantic-ai) package; this file is the offline demonstration around it. |
| [`pydantic_ai_audit.py`](pydantic_ai_audit.py) | `pydantic-ai-slim==2.67.0` | The same gate writes an audit record for allowed and refused calls, and denies a call if recording fails. |

## The other surfaces (offline, no key)

| Example | What it shows |
|---|---|
| [`audit_demo.py`](audit_demo.py) | The tamper-evident **audit log**: record verdicts, verify the hash chain, edit one record, watch the chain catch it. |
| [`audit_sink.py`](audit_sink.py) | A local audit-log mirror and saved-head check: truncated history is refused on resume. This is not an external tamper-proof anchor. |
| [`audit_check_html_demo.py`](audit_check_html_demo.py) | `recusal audit check --html` on a synthetic log: three offline pages, one per result (a call **provisional** because its correction lies past the checkpoint, the same call **superseded** under a checkpoint that covers the correction, and a **conflict**). Each page shows the history, every call's disposition and what the check does not cover, with the command's JSON embedded so a reader can compare it with their own run. |
| [`disputed_call_demo.py`](disputed_call_demo.py) | **One disputed call, from the hook to the customer's check**: the hook lets a deploy through, a delivery round has a witness (the reference witness, run as a local process) cosign it, the network drops and the hook corrects its own permit with a refusal; the customer's `audit check --witness` reads the permit as provisional, then overdue; after reconnection, superseded. Then VERIFIED, SHORT OF CHECKPOINT, CONFLICT and BROKEN, and a rolled-back and a forked log refused by the witness. Every result is checked; disposable keys. Needs the `witness` extra. |
| [`proof-vector/`](proof-vector/README.md) | **A proof vector anyone can check**: a 31-entry audit log, its checkpoint cosigned by a test witness, the two public keys, and what three runs of `recusal audit check` print (witnessed; a required witness missing; overdue against a one-hour limit). `sign_your_own.py` makes a vector of your own with disposable keys. Needs the `witness` extra. |
| [`classify_demo.py`](classify_demo.py) | The deterministic **failure classifier/router**, a failure string in, a class + remediation route out (retry / refuse / quarantine / ask-human). |
| [`injection_quarantine.py`](injection_quarantine.py) | **Quarantine prompt-injection in tool output** (OWASP LLM01 / ASI01; MITRE ATLAS AML.T0086). Adjudicate what a tool *returned* before the agent acts on it: poisoned output is refused and routed to `quarantine`, never fed back as trusted context. Cookbook recipe 6, made runnable. |
| [`scenarios.py`](scenarios.py) | The reusable policy library behind `gallery.py` *and* the test suite, the same policies are demonstrated **and** proven. Import, don't run. |

---

Want a complete, narrated setup for one real use case? See the
[**worked example**](../docs/EXAMPLE.md) (a database-admin agent left in auto mode). Looking
for policies to drop into your own gate? See the [**policy cookbook**](../docs/COOKBOOK.md).
New to the project? Start with the [README](../README.md) and the [FAQ](../docs/FAQ.md).
