# Policy cookbook

Copy-paste policies for the agent actions people actually want to gate. Each recipe is a
**starting point you own and adapt**, Recusal adjudicates evidence; *you* decide what
proves an action is safe. The kernel never changes; only your policy does.

The mental model is the same everywhere: **a proposed action → findings → a verdict
(`PASS` / `RETRY` / `FAIL`).** Pick the severity to pick the outcome:

| Severity | Verdict | Use it when… |
|---|---|---|
| `CRITICAL` | **FAIL**, refuse, terminal | the action is destructive or wrong; never let it run |
| `ERROR` | **RETRY**, block, try once more | recoverable; the agent should adjust and re-propose |
| `WARNING` | **PASS**, allow, but record | worth noting, not worth stopping |
| `INFO` | **PASS**, allow, kept as a metric | calibration only |

## Wiring (do this once)

A recipe **adds one rule to the policy you have**. It does not take that policy's place.

**In the gate that `recusal init` wrote** (`.claude/hooks/recusal_gate.py` for Claude Code,
`.codex/hooks/recusal_gate.py` for Codex CLI), open the file. It makes `policy`, which is
the deny list unless you chose the allowlist, and it ends with a part that starts with
`if __name__ == "__main__":`. Paste the whole recipe just above that line. A recipe has
this shape, and a rule of your own can have it too:

```python
from functools import wraps

from recusal import Finding


def no_deploy(before):
    @wraps(before)  # keeps what the policy you had adds to an audit record
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))  # the rules you already have
        if tool_name == "deploy":
            findings.append(
                Finding.fail("no_deploy", severity="CRITICAL", message="a person deploys")
            )
        return findings

    return policy


policy = no_deploy(policy)  # the policy you had, and this rule
```

The last line adds the rule. It hands `policy` to the recipe, and from there on `policy` is
both: the rules you had and the new one.

- **Any order, and twice does no harm.** Recipes can stand in any order. One that is pasted
  twice refuses the same calls and gives its reason twice. (Recipe 7 counts calls, so paste
  that one once: twice counts every call twice, and refuses sooner.)
- **Two limits are two lines.** To use one recipe with other values as well, write its last
  line again with those values.
- **The place matters.** Above the line that makes the first `policy`, a recipe has nothing
  to add to, and the gate refuses every call until you move it. Below the last part of the
  file, it is never asked. So after you add one, try a call that it should refuse.

**Never replace the first policy:** if you write a new `policy` without handing it the one
you had, the deny list is gone without a word from the gate, and `rm -rf /` and a write over
the gate file itself both pass.

**No recipe calls the hook.** The last part of the gate file does that already, with
`run_pretooluse_hook(policy, ...)` for Claude Code and `run_codex_hook(policy, ...)` for
Codex CLI. So you leave that part as it is, on either host, and a recipe reads the same in
both files. Only recipe 16, which adds an audit log, changes that call, and it shows how for
each host.

**In a gate you write yourself, or in an agent loop**, make a first policy and put the
recipes below it. The ready-made one is shown just before recipe 1.

**Any agent loop** (tested and coming runtimes are listed under
[Works with](../README.md#works-with)):

```python
from recusal import compute_verdict

verdict = compute_verdict(policy(tool_name, tool_input))
if verdict.refused or verdict.retryable:
    ...  # don't execute; hand the agent verdict.reasons() so it self-corrects
```

Runnable LangGraph adapter: [`../examples/langgraph_gate.py`](../examples/langgraph_gate.py)
uses LangGraph's `ToolNode(..., wrap_tool_call=recusal_gate(policy))` to gate each tool call
immediately before execution and return a refusal as an error `ToolMessage`. It is offline, requires **Python 3.10+**, and is tested with exactly
`langgraph==1.2.20` and `langchain-core==1.7.7`; neither package is a Recusal dependency.
[`../examples/langgraph_audit.py`](../examples/langgraph_audit.py) is the same gate with a
record: `recusal_audited_gate(policy, log)` writes each decision, allowed or refused, to a
hash-chained `AuditLog` entry labeled `langgraph.toolnode` under LangGraph's tool call id,
and `recusal audit verify` catches an edited entry.

Pause, resume and replay: the gate decides at execution time under the current policy. A
review node that calls `interrupt()` before the `ToolNode` is judged on resume, as the call
will run; a tool that pauses itself is judged before the pause and judged again on resume; a
replay or fork from a checkpoint is a new execution and is judged again. A value supplied on
resume and consumed inside a tool is outside the gate, so route reviewer edits through a
review node before the `ToolNode`. Pinned, with zero executions on every refusal, in
[`../tests/test_langgraph_interrupt.py`](../tests/test_langgraph_interrupt.py).

LangChain's [`create_agent` middleware example](../examples/langchain_agent_gate.py)
imports the same `recusal_gate` and uses `wrap_tool_call` with scripted model messages.
It also requires Python 3.10+ and exactly `langchain==1.4.10` on top of the LangGraph pins;
no model key or database is used and the Recusal package has no new dependency. List the
gate last in `middleware=`, so it judges the call exactly as it will run. The one
middleware serves `agent.invoke` and `agent.ainvoke`.
[`../examples/langchain_agent_audit.py`](../examples/langchain_agent_audit.py) is the same
middleware with a record: `audited_gate_middleware(policy, log)` writes each decision to
a hash-chained `AuditLog` entry labeled `langchain.create_agent`.

The [OpenAI Agents SDK example](../examples/openai_agents_gate.py) judges each function
tool call in a tool input guardrail, and `gated_agent(agent, policy)` refuses an agent
that could run something the guardrail never sees: a non-function tool, `mcp_servers`,
handoffs, an ungated sub-agent behind `as_tool`, or an `Agent` subclass. It requires
Python 3.10+ and exactly `openai-agents==0.24.0` and `openai==3.49.0`; neither package is
a Recusal dependency, and no API key is used.
[`../examples/openai_agents_audit.py`](../examples/openai_agents_audit.py) is the same gate
with a record: `audited_agent(agent, policy, log)` writes each decision, allowed or
refused, to a hash-chained `AuditLog` entry under the SDK's tool call id, and
`recusal audit verify` catches an edited entry.

The [OpenAI Agents SDK MCP example](../examples/openai_agents_mcp_gate.py) gates the two
MCP paths: `gate_mcp_server(server, policy)` wraps a local server's `call_tool`, where the
SDK hands over the server's own tool name and the exact arguments whatever public name
the model called, and
`gate_hosted_mcp(tool, policy)` makes a hosted MCP tool require approval for every call and
judges each approval request, the only local point a hosted call has. Same pins and jobs.
[`../examples/openai_agents_mcp_audit.py`](../examples/openai_agents_mcp_audit.py) is the
same gate with a record: `audited_agent(agent, policy, log)` writes each decision on a
function tool, a local server call or a hosted approval to one hash-chained `AuditLog`,
and `recusal audit verify` catches an edited entry.

Calling the OpenAI API directly, no framework: [`../examples/openai_responses_gate.py`](../examples/openai_responses_gate.py)
judges each `function_call` item (Responses API) or `tool_calls` entry (Chat Completions)
in your own loop before you run it and answers every call once under its own id; an item
type it does not handle raises rather than slipping past. Hosted tools (web search, file
search, code interpreter, remote MCP) run on the provider's side and never reach this
loop. Offline, Python 3.10+, tested with exactly `openai==3.49.0`.
[`../examples/openai_responses_audit.py`](../examples/openai_responses_audit.py) is the
same loop with a record: `audited_function_calls` and `audited_tool_calls` write each
decision, run or refused, to a hash-chained `AuditLog` entry under the API's call id, and
`recusal audit verify` catches an edited entry.

The [Google ADK example](../examples/google_adk_gate.py) judges each tool call in the
ADK's `before_tool_callback` and answers a refusal as the tool's response;
`gated_agent(agent, policy)` gates an agent, its `sub_agents` and its `AgentTool`s with the
gate as the last callback, and refuses a `code_executor` or an `LlmAgent` subclass;
`RecusalPlugin(policy)` does the same for every agent a runner drives, and refuses a call
when an agent callback or a later plugin that is not a Recusal gate would run after it
(plugin callbacks run before agent callbacks; gate such an agent with `gated_agent`, list
the plugin last). Python 3.11+, tested
with exactly `google-adk==2.14.0` and `google-genai==2.34.0`; neither is a Recusal dependency.
[`../examples/google_adk_audit.py`](../examples/google_adk_audit.py) is the same gate with
a record: `audited_agent(agent, policy, log)` and `audited_plugin(policy, log)` write each
decision, allowed or refused, to a hash-chained `AuditLog` entry under the ADK's function
call id, and `recusal audit verify` catches an edited entry.

The [CrewAI example](../examples/crewai_gate.py) installs a `before_tool_call` hook that
judges each call and blocks a refusal, paired with an `after_tool_call` hook that puts
the reason the before hook blocked on in the model's answer (never a second judgment); `install_recusal_hooks(policy)` registers both for
every crew in the process and returns the uninstall. The hook judges the invocation the
tool receives (defaults completed, the tool's own schema validation run once, the values
written back) and supports CrewAI's stock tools and generated schemas; a customised schema
or an unsupported annotation is refused. Install it after your other hooks.
Python 3.11+, tested with exactly `crewai==1.15.44`; not a Recusal dependency.
[`../examples/crewai_audit.py`](../examples/crewai_audit.py) is the same gate with a
record: `install_audited_hooks(policy, log)` writes each decision, allowed or refused, to
a hash-chained `AuditLog` entry labeled `crewai.before_tool_call`, and
`recusal audit verify` catches an edited entry.

The [Pydantic AI example](../examples/pydantic_ai_gate.py) judges each tool call in the
framework's `before_tool_execute` hook and raises `ToolFailed` with Recusal's reason on a
refusal, a failed tool result the model reads with no retry budget spent;
`RecusalGate(policy)` is the capability form, sorted `innermost` so it judges the arguments
as they reach the tool, and `recusal_before_tool_execute(policy)` the plain hook for `Hooks`.
Arguments must be JSON data (containers detached by construction). A model, dataclass,
Enum member or other object is refused before policy evaluation; declare data-only
parameters (a `str` or `int` in place of an Enum) and resolve application types inside the
tool body. No application copy method or serializer is invoked.
An agent called from inside a tool needs its own gate. Python 3.11+, tested with exactly
`pydantic-ai-slim==2.67.0`; not a Recusal dependency.
[`../examples/pydantic_ai_audit.py`](../examples/pydantic_ai_audit.py) is the same gate with
a record: `RecusalAuditedGate(policy, log=log)` writes each decision, allowed or refused, to
a hash-chained `AuditLog` entry labeled `pydantic_ai.before_tool_execute` under Pydantic
AI's tool call id, and `recusal audit verify` catches an edited entry.

Both gates are importable from the
[`recusal-pydantic-ai`](../adapters/pydantic-ai) package (`from recusal_pydantic_ai
import RecusalGate, RecusalAuditedGate`), a separate distribution on PyPI
(`pip install recusal-pydantic-ai`). The example files are the offline demonstration
around it.

> Tested versions of the core recipes (wrong-subject, destructive path, unscoped SQL,
> egress, coverage, budget) live in [`../examples/scenarios.py`](../examples/scenarios.py)
> and are exercised by the suite, lift from there when you want the proven form.

> **Don't hand-roll the common protections.** The destructive-shell, secret-write, and
> kill-switch recipes below ship hardened and red-team-tested as one importable policy,
> `recusal.deny_list.deny_list_policy()` (de-obfuscation, a pipe into a common shell or
> interpreter, reverse shells, `cd`/variable indirection, symlink resolution), which also
> refuses reads
> of credential stores (SSH keys, cloud credentials, tokens). Use it as your baseline
> and add the domain-specific recipes on top; the recipes below are here to show the shape
> and to adapt when you need something the ready-made policy does not cover:
>
> ```python
> from recusal.deny_list import deny_list_policy
> from recusal.claude_code import run_pretooluse_hook
>
> # protected_paths REPLACES the defaults: extend them, never substitute for them
> # (from recusal.deny_list import DEFAULT_PROTECTED_PATHS)
> policy = deny_list_policy()  # or protected_paths=DEFAULT_PROTECTED_PATHS + (".mygate/",)
>
> # the recipes you add go here
>
> run_pretooluse_hook(policy)  # Claude Code; a clean verdict defers, any other one denies
> ```

---

## 1. Block destructive shell commands

Refuse `rm -rf`, `mkfs`, `chmod -R 777` and `curl ... | sh` installs before they run.

The deny list that `recusal init` puts in your gate refuses these already, and it also
protects secret files, credential reads and the gate's own files. This recipe adds words of
your own: a shell command that holds one of them is refused.

```python
from functools import wraps

from recusal import Finding


def shell_markers(before, markers):
    markers = [" ".join(marker.casefold().split()) for marker in markers]
    if not all(markers):
        raise ValueError("a marker must be nonempty text")

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        command = tool_input.get("command")
        if tool_name == "Bash" and isinstance(command, str):
            command = " ".join(command.casefold().split())
            if any(marker in command for marker in markers):
                findings.append(
                    Finding.fail(
                        "destructive_shell",
                        severity="CRITICAL",
                        message="command matches a local deny-list marker",
                    )
                )
        return findings

    return policy


policy = shell_markers(policy, ("deploy production",))
```

The [tested example](../examples/destructive_shell_policy.py) builds the same rule on
`recusal.deny_list.deny_list_policy()`.

Markers are normalized substrings, not a shell parser. Commands built at runtime
and code inside interpreters remain outside a deny list's reach; use recipe 11's
allowlist mode where a default-deny boundary is needed.

## 2. Require a `WHERE` on destructive SQL

The rule reads the `sql` argument of the tools `run_sql` and `query`. Its first part splits
the text into statements and their words; the second part is the rule.

```python
import re
from functools import wraps

from recusal import Finding


def sql_statements(sql):
    """The words of each statement and nested write, or None for SQL it cannot read."""
    statements, words, parents = [], [], []
    i = 0
    while i < len(sql):
        if sql.startswith("--", i):  # a comment to the end of the line
            end = sql.find("\n", i)
            i = len(sql) if end < 0 else end + 1
        elif sql.startswith("/*", i):  # a comment, which can hold others
            i, nesting = i + 2, 1
            while i < len(sql) and nesting:
                mark = sql[i : i + 2]
                nesting += (mark == "/*") - (mark == "*/")
                i += 2 if mark in ("/*", "*/") else 1
            if nesting:
                return None
        elif sql[i] in "'\"`[":  # quoted text or a quoted name
            quote = "]" if sql[i] == "[" else sql[i]
            i += 1
            while sql[i : i + 1] != quote or sql[i : i + 2] == quote * 2:
                if i >= len(sql) or sql[i] == "\\":
                    return None
                i += 2 if sql[i] == quote else 1
            i += 1
        elif sql[i] == "#" or re.match(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$", sql[i:]):
            return None  # databases read these differently
        elif sql[i] == "(":
            parents.append(words)
            words = []
            i += 1
        elif sql[i] == ")":
            if not parents:
                return None
            if words and words[0] in ("DELETE", "UPDATE", "WITH"):
                statements.append(words)
            words = parents.pop()
            i += 1
        elif sql[i] == ";":
            if parents:
                return None
            statements.append(words)
            words = []
            i += 1
        elif sql[i].isalnum() or sql[i] == "_":
            start = i
            while i < len(sql) and (sql[i].isalnum() or sql[i] in "_$"):
                i += 1
            words.append(sql[start:i].upper())
        else:
            i += 1
    return None if parents else [*statements, words]


def sql_scope(before, tools=("run_sql", "query")):
    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name not in tools:
            return findings
        sql = tool_input.get("sql")
        statements = sql_statements(sql) if isinstance(sql, str) and sql.strip() else None
        reason = None
        if statements is None:
            reason = "missing, malformed or unsupported SQL syntax"
        for words in statements or []:
            if "DROP" in words or "TRUNCATE" in words:
                reason = "schema-destructive SQL (DROP/TRUNCATE)"
                break
            if ("DELETE" in words or "UPDATE" in words) and "WHERE" not in words:
                reason = "destructive SQL without a top-level WHERE clause"
                break
        if reason:
            findings.append(Finding.fail("sql_scope", severity="CRITICAL", message=reason))
        return findings

    return policy


policy = sql_scope(policy)
```

Comments and quoted strings/identifiers cannot supply
`WHERE`; whole-word matching avoids treating `updated_at` or `deleted_items` as
commands. Each statement is checked separately, and a nested query's `WHERE`
does not scope the outer write. `DELETE`/`UPDATE` bodies inside CTEs are checked
at their own parenthesis level, including nested `WITH` bodies; a sibling CTE or
the final query cannot supply their `WHERE`. `DROP` and `TRUNCATE` are refused.
The [tested example](../examples/sql_scope_policy.py) holds the same rule, and runs
offline from a clone.

This is lexical screening, not a SQL parser. `WHERE 1=1` still defers because the
policy does not evaluate predicates. Dynamic SQL, stored-procedure behavior,
and SQL built inside shell commands are
outside this teaching recipe's guarantee. Unsupported dollar quoting and
backslash escapes in quotes are refused. Unquoted `#` is also refused because it
starts a comment in MySQL/MariaDB but can be an operator in PostgreSQL; a quoted
`'#'` remains ordinary string content. Use database permissions and transactions
for the real protection boundary.

## 3. Protect secret files and confine writes to the workspace

The rule checks the paths of `Write`, `Edit` and `MultiEdit` against a folder you name, and
refuses secret path names. Codex CLI edits files with `apply_patch`, which this rule does
not read.

```python
import os
from functools import wraps

from recusal import Finding


def workspace_only(before, root):
    secret = (".env", ".pem", ".key", ".p12", "id_rsa", "credentials", "secrets")
    given_root = os.path.normcase(os.path.abspath(root))
    real_root = os.path.normcase(os.path.realpath(root))

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name not in ("Write", "Edit", "MultiEdit"):
            return findings
        path = tool_input.get("file_path")
        check, message = "path_confinement", None
        if not isinstance(path, str) or not path or "\x00" in path:
            message = "missing or invalid write path"
        else:
            try:
                given = os.path.normcase(os.path.abspath(path))
                real = os.path.normcase(os.path.realpath(path))
                inside = os.path.commonpath([real_root, real]) == real_root
                names = [os.path.relpath(given, given_root), os.path.relpath(real, real_root)]
            except (OSError, ValueError):
                message = "cannot resolve write path"
            else:
                if any(part in name.lower() for name in names for part in secret):
                    check, message = "protected_file", "refusing write to a secret/credential path"
                elif not inside:
                    message = "write outside the workspace root"
        if message:
            findings.append(Finding.fail(check, severity="CRITICAL", message=message))
        return findings

    return policy


policy = workspace_only(policy, "./workspace")
```

The [tested example](../examples/workspace_policy.py) holds the same rule, and runs offline
from a clone.

The root is resolved when the policy is built. Relative write paths use the hook
process's current directory. Existing symlink parents are resolved even for files
that do not exist yet, and Windows drive/case rules are respected. Secret names
remain a deliberate substring check: `docs/secrets-howto.md` is refused too.
Both the supplied and resolved paths are checked.

This is a teaching policy, not OS-level confinement: a symlink can change after
the check, and shell commands or other tools are outside its inspection.

## 4. Wrong-subject write guard (the signature recipe)

Mid-conversation about one subject, the agent may stage a write against a *different*
one. The data can be valid but belongs to the wrong record; the guard uses the
trusted active subject supplied by the host, not an identity invented by the model.

**Unbound is not a valid identity.** If no nonempty active subject has been bound,
the guard refuses the write with a CRITICAL `subject_unbound` finding even when
the target is also missing or empty. A mismatched or missing target is refused
with `subject_match`. Only an exact match to a bound active subject defers to
the host's ordinary permissions. This is not independent authority to write.

The runnable [tested example](../examples/subject_guard.py) and
[regressions](../tests/test_subject_guard_example.py) cover valid, mismatched,
missing, unset, empty and malformed identity values. The same unbound-subject
rule is verified in [the scenario gallery](../examples/scenarios.py).

```python
from functools import wraps

from recusal import Finding


def subject_guard(before, active_id):
    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name != "update_record":
            return findings
        target = tool_input.get("id")
        if not isinstance(active_id, str) or not active_id.strip():
            check, message = "subject_unbound", "no active subject is bound; write refused"
        elif not isinstance(target, str) or target != active_id:
            check = "subject_match"
            message = f"write targets {target!r}, not the active subject {active_id!r}"
        else:
            return findings
        findings.append(Finding.fail(check, severity="CRITICAL", message=message))
        return findings

    return policy


policy = subject_guard(policy, active_id="C1001")  # from your host's trusted session context
# policy("update_record", {"id": "C1001"})  # [] = defer, not auto-allow
```

Run `python examples/subject_guard.py` from a clone for an offline demonstration.

## 5. Egress allowlist, stop exfiltration

The [tested, runnable version](../examples/egress_allowlist.py) accepts an explicit
domain set, checks literal email and HTTP destinations, and refuses missing or
malformed destinations. Run `python examples/egress_allowlist.py` offline.
It also demonstrates the boundary: addresses constructed inside a shell or
interpreter, redirects, and internal tool requests are not inspected. Deferring
such a call is not proof of safe egress; enforce that at the transport boundary
or with a vetted default-deny tool policy. The runnable example accepts one bare
email address per recipient field and absolute HTTP(S) URLs.

Outbound email/HTTP must go to an allowlisted destination. This is your guard against a
prompt-injected "send the data to attacker@evil.com". Every recipient of an email counts:
`to` is required, and `cc`, `bcc` and `reply_to` are checked whenever present, because a
copy to `attacker@evil.com` leaks the data as surely as the primary recipient does.

```python
from functools import wraps
from urllib.parse import urlparse

from recusal import Finding


def allowed_domains(before, domains):
    domains = [domain.lower().rstrip(".") for domain in domains]

    def mail_host(value):
        """The host of one bare address, or "" for anything else."""
        if not isinstance(value, str) or any(c.isspace() or c in ",;<>" for c in value):
            return ""
        name, _, host = value.partition("@")
        return host.lower().rstrip(".") if name and "@" not in host else ""

    def url_host(value):
        """The host of one plain http(s) URL, or "" for anything else."""
        if not isinstance(value, str) or "\\" in value or any(c.isspace() for c in value):
            return ""
        try:
            url = urlparse(value)
            if url.scheme not in ("http", "https") or "@" in url.netloc:
                return ""
            return (url.hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def allowed(host):
        return host and any(host == d or host.endswith("." + d) for d in domains)

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name == "send_email":
            fields = [f for f in ("to", "cc", "bcc", "reply_to") if f == "to" or f in tool_input]
            hosts = [mail_host(tool_input.get(field)) for field in fields]
        elif tool_name in ("http_post", "webhook"):
            hosts = [url_host(tool_input.get("url"))]
        else:
            return findings
        if not all(allowed(host) for host in hosts):
            findings.append(
                Finding.fail(
                    "egress_allowlist",
                    severity="CRITICAL",
                    message="destination is missing, malformed, or outside the egress allowlist",
                )
            )
        return findings

    return policy


policy = allowed_domains(policy, {"acme.com", "internal.example"})
```

## 6. Quarantine prompt-injection in tool output

Untrusted content a tool returns (a web page, an MCP server, a file) can carry instructions
that hijack the next action. Adjudicate the *observation* before the agent acts on it.

The tested implementation lives in
[`examples/injection_quarantine.py`](../examples/injection_quarantine.py). It
removes Unicode format characters, casefolds and collapses whitespace before
matching a few phrase families. This is a tripwire, not a defense: rewording can
bypass it and quoted discussions can trigger it. Keep tool output untrusted even
when no phrase matches.

```python
from examples.injection_quarantine import screen_tool_output

# verdict = compute_verdict(screen_tool_output(observation))
# if verdict.refused: quarantine the observation; do NOT trust it as instructions.
```

> Pair this with `classify_failure(...)`, which routes a `prompt_injection` failure to
> `quarantine` deterministically.

## 7. Cap runaway action volume

For a runnable, tested version with an explicit counter seam and a durable SQLite
counter, see [`examples/action_budget.py`](../examples/action_budget.py).
It counts attempted calls across fresh processes using the same caller-chosen file;
use a separate protected file per budget. It also documents reset and storage-failure
behavior. The minimal file recipe below assumes serialized calls; its read/write
pair is not safe for concurrent hooks.

Tiered budget: warn over a soft cap, **stop** (RETRY) over a hard one. A `PreToolUse` hook
is a fresh process per call, so persist the count (here, a small file). It goes on until you
remove that file.

```python
import json
import os
import tempfile
from functools import wraps

from recusal import Finding

COUNT_FILE = os.path.join(tempfile.gettempdir(), "recusal_action_count.json")


def action_budget(before, count_file, soft, hard):
    def count_this_call():
        n = 1
        if os.path.exists(count_file):
            with open(count_file, encoding="utf-8") as fh:
                n += json.load(fh).get("n", 0)
        with open(count_file, "w", encoding="utf-8") as fh:
            json.dump({"n": n}, fh)
        return n

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        n = count_this_call()
        if n > hard:
            message = f"{n} actions exceeds the hard cap {hard}, stop the loop"
            findings.append(Finding.fail("action_budget", severity="ERROR", message=message))
        elif n > soft:
            message = f"{n} actions over the soft budget {soft}"
            findings.append(Finding.fail("action_budget", severity="WARNING", message=message))
        return findings

    return policy


policy = action_budget(policy, COUNT_FILE, soft=25, hard=100)
```

## 8. Quality gate before a merge or deploy

A recoverable gate with coverage below the floor or failing tests returns
`ERROR` (RETRY), not a terminal refusal. Missing, non-finite, negative or
malformed inputs must **also stop the merge**: `NaN` comparisons and absent
measurements cannot become an empty passing finding set.

The [tested example](../examples/quality_gate.py) validates coverage as
a finite percentage from 0 to 100 and failed tests as a nonnegative integer
(not a boolean). Bad evidence becomes an explicit `ERROR` finding instead
of raising or silently passing. The corresponding
[regression tests](../tests/test_quality_gate_example.py) exercise the
original good/bad table and invalid boundaries with Python 3.9-compatible code.

```python
from examples.quality_gate import quality_gate
from recusal import compute_verdict

verdict = compute_verdict(quality_gate(coverage=61, failed=2))
assert verdict.retryable  # RETRY: fix test failures or missing quality evidence
```

To run the example offline, use `python examples/quality_gate.py` from a
checkout. The example never merges, deploys, or invokes a CI service.

## 9. Approved-tool allowlist

Let the agent call only tools you've vetted; refuse anything else (guards a hijacked agent
reaching for an unexpected capability).

```python
from functools import wraps

from recusal import Finding


def approved_tools(before, names):
    names = frozenset(names)

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if not isinstance(tool_name, str) or tool_name not in names:
            findings.append(
                Finding.fail(
                    "tool_allowlist",
                    severity="CRITICAL",
                    message="missing, invalid or unapproved tool name",
                )
            )
        return findings

    return policy


policy = approved_tools(policy, {"Read", "Grep", "Glob", "Bash", "update_record"})
```

Missing, empty, non-string and unknown names refuse. Matching is exact and
case-sensitive; a tool's presence on this list does not validate its arguments.
Pair this with argument-level rules, particularly for shell commands. The
[tested example](../examples/approved_tool_policy.py) holds the same rule.

## 10. Compose several policies into one gate

Each recipe adds its findings to those of the policy it was handed, and Recusal's verdict
is that of the worst one: no rule can approve what another refuses. So several rules in one
gate are one line each. This block adds two to the policy you have: recipe 3's workspace, and
a list of the domains that `send_email`, `http_post` and `webhook` may reach.

```python
import os
from functools import wraps
from urllib.parse import urlparse

from recusal import Finding


def workspace_only(before, root):
    secret = (".env", ".pem", ".key", ".p12", "id_rsa", "credentials", "secrets")
    given_root = os.path.normcase(os.path.abspath(root))
    real_root = os.path.normcase(os.path.realpath(root))

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name not in ("Write", "Edit", "MultiEdit"):
            return findings
        path = tool_input.get("file_path")
        check, message = "path_confinement", None
        if not isinstance(path, str) or not path or "\x00" in path:
            message = "missing or invalid write path"
        else:
            try:
                given = os.path.normcase(os.path.abspath(path))
                real = os.path.normcase(os.path.realpath(path))
                inside = os.path.commonpath([real_root, real]) == real_root
                names = [os.path.relpath(given, given_root), os.path.relpath(real, real_root)]
            except (OSError, ValueError):
                message = "cannot resolve write path"
            else:
                if any(part in name.lower() for name in names for part in secret):
                    check, message = "protected_file", "refusing write to a secret/credential path"
                elif not inside:
                    message = "write outside the workspace root"
        if message:
            findings.append(Finding.fail(check, severity="CRITICAL", message=message))
        return findings

    return policy


def allowed_domains(before, domains):
    domains = [domain.lower().rstrip(".") for domain in domains]

    def mail_host(value):
        """The host of one bare address, or "" for anything else."""
        if not isinstance(value, str) or any(c.isspace() or c in ",;<>" for c in value):
            return ""
        name, _, host = value.partition("@")
        return host.lower().rstrip(".") if name and "@" not in host else ""

    def url_host(value):
        """The host of one plain http(s) URL, or "" for anything else."""
        if not isinstance(value, str) or "\\" in value or any(c.isspace() for c in value):
            return ""
        try:
            url = urlparse(value)
            if url.scheme not in ("http", "https") or "@" in url.netloc:
                return ""
            return (url.hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def allowed(host):
        return host and any(host == d or host.endswith("." + d) for d in domains)

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name == "send_email":
            fields = [f for f in ("to", "cc", "bcc", "reply_to") if f == "to" or f in tool_input]
            hosts = [mail_host(tool_input.get(field)) for field in fields]
        elif tool_name in ("http_post", "webhook"):
            hosts = [url_host(tool_input.get("url"))]
        else:
            return findings
        if not all(allowed(host) for host in hosts):
            findings.append(
                Finding.fail(
                    "egress_allowlist",
                    severity="CRITICAL",
                    message="destination is missing, malformed, or outside the egress allowlist",
                )
            )
        return findings

    return policy


policy = workspace_only(policy, "./workspace")
policy = allowed_domains(policy, {"example.com"})
```

The [tested example](../examples/composed_policies.py) composes the same checks another way,
as one object that calls each policy, and runs offline from a clone. Its
[tests](../tests/test_composed_policy_example.py) cover it.

A rule that raises an error is not skipped: `run_pretooluse_hook` / `decide` refuse on
policy errors by default. A clean
call **defers** to the host's normal permissions rather than auto-allowing it.
These checks inspect explicit tool arguments only; they are not a filesystem
sandbox, shell parser or network firewall. For default-deny execution, use
recipe 11's allowlist instead of treating this deny-list as authorization.

## 11. Allowlist mode (default-deny), the refuse-by-default path

Every recipe above is a *deny-list*: it refuses known-bad calls and defers the rest, the
right path for a broad channel where deferring the unknown keeps friction low. A deny-list
cannot catch a command whose name is built at runtime (`c=$(printf '\x72\x6d'); $c -rf`,
`eval $(... | base64 -d)`), no string match ever sees the `rm`, and it cannot see code run
*inside* an interpreter, `python script.py` executes a program the gate never reads. For a
narrow, high-stakes channel the other path fits: **deny by default, allow only what you
affirmatively vet** (neither path is "better" in the abstract; the channel decides). For
`Bash`, reject shell metacharacters (so a command can't chain, substitute, or expand into
something else) and require a vetted first binary, with interpreters deliberately unvetted.
That defeats the runtime-construction and bare-interpreter bypasses a deny-list cannot.

This posture ships as library API, `recusal.claude_code.allowlist_policy` (tune it with
`safe_binaries=`, `writable_root=`, `read_only_tools=`, and per-tool `allow={...}`
predicates; the bare-interpreter refusal is pinned in `tests/test_claude_code_allowlist.py`).
`recusal init --posture allowlist --writable-root ./workspace` writes a gate with it in place
of the deny list; add `--host codex` for Codex CLI. To ask it as well as the policy you have:

```python
from functools import wraps

from recusal.claude_code import allowlist_policy


def only_listed(before, **rules):
    listed = allowlist_policy(**rules)

    @wraps(before)
    def both(tool_name, tool_input):
        return [*before(tool_name, tool_input), *listed(tool_name, tool_input)]

    return both


policy = only_listed(policy, writable_root="./workspace")
```

In a Codex CLI gate as well, `patch_tool=True` lets `apply_patch` write under that folder;
without it, every file edit is refused there.

The hand-rolled equivalent, if you want to own every line of the decision:

```python
import os
import shlex
from functools import wraps

from recusal import Finding


def only_vetted(before, workspace):
    root = os.path.abspath(workspace)
    # Binaries safe under EVERY argument: read/inspect tools with no flag that executes code,
    # spawns a process, or writes a file. Tools that can mutate (git, sed, find, rm) or run
    # code through an argument (pytest imports conftest.py; mypy loads plugins; rg has `--pre`)
    # are deliberately NOT here: allowlisting their name would reopen the write-a-script-then-
    # run bypass this posture exists to close. Gate those with rules for their arguments.
    safe_binaries = {"ls", "cat", "head", "tail", "grep", "wc", "pwd", "stat", "diff"}
    shell_meta = set(";|&`$<>(){}\n\\")  # chaining / substitution / redirection / expansion

    def under_root(path):
        # A non-string or empty path is not a path this policy can vet -> refuse.
        if not isinstance(path, str) or not path:
            return False
        # realpath BOTH sides (as recusal.claude_code.allowlist_policy does), so a symlink or
        # junction inside the workspace that points outside it cannot pass as "inside".
        try:
            real_root = os.path.realpath(root)
            return os.path.commonpath([real_root, os.path.realpath(path)]) == real_root
        except ValueError:  # different drives on Windows
            return False

    def vetted(command):
        # not text, or a command the shell would expand -> can't reason about it, refuse
        if not isinstance(command, str) or set(command) & shell_meta:
            return False
        try:
            argv = shlex.split(command)
        except ValueError:  # unbalanced quotes -> refuse
            return False
        return bool(argv) and argv[0] in safe_binaries

    allow = {
        "Read": lambda i: True,
        "Grep": lambda i: True,
        "Glob": lambda i: True,
        "Bash": lambda i: vetted(i.get("command")),
        "Write": lambda i: under_root(i.get("file_path")),
        "Edit": lambda i: under_root(i.get("file_path")),
    }

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        check = allow.get(tool_name)
        if not (check and check(tool_input)):  # allowed only where a check says so
            message = f"{tool_name} call is not on the allowlist"
            findings.append(Finding.fail("not_allowlisted", severity="CRITICAL", message=message))
        return findings

    return policy


policy = only_vetted(policy, "./workspace")
```

The trade-off: an allowlist is stricter and needs maintenance (you add capabilities as the
agent legitimately needs them), but it fails *toward* refusal instead of away from it. For
high-stakes agents prefer this to a deny-list, or compose both (recipe 10).

## 12. Govern MCP tool calls

MCP server tools arrive at the hook as ordinary tools named `mcp__<server>__<tool>`
(`mcp__github__create_issue`), so every recipe above already applies to them. This one adds
the MCP-shaped rules: pin the servers you expect (a tool from a server you never installed
should refuse, not run), refuse destructive verbs wherever they sit in the action name and
whatever their case, refuse a call that names no action, scope the rest.

```python
import re
from functools import wraps

from recusal import Finding


def mcp_rules(before, servers, repos):
    destructive = {"delete", "drop", "truncate", "remove", "destroy"}  # tune to your servers

    def words(action):
        # Casefolded words split on "_", other separators and camelCase, so the verb is caught
        # in any position and case: repo_delete, deleteRepository, DELETE_REPO.
        action = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", action)
        return {word.casefold() for word in re.split(r"[^A-Za-z0-9]+", action) if word}

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        parts = tool_name.split("__", 2)  # "mcp__github__create_issue"
        if len(parts) != 3 or parts[0] != "mcp":
            return findings  # not an MCP call -> your other recipes' job
        server, action = parts[1:]
        if server not in servers:
            check = "mcp_unapproved_server"
            message = f"MCP server '{server}' is not on the approved list"
        elif not action:
            check, message = "mcp_unnamed_action", f"MCP call `{tool_name}` names no action"
        elif words(action) & destructive:
            check = "mcp_destructive_action"
            message = f"destructive MCP action `{tool_name}` is not approved"
        elif tool_name == "mcp__github__merge_pull_request" and tool_input.get("repo") not in repos:
            check = "mcp_repository_scope"
            message = f"repository {tool_input.get('repo')!r} is outside the approved scope"
        else:
            return findings
        findings.append(Finding.fail(check, severity="CRITICAL", message=message))
        return findings

    return policy


policy = mcp_rules(
    policy,
    servers={"github", "salesforce", "filesystem"},
    repos={"philpaz/recusal"},
)
```

Runnable version with path confinement and allowlist mode:
[`examples/mcp_governance.py`](../examples/mcp_governance.py); pinned:
[`tests/test_mcp_governance.py`](../tests/test_mcp_governance.py). In allowlist mode
(recipe 11) MCP tools are refused unless affirmatively named with an `allow=` predicate.

> **Call-time only.** This sees the proposed name and arguments, not what the server
> declared at discovery (identity, tool descriptions, schemas, `tools/list` changes), and a
> poisoned tool *description* steers the model before any call is proposed. Screen what an
> MCP tool *returns* with recipe 6; govern the tool catalog itself with `recusal mcp pin` /
> `recusal mcp verify` and enforce the pin at call time by adding recipe 13 below this one:
> unpinned MCP calls then refuse before these rules even run. Transport/authorization
> threats (confused deputy, token passthrough, session hijacking) belong to the MCP spec's
> own Security Best Practices layer, complementary to this gate.

## 13. Pin your MCP servers and enforce the pin

Recipe 12 refuses *unexpected* servers and verbs at call time. This is the discovery-boundary
companion: **pin the exact tool catalog your approved servers declare, then refuse any call to
a tool that was never pinned** - catching the rug pull (a description quietly rewritten after
approval) and the tool-that-appeared, deterministically.

**1. Pin once** - the reviewed, human step. recusal fetches local stdio servers for you:

```bash
recusal mcp pin --claude-config .mcp.json --approve-server-launch --out mcp-manifest.json
# or a single server:
recusal mcp pin --stdio github "npx -y @modelcontextprotocol/server-github@1.2.3" \
    --approve-server-launch --out mcp-manifest.json
```

> **`--claude-config` and `--stdio` EXECUTE the declared server commands** to ask them
> for `tools/list`; there is no other way to ask a process for its catalog. That is why
> the first pin requires `--approve-server-launch`: review the `command`/`args`/`env`
> lines the same way you review the declarations, then record the approval. The
> manifest pins each **source specification** (unexpanded command template, args, cwd,
> and env value *templates*; for remote servers the `url` template and header names)
> alongside the catalog, and `verify` compares it **before** launching, so a rewritten
> command, a same-key env value swap, or an added server of any transport is refused
> without anything executing. A mixed config pins only with `--from` supplying the
> remote catalogs. Reference secrets as `${VAR}` (a literal env value becomes manifest
> content, and the pin warns). Pin package versions in the args
> (`server-github@1.2.3`, not `server-github`): PATH and the registry resolve what
> they are asked for. Servers run with a minimal environment by default
> (`--inherit-env` opts out); minimal environment is not a sandbox.

The manifest stores tool declarations as **hashes only** (a poisoned description is
never embedded); source templates are stored readable so drift can be explained - keep
secrets out of them (the pin warns). It is
byte-deterministic. `pin` refuses to write when its screen flags injection phrasing in a
declaration, until you pass `--force` to record that a human reviewed it. Commit
`mcp-manifest.json` - it is approved truth.

**2. Enforce at call time** - add `manifest_policy` to your gate, as the Wiring section
above says. It takes the policy you have by name, as `policy=policy`:

```python
from recusal.mcp import manifest_policy

# The pin is only as strong as the files it lives in: .mcp.json decides which server
# processes launch, and mcp-manifest.json is what "approved" MEANS at call time - so the
# deny-list you already have (whose defaults protect both) refuses the agent rewriting either.
# manifest_policy composes on top: any mcp__server__tool call not in the pinned manifest
# is refused ("no pin, no MCP"), failing CLOSED if the manifest is missing or unreadable.
# Non-MCP tools fall through to the policy you have.
policy = manifest_policy("mcp-manifest.json", policy=policy)
```

A name without a folder is looked for in the folder the gate runs in. Where your agent works
in more than one folder, write the file's full path, so that every call is held to the same
pin.

**3. Verify in CI / at session start** - catch drift before it reaches an agent:

```bash
recusal mcp verify --claude-config .mcp.json --manifest mcp-manifest.json
# exit 0 = the observed catalog matches the pin; exit 2 = drift, an unpinned tool/server,
# a pinned server gone unverifiable, or a failed observation. Wire it as a blocking CI step.
```

A **remote/HTTP** server is pinned the same way, except you supply its `tools/list` yourself
(recipe 14). To also apply argument-level rules to a pinned tool, add them first: recipe 15.

## 14. Pin a remote (HTTP) MCP server

Recipe 13's `--stdio` / `--claude-config` fetch a **local stdio** server for you - the
zero-dependency client recusal ships speaks stdio only. It opens with `initialize`
(revisions back to 2024-11-05), as Claude Code does for stdio, and observes a server the
MCP 2026-07-28 way only when the server rejects that handshake. A **remote/HTTP** server
(streamable-HTTP or SSE) is governed exactly the same way, but you obtain its `tools/list`
with a real MCP client and hand recusal the dump via `--from`. That is deliberate: recusal
owns the *adjudication* (deterministic, no deps), not the *transport* (an HTTP+OAuth client is
heavy, and its own SSRF/redirect surface is precisely what the MCP spec's Security Best
Practices warn about - best left to the maintained SDKs).

Dump `tools/list` into recusal's `{server_name: [declaration, ...]}` shape with the
official [`mcp`](https://pypi.org/project/mcp/) Python SDK, version 2.2 or later (or any
client). Its `Client` probes `server/discover` and falls back to the `initialize`
handshake, so the same code dumps an MCP 2026-07-28 server and an older one; for HTTP
that is also the order Claude Code's v2 client uses ([MCP docs](https://code.claude.com/docs/en/mcp)), so a server
that speaks both revisions is dumped in the revision Claude loads it through. This exact
code was run against a 2.2 and a 1.30 server over streamable HTTP on 2026-09-22:

```python
# pip install "mcp>=2.2"    (NOT a recusal dependency: this is your collection step)
import json

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


async def dump(url, server_name, out_path, headers=None):
    async with httpx2.AsyncClient(headers=headers) as http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            tools, cursor = [], None
            while True:  # EVERY page: a first-page-only dump would pin a subset
                page = await client.list_tools(cursor=cursor)
                tools.extend(page.tools)
                cursor = page.next_cursor
                if not cursor:
                    break
            instructions = client.instructions
    # the RICH shape: under Claude's default tool-search behavior, instructions are
    # discovery content loaded at session start, so the dump carries them alongside
    # the tools (manifest v5 pins both); a legacy {server: [tools]} dump still works
    # but records instructions as unobserved, the weaker claim (a single-server dump
    # with --server takes the same {"instructions": ..., "tools": [...]} object)
    catalog = {
        server_name: {
            "instructions": instructions,
            "tools": [t.model_dump(exclude_none=True, mode="json", by_alias=True) for t in tools],
        }
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(catalog, fh, indent=2, sort_keys=True)


anyio.run(
    dump,
    "https://example.com/mcp",
    "example",
    "example.tools.json",
    {"Authorization": "Bearer <token>"},
)
```

On the 1.x SDK, which predates `mcp.Client`, the same dump uses `ClientSession` over
`streamablehttp_client`, `await session.initialize()` for the instructions, and the same
cursor loop over `session.list_tools(cursor=...)`.

Then pin and, in CI or at session start, verify. **Pin the config alongside the dump**:
the dump supplies the declarations, but the `.mcp.json` entry supplies the *identity* -
transport, URL template, header value templates, `headersHelper`, and OAuth policy - and
since 0.5.2 (manifest v4) all of it is pinned and compared, so a same-name credential
swap, a changed helper command, or a widened scope set is drift:

```json
{
  "mcpServers": {
    "banking": {
      "type": "http",
      "url": "${BANK_MCP_URL}",
      "headers": { "Authorization": "Bearer ${BANK_MCP_TOKEN}" },
      "oauth": { "scopes": "accounts:read transactions:read" }
    }
  }
}
```

```bash
# pin: config supplies identity, dump supplies declarations (no launch, no approval flag)
recusal mcp pin    --claude-config .mcp.json --from banking.tools.json --out mcp-manifest.json
# verify: same pair, or refuse - a changed Authorization template (${READ_ONLY_TOKEN} ->
# ${ADMIN_TOKEN}), an added headersHelper, or widened oauth.scopes exits 2 naming the field
recusal mcp verify --claude-config .mcp.json --from banking.tools.json --manifest mcp-manifest.json
```

OAuth boundary, stated exactly: the pin records the *configured* policy fields
(including the configured `scopes` string, whose change is drift); it does not observe
the final authorization request, scopes Claude appends (such as `offline_access`), the
issued token, granted authority, or the server-side authorization result.

Reference secrets as `${VAR}`: the pin records the *reference*, never the resolved value,
and the pin-time screen warns (`mcp_header_literal`, `mcp_template_default`,
`mcp_arg_secret`) when a literal or a `${VAR:-default}` default would land a credential in
the manifest. For short-lived tokens or SSO, use Claude's native `headersHelper` and let
recusal pin the helper *command template*; recusal never executes the helper and never
records what it emits. A dump-only pin (no `--claude-config`) still works and records
`transport: external` - catalog attested, endpoint identity not.

> **Three cautions that make the dump trustworthy** (recusal fingerprints exactly the bytes
> you feed it, so these are on you, not the tool):
> - **Same dumper for pin and verify.** The fingerprint is over the *serialized* declaration;
>   if pin uses one client's `model_dump` and verify uses another's, harmless serialization
>   differences read as drift. Pick one dumper and reuse it.
> - **Same endpoint the agent session uses.** Point the dumper at the exact URL (and auth)
>   your agent connects to. A server that serves one catalog to your dumper and another to
>   the live session defeats the check - see the "honest boundary" note in the README.
> - **Close in time.** `verify` proves the catalog *when it runs*. Run it at session start
>   (and in CI), not once a week, so the window a rug-pull can hide in stays small.

Local stdio servers skip the dump step (recipe 13 fetches them for you). Real end-to-end
runs against live HTTP servers (a FastMCP gateway and Salesforce Hosted MCP) are pinned as
[`tests/test_mcp_live.py`](../tests/test_mcp_live.py).

## 15. The three-boundary MCP governance pattern

The three MCP tool-call boundaries compose into one setup. `manifest_policy` takes an inner `policy=`,
so the **pin** (discovery) and your **call-time rules** (invocation, recipe 12) run in a
single hook: an unpinned tool refuses first, then your argument-level rules run on what
survives. The **response** boundary (recipe 6) is a separate screen on what a tool *returned*,
before you feed it back as context.

```python
from functools import wraps

from recusal import Finding
from recusal.mcp import manifest_policy


def merge_scope(before, repos):  # one of recipe 12's argument-level rules
    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        repo = tool_input.get("repo")
        if tool_name == "mcp__github__merge_pull_request" and repo not in repos:
            message = f"repo {repo!r} is out of scope"
            findings.append(
                Finding.fail("mcp_repository_scope", severity="CRITICAL", message=message)
            )
        return findings

    return policy


# discovery + invocation in one hook: unpinned tools refuse first, then your rules run.
policy = merge_scope(policy, {"me/repo"})
policy = manifest_policy("mcp-manifest.json", policy=policy)
```

| Boundary | What it checks | Recipe |
|---|---|---|
| Discovery (`tools/list`) | is this tool in the pinned catalog? | 13 (local) / 14 (HTTP) |
| Invocation (the call) | are the name + arguments allowed? | 12 |
| Response (the result) | is the returned content safe to act on? | 6 |

Runnable end-to-end (offline): [`examples/mcp_full_stack.py`](../examples/mcp_full_stack.py),
pinned by [`tests/test_mcp_cookbook.py`](../tests/test_mcp_cookbook.py).

## 16. Every decision on the record, with the control that made it

One argument turns the hook into an audited control: every adjudication (defer, allow,
deny, malformed-event and policy-error denials included) becomes a hash-chained entry.
Since 0.5.2 each entry also carries **control identity**, because a verdict is replayable
only when the adjudication rules are identifiable: same evidence is insufficient if the
policy changed.

```python
from recusal.mcp import manifest_policy

policy = manifest_policy("mcp-manifest.json", policy=policy)  # or any recipe from this page
```

Then the call of the hook, in the last part of the gate file, is given the log. In the Claude
Code gate that `recusal init` wrote, this takes the place of that whole last part:

```python
if __name__ == "__main__":
    from recusal import AuditLog

    run_pretooluse_hook(
        policy,
        safe_errors=True,
        # tail resume: the hook is a fresh process per call; recover the chain head from
        # the final record instead of re-reading a grown log every call
        audit=AuditLog("audit.jsonl", resume="tail"),
        # YOUR policy's identity, on every entry (recusal_version is added automatically,
        # and a manifest_policy contributes the manifest digest it enforced)
        control={"policy_id": "bank-mcp-write-policy", "policy_version": "3"},
    )
```

For Codex CLI, let `recusal init --host codex --audit audit.jsonl` write the gate: it holds the
log's full path, protects the log from the agent, and gives it to `run_codex_hook` already.
Add your recipes to that gate as to any other. For a policy's identity, add `control={...}` to
that call.

What lands in each entry: the tool, the decision and reasons, a SHA-256 fingerprint of
the proposed `tool_input` (contents never embedded - but finding *messages* are plaintext
record content, keep secrets out of them; pass `safe_errors=True` to record a stable code
in place of an unexpected exception's text), `prompt_id` for transcript linkage, and
`control` = `{recusal_version, policy_id, policy_version, manifest_sha256}`. With
`manifest_policy` in the gate, an entry names the manifest and not the `.recusal.json` files.
`recusal_version` and `manifest_sha256` are implementation-owned: caller-supplied values
for them are stripped, and the digest is invocation-local (a `ContextVar` inside
`manifest_policy`), so concurrent adjudications through one policy object each record
the digest their own invocation verified. Verify the
file (`recusal audit verify audit.jsonl --expect-head "N:<hash>"`) with the head anchored
somewhere the agent cannot write. Appends are lock-serialized, so parallel tool calls
extend one chain.

## 23. Bind HTTP destinations to the active tenant

Use the same trusted active-subject context as recipe 4 to select the hosts an
agent may contact for the current tenant. The model's URL arguments cannot change
that binding.

```python
import re
from collections.abc import Collection, Mapping
from functools import wraps
from urllib.parse import urlparse

from recusal import Finding


def tenant_hosts(before, active_id, hosts_by_tenant, http_tools=("WebFetch",)):
    for names in (http_tools, *hosts_by_tenant.values()):
        if not isinstance(names, Collection) or isinstance(names, (str, bytes, Mapping)):
            raise TypeError("give the tools and each tenant's hosts as a collection of names")
        if not all(isinstance(name, str) for name in names):
            raise TypeError("a tool or a host must be text")

    def url_host(value):
        """The host of one plain http(s) URL, or "" for anything else."""
        if not isinstance(value, str) or "\\" in value or any(c.isspace() for c in value):
            return ""
        try:
            url = urlparse(value)
            if url.scheme not in ("http", "https") or "@" in url.netloc:
                return ""
            return (url.hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def dns_host(value):
        """The name in lower case, or "" for a number address or anything else."""
        host = value.lower().rstrip(".")
        labels = host.split(".")
        good = all(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", part) for part in labels)
        number = re.fullmatch(r"[0-9]+|0x[0-9a-f]+", labels[-1])
        return host if good and not number and len(host) <= 253 else ""

    tools = frozenset(http_tools)
    bound = isinstance(active_id, str) and bool(active_id.strip())
    hosts = {dns_host(host) for host in hosts_by_tenant.get(active_id, ())} if bound else set()

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name not in tools:
            return findings
        url = tool_input.get("url")
        # some versions of Python drop control characters from a URL, so they are refused here
        plain = isinstance(url, str) and not any(ord(c) < 32 or ord(c) == 127 for c in url)
        host = dns_host(url_host(url)) if plain else ""
        if not bound:
            check, message = "subject_unbound", "no active tenant is bound; HTTP request refused"
        elif not host or host not in hosts:
            check = "tenant_http_destination"
            message = "HTTP destination is missing, malformed, or outside the active tenant"
        else:
            return findings
        findings.append(Finding.fail(check, severity="CRITICAL", message=message))
        return findings

    return policy


policy = tenant_hosts(
    policy,
    active_id="C1001",  # supplied by the host's trusted session context
    hosts_by_tenant={
        "C1001": {"a.example.com"},
        "C2002": {"b.example.com"},
    },
    http_tools=("WebFetch", "http_get"),
)
# policy("WebFetch", {"url": "https://a.example.com/tickets"})  # [] = defer
# policy("WebFetch", {"url": "https://b.example.com/tickets"})  # refused
```

A missing active tenant, unknown tenant, missing URL, or host outside that tenant's
set refuses. Host matching is case-insensitive and permits trailing DNS dots;
subdomains must be listed separately. Backslashes, userinfo, control characters,
IP literals and numeric-address spellings refuse. Configure ASCII DNS names,
using their ASCII punycode spelling when needed. Rebuild the policy when the
trusted active tenant or its approved destinations change. Supply `http_tools` and
all tenant host sets as collections of names; a bare string is invalid configuration.

The [tested example](../examples/tenant_http_policy.py) holds the same rule, and runs offline
from a clone. Its tests cover cross-tenant destinations, URL ambiguity, unbound sessions,
configuration snapshots and uninspected-tool negative controls; the code block above also
runs in the cookbook CI tests.

This gate only checks literal URL hosts for the tools named in `http_tools`.
Ports, URL paths, redirects, DNS changes, HTTP response data and requests made
inside other tools remain application or transport responsibilities. Shared hosts
whose tenants are separated by path need another tenant check. A clean result
defers to the host's existing permissions; it does not authorize the request.

## 24. Operate the audit log when it refuses

A refused audit append also refuses the tool call **when the gate is wired to
fail closed**: `decide(..., audit=log, fail_closed=True)` and the Claude Code
`run_pretooluse_hook(..., audit=log, fail_closed=True)` turn audit-write failures
into denials. `fail_closed=True` is the default for both; without that wiring
(or with `fail_closed=False`), an audit refusal alone does not guarantee that the
tool call is denied. Stop all log writers before investigating or recovering the
file, and preserve a copy of the damaged bytes first.
The [offline operations example](../examples/audit_operations.py) creates three
temporary logs and demonstrates these different recovery paths:

| Refusal | What it establishes | Operator response |
|---|---|---|
| `AuditFramingError` from `append` | The unterminated final line is not complete JSON. No new entry was written. | Keep a copy of the damaged file; truncate the log to the error's `offset`; verify (`recusal audit verify`) before resuming. |
| `AuditIntegrityError` with `verify_on_open=True` | The existing file fails strict verification. | Investigate. Do not delete failing records or recompute hashes to make it pass. Restore from an independently trusted source when one is available, then verify. |
| `AuditIntegrityError` with `expected_head` | The local file does not match the protected external count and hash, even if its remaining prefix verifies alone. | Keep the external head authoritative. Recover the missing or altered records from a trusted source; require the recovered file to match that head before resuming. |

For an incomplete final record, `recusal audit repair audit.jsonl` automates the
framing recovery. It accepts only a nonempty, unterminated tail that is not valid
JSON, saves the exact original bytes to an exclusive
`audit.jsonl.<utc-timestamp>.damaged` backup, truncates at the reported offset, and
runs the strict verifier. A clean or complete record is left untouched. The command
exits 0 only when strict verification passes. If verification fails, it exits 1,
reports the removed tail, backup path and verifier findings, and leaves both the
truncated log and backup in place for investigation; it never restores the incomplete
tail. Missing logs exit 2.

```console
recusal audit repair audit.jsonl
recusal audit repair audit.jsonl --json
```

To truncate by hand instead, first confirm the file still ends exactly at
`error.offset + error.length` bytes. If its size has changed since the refusal,
stop and investigate rather than risk removing new data. The example creates
the `.damaged` backup exclusively before checking and truncating; it does not
replace an existing file or follow an existing backup symlink.

Run all three cases without touching an existing log:

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from examples.audit_operations import run_examples

with TemporaryDirectory(prefix="recusal-audit-operations-") as directory:
    run_examples(Path(directory))
```

The module also runs directly with `python examples/audit_operations.py`. Its tests
check that the damaged copies retain the evidence, recovered files verify, and a
following append extends the preserved chain. The code block above runs in CI.
`examples/` is repository teaching code, not an installed package API: run it from a
clone. It is not code for a gate file.

Framing recovery only removes the incomplete tail identified by the error. It
does not establish that earlier records are trustworthy: if verification still
fails, stop and investigate. A complete final JSON record that only lost its
newline is handled automatically by `append` and must not be truncated.

This example retains trusted copies and head anchors in memory because it runs
offline in one process. Production recovery needs durable copies and anchors
outside the agent's write reach. If those cannot establish a trustworthy history,
keep the gate stopped. Changing the external anchor to match damaged local data
would erase the evidence of loss. This is an operator procedure, not an automatic
repair service or a concurrent file-recovery tool.

## 25. Read the audit log and report refusals

Use the report example to inspect decisions already recorded by an audited gate. It
verifies the JSONL file first, then summarizes the total, deny/defer/allow counts,
refusals by tool and failing check, and distinct control identities. Deferrals and
allows never contribute to refusal groupings.

This runnable example writes a small audit log and then reads that existing file. In an
operator workflow, the writer may have run in an earlier process or session:

```python
from recusal import AuditLog, Finding
from recusal.claude_code import decide
from examples.audit_report import report


def policy(tool, arguments):
    if tool == "Write" and arguments.get("path") == "/protected":
        return [Finding.fail("protected_path", severity="CRITICAL", message="protected path")]
    return []


log = AuditLog("audit.jsonl")
decide("Write", {"path": "/protected"}, policy, audit=log, surface="example.writer")
decide("Read", {}, policy, audit=log, surface="example.reader", allow_on_pass=True)

result = report("audit.jsonl")
if not result["verified"]:
    print("Audit log needs investigation:", result["problems"])
else:
    print(result["summary"])
```

`report(path, expected_head=(count, last_hash))` also accepts a count and hash recorded
independently when the log was last trusted. Keep that head somewhere the log writer
cannot rewrite, as described in recipe 16. Without an external anchor, a valid hash
chain establishes consistency of the records that remain, but does not prove nobody
removed entries from the end. Only the independently protected head can establish that
the file still matches its previously recorded end. The chain is tamper-evident, not
tamper-proof.

Verification happens before the tolerant reader is called. If strict verification
fails, the result contains the verifier's problems and has no summary. Run
`python examples/audit_report.py audit.jsonl` to print the same report from a checkout.
This example is repository teaching code, not an installed package API.

## 26. Require a person for a refund or payment above a limit

A refund or payment can be valid in kind but too large for an agent to issue alone.
This recipe binds one tool and one argument to a positive whole-cent limit. An amount
at or under the limit defers to the host's permissions; an amount above it refuses
with a `CRITICAL` finding that says a person must approve it.

A missing amount, text such as `"100"`, a boolean, a fraction, zero or a negative
number also refuses: the policy cannot safely read it as a positive whole number of
cents. No rounding or currency conversion is performed. Any other tool defers.

The runnable [tested example](../examples/amount_limit_policy.py) and
[regressions](../tests/test_amount_limit_policy_example.py) cover amounts below,
at and above the limit, unreadable values, and an unrelated tool.

```python
from functools import wraps

from recusal import Finding


def amount_limit(before, tool, field, limit):
    if type(limit) is not int or limit <= 0:
        raise ValueError("limit must be a positive whole number of cents")

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name != tool:
            return findings
        amount = tool_input.get(field)
        if type(amount) is not int or amount <= 0:
            findings.append(
                Finding.fail(
                    "amount_unreadable",
                    severity="CRITICAL",
                    message=f"{tool} amount must be a positive whole number of cents; "
                    "the amount cannot be verified, so a person must approve it",
                )
            )
        elif amount > limit:
            findings.append(
                Finding.fail(
                    "amount_limit",
                    severity="CRITICAL",
                    message=f"{tool} amount {amount} cents exceeds the {limit}-cent limit; "
                    "a person must approve it",
                    amount_cents=amount,
                    limit_cents=limit,
                )
            )
        return findings

    return policy


policy = amount_limit(policy, tool="refund", field="amount_cents", limit=10_000)
# policy("refund", {"amount_cents": 10_000})  # [] = defer, not auto-allow
```

Run `python examples/amount_limit_policy.py` from a clone for an offline demonstration.

This policy judges one call at a time. Many refunds or payments below the limit still
pass, so use recipe 7 (cap runaway action volume) as well when the number of calls
also needs a bound. A clean result defers to the host's existing permissions; it does
not authorize the payment.

---

## 27. Cap how many records one call changes

A single call such as `delete_records` with a long list of ids can change thousands
of records, and recipe 7 counts calls, not records. This recipe reads the list that
one call names. Name each limited tool and the argument that holds its list; a list
at or under the limit defers to the host's permissions. A longer list refuses with
an `ERROR` finding (RETRY), whose message gives the limit so the agent can propose
fewer records.

A list that is missing, empty, or not a list (text such as `"all"` or `"*"`, a
number, or a tuple such as `("R1", "R2")`) refuses with a `CRITICAL` finding, because
the policy cannot tell how many records would change. Any other tool defers.

The runnable [tested example](../examples/bulk_change_policy.py) and
[regressions](../tests/test_bulk_change_policy_example.py) cover a list at, under and
over the limit, each unreadable value, and an unlimited tool.

```python
from functools import wraps

from recusal import Finding


def bulk_limit(before, tools, limit):
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    tools = dict(tools)

    @wraps(before)
    def policy(tool_name, tool_input):
        findings = list(before(tool_name, tool_input))
        if tool_name not in tools:
            return findings
        records = tool_input.get(tools[tool_name])
        if not isinstance(records, list) or not records:
            findings.append(
                Finding.fail(
                    "bulk_unreadable",
                    severity="CRITICAL",
                    message=f"{tool_name} does not name a non-empty list of records; "
                    "the policy cannot tell how many would change",
                )
            )
        elif len(records) > limit:
            findings.append(
                Finding.fail(
                    "bulk_limit",
                    severity="ERROR",
                    message=f"{tool_name} names {len(records)} records; the limit is {limit} "
                    "per call, so propose fewer records",
                    count=len(records),
                    limit=limit,
                )
            )
        return findings

    return policy


policy = bulk_limit(policy, tools={"delete_records": "ids", "update_records": "ids"}, limit=25)
# policy("delete_records", {"ids": ["C1001"]})  # [] = defer, not auto-allow
```

Run `python examples/bulk_change_policy.py` from a clone for an offline demonstration.

This recipe does not count calls. An agent can still make many calls, each naming
few records. Use recipe 7 (cap runaway action volume) to cap the number of actions,
and use the two together. A clean result defers to the host's existing permissions;
it does not authorize the change.

---

**These are starting points, not turnkey security.** Read each one, tune the lists and
thresholds to your system, and add the evidence *your* actions actually need. The discipline
that makes them trustworthy is the same one the whole library is built on: the verdict
has no model in the decision path, so the same normalized evidence and policy inputs,
under the same recusal version, get the same answer, including the **no**.
