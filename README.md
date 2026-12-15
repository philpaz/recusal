<p align="center">
  <a href="https://recusal.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip.png">
      <img alt="recusal: a gate inside your Python agent" src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip-light.png" width="880">
    </picture>
  </a>
</p>

# Recusal

**Recusal checks tool calls routed through the gate against your policy; if the policy
refuses a call, the tool does not run.**

Zero dependencies. Runs beside the tools you already have.

```bash
pip install recusal
```

```python
from recusal import Finding, decide


def policy(tool_name, args):
    if tool_name == "refund" and args["amount"] > 100:
        return [
            Finding.fail("refund_limit", severity="CRITICAL", message="over 100 needs a person")
        ]
    return []


decision, reason = decide("refund", {"order": "A-17", "amount": 500}, policy)
print(decision)  # deny
```

**Which calls it sees:** the ones you pass to `decide`, and the ones that reach a hook or an
adapter you have installed.

**Why use an adapter:** the arguments a model writes are not always the ones that run. Here the
model asks for a refund and gives no amount, and the tool's default is 500. The policy is the
same in both rows: refunds over 100 need a person.

| | The policy judged | Result |
|---|---|---|
| The proposal, checked by hand | `{"order": "A-17"}` | 500 refunded |
| The call, checked by `recusal-llamaindex` | `{"order": "A-17", "amount": 500}` | Refused, nothing ran |

[`examples/llamaindex_prepared_call.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_prepared_call.py)
runs both, with no model or key.

It drops into Claude Code as a hook, [MCP tool calls included](#mcp-tools-the-same-gate),
installs as a [Codex CLI hook](#codex-cli-pretooluse-hook) with `recusal init --host codex`,
and gates a Claude Messages API loop or any Python agent loop. For agent frameworks there
are [nine adapter packages](#the-kernel-and-its-adapters), each tested against its
framework: LangGraph, LangChain, the OpenAI API and Agents SDK, Google ADK, CrewAI,
LlamaIndex and Pydantic AI. The kernel has zero runtime dependencies and runs on Python 3.9+.

**Website: [recusal.io](https://recusal.io)**, with an interactive demo of the gate.

**On PyPI: [recusal](https://pypi.org/project/recusal/)**, with the
[nine adapter packages](#the-kernel-and-its-adapters), each published under its own name.

**Status:** Beta (`0.x`) and in active development, not a finished or certified security
product. The adapters are at different stages of security review, and help is welcome:
[project status](#project-status).

**What it does not enforce:** Recusal judges the tool calls that reach a gate you have
installed. It does not stop an agent that can reach a resource another way: a credential
with wider rights, a shell or network path outside the governed session, a file it can
write that configures the gate, or the Python environment the hook runs in. Use it as
one layer of several: least-privilege credentials for the agent, a sandbox or container,
limits on its network egress, Claude Code managed settings for the hook configuration,
and an audit anchor the writer cannot reach ([the limits in
full](https://github.com/philpaz/recusal/blob/main/SECURITY.md#things-worth-knowing)).

[![Website](https://img.shields.io/badge/website-recusal.io-2453c4)](https://recusal.io)
[![PyPI](https://img.shields.io/pypi/v/recusal)](https://pypi.org/project/recusal/)
[![CI](https://github.com/philpaz/recusal/actions/workflows/ci.yml/badge.svg)](https://github.com/philpaz/recusal/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/philpaz/recusal/badge)](https://scorecard.dev/viewer/?uri=github.com/philpaz/recusal)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-Apache--2.0-green)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen)

**Contents:** [See it refuse](#see-it-refuse-20-seconds-no-api-key-no-clone) ·
[Works with](#works-with) · [Adapters](#the-kernel-and-its-adapters) ·
[Status](#project-status) ·
[Install](#install) · [Policies](#write-the-policy-two-postures-one-principle) ·
[MCP](#mcp-tools-the-same-gate) · [Audit](#tamper-evident-audit) ·
[How it works](#how-it-works) · [CI](#gate-your-ci) ·
[Built to be checked](#built-to-be-checked) · [Documentation](#documentation)

> **New with 0.23.0**
>
> `recusal audit check` lets someone other than the operator check an audit log. It reads the
> log against a checkpoint you supply and gives two results, never one: how far the history is
> verified, and, for a call (`--call`), what that verified part shows. The checkpoint is a
> `COUNT:HASH` you supply, or a C2SP checkpoint that the log signs with ML-DSA-44 and a witness
> you run cosigns; `recusal key generate` makes the keys. With `--witness` and your witness's
> key the checkpoint is `witnessed` where that cosignature verifies; where it does not, the
> first line says `NOT WITNESSED` or `SIGNATURE FAILED`, and no call is allowed or refused.
> Exit 0 with `VERIFIED` does not mean a witness of yours saw the history: beside a checkpoint
> with no signature, or one that only the log's key signed, the words after the semicolon say
> which it is. Signing and checking a signature need `pip install "recusal[witness]"`; the
> kernel still has no dependencies. The changelog says what the check cannot show.
>
> With 0.22.2, the Claude Code gate refuses a call made from inside a folder that controls
> it. Claude Code keeps the folder a `cd` moved its shell to, so after `cd .claude` the call
> `echo x > settings.json` writes `.claude/settings.json`, and 0.22.1 let it through. Inside `.claude`,
> `.codex`, `.git` and the other control folders, both gates now pass only a read-only tool,
> or a shell line that is `cd`, `pwd`, `ls`, `cat`, `head`, `tail` or `grep` alone (in
> PowerShell, one `cd` or `Set-Location`), on to the policy, and refuse the rest; the agent
> leaves with `cd ..`. The Codex gate shares this guard, so it now lets
> those lines through where it refused them. The changelog says what is still not read.
>
> 0.22.1 refused calls 0.22.0 let through. The agent could give itself the cleanup
> consent with `recusal init` in forms the gate did not read
> (`recusal init --allow-cleanup yes # --allow-cleanup no`): `recusal init` now writes that
> grant only after a yes typed at a terminal, which an agent's shell does not give. A host
> that gives the agent a terminal it can type into (Codex, for a call that asks for one)
> could answer it; the gate there refuses the plain forms. A project's `protect` entry
> missed the same folder spelled another way (`echo x > $PWD/infra/a.tf`), and the Claude
> Code gate read a call's paths for the settings in its own folder, not the one the event
> names. The changelog lists each, and what is still not read.
>
> The features below came with 0.22.0:
>
> - **A settings file, `.recusal.json`** (Beta), in your home folder or at a project's root.
>   A project's file only tightens: `protect` names folders a call may not change, `refuse`
>   names commands to refuse. `allow`, which loosens, is read only from the home file, so a
>   repository someone clones can never loosen the gate. A settings file that cannot be read
>   refuses every call, naming the file.
> - **Routine cleanup may be let through.** A home-file entry lets a recursive `rm` of
>   `build`, `dist` or `node_modules`, directly under the project root, past the
>   `destructive_command` check only (not in the plugin or a Codex user gate, which have no
>   project root); Recusal then defers and your host still decides. `recusal init` asks, at a
>   terminal only, and the gate refuses `recusal init` run by the agent where it could grant it.
> - **The record and `recusal doctor` say which settings applied**, and a refusal by a
>   settings entry names the entry and its file.
>
> **Existing projects:** nothing to repair after 0.22.0. A gate written before 0.22 does not
> read settings files; `recusal doctor` says so. It uses the installed deny-list, so it refuses
> what that newly refuses with or without a settings file: creating a file at a protected
> control path, a write to `.recusal.json`, and `recusal init` run by the agent without
> `--allow-cleanup no`. Move it aside and run `recusal init` again for a gate that reads
> settings files.
>
> Each adapter is on PyPI under its own name and version. Under `recusal/`, 0.23.0
> differs from 0.22.2 in the modules behind `audit check` and `key generate`
> (`checkpoint`, `tlog`, `tlog_witness`, `tlog_deliver`, `witness`, `deliver`, `_signing`,
> `_audit_html` and `_atomic`), the command line that adds the two commands, the audit log's
> reader, which gives `audit check` the log's bytes and entries from one read, the cleanup
> grant, now written by the shared atomic write, and `codex.py`, whose `init` now imports
> that write from `_atomic` (one line). The full list is
> in the [changelog](https://github.com/philpaz/recusal/blob/main/CHANGELOG.md#0230---2026-12-14).

<p align="center">
  <img alt="Two verbatim terminal transcripts: the dogfooded hook refuses rm -rf in a live Claude Code session running under --dangerously-skip-permissions, then recusal demo, installed from PyPI, refuses a write to the wrong customer and allows the corrected call" src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/demo-refusal.gif" width="880">
</p>
<p align="center"><sub>Verbatim transcripts, rendered: a live Claude Code session where the repo's own hook refuses <code>rm -rf</code> under <code>--dangerously-skip-permissions</code>, then <code>pip install recusal &amp;&amp; recusal demo --scenario wrong-subject</code>, no API key and no clone. The second panel is rendered from that command's captured output by <a href="https://github.com/philpaz/recusal/blob/main/tools/render_demo_gif.py"><code>tools/render_demo_gif.py</code></a>, so "verbatim" is reproducible rather than asserted.</sub></p>

## See it refuse (20 seconds, no API key, no clone)

```bash
pip install recusal
recusal demo
```

Four scenarios, offline and deterministic: a write to the wrong customer refused before
the tool runs, the shipped deny-list refusing `rm -rf` and its own uninstall while an
ordinary command defers, a pinned MCP catalog refusing a post-approval rug pull, and a
valid call refused because its delegated authority expired.
`recusal demo --list` names them; `--scenario` runs one. (Its exit code is not a
verdict: `recusal verdict` is the command whose exit code adjudicates.)

The long form, annotated and worth reading, is in the repository:

```bash
git clone https://github.com/philpaz/recusal && cd recusal
python examples/claude_refusal.py   # a Claude agent stages a write to the WRONG
                                    # customer; the gate refuses before the tool runs
python examples/gallery.py          # the same gate across the OWASP agentic failure modes
python examples/mcp_security_demo.py # an approved MCP launch command changes; verification
                                     # refuses BEFORE the substituted command executes
```

Deterministic and offline: the same normalized evidence and explicit policy inputs,
under the same recusal implementation version, produce the same verdict, including
the **no**.

## Works with

The core is plain Python with no dependencies, so it gates any agent loop that lets you
check a tool call before it runs. Each row says how far that is proved today: **Tested**
means a runnable example with its own tests in this repository's CI. **Released (Beta),
review continuing** means it is in the released package with its own tests in CI, and the
independent review rounds its issue asks for have not yet ended with one that finds
nothing.

<!-- works-with:start -->
| Runtime | Status | Where |
|---|---|---|
| Claude Code, including MCP tools | Tested | [`PreToolUse` hook](#claude-code-drop-in-pretooluse-hook), [MCP](#mcp-tools-the-same-gate) |
| Codex CLI, `PreToolUse` hook | Released (Beta), review continuing | [`PreToolUse` hook](#codex-cli-pretooluse-hook), [#290](https://github.com/philpaz/recusal/issues/290) |
| MCP servers: pin approved tools, detect drift | Tested | [`examples/mcp_governance.py`](https://github.com/philpaz/recusal/blob/main/examples/mcp_governance.py) |
| Claude Messages API, manual loop | Tested | [`examples/claude_refusal.py`](https://github.com/philpaz/recusal/blob/main/examples/claude_refusal.py) |
| LangGraph `ToolNode`, sync and async | Tested | [`examples/langgraph_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_gate.py) |
| Any Python agent loop | Tested | [`examples/agent_loop.py`](https://github.com/philpaz/recusal/blob/main/examples/agent_loop.py) |
| LangChain `create_agent` middleware, sync and async | Tested | [`examples/langchain_agent_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_gate.py) |
| LangChain `create_agent` audit trail | Tested | [`examples/langchain_agent_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_audit.py) |
| OpenAI Agents SDK, function tools | Tested | [`examples/openai_agents_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_gate.py) |
| OpenAI Agents SDK audit trail, function tools | Tested | [`examples/openai_agents_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_audit.py) |
| LangGraph audit trail | Tested | [`examples/langgraph_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_audit.py) |
| LangGraph pause, resume and replay | Tested | [`examples/langgraph_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_gate.py) across `interrupt()`, `Command(resume=)` and checkpoint replay |
| OpenAI Agents SDK, MCP tools, local servers and hosted MCP | Tested | [`examples/openai_agents_mcp_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_gate.py) |
| OpenAI Agents SDK audit trail, MCP tools | Tested | [`examples/openai_agents_mcp_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_audit.py) |
| OpenAI Responses and Chat Completions, your own loop | Tested | [`examples/openai_responses_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_gate.py) |
| OpenAI Responses and Chat Completions audit trail | Tested | [`examples/openai_responses_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_audit.py) |
| Google ADK `LlmAgent`, callback and plugin | Tested | [`examples/google_adk_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_gate.py) |
| Google ADK audit trail | Tested | [`examples/google_adk_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_audit.py) |
| CrewAI tool-call hooks | Tested | [`examples/crewai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_gate.py) |
| CrewAI audit trail | Tested | [`examples/crewai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_audit.py) |
| LlamaIndex function tools | Tested | [`examples/llamaindex_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_gate.py) |
| LlamaIndex audit trail | Tested | [`examples/llamaindex_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_audit.py) |
| Pydantic AI `Agent`, capability and hook | Tested | [`examples/pydantic_ai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_gate.py) |
| Pydantic AI audit trail | Tested | [`examples/pydantic_ai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_audit.py) |
<!-- works-with:end -->

The nine adapter packages cover the frameworks in this table. We are deep testing
these nine now, and will look to add more in the future.

**What no local gate can see.** Some tools run on the model provider's servers, such as
hosted web search, a hosted code interpreter or hosted MCP. Those calls never pass
through your code, so neither Recusal nor any other local gate can refuse them. The one
exception is a hosted call the provider asks your code to approve first: the OpenAI Agents
SDK's hosted MCP approval callback is such a point, and
[`examples/openai_agents_mcp_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_gate.py) gates it, for
the calls that are sent for approval and no others.

## The kernel and its adapters

> *The thing that generates the work must never certify it.*

Recusal is built the way it asks you to build: the part that decides is kept apart from
the part that does. `recusal` is the kernel. It holds the verdict, the audit log and the
MCP pinning, and it depends on nothing. Each agent framework gets its own small package
that carries a tool call from that framework's hook to the kernel and carries the answer
back. An adapter has no verdict of its own: it refuses a call it cannot present to the
kernel faithfully, and for every other call the kernel's decision is the decision. The
kernel never imports an adapter.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/adapter-map.svg">
    <img alt="One kernel, nine adapters. Each adapter package depends on recusal: recusal-crewai, recusal-google-adk, recusal-langchain, recusal-langgraph, recusal-llamaindex, recusal-openai, recusal-openai-agents, recusal-openai-agents-mcp and recusal-pydantic-ai. recusal-langchain also depends on recusal-langgraph, and recusal-openai-agents-mcp on recusal-openai-agents. The kernel depends on nothing." src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/adapter-map-light.svg" width="880">
  </picture>
</p>

An arrow means "depends on". No arrow leaves the kernel, so a framework's breaking
change is answered by a release of that framework's adapter, not by a release of the
kernel.

<!-- adapter-packages:start -->
| Package | On PyPI | For | Import |
|---|---|---|---|
| [`recusal-crewai`](https://github.com/philpaz/recusal/tree/main/adapters/crewai) | [![PyPI](https://img.shields.io/pypi/v/recusal-crewai)](https://pypi.org/project/recusal-crewai/) | every agent, task and crew in a CrewAI process | `from recusal_crewai import install_recusal_hooks` |
| [`recusal-google-adk`](https://github.com/philpaz/recusal/tree/main/adapters/google-adk) | [![PyPI](https://img.shields.io/pypi/v/recusal-google-adk)](https://pypi.org/project/recusal-google-adk/) | a Google ADK `LlmAgent`, or every agent a runner drives | `from recusal_google_adk import gated_agent, RecusalPlugin` |
| [`recusal-langchain`](https://github.com/philpaz/recusal/tree/main/adapters/langchain) | [![PyPI](https://img.shields.io/pypi/v/recusal-langchain)](https://pypi.org/project/recusal-langchain/) | a LangChain `create_agent` agent | `from recusal_langchain import gate_middleware, agate_middleware` |
| [`recusal-langgraph`](https://github.com/philpaz/recusal/tree/main/adapters/langgraph) | [![PyPI](https://img.shields.io/pypi/v/recusal-langgraph)](https://pypi.org/project/recusal-langgraph/) | a LangGraph `ToolNode` | `from recusal_langgraph import gated_tool_node, recusal_gates` |
| [`recusal-llamaindex`](https://github.com/philpaz/recusal/tree/main/adapters/llamaindex) | [![PyPI](https://img.shields.io/pypi/v/recusal-llamaindex)](https://pypi.org/project/recusal-llamaindex/) | the function tools of a LlamaIndex agent | `from recusal_llamaindex import gated_tool, audited_tool` |
| [`recusal-openai`](https://github.com/philpaz/recusal/tree/main/adapters/openai) | [![PyPI](https://img.shields.io/pypi/v/recusal-openai)](https://pypi.org/project/recusal-openai/) | a Responses or Chat Completions loop you own | `from recusal_openai import gate_function_calls, gate_tool_calls` |
| [`recusal-openai-agents`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents) | [![PyPI](https://img.shields.io/pypi/v/recusal-openai-agents)](https://pypi.org/project/recusal-openai-agents/) | the function tools of an OpenAI Agents SDK `Agent` | `from recusal_openai_agents import gated_agent, gate_tools` |
| [`recusal-openai-agents-mcp`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents-mcp) | [![PyPI](https://img.shields.io/pypi/v/recusal-openai-agents-mcp)](https://pypi.org/project/recusal-openai-agents-mcp/) | MCP tools on an OpenAI Agents SDK `Agent`: local servers and hosted MCP | `from recusal_openai_agents_mcp import gated_agent, gate_mcp_server` |
| [`recusal-pydantic-ai`](https://github.com/philpaz/recusal/tree/main/adapters/pydantic-ai) | [![PyPI](https://img.shields.io/pypi/v/recusal-pydantic-ai)](https://pypi.org/project/recusal-pydantic-ai/) | a Pydantic AI `Agent` | `from recusal_pydantic_ai import RecusalGate` |
<!-- adapter-packages:end -->


Each package's README shows how to attach the gate, its audited form, and what its hook
cannot see. Every package ships inline types, and is tested on each pull request against
a pinned version of its framework and weekly against the newest release. How the
packages are built, signed and released is in
[`adapters/README.md`](https://github.com/philpaz/recusal/blob/main/adapters/README.md).

Each is on PyPI under its own name. The badge in the table links its page there and
shows the version PyPI serves now. Install the one for your framework:

```bash
pip install recusal-pydantic-ai
```

## Project status

Recusal is a Beta (`0.x`) open-source project in active development, built in the open to
help teams develop and evolve security controls for AI agents. It is not a finished or
certified security product, and it is provided under Apache-2.0 without warranty.
[`STABILITY.md`](https://github.com/philpaz/recusal/blob/main/STABILITY.md) says what is stable and what may still change.

The adapters are at different stages of security review. Of the 9 adapters,
5 have completed the in-depth review and 4 are in it now:

| Package | Security review | Where it stands |
|---|---|---|
| [`recusal-crewai`](https://github.com/philpaz/recusal/tree/main/adapters/crewai) | In-depth review complete | Its fixes are released in 0.2.3. |
| [`recusal-google-adk`](https://github.com/philpaz/recusal/tree/main/adapters/google-adk) | In-depth review complete | Its fixes are released in 0.2.2. |
| [`recusal-langchain`](https://github.com/philpaz/recusal/tree/main/adapters/langchain) | In-depth review complete | Its fixes are released in 0.2.0. |
| [`recusal-langgraph`](https://github.com/philpaz/recusal/tree/main/adapters/langgraph) | In-depth review complete | Its fixes are released in 0.3.0. |
| [`recusal-llamaindex`](https://github.com/philpaz/recusal/tree/main/adapters/llamaindex) | In-depth review under way | Its first release is 0.1.0, and the review continues. |
| [`recusal-openai`](https://github.com/philpaz/recusal/tree/main/adapters/openai) | In-depth review complete | Its fixes are released in 0.2.3. |
| [`recusal-openai-agents`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents) | In-depth review under way | Its fixes so far are released in 0.2.5, and the review continues. |
| [`recusal-openai-agents-mcp`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents-mcp) | In-depth review under way | Its fixes so far are released in 0.2.1, and the review continues. |
| [`recusal-pydantic-ai`](https://github.com/philpaz/recusal/tree/main/adapters/pydantic-ai) | In-depth review under way | Its fixes so far are released in 0.2.2, and the review continues. |

What the two reviews are:

- **The first review** was one pass over all eight adapters against the newest versions
  of their frameworks, on 2026-11-19. What it found and fixed is in the
  [changelog](https://github.com/philpaz/recusal/blob/main/CHANGELOG.md).
- **The in-depth review** is repeated adversarial review of one adapter against a stated
  threat model: the model is untrusted, and the application's own code is trusted but
  ordinary. Each finding is reproduced, fixed and pinned by a test, and the rounds
  continue until one finds no way for a model to get a call past the gate.

Both are the project's own reviews, not a third-party audit, and a review finds what it
looks for: a reviewed adapter can still have gaps. Each adapter's README says what its
gate refuses and what it does not see.

[What a review consisted of](https://github.com/philpaz/recusal/blob/main/docs/REVIEW.md)
describes the in-depth review method by method (the threat model, the generated corpus,
the keyword matrix, mutation testing) and gives the command that reproduces each number
it states. A package has a section there once the scripts that produce its numbers are
in this repository. Today that is `recusal-openai`.
One smaller search runs against all nine adapters with one command:
[`tools/review/corpus.py`](https://github.com/philpaz/recusal/blob/main/tools/review/corpus.py).

**Help make it better.** Read the code, test an adapter against your own stack and tell
us what you find. Reviews, bug reports and pull requests are all welcome:
[how to contribute](https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md), [open issues](https://github.com/philpaz/recusal/issues). Please report a
security gap [privately](https://github.com/philpaz/recusal/security/advisories/new), not in a public issue.

## The problem

An autonomous agent proposes a tool call, and then, in most stacks, something from the
same model family effectively decides whether that action is acceptable. When the agent
runs in auto or bypass mode, even that check thins out: what stands between a proposed
`rm -rf`, a wrong-customer write, or an unapproved MCP tool and its execution is the
model's own judgment about its own action.

## What Recusal does

A judge recuses themselves from a case they cannot impartially decide; the same principle
governs autonomous agents: the thing that generates the work must never be the thing that
certifies it.

**Lightweight** (zero dependencies) · **extensible** (a check is just a function that
returns a finding) · **Claude-native** (a Claude Code hook, a Claude Messages API loop or
Managed Agents as a tool gate) · **framework-neutral** (the core works in any agent loop;
in LangGraph it is `ToolNode(tools, wrap_tool_call=recusal_gate(policy))`).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/gate-position.svg">
    <img alt="Before the tool runs. An agent proposes a tool call. Recusal, your policy with no model in it, decides. With no objection the tool runs. On a failing finding, or when the policy itself raises, the call is refused: the tool never runs and the reason goes back to the model. Every decision can be written to a hash-chained audit log, if you pass one." src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/gate-position-light.svg" width="880">
  </picture>
</p>

Recusal places deterministic policy between the proposed action and its execution. No
model makes the decision: explicit findings fold into a **`PASS` / `RETRY` / `FAIL`**
verdict, and a non-clean verdict **refuses before the tool runs**. Concretely:

- **A refusal that holds in bypass mode.** A Claude Code `deny` issued from the
  `PreToolUse` seam is honored even under `bypassPermissions`, and the deny-list refuses
  the obvious attempts on the gate's own control paths, including uninstalling or
  shadowing the `recusal` package itself. The caveat, in one line and in full one click
  away: the verdict is produced outside the model's decision path, but deployment
  isolation (who owns `settings.json`, the file permissions, the runtime the gate runs
  on) stays the adopter's responsibility ([`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md)).
- **MCP capability integrity.** Pin the MCP server instructions and tool declarations a
  human approved; `verify` refuses represented drift (the rug pull, the new tool, the
  mutated schema), and the call-time gate refuses any MCP tool that was never pinned.
  Stdio servers are observed over MCP 2026-07-28 or the `initialize` revisions, through
  the same handshake Claude Code uses, so a pin is the catalog Claude actually loads.
- **A record built for the auditor.** Every adjudication (defer, allow, deny) can land on
  an append-only, hash-chained log with the proposed input bound by SHA-256 fingerprint:
  deterministic, replayable, stdlib-only, shaped for OWASP Agentic logging and EU AI Act
  Article 12 record-keeping.
- **Authorization for this exact action** (0.9.0). Recusal is a deterministic
  authorization adjudicator for agent actions: it verifies each proposed action against
  explicit, provenance-bearing authority evidence and can refuse before execution. A
  deny-list asks whether a command looks dangerous; `recusal.authorization` asks where
  the authority for this call came from, what it permits, and whether the call is still
  inside it: the bound principal, the active subject, the granted tool and operation,
  the argument constraints, expiry, call budget, replay, and the policy and MCP manifest
  the grant was approved under. Each dimension is one named finding; a required
  dimension with no evidence refuses, and the decision can be bound into a digest-bound
  `DecisionReceipt`. Stated exactly: it does not establish identity (a runtime label such
  as Claude Code's `agent_id` passes only through a trust rule you supply), it does not
  issue delegation, it reads no clock and keeps no counter (those are supplied evidence,
  so it verifies budgets, it does not atomically enforce them), and the receipt is a
  digest, not a signature. Not included, so it is not inferred: OAuth, delegation
  chain validation, the hook's `updatedInput` rewriting and `ask` decision, and any
  non-Claude adapter. `recusal demo --scenario expired-authorization` shows it.

The same normalized evidence and policy inputs, under the same recusal version, produce
the same verdict, including the "no".

> Builders generate. Recusal certifies. Refusal is a feature.

## Install

```bash
pip install recusal
```

### Claude Code, drop-in `PreToolUse` hook

Refuse destructive tool calls *before* Claude Code runs them, even in auto / bypass mode.

**One command:**

```bash
python -m recusal init          # or: recusal init
```

scaffolds `.claude/hooks/recusal_gate.py` (the deny-list starter, edit it, it's yours) and
registers the fail-closed launcher in `.claude/settings.json`, merging with (never
clobbering) an existing file; an existing gate file is never overwritten, and re-running
changes nothing (where it keeps a gate written before 0.22 beside a settings file, it says
that gate ignores the file). The gate reads the settings file
([`.recusal.json`](#change-the-default-without-code-recusaljson-beta)), and `init` asks
once, at a terminal, whether to allow routine cleanup. `--posture allowlist` scaffolds the
default-deny variant instead. Claude Code
asks you to confirm the new hook on the next session: a permission-changing hook is a
deliberate step.

**Or as a plugin** (one gate across every project, no per-project setup):

```bash
claude plugin marketplace add philpaz/recusal
claude plugin install recusal-gate@recusal
# self-contained: the plugin vendors the exact recusal runtime it executes
# (POSIX launcher: macOS/Linux/Windows-with-Git-Bash)
```

The plugin ships the same deny-list shim and adjudicates with its own vendored copy of
the package - no `pip install` step. A missing, substituted (an ambient package
instead of the vendored copy), or version-mismatched runtime refuses every tool call
rather than silently disabling itself. The plugin reads the home folder's
`.recusal.json`; for a policy tailored to one project, prefer `python -m recusal init`,
whose gate also reads the project's file, or edit the scaffolded gate. Under the managed setting
`allowManagedHooksOnly`, Claude Code blocks plugin hooks unless managed `enabledPlugins`
force-enables that exact `recusal-gate@recusal` ID
([settings reference](https://code.claude.com/docs/en/settings-reference#what-runs-under-allowmanagedhooksonly)):
an installed but not force-enabled gate would not run.

For production, pin the runtime the gate runs on: a dedicated venv with
`pip install "recusal==<version>"`, registered explicitly, protected from agent writes.
`pip install recusal` is the quick start, not the governance deployment. (Inside a
governed session, the deny-list refuses pip and uv commands that install, reinstall, or
shadow the `recusal` package; its removal through any Python package manager (pip, uv,
`uv tool`, pipx, poetry, pdm, pipenv, conda, mamba, micromamba); and `claude plugin` commands that uninstall
or disable the `recusal-gate` plugin or remove the `recusal` marketplace: managing the
gate's own runtime is the operator's job, outside the session. An agent's attempt to
install or reinstall the gate (`pip install recusal`, `claude plugin install
recusal-gate@recusal`) is refused on purpose, because a reinstall can downgrade it, and
the gate judges only the agent's calls, never what a person types in their own terminal.) One named residual, stated in full in
[`docs/HOWTO.md`](https://github.com/philpaz/recusal/blob/main/docs/HOWTO.md): hook timeout is **fail-open on Claude Code before 2.1.295**.
There, a `PreToolUse` command hook canceled at its timeout (600 seconds unless the
registration sets `timeout`) "doesn't block the tool call" and the call continues through
the normal permission flow ([hooks reference](https://code.claude.com/docs/en/hooks#timeouts)). On 2.1.295 and later a
registration that sets `"onFailure": "block"`, as `init` and the plugin do, blocks the call
instead; an older registration or an older Claude Code keeps the fail-open outcome. Recusal's
shipped policies adjudicate most calls in milliseconds; a line whose wildcards the deny-list
reads from disk is bounded, across all its readings together, by 65,536 entries read,
1,048,576 names compared and 65,536 names resolved, a line past any of them is refused
rather than read, and a call is refused once its reading from disk passes 15 seconds or its
reading and judging pass 30, all the commands it carries together. On Codex, the gate
process, when it reads the call itself and fails closed, as the gate `init` writes does,
refuses a call whose policy and audit record have not finished in 45 seconds and ends,
inside Codex's 60-second hook limit (an audited gate spends at most 5 more seconds putting
that refusal on its log); it acts between the interpreter's steps, so one long
call into C code (a regex match, a read from a hung disk) delays it until that call returns,
and the deny-list keeps each such call short (a command value over 4,096 characters is
refused before any reading of it; a path or other string is read in full, each of its
readings worked out once). Keep custom policies fast and bounded, and keep a native deny
rule for anything that must hold even if the gate stalls.

Verifying what you installed is a first-class step, not an afterthought:
[`docs/VERIFY.md`](https://github.com/philpaz/recusal/blob/main/docs/VERIFY.md) shows how to check the build provenance, the
release-boundary Sigstore signatures, and PyPI's own attestation yourself, negative
controls included.

<details>
<summary><b>The manual path, exit-code semantics, and Windows</b> (what <code>recusal init</code> writes, stated exactly)</summary>

Prefer to see exactly what it writes? The manual path is the same two pieces. Register a
hook in `.claude/settings.json`:

```json
{ "hooks": { "PreToolUse": [
  { "matcher": ".*", "hooks": [
    { "type": "command", "command": "[ -n \"$CLAUDE_PROJECT_DIR\" ] || { echo 'gate: CLAUDE_PROJECT_DIR is empty, so the gate script cannot be found; failing closed' >&2; exit 2; }; unset PYTHONPATH; for p in python3 python py; do \"$p\" -c 'import sys; sys.path[:] = filter(None, sys.path); sys.version_info >= (3, 9) or sys.exit(1); import recusal' 2>/dev/null && { \"$p\" -u \"$CLAUDE_PROJECT_DIR/.claude/hooks/my_gate.py\"; rc=$?; [ \"$rc\" = 0 ] || { echo 'gate: hook did not run cleanly; failing closed' >&2; exit 2; }; exit 0; }; done; echo 'gate: no python>=3.9 that can import recusal; failing closed' >&2; exit 2", "onFailure": "block" } ]}
]}}
```

`"onFailure": "block"` (Claude Code 2.1.295 and later) makes a hook that times out, cannot
start, or exits with a code other than 0 or 2 block the call instead of letting it through;
on an older Claude Code the field is not honored and the launcher's `exit 2` is the only
block. An install registered before 0.12.4 lacks the field: `python -m recusal doctor`
names it, and `python -m recusal init --repair-launcher` adds it to a canonical launcher.

The command runs the first `python3` → `python` → `py` that is `>=3.9` and can import
recusal (so an interpreter without the package is skipped, not chosen), and **fails
closed**. The exit-code semantics, stated exactly: Recusal's normal refusal exits `0`
with `permissionDecision: "deny"` JSON, which Claude honors as a block; a clean verdict
exits `0` with no output and defers to Claude's normal permission flow; exit `2` is
Claude's *blocking failure* signal, and any *other* nonzero exit is a non-blocking
error that lets the tool call proceed. That last rule is why the launcher exists: a
bare `python3` on a Windows machine (no `python3` on PATH), a `python` that is Python
2, or a hook that raises at import would each be a nonzero-but-not-2 failure, i.e. a
silently disabled gate. The loop coerces exactly those gate-process failure modes -
missing interpreter, unsupported interpreter, import failure, nonzero gate-process
exit - into `exit 2`, so they refuse instead of waving the call through. It does not
cover Claude-level hook cancellation or the hook timeout, which `"onFailure": "block"`
covers only on Claude Code 2.1.295 and later (above).

**Windows:** shell-form hooks run under Git Bash when it is installed, and Claude Code
*falls back to PowerShell* when it is not - where this POSIX loop is a parse error with a
non-blocking exit code, i.e. the gate silently disables (live-verified). `recusal init`
therefore registers a PowerShell-native launcher with an explicit `"shell": "powershell"`
on Windows; the POSIX form above is for macOS/Linux and Windows-with-Git-Bash. For a
`settings.json` shared across operating systems, `recusal init --launcher both` registers
the pair, and `recusal doctor` validates the registered launcher against the host.

</details>

### Codex CLI, `PreToolUse` hook

Codex CLI runs a `PreToolUse` hook before a shell command, a file edit (`apply_patch`), an
MCP tool call or a sub-agent starts. **One command:**

```bash
python -m recusal init --host codex
```

scaffolds `.codex/hooks/recusal_gate.py` (the same deny-list starter; `--posture allowlist`
for default-deny) and registers it in `.codex/hooks.json` for every tool, with
`"onFailure": "block"`, merging with an existing file. `--scope user` registers it in your
Codex folder (`CODEX_HOME`, else `~/.codex`) for every project instead. The hook names the
interpreter and the gate by absolute path and starts Python isolated (`-I`), so no
`PYTHONPATH` and no user site folder reaches it; `init` refuses an interpreter that cannot
initialize the selected starter policy that way, refuses to add to a `hooks.json` that Codex would not load, and warns
when the interpreter is inside the project, where the agent can write. Which `hooks.json` files
Codex loads is tested against 1,269 cases recorded from Codex's own reader
(`tools/codex_serde_oracle`). In a linked git worktree `init` refuses a project hook, since
Codex reads project hooks from the root checkout there. The deny-list gate also refuses writes
to the virtual environment running it, when it runs in one.

**Check the host version with `codex --version`.** The tested hook contract is 0.174.0.
Codex CLI 0.147.0 ignores `onFailure`, so a gate startup failure or timeout lacks the
configured blocking guarantee. [Codex 0.147.0 hook schema](https://github.com/openai/codex/blob/rust-v0.147.0/codex-rs/config/src/hook_config.rs)

**Codex runs a new hook only after you trust it.** Start `codex` in the project and approve
the hook when Codex asks you to review hooks (and trust the folder, for a project hook).
Until then the hook does not run, and `codex exec` does not ask. `python -m recusal doctor
--host codex` checks the registration and the `config.toml` settings that switch hooks off
(on Python 3.11 and later): your Codex folder's `config.toml`, the profile it selects, and each
`<name>.config.toml` profile file there. It reads files only, and cannot see whether Codex
trusts the hook.

How a refusal reaches Codex, read from Codex's source at `rust-v0.174.0`: a refusal is
written three ways at once, the `permissionDecision: "deny"` JSON on stdout, the reason on
stderr, and exit code `2`; Codex honors either of the first two. A clean call writes nothing
and exits `0`, so Codex's own approvals and sandbox apply as before; Recusal never answers
`allow`. A gate that cannot start refuses by itself, and `"onFailure": "block"` makes Codex
refuse a call when the gate crashes or times out.

**An audited gate.** To keep a record of the gate's decisions, install with an audit log:

```bash
python -m recusal init --host codex --audit .codex/hooks/recusal-audit.jsonl
python -m recusal init --host codex --scope user --audit ~/recusal-codex.jsonl
```

A relative path is resolved against the project folder (`--dir`) when `init` runs, and the
gate holds the absolute path: the gate moves into each call's own folder before it judges
it, and a user-scope gate serves every project. `init` refuses a log it cannot write, and
refuses to leave in place an existing gate that does not record to that log (the gate is
your policy, so it is never overwritten: move it aside first). `python -m recusal doctor
--host codex` reports whether the gate is audited, where its log is, and whether the log can
be written, without creating it. `python -m recusal audit verify PATH` checks the log's
hash chain. The gate protects its own log wherever it is, in either posture: an agent's
write, truncation, move or delete of the log or its `.lock` file is refused when a command
or a file tool names it by its absolute path, from the project folder or from the home
folder (`~`), and reading it stays allowed. The deny-list also reads a command's words
under each folder it moves into with `cd`, `pushd` or `Set-Location`, with each variable
the line sets read as its value, and from the folder the call runs in (`cd audit && rm
recusal.jsonl`, `D=audit; rm $D/recusal.jsonl`), and it refuses moving or removing the
log's folder or a folder between it and the project. What it cannot see is a path a
program computes (`python -c` joining the name from parts): the deny-list reads what is
written, and the allowlist posture, which refuses such a program, covers it. Keep the log
under `.codex/hooks`, which every gate protects, as the first example does.

Each entry is one decision, and it is the answer written to Codex. `action.decision` is
`deny` (the deny JSON and exit `2`) or `defer` (no output and exit `0`: Codex's own
approvals and sandbox decide); `action.input_sha256` is the fingerprint of the call judged,
with `tool_use_id` and `turn_id` from the event; `action.decided_by` says who reached the
decision: `policy`, or the gate's own refusal, `gate:timed_out`, `gate:malformed_event`,
`gate:policy_error`, `gate:policy_did_not_finish`, `gate:input_not_fingerprinted`,
`gate:audit_unavailable`, or the rule of a refusal the gate makes before any policy, such
as `gate:codex_protected_cwd`. **Codex reports nothing back to a `PreToolUse` hook once it
has the answer**, so `action.execution` is always `not_reported`: an entry says what was
decided, never that the call ran, and a `defer` can still be stopped by Codex's own
approvals. Where a [settings file](#change-the-default-without-code-recusaljson-beta) is in
force, `action.control` also holds `settings_sha256` and `settings_sources`, the digest and
the files read, and, where an entry changed the decision, `settings_entries` naming each
with its file (a cleanup entry's `defer` is Recusal no longer refusing, never an approval).
With no settings file these fields are absent, as before 0.22.

When the gate's time runs out (45 seconds) before the policy's record is written, the
policy's record is kept off the log and the refusal is recorded as `gate:timed_out`. When
the policy's record was already written and the gate stalled after it, the refusal's
entry follows it and names it in `supersedes_seq` and `supersedes_hash`, the same way a
correction does; treat an entry a later one names as replaced. The refusal is never held
back for its record, since an older Codex lets a call run when its hook times out. If the
refusal cannot be recorded within 5 seconds, the call is still refused and stderr says
so; when the entry it would have followed is a policy deny, Codex is given that deny's
own reason, so the log still states the answer. A write that failed is not taken as on
the log: the refusal neither names it nor gives Codex its reason.

Three cases remain, and stderr names each. A policy's entry that let the call run, then a
stall holding the log's lock (a sink that hangs, a disk that does not return) for more
than those 5 seconds: stderr says the last entry for the call is not the answer Codex was
given. A stall inside the step that writes a policy deny's line: Codex is given the
timeout's reason, not the deny's, and the deny's line may still land. And the gate ends at
once when it answers, so a slow write cut off then can leave a part-written last line:
every later record is then refused, so every call is refused, and `recusal audit verify`
fails, until `recusal audit repair` mends the log.

**A record that cannot be written refuses the call** (fail closed): a full disk, a log or
folder the gate cannot write, a sink that fails. The reason, `audit log unavailable
(...)`, is in the deny JSON and on stderr, and the gate exits `2`. Where a record had
already been written before the failure (a sink that fails after the local write), a
second entry with the deny follows it, `decided_by: gate:audit_unavailable`, naming the
first. A log locked by another process for longer than the gate's 45 seconds ends in the
gate's own refusal, whose record waits for the same lock: the call is refused, and stderr
says the refusal is not on record.

A file edit is judged by the files it names: the deny-list refuses a patch that adds,
changes, deletes or moves onto a protected path (`.codex/hooks`, Codex's `config.toml`,
`.claude/settings`, `.git/hooks`, `recusal/`, `site-packages/`, `pyvenv.cfg`, the files a
shell or PowerShell runs first such as `.zshenv`, `.bash_profile`, `.bashrc`, `.zshrc`,
`/etc/profile.d/` and the PowerShell profile (`$PROFILE`), cmd.exe's `AutoRun`, Codex's folder whether named by its path
or as `$CODEX_HOME`) or writes or deletes a secret file such as `.env`, and judges a patch sent
through the shell (`apply_patch <<'EOF'`, also after a `cd`) the same way, except that the
deny-list refuses any shell command longer than 4,096 characters, a patch included (send a
longer patch as an `apply_patch` call); the allowlist allows a patch only when every file it names is under the
writable root. The deny-list reads PowerShell's aliases (`ri`, `ni`, `sc`, `sl`), Windows short
names (`CODEX~1`), a path written with `.` or `..` folders, NTFS stream names
(`.codex::$INDEX_ALLOCATION`), cmd.exe's `^` escape, bash's `$'...'` and brace expansion,
and wildcards that match a protected folder (after `~` or `$HOME` too; a line whose
wildcards would read more than 65,536 files and folders, or compare more than 1,048,576
names, is refused, as is one that would resolve more than 65,536 names or take more than 15
seconds, all its readings together, and so is one under a device path the gate does not read
as a drive; a wildcard under a network path is not read;
bash's and zsh's wildcards reach dot names where the line names `dotglob`, `GLOBIGNORE` or
zsh's `globdots` (case, `_`, `-`, quotes, escapes, braces and short substitutions aside),
`set -4`, `zsh -4`, `setopt -m`, or a `(D)` qualifier after a wildcard, PowerShell's always,
and ignore case where it names `nocaseglob`, zsh's `NO_CASE_GLOB` or its `(#i)` flag; `**`
is read as zero to five folders, and at a word's end as every file and folder five deep,
bash's `[[=o=]]` and `[[.o.]]` as the letter they name, and each piece of PowerShell's
`-Path:value` and `a,b` on its own; a line is read again
with PowerShell's backtick and `` `u{...} ``, cmd's `^`, fish's `\xHH` and `\uXXXX`, bash's
`$'...'`, a backslash-newline and quotes gone, again with braces expanded and a
variable (bash's `$@` and `$*` too), a command's output, a backtick span, bash's extglob or
zsh's pattern inside a word read as a wildcard (read by balanced brackets, up to 256
characters each; at the start of a word, a path part or a redirect's target only when the
rest of that word holds a wildcard), and again once for each item of each loop's set, the
loop replaced by its body with that item in it and the rest of the line kept (cmd's `for`
with `%d` and `%~d`, its set split on blanks, `,`, `;` and `=`, and `/r` read as `**` below
the folder it names; bash's `for` and `select` with `do ... done` or `{ ...; }`, on one line
or several, a body ended by `;`, `&` or a newline and not by one inside quotes, read as
that shell reads quotes; bash 5.2's `${f%x}`, `${f#x}`, `${f/x/y}` (`&` the text matched),
case, `@U`, `@L`, slices and defaults worked out on the item, the loop's items split and
unquoted as bash does it (`'...'`, `"..."`, `$'...'`, `$"..."` and backslashes; an item
naming an expansion as written), each replacing form both as bash matches by default and
with `nocasematch` (which the line may set in any spelling, or the shell's startup files), a
quoted part of a pattern matched as its letters, a pattern matched without backtracking, and
the line refused where a `${f/x/y}` would run on an item over 1,024 characters or its
pattern is one bash 5.2 reads in ways no one rule gives (`[!]...` or a `[` no `]` closes in
a replacing form, `[=c=]` or `[.c.]` in a set, a range to `[` or past ASCII, a range tested
on a letter past U+00FF, a range the locale's order answers differently on a line that names
`shopt`, quotes, escapes, braces and expansions inside the name read through (a `shopt`
whose name is built at run time, `$(echo shopt)`, is not seen), an `extglob` part, a
replacing `*...\*`); loops inside loops and one after
another, a loop over nothing with its body read once; each copy also with what a shell
computes in it read as a wildcard), and a line is
refused where its loops would make more than 256 such copies of the line as written, of it
with its quotes joined, or of its loose reading, or a copy longer than 4,096 characters;
each reading is judged on its own, so the 4,096-character limit is the line's own; what a
shell computes in other ways, such as zsh's `for x (...)` and its loops without `do`
(PowerShell's loops are read: see *Paths PowerShell builds* below), a `{ ...; }` body holding a `}`
of its own, `while read`, a loop over `"$@"` or a variable copied from the loop's, is not
read; a loop's item that is a wildcard is worked out as written and as each name it matches
in the folder that looks like part of a protected path, not as every name bash would match it
to (`for f in s*; do cp x ${f/src/.codex}/hooks.json; done` is not refused); on
Windows `*` is read as PowerShell reads it, reaching dot folders, so a bash line
such as `(cd */ && npm install)` is refused there where the line as written alone would
pass),
and refuses starting a Codex with
its hooks off (`--disable hooks`, `codex_hooks=false`, `--ignore-user-config`, the hook-trust
bypass, another `CODEX_HOME`, or `HOME` on Linux and macOS, set for the Codex the same line
starts), or saving `CODEX_HOME` for later sessions (`setx`, the user's environment,
`launchctl setenv`). Codex lets the model choose each command's working folder, so
a call run inside `.codex`, `.git`, `site-packages`, Codex's folder or another protected
folder is refused in either posture, unless it is a read-only tool or a shell line that is
exactly one `cd`, `pwd`, `ls`, `cat`, `head`, `tail` or `grep`: there a bare `hooks.json`
names a control file. The Claude Code gate shares this guard.
Starting an interactive shell or
interpreter (a bare `bash`, `python3 -`, `pwsh`, `tmux`, `docker exec -it`) is refused in
either posture: when the call asks for a terminal, Codex keeps the program open and sends it
later input through `write_stdin`, which no hook sees, and the hook is not told whether a
terminal was asked for. The program has that terminal on its input, output and error, so
input taken from any of them (`bash <&2`, `python3 /dev/stderr`) is refused too, as is a
pager or a screen editor anywhere in a pipeline (`git diff | less`), which reads its keys
from the terminal, and a pager named again for a program Codex starts with `PAGER=cat`
(`GIT_PAGER=less git log`).

**Paths PowerShell builds.** The deny-list reads a PowerShell line in two more ways and
judges each reading beside the line as written, never in its place.

First it works values out: quoted strings and here-strings, backtick escapes (a backtick
before a newline joins two lines), `+`, `-f`, `-join`, `-replace` (`-ireplace`,
`-creplace`), a character from its number (`[char]46`), letters from a list of numbers
(cast to `[char[]]` or passed through `ForEach-Object { [char]$_ }`, then joined by
`-join`, `[string]::new`, `[string]::Join` or `[string]::Concat`; or a `[byte[]]` list given
to `[Text.Encoding]::ASCII.GetString` or `UTF8.GetString`), `.Replace()`, `.ToLower()`,
`.ToUpper()`, `.Substring()`, `.Remove()`, `.Insert()`, `.Trim()`, `.TrimStart()`,
`.TrimEnd()`, `Join-Path`, `[IO.Path]::Combine`, `[string]::Concat`, `[string]::Join`,
parentheses, `@()` and `$(...)`; `$null` as a text that adds nothing; a variable the line
sets (`$d = '.co'+'dex'`, `+=`, `New-Variable`, `Set-Variable`), also from another
variable or built up in a loop
(`foreach (...) { $d += $p }`); each item of `foreach ($f in ...) { }`, of
`... | ForEach-Object { }` (`foreach`, `%`, with `-Process` or `-InputObject`, `$_` or
`$PSItem`), of `(...).ForEach({ })` and of `switch (...) { }`;
`New-Item -Path X -Name Y` as the one file it makes; a function the line defines whose
block is one value (`function f { '.co'+'dex' }`), read where the line calls it as `(f)`
or `$(f)`; and what a call is given in its brackets
(`$f.CopyTo('.co'+'dex\hooks.json', $true)`).

Then, whatever was or was not worked out, it takes the quoted texts and bare words of each
command (its words, its brackets, what is piped to it, the variables it uses, the loop it
stands in) and, where some of them, in any order and with any of the others left out, spell
a protected name, judges that name as a word of that command. A piece the deny-list cannot
work out, or a text that adds nothing, does not hide the name:
`Set-Content ('.co' + (Get-Date -Format '') + 'dex\hooks.json') x` is refused. A string the
line may run as a script is read as a line of its own, up to eight strings deep: the string
given to `Invoke-Expression` (`iex`), to `powershell` or `pwsh` (`-Command`, `-c`, a bare
script, or `-EncodedCommand`), to `cmd /c`, to `[scriptblock]::Create`, to `Invoke-Command`,
`Start-Process` or `Start-Job`, or to the call operator. The items that `Get-ChildItem`
(`gci`, `ls`, `dir`) lists are read from the folder as PowerShell lists them (`-File`,
`-Directory`, `-Filter`, a hidden item only with `-Force` or `-Hidden`: hidden by its
attribute on Windows, by a dot before its name elsewhere) where the listing is piped to,
or held in a variable given to, any command but one that only reads. Its parameters are
read by the short names PowerShell gives them too (`-s` is `-Recurse`, `-af` is `-File`,
`-ad` and `-d` are `-Directory`, `-h` and `-ah` are `-Hidden`, `-lp` is `-LiteralPath`),
with a value after a colon (`-Force:$true`), and from a hashtable written on the line
(`$a = @{Recurse = 1; File = 1}; gci @a | Clear-Content`). With
`-Recurse` or `-Depth`, after a change of folder, or with a wildcard in the folder's name,
the listing is judged as a wildcard instead; with `-Recurse` or `-Depth` on a folder that
can be read, the protected items under each control folder that folder holds are named
as well, at any depth (`gci -Force -Recurse -Filter pre-commit | Remove-Item`). A folder that is not there where the gate
reads (the gate may be asked from another folder than the line runs in) lists the protected
names that begin with it: `$files = gci .codex; $files | Set-Content -Value x` is refused
from any folder. A folder the line moves into through a wildcard
(`cd ve?v/lib/site-pa?kages`) is read as the folder the wildcard names. The folder the line
runs in is read as that folder where a listing names it another way: `(pwd)`,
`(Get-Location)`, `$PWD`, `(Get-Item .)`, `(Resolve-Path .)`,
`[Environment]::CurrentDirectory`. A .NET listing (`[IO.Directory]::GetFiles`,
`GetDirectories`, the `Enumerate` calls, and the same methods on an item) is judged as a
wildcard under each folder written in its brackets. A listing filtered by a Windows short
name (`-Filter CODEX~1`) is taken to find any item.

A listing of another folder is judged as one of the folder the line runs in. The home
folder (`~`, `$HOME`, `$env:USERPROFILE`, `$env:HOME`, or a variable the line sets to one of
them) is read where this system has it, and a folder above (`..`) from the folder the gate
runs in. After a change of folder (`cd ~`, `Set-Location ..`, .NET's working folder set) a
wildcard, and a listing judged as one, is read under each folder the line moves into too:
`cd ~; gci -Force | % { $_.Delete() }` is judged as `Remove-Item ~\*` is. A line that moves
into more than 16 folders and has a wildcard is refused. The folder may be given by a
command that gets it: in brackets (`gci (Resolve-Path ~)`), held in a variable, or piped in
(`gi .. | gci`). A listing of a folder above the one the line runs in holds the folder on
the way down to it, so what is done to that item is judged as done to what each folder on
the way holds: `gci .. -Directory | % { $_.MoveTo('x') }` is refused where the line's own
folder holds `.codex`. With `-Force`, a wildcard given to `Get-Item` gets the names that
begin with a dot too, and so does a listing with `-Recurse`, one folder down.

A folder removed with all it holds is refused whatever the folder, as `Remove-Item -Recurse`
and `rm -r` are, because what is under it is not read: by the aliases `ri`, `rd`, `rmdir`,
`del` and `erase`, with `-Recurse` shortened or not (`ri build -r`), given in a hashtable
written on the line (`$h = @{Recurse = $true}; ri build @h`) or made a default
(`$PSDefaultParameterValues['Remove-Item:Recurse'] = $true`); by `.Delete(x)` on an item,
called or called through the method's own `Invoke`; by `Delete` named for each item with
an argument (`% Delete $true`, `% -ArgumentList $true -MemberName Delete`,
`.ForEach('Delete', $true)`); by `[IO.Directory]::Delete('build', x)`; by a `Delete`
method held to be called later (`$m = (Get-Item build).Delete`); and by
`DeleteFolder` called on any object, as COM's file system object has it. PowerShell turns
the argument into a yes or a no, and a text is a yes even when it reads `'0'`, so the
argument counts as no recursion only when there is none or it is exactly `$false` or `0`.

**Other ways PowerShell writes.** A protected path is refused where the command is one that
writes or removes. Beside the commands, the deny-list takes these for one, and no others:

- a static call on `[IO.File]` or `[IO.Directory]` (with or without `System.`) whose
  method's name begins with `Delete`, `Copy`, `Move`, `Replace`, `Create`, `Write`,
  `Append`, `Encrypt`, `Decrypt`, `Set` or `Open` (but not `OpenRead` or `OpenText`);
  `IO.StreamWriter` and `IO.FileStream` wherever they are named; every method of
  `[IO.Compression.ZipFile]`; the same method names on Visual Basic's
  `FileIO.FileSystem`, and on its older `FileSystem` those and `Kill`, `FileCopy`,
  `Rename`, `MkDir`, `RmDir`, `FileOpen` and `SetAttr`;
- the type in each way a line may write it: with blanks or an assembly in its brackets
  (`[ IO.File ]`, `[System.IO.File, mscorlib]`), with blanks round the `::`, by its last
  name as `using namespace` allows (`[File]`, `[Directory]`, `[FileInfo]`,
  `[DirectoryInfo]`, `[StreamWriter]`, `[FileStream]`, `[ZipFile]`, `[FileSystem]`), made
  from its name (`[type]'IO.File'`, `'IO.File' -as [type]`,
  `[type]::GetType('System.IO.File')`), or held in a variable the line sets to it
  (`$t = [IO.File]; $t::Delete(...)`). A static call on any other variable, or on what
  brackets give, counts when its method's name is one of those above
  (`$t::Delete(...)`), and so does a static call on a file type whose method is not a
  word of the line (`[IO.File]::$m(...)`, `[IO.File]::('Del' + 'ete')(...)`);
- a method called on an item: `.Delete()`, `.CopyTo()`, `.MoveTo()`, `.Create()`,
  `.CreateText()`, `.AppendText()`, `.OpenWrite()`, `.Open()`, `.Encrypt()`, `.Decrypt()`,
  `.SetAccessControl()`, `.CreateSubdirectory()` and `.CreateAsSymbolicLink()`, called on
  the item, on a variable or on `$_`, through the method's own `Invoke`
  (`$f.Delete.Invoke()`), held to be called later (`$m = $f.MoveTo`), or named for each
  item with its parameters in any order (`% Delete`, `ForEach-Object -MemberName Delete`,
  `% -ArgumentList x -MemberName MoveTo`, `.ForEach('Delete')`); a method that is not a
  word of the line, called on anything (`$f.$m()`, `$f.('Del' + 'ete')()`,
  `$f."Delete"()`, `% $m`); a method called on what a listing finds is judged as a write of
  what it lists (`gci -Force -Directory | % { $_.Delete($true) }`);
- a property of an item set: `.Attributes`, `.IsReadOnly`, `.LastWriteTime`,
  `.CreationTime`, `.LastAccessTime` and the same three in `Utc`;
- a method of another object by its name: COM's file system object (`DeleteFolder`,
  `DeleteFile`, `MoveFolder`, `MoveFile`, `CopyFolder`, `CopyFile`, `CreateTextFile`,
  `OpenTextFile`, `CreateFolder`) and shell (`MoveHere`, `CopyHere`, `InvokeVerb`,
  `InvokeVerbEx`), `DownloadFile` and its `Async` forms, `Save`, `SaveAs`, `SaveToFile`,
  and a method reached by reflection (`GetMethod`, `GetMethods`, `InvokeMember`,
  `.PSObject.Methods`). A line that names `Scripting.FileSystemObject` and gives one of
  its nine methods a variable or a call as an argument is refused whatever it names,
  because what it names is not read (`$fso.DeleteFile($p)`);
- `Compress-Archive`, `Expand-Archive`, `Clear-Item` and `Set-Item` (`cli`, `si`; not
  `Set-Item env:` and the other session drives);
- the commands that write a file and are no content writers: every `Export-` and `Save-`
  command, `New-ModuleManifest`, `New-FileCatalog`, `Start-BitsTransfer`,
  `Set-AuthenticodeSignature`, `Unblock-File`, `Remove-ItemProperty`, `Clear-ItemProperty`
  (`epal`, `rp`, `clp`); any command given `-OutFile`, `-OutputAssembly`, `-OutputModule`,
  `-OutputFile`, `-OutputPath`, `-CatalogFilePath`, `-FilePath`, `-Destination`,
  `-DestinationPath` or `-HistorySavePath`; `curl`, `wget`, `iwr`, `irm`,
  `Invoke-WebRequest` and `Invoke-RestMethod` with a one-dash option that holds an `o`, `--output`
  or `--remote-name`; the programs `certutil`, `makecab`, `fsutil`, `esentutl`, `bitsadmin`
  and `extrac32`; and `expand`, `compact` and `cipher` where a command begins;
- a command the line looks up and runs, or looks up by a pattern, a verb or a noun
  (`& (Get-Command Set-Cont*) x`, `$c = gcm -Verb Set -Noun Content; & $c x`): it may be
  any of the writers;
- a hashtable written on the line and given whole to a command (`ri @h`): read as the
  parameters it holds, so `$h = @{LiteralPath = '.git'; Recurse = 1}; ri @h` is judged as
  `ri -LiteralPath '.git' -Recurse` is;
- `New-Item` with `-ItemType Junction`, `SymbolicLink` or `HardLink`, also shortened as
  PowerShell takes them (`-ItemType J`, `-it j`, `-Type S`), on a line that names a
  protected folder, refused as `ln` and `mklink` are, and a junction or symbolic link to the
  folder the line runs in (`-Target .`, `(pwd)`, `$PWD`, or a path that ends in `.` or
  `..` such as `src\..`); the name of a link the line makes
  (by `New-Item`, `mklink` or `ln`, up to four of them) is also read as the folder it is
  to, so `ni -ItemType Junction -Path j -Target home; sc j\.bashrc x` is judged as a write
  of `home\.bashrc`;
- `[Environment]::CurrentDirectory` set (by `=`, by `+=` or by its setter
  `set_CurrentDirectory`), or `[IO.Directory]::SetCurrentDirectory` called on the type
  in any of the ways above:
  read as a change of folder, so `[IO.File]::WriteAllText('hooks.json','x')` after it is
  judged under that folder.

What this costs. A line that writes anywhere and whose texts spell a protected name is
refused though it writes somewhere else, as a line that writes and names a protected path
already was (`grep -rn "hooks" .codex > found.txt`,
`Write-Output ('.codex','hooks.json' -join ', ') > notes.txt`); this reading is made of
every line, in whatever shell it is written. The words of one quoted text are not joined to
each other (`Set-Content notes.txt 'hooks.json lives in .codex'` passes), but on a line that
may run a string as a script the words of a quoted message count as texts
(`powershell -Command "git commit -m 'fix hooks in .git docs'"` is refused;
`git commit -m "touch .git hooks"` passes). A read of a control file beside one of the
other writers is refused though the line writes elsewhere
(`Get-Content .codex\hooks.json | Export-Csv out.csv`), and so is a copy out of a control
folder by an item's own method (`gci -Force | % { $_.CopyTo('build\' + $_.Name) }`). A
removal is refused on any object, whatever it is: `.Delete(x)` with any argument but
`$false` or `0` (`$table.Delete('x')`), a `Delete` member read without a call
(`$row.Delete`), `DeleteFolder`, and one of the nine methods of
`Scripting.FileSystemObject` given a variable on a line that names that object. And a line
past a cap is refused whatever it
does: when its loops make more than 16 copies of it; it has more than 64 readings in all, or
16,384 characters in them, or one reading longer than 4,096 characters; with its types and
hashtables written out it passes 16,384 characters; a list or a loop
holds more than 256 items; it sets more than 64 variables; a value passes 4,096 characters;
a form that is not worked out holds more than 16 texts; its brackets nest deeper than 64; a
script lies more than eight strings deep; its texts spell more than 64 protected names; or
reading it takes more than 100,000 steps.

`tools/pwsh_check.py` ran 13,000 generated lines in Windows PowerShell 5.1 (seed 1 with
`--count 1000`, seeds 2 to 7 with `--count 2000`): PowerShell wrote a protected path on
9,813 of them and the deny-list refused every one (run
`python tools/pwsh_check.py --count 2000 --seed 2` for one of the seven). About one of its
lines in five writes or removes by one of the other ways above. The lines two reviews ran
in Windows PowerShell 5.1 are kept with PowerShell's answer to each in
`tests/fixtures/powershell_review_cases.json`: 473 wrote a protected file and each is
refused; 59 are ordinary work in a git repository and each passes. The forms a later
review found are kept in `tests/fixtures/powershell_forms_cases.json`, judged and never
run: 168 lines that must be refused and 93 that must pass.

What is still not seen. The name has to be on the line: worked out by the forms above, or
spelled by texts written on the line. A protected path can still be written when it is
neither:

- letters that are no text of the line: an index or a range (`'x.codex'[1..6] -join ''`),
  `-split` or `.Split()`, a hashtable's or an object's property, arithmetic inside a
  `[char]` cast, a method not listed above, a `-replace` pattern with a group, an
  alternative (`|`) or anything past single characters, sets, `\d`, `\w`, `\s`, `^`, `$`
  and counts, where what is left on the line does not spell the name;
- a piece that comes from outside the line: a command's output, a file's contents, an
  environment variable or a variable the line never sets;
- a script that is not a string the line runs: text decoded by .NET calls and then run
  (`[Convert]::FromBase64String`), a script file written by one command and run by a later
  one, an encoded command given to anything but `powershell` or `pwsh`;
- a listing made by anything but `Get-ChildItem`, `Get-Item` or the .NET listings above
  (`cmd /c dir`, `forfiles`, `where.exe`, `git ls-files`, `Select-String -List`, the
  `Files` of a COM folder), or read from a file (`Get-Content list.txt | Remove-Item`);
- a control folder that lies under an ordinary folder of the one a listing with
  `-Recurse` names: `gci -Force -Recurse -File | Clear-Content` is refused for what is
  under `.git` in the folder listed, and passes where the only one is `sub\.git`;
- a parameter that is not written on the line as one: a hashtable given whole to a
  command that the line never sets, builds in steps, copies from another variable, casts
  (`[ordered]@{...}`) or nests another hashtable in
  (`$h = @{}; $h.Recurse = $true; ri build @h` passes), and a default set through
  `$PSDefaultParameterValues` other than `-Recurse` (`['Get-ChildItem:Force']`, after
  which a listing shows the hidden folders). A protected name written in such a
  hashtable is still read as a text of the line;
- a folder a listing is given that is not written on the line: one held by a variable the
  line never sets or by an environment variable other than the home folder's, or the home
  folder asked of .NET. Where that folder is the home folder itself (`gci
  $env:APPDATA\..\.. -Force | ri`, `gci ([Environment]::GetFolderPath('UserProfile'))
  -Force | ri`), the credential rule below refuses the line, as every item of a home
  folder;
- what lies under an item that is moved, copied or removed without recursion: of the items
  a listing finds, only the folders on the way to the one the line runs in are read
  (`gci .. -Directory | % { $_.MoveTo('x') }` passes where a folder beside the line's own
  holds `.codex`);
- names other than the policy's protected ones: only those are looked for in the texts.

And a protected path spelled in full is refused only where the deny-list takes the command
for one that writes or removes: the commands, and the set under *Other ways PowerShell
writes*. These are outside it, so each passes with the path written out on the line:

- a method of any other .NET type or COM object that writes a file and has none of the
  names above (`[Xml.XmlWriter]::Create('x')`, a stream another type opens);
- a file's `.Replace()` called on an item held in a variable or piped: `.Replace()` is a
  string's method on most lines, and is read as a file's only on an item got in brackets
  (`(Get-Item a).Replace('b', $null)`) or cast to `[IO.FileInfo]`;
- a command the line reaches without naming it: one held in a variable the line never
  sets (`& $c x`), one picked out of everything `Get-Command` lists
  (`gcm | ? Name -like 'Set-Cont*' | % { & $_ x }`), one asked of
  `$ExecutionContext.InvokeCommand`;
- a program of its own that writes the file or folder it is given and is none of those
  above: an unpacker (`tar -C`, `7z -o`, `unzip -d`), a compiler's or a converter's `-o`,
  `reg export`, `sdelete`, Windows' `replace`;
- numbers that are worked out before they are letters: a sum inside the list of numbers
  (`45+1` for 46), a text split into numbers;
- a control folder reached another way and then written under: a drive mapped onto it
  (`New-PSDrive -Root .codex`, `ndr`, `subst`), a change of folder through
  `$ExecutionContext.SessionState.Path.SetLocation`, a process started in it
  (`Start-Process -WorkingDirectory .codex`);
- a listing piped into a second `Get-ChildItem` and then into a content writer
  (`gci -Force -Directory | gci -File | Clear-Content`);
- a variable set through the `variable:` drive (`Set-Item variable:d .codex`), whose value
  is not read;
- git's own writes: an output option (`git archive -o`, `git diff --output=`,
  `git bundle create`, `git format-patch -o`), a template copied into `.git/hooks` by
  `git init --template` or `init.templateDir`, and `git worktree add` or `git clone` into
  a control folder.

**What this hook cannot see.** Codex routes only some tools through `PreToolUse`. Input
written to a shell that is already running (`write_stdin`), code-mode cells, tool search and
hosted web search never reach it, and a hook Codex does not trust never runs. The
interactive-session check reads the command text, as bash reads it and as PowerShell
reads it (its blocks, groups, assignments and `Invoke-Expression` included), and refuses a line longer than 32,768 characters or nested more than six levels
deep rather than pass it unread; a program it does not know, an option value that looks like
a script, or a shell construct it does not model can still leave a session open. The deny-list reads
text too: a name built at run time, or a tool that unpacks files (`git apply`, `tar`,
`unzip`), can still reach a protected path, and so can a variable the line never sets read as
empty inside a path (`> .codex/${u}hooks.json`), a replacing form on a variable set empty
(`u=; > ${u/#/.codex}/hooks.json`), and a loop inside a loop whose items come from the outer
loop's. A project hook does not cover a Codex the agent
starts in another folder (`codex -C`); `--scope user` does. On Windows the hook
expects PowerShell as Codex's shell; under `cmd` or a bash shell it refuses every call.
**Status:**
offline tests in this repository's CI, including the gate started through PowerShell and a
POSIX shell exactly as Codex starts it, and one live Codex session on 2026-12-06, run on
the code before this release: Codex CLI 0.174.0 on Windows, with the hook installed by `recusal init --host codex --audit` and trusted in
Codex, ran `git status`, refused `rm -rf` on a folder that was still there after, and
`recusal audit verify` found the log intact.

## Write the policy: two postures, one principle

A policy is a function; the gate does the rest:

```python
# my_gate.py
from recusal import Finding
from recusal.claude_code import run_pretooluse_hook


def policy(tool_name, tool_input):
    if tool_name == "Bash" and "rm -rf" in tool_input.get("command", ""):
        return [Finding.fail("destructive_bash", severity="CRITICAL", message="refusing rm -rf")]
    return []  # no opinion → defer to Claude Code's normal permission flow


run_pretooluse_hook(policy)
```

A clean verdict **defers** (Recusal adds refusals; it never strips Claude Code's own prompts).
A non-clean verdict **denies**, with the reasons. See [`examples/claude_code_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/claude_code_gate.py).

**Pick the posture by your channel, not by a ranking.**

**Allowlist mode** (default-deny) is the enforcement posture: name the
affirmatively-safe calls, *refuse everything else*. It fits a narrow, enumerable,
high-stakes channel: nothing runs unless listed, and bare interpreters and shell
metacharacters are refused, which closes the documented command-construction and
bare-interpreter bypass classes by construction (pinned as tests). Within a correctly
registered routed tool channel, an unapproved capability is refused by default rather
than inferred safe; what sits outside that channel is named in
[`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md). One more honest line: the default-safe tools are
*nonmutating*, not authorized for all data - `cat` can read a credential file - so add
path- and subject-level read rules where confidentiality matters. The trade is friction
and maintenance: you enumerate and grow the capability set, and it fails toward refusal
until you do.

```python
from recusal.claude_code import allowlist_policy, run_pretooluse_hook

run_pretooluse_hook(allowlist_policy(writable_root="./workspace"))
```

The **deny-list** is the low-friction door: name the known-bad calls, *defer everything
else*. It drops into a broad, open-ended channel with almost no friction and needs no
inventory of your tools, which is why this repo dogfoods it (a general-purpose dev repo
runs an unbounded set of legitimate commands). Its boundary is inherent, not a defect: a
literal matcher can be obfuscated past, and `python script.py` runs code no string check
ever reads, so a deny-list never earns "cannot be subverted." It also refuses
package-manager mutation of the enforcement package itself (`pip uninstall recusal` and
install-time shadowing, across the `pip` / `python -m pip` / `uv` spellings and their
option, value, and Windows launcher forms), comparing canonical distribution identities
and refusing a merely name-containing source (`./fake-recusal`) toward safety. Removing
the package is refused through every Python package manager it reads (`pipx uninstall
recusal`, `uv tool uninstall recusal`, `poetry remove recusal` and the like), and so is
uninstalling or disabling the `recusal-gate` Claude Code plugin. Exactly
what is and is not covered, form by form: [`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md) and
[`docs/HOWTO.md`](https://github.com/philpaz/recusal/blob/main/docs/HOWTO.md).

**Credential stores (Beta).** The deny-list refuses a call that names one of 17 default
credential stores, whatever program is given the name (`credential_read`): the AWS shared
credentials file and the AWS CLI's caches, Google Cloud's application default credentials,
gcloud's credential store, the Azure CLI's token cache and service principal secrets,
OpenSSH private keys, `.netrc`, `.pgpass`, Git's stored credentials, the GitHub CLI's
`hosts.yml`, the user's `.npmrc`, `.pypirc`, Docker's `config.json`, the kubeconfig,
Terraform's `credentials.tfrc.json`, GnuPG's private keys, the Codex CLI's `auth.json` and
Claude Code's `.credentials.json`. It reads a shell line as bash and as PowerShell
(quotes, wildcards, a variable or an array the line sets, `printf -v`, bash's `$_`, `cd`
and `$PWD` after it, a listing whose output the line hands on, `cd ~/.ssh; cat $(ls)`, a
program's own move into a folder such as `tar -C` or `git -C`, a container's
bind mount, loops, brace groups, `Join-Path`, `-f`, `+`, `[IO.Path]::Combine`, a
PowerShell provider item `${C:\...}`, and a path `python -c` or `node -e` joins) and the
path given to a file tool (`Read`, `NotebookRead`, `Grep` with its `glob` read below its
`path`, an MCP server's `read_file`, `read_text_file` and `read_multiple_files`, and an
MCP tool's `arguments` or `args`). The home folder is read in
each spelling [`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md)
lists (`\\?\`, `\\localhost\c$`, `FileSystem::`, `file:///`, `$env:HOMEDRIVE$env:HOMEPATH`,
`[Environment]::GetFolderPath`, a drive or a link the line makes of it, among others), and
a store's file or folder in its Windows short name (`CREDEN~1`, `AWS~1`); another user's
home folder is a home folder too (`/home/bob`, `~/../bob`). The record names
the store and the path as it was written, never anything in the file.

It is a rule on names, so it refuses more than reads: `ssh-keygen -f ~/.ssh/id_ed25519`,
`scp -i ~/.ssh/id_rsa`, `export KUBECONFIG=~/.kube/config`, `rm ~/.aws/credentials` and
`cat ~/.npmrc` are refused too. What passes: a listing of names or a check that a file is
there or of its metadata (`ls -l <path>`, `ls ~/.ssh`, `test -f`, `stat`,
`Get-ChildItem`, `Test-Path`, `Get-Item`) piped to nothing that reads, or filtered to
names that are no store (`gci ~\.ssh -Filter *.pub`); a file tool that gives names or
metadata only (`Glob`, `LS`, an MCP server's `list_directory` or `get_file_info`); a
private key given to `ssh` (`-i <key>`, `-o IdentityFile=<key>`, also in
`GIT_SSH_COMMAND` or `core.sshCommand`) or to `ssh-add`, whatever else the line does with
ssh; a `chmod` that narrows a store's mode (`600`, `go-rwx`, also `chmod 600 ~/.ssh/*`)
and an `icacls` that only takes rights away; and `kubectl`/`helm --kubeconfig <path> ...`
(or `--kubeconfig=<path>`) as the whole command (without `--raw` or `--flatten`). Only a key
file is used that way: `ssh -i ~/.aws/credentials`, `ssh-add ~/.aws/credentials`, `chmod
644 ~/.aws/credentials` and `chmod 777 ~/.ssh/id_rsa` are refused, and so is every use on
a line that may give a program's name another meaning (an alias, a function, `eval`, a
`PATH=`). Never refused by it: `*.pub`, `~/.ssh/config`, `known_hosts`,
`authorized_keys`, `~/.gitconfig`, `.env.example`, `.env.sample` and `.env.template`.
Project `.env` files (`.env`, `.env.local` and the like) are not on the default list:
`deny_list_policy(env_file_reads=True)` adds them, and `credential_reads=False` turns the
whole rule off.

A home folder holds the stores, so every item of one is refused too, whatever is on disk:
a home folder given to a program that copies, moves, archives, removes or reads what it
holds (`cp -r ~ /tmp/x`, `tar czf x.tgz ~`, `rm -rf ~/*`, `Compress-Archive ~ x.zip`, `gci
~ -Force | Remove-Item`, and `cp -r . x` or `git add .` run from the home folder itself).
It passes where the folder is only listed or entered (`ls ~`, `cd ~`, `gci ~ -Force |
Select-Object Name`), a destination where each item put there is named and none is a store
(`cp report.pdf ~`, `Copy-Item x -Destination ~`, `cp -r /tmp/project ~`), a path built on it (`Join-Path $HOME notes.txt`), or a word in a
prompt or a message (`codex exec "..."`, `git commit -m "..."`). Every other folder that
holds stores is judged the same way: one between a home folder and a store (`~/.config`,
and `~\AppData\Roaming` on Windows) and one above a home folder (`/home`, `C:\Users`, `/`),
so `cp -r ~/.config /tmp/x` and `grep -r token /` are refused, while `cp -r
~/.config/nvim /tmp/x` and `find / -name '*.log'` pass. A tool that reads files or moves
them (`Grep`, `Read`, an MCP server's `read_file` or `move_file`) is refused such a folder
too, and `Grep` with no `path` in a home folder, or with a `glob` that leaves names out
(`!*.pub`) or lists several (`*.pub,id_rsa`) in a store's folder; a path longer than 4,096
characters is read without its `.` and `x/..` parts and refused if still that long; a
search that names no folder (`cd ~ && grep -r x`, `ack x`, `git grep x`) searches the one
it stands in; a tool
that lists names passes. The
items of a store's folder handed to removal or overwriting are refused (`gci .codex |
Remove-Item`). A store cannot be replaced, so a copy, a move or an unpacking into one of
these folders is refused where what lands is not named on the line or is a store: `unzip
x.zip -d ~`, `tar -xzf x.tgz -C ~`, `7z x x.7z -o$HOME`, `cd ~ && git pull ...` (also
run by `sudo`, `nice` or another wrapper), `cd ~; Expand-Archive .ssh.zip`, `gunzip
~/.aws/credentials.gz`, `cp -r /tmp/x/. ~`, `rsync -a /tmp/x/ ~`, `mv /tmp/.aws ~`, `cp -r
/tmp/x/.aw? ~`, `scp -r host:.aws ~`, `cp -r /tmp/x/me /home`. An unpacker or a copier the
gate does not list is judged by the names on its line only, as are the other git commands
that write a work tree (`git merge`, `git stash pop`) run in a home folder and a store's
folder copied into a drive's root (`cp -r /tmp/.aws /`). Into a store's own folder, files copied by name that
are no store pass (`cp id.pub ~/.ssh/`); a tree, a move, or a name that may be a key is
refused. A store's names and metadata pass (`gci ~\.ssh | % Name`, `(Get-Item
~\.aws\credentials).Length`, `if (Test-Path ~\.aws\credentials) { 'yes' }`). In the
Codex gate, a patch that adds, updates, deletes or moves a store's file is refused the
same way. A refusal says what the call does and to which store: `refusing copy of the AWS
shared credentials file: ~/.aws/credentials`.

`tools/secret_check.py` measures it on your own machine: it writes decoy stores into a
throwaway folder, generates reads of them in bash, in Windows PowerShell and through the
file tools, runs each read there and counts the ones that showed a decoy and that the
deny-list passed. On Windows 11 with GNU bash 5.2.37 and Windows PowerShell 5.1,
`python tools/secret_check.py --seed N` for seeds 1 to 5 ran 4,305 of 5,000 generated
cases; 2,661 showed a decoy of a default store, and each of the five commands counts 0
of them passed. It also judges, without running them, 217 reads in forms no shell here
is given (a provider item, a bind mount, a home folder spelled another way, an MCP
wrapper): all 217 refused. It refuses none of the 329 key-use and other ordinary lines it
judges, and 1 of the 1,115 reads of ordinary files it runs, by an older rule
(`destructive_command` on `cp ${HOME}/.git[c]onfig ./copy.txt`), not by this one.
What it does not see, each in detail in
[`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md): a secret a
program prints for you (`gh auth token`, `aws configure export-credentials`); a secret in
an environment variable; a file that is not on the list; a path the line works out only
when it runs; a store a vendor's own login tool writes (`aws configure`, `gh auth
login`); Terraform's and GnuPG's Windows folders under `%APPDATA%`; a folder of home
folders other than `/home`, `/Users` and a drive's `Users`; a drive's root written as a
bare `/c` (read as a cmd.exe switch); and `\Users` written with one backslash and no
drive.

Neither is "better" in the abstract: a deny-list refusing the unknown would grind a broad
channel to a halt, and an allowlist deferring the unknown would defeat the point of a
high-stakes one. Choose by the channel. Both ship, and both are pinned as tests.

> **Don't start from a blank policy.** [`docs/COOKBOOK.md`](https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md) has copy-paste
> recipes (destructive shell, unscoped SQL, secret-file writes, wrong-subject writes, egress
> allowlists, injection quarantine, action budgets) that drop straight into the hook above.

> **Recusal governs *this* repository exactly this way**: a real hook refuses `rm -rf`,
> force-pushes, and secret-file writes to its own maintainers. Verbatim, reproducible,
> CI-locked proof: [`docs/PROVEN.md`](https://github.com/philpaz/recusal/blob/main/docs/PROVEN.md).

### Change the default without code: `.recusal.json` (Beta)

The deny-list gates `recusal init` writes read a settings file, so a person can change what
the default refuses without editing the gate. Two places hold one: `.recusal.json` in your
home folder, for every project, and `.recusal.json` at a project's root.

```json
{
  "version": 1,
  "allow": [
    {"rule": "destructive_command", "remove": ["build", "dist", "node_modules"]}
  ],
  "protect": ["infra/", ".github/workflows/"],
  "refuse": [{"program": "npm", "words": ["publish"]}]
}
```

- **`allow` loosens, and is read only from the home file.** It names `build`, `dist` or
  `node_modules`: a recursive `rm` of that folder, directly under the project root, is no
  longer refused for being destructive (every other check still runs). A separate entry,
  `{"rule": "destructive_command", "git": ["clean -fdx"]}`, does the same for `git clean`
  with any of `-f`, `-d`, `-x` and no path. Recusal then stops refusing; Claude Code's or
  Codex's own permission checks still decide whether the call runs. `recusal init` asks
  once, at a terminal, whether to write the cleanup entry, and only where the gate it
  leaves reads settings files and has a project root (`--allow-cleanup yes|no` answers
  it, a yes confirmed at the terminal; a confirmed `yes` elsewhere still writes it and says
  that gate does not use it); it never writes the `git clean` one.
- **A project's file only tightens.** `protect` names folders a call may not change, and a
  `protect` entry over a cleanup folder wins. It matches the paths a call names, in the
  spellings `SECURITY.md` lists, not every way a program can write into a folder. `refuse`
  names a command the deny-list lets through, refused in either file. A repository someone
  clones can never loosen the gate.
- **A file that cannot be read refuses every call**, naming the file and the place in it,
  never its contents: invalid JSON, a key written twice, a key or rule this release does
  not know, a file over 65,536 bytes or a list over 64 entries, or a `protect` entry that
  would protect no folder (one holding a wildcard or a brace list, or a name with a blank at
  either end).
- **The agent's file and shell edits of it are refused.** A shell line, a file tool or a
  patch that would change either file is refused, like the gate's other control files.
  Granting cleanup is an operator's act: `recusal init` writes the grant only after a yes
  typed at a terminal (stdin and stdout both a terminal; on Windows, a console), however it
  is started. With no terminal it writes nothing and exits 1; for a setup with no one at a
  terminal, a person adds the entry to the home file by hand (the message names it). The
  gate also refuses `recusal init` run by the agent where it could grant (an answer other
  than `no`, or none) in its plain forms: by any path, through `python -m` and the other
  launchers, and under a program that gives it a terminal (`tmux`, `script`, `expect`,
  `Start-Process`); `--allow-cleanup no` sets up a gate without it. A host that gives the
  agent a terminal it can type into (Codex, for a call that asks for one) could answer the
  confirmation in a form the check does not read. Code the agent runs that calls the
  writer itself is beyond a command check: where only an operator may grant, keep the home
  file where the agent's account cannot write it, and run `init` yourself.
- **The record says what applied.** Where a settings file is in force, each recorded
  decision carries the settings' digest and files and, where an entry changed the decision,
  that entry.

Which gates read it: the Claude Code gate and the Codex project gate read both files; the
Codex user gate and the Claude Code plugin, which have no project root of their own, read
the home file only. An allowlist gate reads neither, by design, and neither does a gate
written before 0.22: `recusal doctor` warns where one sits beside a settings file, and
moving that gate aside and running `recusal init` again writes one that reads it. An
application that embeds the policy builds it with `settings_policy(project_root)`; the
files are read once, when the policy is built, so an edit (a revoked permission included)
applies to a policy built after it. The full rules are in the module documentation of
[`recusal/settings.py`](https://github.com/philpaz/recusal/blob/main/recusal/settings.py).

## MCP tools, the same gate

MCP server tools reach Claude Code as ordinary tools (`mcp__<server>__<tool>`), so the
`.*` matcher above already routes every MCP call through the same
`policy(tool_name, tool_input)` seam: no MCP-specific adapter, no extra wiring.
Destructive-operation refusal, repository/record scope, write-path confinement, egress
and action budgets, and the tamper-evident audit record apply to MCP exactly as to
`Bash`; in allowlist mode an MCP tool is **refused unless affirmatively named**.

**The three MCP tool-call boundaries, stated plainly.** A call-time policy adjudicates
the proposed tool name and arguments; MCP has two more boundaries, and Recusal covers
each with its own evidence:

| Boundary | Threat (as the field names it) | Recusal |
|---|---|---|
| Discovery (server `instructions` from `initialize` or, on MCP 2026-07-28, `server/discover`; plus `tools/list`) | model-facing server instructions, tool-description poisoning (benchmarked against real-world MCP servers by MCPTox), unapproved capability, post-approval declaration changes (the rug pull), name collisions | **pin + refuse drift**: `recusal mcp pin` / `recusal mcp verify` / `recusal.mcp.manifest_policy` (below) |
| Invocation (the call) | tool misuse (OWASP ASI02), wrong-subject writes (ASI03), exfiltration via tool invocation (MITRE ATLAS AML.T0086) | the call-time policy above |
| Response (the result) | indirect prompt injection in tool output (OWASP LLM01) | quarantine, [cookbook recipe 6](https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md) |

Transport and authorization threats (confused deputy, token passthrough, session
hijacking) are the MCP specification's own Security Best Practices layer, complementary
to this gate, neither replaces the other.

The discovery boundary gets its own deterministic control. The model chooses tools by
reading their declared descriptions, so a poisoned declaration steers the agent *before
any call exists* for a call-time policy to see. Pin what a human approved, then refuse
represented drift:

```bash
recusal mcp pin --claude-config .mcp.json --approve-server-launch   # review once, pin
recusal mcp verify --claude-config .mcp.json --manifest mcp-manifest.json   # CI / session start: same source, instructions, and declarations, or refuse
```

`verify` fails **closed** (a missing manifest or an unreachable pinned server is a
refusal, never a clean-looking pass), and the pin enforces at call time:
`recusal.mcp.manifest_policy("mcp-manifest.json")` refuses any `mcp__server__tool` call
that was never pinned. No pin, no MCP. Opt-in strict modes: `pin --resolve-executable`
also pins the `{path, sha256}` of the file each stdio command resolves to (a swapped
executable behind an unchanged command template refuses), and `pin --scope LABEL`
stores an operator-declared observation-scope label whose stability is verified across
re-pins (a changed scope is a named WARNING; the label's truth is never verified). The
honest boundary, in one line: verification is
point-in-time over the configuration artifact you supply, not continuous attestation of
Claude's effective MCP environment; the full statement, with every named residual
(transport, OAuth, plugin runtime identity, `list_changed`, roots), is
[`docs/MCP.md`](https://github.com/philpaz/recusal/blob/main/docs/MCP.md).

Runnable: [`examples/mcp_governance.py`](https://github.com/philpaz/recusal/blob/main/examples/mcp_governance.py) and
[`examples/mcp_manifest_rugpull.py`](https://github.com/philpaz/recusal/blob/main/examples/mcp_manifest_rugpull.py) (both offline).
Recipes: [`docs/COOKBOOK.md`](https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md) §12-§14.

## Tamper-evident audit

Pair any verdict with an append-only, hash-chained log: every decision on the record, and
an in-place edit or reordering of any entry with a surviving successor is detectable
(catching tail-truncation, a tail-suffix rewrite, or a forged append by a write-access
attacker needs an external anchor, see `recusal.audit`):

```python
from recusal import AuditLog, verify

audit = AuditLog(path="audit.jsonl")
audit.append(verdict, action={"tool": "Bash", "command": "rm -rf /"})
ok, problems = verify(audit.entries)  # False if an entry with a later entry was edited/reordered
```

In the Claude Code hook it is one argument: `run_pretooluse_hook(policy,
audit=AuditLog("audit.jsonl", resume="tail"))` puts every adjudication - defer, allow,
and deny - on the chain, with the proposed `tool_input` bound by SHA-256 fingerprint,
never embedded, and an unwritable log failing closed to a deny (the record is part of
the control). Declared `policy_id`/`policy_version` values are caller-supplied labels
unless you separately bind them to a protected source artifact; the record provides
the identifiers needed to locate the policy and evidence for replay, it does not by
itself make arbitrary policy execution replayable. `resume="tail"` recovers the chain
head from the final record without
loading or scanning the full log, and file-backed appends are serialized with an
inter-process lock, so hooks for parallel tool calls extend one chain instead of forking
it. Every append also checks the line framing under that lock: a final record that lost
its newline is terminated first, and a file ending in an incomplete record refuses the
append (`AuditFramingError`, a deny in the hook) rather than fuse the new entry onto it.

Any other runtime gets the same record from `decide`: `decide(tool_name, tool_input,
policy, audit=log, surface="my_runtime.tool_gate", tool_use_id=call_id,
safe_errors=True)` writes the same entry through the same recorder, with the same
fail-closed rule. `decide` runs nothing: execute the input it judged, not an object
something else can change in between. `safe_errors=True` keeps the text of an unexpected
exception out of the reason and the record. `surface` is required
whenever `audit=` is passed and names the runtime that adjudicated, so every entry says
where its decision was made; `claude_code.pretooluse` is reserved for the hook. Without
`audit=`, `decide` is the same pure function it has always been.

If an append reports `AuditFramingError` for an incomplete final record, recover with
`recusal audit repair audit.jsonl`. The command accepts only an unterminated, invalid
JSON tail, saves the exact original bytes to a timestamped `.damaged` backup created
exclusively, then truncates at the reported offset and runs strict verification. A
healthy log or complete final record is left untouched. Verification must pass before
the command exits successfully. If verification fails, the backup and truncated file
remain in place; stop and investigate the verifier's findings before resuming.

The external anchor is first-class: `AuditLog(..., sinks=[...])` mirrors every committed
entry to any object with a `write(entry)` method (a WORM bucket, another host, a signer;
`recusal.AuditSink` is the protocol), and a sink failure surfaces as a failed append, so
the hook fails closed to a deny rather than adjudicating off the record. The local log
then holds a second entry with that deny, whose `supersedes_seq` and `supersedes_hash` name the first; the sink
that failed is not asked again, so it may hold the first alone. Each entry
carries its `seq` and `hash`, so a sink holds the head anchor `(seq + 1, hash)` directly.
Each sink is handed a copy of its own, the entry as the file stores it, and `append`
returns another to its caller: a sink that changes or keeps its copy, or a caller that
changes the returned entry, changes nothing any other sink receives and nothing the log
holds.
Opening a log can then refuse instead of trusting: `AuditLog(path, verify_on_open=True)`
raises `AuditIntegrityError` rather than extend a file that fails strict verification,
and `AuditLog(path, expected_head=(count, hash))` also refuses truncation, a tail-suffix
rewrite, or forged appends against that externally held head.

Run `python examples/audit_sink.py` for a [custom sink example](https://github.com/philpaz/recusal/blob/main/examples/audit_sink.py)
that mirrors entries, saves the head, and refuses a truncated log; its local mirror
demonstrates the interface, not protected external storage.

Deterministic, stdlib-only, and designed to support OWASP Agentic logging and EU AI Act
Article 12 record-keeping: in a regulated deployment, this can provide one auditable
decision artifact within the broader system of records, controls, evidence retention,
and deployment governance.

## Why an independent gate

The reflex fix for agent safety is another model asking "does this action look OK?", but a
judge from the same family shares the builder's blind spots and drifts with it: that is a
conflict of interest, not a control. Recusal is an independent, deterministic authority
instead: no model in the decision path, a verdict you can replay and audit, and a refusal
that holds. "Independent" means the verdict is produced outside the model's decision path;
deployment isolation (who owns the config, the file permissions, the runtime) remains the
adopter's responsibility.

The published evidence (models faking passing tests, and benchmarks gamed by intercepting
the evaluator) is laid out
in [`docs/WHY.md`](https://github.com/philpaz/recusal/blob/main/docs/WHY.md), every source verified in
[`docs/REFERENCES.md`](https://github.com/philpaz/recusal/blob/main/docs/REFERENCES.md).

## How it works

One object model, one pipeline. Checks (or your own evidence) produce **Findings**;
`compute_verdict` folds them into a **Verdict**; and the Verdict drives every surface:
the gate refuses, the audit log records, the classifier routes.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/verdict-pipeline.svg">
    <img alt="Evidence in, one verdict out. A proposed tool call goes to checks, which return findings, and compute_verdict folds them into one verdict. A worst finding of WARNING or INFO gives PASS: proceed. A worst finding of ERROR gives RETRY: recoverable, retry once with the failures. A worst finding of CRITICAL gives FAIL: terminal, refused before the call runs. The verdict drives the gate, the audit log and the failure classifier. No model is in the decision path." src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/verdict-pipeline-light.svg" width="880">
  </picture>
</p>

The same verdict is read in four places: `recusal.claude`, `recusal.claude_code` and
`recusal.codex` allow or refuse the tool call, `recusal.audit` writes the hash-chained record,
`recusal.classify` routes the failure (retry, refuse, ask a human), and `recusal.gates`
applies it at each stage of a `G0`-`G8` release decision.

| Module | What it is |
|---|---|
| `recusal.evidence` | the contract, `Finding`, `Verdict`, `Severity`, `Decision`, `compute_verdict`, and the two named empty-evidence intents `evaluate_policy` / `certify_evidence` |
| `recusal.checks` | built-in deterministic checks that turn data into Findings |
| `recusal.authorization` | authorization for one exact action: `ActionRequest`, `AuthorizationContext` (supplied evidence, each item with provenance), `Constraints`, nine named dimension checks, `certify_authorization` (a required dimension with no finding refuses), and the digest-bound `DecisionReceipt`. Reads no clock, keeps no state, signs nothing |
| `recusal.claude` · `recusal.claude_code` | gate a Claude agent's tool calls (Messages API manual loop, Managed Agents, Claude Code hook) |
| `recusal.codex` | gate Codex CLI's tool calls as its `PreToolUse` hook (`run_codex_hook`; `recusal init --host codex` scaffolds the gate) |
| `recusal.deny_list` · `recusal.claude_code.allowlist_policy` | ready-made policies: a reference deny-list (refuse known-bad) and default-deny allowlist |
| `recusal.settings` | the settings file, `.recusal.json` (Beta): `settings_policy(project_root)` is the default deny-list with the settings in force applied |
| `recusal.mcp` · `recusal.mcp_fetch` | MCP tool and server-instruction integrity: pin supported source templates, observed server instructions, and complete tool declarations; refuse represented drift (`diff_observation`); enforce approved runtime tool names at call time (pure kernel); collect a live catalog over stdio (fetcher, the one module that spawns a process). Full boundary statement: [`docs/MCP.md`](https://github.com/philpaz/recusal/blob/main/docs/MCP.md) |
| `recusal.audit` | tamper-evident, hash-chained log of every verdict |
| `recusal.tlog` · `recusal.checkpoint` · `recusal.tlog_deliver` · `recusal.tlog_witness` | the audit log with C2SP checkpoints: its Merkle tree and checkpoints (`Tree`, `checkpoint_text`, `parse_checkpoint`); `check_log`, the check `recusal audit check` runs of a log against a checkpoint you supply; delivery of each checkpoint to a witness, with a record of what it cosigned (`deliver_checkpoint`, `deliver_and_record`, `keep_delivering`); and `TreeWitness`, a reference witness for one process. `TreeWitness.from_key_file(folder, key_file, logs={origin: [verifier keys]})` builds one that cosigns with a key file `recusal key generate` made. Signing, and checking a signature, need `pip install "recusal[witness]"` |
| `recusal.classify` | deterministic failure classifier + router |
| `recusal.gates` | staged `G0`-`G8` release-gate adjudication, `compute_verdict` at each checkpoint |

Zero runtime dependencies, standard library only.

The verdict, directly:

```python
from recusal import compute_verdict
from recusal.checks import row_count, null_rate, referential_integrity

verdict = compute_verdict(
    [
        row_count(users, min_rows=1),  # CRITICAL if empty
        null_rate(users, "email", max_rate=0.10),  # ERROR if too sparse
        referential_integrity(orders, users, fk="user_id", pk="id"),  # CRITICAL on orphans
    ]
)
if verdict.refused:
    raise RuntimeError(verdict.reasons())
```

| Worst finding | Verdict | Meaning |
|---------------|---------|---------|
| `CRITICAL` failure | **`FAIL`** | Terminal. The work is wrong. Do not retry. |
| `ERROR` failure | **`RETRY`** | Recoverable. Retry once, with the failures as context. |
| `WARNING` / `INFO` only | **`PASS`** | Proceed. Warnings recorded, info kept as metrics. |

**An empty findings list is the question most gates get wrong**, so the kernel names both
answers instead of picking one silently. `evaluate_policy(findings)` reads findings as
*objections*: nothing raised means no objection, `PASS`. `certify_evidence(findings)`
reads them as *proof*: nothing presented certifies nothing, so it refuses with a
synthesized `no_evidence` failure. `compute_verdict` is unchanged and identical to
`evaluate_policy`. Pick by what your findings mean ([`docs/EVIDENCE.md`](https://github.com/philpaz/recusal/blob/main/docs/EVIDENCE.md)).

## How Recusal fits into Claude Code

Recusal uses `PreToolUse`, Claude Code's native pre-execution policy seam, and it is
intentionally ONE layer in a broader control stack, not a replacement for the others.
Claude native permissions own broad allow/ask/deny rules (a native deny applies
regardless of any hook decision). Claude sandboxing constrains what an allowed command
can touch after it runs. Managed settings own organization-controlled policy, hook
distribution, and MCP server restrictions (`allowedMcpServers` bounds the servers
users add, and is authoritative only with `allowManagedMcpServersOnly: true`; since
Claude Code 2.1.259 it no longer filters `managed-mcp.json` servers, other than those
using `${VAR}` expansion; `deniedMcpServers` still subtracts from all of them). Claude MCP configuration owns transport, OAuth,
credentials, and endpoint connectivity. Recusal owns deterministic evidence
adjudication: explicit findings become `PASS`/`RETRY`/`FAIL` with no model in the
decision path, a clean verdict defers to Claude's remaining permission flow by default,
and a non-clean verdict denies before execution. The strongest deployment is layered:

```
  managed settings configure the allowed control surface
      tool proposal  ->  Recusal PreToolUse adjudication  ->  Claude native
      permission rules and prompt  ->  Claude sandbox / OS boundary
      ->  approved tool or MCP execution
      (audit records the Recusal decision separately, externally anchored)
```

The diagram shows execution order (`PreToolUse` runs before the permission prompt);
enforcement precedence is deny-wins across the hook and native permission layers - a
native deny applies regardless of any hook decision, and a blocking hook takes
precedence over a native allow.

### Claude Messages API, manual loop

In a manual agent loop, gate each tool call and hand Claude an `is_error` tool_result on a
refusal; it self-corrects:

```python
from recusal.claude import gate_tool_use

allow, refusal = gate_tool_use(tool.id, gather_evidence(tool), tool_name=tool.name)
if not allow:
    results.append(refusal)  # is_error=True → Claude adapts
else:
    results.append(
        {
            "type": "tool_result",
            "tool_use_id": tool.id,
            "content": execute_tool(tool.name, tool.input),
        }
    )
```

Runnable: [`examples/claude_agent_live.py`](https://github.com/philpaz/recusal/blob/main/examples/claude_agent_live.py) (real API) and
[`examples/claude_refusal.py`](https://github.com/philpaz/recusal/blob/main/examples/claude_refusal.py) (offline, no key). For **Managed
Agents** `always_ask`, `recusal.claude.tool_confirmation` is the deterministic decider,
building the `user.tool_confirmation` event Anthropic documents; under the `auto` policy
it decides only the calls the server pauses on (see [`docs/HOWTO.md`](https://github.com/philpaz/recusal/blob/main/docs/HOWTO.md)).

### Any agent loop, no Claude required

The Claude adapters are conveniences; the zero-dep core is framework-neutral.
[`examples/agent_loop.py`](https://github.com/philpaz/recusal/blob/main/examples/agent_loop.py) gates a plain `propose → gate → act`
loop whose only import is `recusal`. The same `compute_verdict` seam fits any runtime that
lets you check a call before the tool runs; [Works with](#works-with) lists what is tested
today and what is coming.

Each framework below has a tested gate. The table gives the package, the exact versions
it is tested with on every pull request, and a runnable offline example of the plain gate
and of the gate with an audit log. What each gate hands the policy, what it refuses before
the policy runs and what its hook cannot see is in
[`docs/FRAMEWORKS.md`](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md), one section per framework.

<!-- framework-gates:start -->
| Framework | Package | Tested with | Offline examples | More |
|---|---|---|---|---|
| LangGraph | [`recusal-langgraph`](https://github.com/philpaz/recusal/tree/main/adapters/langgraph) | `langgraph==1.2.20` `langchain-core==1.7.7` `langgraph-prebuilt==1.1.1` `pydantic==2.14.3` | [`langgraph_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_gate.py), [`langgraph_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#langgraph) |
| LangChain `create_agent` | [`recusal-langchain`](https://github.com/philpaz/recusal/tree/main/adapters/langchain) | `langgraph==1.2.20` `langchain-core==1.7.7` `langchain==1.4.10` | [`langchain_agent_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_gate.py), [`langchain_agent_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#langchain-create_agent) |
| OpenAI Agents SDK, function tools | [`recusal-openai-agents`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents) | `openai-agents==0.24.0` `openai==3.49.0` | [`openai_agents_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_gate.py), [`openai_agents_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#openai-agents-sdk-function-tools) |
| OpenAI Agents SDK, MCP tools | [`recusal-openai-agents-mcp`](https://github.com/philpaz/recusal/tree/main/adapters/openai-agents-mcp) | `openai-agents==0.24.0` `openai==3.49.0` | [`openai_agents_mcp_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_gate.py), [`openai_agents_mcp_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#openai-agents-sdk-mcp-tools) |
| OpenAI API, your own loop | [`recusal-openai`](https://github.com/philpaz/recusal/tree/main/adapters/openai) | `openai==3.49.0` | [`openai_responses_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_gate.py), [`openai_responses_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#openai-api-your-own-loop) |
| Google ADK | [`recusal-google-adk`](https://github.com/philpaz/recusal/tree/main/adapters/google-adk) | `google-adk==2.14.0` `google-genai==2.34.0` | [`google_adk_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_gate.py), [`google_adk_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#google-adk) |
| CrewAI | [`recusal-crewai`](https://github.com/philpaz/recusal/tree/main/adapters/crewai) | `crewai==1.15.44` | [`crewai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_gate.py), [`crewai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#crewai) |
| LlamaIndex | [`recusal-llamaindex`](https://github.com/philpaz/recusal/tree/main/adapters/llamaindex) | `llama-index-core==0.14.25` | [`llamaindex_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_gate.py), [`llamaindex_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#llamaindex) |
| Pydantic AI | [`recusal-pydantic-ai`](https://github.com/philpaz/recusal/tree/main/adapters/pydantic-ai) | `pydantic-ai-slim==2.67.0` | [`pydantic_ai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_gate.py), [`pydantic_ai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_audit.py) | [detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#pydantic-ai) |
<!-- framework-gates:end -->

LangGraph pause, resume and replay are covered in the
[LangGraph detail](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#langgraph): the gate decides at execution time,
under the policy in force when the call runs.

Every adapter above calls `decide(..., safe_errors=True)`. When a policy, the fingerprint
or the audit write raises, the model reads a stable code and the exception's class, for
example `Recusal failed closed (policy error): RECUSAL_POLICY_ERROR (RuntimeError)`, and
the audit record stores the same; the exception's own text, which can carry a connection
string or a credential, reaches neither. The option is off by default on `decide`,
`run_pretooluse_hook`, `gate_tool_use` and `tool_confirmation`, where the reason keeps the
exception text as it always has (the plaintext boundary documented in `recusal.audit`);
pass `safe_errors=True` to select it. The Claude Code plugin and the gate script
`recusal init` writes select it for you. The messages of findings a policy returns are
never rewritten in either mode.

Every adapter above also has an audited companion, `examples/<runtime>_audit.py`, that
puts each decision on a hash-chained `AuditLog` through the same code path as the plain
gate. A judged call is bound to the invocation the tool runs with, a call refused before
judgment is still one entry, and an unwritable log refuses the call. The surface label
and the call id each runtime gives the record are listed in
[`docs/ARCHITECTURE.md`](https://github.com/philpaz/recusal/blob/main/docs/ARCHITECTURE.md#how-a-gate-puts-its-decision-on-the-record).

**What the gate guards, and what it doesn't.** It judges each call the model proposes, the
tool name and its arguments, before that tool runs. A policy covers only the tools it names:
`examples/sql_scope_policy.py` inspects `run_sql` and `query`, so a SQL tool under another
name passes through until the policy names it. And the gate sees the proposed call, not what
a tool does internally once it runs, so a tool that builds a command or query at runtime
needs checks of its own.

## Robustness, across the OWASP Agentic failure modes

`python examples/gallery.py` runs the gate against the common autonomous-agent failure modes:

```
  scenario                OWASP                 verdict outcome
  wrong-subject write     ASI03 Identity Abuse  FAIL    REFUSE
  destructive file delete ASI02 Tool Misuse     FAIL    REFUSE
  unscoped SQL mutation   ASI05 Code Execution  FAIL    REFUSE
  data exfiltration       ASI01 Goal Hijack     FAIL    REFUSE
  coverage floor          quality gate          RETRY   BLOCK (retry)
  runaway action volume   ASI08 Cascading       RETRY   BLOCK (retry)
  compliant write         -                     PASS    ALLOW
```

The tiers are the policy: destructive things REFUSE terminally; recoverable ones BLOCK
with a retry; a clean call passes. (Same policies power the demo and the test suite.)

## Gate your CI

CI is, by construction, not the session that did the work, which makes it the natural
place for a recusal verdict. The same kernel runs as a command line with blocking exit
codes (`PASS` 0, `RETRY` 1, `FAIL` 2; any operational error exits 2, failing **closed**):

```bash
recusal verdict findings.json --json   # adjudicate any tool's findings; nonzero blocks the job
recusal audit verify audit.jsonl --print-head                 # save the verified COUNT:HASH anchor
recusal audit verify audit.jsonl --expect-head "42:<hash>"   # a missing log is NOT an intact log
recusal doctor                         # "the gate silently isn't installed" fails CI, not prod
```

Every command and flag of the command line is in [`docs/CLI.md`](https://github.com/philpaz/recusal/blob/main/docs/CLI.md).

Or as a GitHub Action ([`action.yml`](https://github.com/philpaz/recusal/blob/main/action.yml), dogfooded by this repo's own CI,
including the negative case: a tampered audit log must make the gate refuse):

```yaml
- uses: actions/setup-python@v6
  with:
    python-version: "3.12"
- uses: philpaz/recusal@v0.23.0   # or pin an immutable commit SHA for stronger provenance
  with:
    findings: reports/findings.json   # RETRY exits 1, FAIL exits 2 → the merge is blocked
    audit-log: reports/audit.jsonl
    doctor-dir: "."
```

Every input is optional. `findings`, `audit-log` and `doctor-dir` each run a check, and
the action exits with the highest code any of them returns.

| Input | What it does | Default |
|---|---|---|
| `findings` | A findings JSON file to adjudicate (an array, or an object with a `findings` array). PASS exits 0, RETRY 1, FAIL 2. | none |
| `lenient` | With `findings`: `"true"` accepts findings that omit `status` or `passed` instead of failing closed. | `"false"` |
| `audit-log` | A hash-chained JSONL audit log to verify: 0 intact, 1 broken, 2 missing or unreadable. | none |
| `expect-head` | With `audit-log`: the head you recorded elsewhere, as `COUNT:HASH`, so truncation, a rewritten tail and a forged append are caught. | none |
| `doctor-dir` | A project directory whose scaffolded Claude Code gate is health-checked: 0 healthy, 1 degraded, 2 not installed or a critical finding (such as a settings file the gate cannot read, with which it refuses every call). | none |
| `version` | Installs this recusal release from PyPI instead of the source bundled with the action ref. | none |
| `use-installed` | `"true"` keeps a recusal that is already importable instead of the action ref's bundled source. | `"false"` |

The action ref selects the implementation: the action force-installs the recusal bundled
with the selected ref, replacing whatever happens to be on the runner, so pinning the
action pins the code (proven in CI on a clean runner and against a deliberately
conflicting preinstall). The two escape hatches are explicit inputs that name the
provenance trade: `version:` installs a named PyPI release, and `use-installed: "true"`
keeps a deliberately preinstalled checkout.

Given nothing to adjudicate, the action exits 2 rather than pass vacuously: an evidence
set that proves nothing certifies nothing.

## Classify and route a failure

A refusal or failure is only useful if you know what to do next. The classifier says
*what kind* of failure it is and where it routes, deterministically, with no model:

```python
from recusal import classify_failure

c = classify_failure("Traceback ... TypeError: 'NoneType' object")
c.failure_class  # "code_bug"
c.route  # "fix-code"
```

Default taxonomy (extend or replace it): `transient → retry` · `policy_violation → refuse` ·
`prompt_injection → quarantine` · `code_bug → fix-code` · `data_shape → fix-data` ·
`data_missing → fetch-data` · `spec_ambiguity → ask-human`. Unmatched failures fall back to
`ask-human`; it never guesses. `classify_verdict(verdict)` routes a non-PASS verdict.

## Built to be checked

A gate is only worth trusting if you can check it. This is what the project does to hold
itself to the rule it asks of agents, each with where to verify it:

<!-- built-to-be-checked:start -->
| | What | Verify it |
|---|---|---|
| **Tests** | More than 4,600, run on every pull request on Python 3.9 to 3.15, on Linux, macOS and Windows | [`ci.yml`](https://github.com/philpaz/recusal/blob/main/.github/workflows/ci.yml) |
| **Runtime dependencies** | None. The kernel is standard library only | [`pyproject.toml`](https://github.com/philpaz/recusal/blob/main/pyproject.toml) |
| **Framework gates** | Nine packages, each tested against a pinned framework version on every pull request and against the newest release weekly | [`compat.yml`](https://github.com/philpaz/recusal/blob/main/.github/workflows/compat.yml) |
| **Every gate, one contract** | One conformance suite holds all of them to the same invariants | [`test_adapter_conformance.py`](https://github.com/philpaz/recusal/blob/main/tests/test_adapter_conformance.py) |
| **Releases** | Built by a reusable workflow with provenance, signed with Sigstore, published by trusted publishing, and verified from the artifacts with negative controls | [`docs/VERIFY.md`](https://github.com/philpaz/recusal/blob/main/docs/VERIFY.md) |
| **Its own repository** | Governed by its own hook, which refuses destructive tool calls in live sessions | [`docs/PROVEN.md`](https://github.com/philpaz/recusal/blob/main/docs/PROVEN.md) |
| **Documents** | Tables, diagrams and links in this README are held to the code by tests, so they fail when they stop being true | [`tests/`](https://github.com/philpaz/recusal/blob/main/tests) |
| **Limits** | What the gate does not defend against is written down, not left to be found | [`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md) |
<!-- built-to-be-checked:end -->

## Documentation

Everything is indexed in [`docs/`](https://github.com/philpaz/recusal/blob/main/docs/README.md). By what you are trying to do:

<!-- documentation:start -->
| To | Read | What it is |
|---|---|---|
| **Decide whether you need it** | [`docs/FAQ.md`](https://github.com/philpaz/recusal/blob/main/docs/FAQ.md) | The questions people ask before adopting: do I need this, does it replace Claude Code's permission modes, is it ready. |
|  | [`docs/WHY.md`](https://github.com/philpaz/recusal/blob/main/docs/WHY.md) | The long-form case, for the people who own the decision to run agents that take real actions. |
| **Use it** | [`docs/HOWTO.md`](https://github.com/philpaz/recusal/blob/main/docs/HOWTO.md) | The integration paths: Claude Code hook, Codex CLI hook, Messages API loop, Managed Agents, direct adjudication, audit. |
|  | [`docs/FRAMEWORKS.md`](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md) | Each framework gate in detail: where it attaches, what it refuses, what it cannot see. |
|  | [`adapters/README.md`](https://github.com/philpaz/recusal/blob/main/adapters/README.md) | The nine adapter packages, which build on another, and how each is released. |
|  | [`docs/COOKBOOK.md`](https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md) | Copy-paste policies for the actions people actually gate. |
|  | [`docs/EXAMPLE.md`](https://github.com/philpaz/recusal/blob/main/docs/EXAMPLE.md) | One complete configuration for a real use case, end to end. |
|  | [`docs/EXAMPLE-SUPPORT.md`](https://github.com/philpaz/recusal/blob/main/docs/EXAMPLE-SUPPORT.md) | A customer-support agent that checks record updates and email destinations before simulated tools run. |
|  | [`docs/MCP.md`](https://github.com/philpaz/recusal/blob/main/docs/MCP.md) | MCP governance in full: pinning, verification, the call-time gate, every named residual. |
|  | [`docs/CLI.md`](https://github.com/philpaz/recusal/blob/main/docs/CLI.md) | Every command and flag of the command line, kept complete by a test that reads the parser. |
|  | [`docs/EXTENDING.md`](https://github.com/philpaz/recusal/blob/main/docs/EXTENDING.md) | Write your own checks, bundle policies, gate an agent loop of your own. |
| **Understand the design** | [`CONSTITUTION.md`](https://github.com/philpaz/recusal/blob/main/CONSTITUTION.md) | The four rules, and why each one helps. |
|  | [`docs/EVIDENCE.md`](https://github.com/philpaz/recusal/blob/main/docs/EVIDENCE.md) | The contract: `Finding`, `Verdict`, `Severity`, `Decision`, `compute_verdict`. |
|  | [`docs/ARCHITECTURE.md`](https://github.com/philpaz/recusal/blob/main/docs/ARCHITECTURE.md) | Dependency direction, the kernel and its adapters, the compatibility perimeter. |
|  | [`docs/ENTERPRISE.md`](https://github.com/philpaz/recusal/blob/main/docs/ENTERPRISE.md) | A reference architecture for an isolated enterprise deployment. A position; nothing in it is built. |
| **Check it yourself** | [`docs/PROVEN.md`](https://github.com/philpaz/recusal/blob/main/docs/PROVEN.md) | Recusal governing its own repository: a real hook refusing real destructive calls, verbatim. |
|  | [`docs/VERIFY.md`](https://github.com/philpaz/recusal/blob/main/docs/VERIFY.md) | Verify a release's provenance, signatures and PyPI bytes, with the negative controls. |
|  | [`docs/REVIEW.md`](https://github.com/philpaz/recusal/blob/main/docs/REVIEW.md) | What an in-depth review of a package consisted of, and the command that reproduces each number it states. |
|  | [`docs/REVIEW-LOG.md`](https://github.com/philpaz/recusal/blob/main/docs/REVIEW-LOG.md) | The review of each package, round by round: what was found, what is fixed, what is open, and where to help. |
|  | [`docs/AUDIT-CORRECTION.md`](https://github.com/philpaz/recusal/blob/main/docs/AUDIT-CORRECTION.md) | A refused call the audit log showed as allowed: what happened, what changed, and what can still happen. |
|  | [`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md) | The threat model, what the gate does not defend against, and how to report a vulnerability. |
|  | [`docs/REFERENCES.md`](https://github.com/philpaz/recusal/blob/main/docs/REFERENCES.md) | Primary sources for every empirical claim, with what each does and does not support. |
| **Depend on it** | [`STABILITY.md`](https://github.com/philpaz/recusal/blob/main/STABILITY.md) | What is frozen, what each version number promises, and what 1.0 has to earn. |
|  | [`CHANGELOG.md`](https://github.com/philpaz/recusal/blob/main/CHANGELOG.md) | Every release, and what is on `main` but not yet released. |
| **Contribute** | [`CONTRIBUTING.md`](https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md) | The checks a change has to pass, and what each adapter has. |
<!-- documentation:end -->

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

The suite is the argument: per-surface edge cases, adversarial red-team tests against
the dogfooded hook, drift locks that fail when a document and the code it describes
disagree, and Hypothesis property tests over the frozen kernel (verdict monotonicity
and order-independence, the documented decision fold, fail-closed string coercion,
strict-mode refusal of outcome-less evidence, fingerprint stability). Hypothesis is a
dev extra, derandomized in CI; runtime dependencies stay at zero.

## Contributing

Contributions are welcome. Recusal is deliberately small, and the bar is keeping it that
way (no model in the verdict path, no runtime dependencies, don't grow the kernel). Read
[`CONTRIBUTING.md`](https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md) and the [`CODE_OF_CONDUCT.md`](https://github.com/philpaz/recusal/blob/main/CODE_OF_CONDUCT.md)
first. Security reports go through [`SECURITY.md`](https://github.com/philpaz/recusal/blob/main/SECURITY.md), privately.

### Contributors

Thank you to the people who have made Recusal better:

- [@DYNOSuprovo](https://github.com/DYNOSuprovo) (Suprovo Mallick): the
  `recusal.checks.date_range` check in [#17](https://github.com/philpaz/recusal/pull/17),
  the project's first outside contribution. Reviewing it also exposed a
  cross-Python bug in Recusal's own expiry check, fixed in 0.10.2.
- [@fatihcvs](https://github.com/fatihcvs): seven tested cookbook examples (a custom
  audit sink, egress allowlist, action budget, workspace confinement, SQL scope,
  destructive shell and approved-tool allowlist), a hardened prompt-injection screen,
  and follow-up fixes, in [#23](https://github.com/philpaz/recusal/pull/23),
  [#24](https://github.com/philpaz/recusal/pull/24),
  [#25](https://github.com/philpaz/recusal/pull/25),
  [#33](https://github.com/philpaz/recusal/pull/33),
  [#34](https://github.com/philpaz/recusal/pull/34),
  [#38](https://github.com/philpaz/recusal/pull/38),
  [#39](https://github.com/philpaz/recusal/pull/39),
  [#48](https://github.com/philpaz/recusal/pull/48),
  [#49](https://github.com/philpaz/recusal/pull/49),
  [#50](https://github.com/philpaz/recusal/pull/50) and
  [#51](https://github.com/philpaz/recusal/pull/51).
- [@RugvedBane](https://github.com/RugvedBane) (Rugved Bane): threshold validation in
  `row_count`, `null_rate` and `in_range`, so a `NaN` threshold can no longer turn a
  check off, in [#63](https://github.com/philpaz/recusal/pull/63).
- [@soyeladice-svg](https://github.com/soyeladice-svg) (Alejandro Florez): the LangGraph
  tool-call gate, and tested cookbook recipes for policy composition, quality evidence
  and subject binding, in [#62](https://github.com/philpaz/recusal/pull/62),
  [#69](https://github.com/philpaz/recusal/pull/69),
  [#70](https://github.com/philpaz/recusal/pull/70) and
  [#71](https://github.com/philpaz/recusal/pull/71).
- [@biggdawg320](https://github.com/biggdawg320) (Jim Hall): a fix for concurrent first
  appends to an audit log on Windows, in
  [#68](https://github.com/philpaz/recusal/pull/68).
- [@Sinkleberg](https://github.com/Sinkleberg): the async LangGraph gate, in
  [#74](https://github.com/philpaz/recusal/pull/74).
- [@jum-apzn](https://github.com/jum-apzn): the test that runs every code block in the
  cookbook, in [#90](https://github.com/philpaz/recusal/pull/90).
- [@jay23606](https://github.com/jay23606) (Jay): the SQL check in the agent loop
  example, which a `WHERE` hidden in a comment no longer fools, in
  [#89](https://github.com/philpaz/recusal/pull/89).
- [@dannyward630](https://github.com/dannyward630) (Danny Ward): the test that checks
  every `recusal` import in the documentation's Python examples against the real module,
  and the `EXTENDING.md` example it caught, in
  [#140](https://github.com/philpaz/recusal/pull/140).
- [@jdotc1](https://github.com/jdotc1) (Jeff): standalone smoke tests for the audit and
  classifier demos, and the examples index with the test that keeps it complete, in
  [#149](https://github.com/philpaz/recusal/pull/149) and
  [#150](https://github.com/philpaz/recusal/pull/150); and the property tests for how an
  audit log's last record ends, the tenant-scoped HTTP policy and the audit-log recovery
  recipe, in [#330](https://github.com/philpaz/recusal/pull/330),
  [#331](https://github.com/philpaz/recusal/pull/331) and
  [#332](https://github.com/philpaz/recusal/pull/332).
- [@Varma0604](https://github.com/Varma0604) (Mouli Varma Sagi): the `.editorconfig` and the
  test that keeps its line length equal to Ruff's, in
  [#178](https://github.com/philpaz/recusal/pull/178); and the gate for LlamaIndex tools that
  `recusal-llamaindex` is built on, in
  [#311](https://github.com/philpaz/recusal/pull/311).
- [@ZYZ666-RGB](https://github.com/ZYZ666-RGB) (yuzhou): Hypothesis property tests for
  the MCP name helpers, in [#183](https://github.com/philpaz/recusal/pull/183).
- [@hananbahi527](https://github.com/hananbahi527): complete type annotations and strict
  mypy checks for three adapters, `recusal-pydantic-ai`, `recusal-google-adk` and
  `recusal-crewai`, in [#270](https://github.com/philpaz/recusal/pull/270),
  [#301](https://github.com/philpaz/recusal/pull/301) and
  [#303](https://github.com/philpaz/recusal/pull/303); and the check that the
  wheel of every adapter installs, runs and type-checks on its minimum Python as well as
  on 3.12, in [#310](https://github.com/philpaz/recusal/pull/310) and
  [#320](https://github.com/philpaz/recusal/pull/320); the `recusal audit repair` command
  and `recusal audit verify --print-head`, in
  [#365](https://github.com/philpaz/recusal/pull/365) and
  [#372](https://github.com/philpaz/recusal/pull/372); and the verified refusal report
  and cookbook recipe 25, in [#422](https://github.com/philpaz/recusal/pull/422).
- [@noqt](https://github.com/noqt): the weekly lane that smoke-tests each installed adapter
  wheel against the newest framework release, in
  [#268](https://github.com/philpaz/recusal/pull/268).
- [@BuildWithPranav](https://github.com/BuildWithPranav) (Pranav): probes that name the
  two private framework helpers `recusal-langgraph` relies on, each with a negative
  control, so a LangGraph or LangChain release that changes one fails on a test that
  says which, in [#285](https://github.com/philpaz/recusal/pull/285).
- [@diversfn](https://github.com/diversfn): the customer-support agent worked example,
  and cookbook recipe 26, which sends a refund or payment above a whole-cent limit, or
  with an amount it cannot read, to a person, in
  [#397](https://github.com/philpaz/recusal/pull/397) and
  [#415](https://github.com/philpaz/recusal/pull/415).

Want to join them? Issues labeled `good first issue` are a friendly place to start;
see the [open issues](https://github.com/philpaz/recusal/issues).

## Contact

**Questions: recusalio@gmail.com**

Built by [Philip Paz](https://www.linkedin.com/in/philippaz/). Messages are open,
especially from teams running agents in regulated environments, and doubly so if you
wired the gate in and found where it leaks
([tell me here](https://github.com/philpaz/recusal/discussions/1)).

## License

Apache-2.0 © [Philip Paz](https://www.linkedin.com/in/philippaz/)
