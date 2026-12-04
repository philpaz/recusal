<p align="center">
  <a href="https://recusal.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip.png">
      <img alt="recusal, deterministic governance for AI agents" src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip-light.png" width="880">
    </picture>
  </a>
</p>

# recusal-llamaindex

[![Website](https://img.shields.io/badge/website-recusal.io-2453c4)](https://recusal.io)
[![PyPI](https://img.shields.io/pypi/v/recusal-llamaindex)](https://pypi.org/project/recusal-llamaindex/)
[![CI](https://github.com/philpaz/recusal/actions/workflows/ci.yml/badge.svg)](https://github.com/philpaz/recusal/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/philpaz/recusal/badge)](https://scorecard.dev/viewer/?uri=github.com/philpaz/recusal)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![license](https://img.shields.io/badge/license-Apache--2.0-green)

The [Recusal](https://github.com/philpaz/recusal) gate for
[LlamaIndex](https://github.com/run-llama/llama_index) function tools: your policy judges each
call of a tool you wrap before the function runs, and a refused call never runs.

**New to Recusal?** It checks each tool call an AI agent proposes against your policy and
refuses the unsafe or unapproved ones before the tool runs. No model makes that decision.
A policy is a plain Python function: it is given the tool's name and its arguments and
returns a list of findings. An empty list lets the call run; a failing finding refuses it
and gives the reason.
[Writing a policy](https://github.com/philpaz/recusal#write-the-policy-two-postures-one-principle)
covers the two postures, allowlist and deny-list.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/gate-position.svg">
    <img alt="Before the tool runs. An agent proposes a tool call. Recusal, your policy with no model in it, decides. With no objection the tool runs. On a failing finding, or when the policy itself raises, the call is refused: the tool never runs and the reason goes back to the model. Every decision can be written to a hash-chained audit log, if you pass one." src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/gate-position-light.svg" width="880">
  </picture>
</p>

Install it from PyPI:

```bash
pip install recusal-llamaindex
```

| | |
|---|---|
| **Judged** | Calls to the function tools you wrap. A default counts: `charge(amount: int = 100)` called with no amount is judged at 100. |
| **Not judged** | A tool you did not wrap. Give the agent the wrapped ones. |
| **Tested with** | `llama-index-core==0.14.25`, 2026-12-03 |

```python
from llama_index.core.agent.workflow import FunctionAgent
from llama_index.core.tools import FunctionTool
from recusal import Finding
from recusal_llamaindex import gated_tool


def policy(tool_name, tool_input):
    if tool_input.get("sql", "").upper().startswith("DELETE"):
        return [Finding.fail("no_deletes", severity="CRITICAL", message="DELETE is not allowed")]
    return []


def run_sql(sql: str) -> str:
    """Run one SQL statement."""
    ...


tool = gated_tool(FunctionTool.from_defaults(fn=run_sql), policy)
agent = FunctionAgent(tools=[tool], llm=llm)
```

Requires Python 3.11+. It is tested on every pull request against exactly
`llama-index-core==0.14.25`, and weekly against the newest release. The package ships inline types
(`py.typed`). A runnable example that needs no model or key is
[`examples/llamaindex_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_gate.py).

The gate this package is built on is the work of
[@Varma0604](https://github.com/Varma0604) (Mouli Varma Sagi), in
[#311](https://github.com/philpaz/recusal/pull/311).

**Which tools it can judge.** Each parameter needs a plain type: `str`, `int`, `float`, `bool`,
`Optional` of one, `list[T]` or `dict[str, T]`. A tool that uses `Annotated`, `Literal` or
`Field(...)`, or leaves a parameter without a type, is refused when it is called, with the reason.

## What is gated

Only the tools you wrap, when they are called through `call` or `acall`. `FunctionAgent` and
`ReActAgent` call a tool that way. `is_gated(tools)` is true when every tool of a list is
wrapped; it cannot see a tool added later.

**Not gated:**

- a tool you did not wrap, and a tool the model provider runs on its own servers;
- `CodeActAgent`, which runs the code the model writes with the functions your executor has;
- `real_fn`, which returns the function because LlamaIndex reads its signature there. Calling it
  is not gated.

A gated tool does not hand out its function otherwise: `fn`, `async_fn`, `to_langchain_tool` and
`to_langchain_structured_tool` raise a `TypeError`, and so does building an `OnDemandLoaderTool`
from it. `LoadAndSearchToolSpec` is not supported: a refused load runs nothing, and LlamaIndex
still tells the model that content was loaded.

## What the policy judges

The values the function is called with: defaults and `partial_params` filled in, and each value
converted to the type the function declares. A value that does not validate is refused, naming
the parameter only: `null` for `top_k: int = 5`, for example. A value in the call replaces the same name in `partial_params`, as in
LlamaIndex. The host's workflow `Context` is never shown to the policy, and the same parameter
given as plain data, which a model could have written, is refused.

Whether a tool can be judged is the Recusal kernel's one reading of it, which the other adapters
use too. Each judged parameter is annotated `str`, `int`, `float`, `bool`, `Optional` of one,
`list[T]` or `dict[str, T]`. Any other tool is refused when it is called, with the reason:
`Annotated`, `Literal`, a `Field(...)` default, a parameter with no annotation,
`functools.partial`, and an annotation that does not resolve at run time among them.

What a decorator's own code does after the policy is the tool's code, which no gate reads:
`pydantic.validate_call` with a `config` that strips or lowercases text changes the value after
judgment, and a wrapper that calls the function without `functools.wraps` can pass it other values.
`validate_call` also rejects the `None` of a parameter declared `str = None`.

## With an audit log

```python
from recusal import AuditLog
from recusal_llamaindex import audited_tool

log = AuditLog("audit.jsonl")
tool = audited_tool(FunctionTool.from_defaults(fn=run_sql), policy, log)
```

Each call of the tool, allowed or refused, is on a hash-chained log with a fingerprint of its
arguments, never the arguments. The reason of a refusal can show a few names of arguments the
tool does not take. If the log cannot be written, the call is refused. An entry has
no call ID, because LlamaIndex does not pass one to the tool. A tool that waits for an event
(`ctx.wait_for_event`) is run again by LlamaIndex, so it is judged, and recorded, each time. A call to a tool you did not wrap,
or to one the agent does not have, is not on the log.

**Beyond the gate.** This gate judges the tool calls the framework routes through it;
the paths around it inside the framework are listed above. Like every Recusal gate, it
does not stop an agent that can reach a resource another way: a credential with wider
rights, a shell or network path outside the agent, or a file it can write that
configures the gate. Use it as one layer of several: least-privilege credentials for the
agent, a sandbox or container, limits on its network egress, and an audit anchor the
writer cannot reach ([the limits in
full](https://github.com/philpaz/recusal/blob/main/SECURITY.md#things-worth-knowing)).

## Status

**In-depth review under way.** Its first release is 0.1.0, and the review continues. Recusal is a Beta (`0.x`) open-source project in active
development: it is not a finished or certified security product, and it is provided under
Apache-2.0 without warranty.
[What the reviews are, and where every adapter stands](https://github.com/philpaz/recusal#project-status).

**Help make it better.** Read the code, test this adapter against your own stack and tell
us what you find. Reviews, bug reports and pull requests are all welcome:
[how to contribute](https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md), [open issues](https://github.com/philpaz/recusal/issues).
Please report a security gap [privately](https://github.com/philpaz/recusal/security/advisories/new), not in a public
issue.

## More

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/adapter-map.svg">
    <img alt="One kernel, nine adapters. Each adapter package depends on recusal: recusal-crewai, recusal-google-adk, recusal-langchain, recusal-langgraph, recusal-llamaindex, recusal-openai, recusal-openai-agents, recusal-openai-agents-mcp and recusal-pydantic-ai. recusal-langchain also depends on recusal-langgraph, and recusal-openai-agents-mcp on recusal-openai-agents. The kernel depends on nothing." src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/adapter-map-light.svg" width="880">
  </picture>
</p>

An arrow means "depends on". No arrow leaves the kernel, so a framework's breaking
change is answered by a release of that framework's adapter, not by a release of the
kernel.

- [Framework notes for LlamaIndex](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#llamaindex):
  the detail behind this page.
- [All nine adapter packages](https://github.com/philpaz/recusal/tree/main/adapters) and
  [the kernel](https://github.com/philpaz/recusal), which has zero runtime dependencies.
- [Verifying a release](https://github.com/philpaz/recusal/blob/main/docs/VERIFY.md#adapter-packages):
  each release is built in CI, signed with Sigstore and published to PyPI by trusted
  publishing.
- [Changelog](https://github.com/philpaz/recusal/blob/main/CHANGELOG.md),
  [issues](https://github.com/philpaz/recusal/issues),
  [security policy](https://github.com/philpaz/recusal/blob/main/SECURITY.md) and
  [support](https://github.com/philpaz/recusal/blob/main/SUPPORT.md).
- Questions: recusalio@gmail.com

Licensed under Apache-2.0.
