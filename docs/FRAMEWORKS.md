# Framework gates in detail

The README lists the agent frameworks Recusal gates and links here. This page is the
detail for each one: where the gate attaches, what it hands the policy, what it refuses
before the policy runs, what its hook cannot see, and which versions it is tested with.

Each framework's gate is an installable package under [`adapters/`](../adapters/README.md),
and each has a runnable offline example under [`examples/`](../examples/README.md).

**On this page**

- [LangGraph](#langgraph)
- [LangChain `create_agent`](#langchain-create_agent)
- [OpenAI Agents SDK, function tools](#openai-agents-sdk-function-tools)
- [OpenAI Agents SDK, MCP tools](#openai-agents-sdk-mcp-tools)
- [OpenAI API, your own loop](#openai-api-your-own-loop)
- [Google ADK](#google-adk)
- [CrewAI](#crewai)
- [LlamaIndex](#llamaindex)
- [Pydantic AI](#pydantic-ai)

**True of every gate here** (stated once in the README):

- A policy that raises refuses the call.
- Every gate can put its decisions on a hash-chained audit log through the same code path.
- A gate judges the call the model proposes, not what a tool does once it runs.

## LangGraph

- Package: [`recusal-langgraph`](../adapters/langgraph/README.md).
- Attaches at: `wrap_tool_call` on LangGraph's `ToolNode`.
- Requires: **Python 3.10+**. Tested with exactly `langgraph==1.2.20` and
  `langchain-core==1.7.7`. LangGraph remains an example-only dependency; the Recusal
  package and its Python 3.9+ support are unchanged.
- Runs: offline and deterministic (no model or API key).
- Examples: [`examples/langgraph_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_gate.py)
  and, with an audit log, [`examples/langgraph_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_audit.py).

For a concrete LangGraph integration, [`examples/langgraph_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_gate.py)
puts existing `@tool` functions unchanged into LangGraph's `ToolNode` and attaches
`recusal_gate(policy)` with `wrap_tool_call`, so `recusal.claude_code.decide` runs
immediately before each individual tool call.

### What the policy judges

The policy judges the invocation the tool executes. Execution gets a per-call copy of the
tool whose parse step, after ToolNode has injected the host's state, store and runtime:

1. validates the input once;
2. holds every callable the route reaches to the schema (what it refuses is listed below);
3. completes any schema parameter the framework's parse dropped (an `exclude=True` field,
   a root serializer) from the default that would run;
4. projects every model-controlled argument field by field, through a projection that
   runs no serializer of its own;
5. decides;
6. passes those same completed objects to the function.

**Host arguments are not judged.** An argument counts as the host's only when ToolNode
put it in the tool's input for this call, which it does for state, store and runtime only.
These are judged, whoever wrote them:

- a value under any other injected name;
- a value the model sent that arrives unchanged, whatever the tool's annotations say;
- a value the tool's own parse step fills under an injected name: the tool call id (the
  model writes it) for an `InjectedToolCallId` parameter, and the schema default for an
  injected argument no host supplied.

### Putting the gate on a ToolNode

A ToolNode's sync route consults only its sync hook slot, so the gate goes on both slots.

- `gated_tool_node(tools, policy)`, or `ToolNode(tools, **recusal_gates(policy))`, refuses
  the same way on `invoke`, `stream`, `ainvoke` and `astream`.
- `is_gated(node)` checks a node.
- The async hook cannot be built on its own unless the caller states
  `host_refuses_sync_runs=True`.

### Refused before the policy runs

**A value the schema does not hold.** Python would fill it after judgment, and the policy
would never see the value that runs. Refused:

- a parameter that the function, or a `functools.wraps` decorator around it, declares and
  the schema omits, and that neither the host nor the framework fills;
- a parameter a forwarding decorator names that the function it wraps names too;
- an innermost function that takes `*args` or `**kwargs` without naming every schema
  field, or that takes nothing else besides parameters that never count as its own.

Parameters that never count as the function's own are: one LangChain or ToolNode fills,
one the tool marks injected, one named `run_manager`, `callbacks`, `config` or `runtime`
whatever its annotation, and one whose annotation, resolved with `typing.get_type_hints`
and opened through the forms the package README lists, is or is built from
`RunnableConfig`, `ToolRuntime`, an injected-argument marker or a callback manager or run
manager type.

Such an innermost function hands arguments on to code the gate cannot read. Examples:

- a decorator built without `functools.wraps` that names no parameter of its own
  (`def wrapper(*args, **kwargs)`), under a JSON schema dict or the schema inferred from
  it. One that names a parameter and then calls the function is not read, like any
  function that calls another;
- an `_arun(*args, **kwargs)` that hands the call to `_run`;
- a function that takes only `**kwargs`.

Two exceptions:

- Such a forwarder runs under an explicit Pydantic schema that declares no field and does
  not allow extras, through which the model can send nothing.
- The function `langchain-mcp-adapters` defines for its tools, recognised by its code
  object, hands the judged arguments to the MCP server as they stand. Those tools are
  judged and run on the async routes unless they were built with tool interceptors. A
  default the server applies to an argument the model left out is not seen.

**Also refused before the policy runs:**

- a suppressed parameter with no default;
- a value the projection does not support;
- a tool whose class or instance overrides the standard `invoke`/`run` lifecycle;
- a call whose name is not the name of the tool that would run;
- a call with an empty id.

The package README lists every refusal and what to do about it.

### Refused after the fact

An answer that does not fit what the judging copy's parse step last did for the call is
withheld and refused. A tool may have run by then.

- one that comes back without that step having run;
- one that is not the gate's refusal after that step refused;
- one under another tool's name after it allowed.

### Not seen

- With a kernel that does not detect it, a decorator that applies another decorator
  inside itself is not read.
- A value supplied on resume and consumed inside the tool (see below).

### Pause, resume and replay

The gate decides at execution time, under the policy in force at that moment, so a
decision made before a pause never becomes permission that outlives it.

- A review node that calls `interrupt()` before the `ToolNode` is judged once, on resume,
  as the call will run: a reviewer's edit to a `DELETE` is refused, and a policy revoked
  or a grant expired during the pause refuses the resumed call.
- A tool that calls `interrupt()` itself is judged before the pause and judged again on
  resume, one execution.
- A replay or fork from a checkpoint is a new execution and is judged again.

One pattern is outside any pre-tool gate: a value supplied on resume and consumed inside
the tool, which the gate never sees. Route reviewer edits through a review node before the
`ToolNode` instead.

All of it is pinned, with zero executions on every refusal and the limitation asserted on
purpose, in [`tests/test_langgraph_interrupt.py`](https://github.com/philpaz/recusal/blob/main/tests/test_langgraph_interrupt.py).

### Audit log

To put every one of those calls on the record,
[`examples/langgraph_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langgraph_audit.py)
swaps in `recusal_audited_gate(policy, log)` (or both hooks with
`recusal_audited_gates(policy, log)`).

- The same decision is written as a hash-chained `AuditLog` entry labeled
  `langgraph.toolnode`, with LangGraph's tool call id and a fingerprint of the arguments.
- It is written before the call runs or is refused.
- An unwritable log refuses the call.

## LangChain `create_agent`

- Package: [`recusal-langchain`](../adapters/langchain/README.md).
- Attaches at: `wrap_tool_call` through `create_agent`'s `middleware=`.
- Requires: Python 3.10+ with `langgraph==1.2.20`, `langchain-core==1.7.7` and
  `langchain==1.4.10` (example-only pins).
- Runs: offline.
- Examples: [`examples/langchain_agent_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_gate.py)
  and, with an audit log, [`examples/langchain_agent_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_audit.py).

For LangChain's `create_agent` middleware, [`examples/langchain_agent_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_gate.py)
reuses the **same** `recusal_gate(policy)` through `wrap_tool_call` without a second
policy implementation.

One middleware object serves `agent.invoke` and `agent.ainvoke`.
`agate_middleware(policy)` is the same middleware under the name earlier releases used
for `ainvoke`.

### List the gate last

List the gate **last** in `middleware=`, so it judges the call exactly as it will run. The
first middleware is the outermost, and one listed after the gate acts between the gate and
the tool. Listed last, the gate judges whatever the others produced.

What a middleware listed after the gate can do:

- **Rewrite the arguments.** An argument rewriter, or a human-in-the-loop edit that
  changes only the arguments, still reaches the gate's judging copy, so the rewritten call
  is judged as rewritten.
- **Swap the tool.** A human-in-the-loop edit that redirects the call to another tool does
  not reach it: `HumanInTheLoopMiddleware` swaps the tool object and the other tool runs
  unjudged. So does any middleware that swaps the tool or answers in its place
  (`LLMToolEmulator`). The gate sees that its judging step never ran, withholds the answer
  and returns a refusal that says so, but a swapped-in tool has run by then.
- **Answer a refused call.** A middleware that answers a call the gate refused by running
  another tool is withheld the same way, because the answer is not the gate's refusal.
- **Answer under another name.** An answer under another tool's name after an allowed call
  is withheld too. An answer under the judged tool's name is passed on.

### Tools the provider runs

A tool given to `create_agent` as a dict is run by the model provider and reaches no
tool-call middleware, so the gate refuses a model call that offers one: the model is not
called.

### Audit log

To put every one of those calls on the record,
[`examples/langchain_agent_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/langchain_agent_audit.py)
swaps in `audited_gate_middleware(policy, log)`: the LangGraph audited gate as middleware,
for both routes.

- Each decision is written as a hash-chained `AuditLog` entry labeled
  `langchain.create_agent` with the tool call id.
- A middleware listed after it that answers in the tool's place leaves that call unjudged.
  The entry written for it is the refusal saying so, which is the same reason to list the
  gate last.
- A withheld answer to a call the gate had already refused is a second entry for that
  call.

## OpenAI Agents SDK, function tools

- Package: [`recusal-openai-agents`](../adapters/openai-agents/README.md). It requires
  `recusal>=0.18.2`.
- Attaches at: a tool input guardrail on each function tool.
- Requires: Python 3.10+ with `openai-agents==0.24.0` and `openai==3.49.0` (example-only
  pins).
- Runs: offline (the SDK's own `ScriptedModel`, no API key).
- Examples: [`examples/openai_agents_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_gate.py)
  and, with an audit log, [`examples/openai_agents_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_audit.py).

For the OpenAI Agents SDK, [`examples/openai_agents_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_gate.py)
attaches a tool input guardrail to each function tool through `gate_tools`, bound to that
tool, which the SDK runs immediately before the tool executes. A standalone
`recusal_guardrail(policy)` is bound to nothing and refuses every call.

A refusal becomes the call's output, so the model reads Recusal's reason and the tool
never runs. `Runner.run`, `Runner.run_streamed` and calls a person approved through
`needs_approval` are all judged when the tool is about to run.

### What the policy judges

The guardrail judges the invocation the SDK prepares from the model's arguments:

- validated against the tool's parameter model, with defaults filled and types coerced
  (`{"amount": "50"}` reaches an `int` parameter as `50`);
- each value under the name of the parameter that receives it (which parameter is the
  context the SDK fills is read from the SDK's own schema for the tool);
- pinned, so the SDK executes exactly what was judged.

For a sub-agent behind `agent.as_tool(...)`, the parent's policy judges the input the
sub-agent is given:

- for the default `as_tool`, the arguments as proposed;
- for `as_tool(parameters=Model)`, the arguments as the SDK's own adapter for the model
  validates them and writes them back out (types converted, defaults filled, other keys
  dropped). Arguments the model does not accept are refused before the policy runs.

### Tool names must be unique

The SDK resolves a shared name last-wins, and tools that share a name across
`tool_namespace` groups reach the policy under the same name. So `gate_tools`,
`gated_agent` and `is_gated` refuse an agent whose tools share one.

### Refused before the policy runs

The same way with or without an audit log:

- a non-finite number (`NaN`, `Infinity`);
- arguments that hold a value more than 64 levels deep.

### Refused when the tool is gated

A tool no call to which could be judged is refused when it is gated, by `gate_tools` and
`gated_agent`, with a `TypeError` naming the tool:

- a parameter model the SDK will not prepare: one that runs a custom validator or holds an
  application type such as an Enum, a model, a dataclass, a date, a `Sequence` or an
  `Iterable`, a default that is not JSON data, or a default factory other than `list` or
  `dict`;
- a mapping whose key type is neither `str` nor a `Literal` of strings;
- a variadic parameter;
- a `functools.wraps` wrapper at any level of a stack that takes other parameters than
  the function (one of its own, some of the function's, or the function's in another
  order), which would run with a value no policy judged;
- a `functools.singledispatch` function or a `singledispatchmethod`, with or without an
  implementation registered (as the tool itself, as a method, as a callable object's
  `__call__`, or under a forwarding wrapper);
- a `functools.partialmethod` (read from its class, or over a callable without
  `__get__`) and a `weakref.proxy`;
- a decorator whose signature cannot be read (a class-based decorator that is also a
  descriptor, such as `cachetools.cached`);
- a function under more wrappers than the walk reads (more than 31);
- an agent tool whose `parameters` type is not a data-only Pydantic model (a dataclass,
  or a model with a validator, a serializer, a computed field, `exclude_if` or a field
  that is not data-only; the refusal names the field and its type).

Keep parameters data-only and validate inside the tool body.

### Decorated tools are the kernel's call

Since 0.2.6, whether the wrappers on the way to a tool's function can be judged is the
kernel's answer. That is why the package requires `recusal>=0.18.2` (0.2.6 required
0.18.0; 0.18.2 also refuses a wrapper that restates the parameters of a function taking
the run context first).

- The gate asks `recusal.invocation.judged_parameters` the way the SDK calls a tool: by
  position, with one leading argument where the SDK passes its run context.
- It passes on the kernel's reason for a refusal (`refusal_reason`).
- The package page states the decorators that reading newly refuses as eleven families.

The gate's own walk, for its three questions, reads the function, its `__wrapped__`
chain, a bound method's function and a callable object's `__call__`. A wrapper that calls
a function it holds in a closure is not walked by the gate, and the kernel refuses the
held wrappers its rules name.

### Gating a finished agent

`gated_agent(agent, policy)` returns a gated copy with its own `tools`, `handoffs` and
`mcp_servers` lists. It refuses, rather than skips, anything the guardrail cannot see:

- hosted tools and the SDK's other non-function tools (shell, computer, apply patch and
  the rest);
- `mcp_servers`;
- handoffs;
- an agent with a `prompt` (a stored prompt can configure tools of its own);
- an agent whose `model_settings` carry a `tools`, `prompt`, `plugins`,
  `web_search_options` or `mcp_servers` key in `extra_body` or `extra_args` (in
  `extra_body` a `tools` key replaces the agent's own tool list in the request and the
  others are sent beside it);
- an `agent.as_tool(...)` whose sub-agent is not itself gated;
- `Agent` subclasses such as `SandboxAgent`.

### Audit log

To put every one of those calls on the record,
[`examples/openai_agents_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_audit.py)
swaps in `audited_agent(agent, policy, log)` (or `audited_tools(tools, policy, log)`).

- The same decision is written as a hash-chained `AuditLog` entry labeled
  `openai_agents.tool_input_guardrail`, with the SDK's tool call id and a fingerprint of
  the prepared invocation.
- It is written before the call runs or is refused, and an unwritable log refuses the
  call.
- A call waiting for approval is recorded when it is about to run, so a call a person
  rejected is not on the log; it did not run.
- Under the SDK's
  `RunConfig(tool_execution=ToolExecutionConfig(pre_approval_tool_input_guardrails=True))`
  the guardrail runs before the approval as well: a call then has an entry before a
  person decides, a rejected call keeps that entry, and an approved call has two.

## OpenAI Agents SDK, MCP tools

- Package: [`recusal-openai-agents-mcp`](../adapters/openai-agents-mcp/README.md).
- Attaches at: a local server's own `call_tool` and `list_tools`
  (`gate_mcp_server(server, policy)`), and a hosted MCP tool's approval callback
  (`gate_hosted_mcp(tool, policy)`). `gated_agent(agent, policy)` gates function tools,
  servers and hosted tools together.
- Requires: the same pins, CI jobs and offline fixtures as the function-tool gate, plus
  an in-process MCP server.
- Examples: [`examples/openai_agents_mcp_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_gate.py)
  and, with an audit log, [`examples/openai_agents_mcp_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_audit.py).

For the SDK's MCP tools, [`examples/openai_agents_mcp_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_gate.py)
covers the two paths that example names as out of its sight: a local MCP server and
hosted MCP.

### Local servers: where the gate attaches

A local MCP server (`mcp_servers=`) has its tools listed and renamed for the model at run
time: prefixed, sanitized, hashed on collision or shortened. A gate keyed on the public
name would judge a presentation of the capability.

`gate_mcp_server(server, policy)` instead wraps the server's own `call_tool`, in place:
the one point where the SDK hands over the server's tool name and the arguments that are
sent to it, after any approval.

A refusal is returned as an MCP error result carrying the reason, so the model reads it
and the server is never called.

### Why the gate reads the server's schema

A server fills a parameter the call leaves out from its default, converts a value of
another type, and where its schema offers several object forms picks one by a rule of its
own. Its listed `inputSchema` is the only statement of what it accepts, and states none of
those rules.

So the gate also wraps `list_tools`, in place, to keep each tool's schema from the most
recent listing (the whole listing, before any `tool_filter`, where the server object keeps
it as the SDK's own servers do).

### Checking and completing the arguments

Before the policy runs:

- **The arguments must be valid against the whole schema as they stand.** They are
  validated with `jsonschema` in the draft the schema declares, through `anyOf`, `$ref`,
  `additionalProperties`, `prefixItems` and the rest.
- **The check is stricter where a server would still convert.** A string is not a boolean
  or a number, and `5.0` is not an integer. A server's `pattern` is never evaluated and is
  not checked.
- **Every listed default is written in.** Every default the schema lists for a property
  the arguments leave out, at any depth, is written into them: the property's own, or,
  when its schema lists none itself, the one its `$ref`, a member of its `allOf` or an
  alternative of its `anyOf` or `oneOf` lists (what zod publishes for
  `z.boolean().default(true).nullable()`).

### Two things a schema cannot say, refused by rule

1. **More than one object form.** An object where the schema offers more than one object
   form (two or more alternatives of an `anyOf` or `oneOf` that admit an object, which a
   `Union` of two models and a zod union publish) is refused whatever it holds, because
   Pydantic and zod each pick the form by a rule that is not JSON Schema's. The exception:
   every form fixes one same-named property to a `const` of its own and the object carries
   the value of exactly one. A list where the schema offers more than one list form is
   refused.
2. **Text a server reads as another type.** A string is refused where the schema also
   admits the type a server reads its text as:
   - the text of a number or a word for a boolean where the schema names that type beside
     string (`"1700000000"` for `Union[int, date]` runs as the integer), at any depth;
   - for an argument, JSON text for null, a list or an object where the schema admits
     another type than string, because the MCP Python SDK's server decodes such text and
     runs with the value (`"null"` for an `Optional[str]` runs as `None`).

### Other refusals

Arguments the gate cannot check or complete are refused with a reason that names the
place and what the schema requires there, and carries no argument text:

- a `$ref` that does not resolve inside the schema;
- a draft other than draft-07, 2019-09 and 2020-12;
- a default under a keyword the walk does not write through or the gate does not know;
- a left-out property whose alternatives list different defaults, or whose default has a
  member its own schema does not allow;
- a tool the server no longer lists.

### Limits on the work

- **Steps.** The work is bounded by counting it: each keyword applied to a value, and each
  value walked or read for a comparison, is a step. A recursive schema is checked once for
  each value. A call that costs more steps than the gate allows for the size of its
  arguments, or more than a ceiling of 200,000 steps for one call that the application can
  raise (`step_ceiling=`), is refused.
- **Size.** A call whose arguments are more than 1,000,000 characters as JSON text is
  refused before anything else reads them. This second ceiling can also be raised
  (`size_ceiling=`). The steps do not bound the size of a call.
- **Large integers.** A call that holds an integer of more than 4,300 digits is refused,
  on every Python.

### What the policy judges and what the server is sent

The policy judges a copy of the completed arguments and the server is sent the completed
arguments, so a policy's write to what it judged changes its copy, not the call.

The one exception is a listed default that cannot be sent. It is judged as listed and not
sent:

- one that is not valid against its own property schema (`q: str = None` publishes one),
  which the server would reject;
- text a call would be refused for sending (`mode: Optional[str] = "null"`, which the
  server would decode).

That holds where the listing is what the server runs with, as on the MCP Python SDK. A
zod server derives some of these defaults another way (`z.number().default(Infinity)`
lists `null` and runs `Infinity`), and the README lists the cases.

### Not seen

- a parameter left out that has no listed default, which is the server's to fill;
- a server whose code does more than its schema says;
- for hosted MCP, the server's schema, which is not read at all.

### Policies written for Claude Code's names

A policy keyed by tool name names the server's own tools. A policy written for Claude
Code's names, `recusal.mcp.manifest_policy` or a composition carrying one, judges
`mcp__<server>__<tool>`.

- Hand it to either gate through `claude_named(server.name, policy)`, which presents each
  call under that name and keeps the manifest digest on the audit record.
- Unbound, the gate refuses the pairing at setup, because a membership check that never
  sees an MCP name would raise no objection.
- A composition carrying a bound policy is bound to the same server, in either order of
  wrapping.
- Policies bound to different servers, or a bound policy beside an unbound manifest
  policy, cannot be composed.

### Hosted MCP

Hosted MCP runs on OpenAI's servers, and the one local point is the approval callback.

- `gate_hosted_mcp(tool, policy)` returns a copy that requires approval for every call
  and answers a refusal as a rejection with Recusal's reason.
- A call OpenAI does not ask approval for is never seen, which is why a hosted tool with
  any other `require_approval` is reported ungated.

### Audit log

To put every one of those calls on the record,
[`examples/openai_agents_mcp_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_agents_mcp_audit.py)
swaps in `audited_agent(agent, policy, log)`: one hash-chained `AuditLog` for the agent's
three seams, each under its own label.

- **Local server:** labeled `openai_agents.mcp.call_tool`. It names the server as
  `control.mcp_server` and carries no call id, because the SDK hands `call_tool` none.
- **Hosted approval:** labeled `openai_agents.hosted_mcp.approval`, under the approval
  request's id.
- **Function tool:** the function-tool example's entry.

An unwritable log refuses the call or rejects the approval. A server is a shared
connection and carries one recording, as it carries one policy.

## OpenAI API, your own loop

- Package: [`recusal-openai`](../adapters/openai/README.md). It requires
  `recusal>=0.18.0`.
- Attaches at: the loop your application already owns, one call per model response.
- Requires: Python 3.10+, tested with exactly `openai==3.49.0`.
- Runs: offline (`model_validate` builds real SDK objects, no key).
- Examples: [`examples/openai_responses_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_gate.py)
  and, with an audit log, [`examples/openai_responses_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_audit.py).

No framework at all, the OpenAI API called directly: [`examples/openai_responses_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_gate.py)
gates the loop your application already owns.

- **Responses API.** `gate_function_calls(response, tools, policy)` judges every
  `function_call` item in a Responses API result and returns one `function_call_output`
  per call under its own `call_id`.
- **Chat Completions.** `gate_tool_calls(completion, tools, policy)` does the same for the
  `tool_calls` of one Chat Completions choice, returning `role: "tool"` messages. A
  completion with several choices (`n > 1`) carries alternative messages, so it is refused
  until the application passes `choice=` for the one it selected.

The gate always fails closed: it does not take `fail_closed`. It keeps no state between
turns and has no helper for streaming: it takes a complete response.

### What the policy judges

Each call is bound to the tool's signature with its defaults applied before judgment
(argument binding, no type coercion on this path). A default the model omitted is judged
at the value the function would use, and the bound invocation is what runs.

### Refused, never run

The tool:

- a tool with variadic, positional-only or unannotated parameters;
- a default outside the JSON domain;
- an unknown tool.

The call:

- a call that does not bind (the refusal names the parameters the tool declares and
  counts the arguments it does not take, never quoting a key or a value the model sent);
- arguments that are not a string, invalid JSON (`NaN` and `Infinity` included), a number
  that is not finite (`1e999`), arguments nested more than 64 levels deep, and non-object
  arguments;
- a call that is not finished: a `function_call` item or a response whose `status` is not
  `completed`, or a Chat Completions choice whose `finish_reason` is not `stop`,
  `tool_calls` or `function_call`;
- a `function_call` item that carries a `namespace`;
- a call without an id, because the SDK's answer types do not require one.

The policy:

- a raising policy.

A refusal names a tool the application has by its name. Any other name is quoted only if
it is 1 to 64 printable characters with no backtick, and is otherwise described by its
length, in the answer and on the audit log.

### Raises instead of answering

- an output item or tool call of a type the adapter does not handle (the error names it);
- a Chat Completions message with the legacy `function_call` field;
- a keyword argument the gate does not take: a mistyped one, `fail_closed`,
  `tool_use_id`, `surface`, `actor` or `control` with a value when `audit` is not passed
  at all, and `audit` with a log and no `surface`;
- a call id of more than 256 characters, before anything runs. A call id goes back in the
  answer and onto the audit entry exactly as sent;
- a `surface` or `control` that `recusal.decide` would refuse (an empty or reserved
  surface, a control that is not a dict), which raises `ValueError` naming the keyword
  before any call is looked at.

`audit=None` passed explicitly is the plain gate, with which `surface`, `actor` and
`control` are accepted and not used. So a loop whose log is optional is one call
(`audit=maybe_log, surface=...`). The two audited functions need a log and raise for
`None`.

### Decorated tools are the kernel's call

Whether a call to a tool can be judged is the kernel's answer, all of it since 0.2.4,
which is why the package requires `recusal>=0.18.0`.

- The gate asks `recusal.invocation.judged_parameters` the way it calls a tool itself
  (every judged value by keyword, nothing by position).
- It completes the call from the parameters and defaults that gives, and passes on the
  kernel's reason for a refusal (`refusal_reason`), before the policy runs.
- It holds no rule and no reason of its own for a decorated tool. The package page states
  the decorators the kernel's rules refuse as five families.

Not seen:

- a wrapper that restates the function's parameters exactly and does not pass one on in
  its body, or passes them on in other places, which no signature shows;
- a held wrapper the kernel does not find;
- a held wrapper that names nothing as `__wrapped__`, or that its decorator keeps
  anywhere else than its closure or a module global its code names, and that names the
  method's parameters and drops the object, which runs each value one place off;
- a `functools.partial` that a pass-through holds and does not name, whose bound values
  run unjudged;
- a method decorator that drops its object where the place the object leaves has a
  default, which then runs at that default.

A method decorator that forgets to pass its object on is gated, and the call raises
`TypeError`.

### Synchronous tools only

The gate calls tools synchronously.

- An `async def` tool and a generator function are refused before the policy runs. They
  are read through a `functools.partial`, a `staticmethod`, a bound method and
  `functools.lru_cache`, but not through a wrapper the application wrote.
- A tool that returns a generator or another iterator is answered as having run with no
  result available, never as not run.
- A `functools.lru_cache` tool handed a list or an object, which the cache cannot hash,
  is refused before the policy runs.
- A function call marked `async`, or whose `caller` is a program, is judged and run like
  any other.

### Tool errors

A tool that raises reaches the application by default. With `answer_tool_errors=True` it
is answered with its exception's class name under its own id, while the rest of the turn
is judged and run.

### Hosted tools

Hosted tools (web search, file search, code interpreter, image generation, remote MCP)
run on the provider's side, so the gate never judges them.

- The provider's record of one (`web_search_call`, `mcp_call`, ...) raises by default.
  When finished, it passes unjudged and unrecorded with `allow_hosted_records=True`.
- A remote MCP `mcp_approval_request` always raises: this gate does not answer it.

### Audit log

To put every one of those calls on the record,
[`examples/openai_responses_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/openai_responses_audit.py)
swaps in `audited_function_calls(response, tools, policy, log)` and
`audited_tool_calls(completion, tools, policy, log)`.

- The same decision is written as a hash-chained `AuditLog` entry labeled
  `openai.responses.function_call` or `openai.chat_completions.tool_call`, with the API's
  call id and a fingerprint of the bound invocation, defaults included.
- It is written before the call runs or is refused, and an unwritable log refuses the
  call.
- A call refused before judgment is one entry too.
- A turn refused as a whole (an unhandled item type, a legacy `function_call`, a missing
  or duplicate id, a keyword the gate does not take) raises before anything is judged, so
  it runs nothing and writes no entry.

## Google ADK

- Package: [`recusal-google-adk`](../adapters/google-adk/README.md).
- Attaches at: the ADK's own `before_tool_callback`, on an agent or as a runner plugin.
- Requires: Python 3.11+, tested with exactly `google-adk==2.14.0` and
  `google-genai==2.34.0`.
- Runs: offline (a scripted model, no key).
- Examples: [`examples/google_adk_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_gate.py)
  and, with an audit log, [`examples/google_adk_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_audit.py).

For Google's Agent Development Kit, [`examples/google_adk_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_gate.py)
uses the ADK's own `before_tool_callback`: `recusal_before_tool(policy)` judges each tool
call immediately before the `LlmAgent` runs it and answers a refusal as the tool's
response, so the model reads the reason and the tool never runs.

### What the policy judges

The callback prepares the invocation the tool will execute:

1. omitted parameters are completed from the function's defaults into the arguments;
2. the tool's own preparation (coercion, when the ADK's argument validation is on) runs
   once on them;
3. the converted values are written back and a copy is judged.

So the policy sees exactly what the function receives.

### Supported tools

Only a `FunctionTool` keeping the stock preparation methods is supported, with parameters
annotated `str`, `int`, `float`, `bool`, optionals and lists or string-keyed dicts of
those.

- A model-typed, `Annotated`, `Enum`, variadic or unannotated parameter is refused.
- A validation failure is refused without the SDK's message.

### On an agent: `gated_agent`

`gated_agent(agent, policy)` returns a gated copy.

- The gate is the last callback (a callback listed after it could change the arguments it
  judged).
- `sub_agents` and the agent behind every `AgentTool` are gated the same way.
- It refuses an agent with a `code_executor` or an `LlmAgent` subclass, which can run
  things the callback never sees.

### On the runner: `RecusalPlugin`

`RecusalPlugin(policy)` is the same gate as a runner plugin, covering every agent the
runner drives, with an explicit ordering contract. Plugin callbacks run before any agent's
callbacks, so the plugin judges a call only when nothing it cannot see runs after it.

It refuses the call, naming the fix, when:

- the executing agent carries a `before_tool_callback` that is not a Recusal gate (use
  `gated_agent` for that agent);
- a plugin listed after it overrides `before_tool_callback` (list `RecusalPlugin` last).

### Audit log

To put every one of those calls on the record,
[`examples/google_adk_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/google_adk_audit.py)
swaps in `audited_agent(agent, policy, log)` (or `audited_plugin(policy, log)` for the
runner).

- The same decision is written as a hash-chained `AuditLog` entry labeled
  `google_adk.before_tool_callback`, with the ADK's function call id and a fingerprint of
  the prepared invocation.
- It is written before the call runs or is refused, and an unwritable log refuses the
  call.
- A call another callback answered before the gate ran is not on the log; the tool did
  not run.

## CrewAI

- Package: [`recusal-crewai`](../adapters/crewai/README.md).
- Attaches at: CrewAI's own `before_tool_call` and `after_tool_call` hooks.
- Requires: Python 3.11+, tested with exactly `crewai==1.15.44`.
- Runs: offline (a scripted `BaseLLM`, no key).
- Examples: [`examples/crewai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_gate.py)
  and, with an audit log, [`examples/crewai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_audit.py).

For CrewAI, [`examples/crewai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_gate.py)
uses CrewAI's own tool-call hooks. `install_recusal_hooks(policy)` registers:

- a `before_tool_call` hook that judges each call and blocks a refusal;
- an `after_tool_call` hook that replaces CrewAI's fixed "blocked by hook" line with the
  reason the before hook blocked on, so the model reads why. The reason is kept per
  invocation and never judged again; where the reason was not kept for a call, CrewAI's
  fixed line stays.

### Installing the hooks

- The registry is process-global: one install covers every agent, task and crew in the
  process.
- The function it returns uninstalls both hooks.
- Install it after your other hooks, because a hook that runs after the gate can change
  the argument dict the gate judged. The tests show the bypass and the fix.

### What the policy judges

The policy judges the invocation the tool receives, not the proposal. The hook:

1. completes omitted fields from the schema's defaults;
2. runs the tool's own `args_schema` validation once;
3. writes the validated values back into the dict CrewAI executes;
4. judges a copy.

So `charge(amount: int = 100)` proposed with `{}` is judged as `{"amount": 100}`.

An omitted field whose default is `None` (`limit: int = None`, which would fail validation
written in) is left for the schema to supply, as CrewAI's own validation supplies it, and
judged as `None`.

CrewAI validates the dict the gate writes once more before the tool runs, so the gate
judges arguments only when they are plain JSON and validating them again gives them back
exactly.

### Tying the call to what runs

CrewAI does not always execute the dict a hook is handed, nor always the tool:

- on the text route an empty call is invoked with a new empty dict;
- a hook may replace the dict or point the context at another tool (CrewAI runs the tool
  it selected itself);
- when two tools normalise to one name ("Run SQL" and `run_sql`), one tool can be handed
  to the hook while another runs.

So the gate reads, in the CrewAI function that ran the hooks and is about to run the
call, the tools the call is chosen from, the function about to run and the dict it will
run with. It judges only a call it can tie to them, and makes an empty call's dict the one
CrewAI runs. The policy is given the normalised name.

Refused before judgment:

- a call to a name two tools share;
- a call whose function, dict or selected name is not the handed tool's;
- a call to a name CrewAI made up for a renamed tool;
- a call whose hooks CrewAI ran from a function it does not know.

### Supported tools and schemas

It supports a stock tool and schema only, which is what CrewAI generates for `@tool`
functions and `BaseTool` subclasses:

- a `CrewStructuredTool` and `BaseTool` that keep CrewAI's run and validation methods;
- a schema that is a direct `BaseModel` with no members of its own, configuration limited
  to `extra` and `title`, and bare field declarations: a supported annotation among `str`,
  `int`, `float`, `bool`, optionals, lists and string-keyed dicts of those, an optional
  default of the exact JSON types or a `default_factory` that is `list` or `dict` itself,
  description and title.

Refused before judgment:

- a customised schema: a validator, an overridden `model_validate`, an intermediate base,
  a field with `exclude`, `exclude_if`, any other `default_factory`, an alias or a
  constraint;
- an unsupported annotation, an unknown parameter and a missing required one;
- a validation failure (named by field, never with Pydantic's text);
- a tool class that overrides `to_structured_tool`;
- a `Tool` subclass with its own `_run` or `_arun`;
- a run or validation method set on the tool object;
- a callable that declares a `__signature__` or has a parameter its schema omits,
  counting the parameters of every callable a call reaches: through a method, a
  `functools.partial`, a callable object's `__call__` and every `functools.wraps` wrapper
  (`lru_cache`, `cache` and `staticmethod`, on a function or a method, are read as the
  function they wrap).

Refused too:

- a plain `BaseTool` that takes `Tool.run`;
- a schema with a metaclass of its own;
- a validator or serializer that is not Pydantic's;
- a tool class with its own attribute lookup;
- a callable object whose `__call__` is not a plain method;
- a class as the tool's callable.

### Audit log

To put every one of those calls on the record,
[`examples/crewai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/crewai_audit.py)
swaps in `install_audited_hooks(policy, log)`.

- The same decision is written as a hash-chained `AuditLog` entry labeled
  `crewai.before_tool_call`, with a fingerprint of the prepared invocation.
- It is written before the call runs or is blocked, and an unwritable log blocks the call.
- CrewAI's hook context carries no call id, so these entries carry none. The agent's role
  is recorded as `control.crewai_agent`.
- A call a hook registered before the gate blocked never reaches it and is not on the log.

## LlamaIndex

- Package: [`recusal-llamaindex`](../adapters/llamaindex/README.md).
- Attaches at: each function tool you wrap with `gated_tool`, when the agent calls it.
- Requires: Python 3.11+, tested with exactly `llama-index-core==0.14.25`.
- Runs: offline (LlamaIndex's own mock model, no key).
- Examples: [`examples/llamaindex_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_gate.py)
  and, with an audit log, [`examples/llamaindex_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/llamaindex_audit.py).

For LlamaIndex, `gated_tool(tool, policy)` returns a tool that asks the policy before the function
runs, with defaults filled in and values converted to the types the function declares. A refusal is the
tool's output, so the model reads why. `audited_tool(tool, policy, log)` also puts each decision
on an audit log.

**What this gate does not see:** a tool you did not wrap, a tool the model provider runs, and
`CodeActAgent`, which runs the code the model writes.

## Pydantic AI

- Package: [`recusal-pydantic-ai`](../adapters/pydantic-ai/README.md). It requires
  `recusal>=0.18.2`. Its [README](../adapters/pydantic-ai/README.md) is the full account,
  with what the gate does not see.
- Attaches at: Pydantic AI's own `before_tool_execute` hook, as a capability.
- Requires: Python 3.11+, tested with exactly `pydantic-ai-slim==2.67.0`.
- Runs: offline (a scripted `FunctionModel`, no key).
- Examples: [`examples/pydantic_ai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_gate.py)
  and, with an audit log, [`examples/pydantic_ai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_audit.py).

For Pydantic AI, [`examples/pydantic_ai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_gate.py)
uses the framework's own `before_tool_execute` hook, which runs with the validated
argument dict immediately before a tool runs.

- `RecusalGate(policy)` is a capability that judges each call there. Attach it with
  `Agent(..., capabilities=[RecusalGate(policy)])` or per run.
- On a refusal it raises `ToolFailed(reason)`, so the model reads the reason as a failed
  tool result, the tool never runs, and no retry budget is spent.
- `Hooks(before_tool_execute=recusal_before_tool_execute(policy))` is the tool hook alone
  as a plain function, with no ordering of its own.

### What the policy judges

The policy sees detached data. The tool runs with the validated dict itself, so a
policy's write to its containers changes its observation, not the call.

Its supported arguments are data-only: JSON scalars, lists and string-keyed dicts.

- Containers are detached by construction, without application copy methods or
  serializers.
- Models, dataclasses, Enum members and other objects refuse before policy evaluation.
  Declare data-only parameters (a `str` or `int` in place of an Enum) and resolve
  application types inside the tool body.
- A detachment failure names only the exception class, never its text.

### Ordering: list the gate last

The gate declares itself `innermost`, so Pydantic AI sorts it after every ordinary
capability (a hook that ran after the gate could change the arguments it judged). It also
reads the order the run dispatches in: a call is refused when a `before_tool_execute` of
the application's comes after the gate. List the gate directly and last.

### More than the tool hook

From `recusal-pydantic-ai` 0.2.0 the capability judges more than the tool hook:

- output functions and `Choices` picks, before they run;
- calls handed to the application (with the application's handler given to the gate,
  `deferred=handler`);
- defaults a function would fill in itself.

It refuses what it cannot hold to the policy:

- a toolset that runs other tools' calls itself;
- a tool the provider runs;
- another capability that answers deferred calls;
- a realtime session.

### Decorated tools are the kernel's call

Since 0.2.3, whether the wrappers on the way to a tool's function can be judged is the
kernel's answer. That is why the package requires `recusal>=0.18.2` (0.18.2 for rule L,
which refuses a wrapper restating a run context's place).

- The gate asks `recusal.invocation.judged_parameters` the way Pydantic AI calls a tool:
  by keyword, with one leading argument where the tool takes the run context.
- It passes on the kernel's reason for a refusal (`refusal_reason`).
- The package page states the decorators that reading newly refuses as seven families.

### Agents inside tools

An agent called from inside a tool function runs under its own capabilities and needs
its own gate. The tests show the miss and both fixes.

### Audit log

To put every one of those calls on the record,
[`examples/pydantic_ai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_audit.py)
swaps in `RecusalAuditedGate(policy, log=log)` (or
`recusal_audited_before_tool_execute(policy, log)` for `Hooks`).

- The same decision is written as a hash-chained `AuditLog` entry labeled with the hook
  that decided (`pydantic_ai.before_tool_execute` for a tool call), with Pydantic AI's
  tool call id and a fingerprint of the arguments the tool is called with.
- It is written before the call runs or is refused, and an unwritable log refuses the
  call.
- A call Pydantic AI rejects at validation never reaches the hook, so it does not run and
  is not on the log.
