# recusal-llamaindex (draft)

An experimental Recusal adapter for explicit local LlamaIndex `FunctionTool` wrappers.
It judges named arguments, including ordinary Python defaults, before the function runs.

It does **not** cover unwrapped tools, provider-hosted tools, or tools added after an
application calls `is_gated`. This draft has not yet been accepted or published.

For `llama-index-core==0.14.25`, both `FunctionAgent` and `ReActAgent` inherit the
workflow-agent execution route that calls a `FunctionTool` through `acall()`. The draft
has an offline regression test for that pinned shared route; it does not yet claim
coverage for every agent, integration, or provider route.
That route overwrites a caller-supplied context name with its host `Context` before the
tool runs; the adapter never exposes that host value to the policy. The same
parameter given as plain data, which a model could have written, is refused.

Whether a tool can be judged is the Recusal kernel's one reading of it
(`recusal.invocation.judged_parameters`), the one the released adapters use. Each judged
parameter is annotated `str`, `int`, `float`, `bool`, `Optional` of one, `list[T]` or
`dict[str, T]`. Any other tool is refused when it is called, with the reason: `Annotated`,
`Literal`, a `Field(...)` default, a parameter with no annotation, `functools.partial`, and an
annotation that does not resolve at run time among them.

Values are converted to the declared types before the policy is asked, and the gate calls the
tool with exactly what the policy judged. A value that does not validate is refused, naming
the parameter only. What a decorator's own code then does is the tool's code, which no gate
reads: `pydantic.validate_call` with a `config` that strips or lowercases text changes the
value after judgment, a wrapper that calls the function without `functools.wraps` can pass it
other values, and `validate_call` rejects the `None` of a parameter declared `str = None`.

A gated tool does not hand out its function: `fn`, `async_fn`, `to_langchain_tool` and
`to_langchain_structured_tool` raise a `TypeError`, and so does building an
`OnDemandLoaderTool` from it. `real_fn` still returns the function, because LlamaIndex reads
its signature there; calling that is not gated. `LoadAndSearchToolSpec` is not supported: a
refused load runs nothing, and LlamaIndex still tells the model that content was loaded.
`CodeActAgent` is **not covered**: it runs the code
the model writes with the functions your executor was given, which no tool wrapper sees.

`audited_tool(tool, policy, log)` is the same gate with every decision, allowed or refused,
on a hash-chained `recusal.AuditLog`. A judged call is recorded with the fingerprint of the
values the function is called with, and a call refused before the policy is asked with that of
its arguments as proposed. The host's `Context` is never in either. If the log cannot be
written, the call is refused.

LlamaIndex creates a tool-call ID at its workflow dispatch layer, but does not pass it to
`FunctionTool.call()` or `acall()` in this version, so an entry has no call ID: entries are told
apart by their order, the tool and the fingerprint.

When a caller supplies a name also present in `partial_params`, LlamaIndex's direct
per-call value wins. The gate judges that final merged value before execution.
