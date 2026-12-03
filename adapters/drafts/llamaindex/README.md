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
(`recusal.invocation.judged_parameters`), the one the released adapters use. Values are
converted to the types the function declares before the policy is asked, and the function
receives what the policy judged: LlamaIndex itself passes the model's values as they are,
so a validating decorator such as `pydantic.validate_call` would otherwise convert them
after judgment. A value that does not validate is refused, naming the parameter only.

A gated tool does not hand out its function: `fn`, `async_fn`, `to_langchain_tool` and
`to_langchain_structured_tool` raise a `TypeError`. `real_fn` still returns it, because
LlamaIndex reads its signature there. `CodeActAgent` is **not covered**: it runs the code
the model writes with the functions your executor was given, which no tool wrapper sees.

LlamaIndex creates a tool-call ID at its workflow dispatch layer, but does not pass that
ID to `FunctionTool.call()` or `acall()` in this version. This draft therefore does not
emit an audit record with a fabricated call ID.

When a caller supplies a name also present in `partial_params`, LlamaIndex's direct
per-call value wins. The gate judges that final merged value before execution.
