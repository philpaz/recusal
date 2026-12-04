<p align="center">
  <a href="https://recusal.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip.png">
      <img alt="recusal, deterministic governance for AI agents" src="https://raw.githubusercontent.com/philpaz/recusal/main/assets/banner-gate-strip-light.png" width="880">
    </picture>
  </a>
</p>

# recusal-pydantic-ai

[![Website](https://img.shields.io/badge/website-recusal.io-2453c4)](https://recusal.io)
[![PyPI](https://img.shields.io/pypi/v/recusal-pydantic-ai)](https://pypi.org/project/recusal-pydantic-ai/)
[![CI](https://github.com/philpaz/recusal/actions/workflows/ci.yml/badge.svg)](https://github.com/philpaz/recusal/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/philpaz/recusal/badge)](https://scorecard.dev/viewer/?uri=github.com/philpaz/recusal)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![license](https://img.shields.io/badge/license-Apache--2.0-green)

The [Recusal](https://github.com/philpaz/recusal) gate for
[Pydantic AI](https://ai.pydantic.dev/): every tool call an agent proposes is judged by
your policy before the tool runs, and a refused call never runs.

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

This is a separate distribution from `recusal`. The kernel has zero runtime dependencies
and a frozen compatibility perimeter; this package carries the Pydantic AI dependency and
its own version, so a Pydantic AI release never forces a release of the kernel.

Install it from PyPI:

```bash
pip install recusal-pydantic-ai
```

| | |
|---|---|
| **Judged** | Tool calls of an agent that has the gate. A default counts: `charge(amount: int = 100)` called with no amount is judged at 100. |
| **Not judged** | Tools the model provider runs itself, such as web search. A gated agent that offers one is refused before the request is sent. |
| **Tested with** | `pydantic-ai-slim==2.67.0`, 2026-12-03 |

Requires Python 3.11+ (Pydantic AI's minimum), `recusal>=0.19.0` and
`pydantic-ai-slim>=2.67.0`. It is tested on every pull request against exactly
`pydantic-ai-slim==2.67.0`, and weekly against the newest release. The kernel
floor is 0.19.0, the first whose audit log says deny where a sink failed and the call was
denied. 0.18.0 is the first kernel that owns the reading of a decorated tool
(`judged_parameters`, `refusal_reason`), and 0.18.2 adds rule L, which refuses a wrapper
that restates the parameters of a function that takes the run context first where it
could run the judged values one place off: this gate asks with one leading argument
where Pydantic AI passes the run context. The gate keeps none of the rules the kernel
now holds for a wrapper, and asks only the questions the kernel does not answer (below);
beside an older kernel the package does not import, with an error that names the
floor. Some decorated tools 0.2.2 read are refused by 0.2.3: see "Newly
refused in 0.2.3" below.

The package ships inline types (`py.typed`) for your editor and type checker. From 0.1.2
every function signature in it is annotated.

## Use

```python
from pydantic_ai import Agent
from recusal import Finding
from recusal_pydantic_ai import RecusalGate


def policy(tool_name, tool_input):
    sql = tool_input.get("sql", "")
    if tool_name == "run_sql" and sql.lstrip().upper().startswith("DELETE"):
        return [Finding.fail("no_deletes", severity="CRITICAL", message="DELETE is not allowed")]
    return []


agent = Agent(model, tools=[run_sql], capabilities=[RecusalGate(policy)])
```

A refused call is answered to the model as a failed tool result carrying Recusal's
reason. The tool does not run and no retry budget is spent. A policy that raises refuses
the call (fail closed).

`RecusalGate` declares Pydantic AI's `innermost` position, so its hooks run after every
ordinary capability's. List it directly and last. The gate reads the order the run
dispatches in, and a call is refused when a capability with a `before_tool_execute` of
yours comes after the gate, since it could change the arguments the gate judged. That
happens in two ways: another `innermost` capability listed after the gate, and a gate
placed inside a `WrapperCapability`, which does not pass the gate's position on. The
same holds for output functions and `before_output_process`. A hook bundled before the
gate, in the same list or behind the same wrapper, runs before it and is not refused.

**A decorated tool is read by the kernel.** Python fills a default in when a function is
called, after every hook, and a decorated tool is several functions: Pydantic AI builds
the tool's schema from the signature `inspect.signature` shows (it follows
`__wrapped__`) and calls the outermost function. Whether a call to such a stack can be
judged, and which parameters a judged call fills with which defaults, is the kernel's
answer since 0.2.3 (`recusal.invocation.judged_parameters`, in `recusal` 0.18.0), and the
reason for a refusal is the kernel's (`refusal_reason`), whole and alone: what was
found, how to remove the cause, and why a plain function that calls the refused one is
no remedy. This gate holds none of the kernel's rules for a wrapper and gives no reason
of its own for a refusal of the kernel's; the questions it still asks itself, after the
kernel has read a tool, are listed below.
In short, the kernel reads a wrapper that takes only `*args` and `**kwargs`, and one that
restates the very parameters the tool shows, in its order, with its kinds and defaults;
it refuses a wrapper that names a parameter otherwise (one of its own, another kind,
order or default, or a parameter named before a forward), a method's object or a
`functools.partial`'s positional argument that a wrapper on the way could keep, a second
wrapper a decorator holds that could do the same, a declared signature, a
single-dispatch function, a `weakref.proxy`, a `functools.partialmethod` over a callable
object, a cache it cannot tell the function of, and a stack deeper than its walk reads.
Some tools refused for these run correctly, and each rule finds exact shapes and not
every one: the docstring of `judge_tool` in
[`recusal/invocation.py`](https://github.com/philpaz/recusal/blob/main/recusal/invocation.py)
lists its rules, and the changelog entry of `recusal` 0.18.0 what it does not find.

**What the gate hands the kernel.** Pydantic AI calls a function tool through
`FunctionSchema.call` (`pydantic_ai/_function_schema.py`, lines 92 to 118 in
`pydantic-ai-slim` 2.67.0 and 164 to 190 in 2.77.0): `_call_args` passes the run context
first, by position, where the schema says the function takes it (`takes_ctx`); then, by
position, each parameter of `positional_fields`, which `_add_field` fills with every
positional-only parameter and, where the function takes `*args`, every
positional-or-keyword parameter before it (lines 334 to 340 in 2.67.0, 555 to 561 in
2.77.0); then the items of `*args`; and every other value by keyword. That is the
kernel's `KEYWORD`, with one leading argument where the schema says the function takes
the run context (`@agent.tool`, `Tool(..., takes_ctx=True)`, or a first parameter
annotated `RunContext`) and none otherwise. `by_name` is not asked: it asks four
questions of each parameter of the tool's own together (a variadic one, a
positional-only one, an annotation outside the kernel's supported data types, a default
outside the JSON domain), and each would refuse tools 0.2.2 gates and this page lists
as gated: a `Literal`, `Any`, a union, an `Annotated` description, a parameter with no
annotation, `*args`, `**kwargs`, a positional-only parameter and
`Field(default_factory=list)`. Pydantic AI validates the arguments against the schema it
built before the hook runs, so the policy judges what the function receives, and a value
that is not data is refused when it is detached for the policy.

**Questions the gate asks after the kernel has read a tool**, each answered from
Pydantic AI's own schema for the tool or by 0.2.2's code for it (unedited, but that a
walk which cannot be read for the filled names now refuses, and that the walk of each
name a partial carries is asked in a function of its own), since the kernel of 0.18.0
does not answer them, or reads past one (`docs/REVIEW-LOG.md` records each for the
kernel):

- **A name the arguments give for a parameter a callable on the way fills otherwise**:
  the run context Pydantic AI passes first, a value a `functools.partial` binds by
  position, the object of a method. Pydantic AI validates such a name into the
  function's `**kwargs`, and Python would refuse the call as a second value for the
  parameter (`def lookup(ctx, table, **more)` with the model's `ctx`). Refused as an
  answer the model reads; leave that name out of the arguments.
- **For a tool given its schema by hand, a callable on the way that takes `*args` or
  `**kwargs`** (below, under "Defaults are judged").
- **A callable object on the way whose `__call__` takes `*args` or `**kwargs` and that
  names nothing it wraps** (no `__wrapped__`): what it hands the call to, and the
  defaults that runs with, cannot be read. Asked of every callable the walk of the
  tool passes through, and of the walk of each name a `functools.partial` carries as
  `__wrapped__`, to the end of a chain of such names. The kernel of 0.18.0 reads such an
  object where a cache named again for another function stands above it
  (`functools.wraps(shown)(functools.lru_cache(Timed(hidden)))`) and where it stands
  behind the name a partial carries (`functools.update_wrapper(functools.partial(helper),
  Timed(fn))`), and the function behind it ran a default no policy judged; 0.2.2 refused
  each, and so does 0.2.3, with 0.2.2's reason. An object behind a forwarder named for
  another function is not reached, and is read (stated as open, below). Give the object
  a `__wrapped__` that names what it calls (`functools.update_wrapper(self, fn)` in its
  `__init__`; over a `functools.partial` of an annotated function, give the partial the
  function's `__annotations__` too, or Pydantic AI cannot build the tool).
- **A value for the function's `*args` that is not a list.** Pydantic AI hands the
  function its items one by one; validation makes the value a list, and only a hook of
  yours that skipped validation can hand the gate a string or a dict.
- **A positional-only parameter left out**, and **a default that is not plain data**
  (below, under "Defaults are judged").

**Where the gate sits.** Pydantic AI runs a tool call through `wrap_tool_execute`, which
calls `before_tool_execute`, the tool, then `after_tool_execute` (`_run_execute_hooks` in
`pydantic_ai/tool_manager.py`, lines 726 to 789 in 2.67.0; in 2.77.0 the same, with the
inner part in `_run_execution_lifecycle`, lines 801 to 876). The gate's
`before_tool_execute` is the last one dispatched, and the arguments it returns are the
ones the tool runs with. What runs after it and could change a call is held: another
capability's `before_tool_execute` dispatched after it refuses the call (see the
`innermost` position above), and so does a toolset that runs other tools' calls itself
(below). A capability's `wrap_tool_execute` runs before the gate, and whatever arguments
it hands on are the ones the gate judges; one that calls the handler again has the gate
judge each call. What a hook does after the tool ran (`after_tool_execute`,
`on_tool_execute_error`) changes no argument, and is outside what the gate holds, as is
what the function and its decorators do in their own bodies (see "What the gate does not
see").

**Newly refused in 0.2.3, as seven families.** Moving to the kernel's reading refuses
some decorated tools 0.2.2 read. Under 0.2.2 some of them ran a value no policy judged
or a judged value under another name, and others ran correctly or raised; the counts are
below. Each family is generated in full by
[`tools/differential/pydantic_ai.py`](https://github.com/philpaz/recusal/blob/main/tools/differential/pydantic_ai.py),
which counts as a finding a member that is not as this page states it, a call newly
refused for a cause this page does not list, and a call of its generated stacks newly
refused where this page states no condition of the cause's family that the call meets.
No tool 0.2.2 refused is read by 0.2.3.

- **A restating wrapper**: a `functools.wraps` wrapper with a fixed signature of its own
  (generated as `recusal-openai`'s page states the family: the function's order or
  another, its kinds or all keyword-only or all positional, its defaults or another or
  none, every parameter or one left out, over functions and methods). Read only where it
  restates the function's parameters exactly; over a method, refused where a parameter
  of the method has a default, also when restated exactly, since the object goes past
  the wrapper by position into a place the wrapper names (`def wrapper(self, table, *,
  limit=10)`). Write the wrapper as `def wrapper(self, *args, **kwargs): return fn(self,
  *args, **kwargs)`. A wrapper that names the object and the parameter after it and
  forwards the rest (`def wrapper(self, table, *args, **kwargs)`, a naming forwarder
  below) is refused for this cause too where a class-based decorator lies between it and
  a method with a keyword-only default; it runs correctly.
- **A held wrapper**: a method decorator whose wrapper calls a second wrapper of the
  method that it holds in its closure or in a module global its code names, where that
  one names the method as `__wrapped__` (`functools.wraps`, or the attribute set by
  hand) and takes the object by name, under the method's own name for it or another:
  refused whatever it names after the object and whether it hands the object on or not.
  A held wrapper that takes `*args` and `**kwargs` alone is read; one that names nothing
  as `__wrapped__`, or that the decorator keeps in an attribute of an object, is read
  whatever it takes (stated as open, below). Give the held wrapper `*args` and
  `**kwargs` alone, the object taken in `*args` with the rest, or register the method
  without the decorator. Over a function that takes the run context first, the context
  is such an argument, which Pydantic AI passes ahead of the judged values: a decorator
  whose wrapper hands on `*args` and `**kwargs` and whose code names a module global
  `functools.wraps` function that takes the context first and names a parameter after it
  (`def _audit(ctx, table)`, wrapped) is refused, alone or with another decorator,
  although it runs correctly (the table's `ctx-names-a-helper`). So is a method whose
  own code, under a decorator, names a module global `functools.wraps` function that
  takes `self` first and names a parameter after it, whatever function that one wraps;
  it runs correctly too (the table's `innermost-names-held`).
- **A held object**: a decorator that holds an object named for the function with
  `functools.update_wrapper`, whose `__call__` is not a plain method of its class (a
  `staticmethod`, another callable object), where an argument is bound on the way or
  passed ahead of the judged values: on a method, on a function or a method that takes
  the run context first, which Pydantic AI passes ahead of them (alone, under another
  decorator or over one, as `passthrough(held_static_call(f))` in the
  differential's names), and on a plain function with a class-based decorator in the
  same stack. Otherwise, over a plain function, it is read; where what the held object
  runs has a parameter of its own, that parameter runs at its default (stated as open,
  below).
- **A held count**: a decorator whose code names more `functools.wraps` functions than
  the kernel reads in one walk (about 512), on a method or under a class-based
  decorator. Over a plain function with nothing bound on the way the kernel does not
  look, and the tool is read whatever the count.
- **A naming forwarder**: a wrapper that names the first parameter of the function and
  forwards the rest, `def wrapper(table, **kwargs)` over `def lookup(table, limit=10)`,
  and `def wrapper(ctx, *args, **kwargs)` over a function or a method that takes the run
  context first, under the function's name for that place or another (0.2.2 read a
  wrapper's first positional parameter as the run context whatever it was called). Over
  a method, so too a wrapper that names the object and the parameter after it and
  forwards the rest (`def wrapper(self, table, *args, **kwargs)`). Over a function that
  takes the run context first, so too a wrapper that takes the context's place under
  another name than the function's and names parameters after it, with `*args` and
  `**kwargs` after them or without, cached or not (`def wrapper(self, table, *args,
  **kwargs)`, `def wrapper(self, table, limit=10)`, `def wrapper(self, table, limit)`,
  `def wrapper(self, table, *, limit=10)`); one that takes that place under the
  function's own name and restates its parameters is the context restating wrapper
  below. Refused whether it hands the value on or not. Write the wrapper as `def
  wrapper(*args, **kwargs): return fn(*args, **kwargs)`, which reads the context in
  `args[0]` where it needs it.
- **A class**: a class registered as the tool, which Pydantic AI calls with the
  validated arguments to build an object (a dataclass, whose fields Pydantic AI reads
  the types of). The kernel does not read a class as a callable. Register a function
  that takes the same parameters and builds the object in its body.
- **A context restating wrapper**: a `functools.wraps` wrapper that restates the
  parameters of a function that takes the run context first, the context's place with
  them (`def wrapper(ctx, table, limit=10)` over `def lookup(ctx, table, limit=10)`),
  and hands the context on or passes the judged values on without it; alone, under a
  pass-through or over one. Refused by rule L of `recusal` 0.18.2 where a value a
  wrapper that drops the context leaves without a place has a default to run at (a
  positional default after the context, or a keyword-only one), whatever the body does:
  one that hands the context on is refused too, although it runs correctly. Read where
  none has, over a function that gives no parameter a default: the wrapper that hands
  the context on runs as judged, and the one that drops it fails the call with a
  `TypeError`. 0.2.2 read the members over a function with no keyword-only parameter,
  and those that drop the context ran each judged value one place off (judged `{"table":
  "t", "limit": 5}`, ran the context's place as `"t"`, `table` as `5` and `limit` at its
  default). Write the wrapper as `def wrapper(*args, **kwargs): return fn(*args,
  **kwargs)`. Rule L refuses one more shape over such a function, which this package's
  own tests hold (`SlottedSet(purge)`, `Named(purge)`) and the generated sets do not: a
  class-based decorator named for the function (`functools.update_wrapper(self, fn)`, or
  a `__wrapped__` slot it sets) that answers every other attribute from it
  (`__getattr__`), so that it shows the function's code and its level reads as the
  function's own signature, the context's place with it. It is refused where a default
  is left as above, although it runs correctly; 0.2.2 read it. Without `__getattr__`
  such a decorator is read.

Each family's members that hand every value on are refused although they run
correctly; the families above say what to write instead. An eighth family is generated
to show that nothing in it changed: **A named partial**, a `functools.partial` on the
way, named for the function or not, alone, under a pass-through or over one, or held in
the closure of a pass-through, over functions and methods (as `recusal-openai`'s page
states it). 0.2.3 refuses exactly the members 0.2.2 refused. (Pydantic AI makes no tool
of a partial that is itself the tool: it has no `__name__`.) A ninth is generated for
the same reason, after the review of 0.2.3 as first prepared found members of it read:
**A carried name**, a `functools.partial` of a forwarding helper named for the tool
that carries, as `__wrapped__`, a class-based decorator over `functools.partial(purge,
dry_run=True)`: the decorator itself, a `functools.lru_cache` of it, its bound
`__call__`, a `functools.partial` of it, a forwarder that names it as `__wrapped__` or a
forwarder named for another function, behind one carried name or a chain of two, the
decorator naming nothing it wraps or named for what it calls. Where the decorator names
nothing it wraps and is reached, the tool is refused, as 0.2.2 refused it; behind a
forwarder named for another function it is not reached and is read, which runs
`dry_run=True` judged without it (stated as open, below). A decorator named for what it
calls is read where Pydantic AI makes a tool of it, and runs the `dry_run` the partial
under it binds (the limit stated below for a value a `functools.partial` binds).

**Measured against 0.2.2** by `python tools/differential/pydantic_ai.py --summary`,
which reads the released gate out of git at the tag `recusal-pydantic-ai-v0.2.2` and
puts each call to both gates through Pydantic AI's real agent run, on a fresh tool,
through both forms of the gate (`RecusalGate` and `recusal_before_tool_execute`), beside
`recusal` 0.18.2: the 58 rows of the kernel's shared table of decorator shapes, 210,600
calls of generated stacks of one to three decorators (36 decorators over 9 functions,
each called with every parameter given and with a default left out), 14,448 calls of
stacks of one and two decorators (42 decorators) over 4 functions that take the run
context first, 5,328 calls of stacks of one and two decorators over 2 functions with a
positional-only parameter, 3,850 calls of the nine families (1,224 of the restating
wrappers, 1,386 of the held wrappers, 240 of the held objects, 18 of the held counts,
712 of the named partials, 186 of the naming forwarders, 12 of the classes, 24 of the
carried names and 48 of the context restating wrappers), and every call the adapter's
own test files put to the gate. Refused by 0.2.2 and read by 0.2.3: 0 in every set,
beside both versions. Read by both and judged otherwise, run otherwise than before, or
run otherwise than on an agent that is not gated: 0. Read by both and running a value no
policy judged outside the limits this page states as open: 0. Newly refused for a cause
this page does not list, or a member of a family not as stated: 0. Every count is the
same through both forms of the gate. Beside `pydantic-ai-slim` 2.67.0, 0.2.3 newly
refuses 15 rows of the table (10 ran as judged, 1 raised and 4 ran a value no policy
judged under 0.2.2), 3,721 of the generated calls (700 ran as judged, 1,013 raised and
2,008 ran a value no policy judged), 2,148 of the calls over a run context (644 ran as
judged, 956 raised and 548 ran a value no policy judged), 148 of the calls over a
positional-only parameter (32 ran as judged, 18 raised and 98 ran a value no policy
judged) and 336 of the calls of the families (158 ran as judged, 108 raised and 70 ran a
value no policy judged). Read by both: 19 rows, 3,464 generated calls, 346 calls over a
run context, 174 calls over a positional-only parameter and 1,228 calls of the families.
Pydantic AI makes no tool of 4 rows, 5,776 generated calls, 344 calls over a run
context, 148 calls over a positional-only parameter and 374 calls of the families, which
reach neither gate. Beside `pydantic-ai-slim` 2.77.0, 0.2.3 newly refuses 15 rows of the
table (10 ran as judged, 1 raised and 4 ran a value no policy judged under 0.2.2), 3,721
of the generated calls (700 ran as judged, 1,013 raised and 2,008 ran a value no policy
judged), 2,148 of the calls over a run context (644 ran as judged, 956 raised and 548
ran a value no policy judged), 148 of the calls over a positional-only parameter (32 ran
as judged, 18 raised and 98 ran a value no policy judged) and 336 of the calls of the
families (158 ran as judged, 108 raised and 70 ran a value no policy judged). Read by
both: 19 rows, 3,464 generated calls, 346 calls over a run context, 174 calls over a
positional-only parameter and 1,228 calls of the families. Pydantic AI makes no tool of
4 rows, 5,776 generated calls, 344 calls over a run context, 148 calls over a
positional-only parameter and 374 calls of the families, which reach neither gate. The
adapter's own test files, the `tests` part of the same `--summary` line (no test file
holds these counts), beside each version: 1,058 checks of a call: 458 read by both and
judged alike, 516 refused by both, 84 newly refused, in 50 test cases (2 of them while
the test had replaced a name of the gate's module, which forces the refusal), and none
left out of the comparison. `tests/test_differential_pydantic_ai.py` runs the short form
(the table, the stacks of one and two decorators, the stacks over a run context and over
a positional-only parameter, and the families) in the Pydantic AI jobs of `ci.yml` and
the Pydantic AI rows of `compat.yml`, which fetch every tag; the full run is
`RECUSAL_DIFFERENTIAL_FULL=1`.

**Defaults are judged.** A default of the innermost function that the arguments leave
out is added, judged, and passed to the function written out. For a tool built from its
signature Pydantic AI's validation has already done that. A tool given its schema by
hand (`Tool.from_schema`) is not validated, and a hook of yours can hand arguments in
in place of validation (`SkipToolValidation`), so there the gate completes whatever was
left out. The defaults are the ones the kernel gives for the parameters a judged call
fills (`judged_parameters`), which are the ones the signature Pydantic AI reads shows; a
value a `functools.partial` binds by keyword is the default of the parameter it names.
Two more refusals follow from it:

- **A default that is not plain data** (a logger, a client, a sentinel object) cannot be
  shown to a policy. For a tool given its schema by hand the refusal names the
  parameter. For a tool built from its signature Pydantic AI has already filled the
  default in, and the call is refused as carrying arguments that are not plain data.
  Give the parameter a JSON default or `None` and resolve the object inside the
  function. For a tool given its schema by hand, a positional-only parameter with a
  default that the model left out is refused too, since the default cannot be written
  out by name.
- **For a tool given its schema by hand, a function or a wrapper that takes `*args` or
  `**kwargs`**: it can fill a value in in its own body, which cannot be read. The
  refusal says whether it is the function or a wrapper around it. The tools
  `pydantic_ai.ext.langchain` builds are of this kind. Give the function named
  parameters (in a wrapper, restate them), or build the tool from its signature.

A toolset runs after every capability hook, so one that runs other tools' calls itself
could also change the arguments after the gate judged them. A run with one in its
toolsets has every call refused:

- a toolset of yours that holds other toolsets and has its own `call_tool` (a
  `WrapperToolset` subclass overriding it, or a container written from scratch, which
  would also hide what it holds). The gate looks for held toolsets in the toolset's
  attributes and four levels into the lists, tuples, sets, dicts and plain objects
  there, nearest first, and gives up after 4,000 values: a toolset with its own
  `call_tool` that it could not finish searching is refused as well. A toolset that
  only keeps a reference to another one, and never forwards to it, is refused by the
  same rule: keep such a reference outside the toolset;
- a subclass of a Pydantic AI toolset that replaces its `call_tool`;
- a toolset with a `process_tool_call` function, such as an MCP server given one.

The gate reads the run's toolset at the time of each call, so this holds for a wrapper
another capability adds and for one a dynamic toolset (`@agent.toolset`) returns. Not
refused: the toolsets Pydantic AI ships (prefixing, renaming, filtering, approval, tool
search, durable execution), a subclass of one that leaves `call_tool` alone, and a
toolset of your own that holds no other toolset: that one is the tool itself, and its
body is yours, like a tool function's.

The same gate as a plain hook is
`Hooks(before_tool_execute=recusal_before_tool_execute(policy))`. It judges tool calls
only, not output functions or calls handed to the application, and `Hooks` declares no
ordering: list it after every other capability, and use it only where no `innermost`
capability is added, since one runs after it wherever it is listed. Prefer `RecusalGate`.

**Output functions** (`output_type=fn`) run the application's function with values the
model chose, so `RecusalGate` judges them too, under the function's name, before they
run: a dict (a multi-argument function's arguments, or a single `dict` argument) is
judged as it is, any other single value as `{"output": value}`. A refusal asks the model
again; the function does not run, and when the output retries run out the run ends with
an error. Under `run_stream` Pydantic AI does not retry: a refusal ends the stream with
`UnexpectedModelBehavior` ("retries are not supported in `run_stream()`"), and the
refused function does not run. Plain structured output has no output function and is
not judged.

- The name is the function's `__name__`, and it is all the policy is given. A decorator
  that does not copy it (`functools.wraps` does) leaves its wrapper's name, so the
  function is judged as `wrapper`. A tool and an output function of one name are both
  judged under it: give an output function a name no tool has.
- Two output functions with the same name (`output_type=[review.submit, prod.submit]`)
  are refused, each time the model picks one: Pydantic AI gives each its own output
  tool, and the policy could not tell which of them it was judging. A text output
  function (`TextOutput`) is refused when an output tool runs a function of its name.
  Give each output function a name of its own. One function listed twice is one
  function.
- The data-only rule holds here too: an output function whose parameter is a Pydantic
  model, a dataclass or an Enum is refused. Declare plain fields (`str`, `int`, `list`,
  `dict`) and build the model inside the function.
- A union of output functions under `NativeOutput` or `PromptedOutput` is refused:
  Pydantic AI does not tell the hook which of them it will call. Use tool output (the
  default), where each function is its own output tool and is judged by name.
- A `Choices` output is judged as `choice` with `{"choice": key, "set": name}` when the
  pick is final, `name` being the set's (`Choices(..., name=...)`, `"Choices"` by
  default). Pydantic AI calls the picked value when it is callable, and the hook is
  handed the key and not the values, so a pick is judged with or without an action.
  Inside a `NativeOutput` or `PromptedOutput` union Pydantic AI does not call the action,
  and the pick is not judged.
- With `run_stream`, Pydantic AI runs an output function on partial output as it arrives;
  each of those calls is judged, so one answer can have several decisions.

**Calls handed to the application** (an `ExternalToolset`, a tool that raises
`CallDeferred`) are judged before they leave the run, as the model sent them, which is
what the application receives: no defaults are filled in and no types converted, so
write the policy for such a tool against the JSON. A refused call is answered with the
refusal, which the model reads; an allowed one is handed on as the model sent it, which
is what was judged. A call with no arguments (the model sent none, or the empty string)
is judged as `{}` and handed on as the model sent it, `None` or `''`. A call waiting for
approval is judged when it runs, with the arguments it runs with, an approver's
overrides included.

To answer deferred calls inside the run, give the handler to the gate:

```python
agent = Agent(model, toolsets=[external], capabilities=[RecusalGate(policy, deferred=handler)])
```

`handler(ctx, requests)` is the function `HandleDeferredToolCalls` takes. The gate judges
the calls first and calls it with the ones it allowed. Pydantic AI offers deferred calls
to each capability in turn and the gate comes last, so a handler in any other capability
(`HandleDeferredToolCalls`, a `Hooks` with a deferred hook, or one of your own) would be
handed calls no policy has judged: a run with one is refused with a `UserError` that
says this, before the run starts, so also when a run is resumed from a history that ends
in a tool call.

**Tools the provider runs** (web search, code execution, web fetch, a provider-side MCP
server and the like) run with arguments the model chose where no hook of your
application sees them. A gated agent that offers one is refused with a `UserError`
before the request is sent, as is one whose model settings switch such a tool on
(`openai_native_tools`, or `tools`, `plugins`, `web_search_options`, `mcp_servers` or
`search_parameters` in `extra_body`), on the run or on the model. The gate asks the
model what the request will carry, and each candidate of a `FallbackModel` in turn, so a
tool the model drops, or replaces with its local version (`WebSearch`, `WebFetch` and
`MCP` on a model without the provider side), is not refused; where the provider side
would be used, turn it off with `native=False`. Provider-side tool search is allowed: it
finds tools, and the calls to them are judged like any other.

**Realtime sessions** (`agent.realtime(...).session()`) are refused with a `UserError`
when they start: a session calls none of the request and output hooks the gate judges
in.

**The name the policy is given** is the one the model calls the tool by: under a
`PrefixedToolset` or `RenamedToolset` that is the prefixed or new name (`db_wipe` for a
tool `wipe` under the prefix `db`), so write the policy for the names you configured.

## Put every decision on the record

```python
from recusal.audit import AuditLog
from recusal_pydantic_ai import RecusalAuditedGate

log = AuditLog(path="decisions.jsonl")
agent = Agent(model, tools=[run_sql], capabilities=[RecusalAuditedGate(policy, log=log)])
```

Each decision the gate makes, allowed or refused, is one hash-chained entry labeled with
the hook that made it: `pydantic_ai.before_tool_execute` for a tool call,
`pydantic_ai.before_output_process` for an output function or a `Choices` pick and
`pydantic_ai.handle_deferred_tool_calls` for a call handed to the application. Each
carries Pydantic AI's tool call id and a SHA-256 fingerprint of the arguments (never the
arguments). If the log cannot be written the call is refused. Check the log with
`recusal audit verify decisions.jsonl`.

The audited gate calls the plain gate's own refusal function, so there is one decision
path.

## What the gate does not see

- **Capabilities an override puts in its place.** `agent.override(spec=...)` with a spec
  that names capabilities replaces the agent's own, the gate with them; `is_gated(agent)`
  reads the capabilities in effect, so it is `False` there.
- **A gate that is not loaded.** Pydantic AI runs no hook of a capability loaded on
  demand until it is loaded. `RecusalGate(..., defer_loading=True)` is refused when it is
  built, and a gate inside a group loaded on demand does not count for `is_gated`. List
  the gate directly.
- **`is_gated` reads the capabilities as listed.** For a gate a capability function
  returns (`lambda ctx: RecusalGate(...)`), or one inside a `WrapperCapability`, it says
  `False` although the gate runs.
- **A toolset of yours that reaches another toolset through a function.** One that
  builds or fetches the toolset it forwards to inside `call_tool` (a factory, a closure)
  holds nothing the gate can find, so it is taken for the tool itself: the policy judged
  the arguments it was handed, and what it does with them is its own code.
- **A WebRTC offer answered for the browser.** `answer_webrtc_offer()` hands the
  provider the agent's tool list without starting a run, so no hook runs and nothing is
  refused there. No tool of yours runs from it either: that takes a session, which is
  refused.
- **A provider tool switched on some other way.** The settings named above are the ones
  the gate knows. A model that searches or runs code by itself, or a setting not listed,
  is not seen.
- **Whoever reads the event stream.** Pydantic AI emits a tool call as an event before
  the call is judged. Code that acts on that event, instead of on the tool running or on
  the deferred request it is handed, acts before the gate.
- **A wrapper toolset under a run context with no tool manager.** The gate reads the
  run's toolset from `RunContext.tool_manager` at the time of each call. Where Pydantic AI
  provides none (its Temporal activity context), the gate relies on the check it makes
  when the run's toolsets are assembled, which does not see a wrapper another capability
  adds afterwards or one a dynamic toolset returns. It finds the function a tool runs,
  and a run's output functions, the same way, so there it completes no defaults, reads
  no wrappers and does not see two output functions of one name either.
- **What a function does in its own body.** A value a function sets itself, a wrapper
  that restates the function's parameters and then does not pass one on (the function
  runs on its own default for it, or on the value a partial under the wrapper binds;
  or, where the wrapper passes the others on by position, each of those reaches the
  parameter before its own), a function that calls
  a single-dispatch function, and a decorator that applies another decorator inside
  itself where the kernel's walk does not find the inner one (see "A decorator that
  holds a second wrapper" above): the policy judged the arguments, and what the code
  does with them is its own.
- **A method decorator that takes the object and does not hand it on.** `def
  wrapper(self, *args, **kwargs): return fn(*args, **kwargs)` has the signature of one
  that hands the object on, and is read, as by 0.2.2: Pydantic AI hands the values in by
  keyword, so its call raises `TypeError` (missing `self`, or `ctx` for a tool that
  takes the run context) out of the run and nothing of the tool runs. The same holds
  where another wrapper above it takes the object under the method's own name and hands
  it on (`@as_self @keeper def find(self, query, limit=5)`, `as_self` written as the
  kernel's reason for a renamed object advises). A decorator written for free functions
  that takes the object under the name the method has for its first place and does not
  hand it on (`class Repo` with `@scoped @default_table def purge(table, *,
  limit=100)`, `scoped` being `def wrapper(table, *args, **kwargs): return fn(*args,
  **kwargs)`), which 0.2.2 read and ran at `default_table`'s own `table="archive"`, is
  refused by the kernel since 0.2.3.
- **An output validator.** A function registered with `@agent.output_validator` runs on
  the model's output, plain text and plain structured output included, and is not
  judged: the gate judges output functions. Behind an output function it is handed
  that function's result, and does not run when the function is refused.
- **A default applied somewhere else.** A default an MCP server or a toolset of your own
  applies to a call it receives, and a decorator on an output function: for output
  functions the gate judges the value and does not read the function's wrappers.
- **A delegated agent.** An agent called from inside a tool function runs under its own
  capabilities. Give every agent its own gate; `is_gated(agent)` reads only the agent it
  is given.
- **A call that fails validation.** Pydantic AI answers it with a retry prompt before any
  execute hook runs. The tool does not run either, and the call is not on the audit log.
- **Arguments that are not plain data.** JSON scalars, lists and string-keyed dicts are
  judged. Models, dataclasses, Enum members and other objects are refused before the
  policy runs. Declare a `str` or `int` and resolve application types inside the tool.

**Beyond the gate.** This gate judges the tool calls the framework routes through it;
the paths around it inside the framework are listed above. Like every Recusal gate, it
does not stop an agent that can reach a resource another way: a credential with wider
rights, a shell or network path outside the agent, or a file it can write that
configures the gate. Use it as one layer of several: least-privilege credentials for the
agent, a sandbox or container, limits on its network egress, and an audit anchor the
writer cannot reach ([the limits in
full](https://github.com/philpaz/recusal/blob/main/SECURITY.md#things-worth-knowing)).

## Status

**In-depth review under way.** Its fixes so far are released in 0.2.2, and the review continues. 0.2.3,
which moves the reading of a decorated tool to the kernel, has not been through a
review round. Recusal is a Beta (`0.x`) open-source project in active
development: it is not a finished or certified security product, and it is provided under
Apache-2.0 without warranty.
[What the reviews are, and where every adapter stands](https://github.com/philpaz/recusal#project-status).

**Open from the latest review round** (round thirteen, beside `recusal` 0.16.0), stated
so you can judge them. What it found that ran a value no policy judged is closed in 0.2.1
by its floor, `recusal` 0.17.0, whose walk refuses each shape, and each is held by a
test of this package. A held wrapper whose chain of `__wrapped__` comes back on itself,
which beside 0.17.0 ran a parameter of its own unjudged, is closed in 0.2.2 by its floor,
`recusal` 0.17.1. These are stated and not changed:

- A value a `functools.partial` binds by position is not shown to the policy, and
  neither is a keyword it binds that names no parameter of the function and
  lands in its `**kwargs`, when the model leaves that name out: then the application's
  constant runs. The model can send the same name (`functools.partial(extra, mode="x")`
  over `def extra(table, limit=10, **more)`, and the model sends `mode="evil"`): its value
  is then judged, and it runs in place of the constant.
- What the kernel's walk does not find, by design: an inner wrapper held where no
  attribute a callable names reaches it (a plain function or a lambda that names nothing
  as `__wrapped__`, a container, a slot, a wrapper built on its first use), listed in
  the changelog's 0.17.0 entry under "Still not found, by design"; and a chain of
  `__wrapped__` that comes back on itself where the link back is kept on a class, in a
  property or a slot, or answered by `__getattr__` (the 0.17.1 entry). And what a
  wrapper's body does, which no rule here reads (see "What the gate does not see").
- Not covered by round thirteen: MCP toolsets, durable execution, tools the provider
  runs, realtime sessions, `run_stream_events`, any Python but 3.12, and mutation
  testing of the gate.

**Open, as limits the differential states** (each is read by 0.2.2 and by 0.2.3, and
runs otherwise than judged; `tools/differential/pydantic_ai.py` counts any other stack
that does as a finding): a held wrapper that names nothing as `__wrapped__`, or that a
decorator keeps in an attribute of an object, where the kernel does not look; a
wrapper's own parameter that a held object runs at its default; a method decorator
that takes the object and does not hand it on (above, under "What the gate does not
see"), or that drops a positional argument in its body; a wrapper that restates the
function's parameters and passes them on in another order in its body; a
`functools.partial` that a pass-through holds in its closure and that names nothing as
what it wraps, which is read whatever it binds; a forwarding callable object the gate's
walk does not reach as an object (behind a forwarder named for another function, or as
its bound `__call__` under a cache named for another function), where a default of the
function under it runs; and a held wrapper that names nothing as `__wrapped__` and
passes the judged values on without the run context (`def inner(ctx, table, limit=10):
return fn(table, limit)`, held in the closure of a pass-through), which rule L does not
see, and which runs each one place off. A wrapper that drops the run context in its
body behind `*args` and `**kwargs` (`return fn(*args[1:], **kwargs)`) is read too; since
Pydantic AI hands the judged values in by keyword, its call fails with a `TypeError` and
nothing of the tool runs. A wrapper that restates the parameters and drops the context
is not open any more: since 0.2.3 with `recusal` 0.18.2 it is refused (the context
restating family above).

**Help make it better.** Read the code, test this adapter against your own stack and tell
us what you find. Reviews, bug reports and pull requests are all welcome:
[how to contribute](https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md), [open issues](https://github.com/philpaz/recusal/issues).
Please report a security gap [privately](https://github.com/philpaz/recusal/security/advisories/new), not in a public
issue.

## Compatibility

This package is outside the kernel's frozen perimeter (`STABILITY.md`, Integrations). Its
public names are the ones in `recusal_pydantic_ai.__all__`. When a Pydantic AI release
changes what the hook is handed, this package gets a release and the kernel does not.

A runnable offline demonstration, with a scripted model and no API key, is
[`examples/pydantic_ai_gate.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_gate.py)
and
[`examples/pydantic_ai_audit.py`](https://github.com/philpaz/recusal/blob/main/examples/pydantic_ai_audit.py).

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

- [Framework notes for Pydantic AI](https://github.com/philpaz/recusal/blob/main/docs/FRAMEWORKS.md#pydantic-ai):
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
