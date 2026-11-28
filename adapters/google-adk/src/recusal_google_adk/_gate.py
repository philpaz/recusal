"""The gate: one refusal function, and the two ways to attach it to a Google ADK agent.

The hook is the ADK's own. An ``LlmAgent`` runs its ``before_tool_callback`` immediately
before each tool call, with the tool, the arguments the tool will receive and the tool
context; a callback that returns a dict answers the call instead of running the tool.
``recusal_before_tool(policy)`` judges the call with ``recusal.decide`` and, on a refusal,
returns ``{"error": reason}`` so the model reads Recusal's reason on its next turn and the
tool never runs. Every call in a model turn is judged separately.

Two ways to attach it:

- ``gated_agent(agent, policy)`` returns a copy of the agent with the gate appended as the
  LAST before-tool callback, and gates its ``sub_agents`` and the agent behind every
  ``AgentTool`` the same way. Last, because callbacks run in order and a callback listed
  after the gate could change the arguments the gate judged; a callback listed before it
  that answers the call itself means the tool did not run.
- ``RecusalPlugin(policy)`` is the same gate as a runner plugin, for every agent the runner
  drives. Plugin callbacks run before any agent's callbacks, so the plugin cannot be placed
  after an agent's own ``before_tool_callback``, which could change the arguments the
  plugin judged. Its contract is therefore explicit: it judges a call only when nothing it
  cannot see runs after it, that is, when the executing agent carries no before-tool
  callback other than a Recusal gate and no plugin listed after it overrides
  ``before_tool_callback``; otherwise it refuses the call, naming the callback or plugin,
  and the fix. A call whose invocation context does not expose the executing agent is
  refused too.

What the callback cannot see, so ``gated_agent`` refuses rather than skips it:

- a ``code_executor`` on the agent: model-written code runs outside the tool path;
- a tool that is not a function, a ``FunctionTool`` or a plain ``AgentTool``: the built-in
  tools the model provider runs itself (``google_search``, ``url_context``, ...) never
  reach a callback, and toolsets (MCP, OpenAPI) cannot be judged; tools declared in
  ``generate_content_config`` run on the provider's side too;
- a ``sub_agent`` or an ``AgentTool`` whose agent is not itself gated: its tool calls run
  under its own callbacks, not the parent's (``gated_agent`` gates them recursively, and
  refuses an agent class it does not know how to gate);
- an ``LlmAgent`` subclass: it can add behavior the gate was not written for.
"""

from __future__ import annotations

import copy
import functools
import inspect
import re
import typing
from typing import TYPE_CHECKING, Any, Callable, List, Optional

from google.adk.agents import BaseAgent, LlmAgent
from google.adk.agents.llm.task._finish_task_tool import FinishTaskTool
from google.adk.agents.loop_agent import LoopAgent
from google.adk.agents.parallel_agent import ParallelAgent
from google.adk.agents.sequential_agent import SequentialAgent
from google.adk.plugins import BasePlugin
from google.adk.tools import AgentTool, BaseTool, FunctionTool, ToolContext
from google.adk.tools.agent_tool import _get_input_schema as _agent_input_schema
from google.adk.tools.base_toolset import BaseToolset
from google.adk.tools.load_artifacts_tool import LoadArtifactsTool
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.adk.tools.set_model_response_tool import SetModelResponseTool

from recusal import Finding, decide

# The refusals the kernel's walk makes by a class of its own. ``recusal`` 0.17.1, the
# floor, has every one of them; beside an older kernel the package fails at import rather
# than run.
from recusal.invocation import BoundArgumentKept as _BoundArgumentKept
from recusal.invocation import DeclaredSignature as _DeclaredSignature
from recusal.invocation import DispatchedAtCallTime as _DispatchedAtCallTime
from recusal.invocation import HiddenWrapper as _HiddenWrapper
from recusal.invocation import OpenDispatch as _OpenDispatch
from recusal.invocation import PartialMethodSignature as _PartialMethodSignature
from recusal.invocation import ProxiedCallable as _ProxiedCallable
from recusal.invocation import UnreadCache as _UnreadCache
from recusal.invocation import WeakProxy as _WeakProxy
from recusal.invocation import cache_target as _cache_target
from recusal.invocation import detached as _detached
from recusal.invocation import json_data as _json_data
from recusal.invocation import reached_callables as _reached_callables
from recusal.invocation import reached_parameters as _reached_parameters
from recusal.invocation import unsupported_signature as _unsupported_signature

if TYPE_CHECKING:
    from google.adk.agents.llm_agent import BeforeToolCallback

#: A Recusal policy: ``policy(tool_name, tool_input)`` returns a list of findings.
Policy = Callable[[str, dict], List[Any]]

#: Given the call's ``ToolContext``, the recording arguments ``decide`` takes for it
#: (``audit=``, ``surface=``, ``tool_use_id=``, ...). ``recusal_google_adk.recording``
#: builds one.
Recording = Callable[[Any], dict]

#: Workflow agents run no tools of their own; their ``sub_agents`` do. ``gated_agent``
#: gates those and leaves the workflow agent's own class alone.
_WORKFLOW_AGENTS = (SequentialAgent, ParallelAgent, LoopAgent)


#: The methods ``FunctionTool`` defines that do not take part in running a call: how the tool
#: is declared to the model, and a telemetry hook. ADK's own subclasses override only these
#: (``LongRunningFunctionTool``, ``TransferToAgentTool``, ``LoadMemoryTool``), besides
#: ``run_async`` (``AuthenticatedFunctionTool``, ``GoogleTool``, ``ComputerUseTool``), which
#: changes how the call runs and is refused.
_NOT_ON_THE_RUN_PATH = frozenset({"__init__", "_get_declaration", "_detect_error_in_response"})

#: Every other method ``FunctionTool`` defines prepares, filters, checks or runs the call
#: (``_preprocess_args_with_validation``, ``_prepare_invocation_args``,
#: ``check_require_confirmation``, ``_invoke_callable``, ``_run_generator_as_node``, ...). A
#: tool is supported only while each is ``FunctionTool``'s own, on its class and not set on
#: the object: an override of any of them can change the arguments after the policy judged
#: them. Read from ``FunctionTool`` itself, so a method added in a later ADK release is held
#: to the rule too.
_STOCK_LIFECYCLE = tuple(
    sorted(
        name
        for name, value in vars(FunctionTool).items()
        if callable(value) and name not in _NOT_ON_THE_RUN_PATH
    )
)


def _prepared(tool: Any, args: dict[str, Any]) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Prepare the invocation the tool will execute, in place, and return a detached copy
    for judgment; or ``(None, reason)`` when it cannot be prepared faithfully.

    Supported: a ``google.adk.tools.FunctionTool`` whose class keeps FunctionTool's own
    preparation and run methods (``_STOCK_LIFECYCLE``; the ADK's built-in subclasses do, a
    user subclass that overrides preprocessing does not) and whose parameters, outside the
    ones the ADK injects (``_ignore_params``),
    all carry a supported data annotation and JSON defaults. Omitted parameters are completed
    from the signature's defaults INTO the raw arguments, then validated against the
    function's types (``_always_validated``, whatever the ADK's own setting), so a default
    such as ``int = "100"`` is prepared exactly as explicit input would be; a ``None``
    default is written as ``None`` and not validated. The values are written back into
    ``args`` (the ADK calls the tool with this dict), the ADK's own validation must give
    them back exactly, and the policy judges a deep copy, so judged equals received. A
    validation failure is refused naming the parameter, without the SDK's text, which
    carries input values.
    """
    if not isinstance(tool, FunctionTool):
        return (
            None,
            f"only a google.adk.tools.FunctionTool can be judged, not {type(tool).__name__}",
        )
    why = _unstock_function_tool(tool)
    if why is not None:
        return None, why
    func = tool.func
    skip = tuple(getattr(tool, "_ignore_params", ()) or ())
    why = _unsupported_signature(func, skip)
    if why is not None:
        return None, _signature_reason(func, why, skip)
    why = _kind_mismatch(func, skip) or _object_past_a_wrapper(func, skip)
    if why is not None:
        return None, why
    parameters = inspect.signature(func).parameters
    raw: dict[str, Any] = {}
    # A parameter whose default is ``None`` (``region: str = None``) and that the call
    # leaves out, or sets to ``null``, is judged as ``None`` and not validated against its
    # type (``None`` would fail ``str``, though the ADK runs the call). It is left for
    # Python to fill when every callable the call reaches that names it declares ``None``
    # too, so ``None`` is what runs (a ``validate_call`` function then keeps its own
    # unvalidated default). When one declares another default (a wrapper with a default of
    # its own) it is written as ``None`` explicitly, so that default never applies.
    none_defaults: list[str] = []
    for name, parameter in parameters.items():
        if name in skip:
            continue
        if name in args:
            if args[name] is None and parameter.default is None:
                none_defaults.append(name)
            continue
        if parameter.default is parameter.empty:
            return None, f"required parameter `{name}` was not supplied"
        if parameter.default is None:
            none_defaults.append(name)
            continue
        raw[name] = copy.deepcopy(parameter.default)
    unknown = sorted(k for k in args if k not in parameters)
    if unknown:
        return None, f"unknown parameter(s) {unknown!r}"
    # a parameter the ADK fills itself (``tool_context``, ``input_stream``) is not the
    # model's to set: the tool receives the ADK's value, or outside a live run the model's
    # unchecked one, and the policy would judge something else
    injected = sorted(k for k in args if k in skip)
    if injected:
        return None, f"the call sets {injected!r}, which the ADK fills itself"
    raw.update({k: v for k, v in args.items() if k not in none_defaults})
    converted, errors = _always_validated(tool, raw)
    if errors:
        # the parameter names, never the values (the ADK's own text carries the input)
        named = sorted({m.group(1) for e in errors if (m := _ERROR_PARAMETER.match(e))})
        which = f": {', '.join(f'`{n}`' for n in named)}" if named else ""
        return None, (
            f"{len(errors)} argument(s) do not validate against the tool's parameters{which}"
        )
    # ``run_async`` validates the dict the gate writes once more before the function runs.
    # Judge only arguments that are plain JSON data and that this validation gives back
    # exactly, type for type: whatever the validation does to them has then been applied,
    # and applying it again changes nothing
    explicit = _none_defaults_to_write(func, none_defaults, skip)
    written = {**converted, **{name: None for name in explicit}}
    again, errors = tool._preprocess_args_with_validation(copy.deepcopy(written))
    if errors:
        named = sorted({m.group(1) for e in errors if (m := _ERROR_PARAMETER.match(e))})
        if named and set(named) <= set(none_defaults):
            # only with the ADK's FUNCTION_TOOL_ARG_VALIDATION on, which checks every key
            return None, (
                "the ADK's own validation refuses None for "
                + ", ".join(f"`{n}`" for n in named)
                + "; declare the parameter Optional"
            )
    if errors or not _json_data(written) or not _identical(again, written):
        return None, (
            "the tool's validation does not give back the arguments it validated, so the "
            "gate cannot say what would run"
        )
    args.clear()
    args.update(written)
    judged = copy.deepcopy(written)
    judged.update({name: None for name in none_defaults})
    return judged, None


# --- the reasons for what the kernel's walk refuses ----------------------------------------
#
# How the ADK calls a tool, which the reasons below rely on: ``FunctionTool.run_async``
# hands the prepared dict to ``_invoke_callable``, which calls ``target(**kwargs)``
# (``google/adk/utils/_sync_runner.py``, in ``_invoke_callable`` and in the sync runner
# it can be given), and so does a generator tool run as a node
# (``google/adk/workflow/_function_node.py``, ``self._func(**kwargs)``). Every argument is
# passed by keyword; ``_make_keyword_compatible`` turns a keyword back into a position only
# for a parameter that is positional-only, which this gate refuses on the tool. So where
# the kernel's walk says that a call by keyword fails and one by position runs each
# value one place off, a call the ADK makes fails.

#: How every reason that says what to write ends. Each reason's advice removes the cause;
#: this says why calling the refused function from a plain function does not.
_BODY_NOT_READ = (
    "The gate reads a plain function's parameters and never its body, so a plain function "
    "that calls the refused one is gated with the cause still inside it."
)

#: Where a reason advises a plain function that calls another: that one must be a function
#: the gate accepts by itself, or the plain function calls it with its cause still inside.
_ACCEPTED_ALONE = (
    "where that function is one this gate accepts when it is the tool itself (give it to "
    "the agent alone and call it once: it must not be refused), and not a decorated "
    "function or object the gate refuses, whose cause would run inside the plain function "
    "unjudged."
)

#: For a reason that quotes the kernel's text for a bound argument (``HiddenWrapper``,
#: ``BoundArgumentKept``): that text can end with the advice to take the argument under
#: the name the function has for that place and hand it on by position. Where another
#: wrapper on the way keeps the object (a method decorator that does not pass ``self``
#: on), the tool so rewritten is read and gated, and called by keyword, as the ADK calls
#: it, it raises ``TypeError``; a framework that calls by position runs it with every
#: judged value one place off. The gate's own advice, which comes first, does not depend
#: on that, so the note comes before the kernel's text.
_KERNEL_ADVICE = (
    "The kernel's report below ends with advice of its own. Where it is to take the "
    "argument under the name the function has for that place and hand it on by position, "
    "it removes the cause only where no other wrapper on the way keeps the object (a "
    "method decorator that does not pass `self` on): where one does, the tool so written "
    "is gated and does not run as judged (called by keyword, as the ADK calls a tool, it "
    "raises a TypeError; called by position, it runs every judged value one place off). "
    "And where the wrapper so written is one a decorator holds and calls with a method's "
    "object, this gate refuses it in turn, as a held wrapper that names the object's "
    "place. So follow the advice above. " + _BODY_NOT_READ
)

#: For the kernel walk's ``HiddenWrapper`` that is not an ``UnreadCache``. The kernel's own
#: text goes in the braces: a parameter of the held wrapper that the tool does not declare,
#: a parameter the tool declares that the held wrapper takes itself or in another place, a
#: bound argument the held wrapper takes under another name than the function it hands
#: the call to, or only that the way from the held wrapper to the function could not be
#: judged. It names a parameter at most, never a value.
_HIDDEN_WRAPPER = (
    "a decorator on the function this tool runs holds a second wrapper of it that the gate "
    "does not follow (in its closure, a global it names or an attribute of the decorator "
    "object, and not reached through `__wrapped__`), so that wrapper is not read as one "
    "applied directly is, and the function could run with a value no policy judged. "
    "Remove the cause from the wrapper the decorator holds: give it no parameter of its "
    "own (pass such a value explicitly in its body, and take the object of a method in "
    "`*args` with the rest), give it the tool's parameters in the tool's order or as "
    "keyword-only ones and have it hand each on to the function, the object of a method "
    "with them, and hold no single-dispatch function, weak proxy or cache named "
    "again on its way to the function; or give the agent the function itself as the tool, "
    "without the decorator. " + _KERNEL_ADVICE + " The kernel's walk reports: {}."
)

#: For the kernel walk's ``UnreadCache``, which is a ``HiddenWrapper`` and is asked first.
#: True of both of its texts: the cache names a function, or nothing, as ``__wrapped__``.
_UNREAD_CACHE = (
    "a `functools.lru_cache` wrapper on the way to the function this tool runs cannot be "
    "read: which function the cache calls cannot be told from what the cache refers to, "
    "and that need not be the function it names as `__wrapped__`, so a wrapper with a "
    "parameter of its own could run under the cache with a value no policy judged. Give "
    "the agent the function itself as the tool, without the cache and without the "
    "decorator that applies it. " + _BODY_NOT_READ
)

#: For the kernel walk's ``DispatchedAtCallTime``.
_DISPATCHED = (
    "the function this tool runs is, or runs through, a single-dispatch function "
    "(`functools.singledispatch` or `singledispatchmethod`) with an implementation "
    "registered beside its base one or in its place: the implementation that runs is "
    "chosen at call time by the type of an argument, and each has parameters and defaults "
    "of its own, so the gate cannot tie a call to the function that will run. Give the "
    "agent one plain function as the tool, with the code of each implementation in its "
    "own body under a branch on the type of the argument (`if isinstance(...)`), and no "
    "single-dispatch function. " + _BODY_NOT_READ
)

#: For the kernel walk's ``OpenDispatch``: a class of its own, and not a
#: ``DispatchedAtCallTime``, so this does not say that an implementation is registered.
_OPEN_DISPATCH = (
    "the function this tool runs is, or runs through, a single-dispatch function "
    "(`functools.singledispatch` or `singledispatchmethod`) that has nothing registered "
    "but its base. It runs that base now, but an implementation can be registered on it "
    "at any moment, also after the gate checked a call and before it runs (by another call "
    "of the same model turn, or by a wrapper on its first use), and would then run for the "
    "judged call, with any parameter of its own at a default no policy judged. Where "
    "nothing is to be registered on it, give the agent the base function itself as the "
    "tool (the dispatcher names it as `__wrapped__`); otherwise one plain function, with "
    "the code of each implementation in its own body under a branch on the type of the "
    "argument. " + _BODY_NOT_READ
)

#: For the kernel walk's ``PartialMethodSignature``.
_PARTIALMETHOD = (
    "the function this tool runs is a `functools.partialmethod` over a callable that does "
    "not bind as a method (a callable object, a class-based decorator), or a wrapper of "
    "one: the signature it shows is that of what the partialmethod binds, less what it "
    "binds, and not its own, so what runs under it cannot be read. Write the method out "
    "in place of the partialmethod: the work of the callable it holds in the method's own "
    "body, and the values it binds as defaults of the method's own parameters (`def "
    "export(self, sql: str, force: bool = False)` in place of `export = "
    "functools.partialmethod(run, force=False)`), with no call to that callable, and give "
    "the agent that method. " + _BODY_NOT_READ
)

#: For the kernel walk's ``WeakProxy``, a ``ProxiedCallable`` and asked first.
_WEAK_PROXY = (
    "the function this tool runs is, or runs through, a `weakref.proxy`: a proxy shows the "
    "attributes and the class of the object it stands for and is not that object, so the "
    "gate cannot tell what a call to it runs (a cache named again for another function, a "
    "single-dispatch function and what a wrapper holds are each told by the type of the "
    "callable itself). A tool refused for this may run correctly: a proxy of a plain "
    "function under a decorator that hands its arguments on does. Put the object the "
    "proxy stands for in its place, so that nothing on the way to the function is a "
    "proxy. " + _BODY_NOT_READ
)

#: For the kernel walk's ``ProxiedCallable`` that is not a ``WeakProxy``: a callable on the
#: way answers for ``__wrapped__`` without holding one, or shows another class than its
#: own. The kernel's own text goes in the braces, whole: it says which was found, names no
#: value, and ends with advice that removes the cause (a ``__wrapped__`` of its own, every
#: argument handed on, or what it calls given itself), so no note comes before it.
_PROXIED_CALLABLE = (
    "a callable on the way to the function this tool runs answers for another object (it "
    "answers for `__wrapped__` without holding one, as a proxy or a class-based decorator "
    "that hands every attribute on with `__getattr__` does, or it shows another class "
    "than its own), so the gate cannot tell what a call to it runs. A tool refused for "
    "this may run correctly. A class-based decorator that keeps the function in an "
    "attribute and hands the other attributes on with `__getattr__` is read once it holds "
    "`__wrapped__` itself: call `functools.update_wrapper(self, fn)` in its `__init__`. "
    "For any other such object, give the agent the function it calls itself as the tool. "
    + _BODY_NOT_READ
    + " The kernel's walk reports: {}."
)

#: For the kernel walk's ``BoundArgumentKept``. The kernel's own text goes in the braces,
#: whole: it names one parameter, or two where a wrapper took the bound argument under a
#: name, never a value, and it can end with the advice ``_KERNEL_ADVICE`` qualifies.
_BOUND_ARGUMENT_KEPT = (
    "a wrapper on the way to the function this tool runs is handed a bound argument (the "
    "object of a method, or a positional argument of a `functools.partial`), and the gate "
    "cannot tell from the wrapper's signature whether it passes that argument on, keeps "
    "it or passes a value of its own in its place, so it cannot tell which parameter of "
    "the function each judged value fills. A tool refused for this may run correctly. "
    "Give the agent the function itself as the tool; or write the method without "
    "`functools.wraps`, naming the parameters the tool takes in its own signature, and "
    "pass them on to the function by keyword, "
    + _ACCEPTED_ALONE
    + " "
    + _KERNEL_ADVICE
    + " The kernel's walk reports: {}."
)

#: What each declared signature is, by the attribute the kernel's walk found
#: (``DeclaredSignature.declared``), and what removes it.
_DECLARED = {
    "__signature__": (
        "carries a `__signature__` attribute, whatever its value",
        "Delete the `__signature__`",
    ),
    "__text_signature__": (
        "carries a `__text_signature__` that is not the interpreter's own",
        "Delete the `__text_signature__`",
    ),
    "__code__": (
        "is a callable object that shows a `__code__` and names nothing as `__wrapped__`",
        "Give the object a `__wrapped__` that names the function it calls "
        "(`functools.update_wrapper(self, fn)` in its `__init__`)",
    ),
}


def _declared_reason(refused: BaseException) -> str:
    """The reason for a ``DeclaredSignature``, naming the attribute the kernel found. One
    raised without it (as code written for ``recusal`` 0.16.0 raises it) is a declared
    signature of no named kind."""
    found = _DECLARED.get(getattr(refused, "declared", None) or "")
    what, undo = found or (
        "declares a signature of its own",
        "Remove the declaration",
    )
    return (
        f"the function this tool runs, or a callable on the way to it, {what}. "
        "`inspect.signature` can read such a declaration in place of the parameters Python "
        "binds, and which ones it reads differs between Python versions, so the kernel's "
        "walk relies on none: it refuses each, also where this Python would not read it and "
        "where it matches the real parameters. A tool refused for this may run correctly. "
        f"{undo}, so that the parameters Python binds are what is read. {_BODY_NOT_READ}"
    )


#: For the ``ValueError`` the kernel's walk raises for an object whose class defines
#: ``__get__`` (no class of its own; told by being, word for word, what
#: ``unsupported_signature`` reported).
_DESCRIPTOR = (
    "a callable on the way to the function this tool runs is an object whose class defines "
    "`__get__` (a class-based decorator that binds as a method, such as "
    "`cachetools.cached`, or a `staticmethod` object called as a method): "
    "`inspect.signature` reads such an object as a built-in and shows no parameters for "
    "it, so what it runs cannot be read. Give its class no `__get__` and call "
    "`functools.update_wrapper(self, fn)` in its `__init__`, so that its `__call__` and "
    "what it wraps are read; or give the agent the function it decorates itself as the "
    "tool. " + _BODY_NOT_READ
)

#: The kernel walk's own message for a stack it stops reading.
_WALK_LIMIT = "too many wrappers to inspect"

_TOO_MANY_WRAPPERS = (
    "the function this tool runs is under more wrappers than the kernel's walk reads, so "
    "the functions under them cannot be read. Take wrappers off the function until the "
    "walk reads them all, or give the agent the function itself as the tool. " + _BODY_NOT_READ
)

#: For a tool that is a ``functools.partial``: ``typing.get_type_hints`` raises for one
#: before Python 3.14 and finds no annotation on one from 3.14, so the kernel's
#: ``unsupported_signature`` cannot read the types of its parameters.
_PARTIAL_TOOL = (
    "the tool is a `functools.partial`, and the types of its parameters cannot be read "
    "from one, so its arguments cannot be validated and judged. Give the agent a plain "
    "function as the tool, with the parameters the partial leaves, annotated, and the "
    "values the partial binds handed on by that function itself to the function the "
    "partial is of, " + _ACCEPTED_ALONE + " " + _BODY_NOT_READ
)

#: For anything else the kernel's ``unsupported_signature`` reports as "its signature
#: cannot be inspected": ``inspect.signature`` or ``typing.get_type_hints`` raised for the
#: tool, or the code of a callable on the way raised while the walk read it.
_UNINSPECTABLE = (
    "the tool, or a callable on the way to the function it runs, cannot be inspected: "
    "`inspect.signature` or `typing.get_type_hints` raises for it (an annotation that "
    "names nothing that exists, say), or its own code raised while it was read, so the "
    "parameters the call reaches and their types cannot be told. Give the agent the "
    "function itself as the tool, with annotations `typing.get_type_hints` resolves, and "
    "without the callable that could not be read on the way to it. " + _BODY_NOT_READ
)

#: What the kernel's ``unsupported_signature`` reports where its walk raised something it
#: names by no class, and for a ``DeclaredSignature``.
_KERNEL_UNINSPECTABLE = "its signature cannot be inspected"
_KERNEL_DECLARED = "it declares a signature that is not its own"


def _walk_reason(refused: BaseException) -> str:
    """The reason for a refusal the kernel's walk makes by a class of its own. The
    subclasses are asked before their bases (``UnreadCache`` before ``HiddenWrapper``,
    ``WeakProxy`` before ``ProxiedCallable``)."""
    if isinstance(refused, _DeclaredSignature):
        return _declared_reason(refused)
    if isinstance(refused, _UnreadCache):
        return _UNREAD_CACHE
    if isinstance(refused, _HiddenWrapper):
        return _HIDDEN_WRAPPER.format(refused)
    if isinstance(refused, _DispatchedAtCallTime):
        return _DISPATCHED
    if isinstance(refused, _OpenDispatch):
        return _OPEN_DISPATCH
    if isinstance(refused, _PartialMethodSignature):
        return _PARTIALMETHOD
    if isinstance(refused, _WeakProxy):
        return _WEAK_PROXY
    if isinstance(refused, _ProxiedCallable):
        return _PROXIED_CALLABLE.format(refused)
    if isinstance(refused, _BoundArgumentKept):
        return _BOUND_ARGUMENT_KEPT.format(refused)
    raise TypeError(f"not a refusal of the kernel's walk: {type(refused).__name__}")


#: The classes :func:`_walk_reason` gives a reason for.
_WALK_REFUSALS = (
    _DeclaredSignature,
    _HiddenWrapper,
    _DispatchedAtCallTime,
    _OpenDispatch,
    _PartialMethodSignature,
    _ProxiedCallable,
    _BoundArgumentKept,
)


#: The object ``functools.lru_cache`` returns.
_LRU_WRAPPER = type(functools.lru_cache(maxsize=None)(lambda: None))


def _positional(parameter: Any) -> bool:
    return parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)


def _named(parameter: Any) -> bool:
    """A parameter a wrapper takes by name: any kind but ``*args`` and ``**kwargs``."""
    return parameter.kind not in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)


def _keeps_nothing(callable_: Any) -> bool:
    """A ``functools.lru_cache`` wrapper that calls the function it names: its level is a
    copy of the one under it, and it hands every argument on. A cache named again for
    another function is the wrapper it calls, and counts as that one."""
    function = getattr(callable_, "__func__", callable_)
    if type(function) is not _LRU_WRAPPER:
        return False
    try:
        return bool(_cache_target(function) is getattr(function, "__wrapped__", None))
    except Exception:  # noqa: BLE001, a cache that cannot be told counts as a wrapper
        return False


#: For a method whose wrapper names the method's parameters itself and takes the object
#: in the place of the method's own (``_object_past_a_wrapper``).
_OBJECT_PAST_A_WRAPPER = (
    "a decorator on this method takes the method's object in the place of `{held}` and "
    "names the method's other parameters itself ({names}). The ADK passes the judged "
    "values to it by keyword, and whether its body hands the object on, or passes those "
    "values on by position without it, cannot be read from its signature: in the second "
    "case each value runs one parameter off (the first as `{held}`), and `{last}`, which "
    "has a default, runs at it, a value no policy judged. So the tool is refused, whichever "
    "it does; a wrapper that hands the object on is refused too, although it runs "
    "correctly. Write the decorator's wrapper with `*args` and `**kwargs` after the object "
    "and hand them on with it (`def wrapper(self, *args, **kwargs): return fn(self, *args, "
    "**kwargs)`), or give the agent the method without that decorator. " + _BODY_NOT_READ
)

#: For a method whose function under such a wrapper does not take the object as a plain
#: positional parameter with no default, or takes more by position after it.
_OBJECT_UNPLACED = (
    "a decorator on this method names a parameter of the method's own and takes the "
    "method's object in the place of `{held}`, and the method's function {how}, so "
    "whether the object reaches `{held}` or the function runs on another value there "
    "depends on the wrapper's body, which cannot be read. Write the decorator's wrapper "
    "with `*args` and `**kwargs` after the object and hand them on with it (`def "
    "wrapper(self, *args, **kwargs): return fn(self, *args, **kwargs)`), or give the agent "
    "the method without that decorator. " + _BODY_NOT_READ
)


#: For a method whose decorator holds a second wrapper that takes the object under the
#: method's own name and names parameters of its own. The kernel's text, from the walk of
#: the method's function with the object unbound, goes in the braces.
_HELD_OBJECT = (
    "a decorator on this method holds a second wrapper of it (in its closure, a global it "
    "names or an attribute of the decorator object) and calls it with the method's "
    "object, and that held wrapper takes the object under the method's own name and "
    "names parameters itself. Whether it hands the object on, or passes the values it "
    "names on without it, so that each runs one parameter off, cannot be read from its "
    "signature, so the tool is refused, whichever it does; one that hands the object on "
    "is refused too, although it runs correctly, also one that takes only `*args` and "
    "`**kwargs` after the object. Give the held wrapper `*args` and `**kwargs` alone, the "
    "object taken in `*args` with the rest and handed on (`def inner(*args, **kwargs): "
    "return fn(*args, **kwargs)`), or give the agent the method without that decorator. "
    + _BODY_NOT_READ
    + " The kernel's walk of the "
    "method's function, with the object unbound, reports: {}."
)


#: For a method whose decorator holds a wrapper of it that takes the object under the
#: method's own name and names parameters after it, whatever the decorator's own wrapper
#: takes (``_held_naming_the_object``).
_HELD_NAMING = (
    "a decorator on this method holds a second wrapper of it (in its closure, a global it "
    "names or an attribute of the decorator object) that takes the method's object as "
    "`{held}`, the method's own name for it, and names parameters after it itself "
    "({names}). Whether that wrapper hands the object on, or passes those values on "
    "without it, so that each runs one parameter off, cannot be read from its signature, "
    "so the tool is refused, whichever it does; one that hands the object on is refused "
    "too, although it runs correctly. Give the held wrapper `*args` and `**kwargs` alone, "
    "the object taken in `*args` with the rest and handed on (`def inner(*args, "
    "**kwargs): return fn(*args, **kwargs)`), or give the agent the method without that "
    "decorator. " + _BODY_NOT_READ
)


def _held_values(callable_: Any) -> list:
    """What a wrapper holds where the kernel's walk looks for a held wrapper: its closure,
    the module globals its code names, and, for a callable object, its own attributes.
    Read without calling anything."""
    function = getattr(callable_, "__func__", callable_)
    found: list = []
    if inspect.isfunction(function):
        for cell in function.__closure__ or ():
            try:
                found.append(cell.cell_contents)
            except ValueError:  # an empty cell
                continue
        namespace = function.__globals__
        found.extend(namespace[name] for name in function.__code__.co_names if name in namespace)
    else:
        own = getattr(function, "__dict__", None)
        if type(own) is dict:
            found.extend(own.values())
    return found


def _walked_ids(callables: list) -> set:
    """The ids of what the walk stands on or steps through: each callable, the function of
    a method, what it names as ``__wrapped__``, and what a ``functools.lru_cache`` wrapper
    calls."""
    walked: set = set()
    for callable_ in callables:
        function = getattr(callable_, "__func__", callable_)
        walked.update((id(callable_), id(function)))
        wrapped = getattr(function, "__dict__", {}).get("__wrapped__")
        if wrapped is not None:
            walked.add(id(wrapped))
        if type(function) is _LRU_WRAPPER:
            try:
                walked.add(id(_cache_target(function)))
            except Exception:  # noqa: BLE001, a cache that cannot be told adds nothing
                pass
    return walked


def _held_naming_the_object(callables: list, place: Optional[str]) -> Optional[str]:
    """The names after the object of a held wrapper that takes a method's object under the
    method's own name for it, among what the callables the walk stands on hold; or None.

    The kernel's walk reads such a held wrapper by design, as handing the object on, both
    under ``outer(self, *a, **k)`` (where the walk of the method's function with the
    object unbound refuses it, ``_HELD_OBJECT``) and under a plain ``outer(*a, **k)``,
    which that walk reads too: ``inner = named_drop(f)`` held by ``@functools.wraps(f) def
    outer(*a, **k): return inner(*a, **k)`` was gated and ran ``self='ACCT'``,
    ``account=55``, ``amount='MEMO'``. A held value counts where it names what it wraps
    (``__wrapped__`` in its own dictionary, as ``functools.wraps`` leaves it), as the
    kernel's held rule counts it. What it holds in other ways is the kernel's stated
    limit.

    What the walk itself stands on or steps through is not a held wrapper and is passed
    over: a ``functools.wraps`` wrapper's closure, and a cache's own dictionary, hold the
    function they wrap, which is the next level of the walk and is judged there. Every
    other held ``functools.wraps`` wrapper counts, whatever it wraps, and so does what it
    holds and names in turn: this fails closed, and refuses a decorator whose body merely
    names an unrelated module-level ``functools.wraps`` function that takes the object's
    name (refused although it runs correctly; the package page says so)."""
    if place is None:
        return None
    walked = _walked_ids(callables)
    pending = [value for callable_ in callables for value in _held_values(callable_)]
    seen: set = set()
    while pending and len(seen) < _HELD_LIMIT:
        value = pending.pop()
        own = getattr(value, "__dict__", None)
        if id(value) in seen or not callable(value) or type(own) is not dict:
            continue
        seen.add(id(value))
        if "__wrapped__" not in own or id(value) in walked:
            continue
        # what a held wrapper holds in turn, and what it names, is looked at too: a
        # decorator that holds ``middle = wraps(inner)(lambda *a, **k: inner(*a, **k))``,
        # which holds the named drop ``inner``, ran one place off
        pending.extend(_held_values(value))
        pending.append(own["__wrapped__"])
        try:
            parameters = list(inspect.signature(value, follow_wrapped=False).parameters.values())
        except (TypeError, ValueError):
            continue
        if not parameters or parameters[0].name != place or not _positional(parameters[0]):
            continue
        after = [parameter for parameter in parameters[1:] if _named(parameter)]
        if after:
            return ", ".join(f"`{parameter.name}`" for parameter in after)
    if pending:
        # the bound was reached with values still to look at: what they hold was not
        # read, so the tool is refused rather than accepted
        return _HELD_UNREAD
    return None


#: How many held values ``_held_naming_the_object`` looks at, as the kernel's walk bounds
#: what it reads.
_HELD_LIMIT = 512

#: Returned by ``_held_naming_the_object`` where it stopped at ``_HELD_LIMIT`` with values
#: still to look at.
_HELD_UNREAD = "\0held values not read\0"

#: For a method whose decorators hold more callables than ``_HELD_LIMIT``.
_HELD_TOO_MANY = (
    "a decorator on this method holds, or its code names, more than "
    f"{_HELD_LIMIT} callables, so not all of what it holds could be read for a second "
    "wrapper that takes the method's object and passes the values on without it. The "
    "tool is refused, although it may run correctly. Keep the decorator's own code to "
    "the wrappers it calls, or give the agent the method without that decorator. "
    + _BODY_NOT_READ
)


#: For a wrapper that takes a parameter of the function under another kind than the
#: function's (``_kind_mismatch``), the rule ``recusal-pydantic-ai`` has.
_KIND_MISMATCH = (
    "a wrapper on the way to the function this tool runs takes `{name}` as a {theirs} "
    "parameter where the function takes it as a {kind} one. The ADK hands the wrapper "
    "every value by keyword, and whether its body passes them on in the places the "
    "function has for them cannot be read from a signature whose kinds differ from the "
    "function's: on a method, such a wrapper that drops the object ran each value one "
    "parameter off. So the tool is refused, whatever the body does; a wrapper that hands "
    "each value on correctly is refused too, although it runs correctly. Give the wrapper "
    "the function's parameters with the function's own kinds, or only `*args` and "
    "`**kwargs`. " + _BODY_NOT_READ
)


def _kind_mismatch(func: Any, skip: tuple = ()) -> Optional[str]:
    """Why a wrapper among the callables the kernel's walk stands on names a parameter of
    the innermost function under another kind than the function's, or None. A cache that
    calls the function it names keeps nothing and is not asked."""
    try:
        levels = _reached_parameters(func, skip)
        callables = _reached_callables(func, skip)
    except Exception:  # noqa: BLE001, the kernel's own refusal is given before this
        return None
    if len(levels) < 2 or len(levels) != len(callables):
        return None
    function = levels[-1]
    for level, callable_ in zip(levels[:-1], callables[:-1]):
        if _keeps_nothing(callable_):
            continue
        for parameter in level.values():
            if not _named(parameter) or parameter.name in skip:
                continue
            other = function.get(parameter.name)
            if other is not None and other.kind is not parameter.kind:
                return _KIND_MISMATCH.format(
                    name=parameter.name,
                    theirs=parameter.kind.description,
                    kind=other.kind.description,
                )
    return None


def _object_place(method: Any) -> Optional[str]:
    """The name of the place a bound method's object fills, as ``inspect.signature`` reads
    the method's function (through ``__wrapped__``), or None."""
    try:
        first = next(iter(inspect.signature(method.__func__).parameters.values()), None)
    except Exception:  # noqa: BLE001, no place to name
        return None
    return first.name if first is not None else None


def _object_past_a_wrapper(func: Any, skip: tuple = ()) -> Optional[str]:
    """Why a method's object may not reach the place the walk reads it in, or None.

    The rule of ``recusal-pydantic-ai`` for the object of a bound method past a wrapper
    that names a positional parameter, made for a call by keyword. The kernel's walk reads
    the object of a method as filling its function's leading parameter, under every
    wrapper, and states as read by design a wrapper that takes it under that very name
    and passes the rest on by position in its body (``def wrapper(self, table,
    limit=10): return fn(table, limit)``): the ADK calls that wrapper by keyword, its
    named parameters take the judged values, and the body ran ``fn(self="t", table=5,
    limit=10)`` for judged ``{table: "t", limit: 5}``. From the signature such a wrapper
    cannot be told from one that hands the object on.

    Asked of every bound method among the callables the kernel's walk stands on, where a
    wrapper under the method (one with parameters of its own: a cache that calls the
    function it names keeps nothing) names a positional parameter. Refused where the
    method's function takes its object otherwise than as a positional parameter with no
    default, takes more by position after it, or where the values a wrapper names after
    the object could move up a place and leave a parameter with a default to fill: a
    wrapper that names ``n`` positional parameters after the object can pass ``n`` values
    on by position, and the ``n``-th positional parameter of the function after its
    object is the one they would leave. Where it has no default, a wrapper that kept the
    object fails the call, and nothing runs. An ordinary method decorator (``def
    wrapper(self, *args, **kwargs)``) names none after the object and is read."""
    try:
        stood = _reached_callables(func, skip)
    except Exception:  # noqa: BLE001, the kernel's own refusal is given before this
        return None
    seen: set = set()
    for step in stood:
        if not inspect.ismethod(step) or id(step.__func__) in seen:
            continue
        seen.add(id(step.__func__))
        try:
            levels = _reached_parameters(step.__func__, skip)
            under = _reached_callables(step.__func__, skip)
        except _UnreadCache:
            continue  # the walk of the method itself refuses it, or reads it, already
        except _HiddenWrapper as refused:
            # walked as the function, with the object unbound, a wrapper the method's
            # decorator holds takes the object's place under its own name
            # (``outer(self, *a, **k)`` calling a held ``inner(self, account, ...)``): the
            # walk of the bound method reads that place as the object's, handed on, which
            # the held wrapper's signature cannot show. Only where the walk names that
            # place: a held wrapper with the tool's parameters and no object's place,
            # under a decorator that keeps the object, is read as the bound walk reads it
            if str(refused).startswith(f"`{_object_place(step)}` "):
                return _HELD_OBJECT.format(refused)
            continue
        except Exception:  # noqa: BLE001, read as the kernel reads the tool
            continue
        place = _object_place(step)
        named = _held_naming_the_object(under, place)
        if named is _HELD_UNREAD:
            return _HELD_TOO_MANY
        if named is not None:
            return _HELD_NAMING.format(held=place, names=named)
        if len(levels) < 2 or len(levels) != len(under):
            continue
        wrappers = [
            list(level.values())
            for level, callable_ in zip(levels[:-1], under[:-1])
            if not _keeps_nothing(callable_)
        ]
        naming = [level for level in wrappers if level and _positional(level[0])]
        if not naming:
            continue
        inner = list(levels[-1].values())
        if not inner:
            continue
        held = inner[0]
        if not _positional(held) or held.default is not held.empty:
            how = "takes it with a default, or not by position"
            return _OBJECT_UNPLACED.format(held=held.name, how=how)
        later = [parameter for parameter in inner[1:] if _positional(parameter)]
        for parameter in inner[1:]:
            if parameter.kind in (parameter.VAR_POSITIONAL, parameter.POSITIONAL_ONLY):
                how = f"takes `{parameter.name}` by position after it as well"
                return _OBJECT_UNPLACED.format(held=held.name, how=how)
        # every name a wrapper takes after the object can be passed on by position in its
        # body, a keyword-only one too: ``def w(self, *, account, amount=7): return
        # f(account, amount)`` drops the object as ``def w(self, account, amount=7)`` does
        reach = max(sum(map(_named, level[1:])) for level in naming)
        reach = min(reach, len(later))
        if reach and later[reach - 1].default is not inspect.Parameter.empty:
            names = ", ".join(f"`{parameter.name}`" for parameter in later[:reach])
            return _OBJECT_PAST_A_WRAPPER.format(
                held=held.name, names=names, last=later[reach - 1].name
            )
    return None


#: Said after the reason for a declared signature where the tool's annotations cannot be
#: resolved either.
_HINTS_TOO = (
    "The types of its parameters cannot be read either: `typing.get_type_hints` raises "
    "for it (an annotation that names nothing that exists, say). Give it annotations "
    "`typing.get_type_hints` resolves as well."
)


def _hints_read(func: Any) -> bool:
    """Whether ``typing.get_type_hints`` reads the tool's annotations, as the kernel's
    ``unsupported_signature`` asks it to."""
    try:
        typing.get_type_hints(func, include_extras=True)
    except Exception:  # noqa: BLE001, any failure is the answer
        return False
    return True


def _signature_reason(func: Any, why: str, skip: tuple = ()) -> str:
    """The reason for a tool whose signature the kernel's ``unsupported_signature``
    refuses with ``why``.

    That function reports a refusal of the walk as text. So the walk is made once more,
    for a tool refused already, and where what it raises is, word for word, what ``why``
    says (or, for a ``DeclaredSignature``, the one sentence ``unsupported_signature`` gives
    every one), the reason is this gate's own for that class: what was found, why it is
    refused, and what to write instead. The same for the two refusals the walk makes by a
    plain ``ValueError`` (a class-based decorator that is a descriptor, a stack it stops
    reading), and for what ``unsupported_signature`` cannot inspect. Every other reason is
    about a parameter of the signature and is the kernel's, in parentheses: "its signature
    cannot be judged (`x` is variadic; ...)"."""
    raised: Optional[BaseException] = None
    try:
        _reached_parameters(func, skip)
    except Exception as refusal:  # noqa: BLE001, refused already; only its words are asked
        raised = refusal
    if isinstance(raised, _DeclaredSignature) and why in (_KERNEL_DECLARED, _KERNEL_UNINSPECTABLE):
        # the second where ``inspect.signature`` or ``typing.get_type_hints`` raised for
        # the tool: where the second did, the declaration is not the only cause, and the
        # reason says both, so that removing the declaration is not the last step
        reason = _walk_reason(raised)
        if why == _KERNEL_UNINSPECTABLE and not _hints_read(func):
            reason += " " + _HINTS_TOO
        return reason
    if isinstance(raised, _WALK_REFUSALS) and str(raised) == why:
        return _walk_reason(raised)
    if raised is not None and type(raised) is ValueError and str(raised) == why:
        return _DESCRIPTOR  # the one plain ``ValueError`` it reports in its own words
    if why == _KERNEL_UNINSPECTABLE:
        if raised is not None and str(raised) == _WALK_LIMIT:
            return _TOO_MANY_WRAPPERS
        if isinstance(func, functools.partial):
            return _PARTIAL_TOOL
        return _UNINSPECTABLE
    return f"its signature cannot be judged ({why})"


def _none_defaults_to_write(func: Any, names: list[str], skip: tuple = ()) -> list[str]:
    """Of the parameters left at a ``None`` default, the ones that must be written as
    ``None``: those some callable the call reaches names with another default (or none),
    which would otherwise fill its own. The others are left for Python, which fills
    ``None`` on every level."""
    if not names:
        return []
    try:
        levels = _reached_parameters(func, skip)
    except Exception:  # noqa: BLE001, read before by unsupported_signature; write them all
        return list(names)
    write = []
    for name in names:
        defaults = [level[name].default for level in levels if name in level]
        if any(default is not None for default in defaults):
            write.append(name)
    return write


#: How ``FunctionTool._validate_args`` names a failing parameter in its error text.
_ERROR_PARAMETER = re.compile(r"^Parameter '([^']+)'")


def _always_validated(tool: Any, raw: dict[str, Any]) -> tuple[dict[str, Any], list]:
    """The tool's own preparation with its type validation always on: what
    ``_preprocess_args_with_validation`` does when the ADK's ``FUNCTION_TOOL_ARG_VALIDATION``
    is enabled, built from ``FunctionTool``'s own methods.

    With the ADK's validation off (its default) the function would get the model's raw
    values, and a validating decorator on it (``pydantic.validate_call``) would convert
    them after judgment: ``"on"`` judged, ``True`` run. Converted here and written into
    the arguments, the values are already of the declared types, and every later
    validation (the ADK's, a decorator's) gives them back unchanged, which the fixed-point
    check below confirms for the ADK's.
    """
    preprocessed = tool._preprocess_args(raw)
    spec = tool._spec
    if not spec.has_signature:
        return preprocessed, []
    hints = spec.get_best_effort_type_hints()
    return tool._validate_args(
        preprocessed,
        ((name, hints.get(name, p.annotation)) for name, p in spec.signature.parameters.items()),
    )


def _agent_call(
    tool: Any, args: dict[str, Any], tool_context: Any = None
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """The call to an ``AgentTool`` as the sub-agent receives it, for judgment; or
    ``(None, reason)``.

    A stock ``AgentTool`` whose agent declares no ``input_schema`` hands the sub-agent one
    text: ``args["request"]``, or the whole dict as JSON. So the dict is the request, and the
    policy judges a detached copy of it; nothing the policy does reaches it.

    Judging the request is not enough: the sub-agent then makes tool calls of its own, so
    the call is judged only when those are covered too, either by the sub-agent's own gate
    (``gated_agent`` gates it) or by a ``RecusalPlugin`` the nested run inherits
    (``include_plugins``, the default, and the plugin among the runner's). Otherwise, with
    a gate attached by hand or the plugin and ``include_plugins=False``, the sub-agent's
    calls would run unjudged, so the call is refused. Refused too: a subclass (ADK's
    single-turn and task wrappers run the agent another way) and an agent with an
    ``input_schema``, whose own validation would decide what the sub-agent reads.
    """
    if type(tool) is not AgentTool:
        return None, f"{type(tool).__name__} runs its agent in a way this gate does not judge"
    if not is_gated(tool.agent) and not (
        tool.include_plugins
        and _runner_has_recusal_plugin(tool_context)
        and _unseen_reason(tool.agent) is None
    ):
        return None, (
            f"the tool calls agent {tool.agent.name!r} makes would not be judged: gate it "
            "with gated_agent, or let it inherit RecusalPlugin (include_plugins=True)"
        )
    # ADK's own reading (it looks into a workflow agent's first sub-agent), so the gate and
    # ``AgentTool.run_async`` cannot disagree about whether a schema applies
    if _agent_input_schema(tool.agent) is not None:
        return None, "an agent tool whose agent declares an input_schema is not supported"
    try:
        return _detached(args), None
    except TypeError as exc:
        return None, str(exc)


def _runner_has_recusal_plugin(tool_context: Any) -> bool:
    """Whether the runner driving this call carries a ``RecusalPlugin``, which a nested
    ``AgentTool`` run inherits when ``include_plugins`` is on."""
    invocation = getattr(tool_context, "_invocation_context", None)
    plugins = getattr(getattr(invocation, "plugin_manager", None), "plugins", None) or []
    return any(isinstance(plugin, RecusalPlugin) for plugin in plugins)


def _unstock_function_tool(tool: Any) -> Optional[str]:
    """Why this ``FunctionTool`` does not run a call the stock way, or None if it does."""
    name = type(tool).__name__
    for method in _STOCK_LIFECYCLE:
        if getattr(type(tool), method, None) is not getattr(FunctionTool, method):
            return f"{name} overrides FunctionTool.{method}, so its run is not the stock one"
        if method in getattr(tool, "__dict__", {}):
            return f"the tool object replaces FunctionTool.{method}"
    # every check here reads the class and the object's ``__dict__``; ADK reads
    # ``self.func`` and its methods through these, which a class of its own can answer with
    # anything
    for method in ("__getattribute__", "__getattr__"):
        if getattr(type(tool), method, None) is not getattr(FunctionTool, method, None):
            return f"{name} overrides `{method}`"
    # ADK reads the signature it filters and validates by from ``_spec``, built from the
    # function the tool was created with, and calls ``self.func``: they must be one
    spec = getattr(tool, "_spec", None)
    if getattr(spec, "func", None) is not tool.func:
        return "its function was replaced after the tool was built"
    return None


def _identical(a: Any, b: Any, depth: int = 0) -> bool:
    """Equal, and of the same type all the way down (``1 == True`` is not enough)."""
    if depth > 64 or type(a) is not type(b):
        return False
    if type(a) is list:
        return len(a) == len(b) and all(_identical(x, y, depth + 1) for x, y in zip(a, b))
    if type(a) is dict:
        return a.keys() == b.keys() and all(_identical(a[k], b[k], depth + 1) for k in a)
    return bool(a == b)


def _unjudgeable(tool_name: str, detail: str, proposal: Any, record: dict) -> str:
    """The reason for a call the gate refuses before any policy runs.

    Without recording arguments it is the plain text. With them
    (the audited gate) the refusal goes through ``decide`` like every other, so
    it is one entry on the log, bound to the arguments as the model proposed them, and the
    reason the model reads is the one on the record.
    """
    if not record:
        return f"Recusal refused `{tool_name}`: {detail}"
    bound = proposal if isinstance(proposal, dict) else {"input": proposal}

    def unjudgeable(_name: str, _input: dict[str, Any]) -> list[Finding]:
        return [Finding.fail("recusal_unjudgeable_input", severity="CRITICAL", message=detail)]

    try:
        _, reason = decide(tool_name, bound, unjudgeable, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, the refusal stands even if the record cannot be written
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason


def _record_for(recording: Optional[Recording], tool_context: Any) -> dict:
    """The recording arguments for this call, or none when the gate keeps no record."""
    return dict(recording(tool_context)) if recording is not None else {}


def _refusal(
    tool: Any, args: Any, policy: Policy, _tool_context: Any = None, **record: Any
) -> Optional[str]:
    """Return the reason a call is refused, or None to run it.

    The ADK hands the callback the same ``args`` dict the tool will be called with; the
    invocation is prepared in place (:func:`_prepared`) and the policy judges a detached
    copy of exactly what will run. A non-dict is refused: the tool would not accept it
    either, and the policy cannot read it.

    ``record`` goes straight to ``decide``, so a gate that puts the decision on a log
    (``audited_agent``, ``audited_plugin``) decides, and refuses, exactly as this one does. The
    entry for a judged call carries the fingerprint of the prepared invocation the tool
    is called with; a call refused before judgment is bound to the arguments as proposed
    (:func:`_prepared` changes ``args`` only when it succeeds).
    """
    tool_name = getattr(tool, "name", "?")
    if type(tool) is SetModelResponseTool:
        # the agent's structured answer, not an action: it runs nothing, and the model can
        # set the same answer as plain final text, which no callback sees. Judging the call
        # would guard nothing a text reply cannot also set, so no Recusal gate judges an
        # agent's answer (the README says so); judge what acts on it
        return None
    if not isinstance(args, dict):
        return _unjudgeable(tool_name, "arguments are not a mapping", args, record)
    try:
        if isinstance(tool, AgentTool):
            invocation, why = _agent_call(tool, args, _tool_context)
        else:
            invocation, why = _prepared(tool, args)
    except Exception as exc:  # noqa: BLE001, a preparation the gate cannot complete is refused
        return _unjudgeable(
            tool_name, f"the invocation cannot be prepared ({type(exc).__name__})", args, record
        )
    if invocation is None:
        return _unjudgeable(tool_name, str(why), args, record)
    try:
        decision, reason = decide(tool_name, invocation, policy, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, a buggy policy must not silently disable the gate
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason if decision == "deny" else None


def recusal_before_tool(
    policy: Policy, recording: Optional[Recording] = None
) -> BeforeToolCallback:
    """Return a ``before_tool_callback`` that judges each tool call before it runs.

    A refusal is returned as the tool's response, ``{"error": reason}``, so the model sees
    why on its next turn; ``None`` lets the ADK run the tool. ``recording`` puts every
    decision on an audit log (``recusal_google_adk.recording``).
    """

    def gate(
        tool: BaseTool, args: dict[str, Any], tool_context: ToolContext
    ) -> Optional[dict[str, Any]]:
        try:
            record = _record_for(recording, tool_context)
        except Exception as exc:  # noqa: BLE001, a gate that cannot record must not run the call
            return {
                "error": "Recusal failed closed (policy error): "
                f"RECUSAL_POLICY_ERROR ({type(exc).__name__})"
            }
        reason = _refusal(tool, args, policy, tool_context, **record)
        if reason is not None:
            return {"error": reason}
        return None

    gate.recusal_gate = True  # type: ignore[attr-defined]
    return gate


class RecusalPlugin(BasePlugin):
    """The same gate as a runner plugin: every agent the runner drives.
    ``InMemoryRunner(agent, plugins=[..., RecusalPlugin(policy)])``.

    Plugin callbacks run before any agent's before-tool callbacks, and plugins run in list
    order, so the plugin judges a call only when nothing that could change the arguments
    runs after it (``_ordering_reason``); otherwise it refuses the call before judgment.
    """

    def __init__(
        self, policy: Policy, name: str = "recusal", recording: Optional[Recording] = None
    ):
        super().__init__(name=name)
        self._policy = policy
        self._recording = recording

    async def before_run_callback(self, *, invocation_context: Any) -> Optional[Any]:
        """Refuse the whole run when any agent the runner drives can execute something no
        callback sees (``_unseen_reason``): a plugin is handed tool calls only, so model-
        written code, a provider-side tool or a task delegation would otherwise run
        unjudged. Returning content ends the run before any agent starts. A nested run (an
        ``AgentTool`` that inherits the plugin) is checked the same way."""
        from google.genai import types

        try:
            reason = _run_unseen_reason(invocation_context)
        except Exception as exc:  # noqa: BLE001, a tree the gate cannot read is refused
            reason = f"the agents cannot be checked ({type(exc).__name__})"
        if reason is None:
            return None
        return types.Content(
            role="model",
            parts=[types.Part(text=f"Recusal refused this run: {reason}")],
        )

    async def before_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext
    ) -> Optional[dict[str, Any]]:
        try:
            record = _record_for(self._recording, tool_context)
        except Exception as exc:  # noqa: BLE001, a gate that cannot record must not run the call
            return {
                "error": "Recusal failed closed (policy error): "
                f"RECUSAL_POLICY_ERROR ({type(exc).__name__})"
            }
        reason = _ordering_reason(self, tool_context)
        if reason is not None:
            return {"error": _unjudgeable(tool.name, reason, tool_args, record)}
        reason = _refusal(tool, tool_args, self._policy, tool_context, **record)
        return {"error": reason} if reason is not None else None


def _ordering_reason(plugin: RecusalPlugin, tool_context: Any) -> Optional[str]:
    """Why the plugin is not the last before-tool seam for this call, or None if it is.

    The executing agent is read from the invocation context behind ``tool_context``; its
    before-tool callbacks run after every plugin, so any callback that is not a Recusal gate
    could change the arguments the plugin judged. A plugin listed after this one whose class
    overrides ``before_tool_callback`` runs after it too. Either is refused with the fix
    named; so is a context that does not expose the agent.
    """
    invocation = getattr(tool_context, "_invocation_context", None)
    agent = getattr(invocation, "agent", None)
    if agent is None:
        return "the invocation context does not expose the executing agent"
    if not isinstance(agent, LlmAgent):
        return (
            f"the executing agent {agent.name!r} is a {type(agent).__name__}, "
            "whose before-tool callbacks this plugin cannot read"
        )
    for callback in _callbacks(agent):
        if not getattr(callback, "recusal_gate", False):
            name = getattr(callback, "__name__", type(callback).__name__)
            return (
                f"agent {agent.name!r} runs a before_tool_callback ({name}) after this "
                "plugin; gate it with gated_agent(agent, policy)"
            )
    plugins = list(getattr(getattr(invocation, "plugin_manager", None), "plugins", []))
    position = next((i for i, p in enumerate(plugins) if p is plugin), None)
    for later in plugins[position + 1 :] if position is not None else []:
        if isinstance(later, RecusalPlugin):
            continue
        if type(later).before_tool_callback is not BasePlugin.before_tool_callback:
            return (
                f"plugin {later.name!r} runs a before_tool_callback after this plugin; "
                "list RecusalPlugin last"
            )
    return None


def _callbacks(agent: LlmAgent) -> list:
    existing = agent.before_tool_callback
    if existing is None:
        return []
    return list(existing) if isinstance(existing, list) else [existing]


def _carries_gate(agent: LlmAgent) -> bool:
    """Whether the agent's LAST before-tool callback is a Recusal gate: a callback after it
    could change the arguments the gate judged (``gated_agent`` always appends it last)."""
    callbacks = _callbacks(agent)
    return bool(callbacks) and getattr(callbacks[-1], "recusal_gate", False) is True


def _run_unseen_reason(invocation_context: Any) -> Optional[str]:
    """Why a run can execute something no callback sees, or None.

    The tree is walked from its ROOT: on a continued session the ADK starts the run at the
    agent that replied last, often a sub-agent, and the run can still transfer anywhere in
    the tree. The run's own settings are read too: ``RunConfig(support_cfc=True)`` gives the
    root agent the model provider's code execution, which no callback sees.
    """
    run_config = getattr(invocation_context, "run_config", None)
    if getattr(run_config, "support_cfc", False):
        return (
            "the run sets support_cfc, which gives the agent the model provider's code "
            "execution; no callback sees it"
        )
    agent = getattr(invocation_context, "agent", None)
    root = getattr(agent, "root_agent", None) or agent
    return _unseen_reason(root)


def _unseen_reason(agent: Any, _seen: Optional[set] = None) -> Optional[str]:
    """Why some agent in this tree can run something no Recusal callback sees, or None.

    The rules ``gated_agent`` applies when it builds, over the whole tree: every agent,
    its ``sub_agents`` and the agent behind every ``AgentTool`` (including the tools the
    ADK adds for ``task`` and ``single_turn`` sub-agents, which it refuses). A plugin sees
    only tool calls, so ``RecusalPlugin`` refuses a run whose tree fails this rather than
    let a ``code_executor``, a provider-side tool or a task delegation run unjudged.
    """
    seen = set() if _seen is None else _seen
    if id(agent) in seen:
        return None
    seen.add(id(agent))
    reason = _ungateable_reason(agent)
    if reason is not None:
        return f"agent {getattr(agent, 'name', '?')!r}: {reason}"
    if isinstance(agent, LlmAgent):
        for tool in agent.tools:
            if isinstance(tool, AgentTool):
                reason = _unseen_reason(tool.agent, seen)
                if reason is not None:
                    return reason
    for sub in getattr(agent, "sub_agents", ()) or ():
        reason = _unseen_reason(sub, seen)
        if reason is not None:
            return reason
    return None


def _ungateable_reason(agent: Any) -> Optional[str]:
    """Why an agent can run something the callback never sees, or None if it cannot."""
    # the exact classes: a subclass of a workflow agent can run anything of its own
    if type(agent) in _WORKFLOW_AGENTS:
        return None
    if type(agent) is not LlmAgent:
        return (
            f"{type(agent).__name__} is not a plain LlmAgent; a subclass can run tools or "
            "code the before-tool callback never sees"
        )
    if agent.code_executor is not None:
        return "it has a code_executor; model-written code runs outside the tool path"
    config = getattr(agent, "generate_content_config", None)
    if getattr(config, "tools", None):
        return (
            "its generate_content_config declares tools, which the model provider runs "
            "itself; no before-tool callback sees them"
        )
    why = _model_provider_tools(agent.model)
    if why is not None:
        return why
    for tool in agent.tools:
        why = _unjudged_tool_kind(tool)
        if why is not None:
            return why
    return None


#: The options a model wrapper hands its provider that turn on a tool the provider runs
#: itself, as verified in ADK 2.14's ``LiteLlm``: ``web_search_options`` turns on the
#: provider's web search. ``tools`` is not one (``LiteLlm`` drops it and sends the agent's
#: own), nor is ``tool_choice`` (it steers the agent's own tools). Any other provider option
#: (temperature, timeouts, ...) is configuration the gate does not read.
_PROVIDER_TOOL_OPTIONS = frozenset({"web_search_options"})


def _provider_tool_option(options: Any, depth: int = 0) -> Optional[str]:
    """The provider-tool option found anywhere in a model's options, or None: at the top
    level or nested (``extra_body={"web_search_options": ...}`` reaches the provider the
    same way), and an OpenRouter web plugin (``extra_body={"plugins": [{"id": "web"}]}``)."""
    if depth > 16:
        return "options nested too deep to read"
    if isinstance(options, dict):
        for key, value in options.items():
            if key in _PROVIDER_TOOL_OPTIONS:
                return f"`{key}`"
            if key == "plugins" and isinstance(value, (list, tuple)):
                if any(isinstance(p, dict) and p.get("id") == "web" for p in value):
                    return "an OpenRouter web plugin"
            found = _provider_tool_option(value, depth + 1)
            if found is not None:
                return found
    elif isinstance(options, (list, tuple)):
        for value in options:
            found = _provider_tool_option(value, depth + 1)
            if found is not None:
                return found
    return None


def _model_provider_tools(model: Any, depth: int = 0) -> Optional[str]:
    """Why the agent's model object enables tools the provider runs itself, or None. A
    model wrapper that passes extra options to the provider (``LiteLlm`` keeps them in
    ``_additional_args``) is read for the options that declare tools; a ``FallbackModel``'s
    every model is read."""
    if depth > 8 or model is None or isinstance(model, str):
        return None
    extra = getattr(model, "_additional_args", None)
    if isinstance(extra, dict):
        found = _provider_tool_option(extra)
        if found is not None:
            return (
                f"its model passes {found} to the provider, which turns on a tool the "
                "provider runs itself; no before-tool callback sees it"
            )
    for inner in getattr(model, "models", None) or ():
        why = _model_provider_tools(inner, depth + 1)
        if why is not None:
            return why
    return None


#: ADK's own tools that run locally and hide nothing from the callbacks, accepted on an
#: agent by exact class: ``preload_memory`` only adds memory text to the model request and
#: is never called; ``load_artifacts`` is called through the callbacks like any tool, where
#: the gate, which cannot judge it, refuses the call (as before this release).
_LOCAL_ADK_TOOLS = (PreloadMemoryTool, LoadArtifactsTool)


def _unjudged_tool_kind(tool: Any) -> Optional[str]:
    """Why a tool on an agent's list never reaches the before-tool callback as a call the
    gate can judge, or None if it does. Default-deny: a function (the ADK wraps it in a
    ``FunctionTool``), a ``FunctionTool``, and a plain ``AgentTool`` pass; anything else is
    refused, so a tool kind added in a later ADK release is refused too.

    The kinds this refuses: the built-in tools the model provider runs on its own side
    (``google_search``, ``url_context``, ``VertexAiSearchTool``, ...), which edit the model
    request and never reach a callback; toolsets (MCP, OpenAPI, ...), whose tools the gate
    could not judge; and an ``AgentTool`` subclass.
    """
    if isinstance(tool, AgentTool):
        if type(tool) is not AgentTool:
            return f"{type(tool).__name__} is an AgentTool subclass, which it cannot gate"
        return None
    if isinstance(tool, FunctionTool):
        # ``process_llm_request`` edits the request sent to the model; the ADK's own tools
        # that override it add instructions, but an override could add a provider-side tool
        if "process_llm_request" in getattr(tool, "__dict__", {}):
            return "the tool object replaces process_llm_request"
        method = type(tool).process_llm_request
        if method is not BaseTool.process_llm_request and not getattr(
            method, "__module__", ""
        ).startswith("google.adk."):
            return (
                f"{type(tool).__name__} overrides process_llm_request, which can add tools "
                "the model provider runs itself"
            )
        return None
    if type(tool) in _LOCAL_ADK_TOOLS and "process_llm_request" not in getattr(
        tool, "__dict__", {}
    ):
        return None
    if isinstance(tool, (BaseTool, BaseToolset)):
        name = getattr(tool, "name", type(tool).__name__)
        if type(tool) is FinishTaskTool:
            return (
                f"tool {name!r} is how an agent in task mode finishes its task, which this "
                "gate cannot judge; task mode is not supported"
            )
        return (
            f"tool {name!r} ({type(tool).__name__}) is not a function, a FunctionTool or a "
            "plain AgentTool, so the gate cannot judge it (a built-in tool the model "
            "provider runs, a toolset, or another tool kind)"
        )
    if callable(tool):
        return None
    return f"{tool!r} is not a tool"


def is_gated(agent: Any, _seen: Optional[set] = None) -> bool:
    """True if every tool call this agent, its sub-agents and its agent tools can make
    passes through a Recusal before-tool callback."""
    seen = set() if _seen is None else _seen
    if id(agent) in seen:
        return True
    seen.add(id(agent))
    if _ungateable_reason(agent) is not None:
        return False
    if isinstance(agent, LlmAgent):
        if not _carries_gate(agent):
            return False
        for tool in agent.tools:
            if isinstance(tool, AgentTool) and not is_gated(tool.agent, seen):
                return False
    return all(is_gated(sub, seen) for sub in agent.sub_agents)


def gated_agent(
    agent: BaseAgent, policy: Policy, recording: Optional[Recording] = None
) -> BaseAgent:
    """Return a copy of the agent whose every tool call is judged by Recusal.

    The gate is appended as the LAST before-tool callback; ``sub_agents`` and the agent
    behind every ``AgentTool`` are gated the same way. Raises ValueError if the agent, or
    any agent under it, can run something the callback cannot see. ``recording`` puts
    every decision of every gate it installs on an audit log.
    """
    reason = _ungateable_reason(agent)
    if reason is not None:
        raise ValueError(f"Recusal cannot gate agent {agent.name!r}: {reason}")
    update: dict[str, Any] = {
        "sub_agents": [gated_agent(sub, policy, recording) for sub in agent.sub_agents]
    }
    if isinstance(agent, LlmAgent):
        tools: list[Any] = []
        for tool in agent.tools:
            if isinstance(tool, AgentTool):
                # every setting the tool was built with, not only the agent: a dropped
                # ``include_plugins`` would change which plugins the sub-agent runs under
                tools.append(
                    AgentTool(
                        gated_agent(tool.agent, policy, recording),
                        skip_summarization=tool.skip_summarization,
                        include_plugins=tool.include_plugins,
                        propagate_grounding_metadata=tool.propagate_grounding_metadata,
                    )
                )
            else:
                tools.append(tool)
        update["tools"] = tools
        update["before_tool_callback"] = _callbacks(agent) + [
            recusal_before_tool(policy, recording)
        ]
    return agent.clone(update=update)
