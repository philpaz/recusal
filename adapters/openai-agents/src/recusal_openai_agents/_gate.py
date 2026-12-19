"""The gate: a Recusal tool input guardrail on every function tool of an agent.

The hook is the SDK's own: a tool input guardrail runs immediately before a function tool
executes, and ``recusal_guardrail(policy)`` judges the call with ``recusal.decide``. A
refusal becomes the call's output, so the model sees Recusal's reason on its next turn and
the tool never runs. Every call in a model turn is judged separately, and ``Runner.run``,
``Runner.run_streamed`` and a human approval (``needs_approval``) all pass through it: the
guardrail runs when the tool is about to execute, after any approval.

What the guardrail cannot see, so ``gated_agent`` refuses it rather than skipping it:

- every tool that is not a ``FunctionTool``: hosted tools that run on OpenAI's servers (web
  search, file search, code interpreter, image generation, hosted MCP, tool search) and
  local ones the SDK executes itself (shell, local shell, apply patch, computer, custom,
  programmatic tool calling). The rule is default-deny: anything but a ``FunctionTool`` is
  refused, so a tool type added in a later SDK release is refused too;
- MCP servers attached with ``mcp_servers=``, and handoffs to other agents;
- an agent with a ``prompt``: a prompt stored on OpenAI's servers can configure tools of
  its own, which are not in the agent's ``tools`` list;
- an agent whose ``model_settings`` put tools into the request themselves (``extra_body``
  or ``extra_args`` with a ``tools``, ``prompt``, ``plugins``, ``web_search_options`` or
  ``mcp_servers`` key);
- a sub-agent behind ``agent.as_tool(...)`` whose own tools are not gated: the guardrail
  sees only the input handed to the sub-agent, never the calls it then makes. Gate the
  sub-agent first, ``gated_agent(sub, policy).as_tool(...)``, and the parent accepts it.
  What the parent's policy is handed for such a call is the input the sub-agent is
  given (:func:`_agent_tool_input`); an ``as_tool(parameters=...)`` type the gate cannot
  work that out for is refused (:func:`_agent_tool_refusal`);
- the experimental Codex tool, which runs its own commands;
- ``Agent`` subclasses such as ``SandboxAgent``, which add tools of their own at run time.

What the guardrail could never judge, so ``gate_tools`` and ``gated_agent`` refuse the tool
when you call them, naming the tool and the cause (:func:`_tool_refusal`):

- a parameter the SDK prepares only by running the tool's own code (an ``Enum``, a model, a
  dataclass, a ``TypedDict``, a date, a tuple, a set, a ``Sequence`` or an ``Iterable``,
  ``bytes``, a string pattern, a custom validator, a default factory other than ``list``
  or ``dict``, a default that is not JSON data): every call would be refused as
  unjudgeable;
- a mapping parameter whose key type is neither ``str`` nor a ``Literal`` of strings: the
  SDK converts the keys, and arguments are judged as JSON data, whose keys are strings;
- a variadic parameter (``*args``, ``**kwargs``), whose values have no names to judge by
  (:func:`_judged_names`, read from the SDK's own schema for the tool);
- a ``functools.singledispatch`` function or a ``singledispatchmethod``, with or without
  an implementation registered, a ``functools.partialmethod`` and a ``weakref.proxy``,
  wherever one stands among the callables read for that (below): the three questions
  this gate still asks itself (:func:`_dispatch_refusal`);
- everything else about the callables on the way to the tool's function, which is the
  kernel's answer, all of it since ``recusal`` 0.18.0 (0.18.2 from 0.2.7): the gate asks
  ``recusal.invocation.judged_parameters`` the way the SDK calls a tool (``_CALL``: by
  position, with one leading argument where the SDK passes its run context) and passes on
  the kernel's reason for a refusal (``refusal_reason``), whole and alone
  (:func:`_kernel_refusal`). The gate holds no rule and no reason of its own for a
  wrapper: a wrapper that takes a parameter of its own or takes the function's
  otherwise, a method's object or a partial's argument a wrapper may keep, a wrapper a
  decorator holds, a declared signature, a decorator whose signature cannot be read and
  a stack of more wrappers than the walk reads are each refused by the kernel, with the
  kernel's words. Some tools refused for these run correctly, and each rule finds exact
  shapes and not every one: the package page lists what is refused although correct
  and what is not found.

Which callables the gate's own three questions are asked of: the function, what its
``__wrapped__`` chain leads to, the function a ``functools.lru_cache`` wrapper calls
(``recusal.invocation.cache_target``), which is not the one it names where
``functools.wraps`` was written above the cache, a bound method's function, a callable
object's ``__call__`` and the callable a ``functools.partialmethod`` holds. A function a
wrapper holds some other way (in a closure, a global, an attribute) is not walked by the
gate: the kernel refuses the shapes of it that its rules name and states the rest as not
found (``recusal.invocation``).

The policy judges the invocation the SDK prepared, and the values are named by the SDK's
own schema for the tool. The kernel's verdict is about the function as it stands when it
is asked, so the two are held to each other: a function that shows other parameters
than the SDK built its schema from is refused.

``gated_agent`` checks the agent when you call it. Build the agent completely, then gate
it; a tool appended to the gated agent's list afterwards is not gated. The gated copy has
its own ``tools``, ``handoffs`` and ``mcp_servers`` lists, so a later change to the
original agent's lists does not reach it.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import inspect
import json
import types
import weakref
from collections.abc import Mapping
from typing import Any, Callable, List, Optional

from agents import (
    Agent,
    FunctionTool,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrail,
    ToolInputGuardrailData,
    tool_input_guardrail,
)
from agents import _function_tool_arguments as _sdk_arguments
from agents._function_tool_arguments import _is_data_only_schema, can_prepare_without_user_code
from agents.agent_tool_input import AgentAsToolInput
from agents.function_schema import FuncSchema

import recusal
from recusal import Finding, decide

#: The oldest kernel this package runs beside, as the declared dependency says.
_FLOOR = (0, 19, 0)


def _release(version: str) -> tuple[int, ...]:
    """The numbers of a release, ``"0.18.0"`` as ``(0, 18, 0)``. A part that is not a
    number ends it, so a version with a suffix (``"0.18.0rc1"``) counts as older."""
    numbers: list[int] = []
    for part in version.split("."):
        if not part.isdigit():
            break
        numbers.append(int(part))
    return tuple(numbers)


# 0.18.0 is the first kernel that owns the reading of a decorated tool: ``judged_parameters``
# says whether a call to it can be judged and gives the parameters a judged call fills, and
# ``refusal_reason`` gives the reason for each refusal. The gate imports both below, and an
# older kernel has neither. 0.18.2 is the first that refuses a wrapper restating the
# parameters of a function that takes the run context first, which the SDK's call by
# position can run one place off (rule L): an older kernel has the names this gate imports
# and reads that wrapper. With an older kernel the package does not import: the version is
# asked first, so that the error names the floor. The declared dependency says the same;
# this holds where an installer was told to ignore it.
# 0.19.0 is the floor: the first kernel whose audit log says deny where a sink failed and the
# call was denied.
_TOO_OLD = (
    "recusal-openai-agents requires recusal>=0.19.0: beside an older kernel the audit log can show "
    "a refused call as allowed"
)
if _release(getattr(recusal, "__version__", "")) < _FLOOR:
    raise ImportError(_TOO_OLD)

# At the top level of the module, where the lock in ``tests/test_invocation.py`` reads what
# each gate imports from the kernel.
from recusal.invocation import POSITION, judged_parameters, refusal_reason  # noqa: E402
from recusal.invocation import UnreadCache as _UnreadCache  # noqa: E402
from recusal.invocation import cache_target as _cache_target  # noqa: E402
from recusal.invocation import detached as _detached  # noqa: E402

#: A Recusal policy: ``policy(tool_name, tool_input)`` returns a list of findings.
Policy = Callable[[str, dict], List[Any]]
#: The name the guardrail carries, which is how a gated tool is recognized.
GUARDRAIL_NAME = "recusal"


_NOT_BUILT_BY_FUNCTION_TOOL = (
    "its invoker does not expose the arguments it would execute, so the gate could judge "
    "only the model's raw JSON. Build the tool with function_tool."
)

_VARIADIC = (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)

#: How many levels below the arguments object a value may sit. A fixed number, the same
#: with and without a recording: nothing nested deeper is copied, fingerprinted, prepared
#: or handed to a policy, each of which walks the arguments and would give up at a depth
#: that depends on the interpreter's recursion limit and the caller's stack.
_MAX_DEPTH = 64

_TOO_DEEP = "arguments are nested too deeply"

#: For arguments that did not arrive as text. The braces take the name of their type
#: (:func:`_type_name`), never anything they hold.
_NOT_TEXT = (
    "arguments are not JSON text (they arrived as a `{}`, which is not exactly `str`, "
    "`bytes` or `bytearray`), so they cannot be judged"
)


def _type_name(value: Any) -> str:
    """The name of ``value``'s type, for a reason and a record: the name itself where it
    is a plain identifier, and ``object`` for any other name a class was given, so that
    nothing but a word reaches the text."""
    name = type.__dict__["__name__"].__get__(type(value))
    return name if type(name) is str and name.isidentifier() else "object"


def _too_deep(value: Any, depth: int = 0) -> bool:
    """Whether decoded arguments hold a value more than ``_MAX_DEPTH`` levels down."""
    if depth > _MAX_DEPTH:
        return True
    if type(value) is dict:
        return any(_too_deep(item, depth + 1) for item in value.values())
    if type(value) is list:
        return any(_too_deep(item, depth + 1) for item in value)
    return False


def _sdk_schema(tool: FunctionTool) -> FuncSchema:
    """The function schema the SDK built for this tool and executes by: the parameters it
    binds the validated arguments to, and whether the first is the context it fills itself
    (``takes_context``).

    Read from the SDK's own preparation function, which holds it, and never re-derived
    from the function's annotations: the SDK resolves a context annotation written as a
    string, through an alias or under another import name, and a second reading that
    disagreed would name every argument one parameter off. Raises ``TypeError`` for a tool
    that carries none (one not built by ``function_tool``)."""
    implementation = getattr(tool.on_invoke_tool, "_invoke_tool_impl", None)
    prepare: Any = getattr(implementation, "__agents_prepare_arguments__", None)
    try:
        schema = inspect.getclosurevars(prepare).nonlocals.get("schema")
    except TypeError:
        schema = None
    if not isinstance(schema, FuncSchema) or not callable(
        getattr(tool.on_invoke_tool, "prepare_arguments", None)
    ):
        raise TypeError(_NOT_BUILT_BY_FUNCTION_TOOL)
    return schema


def _judged_names(schema: FuncSchema) -> tuple[list[str], list[str]]:
    """The names of the parameters the SDK passes by position and by keyword, in the order
    and by the rule of the SDK's own ``FuncSchema.to_call_args``: the first parameter is
    left out when the SDK says it is the context. Raises ``TypeError`` for a variadic
    parameter, whose values have no name."""
    positional: list[str] = []
    keyword: list[str] = []
    for index, parameter in enumerate(schema.signature.parameters.values()):
        if schema.takes_context and index == 0:
            continue
        if parameter.kind in _VARIADIC:
            stars = "*" if parameter.kind is parameter.VAR_POSITIONAL else "**"
            raise TypeError(
                f"its parameter `{stars}{parameter.name}` is variadic, and every argument "
                "the tool receives must be judged by name. Declare each parameter by name."
            )
        if parameter.kind is parameter.KEYWORD_ONLY:
            keyword.append(parameter.name)
        else:
            positional.append(parameter.name)
    return positional, keyword


#: The decoder ``function_tool`` puts in front of the parameter model it generates, from
#: openai-agents 0.26.1 on (a ``model_validator(mode="before")`` over the SDK's
#: ``prepare_strict_json_values``); None on an SDK that has none.
_SDK_STRICT_DECODER = getattr(_sdk_arguments, "prepare_strict_json_values", None)


def _parameter_fields(model: Any) -> dict[str, Any]:
    """The fields of the parameter model the SDK generated, by name, from its core schema.

    Up to openai-agents 0.26.0 the model's schema is the ``model-fields`` node itself. From
    0.26.1 ``function_tool`` wraps that node in one ``function-before`` node that runs the
    SDK's own decoder. Exactly that one wrapper is read through, and it is known by the
    test the SDK's own rule applies: a method bound to this very model whose function is
    the SDK's decoder. Any other validator on the model as a whole is not read through,
    and what is under the wrapper must be the ``model-fields`` node. Raises for anything
    else, which the caller refuses."""
    inner = model.__pydantic_core_schema__["schema"]
    if type(inner) is dict and inner.get("type") == "function-before":
        callback = inner["function"]["function"]
        if not (
            _SDK_STRICT_DECODER is not None
            and type(callback) is types.MethodType
            and callback.__self__ is model
            and callback.__func__ is _SDK_STRICT_DECODER
        ):
            raise TypeError("a validator on the parameter model that is not the SDK's own")
        inner = inner["schema"]
    if type(inner) is not dict or inner.get("type") != "model-fields":
        raise TypeError("the parameter model's schema is not its fields")
    fields = inner["fields"]
    if type(fields) is not dict:
        raise TypeError("the parameter model's fields are not a mapping")
    return fields


def _unprepared_parameters(schema: FuncSchema) -> Optional[str]:
    """Why the SDK will not prepare this tool's arguments before the tool runs, or None if
    it will. The rule is the SDK's own (``can_prepare_without_user_code``): it prepares a
    parameter model only when validating it runs none of the tool's code.

    A parameter of a type the SDK does prepare is still not prepared when its default is
    not JSON data (``tags: list[str] = ()``, ``timeout: float = math.inf``) or comes from a
    factory other than ``list`` or ``dict``; those two causes are named for what they are."""
    model = schema.params_pydantic_model
    if can_prepare_without_user_code(model):
        return None
    names: list[str] = []
    defaults: list[str] = []
    factories: list[str] = []
    try:
        fields = _parameter_fields(model)
        for name, field in fields.items():
            inner = field["schema"]
            if _is_data_only_schema(inner):
                continue
            if inner["type"] != "default" or not _is_data_only_schema(inner["schema"]):
                names.append(name)
            elif inner.get("default_factory") is not None:
                factories.append(name)
            else:
                defaults.append(name)
    except Exception:  # noqa: BLE001, the refusal stands without the parameter's name
        names, defaults, factories = [], [], []
    if not names and factories:
        return (
            f"parameter {_quoted(factories)} has a default factory other than `list` or "
            "`dict`, which is code of the tool's own that the SDK does not run before the "
            "tool does, so no call could be judged. Use `Field(default_factory=list)`, "
            "`Field(default_factory=dict)` or a plain default, and build the value inside "
            "the tool body."
        )
    if not names and defaults:
        return (
            f"parameter {_quoted(defaults)} has a default that is not plain JSON data (a "
            "tuple, a set, a non-finite number, an object), which the SDK does not "
            "prepare, so no call could be judged. Give it a JSON default (None, a string, a "
            "finite number, a boolean, a list or a dict of them) and build the other value "
            "inside the tool body."
        )
    which = f"parameter {_quoted(names)}" if names else "a parameter"
    return (
        f"{which} has a type or a validation the SDK prepares only by running the tool's own "
        "code (an Enum, a model, a dataclass, a TypedDict, a date, a tuple, a set, a Sequence "
        "or an Iterable, bytes, a pattern, a custom validator), so no call could be judged. "
        "Declare data-only parameters (str, int, float, bool, None, Literal, and lists and "
        "dicts of them) and resolve application types inside the tool body."
    )


def _quoted(names: list[str]) -> str:
    return ", ".join(f"`{name}`" for name in names)


def _string_literals(keys: dict) -> bool:
    """A key type that is a ``Literal`` of strings only: the SDK keeps such a key as the
    string it was sent as, and refuses any other."""
    expected = keys.get("expected")
    return (
        keys.get("type") == "literal"
        and type(expected) is list
        and bool(expected)
        and all(type(value) is str for value in expected)
    )


def _other_keys(node: Any) -> bool:
    """Whether a parameter's core schema holds a mapping whose key type is neither ``str``
    nor a ``Literal`` of strings."""
    if type(node) is dict:
        keys = node.get("keys_schema")
        if node.get("type") == "dict" and type(keys) is dict:
            if keys.get("type") not in ("str", "any") and not _string_literals(keys):
                return True
        return any(_other_keys(item) for item in node.values())
    if type(node) is list:
        return any(_other_keys(item) for item in node)
    return False


def _mapping_keys_refusal(schema: FuncSchema) -> Optional[str]:
    """Why a mapping parameter could not be judged, or None.

    The SDK accepts ``dict[int, str]`` and converts the keys of the JSON object it is sent
    (``{"1": "a"}`` reaches the function as ``{1: "a"}``). The gate judges the prepared
    arguments as JSON data, whose keys are strings, so every call that gives such a mapping
    a member would be refused; the tool is refused when it is gated."""
    try:
        fields = _parameter_fields(schema.params_pydantic_model)
        names = [name for name, field in fields.items() if _other_keys(field["schema"])]
    except Exception:  # noqa: BLE001, a parameter model the gate cannot read is refused
        return "its parameter model cannot be read"
    if not names:
        return None
    return (
        f"parameter {_quoted(names)} is a mapping whose key type is not `str` (or a `Literal` "
        "of strings). The SDK "
        "would convert the keys of the JSON object the model sends, and the gate judges "
        "arguments as JSON data, whose keys are strings, so no call that gives it a member "
        "could be judged. Declare `dict[str, ...]` and convert the keys inside the tool body."
    )


#: The object ``functools.lru_cache`` returns, which the kernel's walk reads through.
_LRU_WRAPPER = type(functools.lru_cache(maxsize=None)(lambda: None))

#: How every reason that says what to write ends. The advice of each reason removes the
#: cause; this says why calling the refused function from a plain function does not.
_BODY_NOT_READ = (
    "The gate reads a plain function's parameters and never its body, so a plain function "
    "that calls the refused one is gated with the cause still inside it."
)

_SINGLEDISPATCH = (
    "it runs a `functools.singledispatch` function: the implementation that runs is chosen "
    "at call time by the type of an argument, one can be registered at any moment, and "
    "each has its own parameters and defaults, so the gate cannot tie a call to the "
    "function that will run. Register one plain function as the tool, with the code of "
    "each implementation in its own body under a branch on the type of the argument "
    "(`if isinstance(...)`), and no single-dispatch function. " + _BODY_NOT_READ
)

_DISPATCH_NOT_READ = (
    "the gate could not read a callable the call reaches ({}), so it cannot tell whether "
    "that is one it refuses (a `functools.singledispatch` function, a "
    "`functools.partialmethod`, a weak proxy). Register the function the tool is to run "
    "itself, without the callable that could not be read on the way to it. " + _BODY_NOT_READ
)

_PARTIALMETHOD_REFUSED = (
    "it runs a `functools.partialmethod`: the call goes to the callable the partialmethod "
    "holds, and the tool's parameters are read from that callable without the gate "
    "reading what is under it, so a wrapper or a single-dispatch function there could run "
    "with a value no policy judged. Write the method out in place of the partialmethod: "
    "the work of the callable it holds in the method's own body, and the values it binds "
    "as defaults of the method's own parameters (`def export(self, sql, force=False)` in "
    "place of `export = functools.partialmethod(run, force=False)`), with no call to that "
    "callable, and register that. " + _BODY_NOT_READ
)

_WEAK_PROXY = (
    "a callable the call reaches is a `weakref.proxy`: it shows the attributes of the "
    "object it stands for and is not that object, so the gate cannot tell which callables "
    "a call to it runs. Put the object the proxy stands for in its place, so that nothing "
    "on the way to the function is a proxy. " + _BODY_NOT_READ
)

_TOO_MANY_WRAPPERS = (
    "the function it runs is under more wrappers than the gate reads (a stack of more than "
    "31 wrappers, or more than eight `functools.lru_cache` layers one on another), so the "
    "functions under them cannot be read. Take wrappers off the function until the gate "
    "reads them all, or register the function itself. " + _BODY_NOT_READ
)

#: A ``__call__`` implemented in C (a slot wrapper or a bound one): nothing further in.
_C_CALL = (types.WrapperDescriptorType, types.MethodWrapperType)

#: How many callables :func:`_reached_callables` reads before it gives up. Far more than
#: the kernel's walk accepts, so a tool this stops at is one that walk refuses as well.
_MAX_REACHED = 512


#: ``functools.partialmethod`` as it was when this module was imported.
_PARTIALMETHOD: Any = getattr(functools, "partialmethod", None)

#: The names under which the function ``functools`` hands out for a partialmethod carries
#: it: ``_partialmethod`` up to Python 3.12, ``__partialmethod__`` from 3.13. The third is
#: asked as well, so a spelling without underscores is not missed.
_PARTIALMETHOD_NAMES = ("_partialmethod", "__partialmethod__", "partialmethod")


def _is_partialmethod(value: Any) -> bool:
    """Whether ``value`` is a ``functools.partialmethod``: its type is that class or a
    subclass of it, as the class was at import or as ``functools`` has it now, or a class
    of that name (one built by another copy of ``functools``). Asked of the type alone."""
    for known in (_PARTIALMETHOD, getattr(functools, "partialmethod", None)):
        if isinstance(known, type) and issubclass(type(value), known):
            return True
    return type(value).__name__ == "partialmethod"


def _held_partialmethod(link: Any) -> Any:
    """The ``functools.partialmethod`` that ``link`` is, or carries under one of
    ``_PARTIALMETHOD_NAMES``, or None. Read with ``inspect.getattr_static``.

    ``inspect.signature`` reads the first two names as attributes, so a class member of
    either name counts. The third is no name Python reads: it is asked so that a mark
    under a spelling without underscores is not missed, and only where the object itself
    holds it (a mark ``functools`` or ``functools.update_wrapper`` puts there). A class
    member of that name is an ordinary attribute of the class, and a callable object whose
    class has one is not refused for it."""
    if _is_partialmethod(link):
        return link
    for name in _PARTIALMETHOD_NAMES:
        held = inspect.getattr_static(link, name, None)
        if name == "partialmethod" and not issubclass(type(link), type):
            member = inspect.getattr_static(type(link), name, None)
            if member is not None and held is member:
                continue
        if _is_partialmethod(held):
            return held
    return None


def _steps(link: Any) -> list[Any]:
    """The callables ``link`` may hand a call to. Five steps the kernel's walk takes
    (``recusal.invocation._next_callables``): a ``functools.partial``'s function, a bound
    method's function, what ``__wrapped__`` names (as the callable shows it, so a method's
    function's, a ``functools.lru_cache`` wrapper's and the function under a
    ``staticmethod`` or a ``classmethod`` are followed), the function a
    ``functools.lru_cache`` wrapper calls, and the ``__call__`` of its type as the class
    holds it, unless that is implemented in C, as a function's own is. And two steps
    that walk does not take: what a cache named again names (below), and the callable a
    ``functools.partialmethod`` holds, when ``link`` is one or carries one.

    The function a cache calls is not always the one it names: ``functools.wraps(f)``
    written above the cache, or ``functools.update_wrapper(cached, f)``, names ``f``
    while the cache calls the function it was built over. Both are followed here: what
    the cache names, which the kernel's walk does not follow from such a cache, and what
    the kernel's ``cache_target`` says it calls, which is the step that walk takes (0.2.2
    followed the name alone). So the questions asked of these callables (a
    single-dispatch function, a partialmethod, a weak proxy) are asked of what such a
    cache calls too. ``cache_target`` is asked only of an object whose own type is the
    cache's (a ``weakref.proxy`` of a cache is not one: it is refused as a proxy), and
    it raises ``UnreadCache`` where what the cache calls cannot be told, which
    :func:`_dispatch_refusal` refuses with the kernel's reason. It calls nothing the cache
    holds.

    ``__wrapped__`` is read with ``getattr``, as Python and the kernel's walk read it, so
    a ``__wrapped__`` property or a ``__getattr__`` of the callable runs here. ``__call__``
    and the partialmethod are read with ``inspect.getattr_static``."""
    found: list[Any] = []
    if isinstance(link, functools.partial):
        found.append(link.func)
    if inspect.ismethod(link):
        found.append(link.__func__)
    wrapped = getattr(link, "__wrapped__", None)
    if wrapped is not None:
        found.append(wrapped)
    if type(link) is _LRU_WRAPPER:
        # what the cache calls, which is what it names unless it was named again
        found.append(_cache_target(link))
    call = inspect.getattr_static(type(link), "__call__", None)
    if call is not None and not isinstance(call, _C_CALL):
        found.append(call)
    held = _held_partialmethod(link)
    if held is not None:
        found.append(inspect.getattr_static(held, "func", None))
    return found


def _reached_callables(func: Any) -> tuple[list[Any], bool]:
    """``func`` and every callable :func:`_steps` leads to from it, each once, and
    whether that is all of them (False when the walk stopped at ``_MAX_REACHED``)."""
    reached: list[Any] = []
    pending = [func]
    while pending:
        link = pending.pop()
        if link is None or any(link is seen for seen in reached):
            continue
        if len(reached) >= _MAX_REACHED:
            return reached, False
        reached.append(link)
        pending.extend(_steps(link))
    return reached, True


def _singledispatch_wrapper_code() -> Any:
    """The code object of the function ``functools.singledispatch`` returns, as
    ``functools`` stands when this is called: the one ``wrapper`` nested in it. None when
    it is not found by that name, or when what stands at ``functools.singledispatch`` is
    not a plain function (an instrumented or replaced one). Never raises."""
    try:
        code = functools.singledispatch.__code__
        if type(code) is not types.CodeType:
            return None
        found = [
            const
            for const in code.co_consts
            if type(const) is types.CodeType and const.co_name == "wrapper"
        ]
    except Exception:  # noqa: BLE001, whatever stands there, importing this module goes on
        return None
    return found[0] if len(found) == 1 else None


#: That code object as it was when this module was imported. One of three ways a
#: dispatcher is known (:func:`_dispatch_function`), and never the only one.
_SINGLEDISPATCH_WRAPPER = _singledispatch_wrapper_code()


def _closure_value(func: Any, name: str) -> Any:
    """What a plain function's closure holds under ``name``, or None."""
    try:
        return func.__closure__[func.__code__.co_freevars.index(name)].cell_contents
    except ValueError:  # a name the closure does not hold, or an empty cell
        return None


#: What the ``dispatch`` function inside a ``functools.singledispatch`` dispatcher closes
#: over beside its ``registry``, on every Python from 3.10 to 3.15.
_FUNCTOOLS_DISPATCH_STATE = frozenset({"dispatch_cache", "cache_token"})


def _dispatch_function(link: Any) -> bool:
    """Whether ``link`` is the function ``functools.singledispatch`` returns, with or
    without an implementation registered. Yes if any one of three tests says so:

    - its code is the ``wrapper`` nested in ``functools.singledispatch``, as read when
      this module was imported or as ``functools`` stands now (after a reload);
    - it is a plain function whose closure holds a ``dispatch`` function whose closure
      holds a ``registry`` dict beside a ``dispatch_cache`` and a ``cache_token``, which
      is how ``functools`` builds one (Python 3.10 to 3.15), whichever copy of
      ``functools`` built it. A ``dispatch`` function over a ``registry`` dict alone, as
      an event bus of your own might have, is not one;
    - it has a ``registry`` that is exactly a ``types.MappingProxyType`` beside a callable
      ``dispatch`` and a callable ``register``. A ``functools.wraps`` wrapper over a
      dispatcher carries a copy of those and is taken for one, which is the same answer:
      it leads to the dispatcher.

    The attributes are read with ``inspect.getattr_static`` and the closure from its
    cells, so this test runs no property and no ``__getattr__`` of the object. A service
    object with a ``dispatch`` method and a ``registry`` that is not a mapping proxy is
    not one."""
    if type(link) is types.FunctionType:
        code = link.__code__
        if any(
            code is known for known in (_SINGLEDISPATCH_WRAPPER, _singledispatch_wrapper_code())
        ):
            return True
        dispatch = _closure_value(link, "dispatch")
        if type(dispatch) is types.FunctionType:
            if type(_closure_value(dispatch, "registry")) is dict and (
                _FUNCTOOLS_DISPATCH_STATE <= set(dispatch.__code__.co_freevars)
            ):
                return True
    return (
        type(inspect.getattr_static(link, "registry", None)) is types.MappingProxyType
        and callable(inspect.getattr_static(link, "dispatch", None))
        and callable(inspect.getattr_static(link, "register", None))
    )


#: ``functools.singledispatchmethod`` as it was when this module was imported.
_SINGLEDISPATCHMETHOD: Any = getattr(functools, "singledispatchmethod", None)


def _dispatch_method_descriptor(value: Any) -> bool:
    """Whether ``value`` is a ``functools.singledispatchmethod``: an instance of that
    class as it was at import or as ``functools`` has it now, or an object of a class of
    that name whose ``dispatcher`` is a dispatch function (:func:`_dispatch_function`)."""
    for known in (_SINGLEDISPATCHMETHOD, getattr(functools, "singledispatchmethod", None)):
        if isinstance(known, type) and isinstance(value, known):
            return True
    return type(value).__name__ == "singledispatchmethod" and _dispatch_function(
        inspect.getattr_static(value, "dispatcher", None)
    )


def _dispatch_method(link: Any) -> bool:
    """Whether ``link`` is a ``functools.singledispatchmethod`` or the callable one hands
    out when it is read from an object or a class: up to Python 3.13 a function that
    carries the descriptor's bound ``register``, from 3.14 an object that holds the
    descriptor as ``_unbound``. The attributes are read with ``inspect.getattr_static``,
    so no property and no ``__getattr__`` of the object runs; the ``isinstance`` tests
    read the object's type and, when that is not the class, its ``__class__``."""
    if _dispatch_method_descriptor(link):
        return True
    register = inspect.getattr_static(link, "register", None)
    if inspect.ismethod(register) and _dispatch_method_descriptor(register.__self__):
        return True
    return _dispatch_method_descriptor(inspect.getattr_static(link, "_unbound", None))


def _is_dispatcher(link: Any) -> bool:
    """A callable that picks the code it runs at call time by the type of an argument: a
    ``functools.singledispatch`` function or a ``singledispatchmethod``, registered or
    not."""
    return _dispatch_function(link) or _dispatch_method(link)


#: How the SDK calls a function tool, which is what the kernel is asked with. The SDK
#: builds the call in ``FuncSchema.to_call_args`` (``agents/function_schema.py``): a
#: parameter that is positional-only or positional-or-keyword goes by position, in the
#: order of the signature, and a keyword-only one goes by keyword; the first parameter is
#: left out where the SDK reads it as its run context (``takes_context``).
#: ``function_tool`` then calls ``the_func(ctx, *args, **kwargs_dict)`` for such a tool
#: and ``the_func(*args, **kwargs_dict)`` for any other (``agents/tool.py``,
#: ``_on_invoke_tool_impl``), which is the kernel's ``POSITION`` with one leading argument
#: or none. The count of leading arguments follows the tool, so it is not here:
#: :func:`_kernel_refusal` takes it from the SDK's own schema.
#:
#: ``by_name`` is not asked. It asks four questions of each parameter of the tool's own,
#: together: a variadic one, a positional-only one, one without an annotation of the
#: kernel's supported data types, and a default outside the JSON domain. This gate
#: refuses a variadic parameter and none of the other three, and asking them would
#: refuse tools it reads: the policy judges the values the SDK prepared, after the SDK
#: validated them against the parameter model it generated, so a ``Literal``, an
#: ``Any``, a union, an ``Annotated`` description, a ``Field(default_factory=list)``
#: default and a positional-only parameter are judged as what the function receives,
#: and which types the SDK prepares without running the tool's code is the SDK's own
#: rule (:func:`_unprepared_parameters`). So the variadic question stays in this package
#: (:func:`_judged_names`, read from the SDK's own schema) until the kernel asks it alone.
_CALL: dict[str, Any] = {"call_style": POSITION, "by_name": False}

_NO_FUNCTION = (
    "its invoker does not expose the function it wraps, so the gate cannot ask what a call "
    "to it runs. Build the tool with function_tool."
)

#: For a tool whose schema, as the SDK built it when the tool was made, does not name the
#: parameters the kernel reads from the function now, one for one and in that order: the
#: SDK fills its call from its schema and the gate names the values by it, while the
#: kernel's verdict is about the function as it stands, so the two must be the same
#: parameters.
_OTHER_PARAMETERS = (
    "the parameters the SDK built its schema from are not the parameters the function "
    "shows now, so the gate cannot tell which parameter each value the SDK passes would "
    "fill. Build the tool with function_tool from the function as it is to run, and leave "
    "the function as it is from then on."
)


def _wrapped_callable(tool: FunctionTool) -> Any:
    """The callable ``function_tool`` was given for this tool, as the SDK's own invoker
    keeps it, or None where the invoker keeps none that can be called."""
    get_callable = getattr(tool.on_invoke_tool, "_get_wrapped_callable", None)
    func = get_callable() if callable(get_callable) else None
    return func if callable(func) else None


def _dispatch_refusal(func: Any) -> Optional[str]:
    """Why a callable on the way to the tool's code is one of the three kinds this gate
    still asks for itself, or None.

    The questions are asked of every callable :func:`_reached_callables` finds: the
    callable, what ``__wrapped__`` leads to, the function a ``functools.lru_cache`` wrapper
    calls and the one it names, a bound method's function, a callable object's ``__call__``
    and the callable a ``functools.partialmethod`` holds (:func:`_steps`). Three kinds are
    refused wherever they stand among those:

    - a ``functools.singledispatch`` function or a ``singledispatchmethod``, with or
      without an implementation registered: which implementation runs is chosen at call
      time, and one can be registered between the moment a call is judged and the moment
      it runs (the SDK judges every call of a model turn before any tool body runs);
    - a ``weakref.proxy``: reading ``__wrapped__`` from it reads the attribute of the
      object it stands for, so a walk would step past that object, and a dispatcher behind
      a proxy would not be asked;
    - a callable that is or carries a ``functools.partialmethod``: ``inspect`` reads the
      parameters of the callable the partialmethod holds as the tool's own.

    A callable they cannot be asked of is refused, and so is a tool with more callables on
    the way than the questions are asked of. A cache whose function cannot be told
    (``UnreadCache``, raised by the kernel's ``cache_target`` in :func:`_steps`) is the
    kernel's refusal and gets the kernel's reason. The kernel asks each of the three as
    well (:func:`_kernel_refusal`); these are the copies that stay in this package until
    the kernel release that moves them."""
    try:
        reached, complete = _reached_callables(func)
        dispatches = any(_is_dispatcher(link) for link in reached)
        proxied = any(type(link) in weakref.ProxyTypes for link in reached)
        partialmethod = any(_held_partialmethod(link) is not None for link in reached)
    except _UnreadCache as refused:
        return refusal_reason(refused, call_style=_CALL["call_style"])
    except Exception as exc:  # noqa: BLE001, a callable the gate cannot question is refused
        return _DISPATCH_NOT_READ.format(type(exc).__name__)
    if dispatches:
        return _SINGLEDISPATCH
    if proxied:
        return _WEAK_PROXY
    if partialmethod:
        return _PARTIALMETHOD_REFUSED
    if not complete:
        return _TOO_MANY_WRAPPERS
    return None


def _kernel_refusal(func: Any, takes_context: bool, names: list[str]) -> Optional[str]:
    """Why no call to ``func`` can be judged, by the kernel's reading of it, or None.

    Whether a call can be judged is the kernel's answer
    (``recusal.invocation.judged_parameters``), asked the way the SDK calls the tool
    (``_CALL``, and one leading argument where the SDK's own schema says the first
    parameter is its run context), and the reason for a refusal is the kernel's
    (``refusal_reason``), whole and alone: what was found, how to remove the cause, and
    what a call by position does where that matters. It names parameters, never a value.
    The gate holds no rule and no reason of its own for a wrapper on the way.

    ``names`` are the parameters the SDK passes a value for, in the order of the
    signature it built its schema from (:func:`_judged_names`). The kernel's verdict is
    about the parameters the function shows now, so the two are held to each other: the
    same names, in the same order, or the tool is refused. The values are named by the
    SDK's schema and never by a guess."""
    try:
        parameters = judged_parameters(func, (), leading=1 if takes_context else 0, **_CALL)
    except Exception as refused:  # noqa: BLE001, every refusal of the kernel's is one here
        return refusal_reason(refused, call_style=_CALL["call_style"])
    if [name for name, _ in parameters] != names:
        return _OTHER_PARAMETERS
    return None


def _schema_changed(func: Any, schema: FuncSchema) -> bool:
    """Whether the function now shows another signature than the one the SDK's schema
    keeps of it from when the tool was made.

    The SDK fills each call from that kept signature, a value by position or by keyword
    as its parameter's kind there says (``FuncSchema.to_call_args``), and the kernel's
    verdict is about the kinds the function shows now. 0.2.5 held every level it read to
    the SDK's signature, name and kind; the kernel holds them to the function as it
    stands. So the two are held to each other here: ``function_schema`` builds the kept
    signature with ``inspect.signature(func)``, and the same call now builds the one it
    is compared with, whole; no parameter of either is read here. ``inspect.signature``
    evaluates no annotation and builds no model, so no code of the tool's annotations
    runs for this and no warning of the SDK's model building is raised. A function whose
    signature cannot be built now has changed.

    Asked of a routine only (a function, a method, a built-in), whose signature the SDK
    reads as it is. Of a callable object the SDK builds its schema from an adapter of its
    own (``agents/tool.py``, the branch after ``inspect.isroutine(func) or
    inspect.isclass(func)``), so the two cannot be compared this way, and a kind that
    changes on one after the tool was made is not held here."""
    if not inspect.isroutine(func):
        return False
    try:
        now = inspect.signature(func)
    except Exception:  # noqa: BLE001, no signature of the function as it stands
        return True
    return now != schema.signature


def _tool_refusal(tool: FunctionTool) -> Optional[str]:
    """Why no call to this function tool could be judged, or None if calls can be.

    Asked in this order: that the tool was built by ``function_tool``, and that it has no
    variadic parameter (:func:`_judged_names`); the SDK's own rule for a parameter model
    it prepares without running the tool's code (:func:`_unprepared_parameters`) and the
    keys of a mapping parameter (:func:`_mapping_keys_refusal`), both read from the SDK's
    model; the three questions this gate still asks of the callables on the way
    (:func:`_dispatch_refusal`); the kernel's reading of the function
    (:func:`_kernel_refusal`); and that the function still shows, by name and kind, the
    signature the SDK's schema kept of it when the tool was made (:func:`_schema_changed`).

    ``gate_tools`` raises with this when the tool is gated, so a tool the gate would refuse
    on every call is found when the agent is built; the guardrail asks again on every call."""
    try:
        schema = _sdk_schema(tool)
        positional, keyword = _judged_names(schema)
    except TypeError as exc:
        return str(exc)
    why = _unprepared_parameters(schema) or _mapping_keys_refusal(schema)
    if why is not None:
        return why
    func = _wrapped_callable(tool)
    if func is None:
        return _NO_FUNCTION
    why = _dispatch_refusal(func) or _kernel_refusal(
        func, bool(schema.takes_context), [*positional, *keyword]
    )
    if why is None and _schema_changed(func, schema):
        return _OTHER_PARAMETERS
    return why


_AGENT_TOOL_NOT_READ = (
    "its invoker does not expose the adapter the SDK validates an agent tool's arguments "
    "with, so the gate cannot tell what the sub-agent would be given. Build the tool with "
    "`agent.as_tool(...)`."
)

_AGENT_TOOL_DATA_ONLY = (
    "The gate works out what the sub-agent is given only for a Pydantic model the SDK's "
    "own rule for data-only validation admits (`can_prepare_without_user_code`) and that "
    "is written out with no code of its own. Declare fields that are str, int, float, "
    "bool, None, Literal and lists of them, with JSON defaults, and build other types "
    "inside the sub-agent's own tools."
)


def _data_only(schema: Any) -> bool:
    """The SDK's rule for one core schema, for a node that may not be a schema at all."""
    return type(schema) is dict and "type" in schema and _is_data_only_schema(schema)


def _outside_cause(schema: Any) -> str:
    """What puts a field's core schema outside the SDK's data-only set, read the way the
    SDK's own rule reads it (``_is_data_only_schema``): under a default, an ``Optional``,
    a list, a mapping and a union, down to the part the rule stops at. A ``str`` and a
    ``list`` are in the set, so a string is named by its pattern and a list by what it
    holds; anything else by its pydantic core type."""
    kind = schema.get("type") if type(schema) is dict else None
    if kind in ("default", "nullable"):
        return _outside_cause(schema.get("schema"))
    if kind == "str" and "pattern" in schema:
        return "a string pattern"
    if kind == "list" and not _data_only(schema.get("items_schema", {"type": "any"})):
        return f"a list of {_outside_cause(schema.get('items_schema'))}"
    if kind == "dict":
        for key, part in (("keys_schema", "keys"), ("values_schema", "values")):
            if not _data_only(schema.get(key, {"type": "any"})):
                return f"a mapping with {part} of {_outside_cause(schema.get(key))}"
    if kind == "union":
        for choice in schema.get("choices") or ():
            if not _data_only(choice):
                return f"a union with {_outside_cause(choice)}"
    if kind == "literal":
        return "a `Literal` of values other than None, a bool, an int or a str"
    if type(kind) is str and kind.startswith("function-"):
        return f"a validator, pydantic core type `{kind}`"
    return f"pydantic core type `{kind}`" if type(kind) is str else "pydantic core type unknown"


def _agent_tool_parameters_reason(core: Any) -> str:
    """Why a ``parameters`` type is not one the gate works out the sub-agent's input for.
    A cause that lies in one field names the field and what puts it outside the
    data-only set (:func:`_outside_cause`); a cause on the type as a whole names that."""
    kind = core.get("type") if type(core) is dict else None
    if type(kind) is str and kind.startswith("function-"):
        return (
            "its `parameters` type has a validator of its own on the type as a whole (a "
            f"`model_validator`, for one; its pydantic core type is `{kind}`). "
            f"{_AGENT_TOOL_DATA_ONLY}"
        )
    if type(core) is not dict or core.get("type") != "model":
        kind = core.get("type") if type(core) is dict else "unknown"
        return (
            f"its `parameters` type is not a Pydantic model the gate reads: its pydantic "
            f"core type is `{kind}` (a dataclass is `dataclass`, a model that refers to "
            f"itself is `definitions`). {_AGENT_TOOL_DATA_ONLY}"
        )
    named: list[str] = []
    writes: list[str] = []
    try:
        inner = core["schema"]
        for name, field in inner["fields"].items():
            own = field["schema"]
            if not _is_data_only_schema(own):
                if own.get("type") == "default" and _is_data_only_schema(own["schema"]):
                    named.append(
                        f"`{name}` (a default that is not JSON data, or a default factory "
                        "other than `list` or `dict`)"
                    )
                else:
                    named.append(f"`{name}` ({_outside_cause(own)})")
            elif _runs_code_to_serialize(field):
                writes.append(f"`{name}`")
        computed = [f"`{each.get('property_name')}`" for each in inner.get("computed_fields") or ()]
    except Exception:  # noqa: BLE001, the refusal stands without the field's name
        named, writes, computed = [], [], []
    if named:
        return (
            f"its `parameters` model has a field outside the data-only set: "
            f"{', '.join(named)}. {_AGENT_TOOL_DATA_ONLY}"
        )
    if writes or computed:
        return (
            f"its `parameters` model writes {', '.join(writes + computed)} out through code "
            "of its own (a serializer, a computed field or `exclude_if`), which the SDK "
            f"runs again after the gate. {_AGENT_TOOL_DATA_ONLY}"
        )
    return (
        "its `parameters` model is not one the SDK's rule for data-only validation admits "
        "(a validator or a serializer on the model, a custom `__init__`, "
        "`model_post_init`, a private attribute, `defer_build`, a model that refers to "
        f"itself, a pydantic plugin). {_AGENT_TOOL_DATA_ONLY}"
    )


#: The code of the function ``contextlib.AsyncContextDecorator`` returns when an async
#: context manager is written as a decorator. A function running this code does one thing:
#: it enters the manager and awaits the ``func`` of its closure with the arguments it was
#: given, unchanged. It is found by identity in the standard library, never by name.
_ASYNC_DECORATOR_CODE = tuple(
    const
    for const in contextlib.AsyncContextDecorator.__call__.__code__.co_consts
    if inspect.iscode(const)
)

#: The most decorators of that kind read on the way to an agent tool's function. The SDK
#: writes one (``agent_tool_input_guardrails``, from openai-agents 0.27.0).
_MAX_AGENT_TOOL_DECORATORS = 4


def _agent_tool_adapter_holder(implementation: Any) -> Any:
    """The function of the SDK's that holds an agent tool's adapter in its closure.

    Up to openai-agents 0.26 that is the invocation function itself. From 0.27.0 the SDK
    wraps it in an async context manager written as a decorator, so the invocation
    function is the standard library's wrapper and the SDK's function is the ``func`` that
    wrapper awaits. The gate steps through such a wrapper only where its code is the
    standard library's own (:data:`_ASYNC_DECORATOR_CODE`), which passes the arguments on
    unchanged; any other wrapper is not stepped through, so the adapter is not found and
    the tool is refused. Raises ``TypeError`` for what ``inspect`` cannot read."""
    for _ in range(_MAX_AGENT_TOOL_DECORATORS + 1):
        code = getattr(implementation, "__code__", None)
        if not any(code is known for known in _ASYNC_DECORATOR_CODE):
            return implementation
        implementation = inspect.getclosurevars(implementation).nonlocals.get("func")
    return None


def _agent_tool_adapter(tool: FunctionTool) -> Any:
    """The adapter the SDK validates this agent tool's arguments with and writes the
    sub-agent's input from, or None for the default ``as_tool`` (one ``input`` string,
    which the SDK hands to the sub-agent as it is).

    Read from the SDK's own invocation function, which holds it, as :func:`_sdk_schema`
    reads a function tool's schema: one authority, never a second model built from the
    ``parameters`` type. Where the SDK wraps that function in a context manager of its
    own, the function the wrapper awaits is read (:func:`_agent_tool_adapter_holder`).
    Raises ``TypeError`` for an agent tool that carries none."""
    implementation: Any = getattr(tool.on_invoke_tool, "_invoke_tool_impl", None)
    try:
        holder = _agent_tool_adapter_holder(implementation)
        adapter: Any = inspect.getclosurevars(holder).nonlocals.get("params_adapter")
    except TypeError:
        adapter = None
    core = getattr(adapter, "core_schema", None)
    if type(core) is not dict or not all(
        callable(getattr(adapter, method, None)) for method in ("validate_python", "dump_python")
    ):
        raise TypeError(_AGENT_TOOL_NOT_READ)
    return None if core.get("cls") is AgentAsToolInput else adapter


def _runs_code_to_serialize(node: Any) -> bool:
    """Whether a core schema writes a value out through code of the model's own: a
    serializer on a field or on the model, a computed field, or a field left out by a
    callable (``Field(exclude_if=...)``)."""
    if type(node) is dict:
        if (
            "serialization" in node
            or node.get("computed_fields")
            or "serialization_exclude_if" in node
        ):
            return True
        return any(_runs_code_to_serialize(item) for item in node.values())
    if type(node) is list:
        return any(_runs_code_to_serialize(item) for item in node)
    return False


def _agent_tool_refusal(tool: FunctionTool) -> Optional[str]:
    """Why the input a sub-agent would be given could not be judged, or None if it can.

    With ``agent.as_tool(parameters=Model)`` the SDK validates the arguments against the
    model, which converts types, fills defaults and drops what the model does not name,
    and hands the sub-agent the result written back out as JSON. The gate judges that
    result, from the SDK's own adapter (:func:`_agent_tool_input`). The SDK then validates
    the arguments again itself, so the two agree only when validating and writing out run
    none of the model's own code; the rule for that is the SDK's
    (``can_prepare_without_user_code``, which reads a Pydantic model), with serializers
    and computed fields refused beside it. ``gate_tools`` raises with this when the tool
    is gated, and the guardrail asks again on every call."""
    try:
        adapter = _agent_tool_adapter(tool)
    except TypeError as exc:
        return str(exc)
    if adapter is None:
        return None
    core = adapter.core_schema
    try:
        data_only = (
            core.get("type") == "model"
            and can_prepare_without_user_code(core["cls"])
            and not _runs_code_to_serialize(core)
        )
    except Exception:  # noqa: BLE001, a parameters type the gate cannot read is refused
        data_only = False
    return None if data_only else _agent_tool_parameters_reason(core)


def _agent_tool_input(tool: FunctionTool, proposed: dict[str, Any]) -> dict[str, Any]:
    """What the sub-agent behind an agent tool is given for the arguments ``proposed``.

    For the default ``as_tool`` that is the arguments themselves. For
    ``as_tool(parameters=Model)`` it is what the SDK's own adapter makes of them, by the
    two calls the SDK makes: validated (types converted, defaults filled, other keys
    dropped) and written back out as JSON data. Returned as a detached copy. Raises
    ``ValueError`` when the arguments do not validate and ``TypeError`` when the result
    is not a JSON object."""
    adapter = _agent_tool_adapter(tool)
    if adapter is None:
        return proposed
    try:
        validated = adapter.validate_python(proposed)
    except Exception as exc:  # noqa: BLE001, pydantic's ValidationError, which is a ValueError
        raise ValueError("the arguments do not validate against its parameters") from exc
    try:
        given = _detached(adapter.dump_python(validated, mode="json"))
    except TypeError as exc:  # a non-finite number: text such as "nan" for a float field
        raise ValueError(f"the validated arguments are not JSON data: {exc}") from exc
    if type(given) is not dict:
        raise TypeError("the validated arguments are not a JSON object")
    return dict(given)


def _effective_arguments(schema: FuncSchema, prepared: Any) -> dict[str, Any]:
    """Name the invocation the SDK prepared: positional values bound to the parameters the
    SDK passes by position (its context parameter excluded, by its own ``takes_context``),
    keyword values as they are, so the policy and the audit fingerprint read exactly what
    the function will receive. The values are returned as a detached copy of JSON data.

    Raises ``TypeError`` when the prepared values are not one for each parameter, since the
    names would then be a guess, and when a value is not JSON data (a non-finite number)."""
    positional, keyword = _judged_names(schema)
    if len(prepared.args) != len(positional) or set(prepared.kwargs) != set(keyword):
        raise TypeError("the prepared values are not one for each of the tool's parameters")
    effective = dict(zip(positional, prepared.args))
    effective.update(prepared.kwargs)
    detached: dict[str, Any] = _detached(effective)
    return detached


def _uninspectable(prepared: Any) -> bool:
    """The SDK prepares nothing (empty, and not "unchanged") when the parameter model runs
    user code (a custom validator, a default factory) or the arguments do not validate."""
    return not prepared.args and not prepared.kwargs and not prepared.unchanged


def _proposed(
    tool_name: str, arguments: str, record: dict
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """The arguments the model proposed, as a JSON object: ``(arguments, None)``, or
    ``(None, reason)`` for text that is not one, and for arguments that are not text.

    The arguments are JSON text: exactly a ``str``, ``bytes`` or a ``bytearray``, which
    ``json.loads`` decodes. None stands for no arguments, as empty text does. Anything
    else (a ``dict`` that looks decoded already, a list, a number, a bool) is refused
    and not read: what would be executed for it is not known here, and ``json.loads``
    raises ``TypeError`` for it, which would leave this function as an exception and not
    as a refusal. That holds for an empty ``dict`` or list, ``0`` and ``False`` too,
    which were read as no arguments. The type is asked exactly, and the value is never
    asked whether it is true: an instance of a subclass of ``str`` or ``bytes`` can
    answer for its own truth and its own decoding (one that says it is false was read as
    no arguments), so it is refused like any other value. With a recording, such a
    refusal is bound to the name of the type the arguments arrived as, since they may
    not be data.

    A non-finite number (``NaN``, ``Infinity``, a literal too large for a float) is not
    JSON data: no policy can compare it and no record can fingerprint it, so it is refused
    here, before the policy runs, with or without a recording. So are arguments that hold
    a value more than ``_MAX_DEPTH`` levels down, before anything else reads them. Those
    refusals are bound to the argument text, as the one for malformed JSON is."""
    if arguments is None:
        text: Any = "{}"
    elif type(arguments) is str or type(arguments) is bytes or type(arguments) is bytearray:
        text = arguments if len(arguments) else "{}"
    else:
        kind = _type_name(arguments)
        return None, _unjudgeable(
            tool_name, _NOT_TEXT.format(kind), {"arguments_type": kind}, record
        )
    try:
        args = json.loads(text)
    except RecursionError:
        return None, _unjudgeable(tool_name, _TOO_DEEP, arguments, record)
    except ValueError:
        return None, _unjudgeable(tool_name, "arguments are not valid JSON", arguments, record)
    if _too_deep(args):
        return None, _unjudgeable(tool_name, _TOO_DEEP, arguments, record)
    try:
        args = _detached(args)
    except TypeError:
        return None, _unjudgeable(
            tool_name,
            "arguments hold a non-finite number, which is not JSON data",
            arguments,
            record,
        )
    if not isinstance(args, dict):
        return None, _unjudgeable(tool_name, "arguments are not a JSON object", args, record)
    return args, None


#: Given the call's tool context, the recording arguments ``decide`` takes for it
#: (``audit=``, ``surface=``, ``tool_use_id=``, ...). ``recusal_openai_agents.recording``
#: builds one.
Recording = Callable[[Any], dict]


def _unjudgeable(tool_name: str, detail: str, proposal: Any, record: dict) -> str:
    """The reason for a call the gate refuses before any policy runs.

    Without recording arguments it is the plain text. With them
    (the audited gate) the refusal goes through ``decide`` like every other,
    so it is one entry on the log, bound to the arguments as the model proposed them, and
    the reason the model reads is the one on the record.
    """
    if not record:
        return f"Recusal refused `{tool_name}`: {detail}"
    bound = proposal if isinstance(proposal, dict) else {"input": proposal}

    def unjudgeable(_name: str, _input: dict[str, Any]) -> List[Finding]:
        return [Finding.fail("recusal_unjudgeable_input", severity="CRITICAL", message=detail)]

    try:
        _, reason = decide(tool_name, bound, unjudgeable, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, the refusal stands even if the record cannot be written
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason


def _refusal(tool_name: str, arguments: str, policy: Policy, **record: Any) -> str | None:
    """Judge a call by the JSON arguments as given: the reason it is refused, or None.

    This is the seam where the gate holds nothing but the argument text (the hosted MCP
    approval callback: the call is made on OpenAI's servers with these arguments, and what
    the MCP server there does with them, type conversion and defaults included, is not
    seen). Function tools go through :func:`_function_tool_refusal`, which judges the
    invocation the SDK prepared.
    ``record`` goes straight to ``decide``, which then writes the decision to an audit log.
    """
    args, refused = _proposed(tool_name, arguments, record)
    if args is None:
        return refused
    try:
        decision, reason = decide(tool_name, args, policy, safe_errors=True, **record)
    except Exception as exc:
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason if decision == "deny" else None


def _function_tool_refusal(
    tool_name: str,
    arguments: str,
    policy: Policy,
    tool: FunctionTool,
    ctx: Any = None,
    **record: Any,
) -> str | None:
    """Return the reason a function tool call is refused, or None to run it.

    The policy judges the invocation the SDK prepared from the arguments: validated against
    the tool's parameter model, defaults filled, types coerced, which is what the function
    receives, not the raw JSON the model wrote (``{"amount": "50"}`` reaches an ``int``
    parameter as ``50``; an omitted parameter reaches it as its default). When the call is
    allowed, that same prepared invocation is pinned on the tool context, so the SDK
    executes exactly what was judged, with no second validation in between.

    The SDK prepares nothing for a parameter model that runs user code (a custom validator,
    a default factory) or holds an application model (a nested ``BaseModel`` parameter),
    because preparing it would run the tool's code before the gate; such a tool is refused
    when it is gated, and its calls are refused here (:func:`_tool_refusal`), since the
    value it would execute cannot be judged. Validate inside the tool body and declare
    data-only parameters (scalars, lists and dicts of them). A prepared value that is not
    JSON data (the string ``"nan"`` read as a float) is refused the same way.

    A call to an agent tool (``agent.as_tool(...)``) has no prepared invocation: the policy
    judges the input the sub-agent is given (:func:`_agent_tool_input`). For the default
    ``as_tool`` that is the arguments as proposed; for ``as_tool(parameters=Model)`` it is
    the arguments as the SDK's adapter validates them and writes them back out, and
    arguments that do not validate are refused before the policy runs.

    ``record`` goes straight to ``decide``, so a gate that puts the decision on a log
    (``audited_agent``, ``audited_tools``) decides, and refuses, exactly as this one does. The
    entry for a judged call carries the fingerprint of the prepared invocation, named and
    projected to JSON data; a call refused before judgment is bound to the arguments as
    the model proposed them.
    """
    args, refused = _proposed(tool_name, arguments, record)
    if args is None:
        return refused
    if getattr(tool, "_is_agent_tool", False):
        # agent.as_tool(): the parent's policy judges the input the sub-agent is given, and
        # the sub-agent's own gate (which gate_tools requires) judges the calls it makes
        why = _agent_tool_refusal(tool)
        if why is not None:
            return _unjudgeable(tool_name, why, args, record)
        try:
            given = _agent_tool_input(tool, args)
        except Exception as exc:  # noqa: BLE001, an input the gate cannot work out is refused
            detail = str(exc) if type(exc) is ValueError else type(exc).__name__
            return _unjudgeable(
                tool_name,
                f"the input the sub-agent would be given cannot be judged ({detail})",
                args,
                record,
            )
        try:
            decision, reason = decide(tool_name, given, policy, safe_errors=True, **record)
        except Exception as exc:
            return (
                f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
            )
        return reason if decision == "deny" else None
    why = _tool_refusal(tool)
    if why is not None:
        return _unjudgeable(tool_name, why, args, record)
    schema = _sdk_schema(tool)
    prepared = tool.on_invoke_tool.prepare_arguments(arguments, tool_name)  # type: ignore[attr-defined]
    if prepared is None or _uninspectable(prepared):
        if any(_judged_names(schema)):
            detail = "they do not validate against the tool's parameters"
        else:
            detail = "the tool takes no arguments and the call supplies some"
        return _unjudgeable(
            tool_name,
            f"the arguments the tool would execute cannot be judged: {detail}",
            args,
            record,
        )
    try:
        effective = _effective_arguments(schema, prepared)
    except Exception as exc:  # noqa: BLE001, an invocation the gate cannot name is refused
        detail = str(exc) if type(exc) is TypeError else type(exc).__name__
        return _unjudgeable(
            tool_name,
            f"the arguments the tool would execute cannot be judged ({detail})",
            args,
            record,
        )
    try:
        decision, reason = decide(tool_name, effective, policy, safe_errors=True, **record)
    except Exception as exc:
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    if decision == "deny":
        return reason
    if ctx is not None:
        ctx._function_tool_arguments = prepared  # the SDK executes exactly what was judged
    return None


def _duplicate_names(tools: Any) -> list[str]:
    """Function-tool names that appear more than once, sorted; the SDK resolves such names
    last-wins at execution, so a guardrail could judge one tool while another runs."""
    names = [t.name for t in tools if isinstance(t, FunctionTool)]
    return sorted({n for n in names if names.count(n) > 1})


def _shared_name_reason(tools: Any) -> Optional[str]:
    """Why function tools that share a name cannot be gated, or None when no name is shared.

    Two tools under one name (and one ``tool_namespace``, or none) are resolved by the SDK
    last-wins. Two tools under one name in different namespaces are resolved by namespace
    and both can run, but a policy and the audit record are given the tool's own name
    without the namespace, so they could not tell the two apart."""
    duplicates = _duplicate_names(tools)
    if not duplicates:
        return None
    qualified = [
        (getattr(t, "_tool_namespace", None), t.name) for t in tools if isinstance(t, FunctionTool)
    ]
    if any(qualified.count(pair) > 1 for pair in qualified):
        return (
            f"function tools share a name {duplicates!r}; the SDK resolves a shared name "
            "last-wins at execution, so a guardrail could judge one tool while another runs. "
            "Give every function tool a unique name."
        )
    return (
        f"function tools in different namespaces share a name {duplicates!r}; a policy and "
        "the audit record are given a tool's own name without its namespace, so they could "
        "not tell the tools apart. Give every function tool a unique name."
    )


def _guardrail_for(
    policy: Policy,
    holder: list[FunctionTool],
    recording: Optional[Recording] = None,
) -> ToolInputGuardrail[Any]:
    """A tool input guardrail bound to ONE tool: the gated copy ``gate_tools`` puts into
    ``holder`` after building it. The guardrail judges and pins that object, never a tool
    rediscovered by name from the agent (``data.agent.tools`` is metadata, and with a shared
    name the SDK executes the last tool while a lookup would find the first). Unbound, it
    refuses every call. ``recording`` puts every decision, these refusals included, on an
    audit log; a ``recording`` that raises refuses the call."""

    def gate(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        ctx = data.context
        try:
            record = dict(recording(ctx)) if recording is not None else {}
        except Exception as exc:  # noqa: BLE001, a gate that cannot record must not run the call
            return ToolGuardrailFunctionOutput.reject_content(
                f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
            )
        if not holder:
            return ToolGuardrailFunctionOutput.reject_content(
                _unjudgeable(
                    ctx.tool_name,
                    "this guardrail is bound to no tool; attach it with gate_tools or gated_agent",
                    ctx.tool_arguments,
                    record,
                )
            )
        tool = holder[0]
        if ctx.tool_name != tool.name:
            return ToolGuardrailFunctionOutput.reject_content(
                _unjudgeable(
                    ctx.tool_name,
                    f"this guardrail is bound to {tool.name!r}",
                    ctx.tool_arguments,
                    record,
                )
            )
        reason = _function_tool_refusal(
            ctx.tool_name, ctx.tool_arguments, policy, tool, ctx, **record
        )
        if reason is not None:
            return ToolGuardrailFunctionOutput.reject_content(reason)
        return ToolGuardrailFunctionOutput.allow()

    gate.recusal_gate = True  # type: ignore[attr-defined]
    # the decorator form: the SDK types the function and the name as separate overloads,
    # and builds the same ToolInputGuardrail either way
    return tool_input_guardrail(name=GUARDRAIL_NAME)(gate)


def recusal_guardrail(policy: Policy) -> ToolInputGuardrail[Any]:
    """The guardrail as a standalone object, kept for the documented name: it is bound to no
    tool and therefore refuses every call. Attach guardrails with ``gate_tools`` or
    ``gated_agent``, which bind each one to the tool it protects."""
    return _guardrail_for(policy, [])


def _carries_gate(tool: FunctionTool) -> bool:
    return any(
        getattr(guardrail.guardrail_function, "recusal_gate", False)
        for guardrail in tool.tool_input_guardrails or ()
    )


def _ungateable_reason(agent: Any) -> str | None:
    """Why an agent can run a tool the guardrail never sees, or None if it cannot."""
    if type(agent) is not Agent:
        return (
            f"{type(agent).__name__} is not a plain Agent; a subclass can add tools at run "
            "time that the guardrail never sees"
        )
    if agent.mcp_servers:
        return "it has mcp_servers, whose tools the guardrail cannot see"
    if agent.handoffs:
        return "it has handoffs, which hand the conversation to another agent's tools"
    if agent.prompt is not None:
        return _PROMPT_REASON
    settings = _settings_reason(agent)
    if settings is not None:
        return f"its {settings}"
    shared = _shared_name_reason(agent.tools)
    if shared is not None:
        return f"its {shared}"
    return None


#: Why an agent with a ``prompt`` is not gated. With a prompt the SDK sends the request
#: under a prompt stored on OpenAI's servers, which can configure tools of its own.
_PROMPT_REASON = (
    "it has a prompt, and a prompt stored on OpenAI's servers can configure tools that are "
    "not in the agent's tools list, which no gate sees. Put the instructions and the tools "
    "on the agent itself."
)


#: Request fields that configure tools the provider runs, or a stored prompt that can.
_TOOL_REQUEST_KEYS = ("tools", "prompt", "plugins", "web_search_options", "mcp_servers")


def _settings_reason(agent: Any) -> Optional[str]:
    """Why an agent's ``model_settings`` could configure tools no gate sees, or None.

    The SDK merges ``extra_body`` into the body of every model request: a ``tools`` key
    there replaces the agent's own tool list in the request, and a stored ``prompt`` or
    another of these keys is sent beside it. ``extra_args`` are passed as arguments of the
    request call: a ``prompt`` there is sent with a Responses request, and a ``tools`` key
    makes the SDK's OpenAI models raise ``TypeError`` before anything is sent. All of
    these keys are refused in both. Only the agent's own
    settings are read: settings given to a run (``RunConfig(model_settings=...)``) are not
    known when the agent is gated."""
    settings = getattr(agent, "model_settings", None)
    for field in ("extra_body", "extra_args"):
        extra = getattr(settings, field, None)
        if not isinstance(extra, Mapping):
            continue
        found = [key for key in _TOOL_REQUEST_KEYS if key in extra]
        if found:
            return (
                f"model_settings.{field} sets {_quoted(found)}, which can put tools into the "
                "model request that are not in the agent's tools list, which no gate sees. "
                "Put the tools on the agent itself."
            )
    return None


def _tools_gated(tools: Any, agent_gated: Callable[[Any], bool]) -> bool:
    """True if every tool is a function tool that carries the Recusal guardrail. A sub-agent
    behind ``as_tool`` must also be gated itself, which ``agent_gated`` answers for it."""
    for tool in tools:
        if not isinstance(tool, FunctionTool) or not _carries_gate(tool):
            return False
        if getattr(tool, "_is_codex_tool", False):
            return False
        if getattr(tool, "_is_agent_tool", False):
            if not agent_gated(getattr(tool, "_agent_instance", None)):
                return False
    return True


def is_gated(agent: Any, _seen: set[int] | None = None) -> bool:
    """True if every tool this agent can run passes through a Recusal guardrail."""
    seen = set() if _seen is None else _seen
    if id(agent) in seen:
        return True
    seen.add(id(agent))
    if _ungateable_reason(agent) is not None:
        return False
    return _tools_gated(agent.tools, lambda sub: is_gated(sub, seen))


def gate_tools(
    tools: list[Any],
    policy: Policy,
    recording: Optional[Recording] = None,
    *,
    agent_gated: Optional[Callable[[Any], bool]] = None,
) -> list[FunctionTool]:
    """Return copies of the tools with the Recusal guardrail added; the originals are unchanged.

    Raises TypeError, naming the tool, for anything the guardrail cannot see and for a
    function tool no call to which could be judged (a parameter the SDK prepares only by
    running the tool's code, a variadic parameter, a wrapper with a parameter of its own,
    an agent tool whose ``parameters`` type runs code of its own).
    ``recording`` puts every decision of every guardrail it attaches on an audit log.
    ``agent_gated`` answers whether a sub-agent behind ``as_tool`` is itself gated; it is
    this package's ``is_gated`` unless a package that gates more seams passes its own.
    """
    shared = _shared_name_reason(tools)
    if shared is not None:
        raise TypeError(f"Recusal cannot gate these tools: {shared}")
    if agent_gated is None:
        agent_gated = is_gated
    gated = []
    for tool in tools:
        name = getattr(tool, "name", None) or "(unnamed)"
        if not isinstance(tool, FunctionTool):
            raise TypeError(
                f"Recusal cannot gate {type(tool).__name__} {name!r}: tool input guardrails "
                "run only on function tools"
            )
        if getattr(tool, "_is_codex_tool", False):
            raise TypeError(
                f"Recusal cannot gate the Codex tool {name!r}: it runs its own commands"
            )
        if not getattr(tool, "_is_agent_tool", False):
            why = _tool_refusal(tool)
            if why is not None:
                raise TypeError(f"Recusal cannot gate {name!r}: {why}")
        if getattr(tool, "_is_agent_tool", False):
            if not agent_gated(getattr(tool, "_agent_instance", None)):
                raise TypeError(
                    f"Recusal cannot gate agent tool {name!r}: its agent's own tool calls are "
                    "not gated. Use gated_agent(sub_agent, policy).as_tool(...)"
                )
            why = _agent_tool_refusal(tool)
            if why is not None:
                raise TypeError(f"Recusal cannot gate agent tool {name!r}: {why}")
        holder: list = []
        guardrail = _guardrail_for(policy, holder, recording)
        copy = dataclasses.replace(
            tool, tool_input_guardrails=[*(tool.tool_input_guardrails or ()), guardrail]
        )
        holder.append(copy)  # the guardrail judges the very object the agent will execute
        gated.append(copy)
    return gated


def gated_agent(agent: Agent, policy: Policy, recording: Optional[Recording] = None) -> Agent:
    """Return a copy of the agent whose every tool call is judged by Recusal.

    Raises ValueError if the agent can run anything the guardrail cannot see, and TypeError
    for a tool ``gate_tools`` refuses. The copy has its own ``tools``, ``handoffs`` and
    ``mcp_servers`` lists: ``Agent.clone`` alone would share the original's, and a handoff
    appended to the original afterwards would then be the gated copy's too.
    """
    reason = _ungateable_reason(agent)
    if reason is not None:
        raise ValueError(f"Recusal cannot gate agent {agent.name!r}: {reason}")
    return agent.clone(
        tools=gate_tools(list(agent.tools), policy, recording),
        handoffs=list(agent.handoffs),
        mcp_servers=list(agent.mcp_servers),
    )
