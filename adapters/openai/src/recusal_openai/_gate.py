"""The gate for a loop the application owns: one decision function, two API shapes.

An application that calls the OpenAI API directly reads the function calls out of the
response, runs them, and sends the results back. That loop belongs to the application,
which makes it the place to put the gate:

- the Responses API: ``function_call`` output items, answered with ``function_call_output``
  input items (``gate_function_calls``);
- Chat Completions: ``tool_calls`` on the assistant message, answered with ``role: "tool"``
  messages (``gate_tool_calls``).

For every call the model proposes, the gate decodes the arguments the way the tool would
receive them, judges the call with ``recusal.decide``, runs the tool only if it is not
denied, and returns exactly one answer carrying that call's own id. Arguments that are not
a string, not valid JSON (``NaN`` and ``Infinity`` are not JSON), not a JSON object, that
hold a number Python reads as infinity or are nested more than 64 levels deep, a tool the
application does not have, and a policy that raises are all refused with a reason, never
run. An empty string is a call with no arguments.

A call that is not finished is refused the same way, before the policy runs: a
``function_call`` item whose ``status`` is not ``completed`` (an item with no status
passes), every function call of a response whose ``status`` is not ``completed`` (a
response with no status passes), and every tool call of a Chat Completions choice whose
``finish_reason`` is not ``stop``, ``tool_calls`` or ``function_call``. So is a
``function_call`` item that carries a ``namespace``: the tools are keyed by bare name, so
the gate could not tell two functions of the same name apart. The other fields of a
``function_call`` item are not read: a call the item marks ``async`` and a call whose
``caller`` is a program are judged and run like any other.

The gate calls tools synchronously. An ``async def`` tool is refused with a reason before
the policy runs, because calling it would only create a coroutine that nothing awaits. A
generator function is refused for the same reason: calling it runs none of its body. Both
are read through a ``functools.partial``, a ``staticmethod``, a bound method and
``functools.lru_cache``; a wrapper the application wrote (``functools.wraps`` included) is
not looked through, because it may await or consume what it wraps. A tool cached with
``functools.lru_cache`` is refused, before the policy runs, for a call that hands it a
list or an object: the cache cannot hash one.

Whether a tool's signature can be judged is the kernel's answer
(``recusal.invocation.unsupported_signature``). A reason it gives, and any exception it
raises, is a refusal of that one call before the policy runs; a refusal its walk makes by
a class of its own is given a reason of this gate's (``_signature_reason``). Where the
kernel reads the tool, the gate refuses one more shape by a rule of its own: a bound
object handed in by position past a wrapper that names a positional parameter
(``_kept_object_reason``). The gate calls every tool by keyword.

A refusal names a tool the application has by its name. Any other name is the model's
text: one of 1 to 64 printable characters with no backtick is used as sent, and any other
(longer, empty, not a string, or holding a backtick or a character that does not print)
is described by its length and never quoted.

A tool that raises: by default the exception leaves the gate, as it always has. Calls
earlier in the turn have run and their answers are lost with it, and calls later in the
turn do not run. ``answer_tool_errors=True`` answers the failed call with its exception's
class name under its own call id instead, and the rest of the turn is judged and run as
usual; the traceback goes to the ``recusal_openai`` logger, never to the model. The class
named is the exception's nearest built-in one, so no name an application chose is sent.

Default-deny on what the loop does not understand: an output item or tool call of a type
this gate does not handle (``custom_tool_call``, a hosted tool call, a type added in a later
SDK release) raises, naming the type, instead of being skipped. So does a Chat Completions
message that carries the legacy ``function_call`` field, which this gate does not read.
The SDK's answer types do not require a call id, so the gate refuses a call without one
and checks that every call got exactly one answer. A call id is echoed in its answer and
written on its audit entry exactly as sent, so the gate takes one of at most 256
characters: a longer one raises before anything in the turn runs. A message the gate
raises quotes a call id only if it is printable and holds no backtick, and otherwise
describes it by its length.

A keyword argument the gate does not take raises ``TypeError`` before anything is judged,
as does ``audit=`` without ``surface=``, and ``surface=``, ``actor=`` or ``control=`` with
a value when ``audit=`` is not passed at all. ``audit=None`` passed explicitly is the
plain gate: those keywords are then accepted and not used. A ``surface=`` or ``control=``
that ``recusal.decide`` would refuse raises ``ValueError`` naming the keyword, before
anything is judged.

The gate keeps no state between turns: a call id is checked within one turn only.

Hosted tools (web search, file search, code interpreter, image generation, remote MCP) run
on the provider's side, so nothing here can gate them. What reaches this loop is the
provider's record of the call (``web_search_call``, ``mcp_call``, ...). By default such a
record raises like any other unhandled item; ``allow_hosted_records=True`` lets a finished
record of a type in ``HOSTED_RECORD_TYPES`` pass, unjudged and unrecorded. A remote MCP
server configured to ask for approval sends an ``mcp_approval_request`` item, which this
gate does not judge: it raises, so the call is never approved by this loop.
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
import math
import types
from collections.abc import AsyncIterator, Iterator
from typing import Any, Callable, List, Optional

from openai.types.chat import ChatCompletion
from openai.types.responses import Response

import recusal
from recusal import Finding, decide

#: The oldest kernel this package runs beside, as the declared dependency says.
_FLOOR = (0, 17, 1)


def _release(version: str) -> tuple[int, ...]:
    """The numbers of a release, ``"0.17.1"`` as ``(0, 17, 1)``. A part that is not a
    number ends it, so a version with a suffix (``"0.17.1rc1"``) counts as older."""
    numbers: list[int] = []
    for part in version.split("."):
        if not part.isdigit():
            break
        numbers.append(int(part))
    return tuple(numbers)


# 0.17.1 is the first kernel whose walk refuses a bound argument a wrapper may keep where
# a call by keyword alone would fail, a held wrapper that takes a bound argument under
# another name than the function it hands the call to, and a held chain of `__wrapped__`
# that comes back on itself; the refusal classes the gate gives reasons of its own are
# imported below, and 0.15.1 has none of them. With an older kernel the package does not
# import: the version is asked first, so that the error names the floor. The declared
# dependency says the same; this holds where an installer was told to ignore it.
_TOO_OLD = (
    "recusal-openai requires recusal>=0.17.1: an older kernel's walk reads decorated tools "
    "that run a value no policy judged"
)
if _release(getattr(recusal, "__version__", "")) < _FLOOR:
    raise ImportError(_TOO_OLD)

# At the top level of the module, where the lock in ``tests/test_invocation.py`` reads what
# each gate imports from the kernel.
from recusal.invocation import BoundArgumentKept as _BoundArgumentKept  # noqa: E402
from recusal.invocation import DeclaredSignature as _DeclaredSignature  # noqa: E402
from recusal.invocation import DispatchedAtCallTime as _DispatchedAtCallTime  # noqa: E402
from recusal.invocation import HiddenWrapper as _HiddenWrapper  # noqa: E402
from recusal.invocation import OpenDispatch as _OpenDispatch  # noqa: E402
from recusal.invocation import PartialMethodSignature as _PartialMethodSignature  # noqa: E402
from recusal.invocation import ProxiedCallable as _ProxiedCallable  # noqa: E402
from recusal.invocation import UnreadCache as _UnreadCache  # noqa: E402
from recusal.invocation import WeakProxy as _WeakProxy  # noqa: E402
from recusal.invocation import cache_target as _cache_target  # noqa: E402
from recusal.invocation import detached as _detached  # noqa: E402
from recusal.invocation import json_data as _json_data  # noqa: E402
from recusal.invocation import own_parameters as _own_parameters  # noqa: E402
from recusal.invocation import reached_callables as _reached_callables  # noqa: E402
from recusal.invocation import reached_parameters as _reached_parameters  # noqa: E402
from recusal.invocation import unsupported_signature as _unsupported_signature  # noqa: E402

#: A Recusal policy: ``policy(tool_name, tool_input)`` returns a list of findings.
Policy = Callable[[str, dict], List[Any]]


# --- the reasons for what the kernel's walk refuses ----------------------------------------
#
# How this gate calls a tool, which the reasons below rely on: ``_judge`` binds the
# decoded arguments to the tool's signature by name and calls ``func(**invocation)``, so
# every argument the model sent, and every default, is passed by keyword. The only
# values that go in by position are the ones a callable on the way binds itself: the
# object of a bound method (``self``, or ``cls`` for a class method) and the positional
# arguments of a ``functools.partial``. So where the kernel's walk says that a call by
# keyword fails and one by position runs each value one place off, a call this gate makes
# fails with a ``TypeError``, which leaves the gate as any tool's exception does (or is
# answered with ``answer_tool_errors=True``), and nothing runs shifted. A wrapper whose
# own body passes the values on by position is another matter (``_kept_object_reason``).

#: How every reason that says what to write ends. Each reason's advice removes the cause;
#: this says why calling the refused function from a plain function does not.
_BODY_NOT_READ = (
    "The gate reads a plain function's parameters and never its body, so a plain function "
    "that calls the refused one is gated with the cause still inside it."
)

#: For a reason that quotes the kernel's text for a bound argument (``HiddenWrapper``,
#: ``BoundArgumentKept``): that text can end with the advice to take the argument under
#: the name the function has for that place and hand it on by position. Where another
#: wrapper on the way keeps the object (a method decorator that does not pass ``self``
#: on), the tool so rewritten is refused by this gate where its rule for a bound object
#: finds it, and is otherwise gated: called by keyword, as this gate calls it, the name the
#: advice gives that place is missing and the call raises ``TypeError``; a loop that calls
#: by position runs it with every judged value one place off. The gate's own advice, which
#: comes first, does not depend on that.
_KERNEL_ADVICE = (
    "The kernel's report below ends with advice of its own. Where it is to take the "
    "argument under the name the function has for that place and hand it on by position, "
    "it removes the cause only where no other wrapper on the way keeps the object (a "
    "method decorator that does not pass `self` on): where one does, the tool so written "
    "can be gated and does not run as judged (called by keyword, as this gate calls a "
    "tool, it raises a TypeError; called by position, it runs every judged value one place "
    "off), so follow the advice above. " + _BODY_NOT_READ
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
    "keyword-only ones, and hold no single-dispatch function, weak proxy or cache named "
    "again on its way to the function; or register the function itself as the tool, "
    "without the decorator. " + _KERNEL_ADVICE + " The kernel's walk reports: {}."
)

#: For the kernel walk's ``UnreadCache``, which is a ``HiddenWrapper`` and is asked first.
#: True of both of its texts: the cache names a function, or nothing, as ``__wrapped__``.
_UNREAD_CACHE = (
    "a `functools.lru_cache` wrapper on the way to the function this tool runs cannot be "
    "read: which function the cache calls cannot be told from what the cache refers to, "
    "and that need not be the function it names as `__wrapped__`, so a wrapper with a "
    "parameter of its own could run under the cache with a value no policy judged. "
    "Register the function itself as the tool, without the cache and without the "
    "decorator that applies it. " + _BODY_NOT_READ
)

#: For the kernel walk's ``DispatchedAtCallTime``.
_DISPATCHED = (
    "the function this tool runs is, or runs through, a single-dispatch function "
    "(`functools.singledispatch` or `singledispatchmethod`) with an implementation "
    "registered beside its base one or in its place: the implementation that runs is "
    "chosen at call time by the type of an argument, and each has parameters and defaults "
    "of its own, so the gate cannot tie a call to the function that will run. Register "
    "one plain function as the tool, with the code of each implementation in its own body "
    "under a branch on the type of the argument (`if isinstance(...)`), and no "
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
    "nothing is to be registered on it, register the base function itself as the tool "
    "(the dispatcher names it as `__wrapped__`); otherwise one plain function, with the "
    "code of each implementation in its own body under a branch on the type of the "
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
    "functools.partialmethod(run, force=False)`), with no call to that callable, and "
    "register that method. " + _BODY_NOT_READ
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
#: argument handed on, or what it calls registered itself), so no note comes before it.
_PROXIED_CALLABLE = (
    "a callable on the way to the function this tool runs answers for another object (it "
    "answers for `__wrapped__` without holding one, as a proxy or a class-based decorator "
    "that hands every attribute on with `__getattr__` does, or it shows another class "
    "than its own), so the gate cannot tell what a call to it runs. A tool refused for "
    "this may run correctly. A class-based decorator that keeps the function in an "
    "attribute and hands the other attributes on with `__getattr__` is read once it holds "
    "`__wrapped__` itself: call `functools.update_wrapper(self, fn)` in its `__init__`. "
    "For any other such object, register the function it calls itself as the tool. "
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
    "Register the function itself as the tool; or write the method without "
    "`functools.wraps`, naming the parameters the tool takes in its own signature, and "
    "pass them on by keyword to a function this gate accepts when it is registered on its "
    "own: register that function alone as a tool first, and if the gate refuses it, call "
    "the undecorated function that does the work instead, never a decorated one, whose "
    "decorators' own values would run unjudged. " + _KERNEL_ADVICE + " The kernel's walk "
    "reports: {}."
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
    "what it wraps are read; or register the function it decorates itself as the tool. "
    + _BODY_NOT_READ
)

#: The kernel walk's own message for a stack it stops reading.
_WALK_LIMIT = "too many wrappers to inspect"

_TOO_MANY_WRAPPERS = (
    "the function this tool runs is under more wrappers than the kernel's walk reads, so "
    "the functions under them cannot be read. Take wrappers off the function until the "
    "walk reads them all, or register the function itself as the tool. " + _BODY_NOT_READ
)

#: For a tool that is a ``functools.partial``: ``typing.get_type_hints`` raises for one
#: before Python 3.14, so the kernel's ``unsupported_signature`` cannot read the types of
#: its parameters.
_PARTIAL_TOOL = (
    "the tool is a `functools.partial`, and the types of its parameters cannot be read "
    "from one, so its arguments cannot be judged. Register a plain function as the tool, "
    "with the parameters the partial leaves, annotated, and the values the partial binds "
    "as constants in its own body, doing the work of the function the partial is of in "
    "that body. " + _BODY_NOT_READ
)

#: For anything else the kernel's ``unsupported_signature`` reports as "its signature
#: cannot be inspected": ``inspect.signature`` or ``typing.get_type_hints`` raised for the
#: tool, or the code of a callable on the way raised while the walk read it.
_UNINSPECTABLE = (
    "the tool, or a callable on the way to the function it runs, cannot be inspected: "
    "`inspect.signature` or `typing.get_type_hints` raises for it (an annotation that "
    "names nothing that exists, or a callable object whose class does not annotate the "
    "names its `__call__` takes, say), or its own code raised while it was read, so the "
    "parameters the call reaches and their types cannot be told. Register the function "
    "itself as the tool, with annotations `typing.get_type_hints` resolves, and without "
    "the callable that could not be read on the way to it; for a callable object, a plain "
    "function with the code of its `__call__` in its own body. " + _BODY_NOT_READ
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


def _signature_reason(func: Any, why: str) -> str:
    """The reason for a tool whose signature the kernel's ``unsupported_signature``
    refuses with ``why``, as the words after "Recusal refused `name`: ".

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
        _reached_parameters(func)
    except Exception as refusal:  # noqa: BLE001, refused already; only its words are asked
        raised = refusal
    if isinstance(raised, _DeclaredSignature) and why in (_KERNEL_DECLARED, _KERNEL_UNINSPECTABLE):
        # the second where ``inspect.signature`` itself raised for the declaration
        return _walk_reason(raised)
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


# --- a bound object past a wrapper that names a positional parameter -----------------------
#
# The kernel's walk reads a method decorator that names the method's parameters and passes
# them on without the object (``def wrapper(self, table, limit=10): return fn(table,
# limit)``), and states it under "Still read, by design" in its entry for 0.17.1: it reads
# parameters, and nothing in them tells that wrapper from one that hands the object on.
# This gate calls the method by keyword, the object goes in by position, and the body
# passes the values on by position, so such a tool runs every judged value one place off
# (judged ``table='t'``, ``limit=5``, it ran ``self='t'``, ``table=5``, ``limit=10``). The
# rule below is ``recusal-pydantic-ai``'s for the same shape (``_bound_past_a_wrapper``),
# asked of every callable the kernel's walk reads.

#: How many callables ``_steps`` reads before it gives up. The kernel's walk stops at 32
#: levels, and a level is at most a method, its function, a partial and what they wrap.
_STEP_LIMIT = 256

#: The type of a ``functools.lru_cache`` or ``functools.cache`` wrapper.
_CACHED = type(functools.lru_cache(maxsize=None)(len))


def _positional(parameter: Any) -> bool:
    return parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)


def _steps(function: Any) -> list[Any]:
    """Every callable a call to ``function`` passes through, by each link the kernel's walk
    follows: a method's function, a partial's function, the ``__wrapped__`` a partial
    carries in its own dictionary, the ``__call__`` of a subclass of
    ``functools.partial``, ``__wrapped__``, what a ``functools.lru_cache`` wrapper calls
    where that is not what it names (``cache_target``), and a callable object's
    ``__call__`` bound to the object. Raises ``ValueError`` for more than it will read,
    and what ``cache_target`` raises."""
    found: list[Any] = []
    pending = [function]
    while pending:
        if len(found) >= _STEP_LIMIT:
            raise ValueError("too many callables to read")
        step = pending.pop()
        found.append(step)
        if inspect.ismethod(step):
            pending.append(step.__func__)
        elif isinstance(step, functools.partial):
            pending.append(step.func)
            own = getattr(step, "__dict__", None)
            carried = own.get("__wrapped__") if type(own) is dict else None
            if carried is not None:
                pending.append(carried)
            call = inspect.getattr_static(type(step), "__call__", None)
            if inspect.isfunction(call):
                pending.append(types.MethodType(call, step))
        else:
            wrapped = getattr(step, "__wrapped__", None)
            if wrapped is not None:
                pending.append(wrapped)
            if type(step) is _CACHED:
                called = _cache_target(step)
                if called is not wrapped:
                    pending.append(called)
            if not (inspect.isfunction(step) or inspect.isbuiltin(step) or isinstance(step, type)):
                call = inspect.getattr_static(type(step), "__call__", None)
                if inspect.isfunction(call):
                    pending.append(types.MethodType(call, step))
    return found


def _view(function: Any) -> tuple[list[Any], list[Any]]:
    """The parameters of every callable a call to ``function`` reaches, and beside each
    level the callable it is the level of: the kernel's walk (``reached_callables``), each
    level ``own_parameters`` of the callable beside it. Raises what the walk raises."""
    callables = _reached_callables(function)
    return [_own_parameters(callable_) for callable_ in callables], callables


def _a_named_cache(function: Any) -> bool:
    """True for the level of a cache wrapper that is a copy of the level under it, bound to
    an object or not: a ``functools.lru_cache`` wrapper that calls the function it names.
    A cache named again for another function calls a wrapper, and its level is that
    wrapper's own parameters."""
    while inspect.ismethod(function):
        function = function.__func__
    if not isinstance(function, _CACHED):
        return False
    try:
        return _cache_target(function) is getattr(function, "__wrapped__", None)
    except Exception:  # noqa: BLE001, a cache that cannot be told counts as a wrapper
        return False


def _written(levels: list[Any], callables: list[Any]) -> list[Any]:
    """The levels of the callables that have parameters of their own: a cache wrapper's
    level that is a copy of the one under it is left out (``_a_named_cache``)."""
    return [level for level, function in zip(levels, callables) if not _a_named_cache(function)]


def _binds(step: Any) -> int:
    """How many values this callable hands in by position: the positional arguments of a
    ``functools.partial``, the object of a bound method."""
    if isinstance(step, functools.partial):
        return len(step.args)
    return 1 if inspect.ismethod(step) else 0


def _bound_past_a_wrapper(step: Any, reach: int) -> Optional[str]:
    """What makes the object of a bound method unreadable, in the words that follow "past a
    wrapper that names a positional parameter: ", or None.

    A bound method hands its object in by position, and the kernel's walk reads it as
    bound to the innermost function's leading parameter. Under a wrapper that names a
    positional parameter, that holds only if the wrapper hands the value on. Only a wrapper
    with parameters of its own (``_written``) that names a positional one can keep it, so
    nothing else is asked where there is none. It is assumed where a wrapper that keeps the
    value fails the call made by keyword:

    - the innermost parameter bound that way has no default;
    - the innermost function takes nothing else by position (no ``*args``, no further
      positional-only parameter);
    - every parameter such a wrapper names is of the kind the function has for it: a
      wrapper that takes as keyword-only a parameter the function takes by position (or
      the other way round) can be handed it by name and pass it on by position, into
      another place than the one it was judged for (``recusal-pydantic-ai`` refuses the
      same by its rule of kinds, ``_kind_differs``);
    - no value a wrapper passes on by position can move into its place and leave a
      default to fill the gap. ``reach`` is how many values can travel by position: the
      most parameters any wrapper of the stack names (a keyword-only one too, which its
      body can pass on by position), and the values other callables bind. The values
      after the kept one each move up a place, so the last of them leaves its own
      parameter empty, and the call fails unless that parameter has a default; where they
      fill every positional place, a keyword-only parameter of the function is left to its
      default.

    This is a rule about what a wrapper's body could do, and it is conservative: it also
    refuses a method decorator that restates the method's parameters and hands the object
    on, which runs correctly.

    Raises ``_UnreadUnbound`` where the kernel's walk refuses the method's function read
    on its own, which the walk of the bound method read."""
    if not inspect.ismethod(step):
        return None
    try:
        under, callables = _view(step.__func__)
    except _WALK_REFUSALS as refused:
        raise _UnreadUnbound(refused) from None
    # only a wrapper with parameters of its own that names a positional one can keep the
    # value; a cache that calls the function it names keeps nothing
    keepers = _written(under, callables)[:-1]
    if not any(_positional(p) for level in keepers for p in level.values()):
        return None
    inner = list(under[-1].values())
    theirs = {parameter.name: parameter for parameter in inner}
    for level in keepers:
        for parameter in level.values():
            other = theirs.get(parameter.name)
            if other is None or _variadic(parameter) or parameter.kind is other.kind:
                continue
            return (
                f"a wrapper takes `{parameter.name}` as a {parameter.kind.description} "
                f"parameter where the function takes it as a {other.kind.description} one, "
                "so the wrapper can be handed it by name and pass it on by position, into "
                "another place than the one it was judged for; whether it does depends on "
                "the wrapper's body, which cannot be read"
            )
    for position, parameter in enumerate(inner):
        if position < 1:
            if not _positional(parameter) or parameter.default is not parameter.empty:
                return (
                    f"whether that value reaches the function's `{parameter.name}`, or the "
                    "function runs on another value there, depends on the wrapper's body, "
                    "which cannot be read"
                )
        elif parameter.kind in (parameter.VAR_POSITIONAL, parameter.POSITIONAL_ONLY):
            return (
                f"the function's `{parameter.name}` is taken by position as well, so if the "
                "wrapper keeps that value the next one moves into its place, and whether it "
                "does depends on the wrapper's body, which cannot be read"
            )
    later = [parameter for parameter in inner[1:] if _positional(parameter)]
    shifted = min(reach, len(later))
    if shifted and later[shifted - 1].default is not inspect.Parameter.empty:
        return (
            f"the function's `{later[shifted - 1].name}` has a default, so if the wrapper "
            "keeps that value and the ones after it are passed on by position, each moves "
            "up a place and the call does not fail; whether that happens depends on the "
            "wrappers' bodies, which cannot be read"
        )
    if reach > len(later):
        for parameter in inner[1:]:
            if (
                parameter.kind is parameter.KEYWORD_ONLY
                and parameter.default is not parameter.empty
            ):
                return (
                    f"the function's keyword-only `{parameter.name}` has a default, so if "
                    "the wrapper keeps that value and passes the ones after it on by "
                    "position, each moves up a place, the function's keyword-only "
                    "parameters run at their defaults and the call does not fail; whether "
                    "that happens depends on the wrappers' bodies, which cannot be read"
                )
    return None


def _variadic(parameter: Any) -> bool:
    return parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)


class _UnreadUnbound(Exception):
    """The kernel's walk refused the function of a bound method on the way, read on its own
    as ``_bound_past_a_wrapper`` reads it, where the walk of the bound method read it."""

    def __init__(self, refused: BaseException) -> None:
        super().__init__(str(refused))
        self.refused = refused


#: The reason for a bound object past a wrapper that names a positional parameter; the
#: cause ``_bound_past_a_wrapper`` gives goes in the braces.
_KEPT_OBJECT = (
    "a bound method hands its object in by position past a wrapper that names a "
    "positional parameter: {}. This gate calls a tool by keyword, so a method decorator "
    "that names the method's parameters and passes them on by position without the object "
    "(`def wrapper(self, table, limit=10): return fn(table, limit)`) runs every judged "
    "value one place off, and nothing in its signature tells it from one that hands the "
    "object on. A tool refused for this may run correctly. Give that wrapper only `*args` "
    "and `**kwargs` and hand every argument on, the object with them (`def wrapper(*args, "
    "**kwargs): return fn(*args, **kwargs)`), or register the method without the "
    "decorator. " + _BODY_NOT_READ
)

#: The reason for a method whose function the kernel's walk refuses read on its own, where
#: it reads the bound method: the usual case is a decorator that holds a second wrapper
#: taking the object's place under the method's own name. The kernel's text, about the
#: function read on its own, goes in the braces.
_UNREAD_UNBOUND = (
    "a method on the way to the function this tool runs is read by this gate's rule for a "
    "bound object, which reads the method's function on its own to see where the object "
    "goes, and read that way the kernel's walk refuses it, although it reads the bound "
    "method: the usual case is a decorator that holds a second wrapper of the method that "
    "takes the object in a place of its own (`def inner(self, *args, **kwargs)`), and "
    "whether that held wrapper hands the object on cannot be read from its signature. "
    "This refusal is this gate's, not the kernel's. A tool refused for this may run "
    "correctly: a held wrapper that hands the object on does. Take the object in `*args` "
    "with the rest in the held wrapper and hand every argument on (`def inner(*args, "
    "**kwargs): return fn(*args, **kwargs)`), or register the method without the "
    "decorator. " + _BODY_NOT_READ + " What the kernel's walk says of the function read on "
    "its own: {}."
)


def _kept_object_reason(func: Any) -> Optional[str]:
    """This gate's own reason for a tool the kernel's walk reads to the end in which a
    bound object goes in by position past a wrapper that names a positional parameter
    (``_bound_past_a_wrapper``), or None. What the walk or ``cache_target`` raises here
    refuses the tool too, with the reason for its class, or as a callable that cannot be
    inspected: a tool this rule cannot read is not let through."""
    try:
        steps = _steps(func)
        levels, callables = _view(func)
        named = max(
            (
                sum(not _variadic(parameter) for parameter in level.values())
                for level in _written(levels, callables)[:-1]
            ),
            default=0,
        )
        bound = sum(map(_binds, steps))
        for step in steps:
            cause = _bound_past_a_wrapper(step, named + bound - _binds(step))
            if cause is not None:
                return _KEPT_OBJECT.format(cause)
    except _UnreadUnbound as unread:
        return _UNREAD_UNBOUND.format(unread.refused)
    except _WALK_REFUSALS as refused:
        return _walk_reason(refused)
    except Exception:  # noqa: BLE001, a step that cannot be read is not let through
        return _UNINSPECTABLE
    return None


#: The application's tools by the name the model calls them.
Tools = dict[str, Callable[..., Any]]

#: Response output items that cannot run anything, so the gate lets them pass. A
#: ``function_call`` is judged. Everything else raises (custom_tool_call, a type a later SDK
#: adds, and the provider's own records unless ``allow_hosted_records=True`` admits them).
PASSIVE_OUTPUT_TYPES = frozenset({"message", "reasoning"})

#: Items the provider produced on its own side: the record of a hosted tool call it ran,
#: and ``compaction``, its summary of earlier context. Nothing in the loop can stop or
#: judge them. They raise by default; ``gate_function_calls(..., allow_hosted_records=True)``
#: lets exactly these pass, and only when finished (``HOSTED_RECORD_FINISHED``).
#: ``mcp_approval_request`` is not here: it asks the loop for a decision, and this gate
#: does not make that one.
HOSTED_RECORD_TYPES = frozenset(
    {
        "web_search_call",
        "file_search_call",
        "code_interpreter_call",
        "image_generation_call",
        "mcp_call",
        "mcp_list_tools",
        "compaction",
    }
)

#: The ``status`` values of a hosted record that is over. ``None`` is an item that carries
#: no status (``compaction`` and ``mcp_list_tools`` never do; an ``mcp_call`` may not). A
#: record still ``in_progress`` (or ``searching``, ``calling``, ...) is not a finished
#: record and raises even with ``allow_hosted_records=True``.
HOSTED_RECORD_FINISHED = frozenset({None, "completed", "failed", "incomplete"})

#: The ``status`` values of a ``function_call`` item, and of a response, that is finished.
#: ``None`` is one that carries no status. Anything else (``in_progress``, ``incomplete``,
#: ``failed``, ``cancelled``, ``queued``, a value a later SDK adds) is not finished, and a
#: function call that is not finished is refused: its arguments may have been cut off.
_FUNCTION_CALL_FINISHED = frozenset({None, "completed"})

#: The ``finish_reason`` values of a Chat Completions choice whose tool calls are finished.
#: ``length`` (cut off at the token limit), ``content_filter`` (content omitted) and
#: anything else, a missing reason included, refuse every tool call of the choice.
_CHAT_FINISHED = frozenset({"stop", "tool_calls", "function_call"})

#: The keywords the gate passes on to ``recusal.decide``. Any other keyword raises
#: ``TypeError`` before anything is judged, so a mistyped one is never swallowed.
_RECORD_KEYWORDS = frozenset({"audit", "surface", "actor", "control", "allow_on_pass"})

#: The keywords ``judge_and_run`` takes: the loops', and the id of the one call it judges.
_CALL_KEYWORDS = _RECORD_KEYWORDS | {"tool_use_id"}

#: The keywords that mean something only on an audit log. Given a value when ``audit=``
#: is not passed at all they raise, so a caller who believes it is recording is never not
#: recording. With ``audit=None`` passed explicitly they are accepted and not used.
_NEED_AUDIT = ("surface", "tool_use_id", "actor", "control")

#: The recording keywords ``recusal.decide`` holds to a rule of its own (a surface that is
#: a nonempty name and not a reserved one, a control that is a dict, a call id that is a
#: nonempty string). ``_recording`` asks ``decide`` about each one, once, before any call
#: is looked at.
_CHECKED_BY_DECIDE = ("surface", "control", "tool_use_id")

#: A surface ``decide`` accepts, passed while it checks a keyword other than ``surface``.
_CHECK_SURFACE = "openai.keyword_check"

#: Told apart from ``audit=None``: the keyword was not passed at all.
_ABSENT: Any = object()

#: Keywords of ``recusal.decide`` a caller might expect here, and why each is not taken.
_NOT_TAKEN = {
    "tool_use_id": "the gate records each call under the call's own id",
    "fail_closed": "this gate always fails closed",
}

#: The longest tool name a refusal carries when the application has no tool of that name.
_NAME_SHOWN = 64

#: The longest call id the gate takes. The id is echoed in the answer and written on the
#: audit entry exactly as sent, since both are how the call is found again, so it cannot
#: be shortened there: a longer one refuses the turn before anything runs.
_ID_MAX = 256

#: What an audit entry is bound to when a call is refused before decoding and its
#: arguments, on an item the SDK did not validate, are not JSON data and so cannot be
#: fingerprinted.
_NOT_JSON_DATA = {"input": "<arguments that are not JSON data>"}

#: ``functools.lru_cache`` and ``functools.cache``: a wrapper that passes the call on to
#: the function it wraps, and hashes every argument to do so.
_LRU_CACHE = type(functools.lru_cache(maxsize=None)(lambda: None))

#: How many levels below the arguments object a value may sit. The kernel's ``json_data``
#: draws the same line for a default; the gate holds its own so that it refuses the same
#: calls whatever a later kernel release does with that line.
_MAX_DEPTH = 64

_TOO_DEEP = "arguments are nested too deeply"

_LOG = logging.getLogger("recusal_openai")


class _NoLog:
    """Stands where the audit log would be while ``decide`` checks a recording value:
    whatever is appended to it is dropped."""

    def append(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _no_findings(_name: str, _input: dict) -> List[Any]:
    """The policy ``decide`` is given while it checks a recording value."""
    return []


def _check_values(record: dict) -> None:
    """Raise ``ValueError``, naming the keyword, for a recording value ``decide`` refuses.

    The rule for each value is ``decide``'s own and is not restated here: ``decide`` is
    called once per keyword with a log that drops the entry, and a keyword it raises for
    is the one named. Left to the calls of the turn, ``decide`` would refuse every one of
    them, the gate could only report that as an error of a policy that never ran, and no
    entry would be written.

    A call id is also held to the gate's own bound (``_ID_MAX``).
    """
    for keyword in _CHECKED_BY_DECIDE:
        value = record.get(keyword)
        if value is None:
            continue
        asked: dict[str, Any] = {"audit": _NoLog(), "surface": _CHECK_SURFACE, keyword: value}
        try:
            decide("recusal_openai", {}, _no_findings, **asked)
        except RecursionError:  # the stack ran out, which says nothing about the value
            raise
        except Exception as exc:  # noqa: BLE001, whatever decide raises, the value is refused
            raise ValueError(
                f"Recusal refused the turn: {keyword}= is not a value recusal.decide "
                f"records ({exc})"
            ) from None
    call_id = record.get("tool_use_id")
    if isinstance(call_id, str) and len(call_id) > _ID_MAX:
        raise ValueError(
            f"Recusal refused the turn: tool_use_id= is {len(call_id)} characters long; "
            f"the gate takes a call id of at most {_ID_MAX}"
        )


def _recording(record: dict, taken: frozenset = _RECORD_KEYWORDS) -> dict:
    """The recording arguments to pass on to ``decide``: ``record`` with an audit log,
    nothing without one.

    ``audit=None`` passed explicitly is the plain gate, written so that a loop whose log
    is optional is one call (``audit=maybe_log, surface=...``): the other recording
    keywords are accepted and not used (their values are still checked). When ``audit=``
    is not passed at all, a keyword that needs it and has a value raises, so a caller who
    believes it is recording is never silently not recording.

    Raises ``TypeError`` for a keyword that is not in ``taken``, for ``audit=`` without
    ``surface=`` and for a keyword that needs ``audit=`` and has a value when ``audit=``
    is absent, and ``ValueError`` for a value ``decide`` would refuse (``_check_values``).
    ``decide`` would refuse each of these on every call, and the gate could only report
    that as an error of a policy that never ran.
    """
    unknown = sorted(set(record) - taken)
    if unknown:
        why = _NOT_TAKEN.get(unknown[0])
        raise TypeError(
            f"Recusal refused the turn: unexpected keyword argument {unknown[0]!r}"
            f"{f' ({why})' if why else ''}; the "
            f"keywords passed on to recusal.decide are {', '.join(sorted(_RECORD_KEYWORDS))}"
        )
    audit = record.get("audit", _ABSENT)
    if audit is _ABSENT:
        needs = [keyword for keyword in _NEED_AUDIT if record.get(keyword) is not None]
        if needs:
            raise TypeError(
                f"Recusal refused the turn: {needs[0]}= requires audit=; without an audit "
                "log the gate records nothing (pass audit=None for a log that is optional)"
            )
        return {}
    if audit is not None and record.get("surface") is None:
        raise TypeError("Recusal refused the turn: audit= requires surface=")
    _check_values(record)
    return record if audit is not None else {}


def _shown(name: Any, tools: Tools) -> str:
    """The name a refusal, and its audit entry, carry for the tool a call asked for.

    A name the application has a tool for is the application's own and is used as it is.
    Any other name is the model's text. One of 1 to ``_NAME_SHOWN`` printable characters
    with no backtick is used as sent. Any other (longer, empty, not a string, or holding
    a backtick or a character that does not print, such as a newline, a control or
    formatting character or a lone surrogate) is described by its length and never quoted:
    a refusal sets the name between backticks, and what a model can put there must not be
    able to close them, forge a line or grow the record without bound.
    """
    if not isinstance(name, str):
        return "<a tool name that is not a string>"
    if name in tools:
        return name
    if 0 < len(name) <= _NAME_SHOWN and name.isprintable() and "`" not in name:
        return name
    return f"<a tool name of {len(name)} characters, not shown>"


class _NotFinite(ValueError):
    """A JSON number Python reads as infinity (``1e999``)."""


def _finite(token: str) -> float:
    """``json.loads``'s ``parse_float``: the float, or ``_NotFinite`` for an infinite one."""
    number = float(token)
    if not math.isfinite(number):
        raise _NotFinite
    return number


def _too_deep(value: Any) -> bool:
    """Whether decoded arguments hold a value more than ``_MAX_DEPTH`` levels down.

    Walked with a list, not by recursion, so the answer does not depend on how much of
    the stack the caller has already used.
    """
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > _MAX_DEPTH:
            return True
        if type(item) is dict:
            pending.extend((inner, depth + 1) for inner in item.values())
        elif type(item) is list:
            pending.extend((inner, depth + 1) for inner in item)
    return False


def _not_json(token: str) -> Any:
    """``json.loads``'s ``parse_constant``: ``NaN``, ``Infinity`` and ``-Infinity`` are
    tokens Python accepts and JSON does not have."""
    raise ValueError(f"{token} is not JSON")


def _declared(func: Any) -> Any:
    """The function a call to ``func`` runs, read through the wrappers that only pass the
    call on: a ``functools.partial``, a ``staticmethod``, a bound method and
    ``functools.lru_cache``.

    A wrapper an application wrote is not looked through, ``functools.wraps`` or not: it
    may await or consume what it wraps, so how the wrapped function is declared does not
    say what a call to the wrapper runs.
    """
    target = func
    for _ in range(16):  # a bound, not a rule: these wrappers do not nest this deep
        if isinstance(target, functools.partial):
            target = target.func
        elif isinstance(target, staticmethod) or inspect.ismethod(target):
            target = target.__func__
        elif isinstance(target, _LRU_CACHE):
            target = target.__wrapped__
        else:
            break
    return target


def _is_async(func: Callable[..., Any]) -> bool:
    """Whether ``func`` is declared async, so calling it would run nothing.

    This reads the declaration (``async def``, or a function marked with
    ``inspect.markcoroutinefunction``) through a partial, a staticmethod, a bound method,
    ``functools.lru_cache`` and a callable object (``_declared``). A wrapper that hides
    the declaration is not seen here; what it returns is (``_answer``).
    """
    target = _declared(func)
    if inspect.iscoroutinefunction(target) or inspect.isasyncgenfunction(target):
        return True
    call = _declared(getattr(type(target), "__call__", None))
    return inspect.iscoroutinefunction(call) or inspect.isasyncgenfunction(call)


def _is_generator(func: Callable[..., Any]) -> bool:
    """Whether ``func`` is declared as a generator function, so calling it would run nothing.

    Read the way ``_is_async`` reads ``async def``. A wrapper that hides the declaration is
    not seen here; what it returns is (``_answer``).
    """
    target = _declared(func)
    call = _declared(getattr(type(target), "__call__", None))
    return inspect.isgeneratorfunction(target) or inspect.isgeneratorfunction(call)


def _cached(func: Callable[..., Any]) -> bool:
    """Whether ``func`` is a ``functools.lru_cache`` of a function, a method of one, or
    a ``staticmethod`` object around either: the forms of a cached tool the gate can
    judge. Every argument is then hashed."""
    target: Any = func
    for _ in range(16):  # a bound, not a rule: these wrappers do not nest this deep
        if isinstance(target, staticmethod) or inspect.ismethod(target):
            target = target.__func__
        else:
            break
    return isinstance(target, _LRU_CACHE)


def _answer(name: str, result: Any) -> str:
    """The text for what an allowed tool returned.

    The tool has been called by now: its own body ran, whatever it returned.

    A coroutine is not a result: the gate did not run the coroutine, and says so instead
    of answering with the object's ``repr``. One that was never started is closed, which
    runs none of its code and only spares the "never awaited" warning. One that has
    started belongs to whoever is running it and is left alone.

    An iterator is not a result either: a generator, an async generator, and any other
    object with ``__next__`` or ``__anext__`` (``iter(...)``, ``map(...)``, an open file).
    The gate does not consume one, since taking its items is running more code, so the
    answer says that the tool ran and that its result is not available. It never says the
    tool did not run: the function that returned the iterator did. The iterator is left
    alone. Any other value, a future or another awaitable included, is answered as its
    ``str``, as before.
    """
    if inspect.iscoroutine(result):
        if inspect.getcoroutinestate(result) == "CORO_CREATED":
            result.close()
        return (
            f"Tool `{name}` returned a coroutine, not a result: "
            "this gate calls tools synchronously and did not run it"
        )
    if isinstance(result, (Iterator, AsyncIterator)):
        kind = (
            "a generator"
            if inspect.isgenerator(result)
            else "an async generator"
            if inspect.isasyncgen(result)
            else "an iterator"
        )
        return (
            f"Tool `{name}` ran and returned {kind}, which this gate does not consume: "
            "its result is not available"
        )
    return str(result)


def _unbound(parameters: Any, args: dict) -> str:
    """Why ``args`` do not bind to a tool with ``parameters``, in the tool's own words.

    ``inspect``'s own message quotes an unexpected argument's key, which the model chose.
    This names only parameters the tool declares, and counts the arguments it does not.
    """
    missing = [
        f"`{name}`"
        for name, parameter in parameters.items()
        if name not in args and parameter.default is parameter.empty
    ]
    extra = sum(1 for key in args if key not in parameters)
    parts = []
    if missing:
        parts.append(f"missing required {', '.join(missing)}")
    if extra:
        parts.append(f"{extra} argument{'s' if extra != 1 else ''} the tool does not take")
    return f"arguments do not bind to the tool ({'; '.join(parts)})"


def _raised(exc: Exception) -> str:
    """The name the model reads for a tool's exception: its nearest built-in class.

    A class defined by an application or a library is named by text someone chose, which
    could carry anything to the model. The built-in it derives from says what kind of
    failure it was from a fixed vocabulary (``TimeoutError``, ``ValueError``, ...,
    ``Exception`` at worst).
    """
    for cls in type(exc).__mro__:
        if cls.__module__ == "builtins":
            return cls.__name__
    return "Exception"


def _unjudgeable(name: str, plain: str, detail: str, proposal: Any, record: dict) -> str:
    """The answer for a call the gate refuses before any policy runs.

    Without recording arguments it is ``plain``, the text this gate has always returned.
    With them (the audited loop) the refusal goes through ``decide`` like
    every other, so it is one entry on the log, bound to the call as the model proposed it,
    and the text the model reads is the reason on the record.

    The entry is bound to ``proposal``: an object as it is, anything else as
    ``{"input": proposal}``. Arguments on an item the SDK did not validate can be
    something no fingerprint can be taken of (bytes, a number that is not finite, an
    object with a key that is not a string). The refusal is the same one either way, so
    the entry is then bound to ``_NOT_JSON_DATA`` and carries the same reason.
    """
    if not record:
        return plain
    if not _json_data(proposal):
        proposal = _NOT_JSON_DATA
    bound = proposal if isinstance(proposal, dict) else {"input": proposal}

    def unjudgeable(_name, _input):
        return [Finding.fail("recusal_unjudgeable_input", severity="CRITICAL", message=detail)]

    try:
        _, reason = decide(name, bound, unjudgeable, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, the refusal stands even if the record cannot be written
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason


def judge_and_run(
    name: str,
    arguments: str,
    tools: Tools,
    policy: Policy,
    *,
    answer_tool_errors: bool = False,
    **record: Any,
) -> str:
    """Decide one proposed call and run it if allowed; return the text the model gets back.

    The ONE decision path for both API shapes. The decoded arguments are bound to the
    tool's signature with its defaults applied (``inspect.signature(...).bind`` then
    ``apply_defaults``: argument binding, not type validation; no coercion happens on this
    path), the policy judges a detached copy of that bound invocation, and the tool is
    called with exactly those bound arguments, so a default the model omitted is judged at
    the value the function would use. A tool whose signature cannot be judged by name
    (variadic or positional-only parameters, an unsupported annotation, a default outside
    the JSON domain) is refused, as is a call that does not bind (the refusal names a
    missing required parameter and counts the arguments the tool does not take; it never
    quotes a key or a value the model sent).

    ``arguments`` is the JSON text of the call. Only a string is parsed, and an empty
    string is a call with no arguments; anything else is refused. So are ``NaN``,
    ``Infinity`` and ``-Infinity`` (not JSON), a number Python reads as infinity
    (``1e999``), and arguments nested more than 64 levels below the arguments object or
    too deeply to parse. The copy the policy judges is made with
    ``recusal.invocation.detached``, so a policy that writes to it cannot change what the
    tool receives.

    The tool is called synchronously. An async tool and a generator function are refused
    before the policy runs, read through a partial, a staticmethod, a bound method and
    ``functools.lru_cache``. An ordinary function that returns a coroutine is answered
    with the coroutine not run, and one that returns a generator or another iterator as
    having run with no result available (``_answer``). A tool cached with
    ``functools.lru_cache`` is refused before the policy runs when an argument is a list
    or an object, which the cache cannot hash.

    A refusal names a tool in ``tools`` by its name. Any other name is used as sent only
    if it is 1 to 64 printable characters with no backtick; otherwise the refusal, and
    its audit entry, describe it by its length (``_shown``). A name that is not a string
    is an unknown tool.

    A tool that raises propagates by default. With ``answer_tool_errors=True`` it is answered with
    ``Tool `name` raised <ExceptionClass>``, where the class is the exception's nearest
    built-in one: never its message, and never a name an application chose. The traceback
    goes to the ``recusal_openai`` logger; a logging handler that fails does not change
    the answer. Only ``Exception`` is caught, so a keyboard interrupt still propagates.

    ``record`` is the recording arguments for ``decide``: ``audit=`` with ``surface=``,
    and optionally ``tool_use_id=``, ``actor=``, ``control=`` and ``allow_on_pass=``
    (which records a passing call as ``allow`` instead of ``defer`` and changes nothing
    about what runs). Without ``audit=``, or with ``audit=None``, nothing is recorded, so
    a loop that puts the decision on a log (``audited_function_calls``) decides,
    and refuses, exactly as this one does. The entry for a judged call carries the
    fingerprint of the bound invocation the tool is called with, defaults included; the
    entry for a call refused before judgment is bound to the arguments as proposed: the
    decoded object, or the text as sent when it is the text that was refused.

    A keyword in ``record`` that is not one of those raises ``TypeError`` (``fail_closed``
    among them: this gate always fails closed), as does ``audit=`` without ``surface=``,
    and ``surface=``, ``tool_use_id=``, ``actor=`` or ``control=`` with a value when
    ``audit=`` is not passed at all. With ``audit=None`` passed explicitly those keywords
    are accepted and not used. A ``surface=``, ``control=`` or ``tool_use_id=`` that
    ``decide`` would refuse (an empty one, a reserved surface, a control that is not a
    dict), and a ``tool_use_id=`` of more than 256 characters, raise ``ValueError``
    naming the keyword. All of these raise before the call is looked at.

    Whether the tool's signature can be judged is asked of the kernel
    (``recusal.invocation.unsupported_signature``): a reason it gives, and any exception
    it raises, refuses the call before the policy runs.
    """
    return _judge(
        name, arguments, tools, policy, answer_tool_errors, _recording(record, _CALL_KEYWORDS)
    )


def _judge(
    name: str,
    arguments: Any,
    tools: Tools,
    policy: Policy,
    answer_tool_errors: bool,
    record: dict,
) -> str:
    """``judge_and_run`` with recording arguments ``_recording`` has already checked: the
    loops check the turn's once and then judge each call here."""
    shown = _shown(name, tools)
    if not isinstance(arguments, str):
        detail = "arguments are not a string"
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {detail}", detail, arguments, record
        )
    try:
        args = json.loads(arguments or "{}", parse_constant=_not_json, parse_float=_finite)
    except _NotFinite:
        detail = "a number in the arguments is not finite"
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {detail}", detail, arguments, record
        )
    except RecursionError:
        detail = _TOO_DEEP
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {detail}", detail, arguments, record
        )
    except ValueError:
        detail = "arguments are not valid JSON"
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {detail}", detail, arguments, record
        )
    # nothing nested deeper is fingerprinted, copied or handed to a policy, each of which
    # walks the arguments and would fail at a depth that depends on the caller's stack
    if _too_deep(args):
        detail = _TOO_DEEP
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {detail}", detail, arguments, record
        )
    if not isinstance(args, dict):
        detail = "arguments are not a JSON object"
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    if not isinstance(name, str) or name not in tools:
        return _unjudgeable(
            shown, f"Recusal refused: unknown tool {shown!r}", "unknown tool", args, record
        )
    func = tools[name]
    if _is_async(func):
        detail = "it is declared async, and this gate calls tools synchronously"
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    if _is_generator(func):
        detail = "it is a generator function, and calling it would run none of its body"
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    try:
        why = _unsupported_signature(func)
    except Exception:  # noqa: BLE001, a signature the kernel cannot read is not judged
        why = _KERNEL_UNINSPECTABLE
    unread = _signature_reason(func, why) if why is not None else _kept_object_reason(func)
    if unread is not None:
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {unread}", unread, args, record)
    signature = inspect.signature(func)
    try:
        bound = signature.bind(**args)
    except TypeError:  # its text can quote a key the model chose, so it is not used
        detail = _unbound(signature.parameters, args)
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    bound.apply_defaults()
    invocation = dict(bound.arguments)
    if _cached(func) and any(type(value) in (list, dict) for value in invocation.values()):
        detail = (
            "it is cached with `functools.lru_cache`, which cannot take a list or an "
            "object as an argument"
        )
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    try:
        judged = _detached(invocation)
    except (TypeError, RecursionError):  # the policy has not run: a refusal, on the record
        detail = "the invocation cannot be copied as JSON data for the policy"
        return _unjudgeable(shown, f"Recusal refused `{shown}`: {detail}", detail, args, record)
    try:
        decision, reason = decide(name, judged, policy, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, a buggy policy must not silently disable the gate
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    if decision == "deny":
        return reason
    if not answer_tool_errors:
        return _answer(name, func(**invocation))
    try:
        return _answer(name, func(**invocation))
    except Exception as exc:  # noqa: BLE001, the caller asked for a failed tool to be answered
        try:
            _LOG.exception("tool %r raised after the gate allowed the call", name)
        except Exception:  # noqa: BLE001, a broken log handler must not unanswer the call
            pass
        return f"Tool `{name}` raised {_raised(exc)}"


def _answer_call(
    name: str,
    arguments: Any,
    refused: Optional[str],
    tools: Tools,
    policy: Policy,
    answer_tool_errors: bool,
    record: dict,
) -> str:
    """The answer for one call of a turn: the refusal the loop found while reading it
    (``refused``: a namespace, a call that is not finished), or ``judge_and_run``.

    A refusal found by the loop is made before the arguments are read, so on the record it
    is bound to them as sent.
    """
    if refused is not None:
        shown = _shown(name, tools)
        return _unjudgeable(
            shown, f"Recusal refused `{shown}`: {refused}", refused, arguments, record
        )
    return _judge(name, arguments, tools, policy, answer_tool_errors, record)


def _require_id(call_id: Any, what: str) -> str:
    """The SDK does not require an id on the answer; the adapter does, or the answer is lost.

    The id is the model's text, and it goes back in the answer and onto the audit entry
    exactly as sent. One longer than ``_ID_MAX`` characters is refused here, before
    anything in the turn runs, so neither can be grown without bound.
    """
    if not isinstance(call_id, str) or not call_id:
        raise ValueError(f"Recusal refused {what}: it has no call id to answer")
    if len(call_id) > _ID_MAX:
        raise ValueError(
            f"Recusal refused {what}: its call id is {len(call_id)} characters long; "
            f"the gate takes a call id of at most {_ID_MAX}"
        )
    return call_id


def _id_shown(call_id: Any) -> str:
    """A call id as a message the gate raises carries it: quoted if it is a string of 1 to
    ``_ID_MAX`` printable characters with no backtick, and otherwise described by its
    length, the rule ``_shown`` applies to a tool name."""
    if not isinstance(call_id, str):
        return "<a call id that is not a string>"
    if 0 < len(call_id) <= _ID_MAX and call_id.isprintable() and "`" not in call_id:
        return repr(call_id)
    return f"<a call id of {len(call_id)} characters, not shown>"


def _ids_shown(call_ids: list) -> str:
    """Up to four call ids for a message, each as ``_id_shown`` gives it, and how many more."""
    shown = ", ".join(_id_shown(call_id) for call_id in call_ids[:4])
    more = len(call_ids) - 4
    return f"[{shown}{f', and {more} more' if more > 0 else ''}]"


def _for_call(record: dict, call_id: str) -> dict:
    """The recording arguments for one call of a turn: the turn's, plus the call's own id."""
    return {**record, "tool_use_id": call_id} if record else {}


def _check_ids(call_ids: list[str]) -> None:
    """Refuse a turn with a duplicate id BEFORE any call in it runs: the turn's answers are
    keyed by id, so a duplicate could not be answered once, and a refusal raised after
    dispatch would leave a side effect behind for the caller's retry to repeat."""
    if len(set(call_ids)) != len(call_ids):
        raise ValueError(f"Recusal refused the turn: duplicate call ids {_repeated(call_ids)}")


def _repeated(call_ids: list[str]) -> str:
    """The call ids that occur more than once, in the order they first repeat, for a message."""
    seen: set[str] = set()
    repeated: list[str] = []
    for call_id in call_ids:
        if call_id in seen and call_id not in repeated:
            repeated.append(call_id)
        seen.add(call_id)
    return _ids_shown(repeated)


def _check_answered_once(call_ids: list[str], answered: list[str]) -> None:
    """Every proposed call gets exactly one answer, and no answer invents a call."""
    if sorted(call_ids) != sorted(answered):
        raise ValueError(
            f"Recusal refused the turn: calls {_ids_shown(sorted(call_ids))} but answers "
            f"{_ids_shown(sorted(answered))}"
        )
    if len(set(call_ids)) != len(call_ids):
        raise ValueError(f"Recusal refused the turn: duplicate call ids {_repeated(call_ids)}")


def gate_function_calls(
    response: Response,
    tools: Tools,
    policy: Policy,
    *,
    allow_hosted_records: bool = False,
    answer_tool_errors: bool = False,
    **record: Any,
) -> list[dict[str, Any]]:
    """Responses API: judge every ``function_call`` item; return ``function_call_output`` items.

    Raises TypeError for an output item type this adapter does not handle or a keyword it
    does not take, and ValueError for a call without an id, a call id of more than 256
    characters, a duplicate id, or a ``surface=`` or ``control=`` that ``recusal.decide``
    would refuse. Pass the returned list as the
    next request's ``input``. A ``function_call`` item that carries a ``namespace``, one
    whose ``status`` is not ``completed`` (no status passes), and every function call of
    a response whose ``status`` is not ``completed`` (no status passes) are refused with a
    reason under their own ids, before the policy runs.
    ``allow_hosted_records=True`` lets a finished item of a type in ``HOSTED_RECORD_TYPES``
    pass: the provider produced it on its own side, this loop can neither judge nor stop
    it, so it is not answered and not put on the record. ``answer_tool_errors=True``
    answers a tool that raises instead of letting the exception leave the gate; see
    ``judge_and_run``.
    ``record`` is the recording arguments for the turn: ``audit=`` with ``surface=``, and
    optionally ``actor=``, ``control=`` and ``allow_on_pass=``; see ``judge_and_run``.
    Each call is recorded under its own ``call_id``, so ``tool_use_id=`` is not taken.
    ``audit=None`` passed explicitly is the plain gate, which records nothing and with
    which ``surface=``, ``actor=`` and ``control=`` are accepted and not used, so a loop
    whose log is optional is one call. When ``audit=`` is not passed at all, ``surface=``,
    ``actor=`` or ``control=`` with a value raises TypeError, whether or not the turn has
    calls.
    A turn refused as a whole raises before anything is judged, so it runs nothing and
    writes no entry.
    """
    record = _recording(record)
    unfinished = getattr(response, "status", None) not in _FUNCTION_CALL_FINISHED
    # pass 1: every item is one this adapter handles and carries a usable, unique id;
    # nothing runs until the whole turn has passed, so a refused turn has run nothing
    calls: list[tuple[str, str, Any, Optional[str]]] = []
    for item in response.output:
        item_type = getattr(item, "type", None)
        if item_type in PASSIVE_OUTPUT_TYPES:
            continue
        if item_type in HOSTED_RECORD_TYPES:
            status = getattr(item, "status", None)
            if not allow_hosted_records:
                raise TypeError(
                    f"Recusal refused output item of type {item_type!r}: the provider "
                    "produced it on its own side, where this gate cannot judge it; pass "
                    "allow_hosted_records=True to let finished records through"
                )
            if status not in HOSTED_RECORD_FINISHED:
                raise TypeError(
                    f"Recusal refused output item of type {item_type!r}: its status is "
                    f"{status!r}, so it is not a finished record"
                )
            continue
        if item_type != "function_call":
            raise TypeError(
                f"Recusal refused output item of type {item_type!r}: "
                "this adapter handles function_call items only"
            )
        # the type check above is on the item's ``type`` string, which a type checker cannot
        # use to narrow the SDK's union of output items; from here it is a function call
        call: Any = item
        call_id = _require_id(
            getattr(call, "call_id", None), f"function_call {_shown(call.name, tools)!r}"
        )
        refused = None
        if getattr(call, "namespace", None):
            # the tools and the policy know a function by its bare name only
            refused = "it carries a namespace, and namespaced function calls are not supported"
        elif unfinished:
            refused = "the response is not finished (its status is not `completed`)"
        elif getattr(call, "status", None) not in _FUNCTION_CALL_FINISHED:
            refused = "the call is not finished (its status is not `completed`)"
        calls.append((call_id, call.name, call.arguments, refused))
    call_ids = [call_id for call_id, _, _, _ in calls]
    _check_ids(call_ids)
    # pass 2: judge and run each call, answering it under its own id
    outputs = [
        {
            "type": "function_call_output",
            "call_id": call_id,
            "output": _answer_call(
                name,
                arguments,
                refused,
                tools,
                policy,
                answer_tool_errors,
                _for_call(record, call_id),
            ),
        }
        for call_id, name, arguments, refused in calls
    ]
    _check_answered_once(call_ids, [o["call_id"] for o in outputs])
    return outputs


def _chosen(completion: ChatCompletion, choice: Any):
    """The one assistant message this turn dispatches: ``completion.choices[choice]``.

    A completion requested with ``n > 1`` carries alternative messages, not one batch, so
    one must be chosen explicitly; dispatching every alternative would run tool calls the
    application never selected. ``choice`` is the list position. With one choice it may be
    omitted. Every refusal here is raised before any call is judged or run.
    """
    choices = list(completion.choices or [])
    if not choices:
        raise ValueError("Recusal refused the completion: it has no choices")
    if choice is None:
        if len(choices) != 1:
            raise ValueError(
                f"Recusal refused the completion: it has {len(choices)} choices; pass "
                "choice=<list position> to dispatch one assistant message"
            )
        return choices[0]
    if isinstance(choice, bool) or not isinstance(choice, int):
        raise TypeError(
            f"Recusal refused the completion: choice must be an int list position, not "
            f"{type(choice).__name__}"
        )
    if choice < 0 or choice >= len(choices):
        raise ValueError(
            f"Recusal refused the completion: choice {choice} is out of range for "
            f"{len(choices)} choice(s)"
        )
    return choices[choice]


def gate_tool_calls(
    completion: ChatCompletion,
    tools: Tools,
    policy: Policy,
    *,
    choice: Optional[int] = None,
    answer_tool_errors: bool = False,
    **record: Any,
) -> list[dict[str, Any]]:
    """Chat Completions: judge every ``tool_calls`` entry of ONE chosen assistant message;
    return ``role: "tool"`` messages.

    ``choice`` is the list position in ``completion.choices``; it may be omitted only when
    the completion has exactly one choice. A completion with several choices (``n > 1``)
    and no ``choice`` is refused before anything is judged: the choices are alternative
    messages, and only the one the application selects is dispatched. Raises TypeError for
    a tool call type this adapter does not handle (``custom``), a chosen message that
    carries the legacy ``function_call`` field, a keyword it does not take or a non-int
    ``choice``, and ValueError for a call without an id, a call id of more than 256
    characters, a duplicate id, no choices, an out-of-range ``choice``, or a ``surface=``
    or ``control=`` that ``recusal.decide`` would refuse. Append the returned messages
    after the chosen assistant message in the next request. When the chosen choice's
    ``finish_reason`` is not ``stop``,
    ``tool_calls`` or ``function_call`` (``length``: the message was cut off), every tool
    call in it is refused with a reason under its own id, before the policy runs.
    ``record`` is the recording arguments for the turn, and ``answer_tool_errors`` the
    same keyword, as in ``gate_function_calls``.
    """
    record = _recording(record)
    chosen = _chosen(completion, choice)
    if getattr(chosen.message, "function_call", None):
        raise TypeError(
            "Recusal refused the message: it carries the legacy `function_call` field; "
            "this adapter handles `tool_calls` only"
        )
    refused = None
    if getattr(chosen, "finish_reason", None) not in _CHAT_FINISHED:
        refused = (
            "the message is not finished (its finish_reason is not `stop`, `tool_calls` "
            "or `function_call`)"
        )
    calls: list[tuple[str, str, Any]] = []
    for call in chosen.message.tool_calls or []:
        if call.type != "function":
            raise TypeError(
                f"Recusal refused tool call of type {call.type!r}: "
                "this adapter handles function tool calls only"
            )
        call_id = _require_id(call.id, f"tool call {_shown(call.function.name, tools)!r}")
        calls.append((call_id, call.function.name, call.function.arguments))
    call_ids = [call_id for call_id, _, _ in calls]
    _check_ids(call_ids)
    outputs = [
        {
            "role": "tool",
            "tool_call_id": call_id,
            "content": _answer_call(
                name,
                arguments,
                refused,
                tools,
                policy,
                answer_tool_errors,
                _for_call(record, call_id),
            ),
        }
        for call_id, name, arguments in calls
    ]
    _check_answered_once(call_ids, [o["tool_call_id"] for o in outputs])
    return outputs
