"""
What a gate can judge: the data-only invocation, held in one place.

A gate in front of a tool call makes one promise: the arguments the policy judged are the
arguments the tool ran with. Keeping it takes the same few decisions in every framework,
and they are decisions about data, not about any framework:

- which parameter annotations a gate can judge by value (:func:`supported_annotation`);
- which values are JSON data, so a default can be completed and judged
  (:func:`json_data`);
- whether every parameter of a callable can be judged by name
  (:func:`unsupported_signature`), counting every callable a call reaches
  (:func:`reached_parameters`), and refusing seven shapes the walk cannot read to the
  end: a wrapper that holds a second ``functools.wraps`` wrapper of the same function
  (:class:`HiddenWrapper`); a ``functools.lru_cache`` wrapper that names one function
  and calls another, where which one cannot be told (:class:`UnreadCache`); a
  single-dispatch function that can run anything but its base
  (:class:`DispatchedAtCallTime`), and one that runs its base alone now and can be
  given another implementation at any moment (:class:`OpenDispatch`); a bound argument
  a wrapper takes under another name
  and may keep (:class:`BoundArgumentKept`); a callable ``inspect.signature`` reads
  as a ``functools.partialmethod``, which shows parameters that are not its own
  (:class:`PartialMethodSignature`); and a proxy that answers for another object, a
  ``weakref.proxy`` (:class:`WeakProxy`) or an object that answers for ``__wrapped__``
  without holding one (:class:`ProxiedCallable`). Each check is
  exact and states what it does not find, and the two that read what a callable holds
  run nothing;
- the callables those parameters are read from, for a gate with a question of its own
  for each (:func:`reached_callables`), and what a ``functools.lru_cache`` wrapper
  calls, which is not always the function it names (:func:`cache_target`);
- how to hand a policy a copy it can write to without reaching what executes
  (:func:`detached`).

The framework gates under ``examples/`` each carried their own copy of these. They import
them from here instead, so the supported set is defined once and a fix reaches every gate
that uses it. Nothing here imports a framework, reads a file or calls a policy. The
answer of every function but the walk depends on its argument alone. The walk's depends
also on what the first walk of the process found the standard library to be
(:func:`_prepare`), and it keeps for the next walk two things that cannot change while
an object lives (:func:`_keep`). Standard library only.

What stays in each gate is the part that is the framework's: where its hook sits, how it
prepares an invocation, and which of its own parameters it injects.
"""

import functools
import inspect
import math
import types
import typing
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

# ``gc`` and ``weakref`` are two modules 0.15.0 did not import, and one check reads with
# each (:func:`_cache_calls`, :func:`_kept`). A process can refuse either import (None put
# in ``sys.modules``, an import hook or an audit hook that raises): the module is then
# imported as 0.15.0 is, with None in its place and that one reading off. So whatever the
# import raises is caught, but for an interrupt from the keyboard, which is no answer about
# the module. The import is made here, where this module is itself being imported, and
# never at a walk: a walk can be the first thing a worker thread does, and an import there
# would wait on the import lock of whatever thread holds it. What was imported is not
# used, and nothing of it is read, until the first walk has shown it to be the
# interpreter's own (:func:`_collector`, :func:`_reference_type`).
_gc: Any = None
_weakref: Any = None
try:
    import gc as _gc_module

    _gc = _gc_module
except KeyboardInterrupt:
    raise
except BaseException:  # noqa: BLE001, S110, a refused import leaves one reading off
    pass
try:
    import weakref as _weakref_module

    _weakref = _weakref_module
except KeyboardInterrupt:
    raise
except BaseException:  # noqa: BLE001, S110, a refused import leaves one reading off
    pass

#: The scalar types a judged parameter may be annotated with.
SCALARS: Tuple[type, ...] = (str, int, float, bool)

# The PEP 604 union (``int | None``) has its own type from Python 3.10; 3.9 has none.
_UNION_TYPE = getattr(types, "UnionType", None)


def supported_annotation(annotation: Any) -> bool:
    """True for an annotation whose preparation is a pure function of the value: ``str``,
    ``int``, ``float``, ``bool``, ``Optional`` of one, ``list[T]`` and ``dict[str, T]`` with
    ``T`` supported in turn. Everything else (no annotation, ``Any``, a model, an ``Enum``, an
    ``Annotated``, a dataclass, a bare ``list``/``dict``) is unsupported.

    By identity: an object that only compares equal to ``str`` (a metaclass with its own
    ``__eq__``) can carry a schema of its own, which would prepare the value differently."""
    if any(annotation is scalar for scalar in SCALARS):
        return True
    origin, args = typing.get_origin(annotation), typing.get_args(annotation)
    if origin is typing.Union or (_UNION_TYPE is not None and origin is _UNION_TYPE):
        rest = [a for a in args if a is not type(None)]
        return len(rest) == 1 and supported_annotation(rest[0])
    if origin is list:
        return len(args) == 1 and supported_annotation(args[0])
    if origin is dict:
        return len(args) == 2 and args[0] is str and supported_annotation(args[1])
    return False


def json_data(value: Any, _depth: int = 0) -> bool:
    """True for a value in the JSON domain (what a default may be), built only of the exact
    JSON types: ``None``, ``str``, ``int``, ``float`` (finite), ``bool``, ``list`` and
    ``dict`` with string keys.

    A subclass of one of them is not JSON data here: its own ``__deepcopy__``, ``__eq__`` or
    serialisation can make the copy a policy judges differ from the value a tool receives.
    A non-finite float is not JSON, and is not equal to itself."""
    if _depth > 64:
        return False
    if value is None or type(value) in (str, int, bool):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is list:
        return all(json_data(v, _depth + 1) for v in value)
    if type(value) is dict:
        return all(type(k) is str and json_data(v, _depth + 1) for k, v in value.items())
    return False


def unsupported_signature(func: Callable[..., Any], skip: Tuple[str, ...] = ()) -> Optional[str]:
    """Why this callable's parameters cannot all be judged, or None if they can.

    ``skip`` names the parameters the framework injects itself (a context object, a run
    manager); they are not judged and not checked. Name them explicitly: a parameter that
    is merely absent from a schema is not one of them.

    A callable ``inspect.signature`` reads as a ``functools.partialmethod`` is refused
    for that before its parameters are looked at: the parameters it shows are those of
    what the partialmethod binds, and the function ``functools`` builds for it carries no
    annotations, so any other reason given for it would be about a signature that is not
    its own. So the walk is made first and asked for that one refusal; every other
    outcome of it is reported after the parameters, where it was reported before. A
    ``weakref.proxy`` on the way (:class:`WeakProxy`) is given after a parameter of a
    wrapper's own: a tool that was refused before the proxy was is refused with the
    reason it had. Last of all come the two refusals 0.17.1 adds, for a bound argument a
    wrapper may keep where a call by position would then run each argument one place
    from where it was judged (:func:`_rebound`, :func:`_held_renamed`): a tool 0.17.0
    refused is refused with the reason it had. After them come those 0.17.2 adds, for a
    held wrapper judged whatever its ``__wrapped__`` reaches
    (:func:`_refuse_hidden_wrapper`): a tool 0.17.1 refused is refused with the reason it
    had."""
    try:
        parameters = inspect.signature(func).parameters
        # resolves string annotations (PEP 563) and keeps Annotated so it can be refused
        hints = typing.get_type_hints(func, include_extras=True)
    except Exception:  # noqa: BLE001, an uninspectable callable cannot be judged
        try:
            own_parameters(func)
        except PartialMethodSignature as refused:
            return str(refused)
        except Exception as raised:  # noqa: BLE001, uninspectable either way
            if _a_descriptor(raised):
                return _DESCRIPTOR
        return "its signature cannot be inspected"
    # ``inspect.signature`` reads a ``functools.wraps`` wrapper as the function it wraps, and
    # honours a declared ``__signature__``: a wrapper's own parameter (``force=True``) would
    # run with its default while the gate judged a call without it
    reached: Any = None
    failed: Optional[BaseException] = None
    proxied: List[str] = []
    try:
        reached = _reached(func, skip, parameters, proxied)
    except PartialMethodSignature as refused:
        return str(refused)
    except Exception as raised:  # noqa: BLE001, reported below, after the parameters
        failed = raised
    for name, parameter in parameters.items():
        if name in skip:
            continue
        annotation = hints.get(name, parameter.empty)
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            return f"`{name}` is variadic; every argument the tool receives must be judged by name"
        if parameter.kind is parameter.POSITIONAL_ONLY:
            return f"`{name}` is positional-only and cannot be judged by name"
        if not supported_annotation(annotation):
            return f"`{name}` is not annotated with a supported data type"
        if parameter.default is not parameter.empty and not json_data(parameter.default):
            return f"`{name}` has a default outside the JSON domain"
    if isinstance(failed, DeclaredSignature):
        return "it declares a signature that is not its own"
    named = (HiddenWrapper, DispatchedAtCallTime, OpenDispatch, BoundArgumentKept)
    if isinstance(failed, named) or _a_descriptor(failed):
        return str(failed)  # each of these says its own cause
    if failed is not None:  # an uninspectable callable cannot be judged
        return "its signature cannot be inspected"
    why = _argument_of_its_own([_read_level(level) for level in reached], parameters, skip)
    if why is None and proxied:
        # a proxy on the way, and nothing else to refuse the tool for: what the walk
        # read behind it, it read by names alone (:class:`ProxiedCallable`)
        return proxied[0]
    return why


class DeclaredSignature(Exception):
    """A callable on the way to the code that runs carries a declared signature: a
    ``__signature__``, a ``__text_signature__`` that is not the interpreter's own, or a
    code object shown by an object that is called through a ``__call__`` written in
    Python. ``inspect.signature`` can read each in place of the parameters Python binds.

    ``declared`` is the name of the attribute found, one of ``"__signature__"``,
    ``"__text_signature__"`` and ``"__code__"``, and the message says the same in a
    sentence; both name the attribute and no value. A gate that builds a reason of its
    own from this class can say which was found. Raised without an argument, as code
    written for 0.16.0 raises it, it has ``declared`` None and an empty message."""

    #: The attribute that declares the signature, or None where none was given.
    declared: Optional[str] = None

    def __init__(self, *args: Any) -> None:
        if len(args) == 1 and type(args[0]) is str and args[0] in _DECLARED:
            self.declared = args[0]
            super().__init__(_DECLARED[args[0]])
        else:
            # anything else is taken as 0.16.0 took it, whatever the arguments: an
            # exception is also built again from its message when it is copied or
            # unpickled, and ``declared`` is then put back on it
            super().__init__(*args)


#: What a :class:`DeclaredSignature` says, by the attribute found.
_DECLARED = {
    "__signature__": (
        "a callable on the way carries a `__signature__`, which `inspect.signature` reads "
        "in place of the parameters Python binds"
    ),
    "__text_signature__": (
        "a callable on the way carries a `__text_signature__` that is not the "
        "interpreter's own, which `inspect.signature` can read in place of the parameters "
        "Python binds"
    ),
    "__code__": (
        "a callable object on the way shows a `__code__`, which `inspect.signature` can "
        "read as a function's in place of the parameters of its `__call__`"
    ),
}


class HiddenWrapper(ValueError):
    """A callable on the way holds a second wrapper: one that names what it wraps as
    ``__wrapped__``, that the walk does not reach, and that has a parameter of its own,
    so the walk cannot read every parameter the call reaches. Since 0.17.2 whatever that
    ``__wrapped__`` names: 0.17.1 asked that it lead to a callable the walk reads.

    Raised for exactly what :func:`_refuse_hidden_wrapper` describes, which also lists what
    is not found: among others a second wrapper that names nothing as ``__wrapped__``, and
    one that is or is held by an object that keeps it where no instance dictionary shows
    it (a slot, a wrapper a C extension builds). Raised too for a held wrapper that
    takes, in a place an argument passed by position can fill, another name than the
    tool declares in that place (the places are counted as :func:`_bound_taken` says),
    for a way from a held value that cannot be judged by parameters, for a held
    ``weakref.proxy`` of a callable the walk did not stand on, and, since 0.17.1, for a
    held wrapper that takes a bound argument under another name than the function it
    names as ``__wrapped__`` has for that place (:func:`_held_renamed`). Where a parameter is the
    cause, the message is the reason a wrapper the walk reads would get for it, or names
    it and the place it stands in; no message names a value."""


class UnreadCache(HiddenWrapper):
    """A ``functools.lru_cache`` wrapper on the way names one function as ``__wrapped__``
    and calls another, and which one it calls cannot be told from what the cache refers
    to (:func:`_cache_calls`). A subclass of :class:`HiddenWrapper`, so a gate that
    refuses that one refuses this; its message is the cause and what to do, and names no
    value. A cache whose function can be told is not refused for this: it is read."""


_HIDDEN_WRAPPER = (
    "a wrapper holds another wrapper of the function it wraps, which the walk does not follow"
)


class DispatchedAtCallTime(ValueError):
    """A callable on the way is the function ``functools.singledispatch`` returned, or the
    callable a ``functools.singledispatchmethod`` hands out, and can run something other
    than the base function it names as ``__wrapped__``: an implementation is registered
    beside the base, or in its place. Which runs is chosen at call time by the type of an
    argument, so the walk cannot read the parameters the call reaches. A dispatcher that
    can run only its base is refused as well, with :class:`OpenDispatch`.
    :func:`_refuse_call_time_dispatch` lists what is not found."""


class OpenDispatch(ValueError):
    """A callable on the way is the function ``functools.singledispatch`` returned, or the
    callable a ``functools.singledispatchmethod`` hands out, with nothing registered but
    its base. It runs that base now, and an implementation can be registered on it at
    any moment, between the walk and the call too: by another tool of the same turn, or
    by a wrapper that registers on its first use, and that implementation then runs for
    a call that was judged without it. 0.16.0 read such a dispatcher as its base.

    A class of its own, and not a :class:`DispatchedAtCallTime`: a gate written for
    0.16.0 says of that one that an implementation IS registered, which is not so here.
    Refused although it runs correctly: a single-dispatch function nothing is ever
    registered on. Where nothing is to be registered, register the base function itself
    (the dispatcher names it as ``__wrapped__``): a later registration does not reach
    it. Otherwise register one plain function as the tool, which branches on the type
    inside its own body; the gate reads that function's parameters and never its body,
    so a plain function that calls the dispatcher runs whatever is registered on it
    unjudged. The message names the cause and what to do, and no value."""


#: Said wherever a message advises a plain function: what the gate reads of one.
_PLAIN_BODY = (
    "the gate reads a plain function's parameters and never its body, so anything it "
    "calls is not judged"
)

_OPEN_DISPATCH = (
    "a single-dispatch function (`functools.singledispatch` or `singledispatchmethod`) "
    "has nothing registered but its base, and an implementation can be registered on it "
    "at any moment, between the walk and the call too, so the parameters the call reaches "
    "cannot be read; where nothing is to be registered on it, register the base function "
    "itself (the dispatcher names it as `__wrapped__`), and otherwise register one plain "
    "function as the tool that branches on the type inside its own body and calls no "
    "dispatcher (" + _PLAIN_BODY + ")"
)


class PartialMethodSignature(TypeError):
    """A callable on the way is one ``inspect.signature`` reads as a
    ``functools.partialmethod``: it shows the parameters of what the partialmethod binds,
    less what is bound, in place of its own, so the walk cannot read the callable or
    anything under it. ``functools.partialmethod`` over a callable that does not bind as a
    method (a callable object, a class-based decorator) hands out such a callable, and
    ``functools.update_wrapper`` copies its mark onto every wrapper of one.
    :func:`_refuse_partialmethod` says exactly what is refused and what is not: a
    ``partialmethod`` over a plain function, read from an instance, is a
    ``functools.partial`` and is walked. The message names the cause and what to do, and
    no value."""


class ProxiedCallable(TypeError):
    """A callable on the way answers for another object, so the walk cannot tell what a
    call to it runs. Three shapes are told, each exactly.

    A ``weakref.proxy`` (:class:`WeakProxy`, a subclass).

    An object that answers for ``__wrapped__`` without holding one
    (:func:`_answers_for_wrapped`): the lookup finds the name, and neither the
    dictionary of its class or of a base nor its instance dictionary has it, so the
    object's ``__getattr__`` or ``__getattribute__`` answered. The ordinary shape is a
    class-based decorator that keeps the function it decorates in an attribute
    (``self.fn = fn``) and hands every attribute it does not have on to it
    (``__getattr__``): over a function that names a ``__wrapped__`` of its own (any
    ``functools.wraps`` decorator, any ``functools.lru_cache``) it answers with what
    THAT function wraps, and the walk would step from the decorator past the function
    it calls: past a wrapper's own parameter, the registry of a dispatcher, the
    function a cache named again calls. A proxy that forwards every attribute is the
    same shape.

    An object that shows another class than its own (:func:`_shows_another_class`): its
    ``__class__`` is not its type, and it holds no ``__wrapped__`` of its own, or its
    own ``__call__`` takes a parameter by name.

    Raised at the end of the walk, after every other refusal, so a tool 0.16.0 refused
    keeps the class it was refused with. Refused although it runs correctly: the
    class-based decorator above over any function that names a ``__wrapped__``, and a
    proxy that answers ``__wrapped__`` from ``__getattr__`` with the very object it
    calls. Either is read to the end once it holds the name itself:
    ``functools.update_wrapper(self, fn)`` in its ``__init__``, or a ``__wrapped__``
    attribute, slot or property that names the object it calls. Not found: a proxy
    that forwards a call and names nothing as ``__wrapped__`` is read as the callable
    object it is, by its own ``__call__``. The message names the cause and what to do,
    and no value."""


_ANSWERS_FOR_WRAPPED = (
    "a callable on the way answers for `__wrapped__` without holding one: neither its own "
    "dictionary nor its class has the name, so it is answered for another object, as a "
    "proxy that forwards every attribute does, and the walk would step past the object "
    "the proxy stands for; give the proxy a `__wrapped__` of its own that names the "
    "object it calls (`functools.update_wrapper(self, fn)` in the `__init__` of a "
    "class-based decorator), or register the object it calls itself"
)


class WeakProxy(ProxiedCallable):
    """A callable on the way is a ``weakref.proxy``: an object of one of the two types
    ``weakref.proxy`` builds, told by its own type. A proxy shows the attributes and the
    class of the object it stands for and is not that object, so what the walk tells by
    type is not told through it: a ``functools.lru_cache`` wrapper named again for another
    function is read by its name, a single-dispatch function with an implementation
    registered is not known for one, and what the callable holds is not read. So a tool
    with a proxy anywhere among the callables the walk stands on is refused. The walk
    still reads through the proxy, as 0.16.0 did, and raises this at its end, after
    every other refusal: a tool 0.16.0 refused for what stands behind a proxy keeps the
    class it was refused with. A proxy of a plain function, which runs correctly, is
    refused too: register the function itself, not a proxy of it. Not
    raised where the two types were not to be had at the first walk
    (:func:`_proxy_types`) or the checks are off (:func:`_prepare`): a proxy is then
    read through and nothing is said, as in 0.16.0. A proxy a callable only HOLDS is
    not this refusal but a :class:`HiddenWrapper` (:func:`_hidden_levels`). A proxy
    whose object is gone raises ``ReferenceError`` when anything is asked of it: that
    is raised again as this class where the proxy is the tool or what a wrapper names
    as ``__wrapped__``, and as a plain ``ValueError`` where it is the function of a
    ``functools.partial`` or of a method (:func:`_refusal_of`); 0.16.0 passed the
    ``ReferenceError`` on. The message names the cause and what to do, and no value."""


_WEAK_PROXY = (
    "a callable on the way is a `weakref.proxy`: it shows the attributes of the object it "
    "stands for and is not that object, so the walk cannot tell what a call to it runs (a "
    "cache named again for another function, a single-dispatch function and what a wrapper "
    "holds are each told by the type of the callable itself); register the function "
    "itself, not a proxy of it"
)

_DISPATCHED_AT_CALL_TIME = (
    "the function that runs is chosen at call time by the type of an argument, which the "
    "walk cannot read"
)

#: Wrappers that pass every argument through unchanged and declare no parameters of their
#: own, so the code that runs is the function they wrap: ``functools.lru_cache`` and
#: ``functools.cache``.
_PASS_THROUGH = (type(functools.lru_cache(maxsize=None)(lambda: None)),)

#: A ``__call__`` implemented in C (a slot wrapper or a bound one): it carries no
#: ``__signature__`` of its own and has nothing further in to read. A bound method is one
#: such callable: its own ``__dict__`` shows its function's attributes, so a signature
#: declared there is found, and its ``__call__`` is where the walk stops.
_C_CALL = (types.WrapperDescriptorType, types.MethodWrapperType)


def own_parameters(func: Any, _depth: int = 0) -> Any:
    """The parameters Python binds when ``func`` is called: the callable's own, never a
    signature it shows for something else.

    ``inspect.signature`` follows ``__wrapped__`` and honours a declared signature
    (``__signature__``, a ``__text_signature__`` that is not the interpreter's own, or
    the code object of an object that looks like a function),
    on the callable or on what it reads the callable through: the class of a callable
    object and its ``__call__``, a ``functools.partial``'s function, and what a method
    binds, which is its function or an object bound as one (by its own ``__get__``, by
    ``types.MethodType``, by a ``classmethod``), with that object's class and
    ``__call__`` in turn. The first is turned off; the second raises
    :class:`DeclaredSignature` at each of those places, on every callable the walk
    reads, wherever the lookup ``inspect.signature`` makes finds one
    (:func:`_refuse_declared_signature`, :func:`_declares_text`), the wrappers looked
    through below included. It is not looked for on the receiver of a method, nor on a
    wrapper a callable only holds (:func:`_refuse_hidden_wrapper`). Wrappers that only pass arguments through (``lru_cache``, ``cache``, a
    ``staticmethod``, and ``lru_cache`` over a method) are looked through, a cache
    wrapper to what it calls, which need not be the function it names
    (:func:`_cache_target`, which raises :class:`UnreadCache`, a :class:`HiddenWrapper`,
    where that cannot be known). On a plain function and under a method alike: a method
    over a cache named for a plain function is read as what the cache calls, with the
    object bound, whether that is a plain function, a ``functools.partial``, a callable
    object or a second cache. One reading is kept as 0.15.0 made it: a method over a
    cache NAMED for something that is not a plain function is read by the names alone.
    A class is not a
    callable this reads: calling it runs ``__new__`` and ``__init__``. Neither is the method
    ``functools.partialmethod`` builds over a callable that does not bind as one, nor
    anything else ``inspect.signature`` would read as a ``functools.partialmethod``
    (:func:`_refuse_partialmethod`): that raises :class:`PartialMethodSignature`, a
    ``TypeError``.

    What the callable's own code raises while it is read (a ``__getattr__``, a property,
    a ``__class__`` that raises) is not passed on as it is: an ``Exception`` that is
    none of the refusals above is raised again as a ``ValueError``, and the
    ``ReferenceError`` of a ``weakref.proxy`` whose object is gone as a
    :class:`WeakProxy` where ``func`` itself is that proxy (:func:`_refusal_of`); a
    dead proxy that is the function of a ``functools.partial`` or of a method is a
    plain ``ValueError``. An exception that is not an ``Exception``
    (``KeyboardInterrupt``, what an audit hook raises to stop the process) is passed on.
    So ANY ``Exception`` raised while this reads, one from a fault of this module's own
    included, comes out as a ``ValueError`` whose message names the callable's hooks;
    the original is its ``__cause__``.
    """
    try:
        return _parameters_of(func, _depth)
    except (DeclaredSignature, TypeError, ValueError) as raised:
        # since 0.18.0 the words of a ``TypeError`` or ``ValueError`` the kernel did not
        # write (``inspect.signature``'s, or the callable's own) are not passed on: they
        # can hold a value or the callable's representation (:func:`_value_free`)
        safe = _value_free(raised)
        if safe is raised:
            raise
        raise safe from raised
    except Exception as raised:  # noqa: BLE001, the callable's own code raised
        raise _refusal_of(raised, (func,)) from raised


_RAISED_WHEN_READ = (
    "a callable on the way raised when the walk read it (its own `__getattr__`, a "
    "property or another hook of its class), so it cannot be inspected"
)

_GONE = (
    "a callable on the way is a `weakref.proxy` of an object that no longer exists, so a "
    "call to it runs nothing; register the function itself, not a proxy of it"
)


def _refusal_of(raised: BaseException, stood: Any) -> Exception:
    """The refusal raised in place of an exception that is none of the walk's own and
    that was raised while a callable was read: a :class:`WeakProxy` for a
    ``ReferenceError`` where one of ``stood`` is a ``weakref.proxy``, a ``ValueError``
    for anything else. ``stood`` are the callables the walk stood on (the tool, what a
    ``__wrapped__`` named, what a cache calls), so a dead proxy is a :class:`WeakProxy`
    as the tool and under a wrapper. As the function of a ``functools.partial`` or of a
    method it is a ``ValueError``: reading the partial or the method raises before the
    walk stands on the proxy, and for the partial the lookup of a declared signature
    has already turned the ``ReferenceError`` into its own ``ValueError``.

    The ``ValueError`` says that a callable on the way raised when it was read, and
    names the callable's hooks. That is said of every ``Exception`` that gets here,
    one raised by a fault of this module's own included: the cause is not told apart,
    and the original exception is the ``__cause__`` of the refusal. The text names no
    value and no class of the application's."""
    if isinstance(raised, ReferenceError):
        _prepare()  # the two types of a proxy are found at the first walk
        if any(_a_weak_proxy(each) for each in stood):
            return WeakProxy(_GONE)
    return ValueError(_RAISED_WHEN_READ)


def _parameters_of(func: Any, _depth: int) -> Any:
    """:func:`own_parameters`, before what the callable's own code raises is turned into
    a refusal."""
    if _depth > 8:
        raise ValueError("too many wrappers to inspect")
    if isinstance(func, type):
        raise TypeError("a class is not inspected as a callable")
    if isinstance(func, staticmethod):
        _refuse_shown_signature(func)
        return own_parameters(func.__func__, _depth + 1)
    if isinstance(func, _PASS_THROUGH):
        _refuse_shown_signature(func)
        return own_parameters(_cache_target(func), _depth + 1)
    if inspect.ismethod(func) and isinstance(func.__func__, _PASS_THROUGH):
        _refuse_shown_signature(func)  # a method shows what its cache declares
        inner = _cache_target(func.__func__)
        named = getattr(func.__func__, "__wrapped__", None)
        if named is None or inspect.isfunction(named):
            # what the cache calls, with the object bound, whatever it is: the function
            # it names, a wrapper, a ``functools.partial``, a callable object, a second
            # cache. The function it names is read as well, bound, as a callable of its
            # own (:func:`_next_callables`), so nothing 0.15.0 refused for it is accepted
            if isinstance(inner, type):
                raise TypeError("a class is not inspected as a callable")
            return own_parameters(types.MethodType(inner, func.__self__), _depth + 1)
        # a cache NAMED for something that is not a plain function (a second cache, a
        # callable object) is read here as 0.15.0 read it, by the names alone and without
        # the object bound: what that refused stays refused. The callables behind it are
        # read, as what they are, when the walk reaches them
        for _ in range(8):
            if not isinstance(named, _PASS_THROUGH):
                break
            named = named.__wrapped__
        return own_parameters(named, _depth + 1)
    _refuse_declared_signature(func, _depth)
    try:
        return inspect.signature(func, follow_wrapped=False).parameters
    except ValueError:
        # ``inspect`` shows no signature for a callable object whose class defines
        # ``__get__``: the same ``ValueError`` as before, saying the cause and what to do
        if _read_as_a_descriptor(func):
            raise ValueError(_DESCRIPTOR) from None
        raise


_DESCRIPTOR = (
    "a callable on the way is an object whose class defines `__get__` (a class-based "
    "decorator that binds as a method, or a `staticmethod` object called as a method): "
    "`inspect.signature` reads such an object as a built-in and shows no parameters for "
    "it, so what it runs cannot be read; give the class no `__get__`, call "
    "`functools.update_wrapper(self, fn)` in its `__init__`, and apply it to the function "
    "or to the bound method (`Decorator(obj.method)`), so that the walk reads its "
    "`__call__` and what it wraps; or register the function it decorates itself"
)


def _a_descriptor(raised: Any) -> bool:
    """True for the ``ValueError`` :func:`own_parameters` raises with that reason."""
    return type(raised) is ValueError and raised.args == (_DESCRIPTOR,)


def _read_as_a_descriptor(func: Any) -> bool:
    """True if what ``inspect.signature`` reads for ``func`` (``func``, or the function of
    the methods it is bound through) is an object ``inspect`` takes for a method
    descriptor, because its class defines ``__get__`` and no ``__set__``, while it is
    called through a ``__call__`` written in Python, or is a ``staticmethod`` object.
    ``inspect.signature`` shows no signature for those ("no signature found for
    builtin"). Asked only after it has raised, with the test ``inspect`` itself makes."""
    for _ in range(8):
        if not inspect.ismethod(func):
            break
        func = func.__func__
    if not inspect.ismethoddescriptor(func):
        return False
    call = inspect.getattr_static(type(func), "__call__", None)
    return isinstance(func, staticmethod) or inspect.isfunction(call)


_REWRAPPED_CACHE = (
    "a `functools.lru_cache` wrapper names one function as `__wrapped__` and calls another, "
    "which cannot be told from what the cache refers to; register the function itself, "
    "without the cache or the decorator that applies it on the way"
)


def _called_by(cache: Any, referred: Any) -> Any:
    """The function a ``functools.lru_cache`` wrapper calls, picked out of ``referred``,
    what ``gc.get_referents`` lists for it; ``_MISSING`` where the list is not laid out
    as one of the two ways below.

    The wrapper's C type lists what it refers to in a fixed order, the same for a cache
    that is unbounded, bounded, typed or of size zero, empty or full, and
    ``tests/test_invocation.py`` holds every supported interpreter to it:

    - Python 3.10 to 3.15 (3.14 free-threaded included): the wrapper's type; for each
      entry of a BOUNDED cache its key, its result and the type of the entry; then the
      cache's dictionary, THE FUNCTION, an ``object()`` that marks keywords, the type of an
      entry, the ``CacheInfo`` class, and the wrapper's own ``__dict__``;
    - Python 3.9: for each entry of a bounded cache its key and its result; then THE
      FUNCTION, the cache's dictionary, the ``CacheInfo`` class, and the wrapper's own
      ``__dict__``.

    So the function is the fifth from the end, or the fourth, and never one of the keys
    and results a bounded cache holds, which all come before the cache's dictionary: a
    cached result that is itself a function, or the very function the wrapper names,
    cannot be taken for it. The layout is recognised by what stands around the function,
    each by exact type or by identity, and anything else is ``_MISSING``. Nothing listed
    is called, compared but by identity, or asked for an attribute."""
    if type(referred) is not list:
        return _MISSING
    own, size = _cache_dict(cache), len(referred)
    if (
        size >= 7
        and referred[0] is _CACHE_WRAPPER
        and referred[-1] is own
        and type(referred[-2]) is type
        and type(referred[-3]) is type
        and type(referred[-4]) is object
        and type(referred[-6]) is dict
    ):
        return referred[-5]
    if (
        size >= 4
        and referred[-1] is own
        and type(referred[-2]) is type
        and type(referred[-3]) is dict
    ):
        return referred[-4]
    return _MISSING


def _cache_calls(cache: Any, named: Any) -> Any:
    """What a ``functools.lru_cache`` wrapper calls: ``named``, the function its own
    ``__dict__`` names as ``__wrapped__``, or another; ``_MISSING`` where that cannot be
    known.

    ``functools.lru_cache`` names the function it caches as ``__wrapped__``, and the walk
    read the wrapper as that function. ``functools.wraps(f)`` applied over the cache
    (``@functools.wraps(f)`` above ``@functools.lru_cache`` above a wrapper, an ordinary
    way to write a caching decorator, or ``functools.update_wrapper(cached, f)``)
    overwrites the name with ``f``, while the function the cache calls, the wrapper, is
    held only in C. ``gc.get_referents`` lists what the cache refers to by asking the
    wrapper's own C type and nothing else: no attribute is looked up and nothing the
    application wrote is called (the interpreter raises its ``gc.get_referents`` audit
    event, as it raises one for other reads here). The function is picked out of that
    list by its place (:func:`_called_by`) and read as what the cache calls: a wrapper
    that only passes its arguments on is accepted, and one with a parameter of its own
    gets the refusal a wrapper written without the cache gets.

    Where the list is not laid out as either known way, ``_MISSING``: what the cache
    calls cannot be told, whatever is listed (no supported interpreter lays it out
    another way, and a test holds each to that). And where the listing is not to be had,
    nothing is known and the name stands, as it does in 0.15.0: the checks are off
    (:func:`_prepare`); ``gc`` could not be imported, or is not the interpreter's own
    module, or has another function under ``get_referents``, at the first walk
    (:func:`_collector`); the listing raises, an audit hook's doing, whatever it raises
    but an interrupt from the keyboard, which is not caught; or the wrapper is an
    instance of a subclass of the cache type, which only Python 3.9 lets a class be.

    Why a listing that is stopped is not passed on: 0.15.0 asked no such question, so a
    hook that stops it would stop every tool with a cache that 0.15.0 reads, and the
    listing is the one read of the walk it can do without. A ``BaseException`` an audit
    hook raises at any other read of the walk (the ``__code__`` a signature is read
    from) is passed on, here as in 0.15.0, because nothing can be read without it."""
    if not _prepare() or _referents is None or type(cache) is not _CACHE_WRAPPER:
        return named
    called = _told(cache)
    if called is not _MISSING:
        return called
    try:
        referred = _referents(cache)
    except KeyboardInterrupt:
        raise
    except BaseException:  # noqa: BLE001, a listing that is refused proves nothing
        return named
    called = _called_by(cache, referred)
    _tell(cache, called)  # nothing is told of ``_MISSING``: it cannot be weakly referenced
    return called


#: What was found once about an object and cannot change while it lives, by the object's
#: ``id()``: a weak reference to the object, which tells it from a later object at the
#: same address, and what was found. A plain ``dict`` with ``int`` keys: no code written
#: in Python runs to read or write it, the standard library's included.
_KEPT: Dict[int, Any] = {}
#: The size at which entries of objects that are gone are dropped (:func:`_keep`).
_SWEEP_AT = 256


def _kept(owner: Any) -> Any:
    """What :func:`_keep` kept for ``owner``, or ``_MISSING``. One read of a ``dict`` under
    an ``int`` and one call of a weak reference, both in C; nothing of ``owner`` is asked."""
    entry = _KEPT.get(id(owner))
    if entry is None or entry[0]() is not owner:
        return _MISSING  # nothing kept, or kept for an object that stood at this address
    return entry[1]


def _keep(owner: Any, value: Any) -> None:
    """Keep ``value`` for as long as ``owner`` lives, without keeping ``owner`` alive: under
    its ``id()``, beside a weak reference to it made by the interpreter's own type
    (:func:`_reference_type`), with no callback. Nothing is kept where that type is not to
    be had, or for an object that cannot be weakly referenced. An entry whose object is
    gone is never read as another's (:func:`_kept`) and is dropped at the next sweep,
    not before: when the dictionary has reached twice the entries that were live at the
    last one (256 at least). So the dead can number as many as were live then, and each
    costs its key, a two-item tuple and a dead reference, with what it held (the names of
    a code object): about 300 bytes for a cache on Python 3.12. Review round eight
    measured there: 100,000 caches named again, alive and walked, held 35.6 MiB; dropped
    at once, their entries held 29.3 MiB until 12,116 more objects had been walked."""
    global _KEPT, _SWEEP_AT
    try:
        entry = (_reference(owner), value)
    except TypeError:  # no reference type to be had (None), or not an object it can refer to
        return
    if len(_KEPT) >= _SWEEP_AT:
        # a new dictionary of the entries whose objects live, put in place in one step;
        # an entry another thread adds to the old one meanwhile is found again later
        live = {}
        for key in list(_KEPT):
            kept = _KEPT.get(key)
            if kept is not None and kept[0]() is not None:
                live[key] = kept
        _SWEEP_AT = max(256, 2 * len(live))
        _KEPT = live
    _KEPT[id(owner)] = entry


def _told(cache: Any) -> Any:
    """The function ``cache`` was found to call at an earlier walk, or ``_MISSING``.

    A cache calls the same function for as long as it lives (the C type sets it once and
    offers no way to change it), and a bounded cache lists every key and result it holds
    along with it: tens of thousands of objects for a large cache that is full, on every
    walk, with every thread stopped for it on a free-threaded build. So what was told
    once is kept (:func:`_keep`), weakly both ways, so that neither the cache nor the
    function lives longer for it. A function that cannot be weakly referenced is told
    again each time.

    The FIRST walk of each cache still lists it, and on a free-threaded build the
    listing stops every thread, whatever the size of the cache. Review round eight
    measured, on 3.14 free-threaded with 16 threads, each walking a new cache named
    again every time: 570 walks a second, where 0.15.0, which lists nothing, made
    103,061. A cache walked before costs no listing: 85,186 a second against 113,458."""
    reference = _kept(cache)
    called = reference() if reference is not _MISSING else None
    return _MISSING if called is None else called


def _tell(cache: Any, called: Any) -> None:
    """Keep what ``cache`` was found to call (:func:`_told`), weakly. Nothing is kept
    where there is no reference type, or for what cannot be weakly referenced: a
    built-in function, and ``_MISSING``, which is a plain ``object()``."""
    try:
        _keep(cache, _reference(called))
    except TypeError:  # no reference type to be had, or a callable it cannot refer to
        pass


def _cache_target(cache: Any) -> Any:
    """The function a ``functools.lru_cache`` wrapper on the walk calls
    (:func:`_cache_calls`). Raises :class:`UnreadCache`, a :class:`HiddenWrapper`, where
    it cannot be known."""
    called = _cache_calls(cache, getattr(cache, "__wrapped__", None))
    if called is _MISSING:
        raise UnreadCache(_REWRAPPED_CACHE)
    if called is None:  # it names nothing, and what it refers to cannot be listed
        raise UnreadCache(_UNNAMED_CACHE)
    return called


def cache_target(cache: Any) -> Any:
    """The function a ``functools.lru_cache`` (or ``functools.cache``) wrapper calls, as
    the walk reads it (:func:`reached_parameters`): the step from a cache to what runs
    under it, for a gate that makes a walk of its own beside the kernel's.

    That is not always the function the wrapper names as ``__wrapped__``.
    ``functools.wraps(f)`` written above the cache, or ``functools.update_wrapper(cached,
    f)``, names ``f``, while the cache goes on calling the function it was built over. A
    walk that follows ``__wrapped__`` alone reads ``f`` and never the function that
    runs, so whatever it asks of the callables on the way (is this a single-dispatch
    function, a weak proxy, a ``functools.partialmethod``) is not asked of what such a
    cache calls. Follow both: what the wrapper names, and what this returns.

    Returns the function the cache calls, which is the one it names where nothing named
    it again. Raises :class:`UnreadCache`, a :class:`HiddenWrapper`, where the two differ
    and which one is called cannot be told from what the cache refers to
    (:func:`_cache_calls`), and where the wrapper names nothing and nothing can be told.
    Raises ``TypeError`` for anything that is not a ``functools.lru_cache`` wrapper, by
    its own type: a ``weakref.proxy`` of one is not one (ask ``type(link)``, not
    ``isinstance``, before calling this).

    Where what a cache refers to cannot be listed, the name stands and is returned, as
    the walk reads it there and as 0.15.0 read every cache: the checks are off or ``gc``
    is not to be had (:func:`_prepare`), the listing raises, or the wrapper is an
    instance of a subclass of the cache type (which only Python 3.9 lets a class be).
    Nothing the cache holds is called, and no key or result it holds is read."""
    kind = type(cache)
    if not any(base is _PASS_THROUGH[0] for base in type.__dict__["__mro__"].__get__(kind)):
        raise TypeError("not a `functools.lru_cache` wrapper")
    return _cache_target(cache)


_UNNAMED_CACHE = (
    "a `functools.lru_cache` wrapper names nothing as `__wrapped__`, and what it calls "
    "cannot be told from what the cache refers to"
)


def _declares_text(func: Any) -> bool:
    """Whether ``func`` shows a ``__text_signature__`` that something declared for it.

    ``inspect.signature`` reads a signature from that text, in place of the parameters
    the callable binds, for a plain function that carries the attribute (and so for a
    method, a ``functools.partial``, a cache or a ``staticmethod`` over one, and for a
    wrapper ``functools.wraps`` copied it onto), for an object whose class defines
    ``__get__``, and, from Python 3.13, for any callable object. Which callables it reads
    so has changed between versions, so the text is refused wherever it is declared,
    on every Python, also where this one would not read it.

    Not declared, and not refused: the text of a callable implemented in C (a built-in
    function, a method of a built-in type), which the interpreter derives from the
    callable itself. That one is told by where the lookup finds the name: on the
    callable's type, as the accessor the interpreter defines there, with nothing in the
    callable's own ``__dict__``. Anything else that answers with a text is a
    declaration: an attribute of the callable or of its class, a property, a hook. A
    method shows the text of what it binds, so it is asked of that: a built-in bound as
    a method (``types.MethodType(len, obj)``, a ``classmethod`` of one) declares
    nothing."""
    for _ in range(_DEPTH):
        if not inspect.ismethod(func):
            break
        func = func.__func__
    if not getattr(func, "__text_signature__", None):
        return False
    if "__text_signature__" in getattr(func, "__dict__", {}):
        return True
    for owner in type(func).__mro__:
        if "__text_signature__" in owner.__dict__:
            return type(owner.__dict__["__text_signature__"]) is not types.GetSetDescriptorType
    return True


def _refuse_declared_signature(func: Any, depth: int) -> None:
    """Raise :class:`DeclaredSignature` if ``func``, or what ``inspect.signature`` would
    read in its place, declares ``__signature__``, and :class:`PartialMethodSignature` if
    either would be read as a ``functools.partialmethod`` (:func:`_refuse_partialmethod`).

    The test for ``__signature__`` is the lookup ``inspect.signature`` makes: the
    attribute, asked of the callable. So it is found wherever that lookup finds it: in
    the callable's ``__dict__`` or a slot, on its class (an attribute, a property), and
    where the class answers for the name in ``__getattr__`` or ``__getattribute__`` (a
    forwarding proxy over a function that declares one). One the METACLASS of its class
    declares is not found, as ``inspect.signature`` does not find it on the instance.
    A name present with the value None is refused too: ``inspect.signature`` reads
    through it, and stops following ``__wrapped__`` at it.

    Two more declarations are refused with it: a ``__text_signature__`` that is not the
    interpreter's own (:func:`_declares_text`), and a code object shown by an object
    that is called through a ``__call__`` written in Python and names nothing as
    ``__wrapped__``, which ``inspect.signature`` reads as a function where the object
    shows a name and defaults too.

    Asking runs what the class defines for the lookup of each of the three names.
    Where that raises anything but ``AttributeError`` this raises ``ValueError``: the
    callable cannot be inspected. ``inspect.signature`` raises there too for
    ``__signature__``, and for ``__text_signature__`` from Python 3.13; before that it
    does not ask an ordinary callable object for its text, and reads one this refuses."""
    if depth > 8:
        raise ValueError("too many wrappers to inspect")
    _refuse_shown_signature(func)
    _refuse_partialmethod(func)
    if inspect.ismethod(func):
        # a method shows the attributes of what it binds as its own, but not what the
        # CLASS of that declares: an object bound as a method (by its own ``__get__``,
        # or under a cache) is read by ``inspect.signature`` as the object is. Not a
        # wrapper more: a method cannot bind itself, so the same depth
        _refuse_declared_signature(func.__func__, depth)
    elif isinstance(func, functools.partial):
        _refuse_declared_signature(func.func, depth + 1)
    elif not (inspect.isfunction(func) or inspect.isbuiltin(func) or isinstance(func, type)):
        call = getattr(type(func), "__call__", None)
        if call is not None and not isinstance(call, _C_CALL):
            # an object called through a ``__call__`` written in Python that shows a
            # code object: ``inspect.signature`` reads one that also shows a name and
            # defaults as a function, from that code and those defaults, in place of
            # its ``__call__``. Not one that names something as ``__wrapped__`` (a
            # transparent proxy): ``inspect.signature`` follows that first, and so
            # does the walk. A ``__wrapped__`` of None names nothing
            try:
                shows_code = (
                    isinstance(getattr(func, "__code__", None), types.CodeType)
                    and getattr(func, "__wrapped__", None) is None
                )
            except Exception as raised:  # noqa: BLE001, ``inspect.signature`` fails too
                raise ValueError("a declared signature cannot be looked for") from raised
            if shows_code:
                raise DeclaredSignature("__code__")
            _refuse_declared_signature(call, depth + 1)


def _refuse_shown_signature(func: Any) -> None:
    """Raise :class:`DeclaredSignature` if ``func`` itself shows a declared signature:
    the test of :func:`_refuse_declared_signature`, for this one callable. Asked also of
    the wrappers :func:`own_parameters` looks through (a cache, a method over one, a
    ``staticmethod`` object): ``inspect.signature`` stops at a ``__signature__`` one of
    them carries and reads it, in place of the function under it."""
    try:
        declares = hasattr(func, "__signature__") or "__signature__" in getattr(
            func, "__dict__", {}
        )
        text = not declares and _declares_text(func)
    except Exception as raised:  # noqa: BLE001, ``inspect.signature`` fails on it as well
        raise ValueError("a declared signature cannot be looked for") from raised
    if declares:
        raise DeclaredSignature("__signature__")
    if text:
        raise DeclaredSignature("__text_signature__")


#: The attribute under which ``functools.partialmethod`` leaves itself on the function it
#: builds, and under which ``inspect.signature`` looks for it: ``_partialmethod`` up to
#: Python 3.12, ``__partialmethod__`` from 3.13. Both are looked for on every Python.
_PARTIALMETHOD_MARKS = ("_partialmethod", "__partialmethod__")

_PARTIALMETHOD = (
    "it is a `functools.partialmethod` over a callable that does not bind as a method (a "
    "callable object, a class-based decorator), or a wrapper of one: its signature shows "
    "the parameters of what the partialmethod binds, not its own, so what runs under it "
    "cannot be read; register the callable it is built over itself, or put the "
    "partialmethod over a plain function (" + _PLAIN_BODY + ")"
)


def _refuse_partialmethod(func: Any) -> None:
    """Raise :class:`PartialMethodSignature` if ``inspect.signature`` would read ``func`` as a
    ``functools.partialmethod``: ``func`` shows, under one of the two names above, an
    instance of ``functools.partialmethod``.

    ``functools.partialmethod(f, ...)`` hands out one of two things. Where ``f`` binds as a
    method (a plain function taken from an instance, a ``classmethod``, a
    ``staticmethod``), a ``functools.partial`` of the bound ``f``: the walk follows that,
    and it is not refused here. Where ``f`` does not (a callable object, a class-based
    decorator; a plain function when the method is taken from the class), a method of a
    function ``functools`` builds, which calls ``f`` from its closure, names nothing as
    ``__wrapped__`` and carries the mark. ``inspect.signature`` reads the mark in place of
    that function's own parameters and shows the parameters of ``f`` less what is bound, so
    the walk would read one level that is no callable's own and nothing of ``f``: not its
    ``__call__``, not a wrapper under it, not a default any of them fills.

    ``functools.update_wrapper`` copies the mark onto every wrapper of such a method, and
    ``inspect.signature`` then reads the mark in place of that wrapper's parameters too. So
    the mark is refused wherever ``inspect.signature`` looks for it: on the callable, on a
    method's function (a method shows its function's attributes as its own), on a
    ``functools.partial``'s function and on a callable object's ``__call__``, which are the
    places :func:`_refuse_declared_signature` visits. The test is the one
    ``inspect.signature`` makes, an attribute lookup on a callable of the walk and an
    ``isinstance``, made only for a callable that shows something under one of the names
    and only while ``functools.partialmethod`` is a plain class (its type is exactly
    ``type``, as the standard library's is). A mark that is anything but an instance of it
    is not refused. Where something else stands in ``functools`` under that name, or
    nothing does, the check asks nothing and refuses nothing: a callable without a mark is
    read as 0.15.0 reads it, and one with a mark is left to ``inspect.signature``. Nothing
    is prepared for the check and nothing found is called.

    Not found, by design: a partial application written by hand, and a callable that
    reaches such a method through a helper that names nothing as ``__wrapped__`` and does
    not carry the mark."""
    for mark in _PARTIALMETHOD_MARKS:
        found = getattr(func, mark, None)
        if found is None:
            continue
        # asked only once a mark is there, and only of the standard library's class: where
        # another object stands in ``functools`` under that name (a tracing function, a
        # class with a metaclass of its own) nothing is asked, and ``inspect.signature``
        # does with the mark what it did before this check existed
        kind = getattr(functools, "partialmethod", None)
        if type(kind) is type and isinstance(found, kind):
            raise PartialMethodSignature(_PARTIALMETHOD)


# The two checks below read what a callable on the walk HOLDS. A held value is not a
# callable the walk was asked to read: it can be a lazy proxy that connects when touched, a
# remote stub that answers every attribute, a settings object. So the checks are exact and
# run nothing. A held value is told by its type, read with ``type()``. One of a closed set
# CPython itself builds is looked at only through what that type itself defines in C: its
# accessors, and for a plain function its ``__code__``, its ``__closure__`` and the
# contents of its cells, which no class can stand in for (a plain function's type cannot
# be subclassed). An object of any other type is looked at only through two things the
# interpreter keeps for it and no class answers for: the dictionaries of its class and of
# that class's bases, each read from the type in C, and its own instance dictionary, read
# through the accessor those dictionaries hold when that is the interpreter's own (so a
# ``__dict__`` property is not asked, and what an object keeps in a slot or in a C
# structure is not read). No attribute an application could answer is looked up, no
# descriptor a class declares is called, nothing is compared but by identity, nothing is
# hashed. A ``weakref.proxy`` is told by its type and nothing is asked of it.
#
# Two rules hold for every dictionary read here that is not this module's own (a function's
# ``__dict__``, an instance's, a class's, a registry). It is listed in one call into C
# (``list(d.items())`` of a plain ``dict``, :func:`_listed`) before any loop, so another
# thread changing it cannot break the loop; on Python 3.9 to 3.11 a collection that call
# itself sets off can change the dictionary and make it raise, and it is then made again.
# And no key is looked up in it: a key is compared only when it is exactly a ``str``, so
# no key's ``__hash__`` or ``__eq__`` runs. One dictionary is read another way: the module
# globals a wrapper names are looked up by name, as the wrapper's own code looks them up
# (:func:`_named_globals`, which says what that can compare).
#
# What is kept between walks is kept in a plain ``dict`` of this module's own, under the
# ``id()`` of an object and beside a weak reference to it (:func:`_keep`): reading and
# writing it runs no code written in Python, the standard library's included.
#
# Nothing of this is built when the module is imported. Importing it reads nothing of
# ``functools`` that 0.15.0 did not read, and raises nothing that importing 0.15.0 does
# not raise, whatever stands in ``functools``, in ``sys.modules`` or in the audit hooks,
# with one exception: it does import two modules 0.15.0 did not, ``gc`` and ``weakref``,
# each inside a guard (see the top of the module), and a ``KeyboardInterrupt`` raised
# while one of the two is imported (by a hook, or from the keyboard) is passed on.
# The accessors and the standard-library objects the checks rely on are found at the first
# walk (:func:`_prepare`), each one identified as the standard library's own before it is
# used, and none of them called. If any cannot be, both checks are off: the walk is then
# what it was before them, and nothing is raised.

_MISSING: Any = object()
_DEPTH = 32
_VARIADIC = inspect.CO_VARARGS | inspect.CO_VARKEYWORDS
_HEAP_TYPE, _IMMUTABLE_TYPE = 1 << 9, 1 << 8  # ``Py_TPFLAGS_HEAPTYPE``, ``..._IMMUTABLETYPE``

#: None until the first walk; then True if the checks are on, False if they are off.
_READY: Optional[bool] = None
_function_dict: Any = None
_function_code: Any = None
_function_globals: Any = None
#: ``gc.get_referents``, or None where ``gc`` is not the interpreter's own module.
_referents: Any = None
#: The interpreter's weak reference type, or None where it is not to be had.
_reference: Any = None
_method_function: Any = None
_static_function: Any = None
_class_function: Any = None
_type_mro: Any = None
_type_dict: Any = None
_module_dict: Any = None
#: The standard library's ``functools.partial`` and ``functools.lru_cache`` wrapper types,
#: and the accessors of what they hold.
_PARTIAL: Any = None
_partial_function: Any = None
_partial_args: Any = None
_CACHE_WRAPPER: Any = None
_cache_dict: Any = None
#: ``functools.singledispatch`` is written in Python: the dispatcher it returns is the
#: plain function whose code is that of its inner ``wrapper``, and the registry lives in
#: the closure of its inner ``dispatch``. None where they cannot be identified, and the
#: dispatch check is then off: it refuses nothing and reads nothing.
_WRAPPER_CODE: Any = None
_DISPATCH_CODE: Any = None
#: Where the callable ``functools.singledispatchmethod`` hands out keeps the way to its
#: registry (:func:`_method_access`), or None.
_METHOD_ACCESS: Any = None
#: The two types ``weakref.proxy`` builds, the one of a callable last, or empty where
#: they are not to be had (:func:`_proxy_types`): no proxy is then told for one.
_PROXIES: Tuple[Any, ...] = ()
#: ``weakref.getweakrefs``, or None: a held proxy is then never known for one of a
#: callable the walk read (:func:`_stands_for`).
_weak_references: Any = None


def _prepare() -> bool:
    """Find, once, what the two checks read with; True if they are on.

    Run at the first walk, not at import, and importing nothing: ``gc`` and ``weakref``
    were imported with this module or are left out. Everything is read through the
    C-level accessors of built-in types and from dictionaries listed as :func:`_entry`
    lists them; nothing found is called, and no attribute is looked up on ``functools``
    or on anything in it.
    The checks are on only if ``functools`` is a plain module whose ``partial`` and whose
    ``lru_cache`` wrapper are types C code defines, with the accessors those have. What
    stands in ``functools`` is read as it is then: a ``functools`` reloaded afterwards
    builds dispatchers from new code objects, which are not recognised. Any ``Exception`` on
    the way (an audit hook that refuses a read, an interpreter built another way) turns
    them off. What the first walk finds stands for the process: a ``functools`` patched
    when it is made and restored afterwards leaves the checks as that walk found them."""
    global _READY, _function_dict, _function_code, _method_function, _static_function
    global _function_globals, _referents, _reference
    global _class_function, _type_mro, _type_dict, _module_dict
    global _PARTIAL, _partial_function, _partial_args, _CACHE_WRAPPER, _cache_dict
    global _WRAPPER_CODE, _DISPATCH_CODE, _METHOD_ACCESS, _PROXIES, _weak_references
    if _READY is not None:
        return _READY
    try:
        # the accessors of built-in types: the same in every thread that gets here
        _type_mro = type.__dict__["__mro__"].__get__
        _type_dict = type.__dict__["__dict__"].__get__
        _function_dict = _type_dict(types.FunctionType)["__dict__"].__get__
        _function_code = _type_dict(types.FunctionType)["__code__"].__get__
        _function_globals = _type_dict(types.FunctionType)["__globals__"].__get__
        _method_function = _type_dict(types.MethodType)["__func__"].__get__
        _static_function = _type_dict(staticmethod)["__func__"].__get__
        _class_function = _type_dict(classmethod)["__func__"].__get__
        _module_dict = _type_dict(types.ModuleType)["__dict__"].__get__
        found = _standard_library()
    except Exception:  # noqa: BLE001, whatever cannot be read turns the checks off
        found = None
    try:
        listing = _collector()
    except Exception:  # noqa: BLE001, without it one check is off, the rest stand
        listing = None
    try:
        reference = _reference_type()
    except Exception:  # noqa: BLE001, without it nothing is kept between walks
        reference = None
    try:
        proxies = _proxy_types()
    except Exception:  # noqa: BLE001, without them no proxy is told for one
        proxies = ((), None)
    # threads that make their first walk at once each get here with what they found; the
    # first to arrive decides for the process, in one step, and every thread sets the same
    # values, so no walk ever sees a part of one finding beside a part of another
    found, _referents, _reference = _DECIDED.setdefault("found", (found, listing, reference))
    _PROXIES, _weak_references = _DECIDED.setdefault("proxies", proxies)
    if found is not None:
        _PARTIAL, _partial_function, _partial_args, _CACHE_WRAPPER, _cache_dict = found[:5]
        _WRAPPER_CODE, _DISPATCH_CODE, _METHOD_ACCESS = found[5:]
    _READY = found is not None  # last: once it is set, everything above is
    return _READY


#: What the first walk of the process found (:func:`_prepare`), under "found": what the
#: checks read ``functools`` with, ``gc.get_referents`` and the weak reference type.
_DECIDED: Dict[str, Any] = {}


def _collector() -> Any:
    """``gc.get_referents``, if this module imported ``gc``, that is a plain module, and
    what it has under that name is the built-in function of that module and of that name,
    by its type and by what the function itself says in C; else None. So a ``gc`` put in
    ``sys.modules`` by the application is not used, and neither is another function of
    ``gc`` put under the name (``gc.get_referrers``, which would list something else).
    Asked at the first walk, not when this module is imported; nothing found is called
    here."""
    if type(_gc) is not types.ModuleType:
        return None
    listing = _entry(_module_dict(_gc), "get_referents")
    if type(listing) is not types.BuiltinFunctionType:
        return None
    if listing.__self__ is not _gc or listing.__name__ != "get_referents":
        return None
    return listing


def _reference_type() -> Any:
    """The interpreter's weak reference type, ``weakref.ref``, if this module imported
    ``weakref``, that is a plain module, and what it has under that name is that type;
    else None, and nothing is kept between walks (:func:`_keep`). It is known as the one
    type C code defines whose own dictionary has ``__callback__`` as a member the type
    itself lays out: a class written in Python is not a type C code defines, and another
    built-in type put under the name (``type``, ``str``, ``bool``, the proxy types) has
    no such member. Calling that type makes a weak reference in C: no code written in
    Python runs, and no callback is given."""
    if type(_weakref) is not types.ModuleType:
        return None
    kind = _entry(_module_dict(_weakref), "ref")
    if not _compiled(kind):
        return None
    callback = _entry(_type_dict(kind), "__callback__")
    return kind if type(callback) is types.MemberDescriptorType else None


#: The names the two types of a ``weakref.proxy`` have had: Python 3.9 and 3.10, then
#: 3.11 to 3.15.
_PROXY_NAMES = (("weakproxy", "weakcallableproxy"), ("ProxyType", "CallableProxyType"))


def _proxy_types() -> Tuple[Tuple[Any, ...], Any]:
    """The two types ``weakref.proxy`` builds (that of an object that is not callable,
    then that of a callable), and ``weakref.getweakrefs``; ``((), None)`` where the
    types are not to be had, and None for the function alone where only it is not.

    Read from the ``weakref`` this module imported, if that is a plain module, out of
    its dictionary and under the names it gives them (``ProxyType``,
    ``CallableProxyType``). Each must be a type C code defines (:func:`_compiled`), the
    two distinct, and named as the interpreter names them (``_PROXY_NAMES``), the name
    read through the accessor of ``type`` itself: another built-in type put under one of
    the names is not taken for a proxy. The function must be a built-in function of that
    name that a plain module owns. Nothing found is called here. A proxy is then told by
    ``type()`` alone, which no class can answer for."""
    if type(_weakref) is not types.ModuleType:
        return (), None
    names = _module_dict(_weakref)
    plain, of_a_callable = _entry(names, "ProxyType"), _entry(names, "CallableProxyType")
    if not (_compiled(plain) and _compiled(of_a_callable)) or plain is of_a_callable:
        return (), None
    name = _type_dict(type)["__name__"].__get__
    if (name(plain), name(of_a_callable)) not in _PROXY_NAMES:
        return (), None
    listing = _entry(names, "getweakrefs")
    if (
        type(listing) is not types.BuiltinFunctionType
        or type(listing.__self__) is not types.ModuleType
        or listing.__name__ != "getweakrefs"
    ):
        listing = None
    return (plain, of_a_callable), listing


def _names_wrapped(func: Any, answered: Any = _MISSING) -> Optional[bool]:
    """Whether ``func`` holds a ``__wrapped__`` of its own: True if its instance
    dictionary has the name, or the dictionary of its class or of a base has it (an
    attribute, a slot, a property, an accessor a C type defines); False if neither
    has; None where that cannot be told. With ``answered``, what the lookup of the name
    gave, a plain value held under the name must be that very object: a class that
    keeps a placeholder there (``__wrapped__ = None``) and answers from
    ``__getattribute__`` holds another thing than it answered with. What a descriptor
    of the class gives is not compared: it is the class's own answer.

    Read as held values are, with no lookup: the class dictionaries from the type, the
    instance dictionary through the interpreter's own accessor and, where it is an
    instance of a subclass of ``dict``, through ``dict.items`` itself, which no subclass
    answers for. Where the class answers ``__dict__`` any other way (a property), the
    instance may keep the name in a dictionary this cannot read, and nothing is told:
    the proxy ``wrapt`` 2 builds in Python keeps ``__wrapped__`` exactly so."""
    kind = type(func)
    static = _class_attribute(kind, "__wrapped__")
    if static is not _MISSING and _class_attribute(type(static), "__get__") is not _MISSING:
        return True  # a property, a slot, an accessor: what the class itself answers
    accessor = _class_attribute(kind, "__dict__")
    if type(accessor) is types.GetSetDescriptorType:
        # an accessor a C type defines can hand out another object's dictionary (a
        # proxy of ``wrapt`` hands out that of what it wraps), which is why the value
        # found there is held to what the lookup gave
        try:
            own = accessor.__get__(func, kind)
        except Exception:  # noqa: BLE001, no dictionary to read
            own = None
        if any(base is dict for base in _type_mro(type(own))):
            for key, value in _listed(lambda: dict.items(own)):
                if type(key) is str and key == "__wrapped__":
                    return answered is _MISSING or value is answered
    elif accessor is not _MISSING:
        return None  # an instance dictionary there may be, and it cannot be read
    if static is _MISSING:
        return False
    return answered is _MISSING or static is answered


def _answers_for_wrapped(func: Any, answered: Any) -> bool:
    """True if ``func``, which answered the lookup of ``__wrapped__`` with ``answered``,
    holds no such ``__wrapped__`` of its own (:func:`_names_wrapped`): its
    ``__getattr__`` or ``__getattribute__`` answered. Asked by the walk only after its
    own lookup found something, so the lookup is made once, as in 0.16.0. Not asked of a
    plain function
    or a bound method (a method shows its function's ``__wrapped__`` by the
    interpreter's own rule), nor of a class."""
    kind = type(func)
    if kind is types.FunctionType or kind is types.MethodType:
        return False
    if any(base is type for base in _type_mro(kind)):
        return False
    return _names_wrapped(func, answered) is False


_SHOWS_ANOTHER_CLASS = (
    "a callable on the way shows another class than its own (its `__class__` is not its "
    "type) and holds no `__wrapped__` of its own, so the walk would read it as what it "
    "shows and not as what a call to it runs; register the object it calls itself"
)

_SHOWS_ANOTHER_CLASS_AND_TAKES = (
    "a callable on the way shows another class than its own (its `__class__` is not its "
    "type) and its own `__call__` takes a parameter by name, which the walk would not "
    "read behind the class it shows; give that `__call__` only `*args` and `**kwargs` "
    "and hand them on to the `__wrapped__` it holds, or register that `__wrapped__` "
    "itself"
)


def _shows_another_class(func: Any) -> Optional[str]:
    """Why a callable that shows another class than its own cannot be read, or None.

    The walk tells a function, a method, a ``functools.partial`` and a cache by
    ``isinstance`` and by ``inspect``, which ask ``__class__``, and an object can answer
    that with a property: it is then read as the face it shows (a function's code, a
    method's function, a partial's function) while a call runs its own ``__call__``.
    Two such objects are refused. One that holds no ``__wrapped__`` of its own
    (:func:`_names_wrapped`): nothing ties what it shows to what it calls. And one that
    holds one, whose own ``__call__`` is a plain function that takes a parameter by
    name: behind the class it shows, that ``__call__`` is not read.

    Not refused: an object that shows another class, holds a ``__wrapped__`` of its
    own, and has a ``__call__`` that takes only ``*args`` and ``**kwargs`` or is not a
    plain function. That is what a transparent proxy of ``wrapt`` is, in both of its
    builds, and it is read as before, through the ``__wrapped__`` it holds. ``__class__``
    is asked of the object, as ``isinstance`` asks it; where that raises, nothing is
    said here and the walk's own tests raise the same.

    Refused although it runs correctly: such an object whose ``__call__`` names the
    parameters and hands each on in order (a subclass of ``wrapt.CallableObjectProxy``
    with ``def __call__(self, sql, force=False): return self.__wrapped__(sql,
    force)``). It is refused in both builds of ``wrapt`` 1.17.2 and in the C build of
    2.5.2, and read in the Python build of 2.5.2, where :func:`_names_wrapped` tells
    nothing; 0.16.0 read it in all four.

    Still read, in 0.16.0 too, each needing code written to deceive. This asks
    ``__class__`` once and compares it with the type; every other test by which the
    walk tells a function, a method, a partial and a cache (``isinstance``,
    ``inspect``) believes ``__class__``. So a ``__class__`` property that answers the
    real type at the one lookup made here and another type at the rest is read as the
    face it shows, and so is one that answers by who asks (it reads the caller's
    frame, or raises ``AttributeError`` to this function alone). And an object that
    shows another class, holds a ``__wrapped__`` of its own, and has something other
    than a plain function as ``__call__`` (a ``staticmethod``) with a parameter of its
    own is read, where the same object without the lie is refused for that
    ``__call__``."""
    kind = type(func)
    try:
        shown = func.__class__
    except Exception:  # noqa: BLE001, the walk's own ``isinstance`` raises the same
        return None
    if shown is kind:
        return None
    named = _names_wrapped(func)
    if named is None:
        return None  # it cannot be told what the object holds: read as in 0.16.0
    if not named:
        return _SHOWS_ANOTHER_CLASS
    call = _class_attribute(kind, "__call__")
    if type(call) is types.FunctionType and _held_level(call, 1)[0]:
        return _SHOWS_ANOTHER_CLASS_AND_TAKES
    return None


def _a_weak_proxy(func: Any) -> bool:
    """True if ``func`` is a ``weakref.proxy``, by its own type: ``type()`` reads the
    object's real type, which a proxy does not answer for (it answers for
    ``__class__``, and so for ``isinstance``)."""
    kind = type(func)
    return any(kind is proxy for proxy in _PROXIES)


def _stands_for(proxy: Any, read: List[Any]) -> bool:
    """True if the ``weakref.proxy`` a callable holds is one of a callable of ``read``,
    which the caller makes every callable the walk stood on (a function, an object, and
    a method or a ``functools.partial`` itself): it is among the weak references the
    interpreter lists for that callable (``weakref.getweakrefs``, which asks the
    callable's own C structure and runs nothing). Nothing is asked of the proxy, so a
    proxy of anything else is not known for what it is."""
    if _weak_references is None:
        return False
    for seen in read:
        try:
            listed = _weak_references(seen)
        except Exception:  # noqa: BLE001, a listing that is refused tells nothing
            return False
        if type(listed) is list and any(proxy is other for other in listed):
            return True
    return False


def _compiled(kind: Any) -> bool:
    """True for a type C code defines: static, or declared immutable (a flag no class
    written in Python can have), so not a look-alike put in its place."""
    flags = _type_dict(type)["__flags__"].__get__
    return type(kind) is type and (
        not flags(kind) & _HEAP_TYPE or bool(flags(kind) & _IMMUTABLE_TYPE)
    )


def _standard_library() -> Any:
    """What the checks read ``functools`` with, if all of it is the standard library's own
    (:func:`_prepare`), else None: the ``partial`` type and the accessors of its function
    and arguments, the ``lru_cache`` wrapper type and the accessor of its dictionary, the
    two code objects of a dispatcher and where a single-dispatch method keeps its
    registry (those three None where the dispatcher is not identified)."""
    compiled = _compiled
    if type(functools) is not types.ModuleType:
        return None
    names = _module_dict(functools)
    partial, cache = _entry(names, "partial"), _PASS_THROUGH[0]
    # the wrapper type is the one ``functools`` itself names, not whatever a replaced
    # ``lru_cache`` returned when this module was imported
    its_own = cache is _entry(names, "_lru_cache_wrapper")
    if not (compiled(partial) and compiled(cache) and its_own):
        return None
    wrapper = _nested_code(names, "singledispatch", "wrapper")
    dispatch = _nested_code(names, "singledispatch", "dispatch")
    method = _method_access(names)
    if wrapper is None or dispatch is None:
        wrapper = dispatch = method = None
    return (
        partial,
        _type_dict(partial)["func"].__get__,
        _type_dict(partial)["args"].__get__,
        cache,
        _type_dict(cache)["__dict__"].__get__,
        wrapper,
        dispatch,
        method,
    )


def _entry(attributes: Any, name: str) -> Any:
    """The value under the string ``name`` in a plain ``dict`` (or in the ``mappingproxy``
    of a class), or ``_MISSING``: the items are listed in one call (:func:`_listed`), and
    no key is hashed or compared unless it is exactly a ``str``."""
    if type(attributes) is not dict and type(attributes) is not types.MappingProxyType:
        return _MISSING
    for key, value in _listed(attributes.items):
        if type(key) is str and key == name:
            return value
    return _MISSING


_TRIES = 8
_UNLISTED = "a dictionary the walk reads was changed each time it was listed"


def _listed(view: Any) -> List[Any]:
    """``list(view())``, where ``view`` is the ``items`` or ``values`` of a plain ``dict``
    or of the ``mappingproxy`` of a class: the whole listing is one call into C, so a
    thread that changes the dictionary cannot change it halfway through.

    On Python 3.9 to 3.11 that call is not always one step. Listing the items makes a
    tuple for each, a collection can start at any of them, and a finalizer or a
    weak-reference callback it runs can change the size of the very dictionary being
    listed: the call then raises ``RuntimeError`` ("dictionary changed size during
    iteration"). Nothing was read, so the listing is made again, up to eight times; a
    dictionary that changed at every one of them is not read at all, and the walk raises
    ``ValueError``, which a gate turns into a refusal. From 3.12 a collection does not
    start inside the call, and it does not raise."""
    for _ in range(_TRIES):
        try:
            return list(view())
        except RuntimeError:
            continue
    raise ValueError(_UNLISTED)


def _own(value: Any, name: str) -> Any:
    """The entry ``name`` in the own ``__dict__`` of a plain function or of a
    ``functools.lru_cache`` wrapper, or ``_MISSING``; ``_MISSING`` for any other value."""
    if type(value) is types.FunctionType:
        return _entry(_function_dict(value), name)
    if type(value) is _CACHE_WRAPPER:
        return _entry(_cache_dict(value), name)
    return _MISSING


def _cell(function: Any, name: str) -> Any:
    """What a plain function's closure holds for the free variable ``name``, or
    ``_MISSING``."""
    for index, free in enumerate(function.__code__.co_freevars):
        if free == name:
            try:
                return function.__closure__[index].cell_contents
            except ValueError:  # an empty cell holds nothing
                return _MISSING
    return _MISSING


def _instance_attributes(value: Any) -> Any:
    """The instance dictionary of ``value``, or an empty one: read through the C-level
    ``__dict__`` accessor of its class, found by listing the dictionaries of that class. A
    class that answers ``__dict__`` any other way (a property) has none this reads, and
    neither has an instance whose dictionary is not a plain ``dict``."""
    for klass in _type_mro(type(value)):
        accessor = _entry(_type_dict(klass), "__dict__")
        if accessor is not _MISSING:
            break
    else:
        return {}
    if type(accessor) is not types.GetSetDescriptorType:
        return {}
    try:
        found = accessor.__get__(value, type(value))
    except Exception:  # noqa: BLE001, no instance dictionary
        return {}
    return found if type(found) is dict else {}


def _cells(function: Any) -> List[Any]:
    held = []
    for cell in function.__closure__ or ():
        try:
            held.append(cell.cell_contents)
        except ValueError:  # an empty cell holds nothing
            continue
    return held


#: Among the names :func:`_names` finds, and the values :func:`_named_globals` returns,
#: where the code of the function has a function nested more than 32 deep, whose names
#: were not read. A plain ``object()``, which no search stands on (:func:`_held_steps`);
#: since 0.17.2 the held search refuses where it finds it, after every refusal 0.17.1
#: makes (:func:`_refuse_hidden_wrapper`). 0.17.1 stopped reading there, and what the
#: names below hold was never searched.
_UNREAD_NAMES: Any = object()


def _names(code: Any, depth: int = 0) -> List[Any]:
    """The names the code of a function refers to that are not its locals or its closure
    (``co_names``: the globals it reads, and the attributes it reads off anything), with
    those of every function, lambda and comprehension defined inside it. Read from the
    code objects alone; nothing is run. A function nested more than 32 deep is not read
    further, and :data:`_UNREAD_NAMES` stands among the names in its place."""
    found: List[Any] = [name for name in code.co_names if type(name) is str]
    for constant in code.co_consts:
        if type(constant) is types.CodeType:
            if depth >= _DEPTH:
                found.append(_UNREAD_NAMES)  # still going: what it names is not known
            else:
                found.extend(_names(constant, depth + 1))
    return found


def _named_globals(function: Any) -> List[Any]:
    """The values of the module globals the code of a plain function names.

    A wrapper written beside the function it wraps can call a second wrapper of that
    function by its global name (``guarded = with_timeout(fetch)`` at module level, and a
    ``functools.wraps(fetch)`` wrapper that returns ``guarded(...)``): the second wrapper
    is in no closure cell, and is held all the same. The namespace is the function's own
    ``__globals__``, read through the C-level accessor and only when it is exactly a
    ``dict``. A name the code uses only as an attribute (``self.guarded``) and that is
    also a global is included: the code object does not tell the two apart. Builtins are
    not read. What is returned is then judged like anything else held
    (:func:`_hidden_levels`): only a value that reaches, by identity, a callable the walk
    read, or, since 0.17.2, that names what it wraps itself (:func:`_names_a_wrapped`),
    is a hidden wrapper. So a plain helper, a logger or a formatter the wrapper calls is
    not; a ``functools.wraps`` function its code names is, whatever it wraps, and is
    refused for a parameter of its own although the wrapper may only name it.

    Each name is looked up in the namespace, which is what the function's own code does
    with it each time it runs (a global is read by this lookup): a handful of reads,
    whatever the size of the module. This is the one dictionary here that is read by
    lookup and not by listing. Every name is exactly a ``str``, and so is every key of an
    ordinary module namespace, and the lookup then runs no code but the dictionary's own.
    A key that is not exactly a ``str`` is compared, by its own ``__eq__``, only if it
    hashes as one of the names looked up, as it is whenever the function reads that
    global. The names a code object refers to cannot change, so they are found once for
    each code object and kept (:func:`_keep`). Where some of them could not be read (a
    function nested more than 32 deep), :data:`_UNREAD_NAMES` is returned among the
    values, last."""
    namespace = _function_globals(function)
    if type(namespace) is not dict:
        return []
    code = _function_code(function)
    names = _kept(code)
    if names is _MISSING:
        names = tuple(dict.fromkeys(_names(code)))  # each once, in the order of the code
        _keep(code, names)
    held = []
    deeper = False
    for name in names:
        if name is _UNREAD_NAMES:
            deeper = True
            continue
        try:
            value = namespace.get(name, _MISSING)
        except Exception:  # noqa: BLE001, a key of the namespace that raises when compared
            raise ValueError("the module globals a wrapper names cannot be read") from None
        if value is not _MISSING:
            held.append(value)
    if deeper:
        held.append(_UNREAD_NAMES)
    return held


def _held(func: Any, wrapped: Any) -> List[Any]:
    """What the walked ``func`` holds: the closure cells of a plain function and the
    module globals its code names (:func:`_named_globals`); the instance attributes of any
    other callable, with the closure cells and the named module globals of the plain
    function its class has as ``__call__``. An instance attribute that is, by identity, also an attribute of the
    plain function ``func`` names as ``__wrapped__`` is left out:
    ``functools.update_wrapper`` copied it over, and a function's own attributes are not
    read."""
    if type(func) is types.FunctionType:
        return _cells(func) + _named_globals(func)
    copied = _function_dict(wrapped) if type(wrapped) is types.FunctionType else {}
    copied = _listed(copied.values) if type(copied) is dict else []
    # told by ``id()``: an ``int``, so nothing copied is hashed or compared, and every
    # value stays referred to from ``copied`` while its ``id()`` is looked for
    same = {id(other) for other in copied}
    held = [value for value in _listed(_instance_attributes(func).values) if id(value) not in same]
    # the ``__call__`` of its class is what runs: a class written inside a decorator closes
    # over what the decorator built, and one written at module level names it as a global
    call = _class_attribute(type(func), "__call__")
    if type(call) is types.FunctionType:
        held += _cells(call) + _named_globals(call)
    return held


def _class_attribute(kind: Any, name: str) -> Any:
    """What the class ``kind`` or a base of it has under ``name`` in its own dictionary,
    the first in the order Python looks them up, or ``_MISSING``: read from the
    dictionaries, so no descriptor is called."""
    for klass in _type_mro(kind):
        found = _entry(_type_dict(klass), name)
        if found is not _MISSING:
            return found
    return _MISSING


def _read_level(parameters: Any) -> Tuple[Tuple[str, ...], bool]:
    """The level of a callable the walk read (:func:`own_parameters`): its parameters as
    the rule below reads them, which is the names it takes, and whether it also takes
    ``*args`` or ``**kwargs`` and so can pass a call on."""
    variadic = (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    named = [name for name, parameter in parameters.items() if parameter.kind not in variadic]
    return tuple(named), len(named) < len(parameters)


def _held_level(function: Any, bound: int) -> Tuple[Tuple[str, ...], bool]:
    """The level of a held plain function, after the ``bound`` leading arguments it
    receives as a method: read from the code object Python binds a call with, never from a
    signature it shows."""
    code = function.__code__
    names, positional = code.co_varnames, code.co_argcount
    named = names[bound:positional]
    named += names[positional : positional + code.co_kwonlyargcount]
    return tuple(named), bool(code.co_flags & _VARIADIC)


_HELD_IN_BOUND_PLACE = (
    "`{name}` is the leading parameter of a wrapper a decorator holds, which passes the "
    "call on, in the place of an argument bound on the way (the object of a method, a "
    "positional argument of a `functools.partial`): "
    "where that argument is handed on by keyword the wrapper takes the judged `{name}` "
    "itself, and the function can then run with a value no policy judged; drop `{name}` "
    "from the held wrapper, so that it passes the argument on with the rest"
)


_HELD_DEFAULT_IN_BOUND_PLACE = (
    "`{name}` is the leading parameter of a wrapper a decorator holds, in the place of "
    "an argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`), and has a default: where that argument is not handed on to "
    "it by position the wrapper runs with that default, a value the tool does not "
    "declare and no policy judged; drop `{name}` from the held wrapper, so that it passes "
    "the argument on with the rest"
)


def _held_in_bound_places(function: Any, bound: int) -> Tuple[Tuple[str, bool, bool], ...]:
    """The leading parameters of a held plain function that the ``bound`` arguments are
    taken to fill (:func:`_held_level` leaves them out), each as its name, whether it
    has a default, and whether the function passes the call on (``*args`` or
    ``**kwargs``)."""
    code = function.__code__
    forwards = bool(code.co_flags & _VARIADIC)
    defaults = function.__defaults__
    first_defaulted = code.co_argcount - (len(defaults) if type(defaults) is tuple else 0)
    return tuple(
        (code.co_varnames[index], index >= first_defaulted, forwards)
        for index in range(min(bound, code.co_argcount))
    )


def _argument_of_its_own(
    levels: List[Any], declared: Any, skip: Any, judged: Optional[Any] = None
) -> Optional[str]:
    """Why some callable a call reaches would run with a value no policy judged, or None.

    The one rule for a parameter a wrapper has of its own, for a wrapper the walk reads and
    for one a callable holds alike. ``levels`` are the callables' parameters
    (:func:`_read_level`), ``declared`` the names the tool declares, ``skip`` the names the
    framework injects. A name some level takes that the tool does not declare would be
    filled from that level's default. A name a forwarding level takes (one with ``*args``
    or ``**kwargs``) that another level takes too is kept by the wrapper, and the function
    runs with its own default. With ``judged`` (indexes into ``levels``), only a finding
    that involves one of those levels counts."""
    found = _argument_found(levels, declared, skip, judged)
    return None if found is None else found[1]


def _argument_found(
    levels: List[Any], declared: Any, skip: Any, judged: Optional[Any] = None
) -> Optional[Tuple[str, str]]:
    """:func:`_argument_of_its_own`, with the name of the parameter found beside the
    reason (:func:`judge_tool` refuses with it)."""
    for index, (named, _) in enumerate(levels):
        if judged is not None and index not in judged:
            continue
        for name in named:
            if name in skip or name in declared:
                continue
            return name, (
                f"`{name}` is a parameter of a function the call reaches that the tool does "
                "not declare, so it would run with a value no policy judged"
            )
    # a forwarding wrapper (``*args``/``**kwargs``) that also names a parameter takes that
    # argument itself; a function further in that names it too then runs with its own
    # default, not the value the policy judged
    for index, (named, forwards) in enumerate(levels):
        if not forwards:
            continue
        for name in sorted(set(named) - set(skip)):
            for other, (names, _) in enumerate(levels):
                if other == index or name not in names:
                    continue
                if judged is None or index in judged or other in judged:
                    return name, (
                        f"`{name}` is taken by a wrapper and by the function it wraps, which "
                        "can then run with a value no policy judged"
                    )
    return None


def _walk(tool: Any, declared: Any) -> Any:
    """What one walk of ``tool`` has found (``found``, the parameters of each callable it
    read, which the walk returns), read (``read``) and found held (``held``), for the
    judgement made at its end, what is known of its bound arguments (``taken``, and
    ``given`` for :func:`_refuse_kept_by_name`; :func:`_rebound`), what the tool
    declares (``declared``, :func:`_declared`), whether the two checks are on
    (``checked``, :func:`_prepare`: where it is False the walk collects nothing held),
    and the refusals 0.17.1 adds, made last of all (``late``: :func:`_rebound`,
    :func:`_held_renamed`); after them, those 0.17.2 adds (``named``, with the levels of
    the held wrappers only they find, ``named_levels``: :func:`_refuse_hidden_wrapper`).
    A plain namespace, not a class of this module: importing the module defines no
    class but the exceptions it adds."""
    declared = _MISSING if declared is None else declared
    return types.SimpleNamespace(
        tool=tool,
        declared=declared,
        found=[],
        read=[],
        held=[],
        taken=[],
        given=[],
        stood=[],
        proxied=None,
        late=[],
        named=[],
        named_levels=[],
        checked=_prepare(),
    )


def _declared(walk: Any) -> Any:
    """The parameters the tool of this walk declares (``inspect.signature``), or None
    where they cannot be read. Handed in by a caller that has read them; otherwise read
    here, once for the walk, and only when a check asks."""
    if walk.declared is _MISSING:
        try:
            walk.declared = inspect.signature(walk.tool).parameters
        except Exception:  # noqa: BLE001, what the tool declares cannot be read
            walk.declared = None
    return walk.declared


def _refuse_kept_by_name(walk: Any, levels: List[Any]) -> None:
    """Raise :class:`BoundArgumentKept` for a parameter :func:`_rebound` took as given by
    name (the tool declares it, so a call hands it its judged value as a keyword) where
    a wrapper keeps that keyword: a callable the walk read, or a wrapper one of them
    holds, that passes the call on (``*args`` or ``**kwargs``) and takes the name
    itself. The function's own parameter of that name is one the walk bound an argument
    to, so the rule that refuses a kept name (:func:`_argument_of_its_own`) does not see
    that two levels take it. ``levels`` are those of the whole walk, read and held,
    which is why this is asked at its end."""
    for taken, last in walk.given:
        kept = any(forwards and last.name in named for named, forwards in levels)
        if kept and last.default is not last.empty:
            raise BoundArgumentKept(_unhanded(taken, last.name))


#: How many callables one search of what a held value reaches stands on before the way
#: is refused as it stands (:func:`_hidden_levels`), and how many values that the
#: wrappers found hold one walk searches after those the callables of the walk hold
#: (:func:`_refuse_hidden_wrapper`). Only callables the search stands on are counted: a
#: plain value a wrapper holds, however many there are, is none. A bound on ONE
#: search, from one held value, far above what a decorator holds. It is no bound on
#: the walk: a walk makes one search for each value its callables hold, so its work is
#: linear in the number of held values and has no ceiling of its own (a class-based
#: decorator with many callable attributes that each lead to one large shared graph
#: pays for that graph once for each attribute).
_HELD_NODES = 16384

#: Types whose values no search of a held value stands on, asked first because most of
#: what a wrapper holds is one of them: none passes a call on to a function it wraps.
#: By the ``id()`` of the type, so that a type is told without being hashed or compared
#: (a metaclass can answer both); each is a built-in type, which lives as long as the
#: interpreter does.
_NEVER_FOLLOWED = frozenset(
    id(kind)
    for kind in (
        str,
        int,
        float,
        bool,
        type(None),
        bytes,
        list,
        tuple,
        dict,
        set,
        frozenset,
        type,
        types.ModuleType,
        types.BuiltinFunctionType,
    )
)


def _held_positions(function: Any, bound: int) -> Tuple[str, ...]:
    """The parameters of a held plain function that an argument passed by position can
    fill, in order, after the ``bound`` leading ones: read from the code object."""
    code = function.__code__
    return tuple(code.co_varnames[bound : code.co_argcount])


def _python_call(kind: Any) -> Any:
    """The plain function the class ``kind`` or a base of it has as ``__call__``, read
    from the dictionaries of the classes (:func:`_class_attribute`), or None: an
    instance of such a class is a callable object whose ``__call__`` can be read."""
    if id(kind) in _NEVER_FOLLOWED:
        return None
    call = _class_attribute(kind, "__call__")
    return call if type(call) is types.FunctionType else None


def _held_steps(value: Any, bound: int, direct: int, calls: Dict[int, Any]) -> Any:
    """Where a search of what a held value reaches goes from ``value``
    (:func:`_hidden_levels`), or None for a value it does not stand on. A tuple of:

    - the steps: each a value ``value`` may pass a call on to, with the arguments bound
      and the leading places filled for certain when the call gets there;
    - what is judged if ``value`` turns out to reach a callable the walk read: the plain
      function whose parameters are a level, the arguments it receives bound and the
      places of it filled for certain; or None;
    - a plain function that is on the way whenever ``value`` is (what a cache named
      again calls), or ``_MISSING``;
    - whether a way through ``value`` cannot be judged by parameters;
    - whether some of what ``value`` holds was not read (:data:`_UNREAD_NAMES`, which is
      left out of the steps).

    ``value`` is read by its exact type and through what that type defines in C:

    - a plain function passes on to what its own ``__dict__`` names as ``__wrapped__``,
      and its parameters are a level;
    - a ``functools.lru_cache`` wrapper passes on to what it names and to what it calls
      (:func:`_cache_calls`). Where it calls a plain function other than the one it
      names, that function is on the way; where it calls anything else that is not what
      it names, or what it calls cannot be told, the way cannot be judged;
    - a bound method and a ``classmethod`` pass on to their function, with one more
      argument bound; a ``staticmethod`` to its function;
    - a ``functools.partial`` passes on to its function, with its positional arguments
      bound, and, where its own ``__dict__`` names a ``__wrapped__``
      (``functools.update_wrapper`` over a partial), to what that ``__dict__`` holds,
      and then its function, where that is a plain function, is on the way whenever
      the partial is (since 0.17.1: it is what runs);
    - an object of any other type whose class has a plain function as ``__call__`` (a
      class-based decorator, a callable object) passes on to what it holds
      (:func:`_held`): its instance attributes, and the closure cells and named module
      globals of that ``__call__``. Where its instance dictionary names a
      ``__wrapped__``, the parameters of the ``__call__``, after the object, are a
      level. An object that names nothing there is passed through and its own
      ``__call__`` is not judged: it is not known to be a wrapper of anything.

    A cache that names nothing (its ``__wrapped__`` is None, or was deleted) passes on
    to what it calls alone. A subclass of one of the first five is an object of another
    type and is read as the last, where its class has a ``__call__`` written in Python;
    a subclass of ``functools.partial`` that has none is not stood on. Nothing else is
    stood on either: a value with no ``__call__`` written in Python (a built-in, a
    wrapper a C extension builds), an object that is not callable, and an object that
    keeps what it wraps where no instance dictionary shows it (a slot, a C structure).
    ``calls`` keeps, for one walk, the ``__call__`` found for each class asked."""
    kind = type(value)
    steps: List[Tuple[Any, int, int]] = []
    judged: Any = None
    forced: Any = _MISSING
    odd = False
    unread = False
    if _wrapped_loops(value):
        # a chain of ``__wrapped__`` that comes back on itself, through any kind of
        # object (``inspect.unwrap`` refuses one too): what it stands for is not known
        raise HiddenWrapper(_HIDDEN_WRAPPER)
    if kind is types.FunctionType:
        inner = _own(value, "__wrapped__")
        if inner is not _MISSING:
            steps.append((inner, bound, 0))
        judged = (value, bound, direct)
    elif kind is _CACHE_WRAPPER:
        inner = _own(value, "__wrapped__")
        named = inner is not _MISSING and inner is not None
        called = _cache_calls(value, inner if named else None)
        if called is _MISSING:
            odd = True
        elif called is not None and (not named or called is not inner):
            if type(called) is types.FunctionType:
                forced = called
            else:
                odd = True
            steps.append((called, bound, direct))
        if named:
            steps.append((inner, bound, direct if forced is _MISSING else 0))
    elif kind is types.MethodType:
        steps.append((_method_function(value), bound + 1, direct + 1))
    elif kind is classmethod:
        steps.append((_class_function(value), bound + 1, direct + 1))
    elif kind is staticmethod:
        steps.append((_static_function(value), bound, direct))
    elif kind is _PARTIAL:
        args = _partial_args(value)
        own = len(args) if type(args) is tuple else 0
        function = _partial_function(value)
        steps.append((function, bound + own, direct + own))
        wrapped = _entry(_instance_attributes(value), "__wrapped__")
        if wrapped is not _MISSING and wrapped is not None:
            steps.extend((held, bound, 0) for held in _held(value, wrapped))
            if type(function) is types.FunctionType:
                # ``functools.wraps(f)(functools.partial(helper, f))``: the helper runs
                # whenever the partial does, as what a cache named again calls does
                forced = function
    else:
        # asked once of each class in a walk; the class is kept beside the answer, so
        # that its ``id()`` is not another's while the walk lasts
        known = calls.get(id(kind))
        if known is None:
            known = calls[id(kind)] = (kind, _python_call(kind))
        call = known[1]
        if call is None:
            return None
        wrapped = _entry(_instance_attributes(value), "__wrapped__")
        names = wrapped is not _MISSING and wrapped is not None
        steps.extend((held, bound, 0) for held in _held(value, wrapped if names else None))
        if names:
            judged = (call, bound + 1, direct + 1)
    if any(step[0] is _UNREAD_NAMES for step in steps):
        unread = True
        steps = [step for step in steps if step[0] is not _UNREAD_NAMES]
    return steps, judged, forced, odd, unread


def _wrapped_loops(function: Any) -> bool:
    """True if what ``function`` names as ``__wrapped__``, and what that names in turn,
    one after the other, comes back, by identity, to a value already on the chain,
    whatever kind of object it is. Each link is read where the object keeps it, as the
    held rule reads it: the own ``__dict__`` of a plain function or of a
    ``functools.lru_cache`` wrapper, and the instance dictionary of a
    ``functools.partial`` or of any other object (:func:`_instance_attributes`); a
    ``weakref.proxy`` is not asked. A chain that is only long is bounded where it is
    followed (:func:`_hidden_levels`). Nothing is called."""
    seen: List[Any] = []
    value = function
    for _ in range(_DEPTH + 1):
        if any(value is other for other in seen):
            return True
        seen.append(value)
        value = _wrapped_link(value)
        if value is _MISSING or value is None:
            return False
    return False


def _wrapped_link(value: Any) -> Any:
    """What ``value`` names as ``__wrapped__`` where it keeps the name, read without a
    lookup (:func:`_wrapped_loops`), or ``_MISSING``."""
    kind = type(value)
    if kind is types.FunctionType or kind is _CACHE_WRAPPER:
        return _own(value, "__wrapped__")
    if id(kind) in _NEVER_FOLLOWED or any(kind is proxy for proxy in _PROXIES):
        return _MISSING
    return _entry(_instance_attributes(value), "__wrapped__")


def _names_a_wrapped(value: Any, stood: List[Any]) -> bool:
    """True if a held ``value`` the search stands on names what it wraps, where it keeps
    the name (:func:`_wrapped_link`: a ``__wrapped__`` that is not None, in the own
    ``__dict__`` of a plain function or of a ``functools.lru_cache`` wrapper, or in the
    instance dictionary of anything else), and is not, by identity, one of ``stood``:
    a callable the walk itself stands on or steps through, which is judged where the walk
    reads it.

    Since 0.17.2 such a value is a wrapper on the way, whatever its ``__wrapped__``
    reaches (:func:`_hidden_levels`). 0.17.1 judged it only where what it passes the call
    on to reached a callable the walk read: a held ``functools.wraps(Other().fetch)``
    wrapper with a ``dry_run=False`` of its own, called by the decorator in place of the
    function, ran ``dry_run=False`` with nothing judged, because the method it names is
    nothing the walk read. Nothing is called."""
    link = _wrapped_link(value)
    if link is _MISSING or link is None:
        return False
    return not any(value is seen for seen in stood)


def _hidden_levels(
    value: Any,
    read: List[Any],
    bound: int,
    held: Optional[List[Tuple[Any, int]]] = None,
    stood: Optional[List[Any]] = None,
    calls: Optional[Dict[int, Any]] = None,
    named: Any = None,
) -> List[Tuple[Any, int, int, Any]]:
    """The wrappers the walk did not read between a held ``value`` and a callable it did
    read, or none when ``value`` reaches no such callable: each as the plain function
    whose parameters are a level, the arguments it receives bound when the call gets
    there, and how many of its leading places are filled for certain.

    ``value`` is followed, step by step (:func:`_held_steps`), through everything it may
    pass a call on to, until nothing new is found. A callable is stood on once for each
    count of bound arguments and of places filled for certain it is reached with: the
    same wrapper reached two ways (through a ``functools.partial`` of it, and through a
    method of it) is judged for each. A callable REACHES when it is, by identity, one of
    ``read``, when one of its steps reaches, or when a cache that reaches calls it. Each
    plain function that reaches is a wrapper the walk never read, and so is the
    ``__call__`` of an object that reaches and names a ``__wrapped__``: they are
    returned, in the order they were found, the nearest first, for the judgement the
    caller makes (:func:`_refuse_hidden_wrapper`).

    ``named``, since 0.17.2, takes what is found by the rule 0.17.2 adds: a namespace
    with the lists ``found``, ``held`` and ``refused``. Under that rule a callable also
    reaches when it names what it wraps itself and is not one of ``stood``
    (:func:`_names_a_wrapped`), whatever its ``__wrapped__`` reaches. What reaches only
    by that rule goes to ``named``: its wrappers to ``found``, what they hold to
    ``held``, and what would refuse it, which would be raised under the rule of 0.17.1,
    to ``refused`` as the exception, in place of being raised; so does a value that holds
    names that were not read (:data:`_UNREAD_NAMES`). The caller refuses all of it after
    every refusal 0.17.1 makes. What a value that reaches only by naming a
    ``__wrapped__`` passes the call on to is not judged for that: the function it names
    need never run.

    ``bound`` is the number of leading arguments the callable that holds ``value``
    receives bound (its receiver, when the walk reached it as a method). Each bound
    method, ``classmethod`` and bound positional argument of a ``functools.partial`` on
    the way adds to it, and an object adds itself for its ``__call__``. Whether the
    holder hands its bound arguments on to the held wrapper, by position or by keyword,
    or keeps them, cannot be read: the caller judges what follows from each. What each
    plain function found holds itself (its closure cells and the module globals its code
    names) is added to ``held``, with the arguments it receives bound: the caller
    searches those in turn.

    One value is followed without being read: a ``weakref.proxy`` of a callable reaches
    when it is one of a callable the walk stood on, any of ``stood``
    (:func:`_stands_for`).

    Raises :class:`HiddenWrapper` when the way cannot be judged by parameters: a step is
    still to be taken 32 links from ``value``, or the search stands on 16,384
    callables; a callable that reaches is a single-dispatch function or method,
    whatever is registered on it, or a cache that calls something other than a plain
    function or the function it names, or whose function cannot be told; or ``value``
    leads to a ``weakref.proxy`` of a callable that is not known to stand for one the
    walk stood on, whether or not anything reaches."""
    # most of what a callable holds leads nowhere, and is told at once: a value of a type
    # that is never followed; the callable it wraps, which the walk read; a plain
    # function that names nothing as ``__wrapped__``
    kind = type(value)
    if id(kind) in _NEVER_FOLLOWED:
        return []
    for seen in read:
        if value is seen:
            return []
    if kind is types.FunctionType and _own(value, "__wrapped__") is _MISSING:
        return []
    if calls is None:
        calls = {}
    stood_on = read if stood is None else stood
    # each callable stood on, for one count of bound arguments and of certain places:
    # the value, what is known of it (:func:`_held_steps`), the callables it steps to
    # (by their place here), whether it reaches, whether it is a proxy that is not read,
    # the callable it was first reached from, and whether it reaches by the rule 0.17.2
    # adds. ``places`` finds one again by the ``id()`` of the value and the two counts:
    # an ``int`` key, so nothing of the value is hashed or compared, and every value
    # stays referred to from ``pending``
    nodes: List[List[Any]] = []
    places: Dict[Tuple[int, int, int], int] = {}
    pending: List[Tuple[Any, int, int, int, int]] = [(value, bound, 0, 0, -1)]
    at = 0
    while at < len(pending):
        value, bound, direct, depth, parent = pending[at]
        at += 1
        if depth >= _DEPTH:
            raise HiddenWrapper(_HIDDEN_WRAPPER)  # still going: what it reaches is not known
        above = parent
        while above >= 0 and nodes[above][0] is not value:
            above = nodes[above][5]
        if above >= 0:
            continue  # a cycle: this way leads back to a callable it came through
        key = (id(value), bound, direct)
        place = places.get(key, -1)
        if place < 0:
            reaches = False
            for seen in read:
                if value is seen:
                    reaches = True
                    break
            known: Any = None
            unread = False
            by_name = False
            if reaches:
                pass
            elif any(type(value) is proxy for proxy in _PROXIES):
                if type(value) is not _PROXIES[-1]:
                    continue  # a proxy of what is not callable passes no call on
                reaches = _stands_for(value, stood_on)
                unread = not reaches
            else:
                known = _held_steps(value, bound, direct, calls)
                if known is None:
                    continue
                # since 0.17.2, a value that names what it wraps is on the way whatever
                # its ``__wrapped__`` reaches (:func:`_names_a_wrapped`)
                # a single-dispatch function always names its base so, which is no sign
                # that it stands in for the function: it stays on the rule of 0.17.1
                by_name = (
                    named is not None
                    and _names_a_wrapped(value, stood_on)
                    and not (type(value) is types.FunctionType and _chosen_at_call_time(value))
                )
                if known[4] and named is not None:
                    # it holds names that were not read: what they hold is not known
                    named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
            if len(nodes) >= _HELD_NODES:
                raise HiddenWrapper(_HIDDEN_WRAPPER)
            place = places[key] = len(nodes)
            nodes.append([value, known, [], reaches, unread, parent, reaches or by_name])
            if known is not None:
                for step in known[0]:
                    if id(type(step[0])) not in _NEVER_FOLLOWED:
                        pending.append((*step, depth + 1, place))
        if parent >= 0:
            nodes[parent][2].append(place)
    for node in nodes:
        if node[4]:
            raise HiddenWrapper(_HELD_WEAK_PROXY)
    _spread(nodes, 3)  # nothing reaches unless something read does
    _spread(nodes, 6)  # by the rule 0.17.2 adds, or something names what it wraps
    found: List[Tuple[Any, int, int, Any]] = []
    for node in nodes:
        if not node[6] or node[1] is None:
            continue
        # what reaches only by the rule 0.17.2 adds is refused after every refusal
        # 0.17.1 makes, so that a tool it refused keeps the reason it had
        old = node[3]
        _, judged, _, odd, _ = node[1]
        if odd:
            if old:
                raise HiddenWrapper(_HIDDEN_WRAPPER)
            named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
            continue
        if judged is None:
            continue
        function, its_bound, its_direct = judged
        level = (function, its_bound, its_direct, _named_by_partial(nodes, node))
        (found if old else named.found).append(level)
        if function is node[0]:
            if _chosen_at_call_time(function):
                if old:
                    raise HiddenWrapper(_HIDDEN_WRAPPER)
                named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
                continue
            # what a wrapper found holds is held too: a second wrapper inside it
            if old:
                if held is not None:
                    inside = _cells(function) + _named_globals(function)
                    held.extend((each, its_bound) for each in inside)
                continue
            try:
                inside = _cells(function) + _named_globals(function)
            except ValueError as refused:  # a namespace that cannot be read
                named.refused.append(refused)
                continue
            named.held.extend((each, its_bound) for each in inside)
    return found


def _spread(nodes: List[List[Any]], at: int) -> None:
    """Mark, at the place ``at`` of each node of :func:`_hidden_levels`, every node that
    reaches: one that passes the call on to a node that reaches, and what a cache that
    reaches calls, until nothing changes."""
    changed = any(node[at] for node in nodes)
    while changed:
        changed = False
        for node in nodes:
            if not node[at] and any(nodes[index][at] for index in node[2]):
                node[at] = changed = True
            if node[at] and node[1] is not None and node[1][2] is not _MISSING:
                for other in nodes:  # what a cache that reaches calls is on the way
                    if other[0] is node[1][2] and not other[at]:
                        other[at] = changed = True


def _named_by_partial(nodes: List[List[Any]], node: List[Any]) -> Any:
    """What a ``functools.partial`` names as ``__wrapped__`` in its own ``__dict__``
    (``functools.wraps(f)(functools.partial(helper, f))``), with how many positional
    arguments it binds itself, where the plain function of ``node`` was reached as that
    partial's function; None otherwise. The helper takes its leading places for the
    partial's own arguments, and the places after them for what the partial is called
    with, which is where the function the partial is named for has its own
    (:func:`_held_renamed`)."""
    parent = node[5]
    if parent < 0:
        return None
    value = nodes[parent][0]
    if type(value) is not _PARTIAL or _partial_function(value) is not node[0]:
        return None
    named = _entry(_instance_attributes(value), "__wrapped__")
    if named is _MISSING or named is None:
        return None
    args = _partial_args(value)
    return named, len(args) if type(args) is tuple else 0


def _bound_taken(function: Any, bound: int, direct: int, declared: Any) -> int:
    """How many leading places of a held plain function the arguments bound on the way
    are taken to fill: the ``direct`` places a ``functools.partial`` or a method directly
    over it fills for certain, and after them, up to ``bound``, each place whose name
    the tool does NOT declare (``self``, ``cls``, a tenant a partial binds).

    Whether the holder hands its bound arguments on cannot be read: ``def first(self,
    *args, **kwargs): return second(*args, **kwargs)`` keeps its receiver, and one that
    returns ``second(self, *args, **kwargs)`` hands it on. The name of the place is the
    evidence there is. A place named as the tool names one of its own parameters is
    that parameter's and not the bound argument's: a held ``def second(sql, force)``
    under a method takes the tool's two parameters and no receiver, in the tool's
    order, and a held ``def second(force, sql)`` takes them swapped. The first form of
    the order rule took the first place for the receiver's whatever its name, so the
    first of these was refused for a place it does not take and the second read
    (0.16.0, which had no order rule, read both). A place named otherwise is the bound
    argument's, as before.

    Read although it runs otherwise, in 0.16.0 too, because the holder is not read and
    may disagree with the names. A holder that hands its bound argument ON to a held
    wrapper whose leading place is named as the tool names a parameter (``return
    second(self, *args, **kwargs)`` over ``def second(sql, force=False)``; the same
    under a ``functools.partial`` that binds the leading argument; a receiver's place
    named like a parameter of the tool; a tool that declares a parameter called
    ``self``; a holder that names its receiver like a parameter of the tool): a call
    that passes every declared parameter fails with ``TypeError``, and one that leaves
    a defaulted parameter out runs with the bound argument in the first parameter's
    place and the arguments shifted. And a held wrapper with a REQUIRED parameter of
    its own in the leading place, where the holder keeps the receiver (``def
    second(mode, sql="x", force=False)``): the place is taken for the receiver's, the
    parameter is in no level, and a call by position runs with the arguments shifted
    one place. Since 0.17.1 that one is refused where the function the held wrapper
    names as ``__wrapped__`` has another name for the place (:func:`_held_renamed`),
    and read where it has the same name."""
    code = function.__code__
    limit = min(bound, code.co_argcount)
    taken = min(direct, limit)
    while taken < limit and code.co_varnames[taken] not in declared:
        taken += 1
    return taken


_HELD_WEAK_PROXY = (
    "a wrapper holds a `weakref.proxy` of a callable, which is not read: a proxy shows the "
    "attributes of the object it stands for and is not that object, and this one is not "
    "known to stand for a callable the walk read, so what a call to it runs cannot be "
    "told; hold the callable itself, not a proxy of it"
)

_HELD_IN_ANOTHER_PLACE = (
    "`{name}` is taken by a wrapper a decorator holds in the place where the tool declares "
    "`{declared}`: a call that hands its arguments on by position gives that wrapper the "
    "value judged for `{declared}` as `{name}`, and whether the wrapper puts them back "
    "cannot be read; give the held wrapper the tool's parameters in the tool's order, or "
    "make them keyword-only"
)


def _refuse_hidden_wrapper(walk: Any, skip: Any) -> List[Any]:
    """Raise :class:`HiddenWrapper` if a callable on the walk holds a wrapper the walk did
    not read, with a parameter of its own; otherwise return the levels of the wrappers
    held (:func:`_hidden_levels`). ``walk.found`` are the parameters of the callables the
    walk read; what the tool declares is asked of the walk (:func:`_declared`) once
    something held is to be judged, and where it cannot be read then, the tool is
    refused as it stands.

    A decorator can apply another wrapper inside itself and call the result, while
    ``functools.wraps`` sets ``__wrapped__`` to the undecorated function: the walk then
    never reads the wrapper in between, which can keep an argument for itself or fill a
    default of its own. This finds the shapes of that it can read, and runs nothing to
    do it.

    A callable on the walk that names a ``__wrapped__`` holds what is in its closure cells
    and the module globals its code names (a plain function, :func:`_named_globals`) or
    its instance attributes (any other callable). A held value is a hidden wrapper when
    all of these hold:

    - it is a callable the search stands on (:func:`_held_steps`): a plain function, a
      ``functools.lru_cache`` wrapper, a bound method, a ``functools.partial``, a
      ``staticmethod`` or a ``classmethod``, each by its exact type, or an object of
      another type whose class has a plain function as ``__call__``;
    - what it passes a call on to, followed through such callables, reaches by identity
      a callable the walk read: any function or callable object this walk took the
      parameters of, a ``functools.partial`` that carries a ``__wrapped__``, and the
      function of a method or of a ``functools.partial`` it took them through (a held
      method or partial of that function is followed to it, and reaches there). The
      way may pass a class-based decorator, a callable object, a ``functools.partial``
      that carries a ``__wrapped__``, a cache named again for another function or one
      that names nothing (through the function it calls), and a ``weakref.proxy`` of a
      callable the walk stood on, a method or a partial itself among them. Or, since
      0.17.2, it reaches, through such callables, one that names what it wraps itself
      (:func:`_names_a_wrapped`: a ``__wrapped__`` that is not None, kept in the object's
      own dictionary), whatever that ``__wrapped__`` reaches: a ``functools.wraps``
      wrapper is taken for a wrapper on the way. 0.17.1 judged it only where its
      ``__wrapped__`` led to a callable the walk read, so a decorator that called a held
      ``functools.wraps(Other().fetch)`` wrapper with a ``dry_run=False`` of its own in
      place of the function ran ``dry_run=False`` with nothing judged. A callable the
      walk itself stands on or steps through (the function a wrapper decorates, in its
      closure; what a cache keeps in its own dictionary) is judged where the walk reads
      it, and is passed over here, so ordinary stacked decorators are read as before;
    - a plain function on the way, or the ``__call__`` of an object on the way that
      names a ``__wrapped__``, has a parameter of its own, by the same rule and the same
      code that judge a wrapper the walk reads (:func:`_argument_of_its_own`: a name the
      tool does not declare, or a name a forwarding wrapper keeps that another level
      takes too). A wrapper that only passes ``(*args, **kwargs)`` on has none, and
      neither has one that copies the tool's own parameters in the tool's order. The
      leading places of the held wrapper that the arguments bound on the way are taken
      to fill (:func:`_bound_taken`: the holder's receiver, when the walk reached it as
      a method) are not parameters of its own either.

    What a plain function found on such a way holds itself (its closure cells and the
    module globals its code names) is searched in its turn, and so on: a second wrapper
    held by a held wrapper is found like the first. A wrapper reached two ways, with
    another count of bound arguments each, is judged for each.

    Refused as they stand, whatever their parameters: a way with a step still to take
    32 links from the held value, or 32 held wrappers deep, and a search that stands on
    16,384 callables (plain values a wrapper holds are not counted); since 0.17.1, a
    held value whose chain of ``__wrapped__`` comes back on itself, each link kept in
    the object's own dictionary (:func:`_wrapped_loops`); a way through a
    single-dispatch function or method, whatever is registered on it; a way through a
    cache that calls something other than a plain
    function or the function it names, or whose function cannot be told; and a held
    ``weakref.proxy`` of a callable that is not known to stand for a callable the walk
    stood on (:func:`_stands_for`), whether or not anything behind it reaches the
    function: a proxy is not read. Since 0.17.2, the same bounds hold for what is found
    by the name of a ``__wrapped__`` alone, and a wrapper whose code names globals inside
    a function nested more than 32 deep is refused too: those names are not read
    (:data:`_UNREAD_NAMES`), and 0.17.1 accepted what they might hold.

    Since 0.17.2, what only a value that names a ``__wrapped__`` whatever it reaches is
    refused for is refused at the end of the walk, after every refusal 0.17.1 makes,
    those 0.17.1 makes at the end of the walk among them: a tool 0.17.1 refused is
    refused with the class and the reason it had. Refused although it runs correctly,
    new with 0.17.2: a decorator whose wrapper names, as a module global or in its
    closure, a ``functools.wraps`` function with a parameter of its own the tool does
    not declare, that the wrapper only calls with values of its own (a logging or
    auditing helper that is itself decorated); one that calls such a helper in place of
    the function and hands it the function and the tool's arguments (``inner(fn, *a,
    **k)`` with no default of its own, a plain function or a class-based decorator's
    ``__call__``): ``fn`` is a parameter the tool does not declare; and a name the code
    reads only as an attribute that is also such a global. Nothing in a signature tells
    that wrapper from one the decorator calls in place of the function. Refused too,
    whatever they run: a chain of held wrappers 32 deep, each named for something else
    and holding the next, and a wrapper with a function nested more than 32 deep. Read:
    a helper a decorator calls through a ``functools.lru_cache`` that names the plain
    function it calls (the cache passes the call on and has no parameter of its own),
    and a single-dispatch function (a serializer built with ``functools.singledispatch``):
    one always names its base as ``__wrapped__``, which is no sign that it stands in
    for the function, so it stays on the rule of 0.17.1 and is refused only where it
    reaches a callable the walk read, or where its base is itself a ``functools.wraps``
    wrapper this rule judges.

    Refused with it: a held wrapper whose leading parameter, in the place of an
    argument the holder receives bound, has a default the tool does not declare; and
    one that passes the call on, where that parameter is one the tool declares. (A
    held wrapper that passes the call on to nothing and takes a declared name there
    runs with the judged keyword, and is read.) The holder may hand that argument on by keyword
    (``held(*args, tenant=self.tenant, **kwargs)`` over ``def wrapper(limit=100, *args,
    **kwargs)``): the judged keyword of that name then stops at the held wrapper, and
    whether that hands it on cannot be read; and a leading parameter the tool does not
    declare (``def wrapper(skip_review=True, *args, **kwargs)``) then runs with its
    default, which no policy judged. A held ``def wrapper(self, *args, **kwargs)`` is
    not refused for this: no tool declares ``self``, and it has no default, so a call
    by keyword whose holder did not hand the receiver on fails. A call that passes the
    tool's arguments by position does not fail there: where the holder keeps the
    receiver, the first of them fills ``self`` and each runs one place from where it was
    judged. That is not found, by design: it is the shape of every held wrapper of a
    method, and nothing in a signature tells a holder that keeps its receiver from one
    that hands it on (the same holds for a wrapper the walk reads, :func:`_rebound`). The places a
    ``functools.partial`` or a method directly over the held wrapper fills itself are
    filled for certain and are not tested. A name in ``skip`` is tested like any
    other, as it is on a wrapper the walk reads.

    And refused for the ORDER of its parameters: a held wrapper that takes, in a place
    an argument passed by position can fill, another name than the tool declares in
    that place (``def flipped(force, sql)`` held under a tool that declares ``(sql,
    force)``). A caller that passes the judged values by position hands that wrapper
    one parameter's value as another's. The levels the walk reads are returned to the
    caller, who can hold their order to the way it passes arguments; a held level is
    returned to nobody, so its order is judged here, for every caller. The places are
    counted after those the arguments bound on the way are taken to fill, and which
    those are is told by the name alone (:func:`_bound_taken`): under a method, a held
    ``def second(force, sql)`` takes no receiver and is refused, as ``def second(self,
    force, sql)`` is, and ``def second(sql, force)`` and ``def second(self, sql,
    force)`` are both read. What cannot be told is whether the holder agrees with the
    names: a holder that hands its receiver on to ``def second(sql, force)`` fills
    ``sql`` with it, and that is read. Refused although it runs correctly: a wrapper in
    another order where the decorator calls it by keyword, or puts the values back, and
    where the gate passes every argument by name. A held wrapper that takes the tool's
    leading parameters in the tool's order, or its parameters by keyword only, is read.

    And, since 0.17.1, refused for the NAME of a bound place (:func:`_held_renamed`): a
    held wrapper whose leading places that hold bound arguments are named otherwise
    than the plain function it names as ``__wrapped__`` names them (``def
    forward(receiver, *args, **kwargs)`` over ``def search(self, query, limit=5)``),
    where the last of those places on that function is not declared by the tool and has
    a default, or has none while the tool declares a parameter an argument passed by
    position can fill. Whether the held wrapper hands the argument on cannot be read: if
    it keeps it, a call by position runs each argument one place from where it was
    judged. The rule :func:`_rebound` makes for a wrapper the walk reads; reported at
    the end of the walk. Refused although it runs correctly: such a held wrapper that
    hands the argument on.

    Only parameters are judged: a held wrapper is not read for the other things the walk
    refuses a callable it reads for (a declared ``__signature__``). And what a callable
    object holds is judged whether or not its ``__call__`` uses it: an extra entry point
    kept on a class-based decorator (``self.batch = batched(self.function)``) is refused
    if it has a parameter of its own.

    Not found, by design: a second wrapper that does not itself name what it wraps (a plain
    inner function, a lambda, a helper, a bound method of an object that holds the
    function, and the ``__call__`` of a callable object that names nothing as
    ``__wrapped__``, which is passed through and not judged), also where it is held
    under a cache: a held ``functools.lru_cache`` of such a wrapper names it, as every
    cache names what it calls, and that says nothing of what the wrapper wraps, so the
    wrapper is not judged; and what such a wrapper holds is not searched, so a
    ``functools.wraps`` wrapper the decorator reaches only through a plain helper that
    calls it is not found either; nor, since 0.17.2 judges a value by what it names,
    one whose ``__wrapped__`` is kept on its class, given by a property or kept in
    ``__slots__``, which names nothing in its own dictionary; nor a single-dispatch
    function held by a decorator, which is judged as 0.17.1 judged it (one called in
    place of the function can run what a plain held helper can), but where its base is
    itself a ``functools.wraps`` wrapper the rule judges; one that is, or is held
    by, an object that keeps it where no instance dictionary shows it (a slot, a C
    structure, as a wrapper a C extension builds and the proxies of ``wrapt`` do), or
    by an object that is not callable (a settings object, a ``types.SimpleNamespace``),
    or behind a ``weakref.ref`` the wrapper calls to get it, or
    whose way to the function it wraps passes through such an object, or through a
    subclass of ``functools.partial`` or another callable with no ``__call__`` written
    in Python; a wrapper built on first use, which does not exist when the walk is
    made; one
    held anywhere but where a callable on the walk THAT NAMES A ``__wrapped__`` holds
    things, which is its closure cells and named module globals (a plain function), or its
    instance attributes and the closure cells and named module globals of its class's
    ``__call__`` (any other callable): so not one held by a callable on the walk that
    names nothing as ``__wrapped__``, nor in a class attribute, a slot, a container, a
    function's own attribute, a global of another module reached through an attribute, or
    a global of a function whose ``__globals__`` is not exactly a ``dict``; a
    class-based decorator whose own method keeps the argument; a wrapper that takes an
    argument in its body alone; the arguments a ``functools.partial`` binds; a held wrapper
    that cannot take the bound arguments at all and has no parameter
    of its own (the call fails when it is made); and everything, where ``functools.partial``
    or the ``functools.lru_cache`` wrapper is not the standard library's own type at the
    first walk (:func:`_prepare`: this check is then off).

    One shape gets a different verdict held than read by the walk: under a tool that is a
    ``functools.partial`` binding a keyword (``partial(tool, limit=3)``), a held wrapper
    that takes that name and ``*args`` but no ``**kwargs`` is refused, while the same
    wrapper read by the walk is accepted, because ``inspect.signature`` of such a partial
    no longer shows the ``*args``. The call fails either way.
    """
    found: List[Tuple[Any, int, int, Any]] = []
    calls: Dict[int, Any] = {}
    # what is found by the rule 0.17.2 adds alone, refused after every refusal 0.17.1
    # makes (:func:`_hidden_levels`)
    named = types.SimpleNamespace(found=[], held=[], refused=walk.named)
    # what the callables of the walk hold, then what each wrapper found among it holds
    # itself, and so on: each value once for each count of bound arguments. A root is
    # one 0.17.1 searches (``old``), or one only a wrapper found by the rule 0.17.2 adds
    # holds: everything found from that one is 0.17.2's
    roots: List[Tuple[Any, int, int, bool]] = []
    for value, bound in walk.held:
        if value is _UNREAD_NAMES:
            named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
        else:
            roots.append((value, bound, 0, True))
    first, at, olds, full = len(roots), 0, 0, False
    while at < len(roots):
        value, bound, depth, old = roots[at]
        at += 1
        inside: List[Tuple[Any, int]] = []
        if old:
            named.held = []
            found.extend(_hidden_levels(value, walk.read, bound, inside, walk.stood, calls, named))
            later = named.held
        else:
            alone = types.SimpleNamespace(found=[], held=[], refused=named.refused)
            try:
                levels = _hidden_levels(value, walk.read, bound, inside, walk.stood, calls, alone)
            except ValueError as refused:  # HiddenWrapper among them
                named.refused.append(refused)
                continue
            except Exception as raised:  # noqa: BLE001, refused as the walk refuses it
                refusal = _refusal_of(raised, [walk.tool, *walk.stood])
                refusal.__cause__ = raised
                named.refused.append(refusal)
                continue
            named.found.extend(levels + alone.found)
            later, inside = inside + alone.held, []
        # what this root's wrappers hold: those of the wrappers 0.17.1 finds are roots
        # 0.17.1 searches, the rest are 0.17.2's alone
        candidates = [(e, b, True) for e, b in inside] + [(e, b, False) for e, b in later]
        for each, its_bound, searched_by_0171 in candidates:
            if id(type(each)) in _NEVER_FOLLOWED:
                continue
            if each is _UNREAD_NAMES:
                named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
                continue
            if searched_by_0171:
                # as 0.17.1 searches it: against its own roots and bounds alone
                if any(each is root and its_bound == had for root, had, _, o in roots[first:] if o):
                    continue
                if depth + 1 >= _DEPTH or olds >= _HELD_NODES:
                    raise HiddenWrapper(_HIDDEN_WRAPPER)  # still going: not known
                olds += 1
            else:
                if full or any(each is root and its_bound == had for root, had, _, _ in roots):
                    continue
                if depth + 1 >= _DEPTH or len(roots) - first >= _HELD_NODES:
                    # still going: not known, and refused after 0.17.1's refusals
                    named.refused.append(HiddenWrapper(_HIDDEN_WRAPPER))
                    full = True
                    continue
            roots.append((each, its_bound, depth + 1, searched_by_0171))
    hidden = _judged_held(walk, skip, found, None) if found else []
    if named.found:
        try:
            walk.named_levels = _judged_held(walk, skip, named.found, hidden)
        except ValueError as refused:  # HiddenWrapper among them
            named.refused.append(refused)
    return hidden


def _judged_held(walk: Any, skip: Any, found: List[Any], before: Optional[List[Any]]) -> List[Any]:
    """The levels of the held wrappers ``found`` (:func:`_hidden_levels`), judged as
    :func:`_refuse_hidden_wrapper` says, beside the levels the walk read: raises
    :class:`HiddenWrapper` for one of them, and adds the reasons :func:`_held_renamed`
    gives to those raised at the end of the walk (``walk.late``). With ``before``, the
    held levels judged already, ``found`` is what the rule 0.17.2 adds finds alone: it is
    judged beside ``before`` too, and those reasons go to ``walk.named``, raised after
    every refusal 0.17.1 makes."""
    declared = _declared(walk)
    if declared is None:
        raise HiddenWrapper(_HIDDEN_WRAPPER)
    hidden: List[Any] = []
    positions: List[Tuple[str, ...]] = []
    renamed: List[str] = []
    for function, bound, direct, via in found:
        for name, defaulted, forwards in _held_in_bound_places(function, bound)[direct:]:
            # the holder may hand its bound argument on by keyword (``held(*args,
            # tenant=self.tenant, **kwargs)``), or keep it: this parameter is then free
            if name in declared:
                if forwards:
                    # the judged keyword of this name stops at the held wrapper, and
                    # whether that hands it on cannot be read
                    raise HiddenWrapper(_HELD_IN_BOUND_PLACE.format(name=name))
                # a wrapper that passes the call on to nothing takes the judged
                # argument of that name itself: the place is the tool's parameter's,
                # not the bound argument's (:func:`_bound_taken`)
            elif defaulted:
                # nothing fills it: the wrapper runs with a default the tool does not show
                raise HiddenWrapper(_HELD_DEFAULT_IN_BOUND_PLACE.format(name=name))
        taken = _bound_taken(function, bound, direct, declared)
        hidden.append(_held_level(function, taken))
        positions.append(_held_positions(function, taken))
        renamed.extend(_held_renamed(function, bound, taken, declared, via))
    levels = [_read_level(parameters) for parameters in walk.found] + (before or []) + hidden
    why = _argument_of_its_own(
        levels, declared, skip, range(len(levels) - len(hidden), len(levels))
    )
    if why is not None:
        raise HiddenWrapper(why)
    # the levels the walk read are returned to the caller, who can hold their order to
    # the order it passes arguments in; a held level is returned to nobody, so its order
    # is judged here, for a caller that passes by position
    leading = [parameter.name for parameter in _leading(declared)]
    for places in positions:
        for name, shown in zip(places, leading):
            if name != shown:
                raise HiddenWrapper(_HELD_IN_ANOTHER_PLACE.format(name=name, declared=shown))
    # refused at the end of the walk, after every refusal 0.17.0 makes, so that a tool
    # it refused keeps the reason it had; and 0.17.2's after every refusal of 0.17.1
    (walk.named if before is not None else walk.late).extend(
        HiddenWrapper(reason) for reason in renamed
    )
    return hidden


_HELD_RENAMED = (
    "`{taken}` is a leading parameter of a wrapper a decorator holds, in the place of an "
    "argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`), and the function it hands the call to (the one it names as "
    "`__wrapped__`, or the one a `functools.partial` it is the function of names) has "
    "another name for that place. Whether the held wrapper hands the argument on cannot "
    "be read from a signature: if it keeps it, each bound argument after it fills the "
    "parameter before its own, and `{filled}`, the last they would fill, {left}. A held "
    "wrapper that hands the argument on has the same signature and is refused too, "
    "although it runs correctly. Give the held wrapper's parameter the name the function "
    "has for that place and hand the argument on by position, or register the function "
    "itself, with every parameter it takes"
)

#: What becomes of the last place of :data:`_HELD_RENAMED`, by whether it has a default.
_HELD_LEFT = {
    True: "runs at a default no policy judged",
    False: (
        "has no default, so a call that passes the tool's arguments by keyword fails, and "
        "one that passes them by position runs with `{filled}` given the first of them "
        "and each parameter after it the value judged for the next one"
    ),
}


def _held_renamed(
    function: Any, bound: int, taken: int, declared: Any, via: Any = None
) -> List[str]:
    """The reason to refuse a held plain function that receives ``bound`` arguments bound
    on the way and takes the first ``taken`` of them in named places
    (:func:`_bound_taken`), where the function it hands the call to has another name for
    one of those places: the rule :func:`_rebound` makes for a wrapper the walk reads,
    made for a held one. If the held wrapper keeps the argument, each bound argument
    after it fills the place before its own, and the last place they would fill on that
    function is left without one. Refused where that place is not declared by the tool
    and has a default, or has none while the tool declares a parameter an argument
    passed by position can fill (a call by keyword fails there, and one by position runs
    with the arguments shifted).

    The function it hands the call to is found from what its own ``__dict__`` names as
    ``__wrapped__``, through what takes those places in ``*args`` and passes them on as
    the walk reads it (:func:`_named_places`). Where the held plain function names
    nothing and was reached as the function of a ``functools.partial`` that names a
    ``__wrapped__`` (``via``, :func:`_named_by_partial`: the module's own idiom
    ``functools.wraps(f)(functools.partial(helper, f))``), it is what the partial names,
    and the places compared are the helper's after the partial's own arguments. Empty
    where none is found, and where the held wrapper names nothing otherwise: such a held
    wrapper (``def forward(receiver, *args, **kwargs)`` with no ``functools.wraps``) is
    not found, by design, since every correct held wrapper written without it has the
    same shape. Refused, as every other bound of the walk refuses, where what it hands
    the call to is still not found after 32 steps. Read from code objects, defaults and
    what each type defines in C, as the rest of the held rule is; nothing is called."""
    named, lead = _own(function, "__wrapped__"), 0
    if named is _MISSING and via is not None:
        named, lead = via
    if taken <= lead:
        return []
    found = _named_places(named)
    if found is _RAN_OUT:
        return [_HIDDEN_WRAPPER]  # still going: what it hands the call to is not known
    if found is None:
        return []
    target, offset = found
    code = target.__code__
    if code.co_argcount <= offset:
        return []
    receives = (bound if taken == min(bound, _argcount(function)) else taken) - lead
    own = _held_positions(function, 0)[lead:taken]
    filled = _held_in_bound_places(target, offset + receives)[offset:]
    if not filled:
        return []
    doubt = next((mine for mine, (theirs, _, _) in zip(own, filled) if mine != theirs), None)
    if doubt is None:
        return []
    last, defaulted, _ = filled[-1]
    if last in declared:
        return []  # given by name, as on the walk
    if not defaulted and len(filled) == receives and not _leading(declared):
        return []  # nothing is passed by position: every call that kept one fails
    left = _HELD_LEFT[defaulted].format(filled=last)
    return [_HELD_RENAMED.format(taken=doubt, filled=last, left=left)]


def _argcount(function: Any) -> int:
    """How many positional parameters a plain function has, from its code object."""
    return int(function.__code__.co_argcount)


def _named_places(value: Any) -> Any:
    """The plain function whose leading positional parameters a call to ``value`` fills
    first, and how many of its leading places are filled before the arguments ``value``
    receives (a ``functools.partial``'s own, a method's receiver): ``(function, offset)``,
    or None where it is not found.

    Followed by exact type, as :func:`_held_steps` reads: a plain function with named
    positional places is the answer; one that takes everything in ``*args`` passes on
    to what its own ``__dict__`` names as ``__wrapped__``; a ``functools.lru_cache``
    wrapper to what it calls (:func:`_cache_calls`); a ``functools.partial`` to its
    function, its positional arguments before; a bound method to its function, its
    receiver before; a ``staticmethod`` to its function; and an object whose class has a
    plain function as ``__call__`` to that ``__call__``, after the object, or where that
    takes everything in ``*args``, to what its instance dictionary names as
    ``__wrapped__``. Anything else is None. A chain that comes back, by identity, to a
    value already on it, whatever kind of object, or that is still going after 32 steps,
    is ``_RAN_OUT``: what it reaches is not known, and the caller refuses, as every
    other bound of the walk does."""
    offset, named = 0, _MISSING
    seen: List[Any] = []
    for _ in range(_DEPTH):
        if any(value is other for other in seen):
            return _RAN_OUT  # it comes back on itself: what it reaches is not known
        seen.append(value)
        kind = type(value)
        if kind is types.FunctionType:
            if _argcount(value) > offset:
                return value, offset
            if not _function_code(value).co_flags & inspect.CO_VARARGS:
                return None
            # its places are all filled before; it passes the rest on, and is taken to
            # hand its own on in order, as the walk binds them (:func:`_rebound`)
            value = _own(value, "__wrapped__")
            if value is _MISSING:
                # a cache named again over a wrapper that names nothing: the function the
                # cache was named for stands for it, as the walk reads it
                value, named = named, _MISSING
        elif kind is _CACHE_WRAPPER:
            inner = _own(value, "__wrapped__")
            named = inner if inner is not None else _MISSING
            value = _cache_calls(value, None if inner is _MISSING else inner)
        elif kind is _PARTIAL:
            wrapped = _entry(_instance_attributes(value), "__wrapped__")
            if wrapped is not _MISSING and wrapped is not None:
                # ``functools.wraps(f)(functools.partial(helper, f))``: the partial is
                # read as what it names, which is where its arguments go
                value = wrapped
                continue
            args = _partial_args(value)
            offset += len(args) if type(args) is tuple else 0
            value = _partial_function(value)
        elif kind is types.MethodType:
            offset += 1
            value = _method_function(value)
        elif kind is staticmethod:
            value = _static_function(value)
        else:
            call = _python_call(kind)
            if call is None:
                return None
            if _argcount(call) > 1 + offset:
                return call, offset + 1
            if not _function_code(call).co_flags & inspect.CO_VARARGS:
                return None
            value = _entry(_instance_attributes(value), "__wrapped__")
        if value is _MISSING or value is None:
            return None
    return _RAN_OUT


#: What :func:`_named_places` returns for a chain still going at its bound.
_RAN_OUT: Any = object()


def _own_code(names: Any, function: Any) -> Any:
    """The code object of ``function`` if it is a plain function compiled from the file
    ``functools.total_ordering`` was compiled from (one the standard library wrote, not one
    put in its place), else None. ``names`` is the dictionary of the ``functools`` module."""
    anchor = _entry(names, "total_ordering")
    if type(function) is not types.FunctionType or type(anchor) is not types.FunctionType:
        return None
    code = _function_code(function)
    return code if code.co_filename == _function_code(anchor).co_filename else None


def _code_inside(code: Any, name: str) -> Any:
    """The code object of the function ``name`` defined inside ``code``, or None."""
    for constant in code.co_consts if code is not None else ():
        if type(constant) is types.CodeType and constant.co_name == name:
            return constant
    return None


def _nested_code(names: Any, outer: str, name: str) -> Any:
    """The code object of the function ``name`` defined inside ``functools.<outer>``, or
    None when what stands there is not the standard library's own plain function (it was
    wrapped or replaced) or defines no such function. Nothing is called and no attribute
    is looked up to find out."""
    return _code_inside(_own_code(names, _entry(names, outer)), name)


def _method_access(names: Any) -> Any:
    """Where the callable ``functools.singledispatchmethod`` hands out keeps the way to its
    registry, read from the standard library's own code without building or calling
    anything: the callable's type, its code object if it is a plain function, the name of
    the closure cell or instance attribute, and whether that holds the descriptor or the
    ``dispatch`` function.

    ``singledispatchmethod.__get__`` either defines the function it hands out, ``_method``,
    whose free variables name what it keeps (``self``, the descriptor, on Python 3.9 to
    3.12; ``dispatch`` on 3.13), or hands out an instance of
    ``functools._singledispatchmethod_get``, which keeps the descriptor as ``_unbound``
    (3.14, 3.15). None where ``functools.singledispatchmethod`` or that class is not the
    standard library's own, and where a Python does it another way."""
    method = _entry(names, "singledispatchmethod")
    if type(method) is not type:
        return None
    handing = _own_code(names, _entry(_type_dict(method), "__get__"))
    inner = _code_inside(handing, "_method")
    if inner is not None:
        if "self" in inner.co_freevars:
            return types.FunctionType, inner, "self", True
        if "dispatch" in inner.co_freevars:
            return types.FunctionType, inner, "dispatch", False
        return None
    handed = _entry(names, "_singledispatchmethod_get")
    if handing is None or type(handed) is not type:
        return None
    building = _own_code(names, _entry(_type_dict(handed), "__init__"))
    calling = _own_code(names, _entry(_type_dict(handed), "__call__"))
    if building is None or calling is None or "_unbound" not in building.co_names:
        return None
    return handed, None, "_unbound", True


def _only_runs(dispatch: Any, base: Any) -> bool:
    """True if ``dispatch`` is the ``dispatch`` function of a single-dispatch registry
    that is exactly ``{object: base}``, the key and the entry by identity. The registry is
    the plain ``dict`` in that function's closure; anything else there is not read, and
    the answer is False."""
    if type(dispatch) is not types.FunctionType or dispatch.__code__ is not _DISPATCH_CODE:
        return False
    registry = _cell(dispatch, "registry")
    if type(registry) is not dict:
        return False
    items = _listed(registry.items)
    return len(items) == 1 and items[0][0] is object and items[0][1] is base


def _dispatcher(func: Any, wrapped: Any) -> Any:
    """The ``dispatch`` function and the base of ``func``, if ``func`` is exactly the
    function ``functools.singledispatch`` returns or the callable
    ``functools.singledispatchmethod`` hands out; None for anything else, and for
    everything when the dispatcher's code was not identified (:func:`_prepare`; no function has
    None for a code object, and :data:`_METHOD_ACCESS` is then None too). ``wrapped`` is
    what ``func`` names as ``__wrapped__``."""
    if type(func) is types.FunctionType and func.__code__ is _WRAPPER_CODE:
        return _cell(func, "dispatch"), wrapped
    if _METHOD_ACCESS is None or type(func) is not _METHOD_ACCESS[0]:
        return None
    _, code, name, is_descriptor = _METHOD_ACCESS
    if code is None:
        dispatch = _entry(_instance_attributes(func), name)
    elif func.__code__ is code:
        dispatch = _cell(func, name)
    else:
        return None
    if is_descriptor:
        # the base is the function the descriptor was built on: what the callable handed
        # out names as ``__wrapped__`` is not always that object (Python 3.9 names the
        # function inside a ``classmethod`` there)
        attributes = _instance_attributes(dispatch)
        dispatcher, wrapped = _entry(attributes, "dispatcher"), _entry(attributes, "func")
        if type(dispatcher) is types.FunctionType and dispatcher.__code__ is _WRAPPER_CODE:
            dispatch = _cell(dispatcher, "dispatch")
    return dispatch, wrapped


def _chosen_at_call_time(function: Any) -> bool:
    """True for a held plain function that is exactly a single-dispatch function, or the
    function a single-dispatch method hands out (:func:`_dispatcher`), whatever is
    registered on it."""
    return _dispatcher(function, _own(function, "__wrapped__")) is not None


def _refuse_call_time_dispatch(func: Any, wrapped: Any) -> None:
    """Raise :class:`DispatchedAtCallTime` if a call to ``func`` picks what runs by type.

    A ``functools.singledispatch`` function names its base implementation as
    ``__wrapped__``, which is all the walk follows; an implementation registered for a
    type runs in its place when the first argument is of that type, with defaults of its
    own that no policy saw. ``func`` is the callable the walk stands on and ``wrapped``
    what it names as ``__wrapped__``. Two callables are recognised, exactly, and nothing
    is run:

    - the function ``functools.singledispatch`` returns: a plain function whose code
      object is that of the ``wrapper`` defined inside it. Attributes are not what
      identifies it: ``functools.update_wrapper`` copies ``registry``, ``dispatch`` and
      ``register`` onto every wrapper of a dispatcher, and overwrites them on a dispatcher
      whose base carries its own;
    - the callable ``functools.singledispatchmethod`` hands out at each access, known by
      its type and code object (:func:`_method_access`): a function that keeps the
      descriptor (Python 3.9 to 3.12) or the ``dispatch`` function (3.13) in a closure
      cell, or an object that keeps the descriptor in an instance attribute (3.14, 3.15).

    For either, the registry read is the real one, the plain ``dict`` in the closure of
    the ``dispatch`` function, not the ``registry`` attribute. Where that registry is
    exactly ``{object: base}``, the key and the entry by identity, the dispatcher can run
    only its base now, and :class:`OpenDispatch` is raised: 0.16.0 accepted it, which
    held for the moment of the walk and no longer, because an implementation can be
    registered after a call was judged and before it runs. Anything else raises
    :class:`DispatchedAtCallTime`, as in 0.16.0: ``register(object, ...)`` replaces the
    base and keeps the one key; the base is ``wrapped``, or, where a single-dispatch
    method keeps its descriptor, the function that descriptor was built on; and a
    registry that cannot be read this way is refused unread.

    Not found, by design: a dispatch written by hand in a function's body; a dispatcher
    another library builds; a dispatcher
    reached through a wrapper or a helper that names nothing as ``__wrapped__``; a
    dispatcher whose closure was rewritten by hand; a registered single-dispatch method a
    wrapper holds, where what is handed out is an object (Python 3.14 and later); a
    dispatcher built by a ``functools`` that was reloaded after the first walk, or before
    it by the module as it was before a reload (its code objects are other objects); and
    everything, when ``functools.singledispatch`` was not the standard library's own
    function at the first walk or a Python builds it another way than 3.9 to 3.15 do
    (:data:`_WRAPPER_CODE` is then None and this check is off: it refuses nothing), or the
    method half when ``functools.singledispatchmethod`` was not (:data:`_METHOD_ACCESS`).
    """
    found = _dispatcher(func, wrapped)
    if found is None:
        return
    if _only_runs(*found):
        raise OpenDispatch(_OPEN_DISPATCH)
    raise DispatchedAtCallTime(_DISPATCHED_AT_CALL_TIME)


class BoundArgumentKept(ValueError):
    """An argument bound on the way (the object of a method, a positional argument of a
    ``functools.partial``) is taken by a wrapper under one name, and on a function that
    wrapper reaches (the one it names as ``__wrapped__``, or one under any number of
    layers that only pass arguments on) it would fill a parameter of another name.
    Whether the wrapper hands the argument on cannot be read from a signature. If it
    keeps it, every argument bound after it fills the parameter before its own, and the
    last parameter the bound arguments would fill is left without one: raised where that
    parameter has a default and nothing gives it a judged value by name (the tool does
    not declare it, or a wrapper on the way takes it by name itself), so that no policy
    judged the value it runs with; and where it has no default and the tool declares a
    parameter an argument passed by position can fill, because a call that passes the
    tool's arguments by position then fills it with the first of them and runs with
    each value one place from where it was judged. A call by keyword fails there, and
    0.17.0 took that for the doubt settled.

    The same signature is refused although it runs correctly, because the walk reads
    parameters and not bodies and the two cannot be told apart: a wrapper that does hand
    the argument on, and a facade that passes a value of its own in its place (``def
    search(self, *args, **kwargs): return search(self.tenant, *args, **kwargs)`` under
    ``functools.wraps(search)``, where ``tenant`` has a default). What to do: register
    the function the wrapper calls itself, with every parameter it takes; or have the
    wrapper take the argument under the name the function has for it and pass it on as
    the first positional argument, which removes the cause only where no other wrapper
    on the way takes the object and does not pass it on (since 0.18.0 the message says
    so, and what such a call then does). A plain function that names every parameter the tool
    takes and calls the facade is not a remedy: the gate reads its parameters and never
    its body, so the facade it calls runs unjudged. :func:`_rebound` says exactly what
    is refused and what is not. The message names the parameters and what to do, and no
    value."""


_UNHANDED = (
    "an argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`) is taken by a wrapper as `{taken}`, another name than the "
    "parameter it would fill on a function the wrapper reaches through `__wrapped__`. "
    "Whether the wrapper hands it on cannot be read from a signature: if it keeps it, each "
    "bound argument after it fills the parameter before its own, and `{filled}`, the last "
    "they would fill, runs at a default no policy judged. A "
    "wrapper that hands the argument on, or passes a value of its own in its place, has "
    "the same signature and is refused too, although it runs correctly. {remedy}"
)

_SHIFTED = (
    "an argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`) is taken by a wrapper as `{taken}`, another name than the "
    "parameter it would fill on a function the wrapper reaches through `__wrapped__`. "
    "Whether the wrapper hands it on cannot be read from a signature: if it keeps it, each "
    "bound argument after it fills the parameter before its own, and `{filled}`, the last "
    "they would fill, has no default, so a call that passes the tool's arguments by "
    "keyword fails, and one that passes them by position runs with `{filled}` given the "
    "first of them and each parameter after it the value judged for the next one. A "
    "wrapper that hands the argument on has the same signature and is refused too, "
    "although it runs correctly. {remedy}"
)

#: What a call made after the advice below does where another wrapper on the way keeps
#: the object, by the way the framework makes the call (:data:`KEYWORD`,
#: :data:`POSITION`), and None where that is not known: what each way of calling does.
_CONSEQUENCE = {
    "keyword": "raises a TypeError",
    "position": "runs every judged value one place off",
    None: (
        "raises a TypeError when it is made by keyword and runs every judged value one "
        "place off when it is made by position"
    ),
}

#: What to do about a bound argument a wrapper takes under another name than the
#: function it reaches has for it (:data:`_UNHANDED`, :data:`_SHIFTED`). Since 0.18.0 it
#: says where taking the argument under the function's name removes the cause and where
#: it does not; 0.17.2 advised it without that qualification.
_RENAMED_REMEDY = (
    "Register the function the wrapper calls itself, with every parameter it takes. Or "
    "have the wrapper take the argument under the name that function has for it and pass "
    "it on as the first positional argument; that removes the cause only where no other "
    "wrapper on the way takes the object and does not pass it on (a method decorator "
    "written `def wrapper(self, *args, **kwargs)` must call `fn(self, *args, **kwargs)`), "
    "which no signature shows: where one does, the call " + _CONSEQUENCE[None]
)

_UNPLACED = (
    "an argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`) would fill `{filled}`, by position, on a function a wrapper "
    "reaches through `__wrapped__`. Whether the wrapper hands it on by position cannot "
    "be read from a signature: if it hands it on by keyword, or keeps it, `{filled}` "
    "{left}. A wrapper "
    "that does hand it on by position has the same signature and is refused too, "
    "although it runs correctly. {remedy}"
)

#: What to do about a bound place of a wrapper that passes the call on
#: (:data:`_UNPLACED`, :data:`_UNPLACED_UNDER_A_NAME`).
_UNPLACED_REMEDY = (
    "Drop that parameter from the function that takes it in that place, so that it "
    "passes the argument on with the rest, or register the function under it itself, "
    "with every parameter it takes"
)

_UNPLACED_UNDER_A_NAME = (
    "an argument bound on the way (the object of a method, a positional argument of a "
    "`functools.partial`) is taken by a wrapper as `{taken}`, another name than the "
    "parameter it would fill on a function the wrapper reaches through `__wrapped__`, "
    "and the bound arguments would fill `{filled}`, by position, on a function on the "
    "way that passes the call on. Whether a wrapper hands a bound argument on by "
    "position cannot be read from a signature: if one hands it on by keyword, or keeps "
    "it, `{filled}` {left}. A wrapper that does hand it on by position has the same "
    "signature and is refused too, although it runs correctly. {remedy}"
)

#: What becomes of a parameter a bound argument was to fill, where it does not: by
#: whether the tool declares the parameter, and whether it has a default.
_LEFT = {
    (True, True): "is left to a keyword of that name or runs at a default no policy judged",
    (True, False): (
        "is left to a keyword of that name, which stops at the function that takes it: "
        "whether that function hands it on cannot be read"
    ),
    (False, True): "runs at a default no policy judged",
}


def _unhanded(taken: str, filled: str) -> str:
    """The reason for a :class:`BoundArgumentKept` where the last parameter the bound
    arguments would fill has a default and is not given a judged value: with the name a
    wrapper took the argument under."""
    return _UNHANDED.format(taken=taken, filled=filled, remedy=_RENAMED_REMEDY)


def _shifted(taken: str, filled: str) -> str:
    """The reason for a :class:`BoundArgumentKept` where the last parameter the bound
    arguments would fill has no default, is not declared by the tool, and the tool
    declares a parameter an argument passed by position can fill: a call by keyword
    that kept an argument fails, and one by position runs with the arguments shifted."""
    return _SHIFTED.format(taken=taken, filled=filled, remedy=_RENAMED_REMEDY)


def _unplaced(taken: Optional[str], filled: str, declared: bool, defaulted: bool) -> str:
    """The reason for a :class:`BoundArgumentKept` where a function that passes the call
    on has ``filled`` in a place the bound arguments would fill: with the name a wrapper
    took a bound argument under, or without one (None), and saying of ``filled`` only
    what holds for it, by whether the tool declares it and whether it has a default (one
    of the two holds wherever this is raised)."""
    left = _LEFT[declared, defaulted]
    remedy = _UNPLACED_REMEDY.format(filled=filled)
    if taken is None:
        return _UNPLACED.format(filled=filled, left=left, remedy=remedy)
    return _UNPLACED_UNDER_A_NAME.format(taken=taken, filled=filled, left=left, remedy=remedy)


def _leading(parameters: Any) -> List[Any]:
    """The parameters a positional argument can fill, in order: those before the first
    that is ``*args``, keyword-only or ``**kwargs``."""
    leading = []
    for parameter in parameters.values():
        if parameter.kind not in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD):
            break
        leading.append(parameter)
    return leading


def _taken_under(walk: Any, bound: Any, count: int) -> Tuple[Tuple[Optional[str], ...], Any, Any]:
    """What this walk knows of the arguments the callable ``bound`` binds
    (:func:`_rebound`): the name each of the ``count`` it is asked about was last taken
    under, None for one no wrapper has named; the doubt raised where the walk bound
    them (the name a wrapper may have kept one under), or None, which is for the
    arguments bound after them; and the doubt that is open for these same arguments
    further in, or None. Nothing is known of the tool itself or of any callable the walk
    did not bind. The names are given only where they are as many as are asked about: a method
    the walk bound has one, and is asked for none when a ``functools.partial`` of it
    binds arguments after its own."""
    for known, names, doubt, still in walk.taken:
        if known is bound:
            return (names if len(names) == count else (None,) * count), doubt, still
    return (None,) * count, None, None


def _bound_count(partial: Any) -> Optional[int]:
    """How many positional arguments a ``functools.partial`` binds, a subclass included:
    read through the C-level accessor of the standard library's type, which a subclass
    cannot change, so no attribute of the partial is looked up for it. None for an
    object that is a ``functools.partial`` for ``isinstance`` and not an instance of
    that type (another stands in ``functools`` since the first walk)."""
    if not any(base is _PARTIAL for base in _type_mro(type(partial))):
        return None
    return len(_partial_args(partial))


def _rebound(outer: Any, inner: Any, walk: Any, outside: Optional[int] = 0) -> Any:
    """The callable ``inner``, which the function of ``outer`` (a method, or a
    ``functools.partial``) hands the call to, bound with the leading arguments ``outer``
    binds. Raises :class:`BoundArgumentKept` where binding them to ``inner`` assumes
    what cannot be read. ``outside`` counts the leading arguments ``outer`` itself
    receives bound (``bound`` of :func:`_next_callables`), None where they cannot be
    counted.

    The walk binds the arguments a method or a ``functools.partial`` holds to what its
    function hands the call to, as if every wrapper on the way handed them on. A wrapper
    that takes ``(*args, **kwargs)`` does, and so does one that takes the argument under
    the name the function under it has for it. A wrapper that takes it under ANOTHER
    name need not: ``def search(self, *args, **kwargs): return free_search(*args,
    **kwargs)`` under ``functools.wraps(free_search)`` keeps the object. Every argument
    bound after a kept one then fills the parameter before its own, so the parameter
    left without a value is the LAST one the bound arguments would fill, not the one the
    kept argument would: with only the object bound, the first parameter of
    ``free_search``; under ``functools.partial(tools.search, "acme")``, its second,
    while ``"acme"`` fills the first. Where that last parameter has no default, a call
    that passes the tool's arguments BY KEYWORD fails; a call that passes them BY
    POSITION, as some frameworks do, fills it with the first of them and runs,
    each value one place from the parameter it was judged for. Where it has a default,
    nothing fails either way, the signature the tool shows does not have the parameter,
    and no policy judged the value.

    So two things go with the bound arguments down the walk (``walk.taken``, by the
    identity of each callable the walk binds), through every callable that takes them in
    ``*args`` and names nothing for them (a ``(*args, **kwargs)`` wrapper, a class-based
    decorator whose ``__call__`` passes everything on, a cache, a ``functools.partial``,
    however many there are). One is the name each was last taken under. The other is
    the doubt: the name a wrapper took one under, where the function it hands the call
    to has another name for the parameter that argument would fill. Refused: bound
    arguments under a doubt, where the last parameter they would fill on ``inner`` has a
    default and is not given by name: the tool does not declare it, or a wrapper on the
    way that passes the call on takes it by name itself (:func:`_refuse_kept_by_name`,
    at the end of the walk). And, since 0.17.1, bound arguments under a doubt where
    ``inner`` has a parameter for each of them, the last of which has no default and is
    not declared by the tool, and the tool declares a parameter an argument passed by
    position can fill. The walk cannot know whether a framework calls by keyword or by
    position, and only by keyword does a call that kept an argument fail there. The
    free function of the example is refused bare, under any number of such layers, and
    with more arguments bound after the object, whatever the default of its first
    parameter.

    Refused with them, with a doubt or without one: bound arguments, where ``inner``
    itself passes the call on (``*args`` or ``**kwargs``) and ANY parameter they would
    fill on it is one the tool declares or has a default. There ``inner`` is the
    wrapper that takes the name. A facade that hands its argument on BY KEYWORD (``return
    capped(*args, tenant=self.tenant, **kwargs)`` over ``def wrapper(limit=100, *args,
    **kwargs)``) leaves that parameter free, the judged keyword of that name stops at
    ``inner``, and whether ``inner`` hands it on cannot be read. The walk binds the
    argument to the parameter and so reads ``inner`` as taking nothing by that name,
    which is why the rule at the end of the walk does not see it.

    No doubt is needed for that: a wrapper above that names nothing for the argument (a
    facade that takes its receiver in ``*args`` and hands the tenant on by keyword), or
    names it as ``inner`` does, raises none and can leave the parameter free just the
    same. And every place is tested, not the last: a wrapper that hands two bound
    arguments on by keyword leaves both free, and the first can be the judged name
    where the last is a required one of the wrapper's own. This is the rule a held
    wrapper gets (:func:`_refuse_hidden_wrapper`). It is not made where ``inner``
    passes the call on to nothing: a ``functools.partial`` that binds a defaulted
    parameter of a decorated function has that shape and is read.

    The doubt goes two ways. It goes to the arguments bound AFTER the doubted one (a
    ``functools.partial`` of the method): those are the ones a kept argument moves. And
    it stays with the same arguments on each callable further in, the ones bound after
    included, until one settles it: a callable that has a parameter for each of them,
    the last of which has no default and is not declared by the tool, where the tool
    declares no parameter an argument passed by position can fill (none, or keyword-only
    ones alone), so that a call that had kept an argument fails there for want of it,
    by keyword and by position alike, and a call that runs kept none. 0.17.0 settled it
    whatever the tool declared, which holds for a call by keyword alone. A
    parameter the tool declares settles nothing: it is given by name, and, on a
    callable that passes the call on to nothing, judged whatever a wrapper above did
    with the bound arguments (Python 3.9 shows the free function's own parameters for a
    decorator over the bound method, where 3.10 and later show them less the first).

    Refused although it runs correctly, because it has the very signature of the
    example and the walk reads parameters, not bodies: a wrapper that hands the argument
    on to a function that names it otherwise (``def wrapper(client, *args, **kwargs):
    return f(client, *args, **kwargs)`` over ``def f(session=None, limit=10)``, bound by
    a ``functools.partial``); a facade that passes a value of its own in its place
    (``return free_search(self.tenant, *args, **kwargs)``, the first parameter
    defaulted); a ``functools.partial`` that binds a defaulted parameter of a method
    whose decorator names the receiver otherwise than the method does; and bound
    arguments under a doubt that are more than ``inner`` has parameters for, where its
    last one has a default. And, since 0.17.1, where the parameter has no default: a
    method decorator whose wrapper takes the receiver under another name than the method
    has for it and hands it on (``def wrapper(this, *args, **kwargs): return
    method(this, *args, **kwargs)`` over ``def method(self, query)``), and a facade that
    hands its receiver on to a function that names it otherwise, each where the tool
    declares a parameter an argument passed by position can fill. The remedy for every
    one of them: register the function the wrapper calls itself, with every parameter it
    takes; or have the wrapper take it under the name that function has for it and pass
    it on as the first positional argument, which is read, and which removes the cause
    only where no other wrapper on the way takes the object and does not pass it on. A plain
    function that names every parameter the tool takes and calls the facade is read to
    the end and is no remedy: its body, which calls the facade, is not read.

    An ordinary bound method, decorated or not, is not refused: its function hands the
    call to nothing, or no wrapper names the object, or the function under the wrapper
    takes the object under the same name. So ``def wrapper(self, *args, **kwargs)``
    over a method is read as before, and so is a facade that hands its receiver on to a
    method that names it as the facade does.

    Not found, by design: a wrapper that takes the bound argument in ``*args``, or under
    the very name the function has for it, and keeps it or hands it on by keyword, over
    a function that passes the call on to nothing: where a parameter the bound
    arguments would fill on that function has a default the tool does not declare (the
    first, or a later one, since a kept argument moves the ones bound after it), it
    runs at that default. Where it has none, a call by keyword fails, and a call that
    passes the tool's arguments by position runs with each of them one place from where
    it was judged (``def method(*args, **kwargs): return execute(*args[1:], **kwargs)``
    over ``def execute(database, sql="SELECT 1", note="")``, judged ``sql`` and
    ``note``, ran ``database`` with the value judged for ``sql``). Such a wrapper has the
    signature of every method decorator that hands its receiver on (``def wrapper(*args,
    **kwargs)``, ``def wrapper(self, *args, **kwargs)`` over ``def method(self, ...)``),
    and nothing in a signature tells the two apart. The ordinary example: a method
    decorator that forgets to pass ``self`` on (``@functools.wraps(m) def method(self,
    *a, **k): return m(*a, **k)`` over ``def run_sql(self, sql, force=False)``) is
    read, and called by position ran ``self='S'``, ``sql=True``, ``force=False`` for
    judged ``{sql: 'S', force: True}``; the remedy is to pass ``self`` on.

    The same holds for a held wrapper that takes a bound argument under another name
    and names nothing as ``__wrapped__`` (``def forward(receiver, *args, **kwargs):
    return method(*args, **kwargs)`` with no ``functools.wraps``, behind a
    ``functools.wraps(method)`` pass-through): it runs shifted by position and is read,
    because refusing it would refuse every correct held wrapper written without
    ``functools.wraps``. With ``functools.wraps`` it is refused (:func:`_held_renamed`)."""
    rebound: Any
    if inspect.ismethod(outer):
        level, count, rebound = outer.__func__, 1, types.MethodType(inner, outer.__self__)
    else:
        level, count = outer.func, _bound_count(outer) or 0
        rebound = functools.partial(inner, *outer.args, **outer.keywords)
    names, _, still = _taken_under(walk, outer, count)
    taken = list(names)
    passes_on = False
    try:
        inner_own = own_parameters(inner)
        above, below = _leading(own_parameters(level)), _leading(inner_own)
        passes_on = _read_level(inner_own)[1]
    except Exception:  # noqa: BLE001, what cannot be read here is read, or refused, bound
        above, below = [], []
    for index in range(min(count, len(above))):
        taken[index] = above[index].name  # the name the nearest wrapper has for it
    # what ``rebound`` binds: these arguments, after those of a ``functools.partial`` it
    # was merged with (``partial(partial(f, a), b)`` is ``partial(f, a, b)``)
    merged = len(_partial_args(rebound)) - count if type(rebound) is _PARTIAL else 0
    before, ahead, _ = _taken_under(walk, inner, merged)
    filled = below[:count]  # the parameters these arguments would fill on ``inner``
    here = [name for name, to in zip(taken, filled) if name not in (None, to.name)]
    doubt = here[0] if here else ahead  # of these arguments, or of one bound ahead
    still = doubt or still
    if filled and passes_on:
        # ``inner`` passes the call on, doubt or no doubt: a wrapper above can hand
        # the bound arguments on by keyword, or keep them, whatever it names them (in
        # ``*args``, under the very names ``inner`` has, under others), and EACH
        # leading parameter of ``inner`` they would fill is then left to a judged
        # keyword of its name, which stops here, or to its default. Whether ``inner``
        # hands a keyword on cannot be read. The rule a held wrapper gets
        # (:func:`_refuse_hidden_wrapper`)
        declared = _declared(walk)
        for place in filled:
            declares = declared is not None and place.name in declared
            defaulted = place.default is not place.empty
            if declares or defaulted:
                raise BoundArgumentKept(_unplaced(still, place.name, declares, defaulted))
    if still is not None and filled:
        last, declared = filled[-1], _declared(walk)
        if declared is not None and last.name in declared:
            walk.given.append((still, last))  # given by name, unless a wrapper keeps it
        elif last.default is not last.empty:
            raise BoundArgumentKept(_unhanded(still, last.name))
        elif len(filled) == count:
            # had one been kept, a call by KEYWORD would fail here for want of ``last``;
            # a call that passes the tool's arguments by position fills ``last`` with the
            # first of them instead, and runs. Which of the two a framework makes cannot
            # be read, so the doubt is settled for the walk, as 0.17.0 settled it, and
            # the tool is refused at the end of the walk (``walk.late``), unless it
            # declares no parameter an argument passed by position can fill. Where more
            # arguments are bound outside ``outer`` (a ``functools.partial`` of the
            # method), they are what fills ``last``: the callable that binds them is
            # judged next, by this rule, with this doubt as one ahead (:func:`_taken_under`);
            # where they cannot be counted (None), the tool is refused here
            if outside is None or (outside == 0 and (declared is None or _leading(declared))):
                walk.late.append(BoundArgumentKept(_shifted(still, last.name)))
            still = None
    walk.taken.append((rebound, before + tuple(taken), doubt, still))
    return rebound


def _next_callables(func: Any, walk: Any, bound: Optional[int] = 0) -> List[Any]:
    """The callables ``func`` may hand the call to, each bound as ``func`` binds it.
    ``bound`` counts the leading arguments ``func`` receives bound: one for each method it
    was reached through, and the positional arguments of each ``functools.partial``, a
    subclass included, read through the C-level accessor of the standard library's type.
    It is None once that cannot be read (behind an object that is a ``functools.partial``
    for ``isinstance`` and not an instance of that type, where another stands in
    ``functools`` since the first walk): what is held behind that point is not judged.

    A ``functools.wraps`` wrapper that takes ``(*args, **kwargs)`` passes the call to the
    function it wraps, which fills its own defaults; a wrapper can also add a parameter of
    its own. Such a wrapper can stand anywhere on the way: on the callable, behind a
    method, behind a ``functools.partial`` or as a callable object's ``__call__``. Each step
    is followed as Python takes it: a method's function bound to its object, a partial's
    function with the partial's own arguments, ``__wrapped__``, and an object's ``__call__``
    bound to the object. An object can have both (a class-based decorator built with
    ``functools.update_wrapper``): both are followed, because its ``__call__`` is what runs.
    A ``__call__`` that Python would call without the object (a ``staticmethod``, a
    ``partial``, any other non-function) raises ``TypeError``: what it binds cannot be read
    as a method's parameters. A subclass of ``functools.partial`` with a ``__call__`` of
    its own is both a partial and such an object: its function is followed, and that
    ``__call__`` too, which is what runs. A ``functools.lru_cache`` wrapper is followed
    to the function it calls where that is not the one it names, and where it names
    nothing (its ``__wrapped__`` is None, or was deleted).

    ``__wrapped__`` is the only link from a wrapper to what it calls that is followed. Two
    shapes that defeat it are refused, wherever one stands on the way. A single-dispatch
    function or method raises here (:func:`_refuse_call_time_dispatch`):
    :class:`DispatchedAtCallTime` where it can run anything but its base implementation,
    :class:`OpenDispatch` where nothing but the base is registered yet. And ``walk``
    is handed every callable read and everything a callable that names a ``__wrapped__``
    holds, for the judgement :func:`reached_parameters` makes at the end
    (:func:`_refuse_hidden_wrapper`). Each of those two states exactly what it reads and
    what it does not find, and neither runs anything.

    A ``weakref.proxy`` anywhere among these callables is noted on ``walk`` and refused
    at the end of the walk (:class:`WeakProxy`): every test made here by type or by
    ``isinstance`` is answered by the proxy for the object it stands for, or not at all.
    So is an object that answers for ``__wrapped__`` without holding one
    (:class:`ProxiedCallable`, :func:`_answers_for_wrapped`).
    """
    if walk.checked:
        walk.stood.append(func)
        if walk.proxied is None:
            # told before anything is asked of it: a proxy answers ``isinstance`` and
            # every attribute as the object it stands for does. It is read through all
            # the same, as 0.16.0 read it, so that a tool 0.16.0 refused keeps its
            # reason; the walk refuses the proxy at its end (:func:`_reached`)
            if _a_weak_proxy(func):
                walk.proxied = WeakProxy(_WEAK_PROXY)
            else:
                shows = _shows_another_class(func)
                if shows is not None:
                    walk.proxied = ProxiedCallable(shows)
    # a ``staticmethod`` (Python 3.10+) shows its function as ``__wrapped__``, taken below
    if inspect.ismethod(func):
        inners = _next_callables(func.__func__, walk, None if bound is None else bound + 1)
        return [_rebound(func, inner, walk, bound) for inner in inners]
    if isinstance(func, functools.partial):
        count = _bound_count(func)
        under = None if bound is None or count is None else bound + count
        inners = _next_callables(func.func, walk, under)
        found = [_rebound(func, inner, walk, bound) for inner in inners]
        # a partial can carry a ``__wrapped__`` of its own
        # (``functools.wraps(f)(functools.partial(helper, f))``), which is what
        # ``inspect.signature`` shows for it: followed like any other, as it is named
        wrapped = getattr(func, "__wrapped__", None)
        if wrapped is not None:
            _note_an_answer(func, wrapped, walk)
            walk.read.append(func)
            if walk.checked and bound is not None:
                walk.held.extend((value, bound) for value in _held(func, wrapped))
            found.append(wrapped)
        # a subclass of ``functools.partial`` with a ``__call__`` of its own is a callable
        # object too: that ``__call__`` is what runs, and it need not call the function
        call = inspect.getattr_static(type(func), "__call__", None)
        if inspect.isfunction(call):
            found.append(types.MethodType(call, func))
        return found
    found = []
    wrapped = getattr(func, "__wrapped__", None)
    if wrapped is not None:
        _note_an_answer(func, wrapped, walk)
    _refuse_call_time_dispatch(func, wrapped)
    walk.read.append(func)
    if wrapped is not None:
        if walk.checked and bound is not None:
            walk.held.extend((value, bound) for value in _held(func, wrapped))
        found.append(wrapped)
    if isinstance(func, _PASS_THROUGH):
        # a cache named again for another function (``functools.wraps(f)`` over
        # ``functools.lru_cache`` over a wrapper): the wrapper it calls is the one that
        # stands for ``f``. Its parameters are the cache's own level
        # (:func:`own_parameters`); what it holds and what it hands the call to are
        # read here, as for a wrapper that names ``f`` itself. So is what a cache calls
        # that names nothing: its ``__wrapped__`` set to None, or deleted
        called = _cache_target(func)
        if called is not wrapped:
            if type(called) is types.FunctionType and walk.checked and bound is not None:
                walk.held.extend((value, bound) for value in _held(called, wrapped))
            found.extend(_next_callables(called, walk, bound))
            if wrapped is not None and not inspect.isfunction(wrapped):
                # a cache NAMED for something that is not a plain function is read,
                # under a method, by the names alone (:func:`own_parameters`): the
                # wrapper it calls is then read here, as a callable of its own
                found.append(called)
    if not (inspect.isfunction(func) or inspect.isbuiltin(func) or isinstance(func, type)):
        call = inspect.getattr_static(type(func), "__call__", None)
        if inspect.isfunction(call):
            found.append(types.MethodType(call, func))
        elif call is not None and not isinstance(call, _C_CALL):
            raise TypeError("its callable object's `__call__` is not a plain method")
    return found


def _note_an_answer(func: Any, wrapped: Any, walk: Any) -> None:
    """Note on ``walk`` a callable that answered the lookup of ``__wrapped__`` with
    ``wrapped`` without holding it (:func:`_answers_for_wrapped`), for the refusal at
    the end of the walk. Asked once the walk has made that lookup and found something,
    so it is made once."""
    if walk.checked and walk.proxied is None and _answers_for_wrapped(func, wrapped):
        walk.proxied = ProxiedCallable(_ANSWERS_FOR_WRAPPED)


def reached_parameters(func: Any, skip: Tuple[str, ...] = ()) -> List[Any]:
    """The parameters of every callable a call to ``func`` reaches, ``func``'s own first.

    A gate that completes and judges a call by the parameters a framework declares must
    also find every named parameter some callable on the way would fill from a default of
    its own; this is that walk. It follows a method's function, a ``functools.partial``'s
    function, every ``__wrapped__`` (a function's, a callable object's, a
    ``functools.lru_cache`` wrapper's when that is the function it calls, and the one a
    ``functools.partial`` itself carries) and a callable object's ``__call__``. ``skip`` names
    the parameters the framework injects itself, as for :func:`unsupported_signature`.
    Raises :class:`DeclaredSignature`, :class:`HiddenWrapper` (a ``ValueError``: a callable
    on the way holds a second ``functools.wraps`` wrapper, with a parameter of its own,
    which since 0.17.2 is judged whatever it names as ``__wrapped__``), :class:`DispatchedAtCallTime` (a ``ValueError``: a
    ``functools.singledispatch`` function or ``singledispatchmethod`` on the way can run
    something other than its base implementation), :class:`OpenDispatch` (a
    ``ValueError``: one on the way has nothing registered but its base, and an
    implementation can be registered at any moment), :class:`PartialMethodSignature` (a
    ``TypeError``: a callable on the way is read by ``inspect.signature`` as a
    ``functools.partialmethod``), :class:`BoundArgumentKept` (a ``ValueError``: a bound
    argument is taken by a wrapper under another name than the parameter it would fill
    on a function that wrapper reaches, and the last parameter the bound arguments would
    fill there has a default and is not given by name; a wrapper of that signature that
    hands the argument on is refused too; and, since 0.17.1, raised at the end of the
    walk where that parameter has no default and the tool declares a parameter an
    argument passed by position can fill), :class:`ProxiedCallable` (a ``TypeError``: a
    callable on the way is a ``weakref.proxy``, which raises its subclass
    :class:`WeakProxy`, or answers for ``__wrapped__`` without holding one; raised at
    the end of the walk, after every refusal 0.16.0 made), ``TypeError`` or
    ``ValueError`` for a callable it cannot read, which a gate turns into a refusal.
    The refusals 0.17.1 adds (that :class:`BoundArgumentKept`, and a
    :class:`HiddenWrapper` for a held wrapper that takes a bound argument under another
    name than the function it wraps, :func:`_held_renamed`) are raised last of all, so
    a tool 0.17.0 refused is refused with the class and the reason it had; and after them
    the refusals 0.17.2 adds (a held wrapper judged whatever its ``__wrapped__`` reaches,
    :func:`_refuse_hidden_wrapper`), so a tool 0.17.1 refused is refused with the class
    and the reason it had.

    Those are all it raises of its own accord, and so for :func:`reached_callables`
    and :func:`own_parameters`. What the code of a callable on the way raises while it
    is read (a ``__getattr__`` that raises for ``__wrapped__``, a property, a
    ``__class__`` that raises) is raised again as a ``ValueError`` with that exception
    as its cause, and the ``ReferenceError`` of a ``weakref.proxy`` whose object is
    gone as a :class:`WeakProxy` where the proxy is the tool or what a wrapper names,
    and as a ``ValueError`` where it is the function of a partial or of a method
    (:func:`_refusal_of`); 0.16.0 passed both on as they were. An exception that is not
    an ``Exception`` is passed on: ``KeyboardInterrupt``, and what an audit hook raises
    to stop the process. The consequence: any ``Exception`` raised while the walk
    reads, one from a fault of this module's own included, is reported as a
    ``ValueError`` refusal whose message names the callable's hooks, with the original
    as its ``__cause__``; but for a ``ValueError`` or ``TypeError``, which keeps its
    class. Since 0.18.0 a plain one (``inspect.signature``'s, or the callable's code's)
    is raised again in words of the kernel's own, which hold no value, with the original
    as its ``__cause__`` (:func:`_value_free`). Not converted: one of a SUBCLASS of
    either, which only the callable's own code raises (a ``__wrapped__`` property that
    raises a class of its own): it is passed on with its own words, a value among them,
    because another class would change what this function raises. :func:`judge_tool`
    and :func:`refusal_reason` convert that one too: a gate that shows the walk's words
    to anyone takes them from those, and never formats a ``__cause__`` into what it
    shows.

    The levels are returned in the order of each callable's own parameters, and the
    walk does not judge that order: a caller that passes arguments by position holds
    each level to the order it passes them in. A wrapper a callable only HOLDS is in no
    level returned, so its order is judged here (:func:`_refuse_hidden_wrapper`).

    :class:`UnreadCache` is a :class:`HiddenWrapper`. The ``ValueError`` for a callable
    object whose class defines ``__get__`` (``inspect.signature`` shows no signature for
    one) says that cause and what to do.

    Each of these refusals is exact and narrow: it finds one shape and states the rest
    as limits (:func:`_refuse_hidden_wrapper`, :func:`_refuse_call_time_dispatch`,
    :func:`_refuse_partialmethod`, :func:`_rebound`, :func:`_cache_calls`). The two that
    read what a callable HOLDS (a hidden wrapper, a dispatcher) read it without running
    any of it. A wrapper a callable holds is judged by the rule and the code that judge
    the levels returned here (:func:`_argument_of_its_own`), so it gets the verdict it
    would get read directly. The callables on the way themselves are read as before, by
    attribute lookup.
    """
    return _reached(func, skip, None)


def reached_callables(func: Any, skip: Tuple[str, ...] = ()) -> List[Any]:
    """The callables whose parameters :func:`reached_parameters` returns, in the same
    order, ``func`` first: ``reached_parameters(func)[n]`` is the parameters of
    ``reached_callables(func)[n]`` (:func:`own_parameters` of it).

    For a gate that has a question of its own for each callable a call reaches, or lays
    rules of its own beside the levels: this is the kernel's walk, so such a gate needs
    no walk of its own to keep in step with it. A walk written beside the kernel's has
    twice fallen behind it: one that followed ``__wrapped__`` alone never stood on what
    a cache named again calls, and one that counted its own callables against the
    kernel's levels refused a stack once the kernel read one more level of it.

    Each callable is as the walk binds it: what a method's function hands the call to is
    a method of the same object, and what a ``functools.partial``'s function hands it to
    is a partial of the same arguments, so the parameters are those left once the bound
    arguments are taken. A callable the walk only steps through is not listed, because
    it has no level: the function of a method or of a partial, read through the method
    or the partial, and a ``functools.lru_cache`` wrapper's function where the cache is
    read as it. What a callable only HOLDS is not listed either.

    The same walk, with the same refusals: raises what :func:`reached_parameters`
    raises for ``func``, and returns only where that returns. ``skip`` is as there."""
    stood: List[Any] = []
    _reached(func, skip, None, None, stood)
    return stood


def _reached(
    func: Any,
    skip: Any,
    declared: Any,
    proxied: Optional[List[str]] = None,
    stood: Optional[List[Any]] = None,
    judged: Any = None,
) -> List[Any]:
    """:func:`reached_parameters`, for a caller that has read what ``func`` declares.
    With ``proxied``, a proxy on the way is noted there, by its reason, and the levels
    are returned, for a caller that judges them first and refuses the proxy after
    (:func:`unsupported_signature`); without it, :class:`ProxiedCallable` is raised.
    With ``stood``, each callable a level is read from is added to it, in the order of
    the levels (:func:`reached_callables`). With ``judged`` (:func:`judge_tool`, since
    0.18.0), a namespace: the walk is put on it as ``walk``, and each refusal noted in
    ``proxied`` by its reason is added to its ``refusals`` as the exception itself.
    Without it the walk is what it was in 0.17.2."""
    walk = _walk(func, declared)
    if judged is not None:
        judged.walk = walk
    try:
        return _walked(func, skip, walk, proxied, stood, judged)
    except (DeclaredSignature, TypeError, ValueError) as raised:
        safe = _value_free(raised)  # the words of a foreign error stay out (since 0.18.0)
        if safe is raised:
            raise
        raise safe from raised
    except Exception as raised:  # noqa: BLE001, the code of a callable on the way raised
        raise _refusal_of(raised, [func, *walk.stood]) from raised


def _walked(
    func: Any, skip: Any, walk: Any, proxied: Any, stood: Any, judged: Any = None
) -> List[Any]:
    """:func:`_reached`, before what the code of a callable on the way raises is turned
    into a refusal (:func:`_refusal_of`)."""
    found = walk.found
    found.append(own_parameters(func))
    if stood is not None:
        stood.append(func)
    pending = _next_callables(func, walk)
    for _ in range(_DEPTH):
        if not pending:
            hidden = _refuse_hidden_wrapper(walk, skip)
            levels = [_read_level(level) for level in found] + hidden
            _refuse_kept_by_name(walk, levels)
            if walk.named_levels:
                # 0.17.2: with the held wrappers only its rule finds, refused after every
                # refusal 0.17.1 makes
                try:
                    _refuse_kept_by_name(walk, levels + walk.named_levels)
                except BoundArgumentKept as refused:
                    walk.named.append(refused)
            if walk.proxied is not None:
                # after whatever else refuses the tool says so: behind a proxy the walk
                # read by names alone, and what it read proves nothing
                if proxied is None:
                    raise walk.proxied
                proxied.append(str(walk.proxied))
                if judged is not None:
                    judged.refusals.append(walk.proxied)
            # what 0.17.1 refuses that 0.17.0 read, last of all: a bound argument a wrapper
            # may keep, which a call by position would run shifted (:func:`_rebound`,
            # :func:`_held_renamed`); and after it what 0.17.2 refuses that 0.17.1 read: a
            # held wrapper judged whatever its ``__wrapped__`` reaches
            walk.late.extend(walk.named)
            if walk.late:
                if proxied is None:
                    raise walk.late[0]
                proxied.append(str(walk.late[0]))
                if judged is not None:
                    judged.refusals.append(walk.late[0])
            return found
        current = pending.pop()
        found.append(own_parameters(current))
        if stood is not None:
            stood.append(current)
        pending.extend(_next_callables(current, walk))
    raise ValueError("too many wrappers to inspect")


# --- 0.18.0: one reading of a tool, for every gate ------------------------------------------
#
# What follows is :func:`judge_tool` and what it asks beyond the walk. Each framework gate
# used to ask some of it in a copy of its own (a bound object past a wrapper, a wrapper's
# kinds, a held wrapper that names an object's place), and the copies drifted. The rules
# are the union of those copies: a tool any of them refused is refused here. Nothing below
# runs where :func:`judge_tool` is not called: the walk the existing functions make is the
# walk of 0.17.2, and their verdicts are its verdicts.

#: A framework passes each judged value by keyword: every parameter a keyword can fill
#: goes by keyword, except a positional-only one and, where the function takes ``*args``,
#: every parameter before it, which go by position. That is the least Python allows.
KEYWORD: str = "keyword"

#: A framework passes each judged value by position: every parameter before the first
#: ``*args``, keyword-only parameter or ``**kwargs``, in the order the signature shows,
#: and the rest by keyword.
POSITION: str = "position"


class ObjectDropped(BoundArgumentKept):
    """A value bound by position on the way to the code that runs (the object of a
    method, a positional argument of a ``functools.partial``) goes to a wrapper whose
    signature cannot show whether it hands the value on, where a wrapper that keeps it
    would make the call run with a value no policy judged, or with each value one
    parameter off. Raised by :func:`judge_tool` alone (rules R1 to R5b and L there), never by
    the walk. A subclass of :class:`BoundArgumentKept`, so a gate that refuses that one
    refuses this.

    ``place`` is the name the function has for the place the bound value fills,
    ``names`` the parameters a call can pass on by position after it, ``filled`` the
    parameter a wrapper that keeps the value leaves to a default; each None or empty
    where it does not apply. Names only, never a value. Refused although it runs
    correctly: a wrapper of the same signature that hands the value on.

    Since 0.18.2 rule L raises it for the arguments a framework passes by position ahead
    of the judged ones (``leading``): ``place`` is then the function's name for the last
    of their places, where a wrapper that leaves one of them out puts the first value it
    hands on."""

    #: The name the function has for the place the bound value fills, or None.
    place: Optional[str] = None
    #: The parameters a call can pass on by position after the bound value.
    names: Tuple[str, ...] = ()
    #: The parameter a wrapper that keeps the value leaves to its default, or None.
    filled: Optional[str] = None

    def __init__(
        self,
        *args: Any,
        place: Optional[str] = None,
        names: Any = (),
        filled: Optional[str] = None,
    ) -> None:
        super().__init__(*args)
        self.place, self.names, self.filled = place, tuple(names), filled


class KindDiffers(ValueError):
    """A wrapper on the way to the function a tool runs takes a parameter of that
    function under another kind, order or default than the function's, takes one the
    function does not have, or leaves one out, so a call can bind otherwise at the
    wrapper than at the function, and whether its body puts each value back cannot be
    read. Raised by :func:`judge_tool` alone (rule K there). ``parameter`` names the
    parameter found, or is None. Refused although it runs correctly: such a wrapper
    whose body hands each value on in the function's place for it."""

    #: The parameter the wrapper takes otherwise than the function, or None.
    parameter: Optional[str] = None

    def __init__(self, *args: Any, parameter: Optional[str] = None) -> None:
        super().__init__(*args)
        self.parameter = parameter


class HeldObjectDropped(HiddenWrapper):
    """A callable on the way holds a ``functools.wraps`` wrapper (one that names what it
    wraps as ``__wrapped__`` in its own dictionary, whatever it names) whose leading
    places take the names the function has for an argument bound on the way (the object
    of a method, the positional arguments of a ``functools.partial``, the arguments a
    framework passes ahead of the judged ones), and that names a parameter after them.
    Whether it hands the bound argument on, or passes the values it names on without it,
    cannot be read from its signature. Raised by :func:`judge_tool` alone (rule H
    there). A subclass of :class:`HiddenWrapper`. Refused although it runs correctly:
    such a held wrapper that hands the argument on, and a decorator whose body only names
    one."""


class UnjudgedParameter(ValueError):
    """A parameter of the tool itself cannot be judged by name: it is variadic, it is
    positional-only, it is not annotated with a supported data type, or its default is
    outside the JSON domain. The message is what :func:`unsupported_signature` says of
    it. Raised by :func:`judge_tool` with ``by_name``. ``parameter`` names it."""

    #: The parameter of the tool that cannot be judged by name, or None.
    parameter: Optional[str] = None

    def __init__(self, *args: Any, parameter: Optional[str] = None) -> None:
        super().__init__(*args)
        self.parameter = parameter


#: How every reason :func:`refusal_reason` gives ends: why calling the refused function
#: from a plain function does not remove the cause.
_BODY_NOT_READ = (
    "A plain function that calls the refused one does not remove the cause: " + _PLAIN_BODY + "."
)

_CALL_STYLE = "the call style is not KEYWORD, POSITION or None"

_LEADING = "the count of leading arguments is not an integer of 0 or more"

_NO_LEADING_PLACE = (
    "the tool shows fewer positional parameters than the arguments a framework passes "
    "ahead of the judged ones"
)

_CHECKS_OFF = (
    "the walk's checks are off in this process (`functools.partial` or the "
    "`functools.lru_cache` wrapper was not the standard library's own at the first "
    "walk), so what a callable on the way holds is not read, and a held wrapper that "
    "takes an argument bound on the way cannot be found; every tool is refused while the "
    "checks are off"
)

_UNINSPECTABLE_TOOL = "its signature cannot be inspected"

_PARTIAL_HINTS = (
    "the tool is a `functools.partial`, and the types of its parameters cannot be read from one"
)

_PARTIAL_ARGUMENTS = (
    "a `functools.partial` on the way binds arguments its function does not take (a "
    "keyword it has no parameter for, or more positional arguments than it has places), "
    "so `inspect.signature` cannot read it; bind only arguments the function takes"
)

#: In place of the words of a ``ValueError`` or ``TypeError`` the kernel did not write
#: (:func:`_value_free`), by its class.
_FOREIGN = {
    ValueError: (
        "a callable on the way cannot be read: `inspect.signature`, or the callable's own "
        "code, raised a `ValueError`, whose words are not passed on, since they can hold a "
        "value or the callable's representation"
    ),
    TypeError: (
        "a callable on the way cannot be read: `inspect.signature`, or the callable's own "
        "code, raised a `TypeError`, whose words are not passed on, since they can hold a "
        "value or the callable's representation"
    ),
}


def _kernel_texts() -> frozenset:
    """The words of every plain ``ValueError`` and ``TypeError`` this module raises: each
    names a cause, and no value."""
    return frozenset(
        {
            _RAISED_WHEN_READ,
            _DESCRIPTOR,
            _UNLISTED,
            "too many wrappers to inspect",
            "a class is not inspected as a callable",
            "not a `functools.lru_cache` wrapper",
            "a declared signature cannot be looked for",
            "the module globals a wrapper names cannot be read",
            "its callable object's `__call__` is not a plain method",
            "too many callables to read",
            _CALL_STYLE,
            _LEADING,
            _NO_LEADING_PLACE,
            _UNINSPECTABLE_TOOL,
            _PARTIAL_HINTS,
            _PARTIAL_ARGUMENTS,
            *_FOREIGN.values(),
        }
    )


def _value_free(raised: Any) -> Any:
    """``raised`` itself where its words are the kernel's own; otherwise, for a plain
    ``ValueError`` or ``TypeError`` (``inspect.signature``'s, the callable's own code's),
    a new one of the same class whose words name the cause and hold no value, with
    ``raised`` as its ``__cause__``. Python's words for a ``functools.partial`` that binds
    arguments its function does not take repeat the partial's representation, and with
    it the values bound and the address of the function; other words can hold anything.
    A refusal of a class of this module's own is passed through: its words are the
    kernel's, and name parameters, never a value. So is a ``ValueError`` or
    ``TypeError`` of another subclass, which only a callable's own code raises: another
    class would change what the walk raises (:func:`reached_parameters` says so);
    :func:`_as_refusal` converts it for :func:`judge_tool` and :func:`refusal_reason`."""
    if type(raised) is not ValueError and type(raised) is not TypeError:
        return raised
    words = raised.args[0] if len(raised.args) == 1 and type(raised.args[0]) is str else None
    if words is not None and words in _kernel_texts():
        return raised
    if type(raised) is ValueError and words is not None and words.startswith("partial object "):
        safe: Exception = ValueError(_PARTIAL_ARGUMENTS)
    else:
        safe = type(raised)(_FOREIGN[type(raised)])
    safe.__cause__ = raised
    return safe


def _as_refusal(raised: Exception) -> Exception:
    """What :func:`judge_tool` returns for an ``Exception`` it caught: a refusal of this
    module's own as it is; a plain ``ValueError`` or ``TypeError`` with words of its own
    (:func:`_value_free`); anything else as the ``ValueError`` the walk raises for what a
    callable's code raised (:func:`_refusal_of`), with it as the ``__cause__``."""
    if type(raised).__module__ == __name__:
        return raised
    if type(raised) is ValueError or type(raised) is TypeError:
        return _value_free(raised)
    safe = _refusal_of(raised, ())
    safe.__cause__ = raised
    return safe


#: How many callables :func:`_steps_of` lists before the tool is refused as it stands:
#: far more than the walk reads (32 levels, each a method, its function, a partial and
#: what they wrap at most).
_STEPS = 256


def _positional(parameter: Any) -> bool:
    """Whether an argument passed by position can fill ``parameter``."""
    return parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)


def _variadic(parameter: Any) -> bool:
    """Whether ``parameter`` is ``*args`` or ``**kwargs``."""
    return parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)


def judge_tool(
    func: Any,
    skip: Tuple[str, ...] = (),
    *,
    call_style: Optional[str] = None,
    leading: int = 0,
    by_name: bool = False,
) -> Optional[Tuple[Exception, str]]:
    """None where a gate can judge a call to ``func``; otherwise ``(refusal, reason)``:
    the refusal as an instance of its class (one of the walk's, one of
    :class:`ObjectDropped`, :class:`KindDiffers`, :class:`HeldObjectDropped` and
    :class:`UnjudgedParameter`, or the plain ``ValueError`` or ``TypeError`` the walk
    raises for a descriptor, a stack too deep or a callable whose code raised), and the
    full reason, :func:`refusal_reason` of it at ``call_style``.

    ``skip`` names the parameters the framework injects itself, as for
    :func:`unsupported_signature`. ``call_style`` is how the framework passes the judged
    values: :data:`KEYWORD`, :data:`POSITION`, or None where either can be, which asks
    the rules of both and states the consequence of each. ``leading`` counts the
    arguments the framework passes by position ahead of the judged ones (a run context).
    ``by_name`` asks first what :func:`unsupported_signature` asks of the tool, in its
    order: a parameter of the tool's own that is variadic, positional-only, not annotated
    with a supported data type or with a default outside the JSON domain
    (:class:`UnjudgedParameter`; the ``leading`` ones are not asked), and a parameter of
    a wrapper the walk reads that the tool does not declare, or that a forwarding wrapper
    takes beside the function (:class:`KindDiffers`).

    One walk of the tool (:func:`reached_parameters`, whose refusals come first, with the
    class and the reason they have there), and then the rules below, in this order, for
    each callable a call passes through (:func:`_steps_of`). For each bound method ``M``
    among them and among the callables the walk reads: ``U`` is the walk of
    ``M.__func__`` with the object unbound, ``F`` its innermost level, ``later`` the
    positional parameters of ``F`` after its first; ``N`` is the most named parameters
    (any kind but ``*args`` and ``**kwargs``) of any level but the innermost of the
    tool's walk, and of the walk under each ``functools.partial`` with keywords read
    without it, leaving out the level of a cache that calls the function it names;
    ``B`` is the values every callable on the way binds by position (one for a method,
    the positional arguments of a partial); ``R = max(N, leading) + B - 1``.

    - R0: ``U`` raises: refused with that refusal.
    - Where some level of ``U`` but ``F`` (a cache's included) has a positional
      parameter: R1, ``F``'s first parameter is not positional or has a default; R2, a
      parameter of ``F`` after its first is ``*args`` or positional-only.
    - Where some level of ``U`` but ``F`` and but a cache that calls what it names has a
      positional parameter: R3, ``r = min(R, len(later))`` is more than 0 and
      ``later[r - 1]`` has a default; R4, ``R`` is more than ``len(later)`` and a
      keyword-only parameter of ``F`` has a default; and such a level takes a parameter
      of ``F`` under another kind (:class:`KindDiffers`).
    - R5a, every call style, for a ``functools.partial`` that binds by position: it
      carries a ``__wrapped__``; a level under it, down to the function, names a
      parameter (only ``(*args, **kwargs)`` wrappers and further partials may stand
      there); it binds a positional-only parameter of a function that takes
      ``**kwargs``.
    - R5b, :data:`POSITION` and None only: a method or a positional partial over a
      wrapper (it names ``__wrapped__``) whose shown signature has, in a bound place, a
      name other than ``self`` or ``cls``.
    - K (:class:`KindDiffers`), every wrapper of the tool's walk, and of the walk under
      each partial with keywords, held to the innermost function with the first
      ``leading`` positional parameters of each level read as the function's for that
      place: a name the function does not have, a default not the function's own, a
      fixed signature that leaves a parameter of the function out or takes them in
      another order or kind, a forwarding wrapper that names a parameter with a default
      or over a function that takes ``*args`` or a positional-only parameter, or that
      forwards ``*args`` naming fewer positional places than a wrapper above it; a
      keyword a partial binds that names a positional-only parameter; and a level that
      names a parameter and is not, name for name and kind for kind, the signature the
      tool shows, the names in ``skip`` left out of both and the ``leading`` places kept
      in both: a decorator that names a run context and forwards the rest (``def
      wrapper(ctx, *args, **kwargs)``), under that name or another, is refused, as one
      adapter's own rule refused it before 0.18.0, although it runs correctly.
    - H (:class:`HeldObjectDropped`): what every callable the walk stands on or steps
      through holds (:func:`_refuse_held_dropping`), where a held ``functools.wraps``
      wrapper takes in its leading places the names the function has for an argument
      bound on the way, and names a parameter after them; and a held wrapper whose
      parameters cannot be read from a code object; past 512 held callables in one walk,
      the tool is refused as it stands.
    - L (:class:`ObjectDropped`), every call style, where ``leading`` is more than 0 and
      a level of the tool's walk but the innermost and but a cache that calls what it
      names has a positional parameter: rules R3 and R4 asked of the ``leading``
      arguments as of a method's object, with ``F`` the innermost level of the tool's
      walk and ``later`` its positional parameters after the first ``leading``. With
      ``r = min(R - leading + 1, len(later))``: refused where ``r`` is more than 0 and
      ``later[r - 1]`` has a default, or where ``R - leading + 1`` is more than
      ``len(later)`` and a keyword-only parameter of ``F`` has a default. A wrapper that
      restates the function's parameters, the context's place with them (``def
      wrapper(ctx, table, limit=10)``), may pass the judged values on without the
      context, each then one place off and the last at its default; it is refused
      whichever it does, and one that hands the context on is refused too, although it
      runs correctly.

    What each framework route passes (its call style, its leading arguments, and
    ``by_name``) is wiring the adapter owns; ``tests/test_adapter_conformance.py`` names
    it for each route. A route whose adapter refused a variadic parameter of the tool
    before 0.18.0 passes ``by_name=True``: without it a plain ``def run(self, *args)``
    is read.

    Where the walk's checks are off (:func:`_prepare`), the tool is refused with a
    :class:`HiddenWrapper`: the held reading H relies on cannot be made. Reads
    signatures and what callables hold, and runs nothing of the tool. Raises nothing but
    what is not an ``Exception``."""
    refused, _ = _judgement(func, skip, call_style, leading, by_name)
    if refused is None:
        return None
    return refused, refusal_reason(refused, call_style=call_style)


def _judgement(
    func: Any, skip: Any, call_style: Any, leading: Any, by_name: bool
) -> Tuple[Optional[Exception], Optional[Tuple[Tuple[str, Any], ...]]]:
    """The one judgement of :func:`judge_tool` and :func:`judged_parameters`: ``(refusal,
    None)``, or ``(None, parameters)``, the parameters read from the signature the walk
    validated (no second reading after the verdict), as :func:`judged_parameters` gives
    them."""
    try:
        skip = tuple(skip)
        declared = _judge_tool(func, skip, call_style, leading, by_name)
    except Exception as refused:  # noqa: BLE001, every refusal is returned, not raised
        return _as_refusal(refused), None
    shown = list(declared.values())
    return None, tuple(
        (str(parameter.name), parameter.default)
        for parameter in shown[leading:]
        if parameter.name not in skip
    )


def judged_parameters(
    func: Any,
    skip: Tuple[str, ...] = (),
    *,
    call_style: Optional[str] = None,
    leading: int = 0,
    by_name: bool = False,
) -> Tuple[Tuple[str, Any], ...]:
    """The parameters a judged call of ``func`` fills, as ``(name, default)`` pairs in the
    order ``inspect.signature`` shows them, less ``skip`` and the ``leading`` ones: the
    default is the one the call runs with where the call leaves the parameter out, and
    ``inspect.Parameter.empty`` where it has none. It is the default the signature shows,
    which rule K of :func:`judge_tool` holds every level to (a wrapper whose default
    differs is refused). A gate completes the judged arguments from these alone, and
    reads no signature for it. ``*args`` and ``**kwargs`` are among them, under their
    names, with no default. It takes the arguments :func:`judge_tool` takes and makes the
    same one judgement: it returns where that reads the tool, read from the signature
    the walk validated, and raises the refusal it would return where it refuses."""
    refused, parameters = _judgement(func, skip, call_style, leading, by_name)
    if refused is not None:
        raise refused
    assert parameters is not None
    return parameters


def _judge_tool(func: Any, skip: Any, call_style: Any, leading: Any, by_name: bool) -> Any:
    """:func:`judge_tool`, raising its refusal; where it reads the tool, the parameters
    the tool shows, as the walk validated them."""
    if call_style is not None and not (
        type(call_style) is str and call_style in (KEYWORD, POSITION)
    ):
        raise ValueError(_CALL_STYLE)
    if type(leading) is not int or leading < 0:
        raise ValueError(_LEADING)
    stood: List[Any] = []
    judged = types.SimpleNamespace(walk=None, refusals=[])
    if by_name:
        _refuse_by_name(func, skip, leading, stood, judged)
    else:
        _reached(func, skip, None, None, stood, judged)
    walk = judged.walk
    if not walk.checked:
        raise HiddenWrapper(_CHECKS_OFF)
    declared = _declared(walk)
    if declared is None:
        raise TypeError(_UNINSPECTABLE_TOOL)
    shown = list(declared.values())
    if len(shown) < leading or not all(_positional(each) for each in shown[:leading]):
        raise TypeError(_NO_LEADING_PLACE)
    try:
        _refuse_by_the_rule(func, skip, call_style, leading, walk, stood, declared)
    except (DeclaredSignature, TypeError, ValueError):
        raise
    except Exception as raised:  # noqa: BLE001, the code of a callable on the way raised
        # as the walk turns it into a refusal (:func:`_refusal_of`)
        raise _refusal_of(raised, [func, *walk.stood]) from raised
    return declared


def _refuse_by_name(func: Any, skip: Any, leading: int, stood: Any, judged: Any) -> None:
    """What :func:`unsupported_signature` refuses, raised as a refusal in its order."""
    try:
        parameters = inspect.signature(func).parameters
        hints = typing.get_type_hints(func, include_extras=True)
    except Exception as raised:  # noqa: BLE001, an uninspectable callable cannot be judged
        try:
            own_parameters(func)
        except PartialMethodSignature:
            raise
        except Exception as other:  # noqa: BLE001, uninspectable either way
            if _a_descriptor(other):
                raise
        if isinstance(func, functools.partial):
            raise TypeError(_PARTIAL_HINTS) from raised
        raise TypeError(_UNINSPECTABLE_TOOL) from raised
    failed: Optional[Exception] = None
    proxied: List[str] = []
    reached: List[Any] = []
    try:
        reached = _reached(func, skip, parameters, proxied, stood, judged)
    except PartialMethodSignature:
        raise
    except Exception as raised:  # noqa: BLE001, raised below, after the parameters
        failed = raised
    for index, (name, parameter) in enumerate(parameters.items()):
        if name in skip or index < leading:
            continue
        annotation = hints.get(name, parameter.empty)
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            raise UnjudgedParameter(
                f"`{name}` is variadic; every argument the tool receives must be judged by name",
                parameter=name,
            )
        if parameter.kind is parameter.POSITIONAL_ONLY:
            raise UnjudgedParameter(
                f"`{name}` is positional-only and cannot be judged by name", parameter=name
            )
        if not supported_annotation(annotation):
            raise UnjudgedParameter(
                f"`{name}` is not annotated with a supported data type", parameter=name
            )
        if parameter.default is not parameter.empty and not json_data(parameter.default):
            raise UnjudgedParameter(
                f"`{name}` has a default outside the JSON domain", parameter=name
            )
    if failed is not None:
        raise failed
    found = _argument_found([_read_level(level) for level in reached], parameters, skip)
    if found is not None:
        raise KindDiffers(found[1], parameter=found[0])
    if judged.refusals:
        raise judged.refusals[0]


def _steps_of(function: Any) -> List[Any]:
    """Every callable a call to ``function`` passes through, by each link the walk
    follows: a method's function, a partial's function, the ``__wrapped__`` a partial
    carries in its own dictionary, the ``__call__`` of a subclass of
    ``functools.partial``, ``__wrapped__``, what a ``functools.lru_cache`` wrapper calls
    where that is not what it names, and a callable object's ``__call__`` bound to the
    object. A callable the walk reads and the function of each method and partial it
    binds through are among them. Raises ``ValueError`` past :data:`_STEPS` callables,
    and what :func:`_cache_target` raises."""
    found: List[Any] = []
    pending = [function]
    while pending:
        if len(found) >= _STEPS:
            raise ValueError("too many callables to read")
        step = pending.pop()
        found.append(step)
        if inspect.ismethod(step):
            pending.append(step.__func__)
        elif isinstance(step, functools.partial):
            pending.append(step.func)
            own = getattr(step, "__dict__", None)
            carried = _entry(own, "__wrapped__") if type(own) is dict else _MISSING
            if carried is not _MISSING and carried is not None:
                pending.append(carried)
            call = inspect.getattr_static(type(step), "__call__", None)
            if inspect.isfunction(call):
                pending.append(types.MethodType(call, step))
        else:
            wrapped = getattr(step, "__wrapped__", None)
            if wrapped is not None:
                pending.append(wrapped)
            if type(step) is _PASS_THROUGH[0]:
                called = _cache_target(step)
                if called is not wrapped:
                    pending.append(called)
            if not (inspect.isfunction(step) or inspect.isbuiltin(step) or isinstance(step, type)):
                call = inspect.getattr_static(type(step), "__call__", None)
                if inspect.isfunction(call):
                    pending.append(types.MethodType(call, step))
    return found


def _view(function: Any) -> Tuple[List[Any], List[Any]]:
    """The levels of the walk of ``function`` read on its own, and beside each the
    callable it is the level of. Raises what the walk raises."""
    stood: List[Any] = []
    levels = _reached(function, (), None, None, stood)
    return levels, stood


def _cache_copy(callable_: Any) -> bool:
    """Whether the level of ``callable_`` is a copy of the one under it: a
    ``functools.lru_cache`` wrapper that calls the function it names, bound to an object
    or not. One whose function cannot be told counts as a wrapper."""
    for _ in range(_DEPTH):
        if not inspect.ismethod(callable_):
            break
        callable_ = callable_.__func__
    if not isinstance(callable_, _PASS_THROUGH):
        return False
    try:
        return bool(_cache_target(callable_) is getattr(callable_, "__wrapped__", None))
    except Exception:  # noqa: BLE001, a cache that cannot be told counts as a wrapper
        return False


def _written(levels: List[Any], callables: List[Any]) -> List[Any]:
    """The levels of the callables with parameters of their own: a cache's level that
    copies the one under it is left out (:func:`_cache_copy`)."""
    return [level for level, each in zip(levels, callables) if not _cache_copy(each)]


def _binds(step: Any) -> int:
    """How many values ``step`` hands in by position: the positional arguments of a
    ``functools.partial``, the object of a bound method."""
    if isinstance(step, functools.partial):
        return len(step.args)
    return 1 if inspect.ismethod(step) else 0


def _refuse_by_the_rule(
    func: Any, skip: Any, call_style: Any, leading: int, walk: Any, stood: Any, declared: Any
) -> None:
    """The rules :func:`judge_tool` asks after the walk, in its order."""
    found = walk.found
    steps = _steps_of(func)
    keyword_views = {
        index: _view(step.func)
        for index, step in enumerate(steps)
        if isinstance(step, functools.partial) and step.keywords
    }
    most = max(
        (
            sum(not _variadic(parameter) for parameter in level.values())
            for levels, callables in ((found, stood), *keyword_views.values())
            for level in _written(levels, callables)[:-1]
        ),
        default=0,
    )
    reach = max(most, leading) + sum(map(_binds, steps)) - 1
    asked: List[Any] = []
    for index, step in enumerate(steps):
        if isinstance(step, functools.partial) and step.args:
            _refuse_bound_over_a_wrapper(step)
        if inspect.ismethod(step) and not any(step.__func__ is each for each in asked):
            asked.append(step.__func__)
            _refuse_object_dropped(step, reach)
        if call_style != KEYWORD:
            _refuse_kept_receiver(step)
        if index in keyword_views:
            under = keyword_views[index][0]
            _refuse_keyword_past_a_parameter(step, under)
            _refuse_opaque(under, leading)
    for callable_ in stood:
        if inspect.ismethod(callable_) and not any(callable_.__func__ is each for each in asked):
            asked.append(callable_.__func__)
            _refuse_object_dropped(callable_, reach)
        if call_style != KEYWORD:
            _refuse_kept_receiver(callable_)
    _refuse_opaque(found, leading)
    _refuse_another_level(found, declared, skip)
    _refuse_held_dropping(func, steps, stood, walk, leading)
    if leading:
        _refuse_leading_dropped(found, stood, leading, reach)


_UNDER_A_METHOD = (
    "a decorator on the method this tool runs names a positional parameter of its own, "
    "past which the method's object goes by position into the place of `{place}`"
)

_OBJECT_REMEDY = (
    "Write the decorator's wrapper with `*args` and `**kwargs` after the object and hand "
    "them on with it (`def wrapper(self, *args, **kwargs): return fn(self, *args, "
    "**kwargs)`), or register the method without that decorator"
)

_OBJECT_UNPLACED = (
    _UNDER_A_METHOD + ", and the method's function {how}, so whether the object reaches "
    "`{place}` or the function runs on another value there depends on the wrapper's "
    "body, which cannot be read. " + _OBJECT_REMEDY
)

_OBJECT_PAST_A_WRAPPER = (
    _UNDER_A_METHOD + ", and a call can pass values on by position after it ({names}). "
    "Whether the wrapper hands the object on, or passes those values on by position "
    "without it, cannot be read from its signature: in the second case each value runs "
    "one parameter off (the first as `{place}`), and `{filled}`, {left}, a value no "
    "policy judged. So the tool is refused, whichever the wrapper does; a wrapper that "
    "hands the object on is refused too, although it runs correctly. " + _OBJECT_REMEDY
)

_KIND_UNDER_A_METHOD = (
    "a wrapper on the way to a method takes `{name}` as a {theirs} parameter where the "
    "method's function takes it as a {kind} one, so the wrapper can be handed it by name "
    "and pass it on by position, into another place than the one it was judged for, and "
    "whether it does depends on the wrapper's body, which cannot be read. Give the "
    "wrapper the function's parameters with the function's own kinds, or only `*args` and "
    "`**kwargs`"
)


def _quoted(names: Any) -> str:
    return ", ".join(f"`{name}`" for name in names)


def _refuse_object_dropped(method: Any, reach: int) -> None:
    """Rules R0 to R4 of :func:`judge_tool`, and the kinds of the levels that can keep
    the object, for one bound method on the way."""
    under, callables = _view(method.__func__)  # R0: what this raises refuses the tool
    if not under:
        return
    inner = list(under[-1].values())
    if inner and any(_positional(each) for level in under[:-1] for each in level.values()):
        first = inner[0]
        if not _positional(first) or first.default is not first.empty:
            how = "takes it with a default, or not by position"
            raise ObjectDropped(
                _OBJECT_UNPLACED.format(place=first.name, how=how), place=first.name
            )
        for parameter in inner[1:]:
            if parameter.kind in (parameter.VAR_POSITIONAL, parameter.POSITIONAL_ONLY):
                how = f"takes `{parameter.name}` by position after it as well"
                raise ObjectDropped(
                    _OBJECT_UNPLACED.format(place=first.name, how=how),
                    place=first.name,
                    names=(parameter.name,),
                )
    keepers = _written(under, callables)[:-1]
    if not any(_positional(each) for level in keepers for each in level.values()):
        return
    if not inner:
        return
    place = inner[0].name
    later = [parameter for parameter in inner[1:] if _positional(parameter)]
    shifted = min(reach, len(later))
    if shifted > 0 and later[shifted - 1].default is not inspect.Parameter.empty:
        names = [parameter.name for parameter in later[:shifted]]
        filled = later[shifted - 1].name
        raise ObjectDropped(
            _OBJECT_PAST_A_WRAPPER.format(
                place=place,
                names=_quoted(names),
                filled=filled,
                left="which has a default, runs at it",
            ),
            place=place,
            names=names,
            filled=filled,
        )
    if reach > len(later):
        for parameter in inner[1:]:
            if (
                parameter.kind is parameter.KEYWORD_ONLY
                and parameter.default is not parameter.empty
            ):
                names = [each.name for each in later]
                left = "a keyword-only parameter with a default, runs at its default"
                raise ObjectDropped(
                    _OBJECT_PAST_A_WRAPPER.format(
                        place=place,
                        names=_quoted(names) or "none",
                        filled=parameter.name,
                        left=left,
                    ),
                    place=place,
                    names=names,
                    filled=parameter.name,
                )
    theirs = {parameter.name: parameter for parameter in inner}
    for level in keepers:
        for parameter in level.values():
            other = theirs.get(parameter.name)
            if other is None or _variadic(parameter) or parameter.kind is other.kind:
                continue
            raise KindDiffers(
                _KIND_UNDER_A_METHOD.format(
                    name=parameter.name,
                    theirs=parameter.kind.description,
                    kind=other.kind.description,
                ),
                parameter=parameter.name,
            )


_UNDER_A_LEADING = (
    "a wrapper on the way to the function this tool runs names a positional parameter of "
    "its own, and the framework passes {count} by position ahead of the judged values, "
    "into the place of {places}"
)

_LEADING_REMEDY = (
    "Write the decorator's wrapper with `*args` and `**kwargs` alone and hand them all on "
    "(`def wrapper(*args, **kwargs): return fn(*args, **kwargs)`), or register the "
    "function without that decorator"
)

_LEADING_OFF = (
    "each value runs one parameter off for each argument left out (the first as `{place}` "
    "where one is)"
)

_LEADING_PAST_A_WRAPPER = (
    _UNDER_A_LEADING + ", and a call can pass values on by position after {them} "
    "({names}). Whether the wrapper hands {it} on, or passes those values on by position "
    "without {it}, cannot be read from its signature: in the second case "
    + _LEADING_OFF
    + ", and `{filled}`, {left}, a value no policy judged. So the tool is refused, "
    "whichever the wrapper does; a wrapper that hands {it} on is refused too, although it "
    "runs correctly. " + _LEADING_REMEDY
)


def _refuse_leading_dropped(
    levels: List[Any], callables: List[Any], leading: int, reach: int
) -> None:
    """Rule L of :func:`judge_tool`: rules R3 and R4 asked of the ``leading`` arguments a
    framework passes by position ahead of the judged values, as they are asked of a
    method's object, over the tool's own walk (``levels``, beside each the callable it is
    the level of). A level that copies the one under it (a cache that calls what it
    names) cannot leave an argument out, and is not asked."""
    if not levels:
        return
    keepers = _written(levels, callables)[:-1]
    if not any(_positional(each) for level in keepers for each in level.values()):
        return
    inner = list(levels[-1].values())
    if len(inner) < leading or not all(map(_positional, inner[:leading])):
        return  # the shown signature has the places (``_NO_LEADING_PLACE``); rule K holds
    places = [parameter.name for parameter in inner[:leading]]
    words = {
        "count": "an argument" if leading == 1 else f"{leading} arguments",
        "places": _quoted(places),
        "them": "it" if leading == 1 else "them",
        "it": "that argument" if leading == 1 else "those arguments",
        "place": places[-1],
    }
    later = [parameter for parameter in inner[leading:] if _positional(parameter)]
    passed = reach - leading + 1
    shifted = min(passed, len(later))
    if shifted > 0 and later[shifted - 1].default is not inspect.Parameter.empty:
        names = [parameter.name for parameter in later[:shifted]]
        filled = later[shifted - 1].name
        raise ObjectDropped(
            _LEADING_PAST_A_WRAPPER.format(
                names=_quoted(names), filled=filled, left="which has a default, runs at it", **words
            ),
            place=places[-1],
            names=names,
            filled=filled,
        )
    if passed > len(later):
        for parameter in inner[leading:]:
            if (
                parameter.kind is parameter.KEYWORD_ONLY
                and parameter.default is not parameter.empty
            ):
                names = [each.name for each in later]
                left = "a keyword-only parameter with a default, runs at its default"
                raise ObjectDropped(
                    _LEADING_PAST_A_WRAPPER.format(
                        names=_quoted(names) or "none", filled=parameter.name, left=left, **words
                    ),
                    place=places[-1],
                    names=names,
                    filled=parameter.name,
                )


_PARTIAL_NAMED = (
    "a `functools.partial` that binds a value by position was named with "
    "`functools.update_wrapper` or `functools.wraps`, which makes `inspect.signature` read "
    "past the partial to the function under it: the value the partial binds is not in the "
    "signature a framework reads the tool's parameters from; set `__name__` and "
    "`__qualname__` on the partial in place of naming it"
)

_PARTIAL_PAST_A_WRAPPER = (
    "a `functools.partial` binds a value by position past a wrapper that names a "
    "parameter (`{name}`): the partial's signature drops the leading parameter of every "
    "callable under it, so which parameter the value fills, and what each wrapper then "
    "keeps, cannot be read; bind the value by keyword, or put the partial over the "
    "function itself"
)

_PARTIAL_OVER_POSITIONAL_ONLY = (
    "a `functools.partial` binds the positional-only parameter `{name}` of a function that "
    "also takes `**kwargs`: an argument sent under that name is not refused as a "
    "duplicate, it lands in `**kwargs` while the function runs the bound value; make the "
    "parameter an ordinary one, or bind the value by keyword"
)


def _refuse_bound_over_a_wrapper(step: Any) -> None:
    """Rule R5a of :func:`judge_tool`, for a ``functools.partial`` that binds by
    position."""
    if inspect.getattr_static(step, "__wrapped__", None) is not None:
        raise ObjectDropped(_PARTIAL_NAMED)
    levels = _view(step.func)[0]
    for level in levels[:-1]:
        for parameter in level.values():
            if not _variadic(parameter):
                raise ObjectDropped(
                    _PARTIAL_PAST_A_WRAPPER.format(name=parameter.name), place=parameter.name
                )
    inner = list(levels[-1].values()) if levels else []
    takes_keywords = any(parameter.kind is parameter.VAR_KEYWORD for parameter in inner)
    # positional-only parameters come first, so the first says whether one is bound
    if inner and inner[0].kind is inspect.Parameter.POSITIONAL_ONLY and takes_keywords:
        raise ObjectDropped(
            _PARTIAL_OVER_POSITIONAL_ONLY.format(name=inner[0].name), place=inner[0].name
        )


#: The names the first parameter of a method's function goes by, which mark it as the
#: object's place (rule R5b).
_RECEIVER_NAMES = ("self", "cls")

_KEPT_RECEIVER = (
    "a wrapper on the way to the function this tool runs (it names `__wrapped__`) is "
    "handed an argument bound on the way (the object of a method, or a positional "
    "argument of a `functools.partial`) in the place of `{name}`, a parameter of the "
    "function it wraps that is not named as an object's (`self` or `cls`). Whether the "
    "wrapper hands that argument on, or drops it so that the values it is given fill the "
    "function's parameters from `{name}` on, cannot be read from its signature, so the "
    "tool is refused, whichever it does: a call that passes the judged values by "
    "position to a wrapper that drops it runs every value one parameter off (the first "
    "as `{name}`). Register the function itself, not the method or the partial that wraps "
    "it; or, where `{name}` is the object's place of a method of your own under another "
    "name, name it `self`"
)


def _refuse_kept_receiver(link: Any) -> None:
    """Rule R5b of :func:`judge_tool`, for one callable on the way."""
    if inspect.ismethod(link):
        function, bound = link.__func__, 1
    elif isinstance(link, functools.partial) and link.args:
        function, bound = link.func, len(link.args)
    else:
        return
    if getattr(function, "__wrapped__", None) is None:
        return  # not a wrapper: Python binds the arguments to its own parameters
    for parameter in list(inspect.signature(function).parameters.values())[:bound]:
        if not _positional(parameter):
            break
        if parameter.name not in _RECEIVER_NAMES:
            raise ObjectDropped(_KEPT_RECEIVER.format(name=parameter.name), place=parameter.name)


def _as_bound(levels: List[Any], leading: int) -> List[List[Any]]:
    """Each level's parameters, with the first ``leading`` positional ones read under the
    innermost function's names for those places: the framework passes them by position
    and first, so a wrapper's leading positional parameter is that argument whatever the
    wrapper calls it, unless it carries the name of another parameter of the function
    (a wrapper above can hand that one by keyword), or the wrapper has another parameter
    under the function's name for the place (then the first is a parameter of its own)."""
    rows = [list(level.values()) for level in levels]
    if not rows:
        return rows
    inner = rows[-1]
    if not (leading and len(inner) >= leading and all(map(_positional, inner[:leading]))):
        return rows
    keyword = inspect.Parameter.POSITIONAL_OR_KEYWORD
    others = {parameter.name for parameter in inner[leading:]}
    for row in rows:
        for place in range(min(leading, len(row))):
            if not _positional(row[place]) or row[place].name in others:
                continue
            rest = row[:place] + row[place + 1 :]
            if all(parameter.name != inner[place].name for parameter in rest):
                row[place] = row[place].replace(name=inner[place].name, kind=keyword)
    return rows


def _shape(parameters: List[Any]) -> List[Tuple[str, Any]]:
    return [(parameter.name, parameter.kind) for parameter in parameters]


def _same_value(left: Any, right: Any) -> bool:
    if left is right:
        return True
    try:
        return type(left) is type(right) and bool(left == right)
    except Exception:  # noqa: BLE001, a comparison that raises is not a match
        return False


def _kind_differs(parameter: Any, other: Any) -> str:
    return (
        f"takes `{parameter.name}` as a {parameter.kind.description} parameter where the "
        f"function takes it as a {other.kind.description} one, so the two can bind the same "
        "call differently"
    )


def _opaque(
    level: List[Any], inner: List[Any], most: int, own: Optional[str] = None
) -> Optional[Tuple[str, str]]:
    """What keeps a wrapper from being transparent, as the parameter and the words that
    follow "a wrapper around the function this tool runs", or None. ``level`` is the
    wrapper's parameters and ``inner`` the innermost function's (:func:`_as_bound`);
    ``most`` the most positional parameters a wrapper above this one names; ``own`` the
    wrapper's own name for its first parameter where that was read as the leading
    argument's. Transparent: a wrapper that takes only ``*args`` and ``**kwargs``; one
    that restates the function's named parameters (names, kinds and order, each with no
    default or the function's own), with a fixed signature, or restating its ``**extra``
    too over a function that takes no ``*args`` and no positional-only parameter; one
    that forwards and names parameters only where binding by name and by position cannot
    differ and a parameter it does not hand on fails the call."""
    named = [parameter for parameter in level if not _variadic(parameter)]
    if not named:
        return None

    def called(parameter: Any) -> str:
        return own if own is not None and parameter is level[0] else str(parameter.name)

    theirs = [parameter for parameter in inner if not _variadic(parameter)]
    function = {parameter.name: parameter for parameter in theirs}
    for parameter in named:
        if parameter.name not in function:
            return parameter.name, (
                f"takes `{parameter.name}`, which is not a named parameter of the function: "
                "nothing reads the value it takes, and what the function then runs with "
                "depends on the wrapper's body, which cannot be read"
            )
    empty = inspect.Parameter.empty
    forwards = len(named) != len(level)
    by_position = any(
        parameter.kind in (parameter.VAR_POSITIONAL, parameter.POSITIONAL_ONLY)
        for parameter in inner
    )
    if forwards:
        restates = _shape(level) == _shape(inner) and not by_position
    else:
        restates = _shape(named) == _shape(theirs)
    if restates:
        for parameter in named:
            if parameter.default is not empty and not _same_value(
                parameter.default, function[parameter.name].default
            ):
                return parameter.name, (
                    f"gives `{called(parameter)}` a default that is not the function's own, "
                    "so the wrapper has a value to fall back on that nothing reads"
                )
        return None
    if not forwards:
        taken = {parameter.name for parameter in named}
        for parameter in theirs:
            if parameter.name not in taken:
                return parameter.name, (
                    "has a fixed signature that leaves out the function's parameter "
                    f"`{parameter.name}`, so the function cannot be handed the value the "
                    "policy judged for it"
                )
        for parameter, other in zip(named, theirs):
            if parameter.name != other.name:
                return parameter.name, (
                    "has a fixed signature that takes the function's parameters in another "
                    f"order (`{called(parameter)}` where the function has `{other.name}`), so "
                    "a value passed on by position reaches another parameter"
                )
        differs = next((p for p in named if p.kind is not function[p.name].kind), named[0])
        return differs.name, _kind_differs(differs, function[differs.name])
    variadic = next((p for p in level if p.kind is p.VAR_POSITIONAL), None)
    if by_position:
        first = called(named[0])
        return named[0].name, (
            f"names `{first}` and also forwards, over a function that takes `*args` or a "
            "positional-only parameter: the values of such a function before its `*args`, "
            f"and its positional-only ones, are passed by position, so `{first}` can be "
            "handed another parameter's value"
        )
    for parameter in named:
        other = function[parameter.name]
        if parameter.kind is not other.kind:
            return parameter.name, _kind_differs(parameter, other)
        if parameter.default is not empty or other.default is not empty:
            first = called(parameter)
            return parameter.name, (
                f"names `{first}` and also forwards, and `{first}` has a default (the "
                "wrapper's or the function's): the wrapper may keep the value it is given "
                "while the function under it runs on a default of its own"
            )
    positional = [p for p in named if p.kind is p.POSITIONAL_OR_KEYWORD]
    ours = [p.name for p in positional]
    if variadic is not None and 0 < len(ours) < most:
        first = called(positional[0])
        return positional[0].name, (
            f"names `{first}` and also forwards positional arguments (`*{variadic.name}`), "
            "and another wrapper names more positional parameters above it: what that one "
            f"passes on by position moves into the place of `{first}` if this one does not "
            "hand it on, and the function runs with a value under another name than the "
            "policy read it under"
        )
    leading = [p.name for p in theirs if p.kind is p.POSITIONAL_OR_KEYWORD]
    for name, other_name in zip(ours, leading):
        if name != other_name:
            return name, (
                f"names `{name}` and also forwards, and `{name}` is not where the function "
                f"has it (the function has `{other_name}` there): handed on by position it "
                "reaches another parameter"
            )
    return None


_OPAQUE = (
    "a wrapper around the function this tool runs {cause}. The tool is refused whatever "
    "the wrapper's body does; one that does hand each value on in the function's place "
    "for it is refused too, although it runs correctly. Give the wrapper the function's "
    "own parameters, with the function's kinds, order and defaults, or only `*args` and "
    "`**kwargs`"
)


def _refuse_opaque(levels: List[Any], leading: int) -> None:
    """Rule K of :func:`judge_tool` for the wrappers among ``levels`` (the outermost
    first, the function last): each held against the innermost function and against the
    wrappers above it."""
    if not levels:
        return
    *wrappers, function_row = _as_bound(levels, leading)
    above = 0
    for written, level in zip(levels, wrappers):
        own = next((str(parameter.name) for parameter in written.values()), None)
        if not level or own == level[0].name:
            own = None
        found = _opaque(level, function_row, above, own)
        if found is not None:
            raise KindDiffers(_OPAQUE.format(cause=found[1]), parameter=found[0])
        above = max(above, sum(map(_positional, level)))


def _refuse_keyword_past_a_parameter(step: Any, levels: List[Any]) -> None:
    """Rule K of :func:`judge_tool` for a keyword a ``functools.partial`` binds:
    ``levels`` is every callable under the partial, read without it. A keyword that
    names a positional-only parameter does not reach it: the call fails, or a
    ``**kwargs`` takes the value and the parameter keeps its own default."""
    for level in levels:
        for key in step.keywords:
            parameter = level.get(key)
            if parameter is not None and parameter.kind not in (
                parameter.POSITIONAL_OR_KEYWORD,
                parameter.KEYWORD_ONLY,
            ):
                whose = (
                    "the function this tool runs"
                    if level is levels[-1]
                    else "a wrapper around the function this tool runs"
                )
                raise KindDiffers(
                    f"a `functools.partial` binds `{key}` by keyword, and {whose} takes "
                    f"`{key}` as a {parameter.kind.description} parameter, which a keyword "
                    "does not reach, so the value that parameter runs with cannot be read "
                    "through the partial; make that parameter positional-or-keyword or "
                    "keyword-only",
                    parameter=key,
                )


_ANOTHER_LEVEL = (
    "a function the call reaches takes `{name}` in a way the tool does not show (a wrapper "
    "that adds a parameter of its own, or takes or reorders the function's), so it could "
    "run with a value no policy judged; a wrapper must take only `*args` and `**kwargs`, "
    "or the very parameters the tool shows, in its order and with its kinds"
)


def _refuse_another_level(levels: List[Any], declared: Any, skip: Any) -> None:
    """Rule K of :func:`judge_tool` for every level of the walk: one that names a
    parameter must be, name for name and kind for kind, the signature the tool shows,
    the names in ``skip`` left out of both."""
    shown = [(name, each.kind) for name, each in declared.items() if name not in skip]
    known = {name for name, _ in shown}
    for level in levels:
        own = [(name, each.kind) for name, each in level.items() if name not in skip]
        named = [name for name, each in level.items() if name not in skip and not _variadic(each)]
        if named and own != shown:
            name = next((each for each in named if each not in known), named[0])
            raise KindDiffers(_ANOTHER_LEVEL.format(name=name), parameter=name)


_HELD_NAMING = (
    "a callable on the way holds a second wrapper (in its closure, a global its code "
    "names or an attribute of an object) that names what it wraps as `__wrapped__`, takes "
    "in its leading places {places}, the function's own names for the arguments bound on "
    "the way (the object of a method, the positional arguments of a `functools.partial`, "
    "the arguments a framework passes ahead of the judged ones), and names parameters "
    "after them itself ({names}). Whether that wrapper hands the bound arguments on, or "
    "passes those values on without them, so that each runs one parameter off, cannot be "
    "read from its signature, so the tool is refused, whichever it does; one that hands "
    "them on is refused too, although it runs correctly, and so is a decorator whose body "
    "only names such a wrapper. Give the held wrapper `*args` and `**kwargs` alone, the "
    "bound arguments taken in `*args` with the rest and handed on (`def inner(*args, "
    "**kwargs): return fn(*args, **kwargs)`), or register the function without that "
    "decorator"
)


def _first_names(function: Any, count: int) -> Optional[Tuple[str, ...]]:
    """The names of the first ``count`` parameters ``inspect.signature`` shows for
    ``function`` (through ``__wrapped__``), or None where it shows fewer or none."""
    try:
        parameters = list(inspect.signature(function).parameters.values())
    except Exception:  # noqa: BLE001, no place to name
        return None
    names = tuple(str(parameter.name) for parameter in parameters[:count])
    return names if len(names) == count else None


def _code_parameters(function: Any, bound: int) -> List[Tuple[str, Any]]:
    """The parameters of a plain function as its code object binds them, as names and
    kinds in the order ``inspect.signature`` shows them, after the ``bound`` leading
    positional ones. Read from the code object; nothing is called."""
    code = _function_code(function)
    names, count = code.co_varnames, code.co_argcount
    only, keywords = code.co_posonlyargcount, code.co_kwonlyargcount
    kinds = inspect.Parameter
    found: List[Tuple[str, Any]] = [
        (names[index], kinds.POSITIONAL_ONLY if index < only else kinds.POSITIONAL_OR_KEYWORD)
        for index in range(min(bound, count), count)
    ]
    at = count + keywords
    if code.co_flags & inspect.CO_VARARGS:
        found.append((names[at], kinds.VAR_POSITIONAL))
        at += 1
    found.extend((names[index], kinds.KEYWORD_ONLY) for index in range(count, count + keywords))
    if code.co_flags & inspect.CO_VARKEYWORDS:
        found.append((names[at], kinds.VAR_KEYWORD))
    return found


def _function_readings(function: Any, bound: int) -> List[List[Tuple[str, Any]]]:
    """How a held plain function can be read: its code object, and a signature declared
    in its own dictionary, which ``inspect.signature`` reads in its place."""
    readings = [_code_parameters(function, bound)]
    declared = _own(function, "__signature__")
    if type(declared) is inspect.Signature:
        shown = [(str(each.name), each.kind) for each in _listed(declared.parameters.values)]
        positional = [each for each in shown if each[1] in _POSITIONAL_KINDS]
        readings.append(positional[bound:] + [each for each in shown if each not in positional])
    return readings


_POSITIONAL_KINDS = (
    inspect.Parameter.POSITIONAL_ONLY,
    inspect.Parameter.POSITIONAL_OR_KEYWORD,
)


#: How many held callables rule H stands on in one walk, each counted once by ``id()``
#: (:func:`_refuse_held_dropping`), before it refuses the tool as it stands: the bound
#: one adapter gave its own look at what a decorator holds before 0.18.0, so that no tool
#: it refused for its bound is read. The held search of 0.17.2 keeps its own,
#: :data:`_HELD_NODES`.
_HELD_CALLABLES = 512

#: Where rule H meets a held callable that names what it wraps and whose parameters it
#: cannot read from a code object.
_HELD_UNREAD_CALL = (
    "a callable on the way holds a wrapper that names what it wraps as `__wrapped__` and "
    "is called through a `__call__` that is not a function written in Python (one "
    "implemented in C, a `staticmethod`, another callable object), so its parameters "
    "cannot be read from a "
    "code object and whether it takes the place of an argument bound on the way cannot be "
    "told"
)

#: Where rule H stops at :data:`_HELD_CALLABLES` with more still to look at. A reason of
#: its own: the held callables need have no parameter of their own, and the only advice
#: that removes the cause is to leave the decorator off.
_HELD_PAST_THE_BOUND = (
    "a callable on the way holds, or its code names, more callables than the kernel reads "
    "in one walk (512), so what a call to it runs cannot be told; register the function "
    "itself, without that decorator"
)

_PASSES_ON = [
    ("args", inspect.Parameter.VAR_POSITIONAL),
    ("kwargs", inspect.Parameter.VAR_KEYWORD),
]


def _held_all(value: Any, wrapped: Any) -> List[Any]:
    """What rule H reads a held ``value`` to hold: what :func:`_held` reads, and, for a
    value that is not a plain function, every value of its instance dictionary (those
    ``functools.update_wrapper`` copied over included)."""
    found = _held(value, wrapped)
    if type(value) is not types.FunctionType:
        found += _listed(_instance_attributes(value).values)
    return found


def _held_node(value: Any, bound: int = 0, depth: int = 0) -> Any:
    """What rule H reads of a held ``value``, or None for a value that is not callable or
    that the search does not stand on (a ``weakref.proxy``, a type it never follows):
    whether it names what it wraps in its own dictionary, the ways its parameters read
    (after ``bound`` positional ones), or None where they cannot be read from a code
    object, and what it holds and names, which is searched in turn. Read by exact type
    and through what the type defines in C, as :func:`_held_steps` reads; nothing is
    called. A ``functools.lru_cache`` wrapper reads as one that passes every argument on:
    what it calls is searched in turn."""
    kind = type(value)
    if depth > _DEPTH or any(kind is proxy for proxy in _PROXIES):
        return None
    if kind is types.FunctionType:
        wrapped = _own(value, "__wrapped__")
        names = wrapped is not _MISSING and wrapped is not None
        inside = _cells(value) + _named_globals(value) + ([wrapped] if names else [])
        return names, _function_readings(value, bound), inside
    if kind is types.MethodType or kind is classmethod or kind is staticmethod:
        if kind is types.MethodType:
            function, more = _method_function(value), 1
        elif kind is classmethod:
            function, more = _class_function(value), 1
        else:
            function, more = _static_function(value), 0
        found = _held_node(function, bound + more, depth + 1)
        link = _wrapped_link(value)
        if found is None:
            if link is _MISSING or link is None:
                return None
            return True, None, [link, function]  # it names a wrapped: unread, refused
        names, readings, inside = found
        if link is not _MISSING and link is not None and not names:
            names, inside = True, inside + [link]
        return names, readings, inside
    if kind is _CACHE_WRAPPER:
        wrapped = _own(value, "__wrapped__")
        names = wrapped is not _MISSING and wrapped is not None
        called = _cache_calls(value, wrapped if names else None)
        inside = _held_all(value, wrapped if names else None) + ([wrapped] if names else [])
        if called is not _MISSING and called is not None and called is not wrapped:
            inside.append(called)
        return names, [_PASSES_ON], inside
    if kind is _PARTIAL:
        wrapped = _entry(_instance_attributes(value), "__wrapped__")
        names = wrapped is not _MISSING and wrapped is not None
        args = _partial_args(value)
        own = len(args) if type(args) is tuple else 0
        function = _partial_function(value)
        under = _held_node(function, bound + own, depth + 1)
        readings = None if under is None else under[1]
        inside = _held_all(value, wrapped if names else None) + ([wrapped] if names else [])
        return names, readings, inside + [function]
    if id(kind) in _NEVER_FOLLOWED:
        return None
    call = _class_attribute(kind, "__call__")
    if call is _MISSING:
        return None  # not callable
    wrapped = _entry(_instance_attributes(value), "__wrapped__")
    names = wrapped is not _MISSING and wrapped is not None
    inside = _held_all(value, wrapped if names else None) + ([wrapped] if names else [])
    if type(call) is not types.FunctionType:
        return names, None, inside
    return names, _function_readings(call, bound + 1), inside


def _takes_the_places(parameters: List[Tuple[str, Any]], places: List[Any]) -> Any:
    """The place and the named parameters after it, where ``parameters`` take in their
    leading places the names of one of ``places`` and name a parameter after them; or
    None."""
    for place in places:
        lead = parameters[: len(place)]
        if len(lead) != len(place):
            continue
        if any(
            kind not in _POSITIONAL_KINDS or name != want for (name, kind), want in zip(lead, place)
        ):
            continue
        after = [
            name
            for name, kind in parameters[len(place) :]
            if kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        ]
        if after:
            return place, after
    return None


def _refuse_held_dropping(func: Any, steps: Any, stood: Any, walk: Any, leading: int) -> None:
    """Rule H of :func:`judge_tool`.

    The places: for each bound method on the way, the name the shown signature of its
    function gives its first parameter; for each ``functools.partial`` that binds ``k``
    values by position, the first ``k`` names the shown signature of its function gives;
    for ``leading`` arguments, the first ``leading`` names the tool's shown signature
    gives. Where there is none, nothing is asked.

    The seeds: every callable the walk stands on or steps through, the innermost
    included, and what each holds (:func:`_held`: the closure cells and the module
    globals its code names for a plain function, the function of a method; the instance
    attributes, and the cells and named globals of its class's plain ``__call__``, of
    any other callable). Passed over, and not searched: what the walk stands on or steps
    through, the function of a method, what each names as ``__wrapped__``, what a cache
    calls.

    A held value counts where it is callable and names ``__wrapped__`` in its own
    dictionary, whatever it wraps (:func:`_held_node`); what it holds and names is
    searched in turn. It is refused (:class:`HeldObjectDropped`) where its leading places
    take the names of a place and it names a parameter after them. One whose parameters
    cannot be read from a code object (its ``__call__`` is not a plain function) is
    refused as it stands (:class:`HiddenWrapper`), never passed over. Bounds, failing
    closed with :class:`HiddenWrapper`: :data:`_HELD_CALLABLES` held callables in one
    walk, each counted once by ``id()``, with more still to look at; and 32 links from a
    seed. Names that were not read (:data:`_UNREAD_NAMES`) refuse as the held search
    refuses them."""
    seeds: List[Any] = []
    for each in [*walk.stood, *steps, *stood]:
        if not any(each is seed for seed in seeds):
            seeds.append(each)
    places: List[Tuple[str, ...]] = []
    for seed in seeds:
        found: Optional[Tuple[str, ...]] = None
        if inspect.ismethod(seed):
            found = _first_names(seed.__func__, 1)
        elif isinstance(seed, functools.partial):
            count = _bound_count(seed)
            if count:
                found = _first_names(seed.func, count)
        if found is not None and found not in places:
            places.append(found)
    if leading:
        found = _first_names(func, leading)
        if found is not None and found not in places:
            places.append(found)
    if not places:
        return
    passed: Set[int] = set()
    pending: List[Tuple[Any, int]] = []
    for seed in seeds:
        holder = _method_function(seed) if type(seed) is types.MethodType else seed
        passed.update((id(seed), id(holder)))
        link = _wrapped_link(holder)
        named = None if link is _MISSING else link
        if named is not None:
            passed.add(id(named))
        if type(holder) is _CACHE_WRAPPER:
            called = _cache_calls(holder, named)
            if called is not _MISSING and called is not None:
                passed.add(id(called))
        pending.extend((value, 1) for value in _held_all(holder, named))
    seen: Set[int] = set()
    kept: List[Any] = list(seeds)  # every value stays referred to while its ``id()`` is kept
    while pending:
        if len(seen) >= _HELD_CALLABLES:
            # more to look at past the bound: what it holds is not known
            raise HiddenWrapper(_HELD_PAST_THE_BOUND)
        value, depth = pending.pop()
        if value is _UNREAD_NAMES:
            raise HiddenWrapper(_HIDDEN_WRAPPER)  # what those names hold is not known
        if id(type(value)) in _NEVER_FOLLOWED or id(value) in seen:
            continue
        node = _held_node(value)
        if node is None:
            continue
        seen.add(id(value))
        kept.append(value)
        names, readings, inside = node
        if not names or id(value) in passed:
            continue
        if readings is None:
            raise HiddenWrapper(_HELD_UNREAD_CALL)
        for parameters in readings:
            taken = _takes_the_places(parameters, places)
            if taken is not None:
                place, after = taken
                raise HeldObjectDropped(
                    _HELD_NAMING.format(places=_quoted(place), names=_quoted(after))
                )
        if inside and depth >= _DEPTH:
            raise HiddenWrapper(_HIDDEN_WRAPPER)  # still going: what it reaches is not known
        pending.extend((each, depth + 1) for each in inside)


# --- the reasons ----------------------------------------------------------------------------

#: The advice a refusal of each class ends with, before :data:`_BODY_NOT_READ`, where its
#: own message names none. Subclasses before their bases.
_HELD_REMEDY = (
    "Remove the cause from the wrapper the decorator holds: give it no parameter of its "
    "own (pass such a value explicitly in its body, and take the object of a method in "
    "`*args` with the rest), give it the tool's parameters in the tool's order or as "
    "keyword-only ones, and hold no single-dispatch function, weak proxy or cache named "
    "again on its way to the function; or register the function itself as the tool, "
    "without the decorator."
)

_DISPATCH_REMEDY = (
    "Register one function as the tool, with the code of each implementation in its "
    "own body under a branch on the type of the argument (`if isinstance(...)`), and no "
    "single-dispatch function."
)

_CACHE_REMEDY = (
    "Register the function itself as the tool, without the cache and without the "
    "decorator that applies it."
)

_UNDECLARE = {
    "__signature__": "Delete the `__signature__`",
    "__text_signature__": "Delete the `__text_signature__`",
    "__code__": (
        "Give the object a `__wrapped__` that names the function it calls "
        "(`functools.update_wrapper(self, fn)` in its `__init__`)"
    ),
}

_UNREAD_REMEDY = (
    "Register the function itself as the tool, with annotations `typing.get_type_hints` "
    "resolves, and without the callable that could not be read on the way to it; for a "
    "callable object, a function with the code of its `__call__` in its own body."
)

_TOO_DEEP_REMEDY = (
    "Take wrappers off the function until the walk reads them all, or register the "
    "function itself as the tool."
)

_PARTIAL_REMEDY = (
    "Register a function as the tool, with the parameters the partial leaves, "
    "annotated, and the values the partial binds as constants in its own body, doing the "
    "work of the function the partial is of in that body."
)

_PARAMETER_REMEDY = (
    (
        "is variadic",
        "Declare each parameter by name, annotated with a supported data type.",
    ),
    (
        "is positional-only",
        "Make it a parameter a keyword can fill (no `/` before it).",
    ),
    (
        "supported data type",
        "Annotate it with `str`, `int`, `float`, `bool`, `Optional` of one, `list[T]` or "
        "`dict[str, T]` of one, and resolve any other type inside the tool body.",
    ),
    (
        "outside the JSON domain",
        "Give it a JSON default (None, a string, a finite number, a boolean, or a list or "
        "a dict of them) and build any other value inside the tool body.",
    ),
)

#: Said after the kernel's text where it advises a held wrapper to take a bound argument
#: under the function's name and hand it on by position (:data:`_HELD_RENAMED`).
_HELD_RENAME_NOTE = (
    "Taking the argument under the name the function has for it and passing it on by "
    "position removes the cause only where no other wrapper on the way takes the object "
    "and does not pass it on (a method decorator written `def wrapper(self, *args, "
    "**kwargs)` must call `fn(self, *args, **kwargs)`), which no signature shows: where "
    "one does, the call {consequence}."
)


def _sentence(text: str) -> str:
    """``text`` as a sentence that ends with a full stop."""
    text = text.rstrip()
    return text if text.endswith(".") else text + "."


def refusal_reason(refused: Any, *, call_style: Optional[str] = None) -> str:
    """The reason a gate gives for ``refused``, a refusal the walk or :func:`judge_tool`
    raises: the kernel's own words (the cause, and the advice its message gives), then,
    where the message names none, the advice that removes the cause for its class, and
    last why a plain function that calls the refused one is no remedy. Where the advice
    depends on how the framework passes the judged values, ``call_style``
    (:data:`KEYWORD`, :data:`POSITION`, or None for both) says what such a call does.
    The one class-to-reason mapping, for every gate; it names parameters and never a
    value. Raises nothing but what is not an ``Exception``."""
    style = call_style if type(call_style) is str and call_style in (KEYWORD, POSITION) else None
    consequence = _CONSEQUENCE[style]
    if isinstance(refused, Exception):
        refused = _as_refusal(refused)  # the words of a foreign error are not forwarded
    try:
        cause = str(refused)
    except Exception:  # noqa: BLE001, a refusal whose text cannot be read is still one
        cause = type(refused).__name__
    if style is not None:
        cause = cause.replace(_CONSEQUENCE[None], consequence)
    parts = [_sentence(cause) if cause else ""]
    if isinstance(refused, (ObjectDropped, BoundArgumentKept, KindDiffers, HeldObjectDropped)):
        pass  # the message gives its advice
    elif isinstance(refused, UnreadCache):
        parts.append(_CACHE_REMEDY)
    elif isinstance(refused, HiddenWrapper):
        if cause in (_CHECKS_OFF, _HELD_PAST_THE_BOUND):
            pass  # the message says all there is to do
        elif "and hand the argument on by position" in cause:
            parts.append(_HELD_RENAME_NOTE.format(consequence=consequence))
        else:
            parts.append(_HELD_REMEDY)
    elif isinstance(refused, DeclaredSignature):
        undo = _UNDECLARE.get(refused.declared or "", "Remove the declaration")
        parts.append(
            f"{undo}, so that the parameters Python binds are what is read. A tool refused "
            "for this may run correctly."
        )
    elif isinstance(refused, DispatchedAtCallTime):
        parts.append(_DISPATCH_REMEDY)
    elif isinstance(refused, (OpenDispatch, PartialMethodSignature, ProxiedCallable)):
        pass  # the message gives its advice
    elif isinstance(refused, UnjudgedParameter):
        parts.extend(advice for found, advice in _PARAMETER_REMEDY if found in cause)
    elif cause in (_CALL_STYLE, _LEADING, _NO_LEADING_PLACE, _PARTIAL_ARGUMENTS):
        pass  # the message says what to correct
    elif _a_descriptor(refused):
        pass  # the message gives its advice
    elif cause == "too many wrappers to inspect":
        parts.append(_TOO_DEEP_REMEDY)
    elif cause == _PARTIAL_HINTS:
        parts.append(_PARTIAL_REMEDY)
    else:
        parts.append(_UNREAD_REMEDY)
    parts.append(_BODY_NOT_READ)
    return " ".join(part for part in parts if part)


def detached(value: Any, ancestors: Tuple[int, ...] = ()) -> Any:
    """Detach the supported data domain without invoking application copying/serialization.

    Returns a copy the policy can write to without reaching the original, or raises
    ``TypeError`` for a value that is not data. A caller turns that into a refusal.

    Exact container/scalar types avoid subclasses with custom iteration or copy behavior.
    Every Enum member is refused, whatever its value: a member is one shared object, and
    attributes its class sets on it (an ``__init__`` that stores a dict, say) would be the
    same object at policy and at execution. Passing only ``.value`` would hide that state
    from the policy while the tool still used it, so that is no repair either.

    It does not call itself: it keeps its place in each list and object it is copying,
    and calls no function written in Python for a value, with one exception it has
    always had: telling a value's type compares that type with each supported one, and
    a class whose METACLASS defines ``__eq__`` answers that comparison itself (one that
    answers True for ``str`` is handed back as it is, not copied; a model's arguments
    are parsed JSON and are never of such a class). So data nested deeper than the
    stack has room for is copied all the same (the version that called itself once for
    every value raised ``RecursionError`` there, at a depth that moved with the caller's
    own), and what a copy costs does not move with where it is called from (measured on
    Python 3.12, which keeps frames in blocks, that version cost up to thirty times
    more from some depths of the caller's stack than from the next; the changelog has
    the figures). Every value is tested as before, in the same order, so the copy and
    each ``TypeError`` are the same.
    ``ancestors`` are the ``id()`` of containers ``value`` is to be taken as inside of:
    meeting one of them again is a cycle.
    """
    made: List[Any] = []
    # for each list or object being copied: what is left of it, its copy, whether its
    # members are named, and its ``id()`` (0 for the holder of the copy itself)
    levels: List[Tuple[Any, Any, bool, int]] = [(iter((value,)), made, False, 0)]
    above: Set[int] = set()  # the ``id()`` of every list and object being copied
    scalars, containers = (str, int, bool, type(None)), (dict, list)
    while levels:
        members, target, named, identity = levels[-1]
        for each in members:
            if named:
                name, each = each
            if type(each) in scalars:
                pass
            elif type(each) is float:
                if not math.isfinite(each):
                    raise TypeError("non-finite numbers are not JSON data")
            elif isinstance(each, Enum):
                raise TypeError(
                    "Enum arguments are unsupported; declare data-only parameters "
                    "and resolve application types inside the tool body"
                )
            elif type(each) not in containers:
                raise TypeError("arguments must be data-only")
            else:
                if id(each) in ancestors or id(each) in above:
                    raise TypeError("cyclic arguments are not JSON data")
                if not above:
                    ancestors = (*ancestors,)  # read once, as before, at the first of them
                inner: Any
                if type(each) is list:
                    inner = []
                    levels.append((iter(each), inner, False, id(each)))
                else:
                    for key in each:
                        if type(key) is not str:
                            raise TypeError("argument keys must be strings")
                    inner = {}
                    levels.append((iter(each.items()), inner, True, id(each)))
                above.add(id(each))
                if named:
                    target[name] = inner
                else:
                    target.append(inner)
                break  # its copy is in place: its own members are copied next
            if named:
                target[name] = each
            else:
                target.append(each)
        else:
            levels.pop()
            above.discard(identity)
    return made[0]
