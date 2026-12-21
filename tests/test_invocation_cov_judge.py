"""``recusal.invocation.judge_tool``: rules on a method, a held wrapper and ``by_name``.

Each test holds one promise of the docstring of ``judge_tool`` (or of the helper it
names) that no other test asserts: the shape it names is refused, with the class the
rule gives, and the same tool without the cause is read, so the refusal is for that
cause alone.
"""

import functools
import inspect

from recusal.invocation import (
    HeldObjectDropped,
    KindDiffers,
    ObjectDropped,
    judge_tool,
    unsupported_signature,
)


def _hands_the_object_on(fn):
    """The decorator the remedy of rule R1 names: ``*args`` and ``**kwargs`` after the
    object, handed on with it."""

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        return fn(self, *args, **kwargs)

    return wrapper


class _ObjectPlaceDefaulted:
    @_hands_the_object_on
    def run(self=None, table: str = "orders") -> str:  # the object place has a default
        return table


class _ObjectPlacePlain:
    @_hands_the_object_on
    def run(self, table: str) -> str:
        return table


def test_a_method_whose_object_place_has_a_default_is_refused_under_a_decorator():
    """Rule R1: where a level above a method's function has a positional parameter,
    that function's first parameter must take the object by position and without a
    default; one with a default is refused with ``ObjectDropped`` naming the place."""
    refused = judge_tool(_ObjectPlaceDefaulted().run)
    assert refused is not None
    assert type(refused[0]) is ObjectDropped
    assert refused[0].place == "self"
    assert judge_tool(_ObjectPlacePlain().run) is None


def _takes_table_by_keyword(fn):
    @functools.wraps(fn)
    def wrapper(self, *args, table, **kwargs):
        return fn(self, *args, table=table, **kwargs)

    return wrapper


class _KindUnderAMethod:
    @_takes_table_by_keyword
    def run(self, table: str) -> str:
        return table


def test_a_wrapper_on_a_method_that_takes_a_parameter_under_another_kind_is_refused():
    """``_refuse_object_dropped``: a wrapper on the way to a method that takes a
    parameter of the method's function under another kind (here keyword-only where the
    function takes it by position or keyword) can pass it on into another place than
    the one it was judged for; refused with ``KindDiffers`` naming the parameter."""
    refused = judge_tool(_KindUnderAMethod().run)
    assert refused is not None
    assert type(refused[0]) is KindDiffers
    assert refused[0].parameter == "table"
    assert "a wrapper on the way to a method takes `table` as a keyword-only" in str(refused[0])


def _holding(declared: bool):
    """A decorator whose wrapper holds, in its closure, a second ``functools.wraps``
    wrapper of the same function. The held one takes only ``*args`` and ``**kwargs``,
    and, where ``declared``, carries a ``__signature__`` that names the method's object
    place and a parameter after it."""
    parameter = inspect.Parameter

    def decorate(fn):
        @functools.wraps(fn)
        def held(*args, **kwargs):
            return fn(*args, **kwargs)

        if declared:
            held.__signature__ = inspect.Signature(
                [
                    parameter("self", parameter.POSITIONAL_OR_KEYWORD),
                    parameter("table", parameter.POSITIONAL_OR_KEYWORD),
                ]
            )

        @functools.wraps(fn)
        def outer(*args, **kwargs):
            return held(*args, **kwargs)

        return outer

    return decorate


class _HoldsADeclaredWrapper:
    @_holding(declared=True)
    def run(self, table: str) -> str:
        return table


class _HoldsAPlainWrapper:
    @_holding(declared=False)
    def run(self, table: str) -> str:
        return table


def test_a_held_wrapper_is_read_by_the_signature_it_declares_too():
    """``_function_readings``: a held plain function is read by its code object and by a
    signature declared in its own dictionary, which ``inspect.signature`` reads in its
    place. A declared signature that takes the method's object place and names a
    parameter after it is refused by rule H, though the code takes only ``*args`` and
    ``**kwargs``; the same wrapper without the declaration is read."""
    refused = judge_tool(_HoldsADeclaredWrapper().run)
    assert refused is not None
    assert type(refused[0]) is HeldObjectDropped
    assert "`self`" in str(refused[0]) and "`table`" in str(refused[0])
    assert judge_tool(_HoldsAPlainWrapper().run) is None


class _BindsAsAMethod:
    """A class-based decorator whose class defines ``__get__``: ``inspect.signature``
    reads its instances as built-ins and shows no parameters."""

    def __init__(self, fn):
        self.fn = fn

    def __get__(self, obj, owner):
        return self

    def __call__(self, table: str) -> str:
        return self.fn(table)


def test_by_name_refuses_a_descriptor_with_the_reason_unsupported_signature_gives():
    """``by_name`` asks first what ``unsupported_signature`` asks, in its order: a tool
    ``inspect.signature`` cannot read because its class defines ``__get__`` gets the
    descriptor reason, which says what to change, and not the generic one."""

    def fetch(table: str) -> str:
        return table

    tool = _BindsAsAMethod(fetch)
    refused = judge_tool(tool, by_name=True)
    assert refused is not None
    assert type(refused[0]) is ValueError
    assert str(refused[0]) == unsupported_signature(tool)
    assert "defines `__get__`" in str(refused[0])
