"""``recusal.invocation``: refusals on the reading of a single callable.

Each test here holds one promise a docstring of ``recusal/invocation.py`` makes about a
callable the walk cannot read to the end: the gate refuses it (fails closed), and never
reads it as a callable it can judge.
"""

import functools

import pytest

from recusal.invocation import (
    DeclaredSignature,
    json_data,
    judge_tool,
    own_parameters,
)


def _nested(depth: int) -> list:
    value: object = 1
    for _ in range(depth):
        value = [value]
    return value  # type: ignore[return-value]


def test_a_value_nested_past_the_depth_bound_is_not_json_data():
    """``json_data`` reads 64 levels of nesting and no more: a deeper value is not data,
    so a default built of it is not completed and judged."""
    assert json_data(_nested(64)) is True
    assert json_data(_nested(65)) is False


def test_a_value_nested_deeper_than_the_stack_is_refused_without_raising():
    """A value nested far deeper than the interpreter's stack is answered False, not
    with a ``RecursionError`` that a gate could mistake for something else."""
    assert json_data(_nested(20000)) is False


def _cached(times: int):
    def tool(table: str) -> str:
        return table

    wrapped = tool
    for _ in range(times):
        wrapped = functools.lru_cache(maxsize=None)(wrapped)
    return wrapped


def test_a_tool_behind_more_than_eight_caches_is_refused():
    """``own_parameters`` looks through a cache wrapper to what it calls, at most eight
    wrappers deep: past that it raises "too many wrappers to inspect", and a gate
    refuses the tool rather than read parameters it did not reach."""
    assert list(own_parameters(_cached(8))) == ["table"]
    with pytest.raises(ValueError, match="too many wrappers to inspect"):
        own_parameters(_cached(10))
    refused = judge_tool(_cached(10))
    assert refused is not None
    assert str(refused[0]) == "too many wrappers to inspect"


def test_a_tool_behind_more_than_eight_staticmethods_is_refused():
    def tool(table: str) -> str:
        return table

    wrapped: object = tool
    for _ in range(10):
        wrapped = staticmethod(wrapped)
    with pytest.raises(ValueError, match="too many wrappers to inspect"):
        own_parameters(wrapped)


class _TextFromGetattr:
    """A callable object whose ``__getattr__`` answers a ``__text_signature__``: no
    dictionary holds the name, so the text is the class's declaration."""

    def __getattr__(self, name: str) -> str:
        if name == "__text_signature__":
            return "(table)"
        raise AttributeError(name)

    def __call__(self, table: str) -> str:
        return table


def test_a_text_signature_answered_by_getattr_is_refused_as_declared():
    """``_declares_text``: anything that answers with a text and is not the accessor the
    interpreter defines (a hook included) is a declaration, refused wherever it is
    declared."""
    with pytest.raises(DeclaredSignature) as raised:
        own_parameters(_TextFromGetattr())
    assert raised.value.declared == "__text_signature__"
    refused = judge_tool(_TextFromGetattr())
    assert refused is not None
    assert isinstance(refused[0], DeclaredSignature)


class _CodeLookupRaises:
    """A callable object whose lookup of ``__code__`` raises something other than
    ``AttributeError``."""

    def __getattr__(self, name: str) -> object:
        if name == "__code__":
            raise RuntimeError("the lookup of __code__ is refused")
        raise AttributeError(name)

    def __call__(self, table: str) -> str:
        return table


def test_a_callable_whose_code_lookup_raises_is_refused():
    """``_refuse_declared_signature``: where asking for a declared signature raises
    anything but ``AttributeError``, the callable cannot be inspected and the walk raises
    ``ValueError``; it is never read as if it declared nothing."""
    with pytest.raises(ValueError, match="a declared signature cannot be looked for"):
        own_parameters(_CodeLookupRaises())
    refused = judge_tool(_CodeLookupRaises())
    assert refused is not None
    assert type(refused[0]) is ValueError

    class Plain:  # the same object without the raising lookup is read
        def __call__(self, table: str) -> str:
            return table

    assert judge_tool(Plain()) is None
