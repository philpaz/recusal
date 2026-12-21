"""``recusal.invocation.refusal_reason``: the advice each class of refusal ends with.

``refusal_reason`` is the one class-to-reason mapping for every gate. Each test holds
the advice its docstring promises for one class, from a tool refused for real where one
can be built, and checks that no other class's advice is given in its place.
"""

import functools
import inspect

import pytest

from recusal import invocation
from recusal.invocation import (
    DeclaredSignature,
    DispatchedAtCallTime,
    OpenDispatch,
    UnreadCache,
    judge_tool,
    refusal_reason,
)


def _fetch(table: str) -> str:
    return table


def test_a_dispatcher_with_an_implementation_is_refused_with_the_advice_to_branch_in_one_body():
    dispatcher = functools.singledispatch(_fetch)
    dispatcher.register(int, lambda table: str(table))
    refused = judge_tool(dispatcher)
    assert refused is not None
    assert type(refused[0]) is DispatchedAtCallTime
    assert invocation._DISPATCH_REMEDY in refused[1]
    assert invocation._UNREAD_REMEDY not in refused[1]
    assert refused[1].endswith(invocation._BODY_NOT_READ)


def test_an_open_dispatcher_reason_gives_its_own_advice_and_no_other():
    """An ``OpenDispatch`` message gives its advice itself: nothing generic is added."""
    refused = judge_tool(functools.singledispatch(_fetch))
    assert refused is not None
    assert type(refused[0]) is OpenDispatch
    assert invocation._UNREAD_REMEDY not in refused[1]
    assert invocation._DISPATCH_REMEDY not in refused[1]
    assert refused[1] == f"{refused[0]}. {invocation._BODY_NOT_READ}"


def test_a_declared_signature_is_refused_with_the_advice_to_delete_it():
    def declared(table: str) -> str:
        return table

    declared.__signature__ = inspect.signature(declared)  # type: ignore[attr-defined]
    refused = judge_tool(declared)
    assert refused is not None
    assert type(refused[0]) is DeclaredSignature
    assert "Delete the `__signature__`, so that the parameters Python binds" in refused[1]
    assert "A tool refused for this may run correctly." in refused[1]
    assert invocation._UNREAD_REMEDY not in refused[1]


@pytest.mark.parametrize(
    "declared, undo",
    [
        ("__signature__", "Delete the `__signature__`"),
        ("__text_signature__", "Delete the `__text_signature__`"),
        (
            "__code__",
            "Give the object a `__wrapped__` that names the function it calls "
            "(`functools.update_wrapper(self, fn)` in its `__init__`)",
        ),
        (None, "Remove the declaration"),
    ],
)
def test_each_declared_signature_gets_the_undo_for_what_was_found(declared, undo):
    """The advice names the attribute found (``declared``); one raised without an
    argument, as code written for 0.16.0 raises it, gets the general advice."""
    refused = DeclaredSignature(declared) if declared else DeclaredSignature()
    reason = refusal_reason(refused)
    assert f"{undo}, so that the parameters Python binds are what is read." in reason


def test_an_unread_cache_is_refused_with_the_cache_advice_not_the_held_wrapper_advice():
    """``UnreadCache`` is a ``HiddenWrapper`` subclass, and gets its own advice: register
    the function without the cache, not the advice for a wrapper a decorator holds."""
    reason = refusal_reason(UnreadCache(invocation._REWRAPPED_CACHE))
    assert invocation._CACHE_REMEDY in reason
    assert invocation._HELD_REMEDY not in reason


class _Unprintable:
    """A refusal object whose text cannot be read: ``str()`` of it raises."""

    def __str__(self) -> str:
        raise RuntimeError("the text of this refusal cannot be read")


def test_a_refusal_whose_text_cannot_be_read_still_gets_a_reason_naming_its_class():
    """``refusal_reason`` raises nothing but what is not an ``Exception``: a refusal
    whose text raises is still one, and its reason names the class in place of the
    text."""
    reason = refusal_reason(_Unprintable())
    assert reason.startswith("_Unprintable.")
    assert "the text of this refusal cannot be read" not in reason
