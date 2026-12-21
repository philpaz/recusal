"""The shared reading of a tool (``recusal.invocation.judge_tool``), held to one table.

Drift lock 1 of the 0.18.0 kernel: every adapter is to read a tool through
``judge_tool`` and nothing of its own, so one table of decorator shapes
(``tests/conformance/shapes.py``) says, for each shape, what the kernel says at each call
style and what a call made in that style runs. This file is the kernel layer: the
verdict and the class at :data:`KEYWORD` and :data:`POSITION`, the parameters
``judged_parameters`` gives a shape that is read, and what each shape runs, called
ungated. A shape that is read and runs otherwise than judged names the stated limit it
stands under. The adapter layer (each route's real entry point over the same rows) comes
with each adapter's move to ``judge_tool``: ``tests/conformance/adapter_layer.py`` says
what it holds, and each adapter that has moved has a file of its own for it, which runs
in that adapter's pinned lane (``tests/test_reading_conformance_google_adk.py`` is the
first, ``tests/test_reading_conformance_openai.py`` the second,
``tests/test_reading_conformance_openai_agents.py`` the third,
``tests/test_reading_conformance_pydantic_ai.py`` the fourth).
"""

import functools
import inspect

import pytest
from conformance import shapes

from recusal import invocation

ROWS = shapes.rows()
STYLES = (invocation.KEYWORD, invocation.POSITION)


def _id(row):
    return row.name


def test_the_table_uses_the_kernels_own_call_styles():
    assert (shapes.KEYWORD, shapes.POSITION) == STYLES
    assert len({row.name for row in ROWS}) == len(ROWS)


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("row", ROWS, ids=_id)
def test_judge_tool_gives_the_rows_verdict_and_class(row, style):
    found = invocation.judge_tool(row.build(), call_style=style, leading=row.leading)
    if row.verdict[style] == shapes.READ:
        assert found is None, (row.name, style, found)
        return
    assert found is not None, (row.name, style)
    refused, reason = found
    assert type(refused) is row.refusal, (row.name, style, type(refused), reason)
    assert reason == invocation.refusal_reason(refused, call_style=style)


@pytest.mark.parametrize("row", ROWS, ids=_id)
def test_without_a_call_style_both_styles_rules_are_asked(row):
    """None asks the rules of both styles: refused where either refuses, read where both
    read."""
    found = invocation.judge_tool(row.build(), leading=row.leading)
    refused = any(row.verdict[style] == shapes.R for style in STYLES)
    assert (found is not None) == refused, (row.name, found)


@pytest.mark.parametrize("row", [r for r in ROWS if r.parameters is not None], ids=_id)
def test_judged_parameters_give_the_rows_names_and_defaults(row):
    for style in [style for style in STYLES if row.verdict[style] == shapes.READ]:
        given = invocation.judged_parameters(row.build(), call_style=style, leading=row.leading)
        # pairs of a name and a default, so that a gate reads no ``.default`` itself
        assert all(type(name) is str for name, _ in given)
        names = tuple(
            (name, shapes.REQUIRED if default is inspect.Parameter.empty else default)
            for name, default in given
        )
        assert names == row.parameters, (row.name, style, names)


@pytest.mark.parametrize("row", [r for r in ROWS if r.verdict[shapes.KEYWORD] == shapes.R], ids=_id)
def test_judged_parameters_raise_the_refusal(row):
    with pytest.raises(row.refusal):
        invocation.judged_parameters(
            row.build(), call_style=invocation.KEYWORD, leading=row.leading
        )


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("row", [r for r in ROWS if r.runs], ids=_id)
def test_each_row_runs_as_it_says_called_ungated(row, style):
    """What a call in each style runs: as judged, a ``TypeError``, or the values the row
    names. A limit row that ran otherwise than it says fails here, so the table stays
    true."""
    assert shapes.runs(row, style) == row.runs[style], (row.name, style)


@pytest.mark.parametrize("row", [r for r in ROWS if r.runs], ids=_id)
def test_a_row_that_is_read_and_runs_off_names_a_limit(row):
    for style in STYLES:
        if row.verdict[style] == shapes.READ and row.runs[style] not in ("as-judged", "TypeError"):
            assert row.limit, (row.name, style, row.runs[style])
    if row.limit:
        assert any(
            row.verdict[s] == shapes.READ and row.runs[s] not in ("as-judged",) for s in STYLES
        ), row.name


def test_the_parameter_rules_by_name_refuse_the_plain_methods():
    """A method that takes ``*args`` or a positional-only parameter, with no wrapper, is
    read by the rules of the walk; ``by_name`` asks what ``unsupported_signature`` asks,
    in its order, and refuses each for its parameter."""
    for name in ("plain-method (self, *args)", "plain-method (self, x, /, y=1)"):
        (row,) = [r for r in ROWS if r.name == name]
        tool = row.build()
        assert invocation.judge_tool(tool, call_style=invocation.KEYWORD) is None
        refused, reason = invocation.judge_tool(tool, call_style=invocation.KEYWORD, by_name=True)
        assert type(refused) is invocation.UnjudgedParameter
        assert str(refused) == invocation.unsupported_signature(tool)
        assert refused.parameter in ("args", "x")
        assert reason.startswith(str(refused))


def test_by_name_refuses_what_unsupported_signature_refuses_for_every_row():
    for row in ROWS:
        tool = row.build()
        if row.leading:
            continue
        said = invocation.unsupported_signature(tool)
        found = invocation.judge_tool(tool, call_style=invocation.KEYWORD, by_name=True)
        if said is not None:
            assert found is not None, row.name


@pytest.fixture
def checks_off():
    """The walk's checks forced off (``_prepare`` caches its answer for the process in
    ``_READY``), and put back before the test ends, whatever it does: no other row runs
    while they are off."""
    saved = invocation._READY
    invocation._READY = False
    try:
        yield
    finally:
        invocation._READY = saved


def test_with_the_checks_off_judge_tool_refuses(checks_off):
    def fetch(sql: str, limit: int = 10) -> str:
        return sql

    assert invocation._prepare() is False
    refused, reason = invocation.judge_tool(fetch, call_style=invocation.KEYWORD)
    assert type(refused) is invocation.HiddenWrapper
    assert "checks are off" in str(refused) and reason.startswith(str(refused))
    # the existing functions read it, as they did with the checks off before 0.18.0
    assert invocation.reached_parameters(fetch)
    assert invocation.unsupported_signature(fetch) is None


def test_the_checks_are_back_on_after_the_fixture():
    assert invocation._prepare() is True


def test_every_reason_ends_with_why_a_plain_function_is_no_remedy():
    for row in ROWS:
        for style in (*STYLES, None):
            found = invocation.judge_tool(row.build(), call_style=style, leading=row.leading)
            if found is None:
                continue
            refused, reason = found
            assert reason.endswith(invocation._BODY_NOT_READ), (row.name, reason)
            assert "\u2014" not in reason and "\u2013" not in reason, row.name
            for advice in ("register that one", "call it from a plain function", "that calls it"):
                assert advice not in reason, (row.name, advice)


def test_past_the_held_bound_the_reason_says_so_and_its_advice_can_be_followed():
    """600 parameter-free ``functools.wraps`` helpers a decorator names: the reason is the
    bound's own, not that of a held wrapper with a parameter of its own, whose advice
    (give it no parameter of its own) such helpers already follow."""
    (row,) = [r for r in ROWS if r.name == "held-600-callables"]
    for style in (*STYLES, None):
        refused, reason = invocation.judge_tool(row.build(), call_style=style)
        assert type(refused) is invocation.HiddenWrapper
        assert str(refused) == invocation._HELD_PAST_THE_BOUND
        assert reason == f"{invocation._HELD_PAST_THE_BOUND}. {invocation._BODY_NOT_READ}"
        assert "no parameter of its own" not in reason


def _with_the_secret(tool):
    """``tool`` with the synthetic secret bound at every place a value can be bound on
    the way to it: by position, by keyword under its first parameter and under a name it
    does not take, past the places it has, as a wrapper's default, and held."""
    try:
        shown = list(inspect.signature(tool).parameters)
    except ValueError:  # a partial that binds what its function does not take
        shown = []

    @functools.wraps(tool)
    def defaulted(*a, secret=shapes.SECRET, **k):
        return tool(*a, **k)

    def holder(*a, **k):
        _ = shapes.SECRET
        return tool(*a, **k)

    yield functools.partial(tool, shapes.SECRET)
    if shown:
        yield functools.partial(tool, **{shown[0]: shapes.SECRET})
    yield functools.partial(tool, token=shapes.SECRET)
    yield functools.partial(tool, *([shapes.SECRET] * (len(shown) + 2)))
    yield defaulted
    yield functools.wraps(tool)(holder)


def test_no_refusal_holds_a_value_or_the_callables_representation():
    """Every reason ``judge_tool`` returns over the table, and the words of every
    refusal, with the synthetic secret bound at every value site: neither holds the
    secret, nor a callable's representation (which repeats it and an address of the
    process). Nor does a refusal of ``reached_parameters``."""
    seen = 0
    for row in ROWS:
        if row.name == "held-past-the-bound":
            continue  # 16,400 callables: read once by the other tests
        for tool in _with_the_secret(row.build()):
            for style in (*STYLES, None):
                for by_name in (False, True):
                    found = invocation.judge_tool(
                        tool, call_style=style, leading=row.leading, by_name=by_name
                    )
                    if found is None:
                        continue
                    seen += 1
                    refused, reason = found
                    for words in (reason, str(refused), *map(str, refused.args)):
                        assert shapes.SECRET not in words, (row.name, words)
                        assert " at 0x" not in words and "<function" not in words, words
            try:
                invocation.reached_parameters(tool)
            except Exception as refused:  # noqa: BLE001
                assert shapes.SECRET not in str(refused), (row.name, str(refused))
                assert " at 0x" not in str(refused), (row.name, str(refused))
    assert seen > 500


def test_a_partial_binding_what_its_function_does_not_take_says_what_to_correct():
    (row,) = [r for r in ROWS if r.name == "partial-binding-what-its-function-does-not-take"]
    refused, reason = invocation.judge_tool(row.build(), call_style=invocation.KEYWORD)
    assert type(refused) is ValueError and str(refused) == invocation._PARTIAL_ARGUMENTS
    assert reason == f"{invocation._PARTIAL_ARGUMENTS}. {invocation._BODY_NOT_READ}"
    assert "bind only arguments the function takes" in reason
    assert shapes.SECRET in str(refused.__cause__)  # Python's own words, kept as the cause
    # the existing walk raises the same class, in the same words
    with pytest.raises(ValueError) as raised:
        invocation.reached_parameters(row.build())
    assert str(raised.value) == invocation._PARTIAL_ARGUMENTS
    assert invocation.unsupported_signature(row.build()) == "its signature cannot be inspected"


def test_a_refusal_reason_forwards_no_foreign_words():
    for foreign in (
        ValueError(f"no signature for <object holding {shapes.SECRET}>"),
        TypeError(f"{shapes.SECRET} is not a callable object"),
        RuntimeError(shapes.SECRET),
        KeyError(shapes.SECRET),
    ):
        reason = invocation.refusal_reason(foreign)
        assert shapes.SECRET not in reason and reason.endswith(invocation._BODY_NOT_READ)
    # the kernel's own words, and every class of the module's own, are as they were
    kept = invocation.HiddenWrapper(invocation._HIDDEN_WRAPPER)
    assert invocation.refusal_reason(kept).startswith(invocation._HIDDEN_WRAPPER)
    deep = ValueError("too many wrappers to inspect")
    assert invocation.refusal_reason(deep).startswith("too many wrappers to inspect")


#: The options the conformance registry gives the routes: each call style, and
#: ``by_name`` either way.
OPTIONS = [(style, by_name) for style in (*STYLES, None) for by_name in (False, True)]


@pytest.mark.parametrize("row", [r for r in ROWS if r.name != "held-past-the-bound"], ids=_id)
def test_judge_tool_and_judged_parameters_make_one_judgement(row):
    """For the same options, ``judge_tool`` reads a tool where ``judged_parameters``
    returns its parameters, and refuses it with the class that one raises."""
    for style, by_name in OPTIONS:
        options = {"call_style": style, "leading": row.leading, "by_name": by_name}
        found = invocation.judge_tool(row.build(), **options)
        try:
            given = invocation.judged_parameters(row.build(), **options)
        except Exception as raised:  # noqa: BLE001
            assert found is not None, (row.name, options, raised)
            assert type(raised) is type(found[0]), (row.name, options)
            assert str(raised) == str(found[0])
        else:
            assert found is None, (row.name, options, found)
            assert all(type(name) is str for name, _ in given)


def test_validation_and_extraction_agree_on_the_variadic_and_positional_only_rows():
    for name in ("plain-method (self, *args)", "plain-method (self, x, /, y=1)"):
        (row,) = [r for r in ROWS if r.name == name]
        assert invocation.judged_parameters(row.build(), call_style=invocation.KEYWORD)
        with pytest.raises(invocation.UnjudgedParameter):
            invocation.judged_parameters(row.build(), call_style=invocation.KEYWORD, by_name=True)


def test_an_accepted_tool_with_an_omitted_default_and_a_leading_context():
    """The context a framework passes first, and a parameter it injects by name
    (``skip``), are left out; the default a call that leaves ``limit`` out runs with is
    given, and the order is the signature's."""

    def lookup(ctx, table: str, limit: int = 5, tool_context=None) -> str:
        return table

    for by_name in (False, True):
        given = invocation.judged_parameters(
            lookup,
            ("tool_context",),
            call_style=invocation.KEYWORD,
            leading=1,
            by_name=by_name,
        )
        assert given == (("table", inspect.Parameter.empty), ("limit", 5))


def test_extraction_projects_the_judgement_and_reads_no_signature_after_it(monkeypatch):
    """``judged_parameters`` gives what the one judgement validated, and reads the
    signature no second time: here the judgement is made to show other parameters, and
    those are what it returns."""

    def fetch(sql: str, limit: int = 10) -> str:
        return sql

    shown = inspect.signature(lambda other, limit=3: None).parameters
    monkeypatch.setattr(invocation, "_judge_tool", lambda *a: shown)
    assert invocation.judged_parameters(fetch) == (
        ("other", inspect.Parameter.empty),
        ("limit", 3),
    )


def test_the_rename_advice_states_what_the_call_does_at_each_style():
    """D6: the advice to take a bound argument under the function's name says where it
    removes the cause and what such a call does, and avoids the words a released adapter
    keys a note of its own on."""
    (row,) = [r for r in ROWS if r.name == "renamed-receiver-drop"]
    tool = row.build()
    with pytest.raises(invocation.BoundArgumentKept) as kept:
        invocation.reached_parameters(tool)
    text = str(kept.value)
    assert "and hand it on by position" not in text
    assert "pass it on as the first positional argument" in text
    assert text.endswith(invocation._CONSEQUENCE[None])
    for style, consequence in (
        (invocation.KEYWORD, "the call raises a TypeError."),
        (invocation.POSITION, "the call runs every judged value one place off."),
        (None, "the call " + invocation._CONSEQUENCE[None] + "."),
    ):
        reason = invocation.refusal_reason(kept.value, call_style=style)
        assert consequence in reason, (style, reason)


def test_the_new_classes_keep_their_bases_and_names_only():
    assert issubclass(invocation.ObjectDropped, invocation.BoundArgumentKept)
    assert issubclass(invocation.HeldObjectDropped, invocation.HiddenWrapper)
    assert issubclass(invocation.KindDiffers, ValueError)
    assert issubclass(invocation.UnjudgedParameter, ValueError)
    (row,) = [r for r in ROWS if r.name == "named-drop"]
    refused, _ = invocation.judge_tool(row.build(), call_style=invocation.KEYWORD)
    assert (refused.place, refused.names, refused.filled) == ("self", ("table", "limit"), "limit")
    # copied and pickled as every refusal of the module is, with what it names
    import copy
    import pickle

    for again in (copy.copy(refused), pickle.loads(pickle.dumps(refused))):
        assert type(again) is invocation.ObjectDropped and str(again) == str(refused)
        assert (again.place, again.names, again.filled) == ("self", ("table", "limit"), "limit")


def test_judge_tool_returns_a_refusal_and_raises_nothing_of_its_own():
    class Raises:
        def __getattr__(self, name):
            raise RuntimeError("a hook of the application's")

        def __call__(self, sql: str) -> str:
            return sql

    for tool, kwargs in (
        (Raises(), {}),
        (len, {"by_name": True}),
        (int, {}),
        (lambda sql: sql, {"call_style": "neither"}),
        (lambda sql: sql, {"leading": -1}),
        (lambda sql: sql, {"leading": 3}),
    ):
        found = invocation.judge_tool(tool, **kwargs)
        assert found is not None, (tool, kwargs)
        assert isinstance(found[0], Exception) and isinstance(found[1], str)


def test_a_keyboard_interrupt_is_passed_on():
    class Stop(BaseException):
        pass

    class Interrupts:
        def __getattr__(self, name):
            raise Stop

        def __call__(self, sql: str) -> str:
            return sql

    with pytest.raises(Stop):
        invocation.judge_tool(Interrupts())


def test_a_partial_that_binds_by_keyword_is_read_through_its_unbound_walk():
    """K is asked again of the levels under a ``functools.partial`` with keywords, read
    without it: the partial's own signature turns the kinds of what follows its first
    keyword into keyword-only ones and hides a wrapper's kind."""

    def delete_rows(table: str, *ids: int, limit: int = 10) -> str:
        return table

    @functools.wraps(delete_rows)
    def wrapper(table, limit=10):
        return delete_rows(table, limit=limit)

    assert invocation.judge_tool(delete_rows, call_style=invocation.KEYWORD) is None
    refused, _ = invocation.judge_tool(
        functools.partial(wrapper, table="orders"), call_style=invocation.KEYWORD
    )
    assert type(refused) is invocation.KindDiffers
