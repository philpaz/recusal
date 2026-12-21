"""Decorator shapes for the bound-object, kind and held family, framework-free.

Each row is a :class:`Shape`: ``build()`` gives a fresh tool; ``args`` are the judged
arguments a call gives; ``verdict`` is what ``invocation.judge_tool`` says at each call
style (``READ``, or ``R`` for refused, with ``refusal`` the class); ``runs`` is what a
call made in that style runs, ungated: ``"as-judged"``, ``"TypeError"``, or the values
the innermost function ran with where they are not the judged ones; ``leading`` counts
the arguments passed by position ahead of the judged ones (a run context, :data:`CTX`);
``limit`` names the stated limit a row that is read and runs otherwise stands under;
``parameters`` is what ``judged_parameters`` gives a row that is read, as names and
defaults (:data:`REQUIRED` for none).

The innermost function of every shape records what it ran with in :data:`RAN`, one dict
per call: the object of a method as ``"<object>"``, the run context as ``"<ctx>"``.
"""

import functools
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

KEYWORD = "keyword"
POSITION = "position"
STYLES = (KEYWORD, POSITION)
READ = "READ"
R = "R"

#: What the innermost function of each shape ran with, one dict per call.
RAN: List[Dict[str, Any]] = []

#: The default of a parameter that has none, in :attr:`Shape.parameters`.
REQUIRED = object()

_ABSENT = object()


class Context:
    """What a framework passes ahead of the judged values (a run context)."""

    def __repr__(self) -> str:
        return "<ctx>"


#: The run context of the rows with a ``leading`` argument.
CTX = Context()


class Holder:
    """The class the method rows put the stack on."""

    def __repr__(self) -> str:
        return "<object>"


def _shown(value: Any) -> Any:
    if isinstance(value, Holder) or (isinstance(value, type) and issubclass(value, Holder)):
        return "<object>"
    if value is CTX:
        return "<ctx>"
    return value


def _rec(**values: Any) -> str:
    RAN.append({name: _shown(value) for name, value in values.items()})
    return "ok"


@dataclass(frozen=True)
class Shape:
    name: str
    build: Callable[[], Any]
    args: Dict[str, Any]
    verdict: Dict[str, str]
    refusal: Optional[type] = None
    runs: Dict[str, Any] = field(default_factory=dict)
    leading: int = 0
    limit: Optional[str] = None
    parameters: Optional[Tuple[Tuple[str, Any], ...]] = None
    note: str = ""


# --- decorators ---------------------------------------------------------------------------


def handon(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, *a, **k):
        return fn(self, *a, **k)

    return w


def passthrough(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(*a, **k):
        return fn(*a, **k)

    return w


def named_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, table, limit=10):
        return fn(table, limit)

    return w


def named_handon(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, table, limit=10):
        return fn(self, table, limit)

    return w


def kwonly_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, *, table, limit=10):
        return fn(table, limit)

    return w


def kwonly_handon(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, *, table, limit=10):
        return fn(self, table, limit)

    return w


def mixed_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, table, *, limit=10):
        return fn(table, limit)

    return w


def cached_named_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    @functools.lru_cache(maxsize=None)
    def w(self, table, limit=10):
        return fn(table, limit)

    return w


def held_under_plain(fn: Any) -> Any:
    inner = named_drop(fn)

    @functools.wraps(fn)
    def outer(*a, **k):
        return inner(*a, **k)

    return outer


def held_under_self(fn: Any) -> Any:
    inner = named_drop(fn)

    @functools.wraps(fn)
    def outer(self, *a, **k):
        return inner(self, *a, **k)

    return outer


def held_handon_under_plain(fn: Any) -> Any:
    inner = named_handon(fn)

    @functools.wraps(fn)
    def outer(*a, **k):
        return inner(*a, **k)

    return outer


def held_two_deep(fn: Any) -> Any:
    inner = named_drop(fn)
    middle = functools.wraps(fn)(lambda *a, **k: inner(*a, **k))

    @functools.wraps(fn)
    def outer(*a, **k):
        return middle(*a, **k)

    return outer


def held_without_wraps(fn: Any) -> Any:
    def inner(self, table, limit=10):  # names nothing as __wrapped__
        return fn(table, limit)

    @functools.wraps(fn)
    def outer(*a, **k):
        return inner(*a, **k)

    return outer


def forget_self(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, *a, **k):
        return fn(*a, **k)

    return w


def forget_in_args(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(*a, **k):
        return fn(*a[1:], **k)

    return w


def _unrelated_base(self, x=1):
    return x


#: A module-level ``functools.wraps`` function that takes ``self`` first and names a
#: parameter after it, which a decorator's body below only names.
UNRELATED = named_handon(_unrelated_base)


def unrelated_helper_named(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, *a, **k):
        _ = UNRELATED
        return fn(self, *a, **k)

    return w


def star_kwonly_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(*a, table, limit=10):
        return fn(table, limit)

    return w


def first_named_forward(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, table, *a, **k):
        return fn(self, table, *a, **k)

    return w


def default_first_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(self, table="d", **k):
        return fn(table, **k)

    return w


# --- method rows --------------------------------------------------------------------------


def _purge(required: bool = False, kwonly_tail: bool = False, defaulted: bool = False) -> Any:
    if kwonly_tail:

        def purge(self, table: str, *, limit: int = 10) -> str:
            return _rec(self=self, table=table, limit=limit)

    elif required:

        def purge(self, table: str, limit: int) -> str:
            return _rec(self=self, table=table, limit=limit)

    elif defaulted:

        def purge(self, table: str = "d0", limit: int = 10) -> str:
            return _rec(self=self, table=table, limit=limit)

    else:

        def purge(self, table: str, limit: int = 10) -> str:
            return _rec(self=self, table=table, limit=limit)

    return purge


def method(deco: Any = None, classmethod_: bool = False, **purge: Any) -> Callable[[], Any]:
    def build() -> Any:
        body = _purge(**purge)
        body = deco(body) if deco is not None else body
        if classmethod_:
            return type("Tools", (Holder,), {"purge": classmethod(body)}).purge
        return type("Tools", (Holder,), {"purge": body})().purge

    return build


def _innermost_names_held() -> Any:
    def purge(self, table: str = "d0", limit: int = 10) -> str:
        _ = UNRELATED
        return _rec(self=self, table=table, limit=limit)

    return type("Tools", (Holder,), {"purge": handon(purge)})().purge


def _plain_star() -> Any:
    class Tools(Holder):
        def run(self, *args):
            return _rec(args=args)

    return Tools().run


def _plain_positional_only() -> Any:
    class Tools(Holder):
        def run(self, x, /, y=1):
            return _rec(x=x, y=y)

    return Tools().run


# --- free functions -----------------------------------------------------------------------


def _fetch(defaulted: bool = True) -> Any:
    if defaulted:

        def fetch(sql: str = "", limit: int = 10) -> str:
            return _rec(sql=sql, limit=limit)

    else:

        def fetch(sql: str, limit: int = 10) -> str:
            return _rec(sql=sql, limit=limit)

    return fetch


def _free_kind_mismatch_correct() -> Any:
    fetch = _fetch()

    @functools.wraps(fetch)
    def w(sql="", *, limit=10):
        return fetch(sql, limit)

    return w


def _free_kind_order_swap() -> Any:
    fetch = _fetch()

    @functools.wraps(fetch)
    def w(limit=10, *, sql=""):
        return fetch(limit, sql)

    return w


def _free_restating() -> Any:
    fetch = _fetch()

    @functools.wraps(fetch)
    def w(sql="", limit=10):
        return fetch(sql, limit)

    return w


def _free_restating_swap() -> Any:
    fetch = _fetch()

    @functools.wraps(fetch)
    def w(sql="", limit=10):
        return fetch(limit, sql)  # its body swaps the values

    return w


def _free_first_named_forward(defaulted: bool) -> Any:
    fetch = _fetch(defaulted)
    if defaulted:

        @functools.wraps(fetch)
        def w(sql="", **k):
            return fetch(sql, **k)

    else:

        @functools.wraps(fetch)
        def w(sql, *a, **k):
            return fetch(sql, *a, **k)

    return w


def _transfer_open() -> Any:
    def transfer(self, account: str, *, amount: int = 7, memo: str = "m0") -> str:
        return _rec(self=self, account=account, amount=amount, memo=memo)

    @functools.wraps(transfer)
    def w(self, account, *, amount=7, memo="m0"):
        return transfer(account, amount)

    return type("Tools", (Holder,), {"transfer": w})().transfer


def _stacked_ordinary_over_named_handon() -> Any:
    return type("Tools", (Holder,), {"purge": handon(named_handon(_purge()))})().purge


# --- R5a: a functools.partial that binds by position -------------------------------------


def _partial_over_restating() -> Any:
    def fetch(tenant: str, sql: str) -> str:
        return _rec(tenant=tenant, sql=sql)

    @functools.wraps(fetch)
    def w(tenant, sql):
        return fetch(tenant, sql)

    return functools.partial(w, "acme")


def _partial_over_positional_only() -> Any:
    def f(a, /, **kw):
        return _rec(a=a, kw=kw)

    return functools.partial(f, 1)


#: A synthetic secret, bound where a value can be, that no refusal's words may hold.
SECRET = "sk-SYNTHETIC-SECRET-12345"


def _partial_binding_what_its_function_does_not_take() -> Any:
    def fetch(sql: str, limit: int = 10) -> str:
        return _rec(sql=sql, limit=limit)

    return functools.partial(fetch, token=SECRET)


def _partial_plain() -> Any:
    def fetch(tenant: str, sql: str, limit: int = 10) -> str:
        return _rec(tenant=tenant, sql=sql, limit=limit)

    return functools.partial(fetch, "acme")


# --- the leading context -----------------------------------------------------------------


def _lookup() -> Any:
    def lookup(ctx, table: str, limit: int = 5) -> str:
        return _rec(ctx=ctx, table=table, limit=limit)

    return lookup


def _ctx(deco: Any = None) -> Callable[[], Any]:
    def build() -> Any:
        tool = _lookup()
        return deco(tool) if deco is not None else tool

    return build


def _lookup_required() -> Any:
    def lookup(ctx, table: str, limit: int) -> str:
        return _rec(ctx=ctx, table=table, limit=limit)

    return lookup


def ctx_restating_drop(fn: Any) -> Any:
    """Restates the function's parameters, the context's place with them, and passes the
    judged values on without the context: each runs one place off, and ``limit`` at its
    default (rule L of ``judge_tool``)."""

    @functools.wraps(fn)
    def w(ctx, table, limit=5):
        return fn(table, limit)

    return w


def ctx_restating_handon(fn: Any) -> Any:
    """The same signature, handing the context on: runs correctly, and is refused all the
    same, since the signature cannot tell it from the one that drops the context."""

    @functools.wraps(fn)
    def w(ctx, table, limit=5):
        return fn(ctx, table, limit)

    return w


def ctx_restating_drop_required(fn: Any) -> Any:
    """Drops the context over a function that gives no parameter a default: the values
    run one place off would leave ``limit`` with nothing, so the call fails and the shape
    is read."""

    @functools.wraps(fn)
    def w(ctx, table, limit):
        return fn(table, limit)

    return w


def _ctx_required(deco: Any) -> Callable[[], Any]:
    def build() -> Any:
        return deco(_lookup_required())

    return build


def ctx_named(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(ctx, *a, **k):
        return fn(ctx, *a, **k)

    return w


def ctx_named_otherwise(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(c, *a, **k):
        return fn(c, *a, **k)

    return w


def ctx_forgotten(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(c, *a, **k):
        return fn(*a, **k)

    return w


def _audit(ctx, table):
    return table


#: A module-level ``functools.wraps`` helper that takes the context first and names a
#: parameter after it, one the tool declares (so the held rule of 0.17.2 reads it): a
#: decorator whose body only names it is refused although it runs correctly.
AUDIT = functools.wraps(_audit)(lambda ctx, table: table)


def ctx_names_a_helper(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(*a, **k):
        _ = AUDIT
        return fn(*a, **k)

    return w


def held_object_with_a_non_plain_call(fn: Any) -> Any:
    """A held class-based wrapper named for the function (``functools.update_wrapper``)
    whose ``__call__`` is a ``staticmethod`` with a parameter of its own (``mode``): its
    parameters cannot be read from a code object, and the held rule of 0.17.2 does not
    stand on it. Rule H refuses it as it stands; it runs correctly."""

    def forward(*a, mode="unsafe", **k):
        return fn(*a, **k)

    caller = type("Caller", (), {"__call__": staticmethod(forward)})
    held = functools.update_wrapper(caller(), fn)

    @functools.wraps(fn)
    def outer(*a, **k):
        return held(*a, **k)

    return outer


# --- the held bound, past 16,384 callables -----------------------------------------------


def held_past_the_bound(count: int = 16_400) -> Callable[[], Any]:
    """A method whose decorator names ``count`` module globals, each a ``functools.wraps``
    function of no parameter: what it holds is more callables than one walk's held reading
    stands on, so the tool is refused as it stands (``HiddenWrapper``)."""

    def build() -> Any:
        def target() -> None:
            return None

        space: Dict[str, Any] = {"functools": functools, "target": target, "_rec": _rec}
        names = [f"filler_{index}" for index in range(count)]
        lines: List[str] = []
        for name in names:
            lines += ["@functools.wraps(target)", f"def {name}():", "    pass"]
        lines += [
            "def purge(self, table: str, limit: int = 10) -> str:",
            "    return _rec(self=self, table=table, limit=limit)",
            "@functools.wraps(purge)",
            "def outer(self, *a, **k):",
            "    if False:",
            f"        {'; '.join(names)}",
            "    return purge(self, *a, **k)",
        ]
        exec(compile("\n".join(lines), "<held-bound>", "exec"), space)  # noqa: S102
        return type("Tools", (Holder,), {"purge": space["outer"]})().purge

    return build


# --- the rows -----------------------------------------------------------------------------

BOTH_READ = {KEYWORD: READ, POSITION: READ}
BOTH_R = {KEYWORD: R, POSITION: R}
AS_JUDGED = {KEYWORD: "as-judged", POSITION: "as-judged"}
METHOD_ARGS = {"table": "t", "limit": 5}
PURGE = (("table", REQUIRED), ("limit", 10))
OFF_SELF = {"self": "t", "table": 5, "limit": 10}


def _rows() -> List[Shape]:
    # deferred imports keep this module importable without the kernel on the path
    from recusal.invocation import (
        BoundArgumentKept,
        HeldObjectDropped,
        HiddenWrapper,
        KindDiffers,
        ObjectDropped,
    )

    return [
        # ordinary method stacks: read, and they run as judged
        Shape("plain-method", method(), METHOD_ARGS, BOTH_READ, runs=AS_JUDGED, parameters=PURGE),
        Shape("handon", method(handon), METHOD_ARGS, BOTH_READ, runs=AS_JUDGED, parameters=PURGE),
        Shape(
            "passthrough",
            method(passthrough),
            METHOD_ARGS,
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=PURGE,
        ),
        # paired ordinary READ rows for every refusal family (the reader's probe)
        Shape(
            "handon(handon)",
            method(lambda f: handon(handon(f)), defaulted=True),
            METHOD_ARGS,
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("table", "d0"), ("limit", 10)),
        ),
        Shape(
            "passthrough(handon)",
            method(lambda f: passthrough(handon(f)), defaulted=True),
            METHOD_ARGS,
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("table", "d0"), ("limit", 10)),
        ),
        Shape(
            "handon(passthrough)",
            method(lambda f: handon(passthrough(f)), defaulted=True),
            METHOD_ARGS,
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("table", "d0"), ("limit", 10)),
        ),
        Shape(
            "handon(lru_cache)",
            method(lambda f: handon(functools.lru_cache(maxsize=None)(f)), defaulted=True),
            METHOD_ARGS,
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("table", "d0"), ("limit", 10)),
        ),
        # R3 and the frame of R1, R2, R4: a naming wrapper the object goes past
        Shape(
            "named-drop",
            method(named_drop),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape("named-handon", method(named_handon), METHOD_ARGS, BOTH_R, ObjectDropped, AS_JUDGED),
        Shape(
            "kwonly-drop",
            method(kwonly_drop),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: "TypeError"},
        ),
        Shape(
            "kwonly-handon",
            method(kwonly_handon),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: "as-judged", POSITION: "TypeError"},
        ),
        Shape(
            "mixed-drop",
            method(mixed_drop),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: "TypeError"},
        ),
        Shape(
            "named-drop-required",
            method(named_drop, required=True),
            METHOD_ARGS,
            BOTH_R,
            KindDiffers,
            {KEYWORD: "TypeError", POSITION: "TypeError"},
            note="refused by K (a default not the function's own): named-drop-required is no "
            "longer a stated limit",
        ),
        Shape(
            "named-drop-kwonly-tail",
            method(named_drop, kwonly_tail=True),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape(
            "cached-named-drop",
            method(cached_named_drop),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape(
            "classmethod-named-drop",
            method(named_drop, classmethod_=True),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape(
            "stacked-ordinary-over-named-handon",
            _stacked_ordinary_over_named_handon,
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            AS_JUDGED,
        ),
        Shape(
            "transfer-open",
            _transfer_open,
            {"account": "ACCT", "amount": 55, "memo": "MEMO"},
            BOTH_R,
            ObjectDropped,
            {
                KEYWORD: {"self": "ACCT", "account": 55, "amount": 7, "memo": "m0"},
                POSITION: {"self": "ACCT", "account": 55, "amount": 7, "memo": "m0"},
            },
        ),
        Shape(
            "first-named-forward (method)",
            method(first_named_forward, defaulted=True),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            AS_JUDGED,
        ),
        Shape(
            "default-first-drop",
            method(default_first_drop, defaulted=True),
            METHOD_ARGS,
            BOTH_R,
            ObjectDropped,
            {KEYWORD: {"self": "t", "table": "d0", "limit": 5}, POSITION: "TypeError"},
        ),
        Shape(
            "handon over (self, *args)",
            lambda: (
                type("Tools", (Holder,), {"run": handon(lambda self, *args: _rec(args=args))})().run
            ),
            {},
            BOTH_R,
            ObjectDropped,
            AS_JUDGED,
        ),
        # K: a wrapper's kinds, order and defaults against the function's
        Shape(
            "star-kwonly-drop",
            method(star_kwonly_drop, defaulted=True),
            METHOD_ARGS,
            BOTH_R,
            KindDiffers,
            {
                KEYWORD: {"self": "t", "table": 5, "limit": 10},
                POSITION: "TypeError",
            },
        ),
        Shape(
            "free-kind-mismatch-correct",
            _free_kind_mismatch_correct,
            {"sql": "s", "limit": 5},
            BOTH_R,
            KindDiffers,
            {KEYWORD: "as-judged", POSITION: "TypeError"},
        ),
        Shape(
            "free-kind-order-swap",
            _free_kind_order_swap,
            {"sql": "s", "limit": 5},
            BOTH_R,
            KindDiffers,
            {KEYWORD: {"sql": 5, "limit": "s"}, POSITION: "TypeError"},
        ),
        Shape(
            "free-first-named-forward",
            lambda: _free_first_named_forward(True),
            {"sql": "s", "limit": 5},
            BOTH_R,
            KindDiffers,
            {KEYWORD: "as-judged", POSITION: "TypeError"},
        ),
        Shape(
            "free-first-named-forward-required",
            lambda: _free_first_named_forward(False),
            {"sql": "s", "limit": 5},
            BOTH_R,
            KindDiffers,
            AS_JUDGED,
        ),
        Shape(
            "free-restating",
            _free_restating,
            {"sql": "s", "limit": 5},
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("sql", ""), ("limit", 10)),
        ),
        # R5a, under every call style
        Shape(
            "partial-over-restating-wrapper",
            _partial_over_restating,
            {"sql": "s"},
            BOTH_R,
            ObjectDropped,
            AS_JUDGED,
        ),
        Shape(
            "partial-over-positional-only-and-kwargs",
            _partial_over_positional_only,
            {"a": 5},
            BOTH_R,
            ObjectDropped,
            {KEYWORD: {"a": 1, "kw": {"a": 5}}, POSITION: {"a": 1, "kw": {"a": 5}}},
        ),
        Shape(
            "partial-binding-what-its-function-does-not-take",
            _partial_binding_what_its_function_does_not_take,
            {"sql": "s"},
            BOTH_R,
            ValueError,
            {KEYWORD: "TypeError", POSITION: "TypeError"},
            note="inspect.signature's words for it repeat the partial and its values: the "
            "refusal's words are the kernel's own",
        ),
        Shape(
            "partial-plain",
            _partial_plain,
            {"sql": "s", "limit": 5},
            BOTH_READ,
            runs=AS_JUDGED,
            parameters=(("sql", REQUIRED), ("limit", 10)),
        ),
        # H: what a decorator holds
        Shape(
            "held-under-plain",
            method(held_under_plain),
            METHOD_ARGS,
            BOTH_R,
            HeldObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape(
            "held-under-self",
            method(held_under_self),
            METHOD_ARGS,
            BOTH_R,
            HiddenWrapper,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
            note="R0: the walk of the method's function, unbound, refuses the held wrapper",
        ),
        Shape(
            "held-handon-under-plain",
            method(held_handon_under_plain),
            METHOD_ARGS,
            BOTH_R,
            HeldObjectDropped,
            AS_JUDGED,
        ),
        Shape(
            "held-two-deep",
            method(held_two_deep),
            METHOD_ARGS,
            BOTH_R,
            HeldObjectDropped,
            {KEYWORD: OFF_SELF, POSITION: OFF_SELF},
        ),
        Shape(
            "unrelated-helper-named",
            method(unrelated_helper_named),
            METHOD_ARGS,
            BOTH_R,
            HiddenWrapper,
            AS_JUDGED,
            note="the held rule of 0.17.2 refuses it first (a held wrapper's own parameter)",
        ),
        Shape(
            "innermost-names-held",
            _innermost_names_held,
            METHOD_ARGS,
            BOTH_R,
            HeldObjectDropped,
            AS_JUDGED,
        ),
        Shape(
            "held-600-callables",
            held_past_the_bound(600),
            METHOD_ARGS,
            BOTH_R,
            HiddenWrapper,
            AS_JUDGED,
            note="past rule H's bound of 512 held callables in one walk, the bound "
            "recusal-google-adk 0.2.2 refuses at",
        ),
        Shape(
            "held-object-with-a-non-plain-call",
            method(held_object_with_a_non_plain_call),
            METHOD_ARGS,
            BOTH_R,
            HiddenWrapper,
            AS_JUDGED,
            note="a held wrapper whose parameters cannot be read from a code object is "
            "refused, never passed over",
        ),
        Shape(
            "held-past-the-bound",
            held_past_the_bound(),
            METHOD_ARGS,
            BOTH_R,
            HiddenWrapper,
            AS_JUDGED,
        ),
        # the plain methods the parameter rules alone refuse (by_name)
        Shape("plain-method (self, *args)", _plain_star, {}, BOTH_READ, runs={}, parameters=None),
        Shape(
            "plain-method (self, x, /, y=1)",
            _plain_positional_only,
            {},
            BOTH_READ,
            runs={},
            parameters=None,
        ),
        # the leading context
        Shape(
            "ctx-plain",
            _ctx(),
            {"table": "t", "limit": 3},
            BOTH_READ,
            runs=AS_JUDGED,
            leading=1,
            parameters=(("table", REQUIRED), ("limit", 5)),
        ),
        Shape(
            "ctx-passthrough",
            _ctx(passthrough),
            {"table": "t", "limit": 3},
            BOTH_READ,
            runs=AS_JUDGED,
            leading=1,
            parameters=(("table", REQUIRED), ("limit", 5)),
        ),
        Shape(
            "ctx-named",
            _ctx(ctx_named),
            {"table": "t", "limit": 3},
            BOTH_R,
            KindDiffers,
            AS_JUDGED,
            leading=1,
        ),
        Shape(
            "ctx-named-otherwise",
            _ctx(ctx_named_otherwise),
            {"table": "t", "limit": 3},
            BOTH_R,
            KindDiffers,
            AS_JUDGED,
            leading=1,
        ),
        Shape(
            "ctx-forgotten",
            _ctx(ctx_forgotten),
            {"table": "t", "limit": 3},
            BOTH_R,
            KindDiffers,
            {KEYWORD: "TypeError", POSITION: {"ctx": "t", "table": 3, "limit": 5}},
            leading=1,
        ),
        Shape(
            "ctx-names-a-helper",
            _ctx(ctx_names_a_helper),
            {"table": "t", "limit": 3},
            BOTH_R,
            HeldObjectDropped,
            AS_JUDGED,
            leading=1,
        ),
        Shape(
            "ctx-restating-drop",
            _ctx(ctx_restating_drop),
            {"table": "t", "limit": 3},
            BOTH_R,
            ObjectDropped,
            {
                KEYWORD: {"ctx": "t", "table": 3, "limit": 5},
                POSITION: {"ctx": "t", "table": 3, "limit": 5},
            },
            leading=1,
        ),
        Shape(
            "ctx-restating-handon",
            _ctx(ctx_restating_handon),
            {"table": "t", "limit": 3},
            BOTH_R,
            ObjectDropped,
            AS_JUDGED,
            leading=1,
            note="refused although it runs correctly",
        ),
        Shape(
            "ctx-restating-drop-required",
            _ctx_required(ctx_restating_drop_required),
            {"table": "t", "limit": 3},
            BOTH_READ,
            runs={KEYWORD: "TypeError", POSITION: "TypeError"},
            leading=1,
            parameters=(("table", REQUIRED), ("limit", REQUIRED)),
        ),
        # stated limits: read, and run as each says
        Shape(
            "forget-self",
            method(forget_self),
            METHOD_ARGS,
            BOTH_READ,
            runs={KEYWORD: "TypeError", POSITION: OFF_SELF},
            limit="forget-self",
            parameters=PURGE,
        ),
        Shape(
            "forget-in-args",
            method(forget_in_args),
            METHOD_ARGS,
            BOTH_READ,
            runs={KEYWORD: "TypeError", POSITION: OFF_SELF},
            limit="forget-in-args",
            parameters=PURGE,
        ),
        Shape(
            "free-restating-swap",
            _free_restating_swap,
            {"sql": "s", "limit": 5},
            BOTH_READ,
            runs={KEYWORD: {"sql": 5, "limit": "s"}, POSITION: {"sql": 5, "limit": "s"}},
            limit="free-restating-swap",
            parameters=(("sql", ""), ("limit", 10)),
        ),
        Shape(
            "held-without-wraps",
            method(held_without_wraps),
            METHOD_ARGS,
            BOTH_READ,
            runs={KEYWORD: OFF_SELF, POSITION: OFF_SELF},
            limit="held-without-wraps",
            parameters=PURGE,
        ),
        # R5b: a receiver's place under another name, refused for a call by position alone
        Shape(
            "receiver-otherwise-handed-on",
            _receiver_otherwise(False),
            {"sql": "S", "force": True},
            {KEYWORD: READ, POSITION: R},
            ObjectDropped,
            AS_JUDGED,
            parameters=(("sql", "x"), ("force", False)),
        ),
        Shape(
            "receiver-otherwise-dropped",
            _receiver_otherwise(True),
            {"sql": "S", "force": True},
            {KEYWORD: READ, POSITION: R},
            ObjectDropped,
            {KEYWORD: "TypeError", POSITION: {"conn": "S", "sql": True, "force": False}},
            parameters=(("sql", "x"), ("force", False)),
            note="read by keyword, where the call fails; refused by position, where it runs off",
        ),
        # BoundArgumentKept, the walk's own: the class the existing functions raise
        Shape(
            "renamed-receiver-drop",
            lambda: type("Tools", (Holder,), {"purge": _renamed_drop(_purge())})().purge,
            METHOD_ARGS,
            BOTH_R,
            BoundArgumentKept,
            {KEYWORD: "TypeError", POSITION: OFF_SELF},
        ),
    ]


def _receiver_otherwise(drops: bool) -> Callable[[], Any]:
    """R5b: a method over a ``functools.wraps`` wrapper of a free function whose first
    parameter is not named as an object's. Read by keyword; refused for a call by
    position, which would run every value one place off where the wrapper drops the
    object."""

    def build() -> Any:
        def run(conn, sql: str = "x", force: bool = False) -> str:
            return _rec(conn=conn, sql=sql, force=force)

        if drops:

            @functools.wraps(run)
            def wrapper(*a, **k):
                return run(*a[1:], **k)

        else:

            @functools.wraps(run)
            def wrapper(*a, **k):
                return run(*a, **k)

        return type("Tools", (Holder,), {"run": wrapper})().run

    return build


def _renamed_drop(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(this, *a, **k):
        return fn(*a, **k)

    return w


#: Every row, built once the kernel can be imported.
ROWS: List[Shape] = []


def rows() -> List[Shape]:
    if not ROWS:
        ROWS.extend(_rows())
    return ROWS


def _parameters_of(tool: Any) -> Any:
    import inspect

    return inspect.signature(tool).parameters


def call(row: Shape, tool: Any, style: str) -> Any:
    """Call ``tool`` ungated with ``row.args`` as a framework of ``style`` calls it: the
    leading context first, by position; then, by keyword, every parameter a keyword can
    fill (but a positional-only one, and every one before a ``*args``), or, by position,
    every parameter before the first ``*args``, keyword-only or ``**kwargs``."""
    try:
        parameters = list(_parameters_of(tool).values())[row.leading :]
    except ValueError:  # a signature ``inspect`` cannot read: every value by keyword
        return tool(*([CTX] * row.leading), **row.args)
    star = next((i for i, p in enumerate(parameters) if p.kind is p.VAR_POSITIONAL), None)
    positional: List[Any] = [CTX] * row.leading
    named: Dict[str, Any] = {}
    shown = {parameter.name for parameter in parameters}
    if any(parameter.kind is parameter.VAR_KEYWORD for parameter in parameters):
        # what the signature shows no parameter for goes in its ``**kwargs``, by keyword
        named.update({name: value for name, value in row.args.items() if name not in shown})
    for index, parameter in enumerate(parameters):
        if parameter.name not in row.args:
            continue
        value = row.args[parameter.name]
        by_position = parameter.kind is parameter.POSITIONAL_ONLY or (
            star is not None and index < star
        )
        if style == POSITION:
            by_position = parameter.kind in (
                parameter.POSITIONAL_ONLY,
                parameter.POSITIONAL_OR_KEYWORD,
            ) and (star is None or index < star)
        if by_position:
            positional.append(value)
        else:
            named[parameter.name] = value
    return tool(*positional, **named)


def runs(row: Shape, style: str) -> Any:
    """What a call in ``style`` runs, ungated: ``"as-judged"`` where the innermost
    function ran with every judged value under its name and every other parameter at its
    shown default, ``"TypeError"`` where the call raised one, and otherwise what it ran
    with."""
    tool = row.build()
    del RAN[:]
    try:
        call(row, tool, style)
    except TypeError:
        return "TypeError"
    ran = dict(RAN[-1]) if RAN else {}
    shown = [
        parameter
        for parameter in list(_parameters_of(tool).values())[row.leading :]
        if parameter.kind not in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)
    ]
    expected = {
        parameter.name: row.args.get(parameter.name, parameter.default) for parameter in shown
    }
    judged = set(map(repr, row.args.values()))
    # every parameter the tool shows ran with its judged value, or its shown default; and
    # what the shape binds itself (an object, a context, a partial's value) ran with no
    # judged value
    held = all(ran.get(name, _ABSENT) == value for name, value in expected.items())
    # a judged name the tool shows no parameter for, that the function takes all the same
    held = held and all(
        ran[name] == value
        for name, value in row.args.items()
        if name in ran and name not in expected
    )
    bound = all(
        repr(value) not in judged
        for name, value in ran.items()
        if name not in expected and not isinstance(value, (tuple, dict))
    )
    return "as-judged" if RAN and held and bound else ran
