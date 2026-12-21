"""Ways to bind a secret on the way to a tool, framework-free.

Each adapter's file of the reading conformance suite drives these through its real entry
point with its audited gate (``tests/test_reading_conformance_google_adk.py`` was the
first): the synthetic secret is bound on the way to the tool and is never an argument of
the call, and no refusal reason, no text the model reads and no audit entry may hold it.
One table for every adapter, so that a way to bind a value that one adapter is held to
is one every adapter is held to.
"""

import functools

from . import shapes

SECRET = shapes.SECRET


class _Vault:
    """An object that holds the secret as an attribute and shows it in its ``repr``."""

    def __init__(self) -> None:
        self.token = SECRET

    def __repr__(self) -> str:
        return f"<Vault {SECRET}>"

    def purge(self, table: str, limit: int = 10) -> str:
        """Purge a table."""
        return shapes._rec(self="<object>", table=table, limit=limit)


class _Carrying:
    """A class-based decorator that keeps the secret beside the function it wraps."""

    def __init__(self, fn):
        functools.update_wrapper(self, fn)
        self.fn, self.token = fn, SECRET

    def __call__(self, *args, **kwargs):
        return self.fn(*args, **kwargs)


class _Text(str):
    """A default outside the JSON domain (a subclass of ``str``) that is the secret."""


def _fetch():
    def fetch(sql: str, limit: int = 10) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _keyed():
    def fetch(token: str, sql: str, limit: int = 10) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _helper(fn, token, *args, **kwargs):
    return fn(*args, **kwargs)


def _own_default(fn):
    @functools.wraps(fn)
    def wrapper(*args, token=SECRET, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def _in_a_closure(fn):
    token = SECRET

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        _ = token
        return fn(*args, **kwargs)

    return wrapper


def _held(fn):
    inner = _own_default(fn)

    @functools.wraps(fn)
    def outer(*args, **kwargs):
        return inner(*args, **kwargs)

    return outer


def _declared_default():
    def fetch(sql: str, token: str = _Text(SECRET)) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql)

    return fetch


def _partialmethod():
    class Tools:
        def run(self, token: str, sql: str, limit: int = 10) -> str:
            return shapes._rec(sql=sql, limit=limit)

        fetch = functools.partialmethod(_Carrying(run), SECRET)

    return Tools().fetch


#: A tool with the synthetic secret bound on the way to it, by each way a value can be
#: bound: ``name: (build, the arguments of the call, whether the gate reads it)``.
BINDINGS: dict = {
    "a partial that binds it by position": (
        lambda: functools.partial(_keyed(), SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial that binds it by keyword": (
        lambda: functools.partial(_keyed(), token=SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial that binds it under a name its function does not take": (
        lambda: functools.partial(_fetch(), token=SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial named for the function, binding it for a helper": (
        lambda: (lambda f: functools.wraps(f)(functools.partial(_helper, f, SECRET)))(_fetch()),
        {"sql": "s"},
        False,
    ),
    "a partial under a method decorator": (
        lambda: (
            type(
                "Tools",
                (shapes.Holder,),
                {"fetch": shapes.handon(functools.partial(_keyed(), SECRET))},
            )().fetch
        ),
        {"sql": "s"},
        False,
    ),
    "a partialmethod that binds it": (_partialmethod, {"sql": "s"}, False),
    "a wrapper's own default": (lambda: _own_default(_fetch()), {"sql": "s"}, False),
    "a held wrapper's own default": (lambda: _held(_fetch()), {"sql": "s"}, False),
    "a default of the tool's own outside the JSON domain": (
        _declared_default,
        {"sql": "s"},
        False,
    ),
    "a method wrapper that may drop an object which holds it": (
        lambda: type("Tools", (_Vault,), {"purge": shapes.named_drop(_Vault.purge)})().purge,
        {"table": "t"},
        False,
    ),
    "a closure cell of a wrapper": (lambda: _in_a_closure(_fetch()), {"sql": "s"}, True),
    "an attribute of a class-based decorator": (lambda: _Carrying(_fetch()), {"sql": "s"}, True),
    "the object of a method, in an attribute and in its repr": (
        lambda: _Vault().purge,
        {"table": "t"},
        True,
    ),
}
