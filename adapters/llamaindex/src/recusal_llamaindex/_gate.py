"""A fail-closed gate for LlamaIndex's local ``FunctionTool`` call surfaces.

LlamaIndex invokes a FunctionTool's callback only after its local function has run, so a
callback cannot enforce a policy. ``gated_tool`` instead returns a FunctionTool subclass
whose ``call`` and ``acall`` methods prepare the arguments before delegating to the stock
implementation. Only a tool wrapped by it, or by ``audited_tool``, is covered; hosted tools and
unwrapped FunctionTools are outside this adapter's boundary.

Whether a tool can be judged, and the parameters a call of it fills, is the kernel's one
reading (``recusal.invocation.judged_parameters``), asked the way LlamaIndex calls a tool.
"""

from __future__ import annotations

import inspect
import typing
from typing import Any, Callable, List, NoReturn, Optional, Sequence

from dirtyjson.attributed_containers import (  # type: ignore[import-untyped]
    AttributedDict,
    AttributedList,
)
from llama_index.core.tools import FunctionTool
from llama_index.core.tools.function_tool import async_to_sync, sync_to_async
from llama_index.core.tools.types import ToolOutput
from pydantic import TypeAdapter, ValidationError

from recusal import Finding, decide
from recusal.invocation import KEYWORD, detached, judged_parameters, refusal_reason

Policy = Callable[[str, dict], List[Any]]

#: How LlamaIndex calls a tool, which is what the kernel is asked with: ``FunctionTool.call``
#: and ``acall`` run ``fn(*args, **all_kwargs)``, and this gate refuses a call that has
#: positional arguments, so every value goes by keyword. The workflow ``Context`` is among
#: those keywords, under its parameter's name, so it is a name to skip and no leading
#: argument.
_CALL: dict[str, Any] = {"call_style": KEYWORD, "leading": 0, "by_name": True}

#: What a FunctionTool keeps that a call of it uses. Copied by name into a tool of the gate's
#: own, so an attribute set on the source object (a ``call`` of its own, say) is left behind.
_KEPT = (
    "_real_fn",
    "_fn",
    "_async_fn",
    "requires_context",
    "ctx_param_name",
    "_metadata",
    "_callback",
    "_async_callback",
)

#: What parsed model output is made of. An agent puts its own ``Context`` in the context
#: parameter; a value of one of these types there can be the model's.
_DATA = (dict, list, str, int, float, bool, type(None))


def _plain(value: Any) -> Any:
    """``value`` with the containers of LlamaIndex's ReAct parser made plain ones.

    ``ReActAgent`` reads the model's arguments with ``dirtyjson``, whose two containers are
    subclasses of ``dict`` and ``list``, which the kernel does not judge. Only those two are
    made plain: any other subclass is refused.
    """
    if type(value) in (dict, AttributedDict):
        return {name: _plain(item) for name, item in dict.items(value)}
    if type(value) in (list, AttributedList):
        return [_plain(item) for item in list.__iter__(value)]
    return value


async def _nothing() -> None:
    """Only its wrapper's code object is read."""


#: The two wrappers LlamaIndex puts around a tool's function to give it the other calling
#: form, and the name under which each holds that function.
_FORMS = (
    (sync_to_async(lambda: None).__code__, "fn"),
    (async_to_sync(_nothing).__code__, "func_async"),
)


def _own_function(fn: Any) -> Any:
    """The application's function that ``fn`` runs: ``fn``, or what LlamaIndex wrapped."""
    for code, name in _FORMS:
        if getattr(fn, "__code__", None) is code:
            return fn.__closure__[code.co_freevars.index(name)].cell_contents
    return fn


def _converted(function: Any, values: dict[str, Any], unset: set[str]) -> dict[str, Any]:
    """``values`` converted to the types the function declares, less the ``unset`` ones.

    LlamaIndex passes the model's values as they are, and a plain ``pydantic.validate_call``
    would convert them after judgment: ``"on"`` judged, ``True`` run. Raises ``ValueError``
    naming the parameter and never its value.
    """
    hints = typing.get_type_hints(inspect.unwrap(function), include_extras=True)
    made = {}
    for name, value in values.items():
        if name not in unset:
            declared: TypeAdapter[Any] = TypeAdapter(hints[name])
            try:
                value = declared.validate_python(value)
            except ValidationError:
                raise ValueError(f"`{name}` does not validate against its type") from None
        made[name] = value
    return made


class FunctionNotHandedOut(TypeError, AttributeError):
    """A gated tool was asked for its function. Also an ``AttributeError``, so that
    ``hasattr`` and ``inspect.getmembers`` work on a gated tool."""


def _unknown(names: list[str]) -> str:
    """The reason for arguments the tool does not take. The model wrote their names, and the
    reason is on the audit log, so only a few that could be a parameter's name are shown."""
    shown = [name for name in names if name.isidentifier() and len(name) <= 40][:5]
    if not shown:
        return f"{len(names)} argument(s) the tool does not take"
    more = f" and {len(names) - len(shown)} more" if len(names) > len(shown) else ""
    return f"unknown parameter(s) {shown!r}{more}"


def _unjudgeable(tool_name: str, detail: str, proposal: dict, record: dict[str, Any]) -> str:
    """The reason for a call refused before any policy runs. With recording arguments the
    refusal is one entry on the log, bound to the arguments as they were proposed."""
    if not record:
        return f"Recusal refused `{tool_name}`: {detail}"

    def unjudgeable(_name: str, _input: dict) -> List[Any]:
        return [Finding.fail("recusal_unjudgeable_input", severity="CRITICAL", message=detail)]

    try:
        return decide(tool_name, proposal, unjudgeable, safe_errors=True, **record)[1]
    except Exception as exc:  # noqa: BLE001, the refusal stands if it cannot be recorded
        return f"Recusal refused `{tool_name}`: {detail} (not recorded: {type(exc).__name__})"


class GatedFunctionTool(FunctionTool):
    """A stock FunctionTool that judges the exact named data it will receive.

    Context is host input rather than model input and is deliberately omitted from policy
    evidence. Positional arguments are refused because a policy cannot judge them by name.
    A function the kernel does not read is refused before its policy or body runs.
    """

    def __init__(
        self, source: FunctionTool, policy: Policy, record: Optional[dict[str, Any]] = None
    ) -> None:
        if type(source) is not FunctionTool:
            raise TypeError("gated_tool supports a stock llama_index FunctionTool only")
        # LlamaIndex reads a tool's ``_fn`` in places (``OnDemandLoaderTool``), so the function
        # is kept by a stock tool of the gate's own and not by this object
        inner = FunctionTool.__new__(FunctionTool)
        for name in _KEPT:
            setattr(inner, name, getattr(source, name))
        inner.partial_params = {}  # the gate fills these in, and defaults, before judgment
        inner._field_defaults = {}
        self._recusal_inner = inner
        self._metadata = source.metadata
        self.requires_context = source.requires_context
        self.ctx_param_name = source.ctx_param_name
        self.partial_params = dict(source.partial_params)
        self._recusal_policy = policy
        self._recusal_record = dict(record or {})
        self._recusal_gated = True

    def _hands_out_no_function(self) -> NoReturn:
        raise FunctionNotHandedOut(
            "a gated tool does not hand out its function, which would run unjudged; "
            "call the tool itself"
        )

    @property
    def real_fn(self) -> Callable[..., Any]:
        """The function, whose signature LlamaIndex reads here. Calling it is not gated."""
        return self._recusal_inner.real_fn

    @property
    def fn(self) -> Callable[..., Any]:
        """Refused: the function alone runs without the policy."""
        self._hands_out_no_function()

    @property
    def async_fn(self) -> Callable[..., Any]:
        """Refused, as ``fn`` is."""
        self._hands_out_no_function()

    @property
    def _fn(self) -> Callable[..., Any]:  # type: ignore[override]
        self._hands_out_no_function()

    @property
    def _async_fn(self) -> Callable[..., Any]:  # type: ignore[override]
        self._hands_out_no_function()

    def to_langchain_tool(self, **langchain_tool_kwargs: Any) -> Any:
        """Refused: LangChain would run the function without the policy."""
        self._hands_out_no_function()

    def to_langchain_structured_tool(self, **langchain_tool_kwargs: Any) -> Any:
        """Refused, as ``to_langchain_tool`` is."""
        self._hands_out_no_function()

    def _shown(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """The arguments without the host's Context."""
        return {name: value for name, value in kwargs.items() if name != self.ctx_param_name}

    def _refusal(self, reason: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> ToolOutput:
        shown = self._shown(kwargs)
        return ToolOutput(
            content=reason,
            tool_name=self.metadata.get_name(),
            raw_input={"args": args, "kwargs": shown},
            raw_output=None,
            is_error=True,
        )

    def _prepare(
        self, function: Any, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        """The keywords to run ``function`` with, and None; or the reason it is refused."""
        tool_name = self.metadata.get_name()

        record = self._recusal_record
        proposal = self._shown(kwargs)
        if isinstance(kwargs.get(self.ctx_param_name or ""), _DATA):
            proposal = dict(kwargs)  # data in the context parameter is no host Context
        if args:
            proposal = {"args": list(args), "kwargs": proposal}

        def refused(detail: str) -> tuple[dict[str, Any], str]:
            return {}, _unjudgeable(tool_name, detail, proposal, record)

        if args:
            return refused(
                "positional arguments are unsupported; every argument must be judged by name"
            )
        given = {**self.partial_params, **kwargs}
        host: dict[str, Any] = {}
        context_name = self.ctx_param_name if self.requires_context else None
        if context_name is not None:
            if context_name not in given:
                return refused("Context is required for this tool")
            host[context_name] = given.pop(context_name)
            if isinstance(host[context_name], _DATA):
                return refused(f"`{context_name}` is the host's Context and was given as data")

        try:
            parameters = judged_parameters(function, tuple(host), **_CALL)
        except Exception as unread:  # noqa: BLE001, every refusal of the kernel's is one here
            return refused(refusal_reason(unread, call_style=_CALL["call_style"]))
        if "self" in {name for name, _ in parameters} | set(host):
            return refused("LlamaIndex cannot pass a parameter named `self`")
        unknown = sorted(set(given) - {name for name, _ in parameters})
        if unknown:
            return refused(_unknown(unknown))
        values: dict[str, Any] = {}
        for name, default in parameters:
            values[name] = given.get(name, default)
            if values[name] is inspect.Parameter.empty:
                return refused(f"required parameter `{name}` was not supplied")
        # ``region: str = None``: the declared default, which its own type would not accept
        unset = {name for name, default in parameters if default is None and values[name] is None}
        try:
            # the function gets a copy of its own, so nothing that still holds the caller's
            # objects, a default or a partial parameter can change them after judgment
            values = _converted(function, detached(_plain(values)), unset)
            judged = detached(values)
        except (TypeError, ValueError) as exc:
            return refused(str(exc))
        except Exception as exc:  # noqa: BLE001, a preparation that fails is refused
            return refused(f"the call cannot be prepared ({type(exc).__name__})")

        try:
            decision, reason = decide(
                tool_name, judged, self._recusal_policy, safe_errors=True, **record
            )
        except Exception as exc:  # noqa: BLE001, a policy that raises must not open the gate
            return refused(
                f"failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
            )
        if decision == "deny":
            return {}, reason
        return {**values, **host}, None

    # ``self`` by position only: a model may name an argument ``self``, and that call is
    # refused, and recorded, like any other with an unknown parameter
    def __call__(self, /, *args: Any, **kwargs: Any) -> ToolOutput:
        return self.call(*args, **kwargs)

    def call(self, /, *args: Any, **kwargs: Any) -> ToolOutput:
        inner = self._recusal_inner
        prepared, reason = self._prepare(_own_function(inner._fn), args, kwargs)
        if reason is not None:
            return self._refusal(reason, args, kwargs)
        return inner.call(**prepared)

    async def acall(self, /, *args: Any, **kwargs: Any) -> ToolOutput:
        inner = self._recusal_inner
        prepared, reason = self._prepare(_own_function(inner._async_fn), args, kwargs)
        if reason is not None:
            return self._refusal(reason, args, kwargs)
        return await inner.acall(**prepared)


def gated_tool(tool: FunctionTool, policy: Policy) -> GatedFunctionTool:
    """Return an explicit, fail-closed wrapper for one local ``FunctionTool``."""
    return GatedFunctionTool(tool, policy)


def is_gated(tools: Sequence[object]) -> bool:
    """True only when every supplied local tool came from ``gated_tool`` or
    ``audited_tool``.

    This checks only the list it is handed. It cannot see a tool added later or a
    provider-hosted tool that never appears in this list.
    """
    return bool(tools) and all(isinstance(tool, GatedFunctionTool) for tool in tools)
