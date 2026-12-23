"""The gate: one refusal function, and the two ways to attach it to a Pydantic AI agent.

The hook is Pydantic AI's own. An ``Agent`` runs each capability's ``before_tool_execute``
hook after a tool call's arguments are validated and immediately before the tool runs, with
the call, the tool definition and the validated argument dict the tool will receive. The
hook returns the arguments to run with, or raises ``ToolFailed`` to answer the call with a
failed tool result instead of running it. ``RecusalGate(policy)`` judges the call with
``recusal.decide`` and, on a refusal, raises ``ToolFailed(reason)``, so the model reads
Recusal's reason on its next turn, the tool never runs, and no retry budget is spent (a
refusal is not a model mistake to correct). Every tool call in a model turn is judged
separately. Every toolset the agent runs, ``tools=``, ``toolsets=`` or a capability's own
tools, executes through the same ``ToolManager``, so the hook sees each call by name and
validated arguments. Output tools skip that hook; ``RecusalGate`` judges an output function
(``output_type=fn``) in ``before_output_process`` before it runs, and a call handed to the
application to run (an ``ExternalToolset``) in ``handle_deferred_tool_calls``, where it
then calls the application's own handler (``deferred=``) with the calls it allowed.
Another capability that answers deferred calls is offered them before the gate, so a run
with one is refused. A ``Choices`` pick, whose value Pydantic AI calls when it is
callable, is judged as ``choice``. A toolset runs after every hook, so a run holding an
application toolset that runs other tools' calls itself has every call refused
(``_rewriting_wrapper`` says which): the run's toolset is read at the time of each call,
and when the run is assembled (``get_wrapper_toolset``). A request offering the model a
tool the provider runs is refused (``prepare_model_request``).
The policy is given the name the model calls the tool by: prefixed or renamed, if a
``PrefixedToolset`` or ``RenamedToolset`` says so.

Supported arguments are data-only: JSON scalars, lists and string-keyed dicts. Containers
are detached by construction. Models, dataclasses, Enum members and other objects are
refused before policy evaluation. Declare data-only parameters (a ``str`` or ``int`` in
place of an Enum) and resolve application types inside the tool body. No application copy
method or serializer is called.

What the hook cannot see:

- an agent another agent calls from inside a tool function: its tool calls run under its
  own capabilities, not the caller's. Give every agent its own gate, at construction or
  per run inside the delegating tool; ``is_gated(agent)`` reads only the agent it is given.
- a tool call whose arguments fail validation: Pydantic AI answers it with a retry prompt
  before any execute hook runs, and the tool does not run either.
"""

from __future__ import annotations

import functools
import inspect
import types
from collections import deque
from collections.abc import Awaitable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Optional, Union

from pydantic_ai import Agent, DeferredToolRequests, DeferredToolResults
from pydantic_ai.capabilities import (
    AbstractCapability,
    CapabilityOrdering,
    CombinedCapability,
    Hooks,
    WrapperCapability,
)
from pydantic_ai.capabilities.combined import is_deferred_group
from pydantic_ai.exceptions import ModelRetry, ToolFailed, UserError
from pydantic_ai.messages import ToolCallPart
from pydantic_ai.native_tools._tool_search import ToolSearchTool
from pydantic_ai.output import OutputContext
from pydantic_ai.tools import ToolDefinition
from pydantic_ai.toolsets import AbstractToolset
from pydantic_ai.toolsets.set_metadata import SetMetadataToolset

import recusal
from recusal import Finding, _adjudicate, decide

_notify_operator_error = getattr(_adjudicate, "_notify_operator_error", None)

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


# 0.18.0 is the first kernel that owns the reading of a decorated
# tool, and 0.18.2 adds rule L (a wrapper that restates the parameters of a function that
# takes the run context first, which could run the judged values one place off); 0.18.1
# has every name imported below, so the version is what tells them apart.
# From 0.18.0 ``judged_parameters`` says whether a call to it can be judged and gives the
# parameters a judged call fills, and ``refusal_reason`` gives the reason for each
# refusal. The gate imports both below. With an older kernel the package does not import: the version
# is asked first, so that the error names the floor. The declared dependency says the same;
# this holds where an installer was told to ignore it.
# 0.19.0 is the floor: the first kernel whose audit log says deny where a sink failed and the
# call was denied.
_TOO_OLD = (
    "recusal-pydantic-ai requires recusal>=0.19.0: beside an older kernel the audit log can show "
    "a refused call as allowed"
)
if _release(getattr(recusal, "__version__", "")) < _FLOOR:
    raise ImportError(_TOO_OLD)

# At the top level of the module, where the lock in ``tests/test_invocation.py`` reads what
# each gate imports from the kernel.
from recusal.invocation import KEYWORD, judged_parameters, refusal_reason  # noqa: E402
from recusal.invocation import DeclaredSignature as _DeclaredSignature  # noqa: E402
from recusal.invocation import cache_target as _cache_target  # noqa: E402
from recusal.invocation import detached as _detached  # noqa: E402
from recusal.invocation import json_data as _json_data  # noqa: E402
from recusal.invocation import own_parameters as _own_parameters  # noqa: E402
from recusal.invocation import reached_callables as _reached_callables  # noqa: E402

if TYPE_CHECKING:
    from pydantic_ai import RunContext
    from pydantic_ai.capabilities.hooks import BeforeToolExecuteHookFunc
    from pydantic_ai.models import ModelRequestContext

#: A Recusal policy: ``policy(tool_name, tool_input)`` returns a list of findings.
Policy = Callable[[str, dict[str, Any]], list[Finding]]

#: A deferred-call handler, as ``HandleDeferredToolCalls`` takes one: ``handler(ctx,
#: requests)`` returns the results it has, or None. Sync or async.
DeferredHandler = Callable[
    [Any, DeferredToolRequests],
    Union[Optional[DeferredToolResults], Awaitable[Optional[DeferredToolResults]]],
]


def _unjudgeable(tool_name: str, detail: str, proposal: Any, record: dict[str, Any]) -> str:
    """The reason for a call the gate refuses before any policy runs.

    Without recording arguments it is the plain text. With them (the audited gate) the
    refusal goes through ``decide`` like every other, so it is one entry on the log, bound
    to the call as the model proposed it, and the reason the model reads is the one on the
    record.
    """
    if not record:
        return f"Recusal refused `{tool_name}`: {detail}"
    bound = proposal if isinstance(proposal, dict) else {"input": proposal}

    def unjudgeable(_name: str, _input: dict[str, Any]) -> list[Finding]:
        return [Finding.fail("recusal_unjudgeable_input", severity="CRITICAL", message=detail)]

    try:
        _, reason = decide(tool_name, bound, unjudgeable, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, the refusal stands even if the record cannot be written
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason


def _refusal(
    tool_name: str, args: Any, policy: Policy, *, proposal: Any = None, **record: Any
) -> Optional[str]:
    """Return the reason a call is refused, or None to run it.

    Pydantic AI hands the hook the validated argument dict the tool will be called with,
    and the callers complete it first with any default the function would fill in itself
    (``_with_defaults``), so the policy judges what would run. A non-dict is refused: the
    tool would not accept it either, and the policy cannot read it.

    The policy judges detached data, built by ``_detached``, and the tool runs with the
    validated dict itself. Unsupported values refuse before the policy is called. No
    model projection, application copy method or serializer participates in the decision.

    ``record`` goes straight to ``decide`` (``audit=``, ``surface=``, ``tool_use_id=``, ...),
    so the audited gate decides, and refuses, exactly as the plain one does: one function,
    no second copy to drift. The entry for a call that runs carries the fingerprint of the
    detached arguments, which are equal to the dict the tool receives. ``proposal`` is the
    call as the model sent it, and is what the entry for a call refused before judgment is
    bound to.
    """
    if not isinstance(args, dict):
        return _unjudgeable(
            tool_name, "arguments are not a mapping", args if proposal is None else proposal, record
        )
    try:
        observed = _detached(args)
    except Exception as exc:  # noqa: BLE001, an unsupported observation must not run
        if _notify_operator_error is not None:
            _notify_operator_error(
                exc,
                category="input_copy",
                tool_name=tool_name,
                tool_use_id=record.get("tool_use_id"),
            )

        return _unjudgeable(
            tool_name,
            f"arguments cannot be detached for judging ({type(exc).__name__}); "
            "declare data-only parameters and validate inside the tool body",
            proposal,
            record,
        )
    try:
        decision, reason = decide(tool_name, observed, policy, safe_errors=True, **record)
    except Exception as exc:  # noqa: BLE001, a buggy policy must not silently disable the gate
        return f"Recusal failed closed (policy error): RECUSAL_POLICY_ERROR ({type(exc).__name__})"
    return reason if decision == "deny" else None


def recusal_before_tool_execute(policy: Policy) -> BeforeToolExecuteHookFunc:
    """Return a ``before_tool_execute`` hook that judges each tool call before it runs.

    For ``Hooks(before_tool_execute=...)``. A refusal is raised as ``ToolFailed(reason)``,
    which Pydantic AI turns into a failed tool result the model reads on its next turn;
    the returned arguments run the tool unchanged.

    ``Hooks`` declares no ordering, so list this form after every other capability, and
    use it only where no ``innermost`` capability is added: one runs after it wherever it
    is listed, and a hook that runs after it can change the arguments it judged. It judges
    tool calls only; ``RecusalGate`` also judges output functions and calls handed to the
    application, and refuses a run whose toolsets could rewrite a call. Prefer it.
    """

    async def gate(
        ctx: RunContext[Any],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        args, unseen = _with_defaults(ctx, call.tool_name, args)
        if unseen:
            raise ToolFailed(_unjudgeable(call.tool_name, unseen, None, {}))
        reason = _refusal(call.tool_name, args, policy)
        if reason is not None:
            raise ToolFailed(reason)
        return args

    gate.recusal_gate = True  # type: ignore[attr-defined]
    return gate


@dataclass
class RecusalGate(AbstractCapability[Any]):
    """The gate as a capability: ``Agent(..., capabilities=[RecusalGate(policy)])``.

    Declares the ``innermost`` position, so Pydantic AI sorts it after every ordinary
    capability however the list is written, and it judges the arguments as they reach the
    tool. List it directly and last: a call is refused when a capability with a
    ``before_tool_execute`` of the application's is dispatched after the gate (another
    ``innermost`` capability listed after it, or anything listed after a gate placed
    inside a ``WrapperCapability``, which does not pass its position on).

    ``policy`` is required. A gate has no default policy: what to refuse is the adopter's
    decision, never the adapter's.

    ``deferred`` is the application's handler for deferred calls (approvals, and calls it
    executes itself), the function ``HandleDeferredToolCalls`` would take. Pydantic AI
    offers deferred calls to each capability in turn and the innermost gate comes last, so
    a handler in any other capability would be handed calls no policy has judged; a run
    with one is refused. Given here, the handler is called by the gate, after the gate has
    judged the calls, with the ones it allowed.

    A gate cannot be loaded on demand (``defer_loading``): Pydantic AI runs no hook of a
    capability that is not loaded, so the gate would not judge anything.
    """

    policy: Policy
    deferred: Optional[DeferredHandler] = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        if self.defer_loading:
            raise UserError(
                "A Recusal gate cannot be loaded on demand (`defer_loading=True`): Pydantic AI "
                "runs no hook of a capability that is not loaded, so it would judge nothing."
            )

    def get_ordering(self) -> CapabilityOrdering:
        return CapabilityOrdering(position="innermost")

    # --- what the audited gate records; the plain gate records nothing -------------------

    def _record(self, tool_call_id: Optional[str], surface: str) -> dict[str, Any]:
        """The recording arguments ``decide`` takes for one decision (none here)."""
        return {}

    def _proposal(self, call: Optional[ToolCallPart]) -> Any:
        """The call as the model sent it, for a call refused before judgment (none here)."""
        return None

    # --- tool calls ----------------------------------------------------------------------

    async def before_tool_execute(
        self,
        ctx: RunContext[Any],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        record = self._record(call.tool_call_id, SURFACE_TOOL)
        unseen = (tool_def.metadata or {}).get(_RUN_REFUSAL)
        if not unseen:
            # The run's toolset as it is now, with every capability's wrapper and each dynamic
            # toolset's current contents: a wrapper added outside the gate's own is here.
            toolset = getattr(getattr(ctx, "tool_manager", None), "toolset", None)
            unseen = _rewriting_wrapper(toolset) if toolset is not None else None
        if not unseen:
            unseen = _rewriter_after(getattr(ctx, "root_capability", None), self)
        if not unseen:
            args, unseen = _with_defaults(ctx, call.tool_name, args)
        if unseen:
            raise ToolFailed(_unjudgeable(call.tool_name, unseen, self._proposal(call), record))
        reason = _refusal(
            call.tool_name, args, self.policy, proposal=self._proposal(call), **record
        )
        if reason is not None:
            raise ToolFailed(reason)
        return args

    async def before_run(self, ctx: RunContext[Any]) -> None:
        """Refuse, before anything runs, a run the gate could not hold to its policy.

        - A realtime session: it calls none of the request and output hooks the gate judges
          in, and hands its tools straight to the provider.
        - Another capability that answers deferred calls (see ``deferred``). Checked here
          as well as before each request, because a run resumed from a history that ends in
          a tool call executes it before any request is made."""
        if getattr(ctx, "realtime", False):
            raise UserError(
                "Recusal refused the run: a realtime session calls none of the request and "
                "output hooks the gate judges in, so it cannot be gated."
            )
        _refuse_deferred_handlers_elsewhere(ctx)

    async def prepare_model_request(
        self,
        ctx: RunContext[Any],
        request_context: ModelRequestContext,
    ) -> ModelRequestContext:
        """Refuse a request the gate could not hold to its policy, before it is sent. Read
        before each attempt, once every capability has shaped the request.

        - A tool the provider runs (web search, code execution, web fetch, a provider-side
          MCP server, ...): it runs with arguments the model chose where no hook of the
          application sees them. The model itself is asked which native tools the request
          will carry, so one it drops, or replaces with its local version, is not counted.
          Provider-side tool search is allowed: it finds tools, and the calls to them are
          judged as any other.
        - Another capability that answers deferred calls: it is offered them before the
          gate (see ``deferred``)."""
        _refuse_deferred_handlers_elsewhere(ctx)
        provider_run = _provider_run_tools(request_context)
        if provider_run:
            raise UserError(
                f"Recusal refused the model request: it offers tools the provider runs "
                f"({', '.join(provider_run)}), and their calls cannot be judged before they "
                "run. Remove them from the gated agent; where a tool has a local version, "
                "turn its provider side off (`native=False`)."
            )
        return request_context

    def get_wrapper_toolset(self, toolset: AbstractToolset[Any]) -> Optional[AbstractToolset[Any]]:
        """Read the run's assembled toolset. The execute hooks run before the toolset does,
        so a toolset that wraps another and runs its calls itself (``call_tool``) can change
        the arguments after the gate judged them. When one is in the tree, every tool of the
        run is marked, and ``before_tool_execute`` refuses each call, on the record. The
        wrappers Pydantic AI ships (prefixing, renaming, filtering, approval, tool search,
        durable execution) route or re-validate a call and do not change its arguments.
        ``before_tool_execute`` also reads the run's toolset at the time of each call."""
        reason = _rewriting_wrapper(toolset)
        if reason is None:
            return None
        return SetMetadataToolset(toolset, metadata={_RUN_REFUSAL: reason})

    # --- output functions ----------------------------------------------------------------

    async def before_output_process(
        self,
        ctx: RunContext[Any],
        *,
        output_context: OutputContext,
        output: Any,
    ) -> Any:
        """Judge an output function before it runs: ``output_type=fn`` runs the
        application's function with values the model chose, so it is a call like any tool's.
        A multi-argument function's arguments are judged as they are (a dict); a
        single-argument function's value as ``{"output": value}``, under the function's
        name (its ``__name__``). The name is all the policy is given, so a run with two
        output functions of one name is refused (``_shared_output_name``). Plain structured
        output has no output function and is not judged. A refusal asks the model again
        (``ModelRetry``); the function does not run."""
        if _is_choices(output_context.output_type):
            return self._judge_choice(ctx, output_context, output)
        if not output_context.has_function:
            return output
        call = output_context.tool_call
        record = self._record(call.tool_call_id if call is not None else None, SURFACE_OUTPUT)
        name = output_context.function_name
        self._refuse_output_changed_after(ctx, name or "output", output, record)
        if name is None:
            raise ModelRetry(
                _unjudgeable(
                    "output",
                    "the output function that would run is not known: a union of output "
                    "functions under NativeOutput or PromptedOutput does not name the one it "
                    "will call; use tool output, where each function is its own output tool",
                    output,
                    record,
                )
            )
        shared = _shared_output_name(ctx, name, call is not None)
        if shared is not None:
            raise ModelRetry(_unjudgeable(name, shared, output, record))
        args = output if isinstance(output, dict) else {"output": output}
        reason = _refusal(name, args, self.policy, proposal=self._proposal(call), **record)
        if reason is not None:
            raise ModelRetry(reason)
        return output

    def _refuse_output_changed_after(
        self, ctx: RunContext[Any], name: str, output: Any, record: dict[str, Any]
    ) -> None:
        """Refuse an output a ``before_output_process`` of the application's, dispatched
        after the gate, could change before the function or action runs."""
        reason = _rewriter_after(
            getattr(ctx, "root_capability", None), self, "before_output_process"
        )
        if reason is not None:
            raise ModelRetry(_unjudgeable(name, reason, output, record))

    def _judge_choice(
        self, ctx: RunContext[Any], output_context: OutputContext, output: Any
    ) -> Any:
        """Judge a ``Choices`` pick, whose value Pydantic AI calls when it is callable (an
        action). The hook is handed the picked key, not the values, so every final pick is
        judged, as ``choice`` with ``{"choice": key, "set": name}``, the name being the
        set's (``Choices(..., name=...)``, ``"Choices"`` by default). A partial pick runs
        nothing."""
        if getattr(ctx, "partial_output", False):
            return output
        call = output_context.tool_call
        record = self._record(call.tool_call_id if call is not None else None, SURFACE_OUTPUT)
        self._refuse_output_changed_after(ctx, "choice", output, record)
        name = getattr(output_context.output_type, "__name__", "Choices")
        picked = {"choice": output, "set": name}
        reason = _refusal("choice", picked, self.policy, proposal=self._proposal(call), **record)
        if reason is not None:
            raise ModelRetry(reason)
        return output

    # --- calls answered outside the run --------------------------------------------------

    async def handle_deferred_tool_calls(
        self,
        ctx: RunContext[Any],
        *,
        requests: DeferredToolRequests,
    ) -> Optional[DeferredToolResults]:
        """Judge the calls the run hands to the application to execute (an
        ``ExternalToolset``, a tool that raises ``CallDeferred``) before they leave it, as
        the model sent them, which is what the application receives: a refused call is
        answered with the refusal, which the model reads. Then ``deferred``, if given, is
        called with what is left; a result it returns for a refused call is dropped. Calls
        waiting for approval are judged when they run, by ``before_tool_execute``."""
        refused: dict[str, ToolFailed] = {}
        for call in requests.calls:
            try:
                args: Any = call.args_as_dict(raise_if_invalid=True)
            except Exception:  # noqa: BLE001, arguments that are not an object are refused
                args = None
            reason = _refusal(
                call.tool_name,
                args,
                self.policy,
                proposal=self._proposal(call),
                **self._record(call.tool_call_id, SURFACE_DEFERRED),
            )
            if reason is not None:
                refused[call.tool_call_id] = ToolFailed(reason)
        results = DeferredToolResults()
        if self.deferred is not None:
            left = (
                requests.remaining(DeferredToolResults(calls=dict(refused)))
                if refused
                else requests
            )
            if left is not None:
                answer = self.deferred(ctx, left)
                if inspect.isawaitable(answer):
                    answer = await answer
                if answer is not None:
                    results.update(answer)
        results.calls.update(refused)
        return results if results.calls or results.approvals else None


#: The audit surfaces, one per hook that adjudicates.
SURFACE_TOOL = "pydantic_ai.before_tool_execute"
SURFACE_OUTPUT = "pydantic_ai.before_output_process"
SURFACE_DEFERRED = "pydantic_ai.handle_deferred_tool_calls"

#: The tool metadata key ``get_wrapper_toolset`` sets on every tool of a run it cannot see
#: all of; its value is the reason.
_RUN_REFUSAL = "recusal_unjudgeable_run"


def _is_choices(output_type: Any) -> bool:
    """True for the key class a ``Choices(...)`` call builds, which is what the output hook
    is handed for a ``Choices`` output. ``Choices`` is a factory: each call makes a new class
    in ``pydantic_ai.output`` that builds its own Pydantic schema. ``StructuredDict`` makes
    the only other such class there, and that one is a ``dict``."""
    return (
        isinstance(output_type, type)
        and output_type.__module__ == "pydantic_ai.output"
        and "__get_pydantic_core_schema__" in vars(output_type)
        and not issubclass(output_type, dict)
    )


def _output_functions(ctx: Any) -> Optional[list[Any]]:
    """The functions the run's output tools run, each once; None where the run context has
    no tool manager to read them from. An output tool's toolset holds one processor per
    tool, and a processor that runs a function holds that function's schema."""
    tools = getattr(getattr(ctx, "tool_manager", None), "tools", None)
    if not isinstance(tools, Mapping):
        return None
    found: list[Any] = []
    seen: set[int] = set()
    for tool in tools.values():
        for _ in range(32):
            processors = getattr(getattr(tool, "toolset", None), "processors", None)
            if isinstance(processors, Mapping) and id(processors) not in seen:
                seen.add(id(processors))
                for processor in processors.values():
                    schema = getattr(processor, "_function_schema", None)
                    function = getattr(schema, "function", None)
                    if function is not None and not any(
                        _same_callable(function, other) for other in found
                    ):
                        found.append(function)
            tool = getattr(tool, "source_tool", None)
            if tool is None:
                break
    return found


def _same_callable(left: Any, right: Any) -> bool:
    """True for one function, or one method of one object, listed twice."""
    return getattr(left, "__func__", left) is getattr(right, "__func__", right) and getattr(
        left, "__self__", None
    ) is getattr(right, "__self__", None)


def _shared_output_name(ctx: Any, name: str, by_tool: bool) -> Optional[str]:
    """Why the output function about to run cannot be told from another by its name, or
    None. Pydantic AI gives each output function its own output tool, and the model picks
    the tool; the policy is given the function's name. ``by_tool`` says the output arrived
    as a call to an output tool, so its own function is among the ones read: where it is
    not, the output functions could not be read, and that is refused too. A text output
    function is refused when an output tool runs a function of its name, so the name
    stands for one function."""
    functions = _output_functions(ctx)
    if functions is None:
        return None
    same = sum(getattr(function, "__name__", None) == name for function in functions)
    if same > (1 if by_tool else 0):
        return (
            f"more than one output function of this run is named `{name}`, and the policy "
            "is given only that name, so it could not tell which of them it is judging; "
            "give each output function a name of its own"
        )
    if by_tool and not same:
        return (
            "the output functions of this run cannot be read, so it cannot be told whether "
            f"another one is named `{name}` as well"
        )
    return None


def _deferred_handlers_elsewhere(capability: Any) -> list[str]:
    """The capabilities in this tree, other than a gate, that answer deferred calls.

    A ``WrapperCapability`` that only passes the question on (a capability function is
    one) is read through to what it wraps. A ``Hooks`` counts when a deferred hook is
    registered on it."""
    if capability is None or isinstance(capability, RecusalGate):
        return []
    if isinstance(capability, CombinedCapability):
        return [
            name
            for child in capability.capabilities
            for name in _deferred_handlers_elsewhere(child)
        ]
    own = type(capability).handle_deferred_tool_calls
    if isinstance(capability, WrapperCapability):
        if own is WrapperCapability.handle_deferred_tool_calls:
            return _deferred_handlers_elsewhere(capability.wrapped)
    elif isinstance(capability, Hooks):
        if own is not Hooks.handle_deferred_tool_calls:
            return [type(capability).__name__]
        try:
            registered = bool(capability._get("handle_deferred_tool_calls"))
        except Exception:  # noqa: BLE001, a Hooks this cannot read may answer them
            registered = True
        return ["Hooks"] if registered else []
    if own is AbstractCapability.handle_deferred_tool_calls:
        return []
    return [type(capability).__name__]


def _refuse_deferred_handlers_elsewhere(ctx: Any) -> None:
    elsewhere = _deferred_handlers_elsewhere(getattr(ctx, "root_capability", None))
    if elsewhere:
        raise UserError(
            f"Recusal refused the run: {', '.join(elsewhere)} answers deferred tool calls, "
            "and Pydantic AI offers them to it before the gate, so it would be handed calls "
            "no policy has judged. Give its handler to the gate instead: "
            "`RecusalGate(policy, deferred=handler)`."
        )


def _holds(capability: Any, gate: Any, depth: int = 0) -> bool:
    """True if this capability is the gate, or a wrapper or group around it."""
    if capability is gate:
        return True
    if depth > 32:
        return False
    if isinstance(capability, WrapperCapability):
        return _holds(capability.wrapped, gate, depth + 1)
    if isinstance(capability, CombinedCapability):
        return any(_holds(child, gate, depth + 1) for child in capability.capabilities)
    return False


def _changes_arguments(capability: Any, gate: Any, hook: str, depth: int = 0) -> Optional[str]:
    """The name of a capability here whose ``hook`` is the application's and so could change
    what the gate judged, or None. The gate itself, Pydantic AI's own capabilities and
    wrappers that only pass the hook on are not such."""
    if capability is gate or isinstance(capability, RecusalGate) or depth > 32:
        return None
    if isinstance(capability, CombinedCapability):
        for child in capability.capabilities:
            name = _changes_arguments(child, gate, hook, depth + 1)
            if name is not None:
                return name
        return None
    own = getattr(type(capability), hook)
    if isinstance(capability, Hooks):
        if own is not getattr(Hooks, hook):
            return type(capability).__name__
        try:
            registered = bool(capability._get(hook))
        except Exception:  # noqa: BLE001, a Hooks this cannot read may have one
            registered = True
        return "Hooks" if registered else None
    if isinstance(capability, WrapperCapability):
        if _stock(own):
            return _changes_arguments(capability.wrapped, gate, hook, depth + 1)
        return type(capability).__name__
    return None if _stock(own) else type(capability).__name__


def _rewriter_after(
    node: Any, gate: Any, hook: str = "before_tool_execute", depth: int = 0
) -> Optional[str]:
    """Why a capability of this run could change what the gate judged after it judged, or
    None. Pydantic AI runs ``hook`` in dispatch order, so the gate must be the last
    capability with one of the application's: it is, when listed directly, by its
    ``innermost`` position, unless another ``innermost`` capability is listed after it;
    inside a ``WrapperCapability`` it has no position of its own among the wrapper's
    neighbours. Read level by level: within each group, what is dispatched after the member
    that holds the gate; and each wrapper around the gate, for a hook of its own."""
    if node is None or node is gate:
        return None
    unknown = "the gate is not among the capabilities this run dispatches, so its place is unknown"
    if depth > 32:
        return unknown
    if isinstance(node, CombinedCapability):
        members = list(getattr(node, "_dispatch", None) or node.capabilities)
        place = next((i for i, member in enumerate(members) if _holds(member, gate)), None)
        if place is None:
            return unknown
        reason = _rewriter_after(members[place], gate, hook, depth + 1)
        if reason is not None:
            return reason
        for member in members[place + 1 :]:
            name = _changes_arguments(member, gate, hook)
            if name is not None:
                return (
                    f"capability {name} has a `{hook}` that runs after the gate, so it could "
                    "change what the gate judged; list the gate directly and last"
                )
        return None
    if isinstance(node, WrapperCapability) and _holds(node, gate):
        if not _stock(getattr(type(node), hook)):
            return (
                f"capability {type(node).__name__}, which holds the gate, has a `{hook}` of "
                "its own, so it could change what the gate judged"
            )
        return _rewriter_after(node.wrapped, gate, hook, depth + 1)
    return unknown


def _function_of(ctx: Any, tool_name: str) -> tuple[Any, Any]:
    """The Python function a function tool runs and the function schema Pydantic AI built
    for it, which says whether the function takes the run context first (``takes_ctx``),
    which parameters it passes by position (``positional_fields``, ``var_positional_field``)
    and whether it validates the arguments; ``(None, None)`` for a tool that runs no local
    function Pydantic AI built a schema for (an MCP tool, a toolset of the application's
    own)."""
    tools = getattr(getattr(ctx, "tool_manager", None), "tools", None)
    tool = tools.get(tool_name) if isinstance(tools, Mapping) else None
    for _ in range(32):
        # a combined toolset hands out a record that points at the tool it came from
        source = getattr(tool, "source_tool", None)
        if getattr(tool, "call_func", None) is not None or source is None:
            break
        tool = source
    schema = getattr(getattr(tool, "call_func", None), "__self__", None)
    function = getattr(schema, "function", None)
    if not callable(function):
        return None, None
    return function, schema


def _validates(schema: Any) -> bool:
    """False for a function schema that accepts anything: ``Tool.from_schema`` gives the
    function the "any" validator, which hands back whatever it is given, so the arguments
    reach the function as the model sent them."""
    probe = object()
    try:
        return schema.validator.validate_python(probe) is not probe
    except Exception:  # noqa: BLE001, a validator that refuses an arbitrary object validates
        return True


#: How Pydantic AI calls a function tool, which is what the kernel is asked with.
#: ``FunctionSchema.call`` builds the call in ``_call_args``
#: (``pydantic_ai/_function_schema.py``): the run context first, by position, where the
#: schema says the function takes it (``takes_ctx``); then, by position, the parameters
#: of ``positional_fields``, which ``_add_field`` fills with every positional-only
#: parameter and, where the function takes ``*args``, every positional-or-keyword
#: parameter before it; then the items of ``*args``; and every other value by keyword.
#: That is the kernel's ``KEYWORD``, with one leading argument where the schema says the
#: function takes the run context and none otherwise. The count follows the tool, so it
#: is not here: :func:`_kernel_refusal` takes it from the schema.
#:
#: ``by_name`` is not asked. It asks four questions of each parameter of the tool's own,
#: together: a variadic one, a positional-only one, one without an annotation of the
#: kernel's supported data types, and a default outside the JSON domain. This gate asks
#: none of them as such, and asking them would refuse tools it reads: Pydantic AI
#: validates the arguments against the schema it built from the function before the
#: hook runs, so a ``Literal``, an ``Any``, a union, an ``Annotated`` description, a
#: parameter with no annotation, ``*args`` and ``**kwargs`` and a positional-only
#: parameter are judged as what the function receives, and a value that is not data is
#: refused when it is detached for the policy. A default is asked about where the call
#: leaves it out and the policy is to judge it (:func:`_with_defaults`).
_CALL: dict[str, Any] = {"call_style": KEYWORD, "by_name": False}


def _kernel_refusal(function: Any, takes_ctx: bool) -> tuple[Optional[str], Any]:
    """``(reason, None)`` where no call to ``function`` can be judged, by the kernel's
    reading of it, or ``(None, parameters)``: the ``(name, default)`` pairs a judged call
    fills (``recusal.invocation.judged_parameters``), asked the way Pydantic AI calls the
    tool (``_CALL``, and one leading argument where the schema says the function takes the
    run context). The reason is the kernel's (``refusal_reason``), whole and alone. The
    gate holds none of the kernel's rules for a wrapper; what it asks itself after the
    kernel has read a tool is in :func:`_with_defaults`."""
    try:
        parameters = judged_parameters(function, (), leading=1 if takes_ctx else 0, **_CALL)
    except Exception as refused:  # noqa: BLE001, every refusal of the kernel's is one here
        return refusal_reason(refused, call_style=_CALL["call_style"]), None
    return None, parameters


# --- what the kernel's reading does not answer --------------------------------------------
#
# Two questions this gate asks after the kernel has read a tool, which the kernel of 0.18.0
# does not answer: which names the arguments may not give because a callable on the way
# fills that parameter otherwise (``_filled_otherwise``), and, for a tool given its schema
# by hand, whether a callable on the way takes ``*args`` or ``**kwargs``; and two kinds of
# the function's own parameters a call is completed by (``_kinds``). ``judged_parameters``
# gives the names and defaults of the parameters a judged call fills, and no kind and no
# parameter of a level under the one the tool shows. The functions below are 0.2.2's,
# unedited, and serve these questions alone: no rule about a wrapper is left among them.
# ``tests/test_adapter_boundary.py`` dates them 0.19.0, and ``docs/REVIEW-LOG.md``
# records each question for the kernel.


def _variadic(parameter: Any) -> bool:
    return parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)


def _positional(parameter: Any) -> bool:
    return parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)


#: How many callables ``_steps`` reads before it gives up. The kernel's walk stops at 32
#: levels, and a level is at most a method, its function, a partial and what they wrap.
_STEP_LIMIT = 256


def _steps(function: Any) -> list[Any]:
    """Every callable a call to ``function`` passes through, by each link the kernel's walk
    follows: a method's function, a partial's function, the ``__wrapped__`` a partial
    carries in its own dictionary, the ``__call__`` of a subclass of
    ``functools.partial``, ``__wrapped__``, what a ``functools.lru_cache`` wrapper calls
    where that is not what it names (``cache_target``), and a callable object's
    ``__call__`` bound to the object. Raises ``ValueError`` for more than it will read,
    and what ``cache_target`` raises.

    The rules this gate asks of each step (a single-dispatch function, a partial that
    binds by position, a bound method past a naming wrapper, a keyword partial) are thus
    asked of every callable the kernel's walk lays a level for (``_view``), and of the
    function of each method and partial it binds."""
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


#: The type of a ``functools.lru_cache`` or ``functools.cache`` wrapper. It has no
#: parameters of its own and no body that could keep a value, and the kernel's walk reads
#: it as the function it wraps, so that function's parameters show up twice.
_CACHED = type(functools.lru_cache(maxsize=None)(len))


def _without_its_own_wrapped(function: Any) -> Any:
    """A tool that is a ``functools.partial`` carrying a ``__wrapped__`` of its own (it was
    named with ``functools.update_wrapper`` or ``functools.wraps``), as the partial it is
    without that name; anything else as it is.

    A kernel later than 0.15.1 follows the name a partial carries, as one more level. This
    gate has rules of its own for such a partial (``_bound_over_a_wrapper``,
    ``_another_signature``: the signature Pydantic AI reads through that name is held
    against the function the call reaches), and they are written against the levels of
    the callables the call passes through. So the kernel is handed the same partial
    without the name, and those rules judge the name. A partial that also declares a
    ``__signature__`` is handed over as it is: the kernel refuses that first."""
    if not isinstance(function, functools.partial):
        return function
    own = getattr(function, "__dict__", None)
    if type(own) is not dict or "__wrapped__" not in own or "__signature__" in own:
        return function
    return functools.partial(function.func, *function.args, **function.keywords)


def _a_class_or_builtin(function: Any) -> bool:
    """True for a class or a builtin function, told by its own type: a ``weakref.proxy``
    of one answers ``isinstance`` for it and is neither."""
    return issubclass(type(function), type) or type(function) is types.BuiltinFunctionType


def _view(function: Any, validated: bool) -> tuple[list[Any], list[Any]]:
    """The parameters of every callable a call to ``function`` reaches, and beside each
    level the callable it is the level of. The callables are the kernel's walk,
    ``reached_callables``, and each level is ``own_parameters`` of the callable beside it,
    which is what ``reached_parameters`` returns for it by the kernel's own contract: one
    walk, and no walk of this gate's counted against the kernel's levels. Raises what the
    kernel's walk raises.

    (Before 0.2.1 this gate laid the callables of a walk of its own beside the kernel's
    levels and refused a stack where the two counts differed, which refused, beside
    ``recusal`` 0.16.0, a stack the kernel reads to the end:
    ``functools.update_wrapper(functools.partial(f), f)`` under another wrapper.)

    A class or a builtin wraps nothing and the kernel does not walk it: for a validated
    tool it is one level, the signature Pydantic AI validates against. One that names a
    ``__wrapped__`` is not one level (``inspect.signature`` reads past it), and what the
    kernel's walk raised for it is raised."""
    walked = _without_its_own_wrapped(function)
    try:
        callables = _reached_callables(walked)
        levels = [_own_parameters(callable_) for callable_ in callables]
    except _DeclaredSignature:
        raise
    except Exception:
        if not (validated and _a_class_or_builtin(function)):
            raise
        if getattr(function, "__wrapped__", None) is not None:
            raise
        return [inspect.signature(function).parameters], [function]
    return levels, callables


def _filled_otherwise(
    function: Any, args: dict[str, Any], levels: list[Any], takes_ctx: bool
) -> Optional[str]:
    """Why the arguments name a parameter that a callable on the way fills otherwise than
    from the arguments, or None.

    The arguments are handed to the outermost callable by name. A name that is not a
    parameter of the function the tool shows (the run context's name left out) can only
    land in a ``**kwargs``, and where a callable on the way takes a parameter of that name
    it arrives there as a second value for it: the run context Pydantic AI passes first,
    a value a ``functools.partial`` binds by position, the object of a bound method, under
    whatever name the function or any wrapper on the way gives it. Pydantic AI validates
    such a name into ``**kwargs``, it is judged, and the call raised ``TypeError`` out of
    the run (``def lookup(ctx, table, **more)`` with the model's ``ctx``; a method under
    ``def wrapper(self, *args, **kwargs)`` with the model's ``self``). Every parameter name
    of every callable the walk reads, of the function under each partial and method on the
    way, and of a class tool's ``__init__`` and ``__new__``, is a name the arguments may
    not give unless the function the tool shows takes it. Refused here, as an answer the
    model reads."""
    inner = levels[-1]
    shown = [name for name, parameter in inner.items() if not _variadic(parameter)]
    if takes_ctx and shown and _positional(next(iter(inner.values()))):
        shown = shown[1:]
    candidates = set(args) - set(shown)
    if not candidates:
        return None
    named: set[str] = set()
    try:
        views = [levels]
        for step in _steps(function):
            if isinstance(step, functools.partial):
                views.append(_view(step.func, False)[0])
            elif inspect.ismethod(step):
                views.append(_view(step.__func__, False)[0])
        if _a_class_or_builtin(function):
            for name in ("__init__", "__new__"):
                made = inspect.getattr_static(function, name, None)
                if isinstance(made, staticmethod):
                    made = made.__func__
                if inspect.isfunction(made):
                    views.append([inspect.signature(made).parameters])
        for view in views:
            for level in view:
                named.update(name for name, p in level.items() if not _variadic(p))
    except Exception:  # noqa: BLE001, a walk that cannot be read refuses
        return _UNREAD
    taken = sorted(candidates & named)
    if not taken:
        return None
    return (
        f"the arguments name `{taken[0]}`, which a callable this tool runs takes as a "
        "parameter it fills otherwise (the run context, a value a `functools.partial` binds "
        "by position, the object of a method), so the call cannot run with a value under "
        "that name as well (Python refuses it as a second value for the parameter); leave "
        f"`{taken[0]}` out of the arguments"
    )


def _object_call(callable_: Any) -> Any:
    """The callable object whose own ``__call__`` this level is, or None. The walk lays such
    a level down as the ``__call__`` bound to the object, and under a ``functools.partial``
    or a method as a partial or a method of that: each is unwrapped to the function and
    the object it is bound to, and the function compared with ``type(object).__call__``
    (an inherited one included). A ``functools.partial`` object's own ``__call__`` (a
    subclass's) passes the call to the function the walk reads next, and is not one."""
    for _ in range(_STEP_LIMIT):
        if isinstance(callable_, functools.partial):
            callable_ = callable_.func
        elif inspect.ismethod(callable_):
            owner, function = callable_.__self__, callable_.__func__
            if isinstance(owner, (type, functools.partial)):
                return None
            if function is inspect.getattr_static(type(owner), "__call__", None):
                return owner
            callable_ = function
        else:
            return None
    return None


def _calls_through_an_object(callables: list[Any], levels: list[Any]) -> Optional[str]:
    """Why the walk passes through a callable object whose own ``__call__`` takes ``*args``
    or ``**kwargs`` and that names nothing it wraps, or None. Every level of the walk is
    asked, not only the last.

    The kernel's walk passes through a callable object that names nothing as
    ``__wrapped__`` and reads its ``__call__``: what that ``__call__`` hands the call to (a
    function the object keeps in an attribute, as a class-based decorator does) is not
    read. With named parameters only, the arguments are those parameters and the gate
    completes them. With ``*args`` or ``**kwargs`` the function the object keeps can run
    with defaults of its own that nothing showed: a class-based decorator that keeps the
    function and answers every other attribute from it (``__getattr__``), over a
    ``functools.partial``, on a tool that takes the run context, was judged ``{'table':
    'prod'}`` while the function ran ``dry_run=True`` (Pydantic AI takes ``*args`` for the
    context and puts the model's keys in ``**kwargs``). The same object under a
    ``functools.partial`` is laid down as a partial of its bound ``__call__``, and the same
    kind of object called by a cache named again for another function stands in the middle
    of the walk: both ran values nothing showed. An object that holds a ``__wrapped__`` of
    its own is read through it, and is not this (``_holds_wrapped``)."""
    for callable_, level in zip(callables, levels):
        owner = _object_call(callable_)
        if owner is None or _holds_wrapped(owner):
            continue
        variadic = [
            ("`*" if parameter.kind is parameter.VAR_POSITIONAL else "`**") + f"{name}`"
            for name, parameter in level.items()
            if _variadic(parameter)
        ]
        if variadic:
            return _through_reason(variadic)
    return None


def _holds_wrapped(owner: Any) -> bool:
    """True if this object holds a ``__wrapped__`` that is a value, read without asking
    ``__getattr__`` (so a proxy that answers for another object does not count): a value
    in its own dictionary or a plain one on its class, or what a data descriptor on its
    class (a slot, a property) gives for it. A slot that is declared and never set
    (``__slots__ = ("fn", "__wrapped__")``) gives nothing: reading it raises, and it does
    not count, although the class shows the slot and a lookup on the object then falls
    to ``__getattr__``. Nor does a value of None, nor a read that raises."""
    found = inspect.getattr_static(owner, "__wrapped__", None)
    if found is None:
        return False
    kind = type(found)
    if hasattr(kind, "__get__") and (
        hasattr(kind, "__set__") or isinstance(found, types.MemberDescriptorType)
    ):
        try:
            found = kind.__get__(found, owner, type(owner))
        except Exception:  # noqa: BLE001, an empty slot or a read that raises names nothing
            return False
    return found is not None


def _through_reason(variadic: list[str]) -> str:
    return (
        "the function this tool runs is reached through a callable object whose own "
        f"`__call__` takes {' and '.join(variadic)} and that names nothing it wraps (no "
        "`__wrapped__`), so what it hands the call to, and the defaults that runs with, "
        "cannot be read; this is refused although such an object may run correctly; give the "
        "object a `__wrapped__` that names what it calls (`functools.update_wrapper(self, "
        "fn)` in its `__init__`; where that is a `functools.partial` of an annotated "
        "function, give the partial the function's `__annotations__` as well, or Pydantic "
        "AI cannot build the tool), or register the function itself as the tool, without "
        "the object"
    )


def _kinds(inner: Any) -> tuple[set[str], Optional[str]]:
    """The names of the positional-only parameters of the function the tool shows, and the
    name of its ``*args``, or None. ``inner`` is its level, as ``_view`` gives it. Pydantic
    AI passes a positional-only parameter by position and hands ``*args`` its items one by
    one, so a call that leaves the first out cannot be completed by name, and a value for
    the second that is not a list does not run as judged (:func:`_with_defaults`)."""
    positional_only = {
        name for name, parameter in inner.items() if parameter.kind is parameter.POSITIONAL_ONLY
    }
    spread = next(
        (name for name, parameter in inner.items() if parameter.kind is parameter.VAR_POSITIONAL),
        None,
    )
    return positional_only, spread


def _variadic_by_hand(levels: list[Any]) -> Optional[str]:
    """For a tool given its schema by hand, whose arguments reach the function as the
    model sent them: why a callable on the way takes ``*args`` or ``**kwargs``, or None.
    Such a callable can fill a value in in its own body, as Pydantic AI's LangChain bridge
    does, which no policy judged; ``levels`` are the walk's, the function's last."""
    inner = levels[-1]
    for level in levels:
        for name, parameter in level.items():
            if _variadic(parameter):
                whose, fix = (
                    ("its function", "give the function named parameters")
                    if level is inner
                    else (
                        "a wrapper around its function",
                        "restate the function's parameters in the wrapper",
                    )
                )
                return (
                    "this tool was given its schema by hand, so its arguments are not "
                    f"validated, and {whose} takes `{name}` as a variadic parameter: "
                    f"a value it fills in itself cannot be read or judged; {fix}, or "
                    "build the tool from its signature"
                )
    return None


_UNREAD = (
    "the callables on the way to the function this tool runs cannot be read for the names "
    "they fill otherwise than from the arguments; register the function itself as the tool"
)

#: The links of names carried by partials that ``_carried_through_an_object`` follows: as
#: many as the kernel's walk reads after the tool (0.2.2's ``_CHAIN_LIMIT``).
_CHAIN_LIMIT = 31


def _carried_through_an_object(function: Any, validated: bool) -> Optional[str]:
    """For a tool that is a ``functools.partial`` carrying a ``__wrapped__`` of its own: why
    the walk of what that name leads to passes through a callable object's ``__call__``
    with ``*args`` or ``**kwargs`` that names nothing it wraps (``_calls_through_an_object``,
    with 0.2.2's reason), or None. ``_view`` hands the kernel's walk the partial without
    its name (``_without_its_own_wrapped``), so the object behind the name is not among
    the callables the check of the tool itself is asked of; Pydantic AI reads the tool's
    signature through the name, and a class-based decorator there ran a default no
    policy judged. So each name is walked in its turn, to the end of the chain (a partial
    whose name is a partial that carries a name of its own, and so on), as 0.2.2's
    ``_carried_cause`` walked it. A name whose walk cannot be read refuses, as does a
    chain longer than the kernel's walk reads."""
    for _ in range(_CHAIN_LIMIT):
        if function is _without_its_own_wrapped(function):
            return None
        carried = vars(function)["__wrapped__"]
        try:
            levels, callables = _view(carried, validated)
        except Exception as refused:  # noqa: BLE001, a name that cannot be walked refuses
            if isinstance(refused, (TypeError, ValueError, _DeclaredSignature)):
                return refusal_reason(refused, call_style=_CALL["call_style"])
            return _UNREAD
        through = _calls_through_an_object(callables, levels)
        if through is not None:
            return through
        function = carried
    return _UNREAD


def _with_defaults(ctx: Any, tool_name: str, args: Any) -> tuple[Any, Optional[str]]:
    """The arguments the function will run with, or why they cannot be known.

    Python fills a default in when a function is called, after every hook, and a decorated
    tool is several functions: Pydantic AI builds the schema from the signature
    ``inspect.signature`` shows (it follows ``__wrapped__``) and calls the outermost.
    Whether a call to it can be judged, and which parameters a judged call fills with
    which defaults, is the kernel's answer (:func:`_kernel_refusal`), and a refusal
    carries the kernel's reason, whole and alone. Then the arguments are completed with
    every default they leave out (a tool given its schema by hand, ``Tool.from_schema``, is
    not validated, and a hook of the application's can hand arguments in in place of
    validation, so nothing has filled it in): it is added, judged, and passed written out.

    Refused as well, by this gate's own reasons: a callable object whose ``__call__``
    takes ``*args`` or ``**kwargs`` and names nothing it wraps, on the walk of the tool or
    of a name a ``functools.partial`` carries (:func:`_calls_through_an_object`,
    :func:`_carried_through_an_object`); for a tool given its schema by hand, a
    callable on the way that takes ``*args`` or ``**kwargs`` (:func:`_variadic_by_hand`);
    a name the arguments give for a parameter a callable on the way fills otherwise: the
    run context, a value a ``functools.partial`` binds by position, a method's object
    (:func:`_filled_otherwise`); a value for the function's ``*args`` that is not a list
    (it reaches the hook only where a hook of the application's skipped validation, and
    Pydantic AI spreads it); a positional-only parameter left out (its default cannot be
    written out by name); and a default that is not plain data, which cannot be shown to
    a policy."""
    function, schema = _function_of(ctx, tool_name)
    if function is None or not isinstance(args, dict):
        return args, None
    takes_ctx = bool(getattr(schema, "takes_ctx", False))
    reason, parameters = _kernel_refusal(function, takes_ctx)
    if reason is not None:
        return args, reason
    validated = _validates(schema)
    try:
        levels, callables = _view(function, validated)
    except Exception:  # noqa: BLE001, the kernel read it; a second reading that fails refuses
        return args, _UNREAD
    if not validated:
        reason = _variadic_by_hand(levels)
        if reason is not None:
            return args, reason
    through = _calls_through_an_object(callables, levels) or _carried_through_an_object(
        function, validated
    )
    if through is not None:
        return args, through
    filled = _filled_otherwise(function, args, levels, takes_ctx)
    if filled is not None:
        return args, filled
    positional_only, spread = _kinds(levels[-1])
    if spread is not None and type(args.get(spread, [])) is not list:
        return args, (
            f"the value for `*{spread}` of the function this tool runs is not a list: "
            "Pydantic AI hands the function its items one by one, so the function would "
            "not run with the value the policy judged"
        )
    missing: dict[str, Any] = {}
    for name, default in parameters:
        if default is inspect.Parameter.empty or name in args:
            continue
        if name in positional_only:
            return args, (
                f"parameter `{name}` of the function this tool runs is positional-only and "
                "was left out, so its default cannot be written out for the policy to judge"
            )
        if not _json_data(default):
            return args, (
                f"parameter `{name}` of the function this tool runs has a default that is "
                "not plain data, so the value the function would run with cannot be judged; "
                "give it a JSON default (or None) and resolve the object inside the function"
            )
        missing[name] = default
    return ({**args, **missing} if missing else args), None


#: Settings that switch a provider-run tool on without it being among the native tools.
_PROVIDER_TOOL_SETTINGS = ("openai_native_tools",)
_PROVIDER_TOOL_BODY_KEYS = (
    "tools",
    "plugins",
    "web_search_options",
    "mcp_servers",
    "search_parameters",
)


def _provider_run_tools(request_context: Any) -> list[str]:
    """What this request would have the provider run, by name; empty if nothing."""
    found: set[str] = set()
    _collect_provider_run(
        request_context.model,
        request_context.model_settings,
        request_context.model_request_parameters,
        found,
        0,
    )
    return sorted(found)


def _collect_provider_run(
    model: Any, settings: Any, params: Any, found: set[str], depth: int
) -> None:
    candidates = getattr(model, "models", None)
    if isinstance(candidates, (list, tuple)) and candidates and depth < 8:
        # A fallback model resolves nothing itself: each model it may hand the request to
        # drops or swaps native tools, and merges in its own settings, when its turn comes.
        for candidate in candidates:
            _collect_provider_run(candidate, settings, params, found, depth + 1)
        return
    try:
        # The model's own resolution: it drops a native tool it does not support, or takes
        # the tool's local version instead, and merges in its own settings.
        settings, params = model.prepare_request(settings, params)
    except Exception:  # noqa: BLE001, unresolved: judge the request as it was handed over
        pass
    found.update(
        type(tool).__name__ for tool in params.native_tools if not isinstance(tool, ToolSearchTool)
    )
    if isinstance(settings, Mapping):
        found.update(f"`{key}`" for key in _PROVIDER_TOOL_SETTINGS if settings.get(key))
        body = settings.get("extra_body")
        if isinstance(body, Mapping):
            found.update(f"`extra_body.{key}`" for key in _PROVIDER_TOOL_BODY_KEYS if body.get(key))


#: How far into a toolset's attributes ``_held_toolsets`` looks, and how much it reads.
_HELD_DEPTH = 4
_HELD_LIMIT = 4000


def _attributes(obj: Any) -> list[Any]:
    """The values an object holds: its ``__dict__`` and its ``__slots__``."""
    values: list[Any] = []
    try:
        values.extend(vars(obj).values())
    except TypeError:
        pass
    for cls in type(obj).__mro__:
        slots = vars(cls).get("__slots__", ())
        for name in (slots,) if isinstance(slots, str) else slots:
            if name not in ("__dict__", "__weakref__"):
                try:
                    values.append(getattr(obj, name))
                except AttributeError:
                    pass
    return values


def _held_toolsets(toolset: Any) -> tuple[list[Any], bool]:
    """The toolsets this one holds, and whether the search was complete: in its attributes,
    in containers there (lists, tuples, sets, dicts, nested), and in plain objects there,
    ``_HELD_DEPTH`` levels down, nearest first. The search stops at each toolset it finds
    (that one is searched in its own turn) and gives up after ``_HELD_LIMIT`` values. A
    toolset reached only through a function is not found."""
    held: list[Any] = []
    seen: set[int] = {id(toolset)}
    pending: deque[tuple[Any, int]] = deque((value, 1) for value in _attributes(toolset))
    read = 0
    while pending and read < _HELD_LIMIT:
        value, depth = pending.popleft()
        read += 1
        if id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, AbstractToolset):
            held.append(value)
        elif isinstance(value, (str, bytes, int, float, bool, type(None), type)) or callable(value):
            continue
        elif depth >= _HELD_DEPTH:
            continue
        elif isinstance(value, Mapping):
            pending.extend((item, depth + 1) for pair in value.items() for item in pair)
        elif isinstance(value, (list, tuple, set, frozenset)):
            pending.extend((item, depth + 1) for item in value)
        elif not _stock(type(value)):
            pending.extend((item, depth + 1) for item in _attributes(value))
    return held, not pending


def _stock(obj: Any) -> bool:
    module = getattr(obj, "__module__", None) or ""
    return module == "pydantic_ai" or module.startswith("pydantic_ai.")


def _rewriting_wrapper(
    toolset: Any, depth: int = 0, seen: Optional[set[int]] = None
) -> Optional[str]:
    """Why a toolset in this tree can change a call's arguments after the gate, or None.

    A toolset whose ``call_tool`` is Pydantic AI's own is trusted to pass a call on
    unchanged, and the toolsets it holds are checked in turn. One whose ``call_tool`` is
    the application's is refused when it holds other toolsets (it runs their calls, and a
    pass-through container would also hide what it holds), and when it replaces the
    ``call_tool`` of a Pydantic AI toolset it extends. An application toolset that holds
    none and extends none is the tool itself: its body is the application's, like a tool
    function's."""
    seen = set() if seen is None else seen
    if id(toolset) in seen:
        return None
    seen.add(id(toolset))
    if depth > 32:
        return "the toolsets are nested too deep to check"
    cls = type(toolset)
    if getattr(toolset, "process_tool_call", None) is not None:
        return (
            f"toolset {cls.__name__} has a `process_tool_call` function, which runs "
            "each call itself and could change the arguments after the gate judged them"
        )
    held, searched = _held_toolsets(toolset)
    try:
        own_instance = "call_tool" in vars(toolset)
    except TypeError:
        own_instance = False
    if own_instance or not _stock(getattr(cls, "call_tool", None)):
        if held:
            return (
                f"toolset {cls.__name__} wraps other tools and runs their calls itself "
                "(`call_tool`), so it could change the arguments after the gate judged them"
            )
        extends_stock = any(
            _stock(base)
            and "call_tool" in vars(base)
            and not getattr(vars(base)["call_tool"], "__isabstractmethod__", False)
            for base in cls.__mro__
        )
        if extends_stock:
            return (
                f"toolset {cls.__name__} replaces the `call_tool` of the Pydantic AI toolset "
                "it extends, so it could change the arguments after the gate judged them"
            )
        if not searched:
            return (
                f"toolset {cls.__name__} has its own `call_tool` and holds more than the gate "
                f"searches for other toolsets ({_HELD_LIMIT} values), so it cannot be told "
                "from one that runs other tools' calls"
            )
        return None
    for inner in held:
        reason = _rewriting_wrapper(inner, depth + 1, seen)
        if reason is not None:
            return reason
    return None


def _leaves(capability: AbstractCapability[Any]) -> list[AbstractCapability[Any]]:
    """The capabilities listed in this tree that are in effect from the start of a run:
    the members of a deferred group are loaded on demand, and are left out."""
    if isinstance(capability, CombinedCapability):
        if is_deferred_group(capability):
            return []
        return [leaf for child in capability.capabilities for leaf in _leaves(child)]
    return [capability]


def is_gated(agent: Agent[Any, Any]) -> bool:
    """True if a ``RecusalGate`` is among the capabilities the agent runs with now.

    Inside ``agent.override(spec=...)`` whose spec names capabilities, those replace the
    agent's own, and a gate among the originals no longer runs; this reads the ones in
    effect. A gate inside a group that is loaded on demand does not count: it judges
    nothing until the group is loaded. Nor does one a capability function returns or a
    ``WrapperCapability`` wraps: this reads the capabilities as listed, so for those it
    says False although the gate runs. Reads only this agent: an agent it calls from
    inside a tool function runs under its own capabilities and must be checked, and gated,
    itself.
    """
    override = getattr(agent, "_override_root_capability", None)
    current = override.get() if override is not None else None
    root = current.value if current is not None else agent.root_capability
    return any(isinstance(leaf, RecusalGate) for leaf in _leaves(root))
