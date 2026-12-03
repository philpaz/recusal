"""The audited gate: the same decision, with every call on a hash-chained ``AuditLog``.

``audited_tool(tool, policy, log)`` is ``gated_tool`` with recording arguments, which go to
``recusal.decide``; it writes the entry before returning. There is no second decision path.

What each entry carries:

- no call id. LlamaIndex's workflow has one and does not pass it to the tool, so the record
  does not invent one. Entries are told apart by their order, the tool and the fingerprint;
- for a judged call (allowed or refused by the policy): the fingerprint of the values the
  function is called with, defaults completed and values converted;
- for a call refused before judgment: the fingerprint of the arguments as proposed.

The host's ``Context`` is in neither. Arguments that cannot be fingerprinted are refused,
with an entry that says so and has no fingerprint. If the log cannot be written, the call is
refused.

What is not on the log: a call to a tool you did not wrap, and a call to a tool the agent does
not have, which LlamaIndex answers itself.
"""

from __future__ import annotations

from typing import Any, Optional

from llama_index.core.tools import FunctionTool

from recusal.audit import AuditLog

from ._gate import GatedFunctionTool, Policy

#: The surface label every entry of an audited tool carries.
SURFACE = "llamaindex.function_tool"


def audited_tool(
    tool: FunctionTool,
    policy: Policy,
    log: AuditLog,
    *,
    actor: Optional[str] = None,
    control: Optional[dict[str, Any]] = None,
) -> GatedFunctionTool:
    """``gated_tool`` with every decision on ``log``."""
    if log is None:
        raise TypeError("audited_tool needs an AuditLog")
    if control is not None and type(control) is not dict:
        raise TypeError("audited_tool takes `control` as a dict")
    record = {"audit": log, "surface": SURFACE, "actor": actor, "control": control}
    return GatedFunctionTool(tool, policy, record)
