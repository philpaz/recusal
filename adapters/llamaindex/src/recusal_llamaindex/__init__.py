"""Recusal for LlamaIndex: judge every call of a function tool before it runs.

    from recusal_llamaindex import gated_tool

    agent = FunctionAgent(tools=[gated_tool(tool, policy) for tool in tools], llm=llm)

``policy(tool_name, tool_input)`` is an ordinary Recusal policy returning findings. A refused
call does not run, and the model reads Recusal's reason as the tool's output. Only the tools
you wrap are gated. ``audited_tool`` puts each decision on a hash-chained audit log.

The decision is made by ``recusal.decide``, and whether a tool can be judged by
``recusal.invocation``. This package adds only what is LlamaIndex's.
"""

from ._audit import SURFACE, audited_tool
from ._gate import GatedFunctionTool, Policy, gated_tool, is_gated

__version__ = "0.1.0"

__all__ = [
    "SURFACE",
    "GatedFunctionTool",
    "Policy",
    "__version__",
    "audited_tool",
    "gated_tool",
    "is_gated",
]
