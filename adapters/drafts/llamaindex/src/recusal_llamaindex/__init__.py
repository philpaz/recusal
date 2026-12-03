"""Recusal gate for explicit LlamaIndex ``FunctionTool`` wrappers."""

from ._gate import SURFACE, GatedFunctionTool, Policy, audited_tool, gated_tool, is_gated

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
