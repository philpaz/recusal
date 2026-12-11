"""Verify and summarize refusals in an existing Recusal audit log.

Run from a checkout with ``python examples/audit_report.py audit.jsonl`` or import
``report`` from this module. Verification always completes before the tolerant
``load`` reader is called; an unverifiable file has no summary.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Iterable, Optional, Tuple

try:  # Support both ``python examples/audit_report.py`` and package imports.
    from recusal.audit import load, verify_file
except ModuleNotFoundError:  # pragma: no cover - direct checkout execution
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from recusal.audit import load, verify_file


def summarize(entries: Iterable[Any]) -> Dict[str, Any]:
    """Return deterministic counts and distinct control identities from entries.

    The result has ``total_entries``, known ``decisions`` counts, ``refusals``
    grouped by tool and failed check, and sorted ``controls``. Malformed optional
    data is skipped; entries without an action still contribute to the total.
    """
    decisions = {name: 0 for name in ("deny", "defer", "allow")}
    by_tool: Dict[str, int] = {}
    by_check: Dict[str, int] = {}
    controls: Dict[str, Any] = {}
    total = 0

    for entry in entries:
        total += 1
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        if not isinstance(action, dict):
            continue
        decision = action.get("decision")
        if isinstance(decision, str) and decision in decisions:
            decisions[decision] += 1

        if "control" in action:
            control = action["control"]
            try:
                key = json.dumps(control, sort_keys=True, separators=(",", ":"))
                # Decode a copy so the result never exposes mutable input objects.
                controls[key] = json.loads(key)
            except (TypeError, ValueError, RecursionError):
                pass

        if decision != "deny":
            continue

        tool = action.get("tool")
        if isinstance(tool, str):
            by_tool[tool] = by_tool.get(tool, 0) + 1
        failures = entry.get("failures")
        if isinstance(failures, list):
            for failure in failures:
                if isinstance(failure, dict) and isinstance(failure.get("check"), str):
                    check = failure["check"]
                    by_check[check] = by_check.get(check, 0) + 1

    return {
        "total_entries": total,
        "decisions": decisions,
        "refusals": {
            "by_tool": dict(sorted(by_tool.items())),
            "by_check": dict(sorted(by_check.items())),
        },
        "controls": [controls[key] for key in sorted(controls)],
    }


def report(path: str, expected_head: Optional[Tuple[int, str]] = None) -> Dict[str, Any]:
    """Verify ``path`` first, returning problems and no summary on failure.

    A successful result is ``{"verified": True, "problems": [], "summary": ...}``.
    A failed result preserves verifier problems and has ``summary`` set to ``None``.
    ``expected_head`` is an optional independently stored ``(count, hash)`` anchor.
    """
    if expected_head is None:
        intact, problems = verify_file(path)
    else:
        intact, problems = verify_file(path, expected_head=expected_head)
    if not intact:
        return {"verified": False, "problems": problems, "summary": None}
    return {"verified": True, "problems": problems, "summary": summarize(load(path))}


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python examples/audit_report.py AUDIT.jsonl", file=sys.stderr)
        return 2
    result = report(sys.argv[1])
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
