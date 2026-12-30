#!/usr/bin/env python3
"""Recusal PreToolUse gate, the plugin edition.

Installed via the recusal-gate Claude Code plugin, every tool call in a session is
adjudicated here BEFORE it runs; a deny holds even under bypassPermissions. This is the
same thin shim the recusal repository dogfoods and ``python -m recusal init`` scaffolds.

**Vendored runtime**: the plugin ships the exact recusal implementation it executes
(``vendor/recusal``, byte-identical to the released package source, drift-locked in the
repository), so installing the plugin needs no ``pip install`` and the installed plugin
identity IS the implementation that decides. The runtime is loaded by its place in the
plugin's own folder and nothing is put on the import path, so no other recusal (an ambient
site-packages one, a PYTHONPATH copy) can stand in for it. The launcher starts Python with
``-I -S``: no path file and no start-up file runs before the gate. A missing or unimportable
vendor tree fails CLOSED - every tool call refused, never a silently absent or silently
swapped gate.

**Declared-version binding**: the vendored runtime's ``__version__`` must equal
``EXPECTED_RECUSAL_VERSION`` below; a mismatch means a partially updated or hand-edited
plugin and fails CLOSED with both versions named (the audit trail must name what
decided). Stated precisely: this binds plugin identity to the vendored DECLARED
version and origin. It does not attest file bytes at rest - a modified vendored module
that retains the version string still runs; the byte-identity claim is enforced in the
repository by the drift-lock test, and the installed plugin directory should be
write-protected like any control-plane file.

To customize the policy, scaffold a project-local gate instead (``python -m recusal
init``) and edit ``.claude/hooks/recusal_gate.py``; a project-local deny wins alongside
this plugin (hooks compose, deny-wins).
"""

import importlib.util
import os
import sys

#: The exact adjudicator this plugin version identifies. A version-drift-lock test keeps
#: this equal to the plugin manifest version and the package version.
EXPECTED_RECUSAL_VERSION = "0.23.2"

#: The plugin's own runtime, beside this file.
_VENDORED = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor", "recusal"
)

try:
    _spec = importlib.util.spec_from_file_location(
        "recusal",
        os.path.join(_VENDORED, "__init__.py"),
        submodule_search_locations=[_VENDORED],
    )
    recusal = sys.modules["recusal"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(recusal)
    from recusal.claude_code import run_pretooluse_hook
    from recusal.settings import settings_policy
except BaseException as exc:  # noqa: BLE001 - whatever it raises, the call is refused
    sys.stderr.write(
        "recusal gate (plugin): the plugin's vendored recusal runtime is missing or "
        f"unimportable ({type(exc).__name__}), and a recusal that is not the plugin's vendored "
        "runtime is never used; failing closed. Fix: reinstall or update the recusal-gate "
        "plugin.\n"
    )
    sys.exit(3)  # any nonzero exit -> the registered launcher coerces to blocking exit 2

if getattr(recusal, "__version__", None) != EXPECTED_RECUSAL_VERSION:
    sys.stderr.write(
        f"recusal gate (plugin): plugin {EXPECTED_RECUSAL_VERSION} found vendored recusal "
        f"{getattr(recusal, '__version__', 'unknown')}; refusing to adjudicate under a "
        "mismatched identity (a partially updated or hand-edited plugin). Fix: "
        "reinstall or update the recusal-gate plugin.\n"
    )
    sys.exit(3)  # coerced to blocking exit 2 by the launcher: fail closed, named

# Reference deny-list: refuse known-destructive commands (recursive deletes,
# force-pushes, secret-file writes, gate kill-switch edits), defer everything else
# to Claude Code's normal permission flow.
#
# With the settings file in your home folder (.recusal.json) applied. The plugin has no
# trusted project root yet: until where CLAUDE_PROJECT_DIR comes from is confirmed for the
# plugin's launch, no project's file is read and no project-relative exception applies.
policy = settings_policy(None)


if __name__ == "__main__":
    run_pretooluse_hook(
        policy,
        control={
            "policy_id": "recusal-plugin-deny-list",
            # the shipped policy travels with the vendored runtime, so its version IS
            # the plugin/package version; a custom policy should declare its own
            "policy_version": EXPECTED_RECUSAL_VERSION,
        },
        # an unexpected exception reaches Claude and the audit record as a stable
        # code and its class, never its text (which can carry a secret)
        safe_errors=True,
    )
