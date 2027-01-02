"""The ``recusal`` command line: scaffold the gate, adjudicate in CI.

Subcommands:

- ``demo``: watch the gate refuse, offline, straight from the installed package, so
  the first refusal costs one command instead of a clone (``recusal._demo``). Its exit
  code is not a verdict: 0 means the demo ran;
- ``init``: scaffold a fail-closed Claude Code PreToolUse gate (detailed below);
- ``verdict``: adjudicate a findings JSON file into PASS / RETRY / FAIL with blocking
  exit codes (0 / 1 / 2), the CI primitive - any tool can emit findings, recusal
  adjudicates them, and a nonzero exit blocks the merge;
- ``audit verify`` / ``audit repair``: verify a hash-chained log or back up and remove
  an incomplete final record before strict verification (``recusal.audit``);
- ``key generate``: make a log's or a witness's signing key in a new file and print its
  verifier key (``recusal._signing``, the ``witness`` extra);
- ``doctor``: health-check a scaffolded gate, so "the gate silently isn't installed"
  is caught by CI instead of discovered during an incident;
- ``mcp pin`` / ``mcp verify``: pin an MCP server tool catalog to a deterministic
  manifest, then refuse drift (``recusal.mcp``), the discovery-boundary counterpart
  of the call-time gate.

The CI commands share one discipline: an operational error (unreadable file, invalid
JSON, malformed anchor) exits 2, indistinguishable from FAIL on purpose. A gate that
cannot adjudicate must refuse, not wave the job through.

``init``, in detail. The README's manual path (hand-editing ``.claude/settings.json`` and writing a gate
script) is deliberate but high-friction, and a JSON typo in a hook command *silently*
disables governance. This scaffolder emits exactly the pattern this repository dogfoods:

- ``.claude/hooks/recusal_gate.py``, a thin shim wiring a shipped policy
  (:func:`recusal.deny_list.deny_list_policy` or
  :func:`recusal.claude_code.allowlist_policy`) into
  :func:`recusal.claude_code.run_pretooluse_hook`;
- a ``PreToolUse`` entry in ``.claude/settings.json`` whose launcher probes for a
  python3/python/py that is >=3.9 and coerces ANY nonzero exit, missing interpreter,
  wrong version, unimportable ``recusal``, into exit 2, the one *blocking* hook exit
  code, so the gate fails CLOSED rather than open.

Fail-safe file semantics, pinned by tests:

- an existing gate file is NEVER overwritten (it is the user's policy);
- an existing ``settings.json`` is merged, never clobbered, and if it does not parse
  it is left byte-for-byte untouched and the manual snippet is printed instead;
- running twice is a no-op.

This module is a convenience around the kernel, not part of it: no model, no network,
standard library only, and nothing here participates in verdict computation.
"""

import argparse
import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import (
    Any,
    BinaryIO,
    Dict,
    FrozenSet,
    List,
    NamedTuple,
    Optional,
    Sequence,
    TextIO,
    Tuple,
)

from . import __version__
from ._atomic import atomic_write as _atomic_write
from ._atomic import create_new as _create_new
from ._demo import SCENARIO_NAMES, list_scenarios, run_demo
from ._gate_start import (
    ASK,
    CLAUDE,
    NOT_UTF8,
    OWN_COMMAND,
    REPAIR,
    has_start,
    read_code,
    read_gate,
    start_findings,
    start_note,
    start_text,
    unchanged_note,
    with_start,
    without_start,
    written_note,
)
from .audit import (
    _interprocess_lock,
    _parse_fragment,
    _sync_directory,
    _tail_fragment,
    _verify_read,
)
from .audit import (
    verify_file as _verify_audit_file,
)
from .evidence import Decision, Finding, Verdict, compute_verdict
from .mcp import (
    MANIFEST_VERSION,
    McpObservation,
    build_manifest,
    diff_observation,
    diff_observation_scope,
    diff_source,
    load_manifest,
    manifest_to_text,
    screen_server_instructions,
    screen_tool_declarations,
)
from .mcp_fetch import (
    McpFetchError,
    fetch_server_stdio,
    resolve_executable_identity,
    servers_from_claude_config,
    split_command,
)

#: The fail-closed POSIX launcher, verbatim the command this repository registers for
#: itself (see ``.claude/settings.json.example``). A deny is exit 0 with deny JSON and a
#: defer is exit 0 with no output; exit 2 is Claude's BLOCKING failure signal, and any
#: OTHER nonzero exit (a command that cannot launch, a crashed hook) is a NON-blocking
#: error that lets the tool call proceed. This loop coerces every nonzero gate-process
#: failure into exit 2 so a broken or absent interpreter refuses the tool call instead
#: of waving it through.
#:
#: Shell reality on Windows: hook commands run under Git Bash when it is installed, and
#: Claude Code FALLS BACK TO POWERSHELL when it is not - where this POSIX loop is a parse
#: error, exit 1, a NON-blocking code, i.e. the gate silently disables (live-verified).
#: That is why ``init`` registers the PowerShell launcher below, with an explicit
#: ``"shell": "powershell"``, on Windows.
#:
#: Interpreter choice: a candidate must be >=3.9 AND able to ``import recusal``, so a
#: ``py`` or ``python3`` that lacks the package is skipped instead of chosen (before
#: 0.10.1 the first >=3.9 interpreter won, and a recusal installed into a venv behind it
#: turned into a gate that refused every call). No candidate that can import recusal
#: still fails closed, with a message that names what is missing.
#:
#: Empty project directory: the gate path is built from a variable Claude Code sets
#: (``CLAUDE_PROJECT_DIR``, or ``CLAUDE_PLUGIN_ROOT`` for the plugin), and it has been
#: reported empty in hook environments. Empty, the path collapses to
#: ``/.claude/hooks/recusal_gate.py``: the root of the current drive under PowerShell (a
#: folder any signed-in Windows user can create) and Git's install folder under Git Bash.
#: Before this guard the launcher ran whatever gate sat there, or, finding none, refused
#: every call with a message that never named the cause. Now it refuses before any
#: interpreter starts and says which variable is empty. It never guesses another folder
#: (the current directory, ``git rev-parse``): that would pick the gate by where the
#: agent happens to be.
#:
#: ``python -c`` puts the current directory first on the import path, and a hook runs in the
#: project: the probe takes that entry off before it imports anything, so no file there is run.
#: The launcher clears ``PYTHONPATH`` first: an empty or relative entry in it is the project
#: directory too, and the interpreter imports from there before any program starts.
#:
#: The gate is started with ``-u``, which changes nothing it does: given a script as its first
#: argument, Windows' ``py`` follows the script's ``#!`` line, and would run the gate on another
#: interpreter than the one that was asked for recusal.
_PROBE_RECUSAL = (
    "import sys; sys.path[:] = filter(None, sys.path); "
    "sys.version_info >= (3, 9) or sys.exit(1); import recusal"
)
#: The probe before 0.19.2, which left the entry there.
_PROBE_OPEN = "import sys; sys.version_info >= (3, 9) or sys.exit(1); import recusal"
#: The plugin ships its own vendored runtime, so its launcher needs only a Python.
_PROBE_PYTHON = "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"
_NO_INTERPRETER_RECUSAL = "no python>=3.9 interpreter that can import recusal"
_NO_INTERPRETER_PYTHON = "no working python>=3.9 interpreter"
#: How the launchers of a gate file with its own start start every interpreter: isolated
#: (``-I``), without the site module (``-S``), and with ``-u`` for the reason above.
NO_SITE = " -I -S -u"
#: What such a launcher adds to each of its two refusals.
_ADVICE = f". {REPAIR[CLAUDE]} writes the start of the gate file again, recusal doctor checks it"
_PROJECT_GATE = '"$CLAUDE_PROJECT_DIR/.claude/hooks/recusal_gate.py"'
#: What it says instead where the gate file it asks is not there.
_NO_GATE_FILE = (
    "recusal gate: .claude/hooks/recusal_gate.py is missing in this project; failing closed. "
    "recusal init writes a new one"
)


def _empty_root_message(name: str) -> str:
    return f"recusal gate: {name} is empty, so the gate script cannot be found; failing closed"


def _posix_loop(gate: str, probe: str, option: str = "") -> str:
    """The interpreter loop alone: the whole launcher from 0.10.1 through 0.12.0."""
    missing = _NO_INTERPRETER_PYTHON if probe == _PROBE_PYTHON else _NO_INTERPRETER_RECUSAL
    asked = option if option == NO_SITE else ""
    ask = f"-c '{probe}' 2>/dev/null"
    if probe == ASK:
        ask = f"{gate} {ASK} </dev/null >/dev/null 2>&1"
    advice = _ADVICE if probe == ASK else ""
    last = f"echo 'recusal gate: {missing}; failing closed{advice}'"
    if probe == ASK:
        last = f"if [ -f {gate} ]; then {last}; else echo '{_NO_GATE_FILE}'; fi"
    return (
        f'for p in python3 python py; do "$p"{asked} {ask} && {{ "$p"{option}'
        f' {gate}; rc=$?; [ "$rc" = 0 ] ||'
        f" {{ echo 'recusal gate: hook did not run cleanly; failing closed{advice}' >&2; exit 2; }};"
        f" exit 0; }}; done; {last} >&2; exit 2"
    )


def posix_launcher(
    gate: str,
    probe: str = _PROBE_RECUSAL,
    root: str = "$CLAUDE_PROJECT_DIR",
    option: str = " -u",
) -> str:
    """The fail-closed POSIX launcher for ``gate`` (a quoted path expression).

    ``root`` is the variable ``gate`` starts with, written exactly as it appears there
    (``$CLAUDE_PROJECT_DIR``, ``${CLAUDE_PLUGIN_ROOT}``), so the guard reads the same
    value the path does however the host expands it. ``option`` is how the gate is started;
    :data:`NO_SITE` starts the interpreter that is asked the same way. ``probe`` is the program
    that asks it, or :data:`recusal._gate_start.ASK` to have the gate file asked.
    """
    if not gate.startswith(f'"{root}/'):
        raise ValueError(f"gate {gate!r} does not start with {root!r}")
    name = root.strip("${}")
    return (
        f"[ -n \"{root}\" ] || {{ echo '{_empty_root_message(name)}' >&2; exit 2; }}; "
        + ("" if probe == _PROBE_OPEN else "unset PYTHONPATH; ")
        + _posix_loop(gate, probe, option)
    )


#: For a gate file that imports recusal the ordinary way: one a person wrote, or one from
#: before the gate file had a start of its own.
LAUNCHER_COMMAND_POSIX = posix_launcher(_PROJECT_GATE)
#: For a gate file with the start :mod:`recusal._gate_start` writes: ``init`` registers it.
#: No interpreter it starts reads the site module, and the gate file is asked for recusal
#: itself, so what is asked and what then runs look in the same places. It goes on to the next
#: interpreter only where nothing is found: an editable or damaged recusal is refused there.
#: The gate file may be a person's own, which does not know the question: so the look is given no
#: event, which the run that judges could not read again, and nothing it says is passed on. Its
#: exit only says whether that run comes; 0 is never the launcher's end without it.
NO_SITE_LAUNCHER_POSIX = posix_launcher(_PROJECT_GATE, ASK, option=NO_SITE)

#: The plugin (``claude-plugin/``) registers the SAME launcher, with a Python-only probe
#: because it vendors its runtime, but split in two. The plugin directory's submission
#: checklist requires a hook command to be a path written in full from
#: ``${CLAUDE_PLUGIN_ROOT}`` with no other variable, command substitution, wildcard or
#: inline program, so the interpreter loop lives in ``scripts/gate.sh`` and the hook
#: command is the empty-root guard followed by that one path. The guard stays in the
#: command on purpose: an empty root is refused by name before any file is looked up,
#: on every Claude Code version, where ``onFailure`` alone would need 2.1.295 or later
#: to turn the shell's "no such file" into a block.
PLUGIN_ROOT = "${CLAUDE_PLUGIN_ROOT}"
PLUGIN_GATE = f'"{PLUGIN_ROOT}/scripts/recusal_gate.py"'
PLUGIN_LAUNCHER_SCRIPT = f"""#!/bin/sh
# Recusal Gate launcher: the fail-closed POSIX launcher from recusal/__main__.py
# (posix_launcher), pointed at this plugin's vendored gate. Registered by
# hooks/hooks.json as `sh "${{CLAUDE_PLUGIN_ROOT}}/scripts/gate.sh"`. Regenerate with
# `py tools/vendor_plugin.py`; tests/test_claude_plugin.py keeps it byte-for-byte.
{posix_launcher(PLUGIN_GATE, _PROBE_PYTHON, root=PLUGIN_ROOT, option=NO_SITE)}
"""
_PLUGIN_EMPTY_ROOT = _empty_root_message("CLAUDE_PLUGIN_ROOT")
PLUGIN_HOOK_COMMAND = (
    f"[ -n \"{PLUGIN_ROOT}\" ] || {{ echo '{_PLUGIN_EMPTY_ROOT}' >&2; exit 2; }}; "
    f'sh "{PLUGIN_ROOT}/scripts/gate.sh"'
)

#: Back-compat alias (the POSIX form was previously the only launcher).
LAUNCHER_COMMAND = LAUNCHER_COMMAND_POSIX

#: The same semantics in PowerShell, for Windows hosts: probe ``py``/``python``/
#: ``python3`` for >=3.9, run the gate, and coerce EVERY failure (no interpreter, wrong
#: version, gate crash) into exit 2, the one blocking hook code. PowerShell is always
#: present on Windows, so this launcher does not depend on Git Bash being installed.
#: Registered with an explicit ``"shell": "powershell"`` so Git Bash, when present, never
#: tries (and fails) to parse it.
_POWERSHELL_LOOP = (
    "$ErrorActionPreference = 'Continue'; foreach ($p in @('py', 'python', 'python3')) {"
    " if (-not (Get-Command $p -ErrorAction SilentlyContinue)) { continue };"
    f" & $p -c '{_PROBE_RECUSAL}' *> $null;"
    " if ($LASTEXITCODE -ne 0) { continue };"
    ' & $p -u "$env:CLAUDE_PROJECT_DIR/.claude/hooks/recusal_gate.py";'
    " if ($LASTEXITCODE -eq 0) { exit 0 };"
    " [Console]::Error.WriteLine('recusal gate: hook did not run cleanly; failing closed');"
    " exit 2 };"
    " [Console]::Error.WriteLine("
    f"'recusal gate: {_NO_INTERPRETER_RECUSAL}; failing closed'); exit 2"
)
_POWERSHELL_GUARD = (
    "if (-not $env:CLAUDE_PROJECT_DIR) { [Console]::Error.WriteLine("
    f"'{_empty_root_message('CLAUDE_PROJECT_DIR')}'); exit 2 }}; "
)
#: Where the console's code page is UTF-8, Windows PowerShell writes a byte order mark to every
#: program it pipes to, before anything else: the look, which is to be given nothing, would be
#: given that. The same encoding without its mark ends it, and leaves the code page as it is.
_POWERSHELL_NO_MARK = (
    "try { if ([Console]::InputEncoding.CodePage -eq 65001)"
    " { [Console]::InputEncoding = New-Object Text.UTF8Encoding $false } } catch {}; "
)
#: The PowerShell twins of ``LAUNCHER_COMMAND_POSIX`` and ``NO_SITE_LAUNCHER_POSIX``.
LAUNCHER_COMMAND_POWERSHELL = _POWERSHELL_GUARD + "$env:PYTHONPATH = $null; " + _POWERSHELL_LOOP
NO_SITE_LAUNCHER_POWERSHELL = (
    # a program that does not start leaves the last exit code as it was, the look's 0
    LAUNCHER_COMMAND_POWERSHELL.replace(" & $p -u ", " $global:LASTEXITCODE = 1; & $p -u ")
    .replace("$env:PYTHONPATH = $null; ", "$env:PYTHONPATH = $null; " + _POWERSHELL_NO_MARK)
    .replace(
        f"& $p -c '{_PROBE_RECUSAL}'",
        f'$null | & $p -u "$env:CLAUDE_PROJECT_DIR/.claude/hooks/recusal_gate.py" {ASK}',
    )
    .replace("& $p -u ", f"& $p{NO_SITE} ")
    .replace("cleanly; failing closed", f"cleanly; failing closed{_ADVICE}")
    .replace(
        f"[Console]::Error.WriteLine('recusal gate: {_NO_INTERPRETER_RECUSAL}; failing closed')",
        'if (Test-Path -LiteralPath "$env:CLAUDE_PROJECT_DIR/.claude/hooks/recusal_gate.py")'
        f" {{ [Console]::Error.WriteLine('recusal gate: {_NO_INTERPRETER_RECUSAL}; failing "
        f"closed{_ADVICE}') }} else {{ [Console]::Error.WriteLine('{_NO_GATE_FILE}') }}",
    )
)

_POWERSHELL_LOOP_0_19_2 = _POWERSHELL_LOOP.replace("& $p -u ", "& $p ")

#: The launchers ``init`` registered before 0.10.1 (version-only probe). ``--repair-launcher``
#: recognizes them as canonical and replaces them; ``doctor`` names them as outdated.
LEGACY_LAUNCHERS = frozenset(
    {
        _posix_loop(_PROJECT_GATE, _PROBE_PYTHON),
        _POWERSHELL_LOOP_0_19_2.replace(_PROBE_RECUSAL, _PROBE_PYTHON).replace(
            _NO_INTERPRETER_RECUSAL, _NO_INTERPRETER_PYTHON
        ),
    }
)

#: The launchers ``init`` registered from 0.10.1 through 0.12.0: no empty-variable guard.
#: ``--repair-launcher`` replaces them; ``doctor`` names them as outdated.
UNGUARDED_LAUNCHERS = frozenset(
    {
        _posix_loop(_PROJECT_GATE, _PROBE_OPEN),
        _POWERSHELL_LOOP_0_19_2.replace(_PROBE_RECUSAL, _PROBE_OPEN),
    }
)

#: The launchers ``init`` registered from 0.12.1 through 0.19.1. These and the unguarded ones
#: import from the project directory while they look for an interpreter.
OPEN_PATH_LAUNCHERS = frozenset(
    {
        posix_launcher(_PROJECT_GATE, _PROBE_OPEN, option=""),
        _POWERSHELL_GUARD + _POWERSHELL_LOOP_0_19_2.replace(_PROBE_RECUSAL, _PROBE_OPEN),
    }
)


#: The launchers of 0.19.2, which started the gate without ``-u``.
SHEBANG_LAUNCHERS = frozenset(
    {
        posix_launcher(_PROJECT_GATE, option=""),
        _POWERSHELL_GUARD + "$env:PYTHONPATH = $null; " + _POWERSHELL_LOOP_0_19_2,
    }
)
#: How those start the gate, also where the rest of the command was customized.
_SHEBANG_STARTS = ('"$p" "$CLAUDE_PROJECT_DIR/', '& $p "$env:CLAUDE_PROJECT_DIR/')
#: Every launcher ``init`` has registered and no longer does.
OLD_LAUNCHERS = LEGACY_LAUNCHERS | UNGUARDED_LAUNCHERS | OPEN_PATH_LAUNCHERS | SHEBANG_LAUNCHERS


_WINDOWS = os.name == "nt"

#: Registered on every launcher. Claude Code runs the tool call anyway when a hook times
#: out, cannot start, or exits with a code other than 0 or 2; ``"onFailure": "block"``
#: (Claude Code 2.1.295 and later) makes those failures block instead, so the gate's
#: fail-closed promise no longer depends on the launcher getting as far as ``exit 2``.
#: Older Claude Code versions do not honor the field: there, the launcher's own ``exit 2``
#: remains the only block and a timed-out hook still lets the call through; ``doctor``
#: names the field so an install can be checked, and ``init --repair-launcher`` adds it
#: to an existing canonical launcher.
HOOK_ON_FAILURE = "block"
#: Claude Code's minimum version for ``onFailure``, as its hooks reference states it.
HOOK_ON_FAILURE_MIN_CLAUDE_CODE = "2.1.295"


def _hook_entries(launcher: str = "auto", no_site: bool = True) -> List[dict]:
    """The PreToolUse entries to register for ``launcher``. ``no_site``: the start for a
    gate file that finds recusal itself; False for any other gate file, which that start
    would leave refusing every call.

    ``auto`` picks by host: PowerShell on Windows (present with or without Git Bash),
    POSIX elsewhere. ``both`` registers the two of them for a settings.json shared
    across operating systems - on any host at least one launcher is functional and
    blocking, and a deny from either blocks the call (the caveat: on Windows WITH Git
    Bash both run, so the gate adjudicates twice per call).
    """
    if launcher == "auto":
        launcher = "powershell" if _WINDOWS else "posix"
    entries: List[dict] = []
    if launcher in ("posix", "both"):
        entries.append(
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": NO_SITE_LAUNCHER_POSIX if no_site else LAUNCHER_COMMAND_POSIX,
                        "onFailure": HOOK_ON_FAILURE,
                    }
                ],
            }
        )
    if launcher in ("powershell", "both"):
        entries.append(
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": (
                            NO_SITE_LAUNCHER_POWERSHELL if no_site else LAUNCHER_COMMAND_POWERSHELL
                        ),
                        # load-bearing: without it, Git Bash (when installed) would try
                        # to parse PowerShell and fail with a NON-blocking exit code.
                        "shell": "powershell",
                        "onFailure": HOOK_ON_FAILURE,
                    }
                ],
            }
        )
    if not entries:
        raise ValueError(f"unknown launcher: {launcher!r}")
    return entries


#: The marker that makes a re-run idempotent: a PreToolUse hook whose command mentions
#: this filename is recognized as an already-installed recusal gate.
GATE_FILENAME = "recusal_gate.py"

_GATE_HEADER = '''\
#!/usr/bin/env python3
"""Recusal PreToolUse gate, scaffolded by ``python -m recusal init``.

Every Claude Code tool call in this project is adjudicated here BEFORE it runs; a deny
holds even under bypassPermissions. If ``recusal`` is not importable (not installed in
the interpreter the launcher found), this script exits nonzero and the registered
launcher fails CLOSED, refusing the tool call rather than skipping the gate.

The policy below is a starting point, not a guarantee; edit it, it is yours.
Recipes: https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md
Threat model and the deny-list ceiling: SECURITY.md in the same repo.
"""
'''

_GATE_DENY_LIST = """
import os

from recusal.claude_code import run_pretooluse_hook
from recusal.settings import settings_policy

# Reference deny-list: refuse known-destructive commands (recursive deletes,
# force-pushes, secret-file writes, edits to this gate's own configuration),
# DEFER everything else to Claude Code's normal permission flow. A deny-list is
# a baseline for broad channels, a literal matcher can be obfuscated past; for a
# narrow high-stakes channel, re-run init with `--posture allowlist`.
#
# With the settings in .recusal.json applied: the one in your home folder, and the one
# at this project's root, which is where this gate is installed
# (<project>/.claude/hooks/recusal_gate.py), never a folder the call names.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
policy = settings_policy(PROJECT_ROOT)

if __name__ == "__main__":
    # safe_errors: an unexpected exception reaches Claude and the audit record as a
    # stable code and its class, never its text (which can carry a secret)
    run_pretooluse_hook(policy, safe_errors=True)
"""

_GATE_ALLOWLIST = """
from recusal.claude_code import allowlist_policy, run_pretooluse_hook

# Default-deny allowlist: NOTHING runs unless affirmatively named. Unlisted tools,
# shell metacharacters, and bare interpreters are refused, which closes the
# write-a-script-then-run-it bypass by construction. The trade is friction: you
# enumerate the capability set, and the gate fails toward refusal until you do.
policy = allowlist_policy(writable_root={writable_root!r})

if __name__ == "__main__":
    # safe_errors: an unexpected exception reaches Claude and the audit record as a
    # stable code and its class, never its text (which can carry a secret)
    run_pretooluse_hook(policy, safe_errors=True)
"""


def gate_source(posture: str, writable_root: str = "./workspace") -> str:
    """Return the gate-script source for ``posture`` (``deny-list`` | ``allowlist``): what it
    is, the start that finds recusal, and the policy, which is the person's to edit."""
    head = _GATE_HEADER + start_text(CLAUDE)
    if posture == "deny-list":
        return head + _GATE_DENY_LIST
    if posture == "allowlist":
        return head + _GATE_ALLOWLIST.format(writable_root=writable_root)
    raise ValueError(f"unknown posture: {posture!r}")


def _recusal_hook_groups(settings: dict) -> List[Tuple[dict, dict]]:
    """Every ``(group, hook)`` pair under PreToolUse whose hook references the recusal gate.

    The group carries the ``matcher``; the hook carries the command and its flags. The
    doctor needs both, because a gate registered under a narrow matcher, or as a
    background hook, is a gate most tool calls never meet."""
    found: List[Tuple[dict, dict]] = []
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return found
    groups = hooks.get("PreToolUse", [])
    if not isinstance(groups, list):
        return found
    for group in groups:
        if not isinstance(group, dict):
            continue
        for hook in group.get("hooks", []) or []:
            if isinstance(hook, dict) and GATE_FILENAME in str(hook.get("command", "")):
                found.append((group, hook))
    return found


def _recusal_hooks(settings: dict) -> List[dict]:
    """Every PreToolUse hook dict in ``settings`` that references the recusal gate."""
    return [hook for _, hook in _recusal_hook_groups(settings)]


def _starts_without_site(hook: dict) -> bool:
    return NO_SITE.replace("-u", "") in str(hook.get("command", ""))


#: Matchers under which a PreToolUse hook meets EVERY tool call. Claude Code treats a
#: missing or empty matcher as "all tools"; ``.*`` and ``*`` are the explicit spellings.
_EVERY_TOOL_MATCHERS = frozenset({"", ".*", "*", "^.*$", "(.*)"})


def _registration_findings(settings: dict, gate_pairs: List[Tuple[dict, dict]]) -> List[Finding]:
    """Does the registration let the gate decide? The launcher text alone cannot say.

    Live-verified against Claude Code's hooks reference (2026-11): a hook with ``async``
    or ``asyncRewake`` runs in the background and its result never gates the call; a
    ``matcher`` names the tools the hook meets, so a narrowed one leaves every other tool
    ungated; ``disableAllHooks`` switches every hook off; and without
    ``"onFailure": "block"`` a hook that times out, cannot start, or exits with a code
    other than 0 or 2 lets the tool call go ahead. A ``timeout`` is reported as a
    metric only: a fast gate can legitimately run under a short one, and with failure
    set to block a timeout refuses rather than waves through.
    """
    findings: List[Finding] = []
    if settings.get("disableAllHooks") is True:
        findings.append(
            Finding.fail(
                "hooks_enabled",
                severity="CRITICAL",
                message='settings.json sets "disableAllHooks": true, so the gate never runs',
            )
        )
    else:
        findings.append(
            Finding.ok("hooks_enabled", severity="CRITICAL", message="hooks are not disabled")
        )
    background = [h for _, h in gate_pairs if h.get("async") or h.get("asyncRewake")]
    if background:
        findings.append(
            Finding.fail(
                "hook_synchronous",
                severity="CRITICAL",
                message=f"{len(background)} gate hook(s) run in the background (async / "
                "asyncRewake); a background hook's verdict never gates the call",
            )
        )
    else:
        findings.append(
            Finding.ok(
                "hook_synchronous",
                severity="CRITICAL",
                message="gate hook(s) run synchronously, before the tool call",
            )
        )
    conditional = sorted({str(h["if"]) for _, h in gate_pairs if h.get("if")})
    if conditional:
        findings.append(
            Finding.fail(
                "hook_unconditional",
                severity="ERROR",
                message=f'gate registered with "if" condition(s) {conditional}; every call '
                "outside them runs ungated",
            )
        )
    not_command = [h for _, h in gate_pairs if h.get("type", "command") != "command"]
    if not_command:
        findings.append(
            Finding.fail(
                "hook_type",
                severity="CRITICAL",
                message=f"{len(not_command)} gate hook(s) are not command hooks; the launcher "
                "is a shell command and runs only as one",
            )
        )
    narrowed = sorted(
        {
            str(group.get("matcher"))
            for group, _ in gate_pairs
            if group.get("matcher") is not None
            and str(group.get("matcher")).strip() not in _EVERY_TOOL_MATCHERS
        }
    )
    if narrowed:
        findings.append(
            Finding.fail(
                "hook_matcher_covers_every_tool",
                severity="ERROR",
                message=f"gate registered under matcher(s) {narrowed}; every tool the matcher "
                'does not name runs ungated (the canonical entry uses ".*")',
            )
        )
    else:
        findings.append(
            Finding.ok(
                "hook_matcher_covers_every_tool",
                severity="ERROR",
                message="gate hook(s) match every tool call",
            )
        )
    unblocked = [h for _, h in gate_pairs if h.get("onFailure") != HOOK_ON_FAILURE]
    if unblocked:
        findings.append(
            Finding.fail(
                "hook_blocks_on_failure",
                severity="ERROR",
                message=f'{len(unblocked)} gate hook(s) lack "onFailure": "block": a hook that '
                "times out, cannot start, or exits with a code other than 0 or 2 lets the "
                "call go ahead (Claude Code "
                f"{HOOK_ON_FAILURE_MIN_CLAUDE_CODE}+ honors the field); run `python -m "
                "recusal init --repair-launcher` to add it to a canonical launcher",
            )
        )
    else:
        findings.append(
            Finding.ok(
                "hook_blocks_on_failure",
                severity="ERROR",
                message='every gate hook sets "onFailure": "block" (honored by Claude Code '
                f"{HOOK_ON_FAILURE_MIN_CLAUDE_CODE}+; older versions block on exit 2 only)",
            )
        )
    timeouts = sorted({str(h["timeout"]) for _, h in gate_pairs if "timeout" in h})
    if timeouts:
        findings.append(
            Finding.ok(
                "hook_timeout",
                severity="INFO",
                message=f"gate hook timeout(s) {timeouts}s; with failure set to block, a "
                "timeout refuses the call rather than waving it through",
            )
        )
    return findings


def _recusal_hook_commands(settings: dict) -> List[str]:
    """Every PreToolUse command in ``settings`` that references the recusal gate."""
    return [str(hook["command"]) for hook in _recusal_hooks(settings)]


def _has_recusal_hook(settings: dict) -> bool:
    """True if any PreToolUse command already references the recusal gate."""
    return bool(_recusal_hook_commands(settings))


#: The deepest ``settings.json`` that ``init`` and the launcher repair write back. Both
#: rewrite the whole file with indentation, so what they write grows with the square of
#: its depth. Up to Python 3.12 the encoder stopped near 1,000 levels; on 3.13 it follows
#: the parser to nearly 10,000 and from 3.14 to tens of thousands. Settings people write
#: nest a few levels; a file past this is refused as one that cannot be edited, before
#: it is encoded.
SETTINGS_MAX_DEPTH = 1_000


def _nests_deeper_than(value: Any, limit: int) -> bool:
    """Whether ``value`` holds a dict or a list more than ``limit`` levels down, the
    outermost being level 1. A walk with its own stack: no recursion, whatever the depth."""
    pending = [(value, 1)]
    while pending:
        item, level = pending.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        if level > limit:
            return True
        pending.extend((child, level + 1) for child in children if isinstance(child, (dict, list)))
    return False


def merge_settings(
    existing_text: Optional[str], *, launcher: str = "auto", no_site: bool = True
) -> Tuple[Optional[str], str]:
    """Merge the recusal PreToolUse entry into a settings.json body.

    Returns ``(new_text, status)`` where status is one of ``created`` / ``merged`` /
    ``already-installed`` / ``unparseable`` / ``unexpected-shape``. ``new_text`` is
    ``None`` whenever the file must not be written (idempotent no-op or refusal),
    so a caller cannot accidentally clobber a file this function refused to merge.
    Settings nested past ``SETTINGS_MAX_DEPTH`` are ``unparseable``: a file this will
    not write back whole is one it must not edit.
    """
    entries = _hook_entries(launcher, no_site)
    if existing_text is None:
        body = {"hooks": {"PreToolUse": entries}}
        return json.dumps(body, indent=2) + "\n", "created"

    try:
        settings = json.loads(existing_text)
    except (ValueError, RecursionError):
        # RecursionError: nested too deeply to parse, which is not a ValueError
        return None, "unparseable"
    if not isinstance(settings, dict):
        return None, "unexpected-shape"
    if _has_recusal_hook(settings):
        return None, "already-installed"

    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        return None, "unexpected-shape"
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        return None, "unexpected-shape"
    pre.extend(entries)
    if _nests_deeper_than(settings, SETTINGS_MAX_DEPTH):
        return None, "unparseable"
    try:
        return json.dumps(settings, indent=2) + "\n", "merged"
    except RecursionError:
        # under the bound the encoder can still stop first (up to Python 3.12 it stops at
        # the recursion limit, a few levels short of the bound from here): a file this
        # cannot rewrite whole is one it must not edit, so it is refused the same way
        return None, "unparseable"


def _manual_snippet(launcher: str = "auto", no_site: bool = True) -> str:
    entry = {"hooks": {"PreToolUse": _hook_entries(launcher, no_site)}}
    return json.dumps(entry, indent=2)


def _python_finding() -> Finding:
    """Whether the Python that is running can start a gate: the start ``init`` writes, with the
    options it registers, run once from an empty folder. No Python a project names is started,
    and no file of a project."""
    python, why = sys.executable or "", ""
    try:
        with tempfile.TemporaryDirectory() as empty:
            gate = os.path.join(empty, GATE_FILENAME)
            with open(gate, "w", encoding="utf-8") as fh:
                fh.write(start_text(CLAUDE))
            ran = subprocess.run(
                [python, *NO_SITE.split(), gate],
                cwd=empty,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=60,
            )
        if ran.returncode != 0:
            said = ran.stderr.decode("utf-8", "replace")
            why = said.partition("could not start: ")[2].partition("; refusing")[0]
            why = why or f"it ended {ran.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        why = f"it could not be started ({type(exc).__name__})"
    if not why:
        return Finding.ok(
            "gate_python", severity="WARNING", message=f"the gate finds recusal with {python}"
        )
    return Finding.fail(
        "gate_python",
        severity="WARNING",
        message=f"the gate does not start with the Python that runs this, {python}: {why}. "
        "Where the gate runs with it, every call is refused: install recusal there as a package, "
        "not editable (without -e)",
    )


def _python_note() -> str:
    """What ``init`` and its repair say where ``doctor`` would find that."""
    finding = _python_finding()
    return "" if finding.passed else f"NOTE: {finding.message}\n"


def _canonical() -> FrozenSet[str]:
    """Every launcher ``init`` registers or has registered."""
    return OLD_LAUNCHERS | {
        LAUNCHER_COMMAND_POSIX,
        LAUNCHER_COMMAND_POWERSHELL,
        NO_SITE_LAUNCHER_POSIX,
        NO_SITE_LAUNCHER_POWERSHELL,
    }


def repair_launcher(project_dir: str, launcher: str = "auto", stdout=None) -> int:
    """Bring a project's gate to the start ``init`` writes now: the start part of its gate
    file, and the CANONICAL recusal launcher(s) in settings.json, the right ones for this
    host. Returns a process exit code.

    ``init`` changes neither where they exist, so this is the one way forward for a project an
    earlier release made. It recognizes the exact launchers ``init`` has registered (never a
    custom command) and the gate files it has written, the person's edits included: their
    policy, every other line and the line ends stay. A second run changes nothing.

    A gate file it cannot write the start into is left as it is, and named with what the
    person does about it; where there is no launcher to replace either, that is exit 1. The
    launcher beside it keeps its kind: one that reads the site module, since the new start may
    leave such a gate refusing every call, or the new one, which is never taken away. A project
    that has a launcher for each shell keeps both.
    """
    out = stdout if stdout is not None else sys.stdout
    settings_path = os.path.join(project_dir, ".claude", "settings.json")
    gate_path = os.path.join(project_dir, ".claude", "hooks", GATE_FILENAME)
    if not os.path.exists(settings_path):
        out.write(f"{settings_path} does not exist; run `recusal init` for a fresh install\n")
        return 1
    with open(settings_path, encoding="utf-8") as f:
        existing_text = f.read()
    try:
        settings = json.loads(existing_text)
    except (ValueError, RecursionError):
        out.write(f"REFUSING to edit {settings_path} (unparseable); fix it by hand\n")
        return 1
    if not isinstance(settings, dict):
        out.write(f"REFUSING to edit {settings_path} (unexpected shape)\n")
        return 1
    gate_text: Optional[str] = None
    new_gate: Optional[str] = None
    unknown: Optional[str] = None
    if os.path.exists(gate_path):
        try:
            gate_text = read_gate(gate_path)
        except ValueError:
            unknown = NOT_UTF8
        else:
            new_gate, unknown = with_start(gate_text, CLAUDE, path=gate_path)
    canonical = _canonical()
    hooks = settings.get("hooks")
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    if not isinstance(groups, list):
        out.write("no PreToolUse hooks registered; run `recusal init` for a fresh install\n")
        return 1
    removed: List[Tuple[Any, dict]] = []
    custom = 0
    reads_site = False  # a customized one that does
    kept_groups = []
    for group in groups:
        if not isinstance(group, dict):
            kept_groups.append(group)
            continue
        kept_hooks = []
        for hook in group.get("hooks", []) or []:
            command = str(hook.get("command", "")) if isinstance(hook, dict) else ""
            if command in canonical:
                removed.append((group.get("matcher"), hook))
                continue  # the known launcher, ours to replace
            if GATE_FILENAME in command:
                custom += 1  # a customized recusal hook is the USER'S; never touched
                reads_site = reads_site or not _starts_without_site(hook)
            kept_hooks.append(hook)
        if kept_hooks or not group.get("hooks"):
            kept_groups.append({**group, "hooks": kept_hooks} if "hooks" in group else group)
    if removed:
        no_site = new_gate is not None or any(_starts_without_site(hook) for _, hook in removed)
    else:
        no_site = gate_text is not None and has_start(new_gate or gate_text)
    if launcher == "auto" and len({hook.get("shell") == "powershell" for _, hook in removed}) == 2:
        launcher = "both"
    entries = _hook_entries(launcher, no_site)
    wanted = [(entry["matcher"], entry["hooks"][0]) for entry in entries]
    new_text: Optional[str] = existing_text
    if len(removed) != len(wanted) or any(pair not in removed for pair in wanted):
        settings["hooks"]["PreToolUse"] = kept_groups + entries
        new_text = None
        if not _nests_deeper_than(settings, SETTINGS_MAX_DEPTH):
            try:
                new_text = json.dumps(settings, indent=2) + "\n"
            except RecursionError:
                pass  # under the bound and still too deep for this interpreter's encoder
    if new_text is None:
        # past the bound, or too deep for the encoder: refused as merge_settings refuses
        # it, before anything is written
        out.write(f"REFUSING to edit {settings_path} (unparseable); fix it by hand\n")
        return 1
    # the gate file first: with its start in it, it runs under either launcher
    if gate_text is not None and new_gate is not None and new_gate != gate_text:
        _atomic_write(gate_path, new_gate.encode("utf-8"), expected=gate_text.encode("utf-8"))
        out.write(written_note(gate_path, gate_text))
    if unknown is not None:
        out.write(unchanged_note(gate_path, unknown, reads_site or not no_site))
    elif gate_text is None:
        out.write(f"there is no gate file at {gate_path}: run `recusal init` to write one\n")
    if custom:
        out.write(
            f"left {custom} customized recusal hook(s) untouched; review them against the "
            "canonical launchers yourself\n"
        )
    by_hand = new_gate is not None and reads_site
    if by_hand:
        out.write(
            f"the start that reads Python's site module is still registered, and {OWN_COMMAND}\n"
        )
    if new_text == existing_text:
        out.write("launcher already matches this host; no change\n")
        # a gate file that holds no code has no start that could be another one
        return 1 if by_hand or (unknown is not None and _holds_code(gate_text)) else 0
    _atomic_write(settings_path, new_text, expected=existing_text)
    launchers = ", ".join(
        "powershell" if h["hooks"][0].get("shell") == "powershell" else "posix" for h in entries
    )
    out.write(
        f"replaced {len(removed)} canonical launcher(s) with {launchers} launcher(s) in "
        f"{settings_path}\n"
    )
    if new_gate is not None:
        out.write(_python_note())
    return 1 if by_hand else 0


def _holds_code(gate_text: Optional[str]) -> bool:
    """Whether a gate file holds anything but comments; one that cannot be read may."""
    try:
        return gate_text is None or bool(ast.parse(gate_text).body)
    except (SyntaxError, ValueError, RecursionError):
        return True


def init(
    project_dir: str,
    posture: str = "deny-list",
    writable_root: str = "./workspace",
    launcher: str = "auto",
    stdout=None,
) -> int:
    """Scaffold the gate into ``project_dir``. Returns a process exit code."""
    out = stdout if stdout is not None else sys.stdout
    claude_dir = os.path.join(project_dir, ".claude")
    hooks_dir = os.path.join(claude_dir, "hooks")
    gate_path = os.path.join(hooks_dir, GATE_FILENAME)
    settings_path = os.path.join(claude_dir, "settings.json")

    # 1) The gate script. Never overwrite: an existing gate is the user's policy.
    if os.path.exists(gate_path):
        out.write(f"gate exists, left untouched: {gate_path}\n")
        from .settings import kept_gate_warnings

        for warning in kept_gate_warnings(gate_path, os.path.abspath(project_dir)):
            out.write(f"WARNING: {warning}\n")
        try:
            no_site = has_start(read_gate(gate_path))
        except (OSError, ValueError):
            no_site = False
    else:
        no_site = True
        os.makedirs(hooks_dir, exist_ok=True)
        _atomic_write(gate_path, gate_source(posture, writable_root), expected="")
        out.write(f"wrote {gate_path}  (posture: {posture})\n")

    # 2) settings.json: create or merge, never clobber.
    existing = None
    if os.path.exists(settings_path):
        with open(settings_path, encoding="utf-8") as f:
            existing = f.read()
    new_text, status = merge_settings(existing, launcher=launcher, no_site=no_site)

    if status in ("unparseable", "unexpected-shape"):
        out.write(
            f"REFUSING to edit {settings_path} ({status}); it was left untouched.\n"
            "Add this PreToolUse entry by hand:\n" + _manual_snippet(launcher, no_site) + "\n"
        )
        return 1
    if status == "already-installed":
        out.write(f"settings already register the gate, no change: {settings_path}\n")
        try:
            installed = json.loads(existing or "{}")
        except (ValueError, RecursionError):
            installed = {}
        if isinstance(installed, dict) and any(
            h.get("onFailure") != HOOK_ON_FAILURE for h in _recusal_hooks(installed)
        ):
            out.write(
                'the registered launcher predates "onFailure": "block"; without it a hook '
                "that times out or cannot start lets the call through. Run\n"
                "  python -m recusal init --repair-launcher\n"
                "to add it (canonical launchers only; a customized hook is yours to edit).\n"
            )
    else:
        assert new_text is not None  # created/merged always carry a body
        _atomic_write(settings_path, new_text, expected=existing or "")
        out.write(f"{status} {settings_path}\n")
    try:
        registered = json.loads(new_text or existing or "{}")
    except (ValueError, RecursionError):
        registered = {}
    hooks = _recusal_hooks(registered) if isinstance(registered, dict) else []
    out.write(start_note(gate_path, CLAUDE, [_starts_without_site(hook) for hook in hooks]))
    if no_site:
        out.write(_python_note())

    out.write(
        "\nDone. Start a Claude Code session in this project; Claude Code will ask you\n"
        "to confirm the new hook (a permission-changing hook is a deliberate step).\n"
        "The gate refuses known destructive calls before they run, even under bypassPermissions.\n"
        "Edit your policy in .claude/hooks/recusal_gate.py; recipes: docs/COOKBOOK.md.\n"
    )
    return 0


# --- CI adjudication commands ------------------------------------------------------------
#
# ``verdict`` / ``audit verify`` / ``doctor`` expose the kernel to CI with blocking exit
# codes: PASS -> 0, RETRY -> 1, FAIL -> 2. An operational error (unreadable file, invalid
# JSON, malformed anchor) exits 2, indistinguishable from FAIL on purpose: a gate that
# cannot adjudicate must refuse, not wave the job through.

EXIT_BY_DECISION = {Decision.PASS: 0, Decision.RETRY: 1, Decision.FAIL: 2}
EXIT_ERROR = 2


def _finding_brief(finding: Finding) -> Dict[str, Any]:
    return {
        "check": finding.check,
        "severity": finding.severity.value,
        "passed": finding.passed,
        "message": finding.message,
    }


def _verdict_payload(verdict: Verdict) -> Dict[str, Any]:
    """The stable JSON shape ``--json`` emits (field names match the audit log's summary)."""
    return {
        "decision": verdict.decision.value,
        "highest_severity": verdict.highest_severity.value,
        "message": verdict.message,
        "reasons": verdict.reasons(),
        "failures": [_finding_brief(f) for f in verdict.failures],
        "warnings": [_finding_brief(f) for f in verdict.warnings],
        "metrics": len(verdict.metrics),
        "exit_code": EXIT_BY_DECISION[verdict.decision],
    }


def _emit_verdict(verdict: Verdict, as_json: bool, out: TextIO) -> int:
    if as_json:
        out.write(json.dumps(_verdict_payload(verdict), indent=2, sort_keys=True) + "\n")
    else:
        out.write(f"{verdict.decision.value} - {verdict.message}\n")
        for f in verdict.failures:
            out.write(f"  FAILED {f.check} [{f.severity.value}]: {f.message}\n")
        for f in verdict.warnings:
            out.write(f"  warning {f.check}: {f.message}\n")
    return EXIT_BY_DECISION[verdict.decision]


def _fail_closed(reason: str, as_json: bool, out: TextIO) -> int:
    """Emit an operational failure as a refusal and return the blocking exit code."""
    if as_json:
        payload = {
            "decision": Decision.FAIL.value,
            "failed_closed": True,
            "message": reason,
            "exit_code": EXIT_ERROR,
        }
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        out.write(f"FAIL (failed closed) - {reason}\n")
    return EXIT_ERROR


def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """A JSON object, refused where it names a key twice: the parser keeps only the last."""
    found = dict(pairs)
    if len(found) != len(pairs):
        keys = [key for key, _ in pairs]
        twice = next(key for key in keys if keys.count(key) > 1)
        raise ValueError(f"an object names the key {twice!r} twice")
    return found


def _reject_ambiguous(data: List[Any]) -> None:
    """Refuse evidence that failed and would not count, or that says it both ways."""
    for position, item in enumerate(data):
        if not isinstance(item, dict):
            continue  # compute_verdict refuses it
        outcomes = {
            Finding.coerce({k: v for k, v in item.items() if k != other}, strict=True).passed
            for key, other in (("status", "passed"), ("passed", "status"))
            if key in item
        }
        if len(outcomes) == 2:
            raise ValueError(f"finding {position} says both that it passed and that it failed")
        if outcomes == {False} and "severity" not in item:
            raise ValueError(
                f"finding {position} failed and names no severity, so it would not count"
            )


def verdict_command(
    findings_path: str,
    *,
    as_json: bool = False,
    lenient: bool = False,
    stdout: Optional[TextIO] = None,
    stdin: Optional[TextIO] = None,
) -> int:
    """Adjudicate a findings JSON file (or ``-`` for stdin). Exit: PASS 0, RETRY 1, FAIL 2.

    Accepts a JSON array of findings, or an object with a ``findings`` array. Strict by
    default: a finding that omits ``status``/``passed`` is rejected rather than read as a
    silent pass (``--lenient`` opts out). An empty findings set fails closed - an evidence
    set that proves nothing certifies nothing (same rule as ``GateAdjudicator``).
    """
    out = stdout if stdout is not None else sys.stdout
    try:
        if findings_path == "-":
            text = (stdin if stdin is not None else sys.stdin).read()
        else:
            with open(findings_path, encoding="utf-8") as fh:
                text = fh.read()
    except (OSError, UnicodeError) as exc:
        return _fail_closed(f"cannot read findings: {exc}", as_json, out)
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        return _fail_closed(f"findings are not valid JSON: {exc}", as_json, out)
    except RecursionError:
        # the parser's error for nesting past what it can read is not a ValueError; left
        # uncaught it ended the command with a traceback and exit 1, which is RETRY here
        return _fail_closed("findings are nested too deeply to parse", as_json, out)
    if isinstance(data, dict):
        data = data.get("findings")
    if not isinstance(data, list):
        return _fail_closed(
            "findings must be a JSON array (or an object with a 'findings' array)", as_json, out
        )
    if not data:
        return _fail_closed("no findings - an empty evidence set certifies nothing", as_json, out)
    try:
        if not lenient:
            _reject_ambiguous(data)
        verdict = compute_verdict(data, strict=not lenient)
    except (TypeError, ValueError) as exc:
        return _fail_closed(f"evidence rejected: {exc}", as_json, out)
    return _emit_verdict(verdict, as_json, out)


#: ``audit check --checkpoint``: a count in the digits 0 to 9, a colon, and an entry's hash as
#: recusal writes it, 64 lowercase hex digits.
_COUNT_HASH = re.compile(r"([0-9]+):([0-9a-f]{64})")


def _parse_expect_head(text: str, *, strict: bool = False) -> Tuple[int, str]:
    """Parse an external head anchor formatted ``COUNT:HASH``.

    Space around it is dropped: a head saved to a file on Windows ends in a carriage return
    that a shell's ``$(cat head.txt)`` keeps.

    ``strict`` is ``audit check --checkpoint``'s form: the count in the digits 0 to 9 alone
    and the hash 64 lowercase hex digits, else ``ValueError``, so that a mistyped checkpoint
    is a usage error, never read as a log in conflict with it, nor as another count (0.23
    sign-off, 4.7; sign-off review 2, B3). ``audit verify --expect-head`` keeps the form it
    shipped with in 0.22.0.
    """
    if strict:
        found = _COUNT_HASH.fullmatch(text.strip())
        if found is None:
            raise ValueError("its count is not the digits 0 to 9, or its hash not 64 lowercase hex")
        return int(found.group(1)), found.group(2)
    count_text, sep, head = text.strip().partition(":")
    if not sep or not count_text.isdigit() or not head:
        raise ValueError(f"--expect-head must be COUNT:HASH, got {text!r}")
    return int(count_text), head


def audit_verify_command(
    log_path: str,
    *,
    expect_head: Optional[str] = None,
    as_json: bool = False,
    print_head: bool = False,
    stdout: Optional[TextIO] = None,
) -> int:
    """Verify a hash-chained audit log. Exit: 0 intact, 1 broken, 2 operational error.

    A missing log fails closed (a missing log is not an intact log), and a nonblank
    line that does not parse as JSON counts as a break: ``recusal.audit.load`` skips
    such a line so a half-written tail cannot brick a *reader*, but a *verifier* that
    ignored it could bless a log whose most recent entries are unreadable.
    """
    out = stdout if stdout is not None else sys.stdout
    expected: Optional[Tuple[int, str]] = None
    if expect_head is not None:
        try:
            expected = _parse_expect_head(expect_head)
        except ValueError as exc:
            return _fail_closed(str(exc), as_json, out)
    if not os.path.exists(log_path):
        return _fail_closed(
            f"audit log not found: {log_path} - a missing log is not an intact log",
            as_json,
            out,
        )
    try:
        # the count and the head reported are those of the entries this verdict is on
        intact, problems, count, head = _verify_read(log_path, expected)
    except (OSError, UnicodeDecodeError) as exc:
        # operational inability to read is exit 2, not a "broken chain" exit 1
        return _fail_closed(f"cannot read audit log: {exc}", as_json, out)

    # ONE strict verifier for the library and the CLI (recusal.audit.verify_file):
    # malformed nonblank lines, non-object records, and shape violations are failures.
    if as_json:
        payload = {
            "intact": intact,
            "entries": count,
            "head": head,
            "problems": problems,
            "exit_code": 0 if intact else 1,
        }
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    elif intact and print_head:
        out.write(f"{count}:{head}\n")
    elif intact:
        out.write(f"intact - {count} entries, head {head}\n")
    else:
        out.write(f"BROKEN - {count} entries\n")
        for problem in problems:
            out.write(f"  {problem}\n")
    return 0 if intact else 1


def audit_check_command(
    log_path: str,
    *,
    checkpoint: Optional[str] = None,
    checkpoint_file: Optional[str] = None,
    keys: Sequence[str] = (),
    witnesses: Sequence[str] = (),
    call: Optional[str] = None,
    as_json: bool = False,
    html: Optional[str] = None,
    max_age: Optional[str] = None,
    origin: Optional[str] = None,
    now: Optional[float] = None,
    stdout: Optional[TextIO] = None,
) -> int:
    """Check an audit log against a checkpoint the customer supplies (it counts as their
    witness's only when checked with ``witnesses`` and that witness's key):
    ``checkpoint`` as ``COUNT:HASH``, or ``checkpoint_file``, a C2SP checkpoint whose
    signatures are checked against ``keys`` (verifier key strings, ``--key``) and
    ``witnesses``, the witnesses the customer requires (``--witness``), each of whose
    cosignatures must verify (0.23 ruling D-W1). Exit: 0
    verified (later entries, if any, named as unwitnessed), 1 short, conflict or broken, or a
    signature by a key given failed, 2 no checkpoint it can read (or one it refuses, one of
    another origin than ``origin`` among them), a signed checkpoint whose log signature was not
    checked against a key given, one a witness required did not cosign (``witness_missing``),
    a witness key named after the log, one past ``max_age`` (a limit the caller sets, digits and a
    unit: freshness not established), keys it cannot use, or an ``html`` file it cannot write,
    3 verified but a call is provisional or not established. ``now`` (POSIX seconds) is the
    time the age is read against; without it, this computer's clock.

    Two results, never one green "verified": how far the history is verified, and, with
    ``call``, what that verified prefix establishes for the entry with that hash; beside
    them, what is known of who made the checkpoint (taken as given, not checked,
    authenticated, or its signature failed), each signature line named.
    This renders :func:`recusal.checkpoint.check_log`, which reads the log once, strictly,
    as ``audit verify`` reads it, and decides everything, the exit code included.

    ``html`` also writes the same result as one offline page (``recusal._audit_html``), to a
    new file only. Without ``call`` the result then lists every entry the checkpoint covers,
    in the page and in what is printed alike (one result, rendered twice), up to
    :data:`HTML_CALLS` of them; past that it writes nothing and exits 2, as it does when the
    file cannot be written."""
    from ._signing import SigningUnavailable, read_keys
    from .checkpoint import (
        Anchor,
        ExtensionLines,
        NoSignature,
        NotAWitness,
        OtherOrigin,
        check_log,
    )
    from .tlog import _origin

    out = stdout if stdout is not None else sys.stdout
    try:
        read_keys(keys)
    except ValueError as exc:
        return _fail_closed(f"--key is not a verifier key you can use: {exc}", as_json, out)
    try:
        read_keys(witnesses)
        read_keys([*keys, *witnesses])
    except ValueError as exc:
        why = f"--witness is not a verifier key you can use: {exc}"
        return _fail_closed(why, as_json, out)
    limit = None
    if max_age is not None:
        try:
            limit = _parse_duration(max_age)
        except ValueError:
            why = (
                "--max-age is a whole number above 0 and a unit, s, m, h or d (written as 90m, say), "
                f"got {max_age!r}"
            )
            return _fail_closed(why, as_json, out)
    if origin is not None:
        try:
            _origin(origin, "--origin")
        except ValueError as exc:
            return _fail_closed(f"--origin is not a log's origin: {exc}", as_json, out)
    if checkpoint is not None and checkpoint_file is None:
        if keys:
            why = "--key checks a signed C2SP checkpoint (--checkpoint-file); COUNT:HASH has none"
            return _fail_closed(why, as_json, out)
        if witnesses:
            why = (
                "--witness requires a cosignature on a C2SP checkpoint (--checkpoint-file); "
                "COUNT:HASH has none"
            )
            return _fail_closed(why, as_json, out)
        if limit is not None:
            why = "--max-age judges a C2SP checkpoint's signed time; COUNT:HASH has none"
            return _fail_closed(why, as_json, out)
        if origin is not None:
            why = (
                "--origin pins a C2SP checkpoint's origin (--checkpoint-file); COUNT:HASH has none"
            )
            return _fail_closed(why, as_json, out)
        try:
            anchor = Anchor.count_hash(*_parse_expect_head(checkpoint, strict=True))
        except ValueError as exc:
            why = (
                "--checkpoint must be COUNT:HASH (the count in the digits 0 to 9, a colon, and "
                "the last entry's hash as 64 lowercase hex digits; for a count of 0, the genesis "
                f"hash, 64 zeros), got {checkpoint!r}: {exc}"
            )
            return _fail_closed(why, as_json, out)
    elif checkpoint_file is not None and checkpoint is None:
        flag = "--key" if keys else "--witness"
        try:
            with open(checkpoint_file, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            why = f"cannot read --checkpoint-file {_file_name(checkpoint_file)}: {_why(exc)}"
            return _fail_closed(why, as_json, out)
        try:
            anchor = Anchor.c2sp(raw.decode("utf-8"), keys, origin=origin, witnesses=witnesses)
        except SigningUnavailable as exc:
            return _fail_closed(f"{flag} cannot be checked here: {exc}", as_json, out)
        except NoSignature as exc:
            return _fail_closed(f"{flag} checks nothing: --checkpoint-file {exc}", as_json, out)
        except NotAWitness as exc:
            return _fail_closed(f"--witness is refused: {exc}", as_json, out)
        except (ExtensionLines, OtherOrigin) as exc:
            return _fail_closed(f"--checkpoint-file is refused: {exc}", as_json, out)
        except ValueError as exc:  # a UnicodeDecodeError too
            return _fail_closed(f"--checkpoint-file is not a C2SP checkpoint: {exc}", as_json, out)
    else:
        why = "give one checkpoint: --checkpoint COUNT:HASH or --checkpoint-file FILE"
        return _fail_closed(why, as_json, out)
    if html is None:
        check = check_log(log_path, anchor, calls=call, max_age=limit, now=now)
    else:
        from ._audit_html import render

        try:
            page = open(html, "x", encoding="utf-8", newline="\n")
        except OSError as exc:
            name, reason = _file_name(html), _why(exc)
            why = f"cannot write --html {name}, a new file: {reason}; nothing written"
            return _fail_closed(why, as_json, out)
        written = False
        try:
            with page:
                check = check_log(
                    log_path, anchor, calls=call, covered=call is None, max_age=limit, now=now
                )
                listed = len(check.calls) <= HTML_CALLS
                if listed:
                    page.write(render(check))
            written = listed
        except OSError as exc:
            why = f"cannot write --html {_file_name(html)}: {_why(exc)}; nothing written"
            return _fail_closed(why, as_json, out)
        finally:
            if not written:
                os.unlink(html)
        if not written:
            why = (
                f"--html lists every entry the checkpoint covers, up to {HTML_CALLS}; this "
                f"checkpoint covers {len(check.calls)}. Give --call HASH to write one call's "
                "page; nothing written"
            )
            return _fail_closed(why, as_json, out)
    if as_json:
        out.write(json.dumps(check.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        out.write("".join(line + "\n" for line in check.lines()))
    return check.exit_code


_DURATION = re.compile(r"([0-9]+)([smhd])")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _parse_duration(text: str) -> int:
    """``--max-age``'s duration in seconds: ASCII digits, above 0, and one unit (``s``, ``m``,
    ``h`` or ``d``), else ``ValueError``. No unit is assumed, and no digit but 0 to 9 is read
    (a mistyped limit must not pass as another: 0.23 sign-off, 4.7)."""
    found = _DURATION.fullmatch(text)
    if found is None or int(found.group(1)) == 0:
        raise ValueError(f"not a duration: {text!r}")
    return int(found.group(1)) * _UNIT_SECONDS[found.group(2)]


def _file_name(path: str) -> str:
    """A file ``audit check`` names in its words: its file name alone, quoted, never the
    folders it is in (D-V1: what is printed may be sent to an auditor)."""
    return repr(os.path.basename(os.path.normpath(path)))


def _why(exc: OSError) -> str:
    """An operating system error's reason without the path it carries."""
    return exc.strerror or type(exc).__name__


#: The most calls ``audit check --html`` lists: the page holds each call the checkpoint covers,
#: about 2.2 KB apiece (5,000 gate decisions made a page of 11.1 MB, measured 2026-12-13).
HTML_CALLS = 5000


def _incomplete_tail(log_path: str) -> Tuple[int, bytes, str]:
    """Return ``(offset, fragment, refusal)``; an empty refusal means it can be repaired.

    Repaired only where the parser says the record is cut short. One it cannot finish
    reading (nested too deep, a number too long) may be complete, and so may a line the
    strict verifier ends at a carriage return, or a record that stray bytes come before
    (other than a record cut short past its own opening).
    """
    offset, fragment = _tail_fragment(log_path)
    too_large = "audit log ends in a record too large to read; nothing changed"
    try:
        if not _parse_fragment(fragment):
            return offset, fragment, "audit log has no incomplete final record to repair"
        return offset, fragment, "audit log ends in a complete JSON record; nothing changed"
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass
    except (ValueError, RecursionError):
        return offset, fragment, too_large
    cut = fragment.rfind(b"\r") + 1
    try:
        if any(isinstance(entry, dict) for entry in _parse_fragment(fragment[:cut])):
            # whole records that a lone carriage return ends: what follows is the last line
            offset, fragment = offset + cut, fragment[cut:]
    except (ValueError, RecursionError):
        pass
    for piece in fragment.split(b"\r"):
        text = piece.decode("utf-8-sig", errors="replace").strip()
        # the writer's opening: its first place is the record's own, never one nested in it
        opening = re.search(r'\{"seq": \d+, "timestamp"', text)
        for start in {0, opening.start() if opening else 0}:
            try:
                record, _ = json.JSONDecoder().raw_decode(text, start)
            except json.JSONDecodeError:
                continue
            except (ValueError, RecursionError):
                return offset, fragment, too_large
            if isinstance(record, dict):
                return (
                    offset,
                    fragment,
                    "audit log's last line holds a complete record and other bytes; nothing "
                    "changed. Correct its line endings, encoding or stray bytes, and do not "
                    "truncate it",
                )
    return offset, fragment, ""


def _write_damaged_backup(log_fh: BinaryIO, backup: str, size: int) -> None:
    """Copy the ``size`` bytes of the open log to a new, durable file, or leave no file.

    Created exclusively and readable by its owner alone, then given the log's own group and
    mode; where the group cannot be given, it stays with its owner. On Windows a new file
    takes its folder's access list. The size is read again last, just before the caller
    truncates, so what a writer outside the lock appended meanwhile is kept.
    """
    fd = _create_new(backup)
    try:
        with os.fdopen(fd, "wb") as backup_fh:
            log_fh.seek(0)
            shutil.copyfileobj(log_fh, backup_fh, 1024 * 1024)
            if log_fh.tell() != size:
                raise OSError("the audit log changed while it was being copied")
            backup_fh.flush()
            info = os.fstat(log_fh.fileno())
            mode = stat.S_IMODE(info.st_mode)
            if sys.platform != "win32" and os.fstat(backup_fh.fileno()).st_gid != info.st_gid:
                try:
                    os.chown(backup, -1, info.st_gid)
                except OSError:
                    mode &= 0o700
            os.chmod(backup, mode)
            os.fsync(backup_fh.fileno())
        _sync_directory(os.path.dirname(os.path.abspath(backup)))
        if os.fstat(log_fh.fileno()).st_size != size:
            raise OSError("the audit log changed while it was being copied")
    except BaseException:
        try:
            os.unlink(backup)
        except OSError:
            pass
        raise


def _verify_repaired(log_path: str) -> Tuple[bool, List[str]]:
    """The strict verifier, with a log it cannot finish reading reported as not verified."""
    try:
        return _verify_audit_file(log_path)
    except MemoryError:
        return False, ["not enough memory to verify the audit log"]
    except (ValueError, RecursionError) as exc:
        return False, [f"the audit log cannot be read ({type(exc).__name__})"]


def audit_repair_command(
    log_path: str,
    *,
    as_json: bool = False,
    stdout: Optional[TextIO] = None,
) -> int:
    """Back up and remove only an incomplete final JSONL record, then verify.

    Exit: 0 repaired and intact, 1 refused or still broken, 2 operational error, which a
    repaired log that could not be synced to disk is too.
    """
    out = stdout if stdout is not None else sys.stdout
    base: Dict[str, Any] = {
        "repaired": False,
        "offset": None,
        "tail_length": None,
        "backup": None,
        "verification": None,
        "problems": [],
    }

    def emit(message: str, code: int, problems: Optional[List[str]] = None) -> int:
        base["problems"] = [message] if problems is None else problems
        base["exit_code"] = code
        if as_json:
            out.write(json.dumps(base, indent=2, sort_keys=True) + "\n")
        else:
            out.write(message + "\n")
        return code

    if not os.path.exists(log_path):
        return emit(f"audit log not found: {log_path}", 2)
    if os.path.islink(log_path):
        # a writer's append lock is named for the path it was given
        return emit(
            "audit log is a symbolic link; stop every writer, then repair the file it points to", 1
        )
    try:
        offset, fragment, refusal = _incomplete_tail(log_path)
    except (OSError, MemoryError) as exc:
        return emit(f"cannot read audit log: {str(exc) or 'out of memory'}", 2)
    if refusal:
        return emit(refusal, 1)

    base["offset"] = offset
    base["tail_length"] = len(fragment)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    backup = f"{log_path}.{stamp}.damaged"
    truncate_error: Optional[OSError] = None
    step = "lock the audit log"
    try:
        with _interprocess_lock(log_path + ".lock"):
            step = "open the audit log for repair"
            with open(log_path, "r+b") as log_fh:
                # the first look was outside the lock: a writer may have appended since
                if _incomplete_tail(log_path) != (offset, fragment, ""):
                    return emit("audit log changed during repair; original left untouched", 2)
                step = f"create damaged backup {backup}"
                _write_damaged_backup(log_fh, backup, offset + len(fragment))
                base["backup"] = backup
                try:
                    log_fh.truncate(offset)
                    log_fh.flush()
                    os.fsync(log_fh.fileno())
                except OSError as exc:
                    truncate_error = exc
            if truncate_error is not None and os.path.getsize(log_path) != offset:
                return emit(
                    f"backup: {backup}; truncation failed: {truncate_error}",
                    2,
                    [f"could not truncate audit log: {truncate_error}"],
                )
            base["repaired"] = True
            intact, problems = _verify_repaired(log_path)
    except (OSError, MemoryError) as exc:
        reason = str(exc) or "out of memory"
        if base["backup"] is None:
            return emit(f"could not {step}: {reason}; original left untouched", 2)
        return emit(f"backup: {backup}; repair did not finish: {reason}", 2)

    base["verification"] = "passed" if intact else "failed"
    unsynced = 0 if truncate_error is None else 2
    note = (
        ""
        if truncate_error is None
        else f" (truncation reported an error: {truncate_error}); the repair may not be on disk yet, so "
        "check the disk before any writer resumes"
    )
    removed = f"removed incomplete tail at offset {offset}; backup: {backup}; strict verification"
    if truncate_error is not None:
        problems = [*problems, f"truncation reported an error: {truncate_error}"]
    if intact:
        return emit(f"{removed} passed{note}", unsynced, problems)
    return emit(
        f"{removed} failed; leave the truncated file in place and investigate the "
        "reported problems: " + "; ".join(problems),
        unsynced or 1,
        problems,
    )


def key_generate_command(
    name: str,
    out_path: str,
    *,
    algorithm: str = "ML-DSA-44",
    as_json: bool = False,
    stdout: Optional[TextIO] = None,
) -> int:
    """``recusal key generate``: make a new private key named ``name`` in a new file at
    ``out_path`` (:func:`recusal._signing.generate_key`) and print its verifier key, the
    public half, for whoever checks its signatures. Exit 0 made; 2 refused, with nothing
    written: no ``witness`` extra, a file already at ``out_path`` (never written over), a
    folder that cannot take it, or a name no log or witness may have. The private key is
    never printed."""
    out = sys.stdout if stdout is None else stdout
    from ._signing import SigningUnavailable, generate_key, parse_key

    try:
        vkey = generate_key(name, out_path, algorithm=algorithm)
    except SigningUnavailable as exc:
        return _fail_closed(f"no key was made: {exc}", as_json, out)
    except FileExistsError:
        why = f"no key was made: {out_path} exists, and a key file is never written over"
        return _fail_closed(why, as_json, out)
    except OSError as exc:
        return _fail_closed(f"no key was made: cannot create {out_path}: {_why(exc)}", as_json, out)
    except ValueError as exc:
        return _fail_closed(f"no key was made: {exc}", as_json, out)
    key_id = parse_key(vkey).key_id.hex()
    if os.name == "nt":
        access = (
            "made with mode 0600, which Windows does not enforce: the file takes its folder's "
            "access list, which recusal neither sets nor checks, so keep it in a folder only "
            "its owner can open"
        )
    else:
        access = "owner-only (mode 0600)"
    if as_json:
        payload = {
            "name": name,
            "algorithm": algorithm,
            "key_id": key_id,
            "key_file": out_path,
            "key_file_access": access,
            "verifier_key": vkey,
            "exit_code": 0,
        }
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 0
    out.write(
        f"made a new {algorithm} key named {name}, key ID {key_id}\n"
        f"private key: in {out_path}, a new file, {access}; it signs, so give it to no one\n"
        "verifier key (public: give it to whoever checks this key's signatures, with "
        "audit check --key, or --witness for a witness's key):\n"
        f"{vkey}\n"
    )
    return 0


def _launcher_platform_findings(gate_hooks: List[dict]) -> List[Finding]:
    """Validate the registered launchers' SHELL strategy for the host, not just their text.

    The failure mode this catches (live-verified): Claude Code runs shell-form hooks
    under Git Bash on Windows and FALLS BACK TO POWERSHELL when Git Bash is absent -
    where the POSIX launcher is a parse error with exit 1, a NON-blocking code, so the
    gate silently disables. Searching the command for "exit 2" cannot see that.
    """
    findings: List[Finding] = []
    posix = [h for h in gate_hooks if "for p in" in str(h.get("command", ""))]
    powershell = [h for h in gate_hooks if "foreach ($p in" in str(h.get("command", ""))]
    ps_without_shell = [h for h in powershell if h.get("shell") != "powershell"]
    if ps_without_shell:
        findings.append(
            Finding.fail(
                "launcher_shell_strategy",
                severity="CRITICAL",
                message='a PowerShell launcher is registered without "shell": "powershell"; '
                "under Git Bash it is a parse error with a NON-blocking exit code, i.e. the "
                "gate fails OPEN there",
            )
        )
    if _WINDOWS and posix and not powershell:
        if shutil.which("bash"):
            findings.append(
                Finding.fail(
                    "launcher_shell_strategy",
                    severity="WARNING",
                    message="only a POSIX launcher is registered; it works under the "
                    "currently installed Git Bash, but if Git Bash is removed Claude Code "
                    "falls back to PowerShell where this launcher fails OPEN - re-run "
                    "`recusal init` (or use --launcher both) for a PowerShell launcher",
                )
            )
        else:
            findings.append(
                Finding.fail(
                    "launcher_shell_strategy",
                    severity="CRITICAL",
                    message="only a POSIX launcher is registered and no bash is on PATH: "
                    "Claude Code will run it under PowerShell, where it is a parse error "
                    "with a NON-blocking exit code - the gate FAILS OPEN on this host. "
                    "Run `recusal init --repair-launcher` to register the PowerShell launcher",
                )
            )
    if not _WINDOWS and powershell and not posix:
        findings.append(
            Finding.fail(
                "launcher_shell_strategy",
                severity="CRITICAL",
                message="only a PowerShell launcher is registered on a non-Windows host; "
                "run `recusal init --repair-launcher` to register the POSIX launcher",
            )
        )
    if any(str(h.get("command", "")) in LEGACY_LAUNCHERS for h in gate_hooks):
        findings.append(
            Finding.fail(
                "launcher_shell_strategy",
                severity="WARNING",
                message="a launcher registered before 0.10.1 is in use: it runs the first "
                "python>=3.9 on PATH even when recusal is not installed there, so a recusal "
                "installed in a virtual environment can leave the gate refusing every call - "
                "run `recusal init --repair-launcher` to register the launcher that skips "
                "interpreters without recusal",
            )
        )
    if any(str(h.get("command", "")) in UNGUARDED_LAUNCHERS for h in gate_hooks):
        findings.append(
            Finding.fail(
                "launcher_shell_strategy",
                severity="WARNING",
                message="a launcher registered by 0.10.1 through 0.12.0 is in use: if "
                "CLAUDE_PROJECT_DIR is empty it looks for the gate at the filesystem root "
                "instead of in this project, and refuses every call without naming the "
                "cause when none is there - run `recusal init --repair-launcher` to register "
                "the launcher that refuses an empty CLAUDE_PROJECT_DIR by name",
            )
        )
    if any(_PROBE_OPEN in str(h.get("command", "")) for h in gate_hooks):
        findings.append(
            Finding.fail(
                "launcher_import_path",
                severity="ERROR",
                message="a launcher registered before 0.19.2 is in use: it can run a Python file "
                "written to the project directory before the gate is asked - run `recusal init "
                "--repair-launcher` to replace it (a customized launcher is yours to edit)",
            )
        )
    if any(start in str(h.get("command", "")) for h in gate_hooks for start in _SHEBANG_STARTS):
        findings.append(
            Finding.fail(
                "launcher_interpreter",
                severity="WARNING",
                message="a launcher registered before 0.19.3 is in use: on Windows the gate may run on "
                "another Python than the one that has this recusal - run `recusal init "
                "--repair-launcher` to replace it (in a customized launcher, add `-u` before the "
                "gate's path)",
            )
        )
    if not findings and (posix or powershell):
        findings.append(
            Finding.ok(
                "launcher_shell_strategy",
                severity="WARNING",
                message="registered launcher(s) match this host's shell strategy",
            )
        )
    return findings


def _launcher_names(gate_hooks: List[dict]) -> List[Optional[Tuple[str, ...]]]:
    """The names each registered launcher asks for a Python, in its order; None for one that is
    not registered for a gate with the start. Elsewhere than on Windows a PowerShell launcher
    beside the POSIX one is passed over."""
    known = {
        NO_SITE_LAUNCHER_POSIX: ("python3", "python", "py"),
        NO_SITE_LAUNCHER_POWERSHELL: ("py", "python", "python3"),
    }
    commands = [str(hook.get("command", "")) for hook in gate_hooks]
    if not _WINDOWS and NO_SITE_LAUNCHER_POSIX in commands:
        commands = [command for command in commands if command != NO_SITE_LAUNCHER_POWERSHELL]
    return [known.get(command) for command in commands]


def _local_settings_disable_hooks(claude_dir: str) -> bool:
    """Whether ``settings.local.json``, which outranks ``settings.json``, may turn hooks off."""
    try:
        with open(os.path.join(claude_dir, "settings.local.json"), encoding="utf-8") as fh:
            local = json.load(fh)
    except FileNotFoundError:
        return False
    except (OSError, ValueError, RecursionError):
        return True
    return isinstance(local, dict) and local.get("disableAllHooks") is True


def doctor_findings(project_dir: str) -> List[Finding]:
    """Inspect a scaffolded gate installation and return the evidence, as Findings.

    The doctor is adjudicated by the same kernel it checks: findings fold through
    ``compute_verdict``, so a missing gate is a CRITICAL failure, not a log line.
    """
    findings: List[Finding] = []
    claude_dir = os.path.join(project_dir, ".claude")
    gate_path = os.path.join(claude_dir, "hooks", GATE_FILENAME)
    settings_path = os.path.join(claude_dir, "settings.json")

    gate_source_text = ""
    without_site: List[bool] = []  # how each registered command starts Python, once read
    own = False  # whether one that reads the site module is the person's
    launchers: List[Optional[Tuple[str, ...]]] = []  # the names each asks for a Python
    if not os.path.exists(gate_path):
        findings.append(
            Finding.fail(
                "gate_script",
                severity="CRITICAL",
                message=f"no gate at {gate_path} - run `python -m recusal init`",
                path=gate_path,
            )
        )
    else:
        try:
            gate_source_text = read_code(gate_path)
            compile(gate_source_text, gate_path, "exec")
            policy_text = without_start(gate_source_text)  # its start decides nothing
            calls = any(isinstance(n, ast.Call) for n in ast.walk(ast.parse(policy_text)))
        except (OSError, SyntaxError, ValueError) as exc:
            findings.append(
                Finding.fail(
                    "gate_script",
                    severity="ERROR",
                    message=f"gate exists but does not compile (the launcher will refuse "
                    f"every call until it is fixed): {exc}",
                    path=gate_path,
                )
            )
        else:
            # read, never run: a project being checked is not trusted to execute
            if not calls:
                findings.append(
                    Finding.fail(
                        "gate_decides",
                        severity="CRITICAL",
                        message="the gate has no code that could refuse a call, so every call "
                        "goes ahead - remove it and run `python -m recusal init`",
                        path=gate_path,
                    )
                )
            findings.append(
                Finding.ok(
                    "gate_script",
                    severity="CRITICAL",
                    message="gate present and compiles",
                    path=gate_path,
                )
            )
        if gate_source_text and "recusal" not in without_start(gate_source_text):
            findings.append(
                Finding.fail(
                    "gate_imports_recusal",
                    severity="WARNING",
                    message="gate script never references recusal; is it still a recusal gate?",
                )
            )

    if not os.path.exists(settings_path):
        findings.append(
            Finding.fail(
                "hook_registered",
                severity="CRITICAL",
                message=f"{settings_path} does not exist - the gate is not wired into "
                "Claude Code (run `python -m recusal init`)",
            )
        )
    else:
        try:
            with open(settings_path, encoding="utf-8") as fh:
                settings = json.load(fh)
        except (ValueError, RecursionError):
            findings.append(
                Finding.fail(
                    "hook_registered",
                    severity="CRITICAL",
                    message=f"{settings_path} does not parse, so no hook in it is registered",
                )
            )
        else:
            settings_dict = settings if isinstance(settings, dict) else {}
            gate_pairs = _recusal_hook_groups(settings_dict)
            gate_hooks = [hook for _, hook in gate_pairs]
            commands = [str(h["command"]) for h in gate_hooks]
            if not commands:
                findings.append(
                    Finding.fail(
                        "hook_registered",
                        severity="CRITICAL",
                        message="no PreToolUse hook in settings.json references the recusal gate",
                    )
                )
            else:
                findings.append(
                    Finding.ok(
                        "hook_registered",
                        severity="CRITICAL",
                        message=f"{len(commands)} PreToolUse hook(s) reference the gate",
                    )
                )
                if any("exit 2" not in command for command in commands):
                    findings.append(
                        Finding.fail(
                            "launcher_fails_closed",
                            severity="WARNING",
                            message="a registered launcher never exits 2 (the blocking code); "
                            "on a broken interpreter it may fail OPEN",
                        )
                    )
                else:
                    findings.append(
                        Finding.ok(
                            "launcher_fails_closed",
                            severity="WARNING",
                            message="launcher coerces every failure to the blocking exit code",
                        )
                    )
                findings.extend(_launcher_platform_findings(gate_hooks))
                findings.extend(_registration_findings(settings_dict, gate_pairs))
                without_site = [_starts_without_site(hook) for hook in gate_hooks]
                launchers = _launcher_names(gate_hooks)
                own = any(
                    not _starts_without_site(hook) and hook.get("command") not in _canonical()
                    for hook in gate_hooks
                )
    if _local_settings_disable_hooks(claude_dir):
        findings.append(
            Finding.fail(
                "hooks_enabled_locally",
                severity="CRITICAL",
                message='settings.local.json sets "disableAllHooks": true, or cannot be read, so '
                "nothing shows that the gate runs",
            )
        )

    if gate_source_text:
        findings.extend(
            start_findings(gate_source_text, CLAUDE, without_site, own=own, path=gate_path)
        )
        if has_start(gate_source_text):
            findings.append(_python_finding())
        from ._gate_recusal import for_launchers, with_recusal
        from .settings import doctor_settings_findings

        # the gate's project root is the project it is installed in
        reading = for_launchers(gate_source_text, launchers)
        read = doctor_settings_findings(
            gate_source_text, os.path.abspath(project_dir), in_force=reading.state == "sure"
        )
        findings.extend(with_recusal(reading, read, from_path=True))

    findings.append(
        Finding.ok(
            "recusal_version",
            severity="INFO",
            message=f"recusal {__version__} importable",
        )
    )
    return findings


def doctor_command(
    project_dir: str = ".",
    *,
    as_json: bool = False,
    stdout: Optional[TextIO] = None,
    host: str = "claude-code",
    scope: str = "project",
) -> int:
    """Health-check a scaffolded gate. Exit: 0 healthy, 1 degraded, 2 not installed."""
    out = stdout if stdout is not None else sys.stdout
    if host == "codex":
        from .codex import doctor_findings as codex_findings

        findings = codex_findings(project_dir, scope=scope)
    else:
        findings = doctor_findings(project_dir)
    verdict = compute_verdict(findings)
    if as_json:
        payload = _verdict_payload(verdict)
        payload["checks"] = [_finding_brief(f) for f in findings]
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for f in findings:
            # a warning is not a failure: the verdict still passes, so the mark says so
            mark = (
                "ok  "
                if f.passed
                else {"WARNING": "WARN", "INFO": "info"}.get(
                    str(getattr(f.severity, "value", f.severity)), "FAIL"
                )
            )
            out.write(f"  [{mark}] {f.check}: {f.message}\n")
        out.write(f"{verdict.decision.value} - {verdict.message}\n")
    return EXIT_BY_DECISION[verdict.decision]


# --- MCP tool and server-instruction integrity: pin the discovery surface, refuse drift ---


class Observation(NamedTuple):
    """What a collection pass gathered, named so the parts don't ride on tuple order.

    - ``catalog``: ``{server: [tool declarations]}`` actually observed;
    - ``notes``: human-readable prose about the collection (printed, never adjudicated);
    - ``unfetchable``: servers declared in the config but unreachable by this fetcher (a
      URL/HTTP transport), handed to ``diff_manifest`` which adjudicates a *pinned*
      unfetchable server into a CRITICAL;
    - ``sources``: each observed server's UNEXPANDED launch template
      (``recusal.mcp.normalize_source`` shape; ``transport: "external"`` for dumps),
      what a pin records and a verify compares BEFORE launching anything;
    - ``instructions``: per server, ``{"observed": bool, "text": str|None}`` - the
      discovery-result instructions when the observation carried them, or
      ``observed: false`` for a legacy dump, which never silently upgrades to the
      stronger discovery-content claim;
    - ``resolved``: per stdio server that was resolved for strict mode, the
      ``{path, sha256}`` executable identity, or ``None`` as the explicit claim that
      resolution was attempted and failed (verify path only; a pin refuses outright).
    """

    catalog: Dict[str, List[dict]]
    notes: List[str]
    unfetchable: List[str]
    sources: Dict[str, Dict[str, Any]]
    instructions: Dict[str, Dict[str, Any]]
    resolved: Dict[str, Optional[Dict[str, str]]]


def _collect_catalog(
    *,
    from_file: Optional[str] = None,
    server: Optional[str] = None,
    stdio: Optional[List[List[str]]] = None,
    claude_config: Optional[str] = None,
    timeout: float = 30.0,
    minimal_env: bool = True,
    pinned: Optional[Dict[str, Any]] = None,
    resolve_executables: bool = False,
    config_servers: Optional[Tuple[Dict[str, Any], Dict[str, Any]]] = None,
) -> Observation:
    """Assemble an :class:`Observation` from the CLI's sources.

    ``resolve_executables=True`` (the pin path) records each launched stdio server's
    resolved ``{path, sha256}`` executable identity; a resolution failure raises
    (an unpinnable identity refuses the pin). On the verify path the PIN decides:
    a server pinned strict is re-resolved, and a failure there becomes the explicit
    ``None`` observation, which the kernel adjudicates into a CRITICAL rather than
    an operational error - the drift verdict, not a crash, is the deliverable.

    Raises ``ValueError`` / ``OSError`` / :class:`McpFetchError` on anything that prevents a
    complete observation, the caller fails closed. A server named by two sources is an
    error, not a silent override.

    **Pre-launch enforcement**: when ``pinned`` (a loaded manifest) is given, every
    stdio server's launch specification is compared against its pin BEFORE the
    configured command is executed - a changed or never-pinned launch spec raises,
    refusing WITHOUT starting the replacement process. A post-execution catalog
    mismatch proves drift only after the substituted command already ran; this is the
    boundary that proves it first.

    ``Observation.unfetchable`` names servers that ARE declared in the config but this
    fetcher cannot reach (a URL/HTTP transport). That is load-bearing for ``verify``: a
    pinned server silently swapped to a URL transport would otherwise read as merely
    "absent" (a WARNING) and pass; ``diff_manifest`` turns a *pinned* unfetchable server
    into a refusal.
    """
    catalog: Dict[str, List[dict]] = {}
    notes: List[str] = []
    unfetchable: List[str] = []
    sources: Dict[str, Dict[str, Any]] = {}
    instructions: Dict[str, Dict[str, Any]] = {}
    resolved: Dict[str, Optional[Dict[str, str]]] = {}

    def _add(name: str, tools: List[dict]) -> None:
        if name in catalog:
            raise ValueError(f"server {name!r} is named by more than one source")
        catalog[name] = tools

    def _pinned_strict(name: str) -> bool:
        if pinned is None:
            return False
        entry = pinned.get("servers", {}).get(name)
        return isinstance(entry, dict) and entry.get("resolved_executable") is not None

    def _resolve_identity(name: str, argv: List[str], cwd: Optional[str] = None) -> None:
        """Record the resolved executable identity when this pass needs it."""
        if resolve_executables:
            # pin path: an identity that cannot be established refuses the pin
            resolved[name] = resolve_executable_identity(argv, cwd=cwd)
        elif _pinned_strict(name):
            # verify path: failure is the EXPLICIT None observation; the kernel turns
            # it into the CRITICAL refusal instead of an operational error
            try:
                resolved[name] = resolve_executable_identity(argv, cwd=cwd)
            except McpFetchError:
                resolved[name] = None

    def _gate_launch(name: str, source: Dict[str, Any]) -> None:
        """Refuse a launch whose specification is not the approved one - BEFORE it runs."""
        if pinned is None:
            return
        entry = pinned.get("servers", {}).get(name, {})
        findings = diff_source(name, entry if isinstance(entry, dict) else {}, source)
        failed = [f for f in findings if not f.passed]
        if failed:
            raise ValueError(failed[0].message)

    if from_file:
        with open(from_file, encoding="utf-8") as fh:
            try:
                data = json.load(fh)
            except RecursionError:
                # not a ValueError, so both commands' fail-closed handlers would miss it
                raise ValueError(f"{from_file} is nested too deeply to parse") from None
        # The MODE is chosen by --server, not by sniffing a "tools" key: with --server the
        # file is a single server's raw tools/list result; without it, a {server: tools}
        # mapping. This removes the ambiguity where a mapping with a server literally named
        # "tools" was misread as a raw result and its siblings silently dropped.
        for part in [data, *data.values()] if isinstance(data, dict) else []:
            if (
                isinstance(part, dict)
                and isinstance(part.get("tools"), list)
                and part.get("nextCursor")
            ):
                raise ValueError(
                    f"{from_file} holds one page of a longer tools/list (it has a nextCursor); "
                    "put the tools of every page in it"
                )
        if server:
            if isinstance(data, dict) and isinstance(data.get("tools"), list):
                tools = data["tools"]  # a raw tools/list result, or the rich shape
                # The rich single-server shape carries instructions too; the KEY decides
                # the claim: absent = not observed (legacy tools/list result, the weaker
                # claim), present-null = observed and the server declares none, string =
                # observed. Dropping a supplied observation would silently record the
                # weaker claim over a stronger one.
                if "instructions" in data:
                    text = data["instructions"]
                    if text is not None and not isinstance(text, str):
                        raise ValueError(f"{from_file}: 'instructions' must be a string or null")
                    instructions[server] = {"observed": True, "text": text}
                else:
                    instructions[server] = {"observed": False, "text": None}
            elif isinstance(data, list):
                tools = data  # a bare array of tool declarations
                instructions[server] = {"observed": False, "text": None}
            else:
                raise ValueError(
                    f"{from_file} with --server must be a tools/list result (an object with "
                    "a 'tools' array, optionally with 'instructions') or a bare array of "
                    "tool declarations"
                )
            _add(server, tools)
            sources[server] = {"transport": "external"}
        elif isinstance(data, dict) and data:
            # Every key is a server name (a server literally named "tools" is fine here,
            # its siblings are never dropped). A bare tools/list result reaches this branch
            # only if --server was omitted; the per-value list check gives a clear error.
            for name, value in data.items():
                if isinstance(value, list):
                    # legacy shape: tools only - instructions were NOT observed, and
                    # the pin records exactly that weaker claim
                    _add(str(name), value)
                    instructions[str(name)] = {"observed": False, "text": None}
                elif isinstance(value, dict) and isinstance(value.get("tools"), list):
                    # rich shape: {"instructions": str|null, "tools": [...]} - the
                    # observation carries the discovery-content surface too
                    text = value.get("instructions")
                    if text is not None and not isinstance(text, str):
                        raise ValueError(
                            f"{from_file}: server {name!r} 'instructions' must be a string or null"
                        )
                    _add(str(name), value["tools"])
                    # the key decides the claim, as with --server above
                    instructions[str(name)] = {"observed": "instructions" in value, "text": text}
                else:
                    raise ValueError(
                        f"{from_file}: server {name!r} must map to a tool list, or to "
                        "{'instructions': ..., 'tools': [...]} "
                        "(is this a single server's tools/list result? then pass --server NAME)"
                    )
                sources[str(name)] = {"transport": "external"}
        else:
            raise ValueError(
                f"{from_file} must be a mapping of server -> tools, or (with --server) a "
                "single server's tools/list result"
            )

    for name, command_text in stdio or []:
        argv = split_command(command_text)
        if not argv:
            raise ValueError(f"--stdio {name}: empty command")
        source: Dict[str, Any] = {
            "transport": "stdio",
            "command": argv[0],
            "args": argv[1:],
            "cwd": None,
            "env_templates": {},
        }
        _gate_launch(name, source)
        _resolve_identity(name, argv)
        observed = fetch_server_stdio(argv, timeout=timeout, minimal_env=minimal_env)
        _add(name, observed["tools"])
        sources[name] = source
        instructions[name] = {"observed": True, "text": observed["instructions"]}

    if claude_config:
        # what a caller already read and approved is what runs, not a second read of the file
        stdio_servers, remote_servers = config_servers or servers_from_claude_config(
            claude_config, notes=notes
        )
        # gate EVERY configured server - stdio AND remote - before executing ANY: an
        # unpinned or drifted server of any transport must refuse first, and one bad
        # server must not let its siblings launch before the refusal surfaces
        if pinned is not None:
            for name, spec in stdio_servers.items():
                _gate_launch(name, spec["source"])
            for name, remote_source in remote_servers.items():
                _gate_launch(name, remote_source)
        for name, spec in stdio_servers.items():
            _resolve_identity(name, [str(a) for a in spec["command"]], spec["cwd"])
            observed = fetch_server_stdio(
                spec["command"],
                env=spec["env"],
                cwd=spec["cwd"],
                timeout=timeout,
                minimal_env=minimal_env,
            )
            _add(name, observed["tools"])
            sources[name] = spec["source"]
            instructions[name] = {"observed": True, "text": observed["instructions"]}
        for name, remote_source in remote_servers.items():
            if name in catalog:
                # catalog supplied via --from under the same name: the DUMP provides the
                # declarations, the CONFIG provides the identity - pin/compare the real
                # remote identity, not a generic "external"
                sources[name] = remote_source
            else:
                unfetchable.append(name)
                sources[name] = remote_source
                notes.append(
                    f"server {name!r} in {claude_config} is remote ({remote_source['transport']});"
                    " this fetcher never contacts it - supply its catalog via --from"
                )

    if not catalog and not unfetchable:
        raise ValueError("no catalog source given (--from, --stdio, or --claude-config)")
    return Observation(catalog, notes, unfetchable, sources, instructions, resolved)


#: Templates whose ``${VAR:-default}`` default value is recorded in the manifest; a
#: secret placed in a default is stored just as surely as a literal.
_TEMPLATE_DEFAULT_RE = re.compile(r"\$\{\w+:-([^}]+)\}")

#: Argument flags that conventionally carry a credential in the NEXT argument. A
#: deny-list with a deny-list's ceiling: it surfaces the obvious for review; it is not
#: secret detection, and it never substitutes for reading the source before pinning.
_SECRET_ARG_MARKERS = frozenset(
    {"--api-key", "--apikey", "--token", "--auth-token", "--password", "--secret", "--key"}
)


def _source_review_findings(sources: Dict[str, Dict[str, Any]]) -> List[Finding]:
    """WARNING findings for source material that becomes READABLE manifest content.

    Tool declarations are stored as hashes; source templates are stored in readable
    form so drift can be explained and compared - which means a literal credential in
    an env value, a header value, a ``${VAR:-default}`` default, or a secret-bearing
    command argument is written into the manifest. Each gets a machine-readable
    WARNING (visible under ``--json``) with the fix: reference secrets as ``${VAR}``,
    which pins the reference, never the value.
    """
    findings: List[Finding] = []

    def _template(server: str, what: str, template: str, literal_check: str) -> None:
        if "${" not in template:
            findings.append(
                Finding.fail(
                    literal_check,
                    severity="WARNING",
                    message=f"server {server!r} {what} is a literal value; it is now "
                    "recorded in the manifest - use ${VAR} for secrets",
                    server=server,
                )
            )
            return
        if _TEMPLATE_DEFAULT_RE.search(template):
            findings.append(
                Finding.fail(
                    "mcp_template_default",
                    severity="WARNING",
                    message=f"server {server!r} {what} carries a ${{VAR:-default}} default; "
                    "the default value is recorded in the manifest - avoid secret-bearing "
                    "defaults",
                    server=server,
                )
            )

    for server_name, source in sorted(sources.items()):
        for key, template in sorted(source.get("env_templates", {}).items()):
            _template(server_name, f"env {key!r}", template, "mcp_env_literal")
        for key, template in sorted(source.get("header_templates", {}).items()):
            _template(server_name, f"header {key!r}", template, "mcp_header_literal")
        args = source.get("args") or []
        for i, arg in enumerate(args):
            if (
                arg.lower() in _SECRET_ARG_MARKERS
                and i + 1 < len(args)
                and ("${" not in args[i + 1])
            ):
                findings.append(
                    Finding.fail(
                        "mcp_arg_secret",
                        severity="WARNING",
                        message=f"server {server_name!r} passes a literal value after "
                        f"{arg!r}; it is recorded in the manifest - use ${{VAR}} for "
                        "secrets",
                        server=server_name,
                    )
                )
    return findings


def mcp_pin_command(
    out_path: str,
    *,
    from_file: Optional[str] = None,
    server: Optional[str] = None,
    stdio: Optional[List[List[str]]] = None,
    claude_config: Optional[str] = None,
    timeout: float = 30.0,
    minimal_env: bool = True,
    approve_server_launch: bool = False,
    update: bool = False,
    force: bool = False,
    claude_plugin: Optional[List[str]] = None,
    resolve_executable: bool = False,
    observation_scope: Optional[str] = None,
    as_json: bool = False,
    stdout: Optional[TextIO] = None,
) -> int:
    """Pin the observed catalog to a deterministic manifest. Exit 0 pinned, 1 review, 2 refused.

    The pin is the deliberate, human step, so it fails toward refusal: an incomplete
    observation refuses (exit 2), a non-clean review screen (tool declarations, server
    instructions, source configuration warnings) refuses to write until
    ``--force`` records that a human reviewed it (exit 1, RETRY semantics), and an
    existing manifest with different content refuses without ``--update`` (exit 2), a
    pin is approved truth, never silently replaced. Re-pinning identical content is a
    no-op (exit 0).

    Observing a stdio server EXECUTES the configured command - there is no way to ask a
    process for its catalog without running it - so the first pin is an explicit trust
    event: ``--approve-server-launch`` is required exactly when the selected sources
    will execute one or more stdio server commands (a remote-only configuration paired
    with external catalog observations executes nothing and needs no approval),
    recording that a human reviewed the commands about to run (exit 2 without it,
    before anything executes). The pinned manifest then records each server's launch
    specification, and ``verify`` compares it BEFORE launching, so this approval is a
    one-time event per launch spec, not a ritual.

    ``--resolve-executable`` opts the pin into STRICT launch identity: each launched
    stdio server's command is resolved (``shutil.which`` semantics) and the resolved
    file's ``{path, sha256}`` is pinned alongside the template, so verify refuses a
    swap of the file the unchanged template resolves to. It requires a launching
    source (``--stdio``/``--claude-config``): an external dump launches nothing, so
    there is no executable to resolve. A command that cannot be resolved and hashed
    refuses the pin.

    ``--scope`` stores an operator-supplied observation-scope label top-level in the
    manifest (v8): a claim about what this pin observed (a project config, a machine,
    an environment), verbatim and never verified for truth. Omitting it records the
    explicit ``null``. Re-pinning with ``--update`` onto a manifest whose scope
    differs emits the named ``mcp_observation_scope_changed`` WARNING - a review
    signal, never a refusal, because the replacement is already deliberate.
    """
    out = stdout if stdout is not None else sys.stdout
    if observation_scope is not None and not observation_scope.strip():
        return _fail_closed(
            "--scope must be a nonempty label with visible content; omit --scope to "
            "record the explicit null (no scope declared) instead",
            as_json,
            out,
        )
    launches_planned = bool(stdio)
    config_servers = None
    config_notes: List[str] = []
    if claude_config:
        # parsing is safe (no execution); approval is required only when a stdio
        # process would actually run, so a remote-only config plus --from needs none
        try:
            config_servers = servers_from_claude_config(claude_config, notes=config_notes)
        except (OSError, ValueError) as exc:
            return _fail_closed(f"could not read the configuration: {exc}", as_json, out)
        launches_planned = launches_planned or bool(config_servers[0])
    if launches_planned and not approve_server_launch:
        return _fail_closed(
            "pinning from --stdio/--claude-config EXECUTES the configured server "
            "commands; review command, args, env templates (and for remote servers the "
            "url, headers, headersHelper, and oauth configuration), then pass "
            "--approve-server-launch to record that a human approved launching them "
            "(nothing was executed)",
            as_json,
            out,
        )
    if resolve_executable and not launches_planned:
        return _fail_closed(
            "--resolve-executable pins the file identity a launched command resolves "
            "to; an external dump (--from) launches nothing, so there is no executable "
            "to resolve - use it with --stdio or --claude-config",
            as_json,
            out,
        )
    try:
        obs = _collect_catalog(
            from_file=from_file,
            server=server,
            stdio=stdio,
            claude_config=claude_config,
            timeout=timeout,
            minimal_env=minimal_env,
            resolve_executables=resolve_executable,
            config_servers=config_servers,
        )
    except (OSError, ValueError, McpFetchError) as exc:
        # notes accrued before the failure (e.g. URL-skipped servers) are lost on this
        # path; fold the most useful one into the refusal so the operator is not misled.
        return _fail_closed(f"could not observe the catalog: {exc}", as_json, out)
    catalog = obs.catalog
    if not as_json:  # notes are prose; under --json they would corrupt the payload
        for note in config_notes + obs.notes:
            out.write(f"note: {note}\n")
    if obs.unfetchable:
        # a partial pin reads as a full one: a configured remote server whose catalog
        # was not supplied must refuse the pin, not ride along as a prose note
        return _fail_closed(
            f"server(s) {sorted(obs.unfetchable)} are remote and no catalog was supplied "
            "for them; add --from with their tools/list dump(s) so the pin covers EVERY "
            "configured server, or pin them separately and deliberately",
            as_json,
            out,
        )

    observed_instructions = {
        name: rec["text"] for name, rec in obs.instructions.items() if rec["observed"]
    }
    try:
        text = manifest_to_text(
            build_manifest(
                catalog,
                sources=obs.sources,
                instructions=observed_instructions,
                # runtime naming mode is EXPLICIT operator input, never inferred from
                # a server-key prefix: --claude-plugin NAME declares that this server
                # key is a plugin runtime segment (callable identity derived per
                # Claude's documented normalization; collisions refuse the pin)
                runtime_modes={name: "claude_plugin" for name in (claude_plugin or [])},
                resolved_executables={
                    name: identity
                    for name, identity in obs.resolved.items()
                    if identity is not None
                },
                observation_scope=observation_scope,
            )
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        # RecursionError: a declaration nested beyond what canonical JSON can serialize
        # is a hostile catalog; a crash is not a verdict, so it refuses like the rest.
        return _fail_closed(f"catalog cannot be pinned: {exc}", as_json, out)

    screen = (
        list(screen_tool_declarations(catalog))
        + screen_server_instructions(observed_instructions)
        + _source_review_findings(obs.sources)
    )
    screen_verdict = compute_verdict(screen)
    if not screen_verdict.passed and not force:
        if as_json:
            payload = _verdict_payload(screen_verdict)
            payload["pinned"] = False
            payload["screen"] = [_finding_brief(f) for f in screen]
            out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        else:
            _emit_verdict(screen_verdict, as_json, out)
            out.write(
                "not pinned: review the flagged tool declarations, server instructions, "
                "and source configuration warnings; re-run with --force to record that a "
                "human reviewed and accepted them\n"
            )
        return EXIT_BY_DECISION[screen_verdict.decision]
    if not screen_verdict.passed and not as_json:
        for f in screen_verdict.failures:
            out.write(f"reviewed (--force): {f.check}: {f.message}\n")
    if not as_json:
        # WARNINGs do not block the pin, but a literal secret written into a pinned
        # template is exactly what the operator must see; --json carries them in `screen`
        for f in screen_verdict.warnings:
            out.write(f"warning: {f.check}: {f.message}\n")

    n_servers = len(catalog)
    n_tools = sum(len(t) for t in catalog.values())
    scope_change: Optional[str] = None
    if os.path.exists(out_path):
        with open(out_path, encoding="utf-8") as fh:
            existing = fh.read()
        if existing == text:
            if as_json:
                payload = {
                    "pinned": True,
                    "changed": False,
                    "path": out_path,
                    "servers": n_servers,
                    "tools": n_tools,
                    "exit_code": 0,
                }
                out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            else:
                out.write(f"already pinned, no change: {out_path}\n")
            return 0
        if not update:
            return _fail_closed(
                f"{out_path} exists with different content - a pin is approved truth; "
                "run `recusal mcp verify` to see the drift, then re-pin deliberately "
                "with --update",
                as_json,
                out,
            )
        # A deliberate replacement still surfaces operator-metadata drift: a scope
        # label that differs from the approved manifest's is the named review signal
        # (WARNING semantics; --update already carries the deliberateness, so this
        # never refuses). An older-version or unparseable prior manifest is being
        # replaced wholesale and holds no comparable scope claim.
        try:
            prior = json.loads(existing)
        except (ValueError, RecursionError):
            prior = None
        if isinstance(prior, dict) and prior.get("manifest_version") == MANIFEST_VERSION:
            try:
                scope_findings = diff_observation_scope(
                    prior.get("observation_scope"), observation_scope
                )
            except ValueError:
                scope_findings = []  # a corrupt prior scope claim is not comparable
            for finding in scope_findings:
                if not finding.passed:
                    scope_change = finding.message
                    if not as_json:
                        out.write(f"warning: {finding.check}: {finding.message}\n")
    _atomic_write(out_path, text)
    if as_json:
        payload = {
            "pinned": True,
            "changed": True,
            "path": out_path,
            "servers": n_servers,
            "tools": n_tools,
            "scope_change": scope_change,
            "screen": [_finding_brief(f) for f in screen],
            "exit_code": 0,
        }
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        out.write(f"pinned {n_tools} tool(s) across {n_servers} server(s) -> {out_path}\n")
    return 0


def mcp_verify_command(
    manifest_path: str,
    *,
    from_file: Optional[str] = None,
    server: Optional[str] = None,
    stdio: Optional[List[List[str]]] = None,
    claude_config: Optional[str] = None,
    timeout: float = 30.0,
    minimal_env: bool = True,
    removed: Optional[List[str]] = None,
    as_json: bool = False,
    stdout: Optional[TextIO] = None,
) -> int:
    """Verify the observed catalog against the pin. Exit: 0 match, 2 drift/unpinned/error.

    **Launch identity is verified BEFORE execution**: each configured stdio server's
    source specification (for stdio: unexpanded command/args/cwd/env value templates;
    for remote servers: url template, header templates, and headersHelper, plus - for
    http/sse - the represented OAuth policy fields; ws is header-only) is
    compared against the pin first, and a changed or never-pinned specification refuses
    WITHOUT starting the configured command - the substituted process never runs. Only
    approved specifications are then launched to observe their catalogs.

    A server pinned STRICT (``pin --resolve-executable``) is additionally re-resolved:
    the file its command resolves to now must match the pinned ``{path, sha256}``, so
    a swapped executable behind an unchanged template refuses too. The pin decides;
    no verify flag exists to skip a strict check.

    A missing manifest fails closed (a missing pin is not a clean pin), and an
    observation that cannot be completed fails closed (a failed fetch must not read as
    "no drift"). Drift findings are CRITICAL, so drift exits 2, the blocking code.

    **Whole-server inventory**: a pinned server absent from the ENTIRE observation is a
    CRITICAL refusal (``mcp_server_unobserved``), because a partial observation must
    not verify clean while the manifest keeps authorizing that server's runtime names.
    A deliberate removal is acknowledged explicitly with ``--removed NAME`` (recorded
    as a passing WARNING); re-pin to make the shrunk server set the approved truth.
    ``--removed`` supports transitions where at least one pinned server remains
    observable: acknowledging EVERY pinned server refuses with a precise message
    (an empty observation certifies nothing, and the manifest keeps authorizing all
    pinned names until it is replaced or removed - no pin, no MCP is the
    decommission path).

    A pinned server that is present in the config but *unfetchable* (silently swapped to a
    URL transport this fetcher cannot reach) is a CRITICAL refusal, not a passing WARNING:
    a pinned capability that can no longer be integrity-checked must not verify clean.
    """
    out = stdout if stdout is not None else sys.stdout
    try:
        pinned = load_manifest(manifest_path)
    except (OSError, ValueError) as exc:
        return _fail_closed(
            f"no usable manifest at {manifest_path!r} ({exc}) - run `recusal mcp pin`",
            as_json,
            out,
        )
    try:
        obs = _collect_catalog(
            from_file=from_file,
            server=server,
            stdio=stdio,
            claude_config=claude_config,
            timeout=timeout,
            minimal_env=minimal_env,
            pinned=pinned,  # launch specs are compared BEFORE any process starts
        )
    except (OSError, ValueError, McpFetchError) as exc:
        return _fail_closed(f"could not observe the catalog: {exc}", as_json, out)

    try:
        # the kernel owns all adjudication AND its composition: diff_observation is the
        # current complete manifest verifier (sources + instructions + catalog + unverifiable +
        # removal acknowledgements + whole-server inventory), so the CLI cannot forget
        # a surface the manifest pins.
        findings = diff_observation(
            pinned,
            McpObservation(
                catalog=obs.catalog,
                sources=obs.sources,
                instructions=obs.instructions,
                unverifiable=tuple(obs.unfetchable),
                removed=tuple(removed or ()),
                resolved_executables=obs.resolved,
            ),
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        # a malformed observation (e.g. a lone-surrogate string that cannot be canonicalized,
        # or a corrupt pinned manifest) fails closed, never an uncaught traceback / exit 1
        return _fail_closed(f"could not adjudicate the catalog: {exc}", as_json, out)

    if not as_json:
        # the stored scope is operator metadata shown for review context, adjudicated
        # only across re-pins (pin --update), never against the observation
        scope = pinned.get("observation_scope")
        out.write(
            f"observation scope: {scope!r}\n"
            if scope is not None
            else "observation scope: none declared\n"
        )
        for note in obs.notes:
            out.write(f"note: {note}\n")
        # affirmative evidence is the point; a clean pass says WHAT matched, not just PASS
        for f in findings:
            if f.passed:
                out.write(f"  [ok] {f.check}: {f.message}\n")
    return _emit_verdict(compute_verdict(findings), as_json, out)


def _add_mcp_source_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--from",
        dest="from_file",
        metavar="FILE",
        help="JSON observation, the escape hatch for HTTP servers. Rich shape (pins "
        "instructions too): {server: {'instructions': str|null, 'tools': [...]}}. "
        "Legacy shapes: {server: [tools]} mapping, or a single server's raw tools/list "
        "result with --server NAME - legacy shapes do NOT establish server-instruction "
        "coverage (recorded as observed: false)",
    )
    p.add_argument(
        "--server",
        help="server name when --from is a single server's observation: a raw "
        "tools/list result, or {'instructions': str|null, 'tools': [...]} to establish "
        "instruction coverage",
    )
    p.add_argument(
        "--stdio",
        nargs=2,
        action="append",
        metavar=("NAME", "COMMAND"),
        help="observe a stdio MCP server live by EXECUTING this command: --stdio github "
        "'npx -y @modelcontextprotocol/server-github' (repeatable)",
    )
    p.add_argument(
        "--claude-config",
        metavar="PATH",
        help="observe every stdio server in a Claude Code .mcp.json by EXECUTING its "
        "declared commands - treat the config as executable code and review it first",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="seconds to wait for each stdio server request (default 30)",
    )
    p.add_argument(
        "--minimal-env",
        action="store_true",
        help="the DEFAULT since 0.5.0 (kept for compatibility): launch stdio servers "
        "with a minimal environment - PATH and friends plus the config's own env - "
        "instead of the full shell environment",
    )
    p.add_argument(
        "--inherit-env",
        action="store_true",
        help="opt OUT of the minimal environment and hand stdio servers the full parent "
        "environment (matching how Claude Code launches them); a server being pinned is "
        "not yet trusted with your API keys, so this is the explicit, named trade",
    )


#: the one-time question init asks at a terminal (Philip 2026-12-10: "yes, add the init
#: question to .22"); routine cleanup only, never git clean, which has its own consent
CLEANUP_QUESTION = (
    "Stop refusing a recursive rm of build, dist or node_modules, when the folder named is "
    "directly under a project's root? Your agent's own permission checks still decide "
    "whether it runs. This writes an allow entry to .recusal.json in your home folder, for "
    "every project; a project can still protect a folder. [y/N] "
)


def cleanup_entry() -> str:
    """The home file's cleanup grant as JSON, the entry ``recusal init`` writes: what a
    person adds to the ``allow`` list of the home ``.recusal.json`` by hand, for a setup
    where no one can answer at a terminal."""
    from .settings import CLEANUP_FOLDERS

    return json.dumps({"rule": "destructive_command", "remove": list(CLEANUP_FOLDERS)})


def _console(fd: int) -> bool:
    """Whether descriptor ``fd`` is a Windows console."""
    try:
        import ctypes
        import importlib

        handle = importlib.import_module("msvcrt").get_osfhandle(fd)
        mode = ctypes.c_ulong()
        kernel32 = getattr(ctypes, "windll").kernel32  # Windows only
        return bool(kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)))
    except (ImportError, OSError, AttributeError, ValueError):
        return False


def _is_terminal(stream: Any) -> bool:
    """Whether ``stream`` is a terminal a person types into. On Windows the null device
    answers ``isatty()`` too, as every character device does, so there a stream with a
    descriptor must also be a console. A stream with no descriptor of its own is one a
    caller in this process made, read by its ``isatty()``."""
    isatty = getattr(stream, "isatty", None)
    try:
        if not callable(isatty) or not isatty():
            return False
    except (OSError, ValueError):
        return False
    if os.name != "nt":
        return True
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return True
    return _console(fd)


def cleanup_question(
    code: int,
    posture: str,
    answer: Optional[str],
    *,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    home: Optional[str] = None,
    gate: Optional[Tuple[str, Optional[str]]] = None,
) -> int:
    """After init has written a gate (``code`` 0), ask once whether to allow routine
    cleanup. The grant is written only after a confirmation typed at a terminal: stdin and
    stdout both a terminal (:func:`_is_terminal`), the question asked there and a yes read
    back. ``answer`` is ``--allow-cleanup``'s: ``no`` writes nothing and asks nothing;
    ``yes`` asks for that confirmation, and where stdin and stdout are not both a terminal
    writes nothing and returns 1, saying the grant needs a person at a terminal and the
    entry a person can add by hand (:func:`cleanup_entry`). With no answer, anywhere but a
    terminal nothing is asked and nothing is written. This holds however the program was
    started: every way to run ``recusal init`` reaches this function. An allowlist gate
    does not read settings files, so it is not asked.

    ``gate`` is the installed gate and the project root it uses, as init leaves them. The
    question is asked only where that gate uses the grant (:func:`cleanup_unused_by`): a
    gate kept from before 0.22, a custom gate or one with no project root is not asked, and
    the home file is left as it is. ``--allow-cleanup yes`` there still asks, for
    provisioning, and on a yes writes the grant and says plainly that this gate does not
    use it and that it applies to every other project whose gate does. Returns init's
    code, or 1 when the answer was yes and the grant was not written for want of a
    terminal or could not be written."""
    from .settings import (
        CLEANUP_FOLDERS,
        SETTINGS_NAME,
        SettingsError,
        cleanup_unused_by,
        grant_cleanup,
        load_settings,
    )

    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    if code != 0:
        return code
    if posture != "deny-list":
        if answer is not None:
            stdout.write("Cleanup not written: an allowlist gate does not read settings files.\n")
        return code
    folder = home if home is not None else os.path.expanduser("~")
    try:
        already = load_settings(folder, None).cleanup
    except SettingsError as e:
        stderr.write(f"recusal init: cleanup not asked: {e}\n")
        return 1 if answer == "yes" else code
    if all(name in already for name in CLEANUP_FOLDERS):
        stdout.write("Routine cleanup (build, dist, node_modules) is already allowed.\n")
        return code
    unused = cleanup_unused_by(*gate) if gate is not None else None
    if unused is not None and answer != "yes":
        stdout.write(f"Routine cleanup not asked: {unused}. Home settings unchanged.\n")
        return code
    if answer == "no":
        stdout.write("Nothing written. Home settings unchanged.\n")
        return code
    # the grant is the operator's to give: written only on a yes typed at a terminal, so a
    # program that starts init with its input and output piped (an agent's shell) cannot
    if not all(_is_terminal(s) for s in (stdin, stdout)):
        if answer is None:
            stdout.write(
                "Routine cleanup not asked (not at a terminal). Home settings unchanged. "
                "To allow it: run recusal init --allow-cleanup yes at a terminal\n"
            )
            return code
        stderr.write(
            "recusal init: the cleanup grant was not written: it needs a person at a "
            "terminal to confirm it, and stdin and stdout are not both a terminal. The gate "
            "is set up; home settings unchanged. For a setup with no one at a terminal, a "
            'person adds this entry to the "allow" list of '
            f"{os.path.join(folder, SETTINGS_NAME)} by hand: {cleanup_entry()}\n"
        )
        return 1
    stdout.write(CLEANUP_QUESTION)
    stdout.flush()
    reply = stdin.readline().strip().lower()
    if reply not in ("y", "yes"):
        stdout.write("Nothing written. Home settings unchanged.\n")
        return code
    try:
        path, added = grant_cleanup(folder)
    except (SettingsError, OSError, ValueError) as e:
        stderr.write(f"recusal init: cleanup not written: {e}\n")
        return 1
    stdout.write(f"Wrote to {path}: allow removing {', '.join(added)} at a project root.\n")
    if unused is not None:
        stdout.write(
            f"This gate does not use it: {unused}. It applies to every other project "
            "whose gate reads settings files.\n"
        )
    return code


def _installed_gate(args: Any) -> Tuple[str, Optional[str]]:
    """The gate ``init`` leaves for these arguments, and the project root it uses: the
    Claude Code gate under the project's .claude folder, rooted at the project; the Codex
    gate in its config folder, rooted three folders up for a project install and with no
    root for a user install (as doctor reads them)."""
    if args.host == "codex":
        from .codex import GATE_FILENAME as CODEX_GATE
        from .codex import config_folder

        gate = os.path.join(config_folder(args.dir, args.scope), "hooks", CODEX_GATE)
        root = (
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(gate))))
            if args.scope == "project"
            else None
        )
        return gate, root
    return os.path.join(args.dir, ".claude", "hooks", GATE_FILENAME), os.path.abspath(args.dir)


def main(argv: Optional[List[str]] = None) -> int:
    """Run a command. An error no command answers itself is exit 2: 1 means something else."""
    for stream, options in (
        (sys.stdin, {"encoding": "utf-8", "errors": "strict"}),
        (sys.stdout, {"errors": "backslashreplace"}),
    ):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(**options)
    try:
        return _run(argv)
    except Exception as exc:  # noqa: BLE001, a traceback would exit 1
        as_json = "--json" in (sys.argv[1:] if argv is None else argv)
        return _fail_closed(f"{type(exc).__name__}: {exc}", as_json, sys.stdout)


def _run(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m recusal",
        description="Recusal: a gate for AI agent tool calls.",
    )
    parser.add_argument("--version", action="version", version=f"recusal {__version__}")
    sub = parser.add_subparsers(dest="command")
    p_init = sub.add_parser(
        "init",
        help="scaffold a Claude Code PreToolUse gate (.claude/hooks + settings.json)",
    )
    p_init.add_argument(
        "--dir",
        default=".",
        help="project directory to scaffold into (default: current directory)",
    )
    p_init.add_argument(
        "--posture",
        choices=["deny-list", "allowlist"],
        default="deny-list",
        help="deny-list: refuse known-bad, defer the rest (broad channels). "
        "allowlist: default-deny, nothing runs unless named (high-stakes channels).",
    )
    p_init.add_argument(
        "--writable-root",
        default="./workspace",
        help="allowlist posture only: the directory subtree writes are confined to",
    )
    p_init.add_argument(
        "--launcher",
        choices=["auto", "posix", "powershell", "both"],
        default="auto",
        help="which fail-closed launcher to register (default auto: PowerShell on "
        "Windows, POSIX elsewhere; 'both' suits a settings.json shared across OSes, at "
        "the cost of the gate running twice per call on Windows hosts with Git Bash)",
    )
    p_init.add_argument(
        "--repair-launcher",
        action="store_true",
        help="bring a gate an earlier release made to today's start: the start part of its "
        "gate file, and the CANONICAL recusal launcher(s) already registered, the right one(s) "
        "for this host; your policy, a gate file init did not write and custom hooks are never "
        "touched. With --host codex: the Codex gate, run with the Python its hook starts",
    )
    p_init.add_argument(
        "--host",
        choices=["claude-code", "codex"],
        default="claude-code",
        help="scaffold for Claude Code (.claude/) or Codex CLI (.codex/)",
    )
    p_init.add_argument(
        "--scope",
        choices=["project", "user"],
        default="project",
        help="Codex only: the project's .codex folder, or your Codex folder (CODEX_HOME or "
        "~/.codex) for every project",
    )
    p_init.add_argument(
        "--python",
        default=None,
        help="Codex only: the interpreter the hook runs the gate with, by absolute path "
        "(default: the one running this command); it must be able to import recusal",
    )
    p_init.add_argument(
        "--audit",
        metavar="PATH",
        default=None,
        help="Codex only: write an audited gate that records its decisions to this "
        "hash-chained audit log; a call whose decision cannot be recorded is refused, and "
        "stderr says when that refusal is not on record. A relative PATH is "
        "resolved against --dir now, and the gate holds the absolute path",
    )
    p_init.add_argument(
        "--allow-cleanup",
        choices=["yes", "no"],
        default=None,
        help="answer the one-time cleanup question: yes asks you to confirm at a terminal, "
        "then writes an allow entry for build, dist and node_modules to .recusal.json in "
        "your home folder (a recursive rm of those folders directly under a project root); "
        "with stdin and stdout not both a terminal, yes writes nothing and exits 1. no "
        "writes nothing. Without it, init asks only when run at a terminal",
    )

    p_verdict = sub.add_parser(
        "verdict",
        help="adjudicate a findings JSON file to PASS/RETRY/FAIL (exit 0/1/2), the CI primitive",
    )
    p_verdict.add_argument(
        "findings",
        help="path to a JSON array of findings, or an object with a 'findings' array; "
        "'-' reads stdin",
    )
    p_verdict.add_argument(
        "--json", action="store_true", help="emit the verdict as JSON instead of text"
    )
    p_verdict.add_argument(
        "--lenient",
        action="store_true",
        help="accept findings that omit status/passed as passing, instead of failing closed "
        "(the strict default rejects them so a failure cannot pass silently)",
    )

    p_audit = sub.add_parser("audit", help="operate on a hash-chained audit log")
    audit_sub = p_audit.add_subparsers(dest="audit_command")
    p_verify = audit_sub.add_parser(
        "verify",
        help="verify a JSONL audit log's hash chain (exit 0 intact, 1 broken, 2 error)",
    )
    p_verify.add_argument("log", help="path to the JSONL audit log")
    p_verify.add_argument(
        "--expect-head",
        metavar="COUNT:HASH",
        help="external anchor for the head; catches truncation, tail rewrite, forged appends",
    )
    verify_output = p_verify.add_mutually_exclusive_group()
    verify_output.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )
    verify_output.add_argument(
        "--print-head",
        action="store_true",
        help="print COUNT:HASH after successful verification, for use as --expect-head",
    )
    p_check = audit_sub.add_parser(
        "check",
        help="check a log against a checkpoint you supply: how far it is verified, and what "
        "that shows for a call (exit 0 verified, which says a witness of yours saw it only "
        "where the checkpoint is witnessed; 1 not; 2 error, a signed checkpoint not checked, a "
        "witness you required missing, or overdue under --max-age; 3 a call provisional or "
        "not established)",
    )
    p_check.add_argument("log", help="path to the JSONL audit log")
    p_check_anchor = p_check.add_mutually_exclusive_group(required=True)
    p_check_anchor.add_argument(
        "--checkpoint",
        metavar="COUNT:HASH",
        help="a checkpoint you supply, as a count and the last entry's hash; it carries no "
        "signature, so nothing shows who made it",
    )
    p_check_anchor.add_argument(
        "--checkpoint-file",
        metavar="FILE",
        help="a C2SP checkpoint (tlog-checkpoint) you supply; a signed one exits 2 unless "
        "--key checks its log's signature, and it counts as your witness's only when it is "
        "checked with --witness and that witness's key",
    )
    p_check.add_argument(
        "--key",
        metavar="KEYSTRING",
        action="append",
        default=[],
        dest="keys",
        help="a verifier key (name+keyid+key) you obtained yourself, to check the checkpoint's "
        "signatures; repeat for the log's and each witness's key (needs recusal[witness])",
    )
    p_check.add_argument(
        "--witness",
        metavar="KEYSTRING",
        action="append",
        default=[],
        dest="witnesses",
        help="the verifier key of a witness you require, obtained yourself: its cosignature "
        "must verify (witnessed), else exit 2 where it is missing, 1 where it fails; repeat "
        "for each witness you require (needs recusal[witness])",
    )
    p_check.add_argument(
        "--call", metavar="HASH", help="the entry hash of a call: what the checkpoint shows"
    )
    p_check.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )
    p_check.add_argument(
        "--html",
        metavar="FILE",
        help="also write the result as one offline HTML page, a new file; without --call it "
        "lists every entry the checkpoint covers, up to 5000",
    )
    p_check.add_argument(
        "--max-age",
        metavar="DURATION",
        help="a freshness limit you set, digits and a unit, s, m, h or d; none by default. "
        "Past it by this computer's clock, ahead of that clock, or with no signed time that "
        "verifies, the checkpoint is overdue: exit 2, freshness not established",
    )
    p_check.add_argument(
        "--origin",
        metavar="ORIGIN",
        help="the log origin you expect (NAME/recusal-audit/v1/DEPLOYMENT): a checkpoint of "
        "any other is refused, exit 2",
    )
    p_repair = audit_sub.add_parser(
        "repair", help="back up and remove an incomplete final record, then verify"
    )
    p_repair.add_argument("log", help="path to the JSONL audit log")
    p_repair.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )

    p_key = sub.add_parser("key", help="make a signing key (needs recusal[witness])")
    key_sub = p_key.add_subparsers(dest="key_command")
    p_generate = key_sub.add_parser(
        "generate",
        help="make a new private key in a new file and print its verifier key (exit 0 made, "
        "2 refused, nothing written)",
    )
    p_generate.add_argument(
        "name",
        help="the key's name: a log's key is named after its origin "
        "(NAME/recusal-audit/v1/DEPLOYMENT), a witness's after the witness",
    )
    p_generate.add_argument(
        "--out",
        required=True,
        metavar="FILE",
        help="the new key file; an existing file is never written over",
    )
    p_generate.add_argument(
        "--algorithm",
        choices=("ML-DSA-44", "Ed25519"),
        default="ML-DSA-44",
        help="ML-DSA-44 (the default), or Ed25519 for a log's opt-in second signature line, "
        "a key of its own that signs only the log's own checkpoints",
    )
    p_generate.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )

    p_mcp = sub.add_parser(
        "mcp",
        help="pin MCP source templates, server instructions, and tool declarations; "
        "refuse represented drift",
    )
    mcp_sub = p_mcp.add_subparsers(dest="mcp_command")
    p_pin = mcp_sub.add_parser(
        "pin",
        help="pin the observed catalog to a deterministic manifest (exit 0 pinned/"
        "no-op, 1 when tool declarations or server instructions require review, "
        "2 refused)",
    )
    _add_mcp_source_args(p_pin)
    p_pin.add_argument(
        "--out",
        default="mcp-manifest.json",
        help="manifest path to write (default: mcp-manifest.json)",
    )
    p_pin.add_argument(
        "--approve-server-launch",
        action="store_true",
        help="required with --stdio/--claude-config: records that a human reviewed the "
        "configured commands and approves EXECUTING them to observe their catalogs "
        "(observation runs the command; there is no other way to ask a process for its "
        "tools/list). verify then compares each launch spec BEFORE launching.",
    )
    p_pin.add_argument(
        "--update",
        action="store_true",
        help="allow replacing an existing manifest whose content differs (a pin is "
        "approved truth; replacing it is a deliberate step)",
    )
    p_pin.add_argument(
        "--claude-plugin",
        action="append",
        default=None,
        metavar="NAME",
        help="declare this server key (repeatable) as a Claude PLUGIN runtime segment: "
        "tool callable names are derived per Claude's documented normalization "
        "(characters outside A-Z a-z 0-9 _ - become _), PreToolUse membership uses the "
        "callable identity while discovery verification keeps the raw declaration, and "
        "two raw names normalizing to one callable refuse the pin. Never inferred from "
        "the key's spelling",
    )
    p_pin.add_argument(
        "--resolve-executable",
        action="store_true",
        help="STRICT launch identity: also pin the {path, sha256} of the file each "
        "launched stdio command resolves to (shutil.which semantics), so verify "
        "refuses a swapped executable behind an unchanged command template. Requires "
        "--stdio/--claude-config; a command that cannot be resolved and hashed "
        "refuses the pin. The identity is the first process image only (an "
        "interpreter's script argument is covered by the template, not this hash)",
    )
    p_pin.add_argument(
        "--scope",
        default=None,
        metavar="LABEL",
        help="operator-supplied observation-scope label stored top-level in the "
        "manifest, verbatim: a claim about what this pin observed (a project config, "
        "a machine, an environment), shown by verify and compared across re-pins "
        "(a changed scope under --update is the named mcp_observation_scope_changed "
        "WARNING, a review signal, never a refusal). Omit to record the explicit "
        "null: no scope declared. The label's truth is never verified",
    )
    p_pin.add_argument(
        "--force",
        action="store_true",
        help="proceed after deliberate review: pin even when the screen flags tool "
        "declarations, server instructions, or source configuration warnings, "
        "recording that a human reviewed and accepted them",
    )
    p_pin.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )
    p_mcp_verify = mcp_sub.add_parser(
        "verify",
        help="verify the observed sources, server instructions, and tool declarations "
        "against the pinned manifest (exit 0 match, 2 drift/unpinned/unobserved/error)",
    )
    _add_mcp_source_args(p_mcp_verify)
    p_mcp_verify.add_argument(
        "--manifest",
        default="mcp-manifest.json",
        help="pinned manifest to verify against (default: mcp-manifest.json)",
    )
    p_mcp_verify.add_argument(
        "--removed",
        action="append",
        default=None,
        metavar="NAME",
        help="acknowledge that this pinned server was deliberately removed (repeatable); "
        "without it, a pinned server absent from the whole observation refuses - re-pin "
        "after removal to make the shrunk server set the approved truth. Supports "
        "transitions where at least one pinned server remains observable; to "
        "decommission ALL MCP capability, remove or replace the manifest itself "
        "(no pin, no MCP)",
    )
    p_mcp_verify.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )

    p_doctor = sub.add_parser(
        "doctor",
        help="health-check a scaffolded gate (exit 0 healthy, 1 degraded, 2 not installed)",
    )
    p_doctor.add_argument(
        "--dir",
        default=".",
        help="project directory to inspect (default: current directory)",
    )
    p_doctor.add_argument(
        "--json", action="store_true", help="emit the result as JSON instead of text"
    )
    p_doctor.add_argument(
        "--host",
        choices=["claude-code", "codex"],
        default="claude-code",
        help="check Claude Code (.claude/) or Codex CLI (.codex/)",
    )
    p_doctor.add_argument(
        "--scope",
        choices=["project", "user"],
        default="project",
        help="Codex only: the project's .codex folder, or your Codex folder (CODEX_HOME or "
        "~/.codex) for every project",
    )
    p_demo = sub.add_parser(
        "demo",
        help="watch the gate refuse, offline (exit 0 means the demo ran, it is not a verdict)",
    )
    p_demo.add_argument(
        "--scenario",
        default="all",
        choices=("all",) + SCENARIO_NAMES,
        help="which scenario to run (default: all four, in order)",
    )
    p_demo.add_argument(
        "--list", action="store_true", help="list the scenarios and what each demonstrates"
    )

    args = parser.parse_args(argv)

    if args.command == "init":
        try:
            if args.host == "codex":
                if args.launcher != "auto":
                    parser.error("--launcher is for Claude Code only")
                from .codex import init as codex_init

                if args.repair_launcher:
                    from .codex import repair_launcher as codex_repair

                    if (args.python, args.audit, args.allow_cleanup) != (None, None, None):
                        parser.error(
                            "--repair-launcher keeps the interpreter, the audit log and the "
                            "settings a gate has: --python, --audit and --allow-cleanup go with "
                            "init alone"
                        )
                    gate = _installed_gate(args)[0]
                    if not os.path.isfile(gate):
                        parser.error(
                            f"--repair-launcher: there is no Codex gate at {gate}: run "
                            "`recusal init --host codex` to write one (a gate for every project "
                            "has --scope user, in both commands)"
                        )
                    return codex_repair(args.dir, scope=args.scope)

                code = codex_init(
                    args.dir,
                    posture=args.posture,
                    writable_root=None
                    if args.writable_root == "./workspace"
                    else args.writable_root,
                    scope=args.scope,
                    python=args.python,
                    audit=args.audit,
                )
                return cleanup_question(
                    code, args.posture, args.allow_cleanup, gate=_installed_gate(args)
                )
            if args.scope != "project" or args.python is not None or args.audit is not None:
                parser.error("--scope, --python and --audit are for --host codex only")
            if args.repair_launcher:
                if args.allow_cleanup is not None:
                    parser.error("--allow-cleanup goes with init, not --repair-launcher")
                return repair_launcher(args.dir, launcher=args.launcher)
            code = init(
                args.dir,
                posture=args.posture,
                writable_root=args.writable_root,
                launcher=args.launcher,
            )
            return cleanup_question(
                code, args.posture, args.allow_cleanup, gate=_installed_gate(args)
            )
        except OSError as exc:
            sys.stderr.write(f"recusal init: {exc}\n")
            return 1
    if args.command == "verdict":
        return verdict_command(args.findings, as_json=args.json, lenient=args.lenient)
    if args.command == "audit":
        if args.audit_command == "verify":
            return audit_verify_command(
                args.log,
                expect_head=args.expect_head,
                as_json=args.json,
                print_head=args.print_head,
            )
        if args.audit_command == "check":
            return audit_check_command(
                args.log,
                checkpoint=args.checkpoint,
                checkpoint_file=args.checkpoint_file,
                keys=args.keys,
                witnesses=args.witnesses,
                call=args.call,
                as_json=args.json,
                html=args.html,
                max_age=args.max_age,
                origin=args.origin,
            )
        if args.audit_command == "repair":
            return audit_repair_command(args.log, as_json=args.json)
        p_audit.print_help()
        return 2
    if args.command == "key":
        if args.key_command == "generate":
            return key_generate_command(
                args.name, args.out, algorithm=args.algorithm, as_json=args.json
            )
        p_key.print_help()
        return 2
    if args.command == "mcp":
        if args.mcp_command == "pin":
            if args.minimal_env and args.inherit_env:
                parser.error("--minimal-env and --inherit-env are mutually exclusive")
            return mcp_pin_command(
                args.out,
                from_file=args.from_file,
                server=args.server,
                stdio=args.stdio,
                claude_config=args.claude_config,
                timeout=args.timeout,
                minimal_env=not args.inherit_env,
                approve_server_launch=args.approve_server_launch,
                update=args.update,
                force=args.force,
                claude_plugin=args.claude_plugin,
                resolve_executable=args.resolve_executable,
                observation_scope=args.scope,
                as_json=args.json,
            )
        if args.mcp_command == "verify":
            if args.minimal_env and args.inherit_env:
                parser.error("--minimal-env and --inherit-env are mutually exclusive")
            return mcp_verify_command(
                args.manifest,
                from_file=args.from_file,
                server=args.server,
                stdio=args.stdio,
                claude_config=args.claude_config,
                timeout=args.timeout,
                minimal_env=not args.inherit_env,
                removed=args.removed,
                as_json=args.json,
            )
        p_mcp.print_help()
        return 2
    if args.command == "doctor":
        return doctor_command(args.dir, as_json=args.json, host=args.host, scope=args.scope)
    if args.command == "demo":
        if args.list:
            return list_scenarios(print)
        return run_demo(print, scenario=args.scenario)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
