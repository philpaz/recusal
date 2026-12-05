"""The Codex hook decides exactly as the Claude Code hook does, over a corpus.

Rule one for every new place the gate runs is zero degradation: the same decisions as the
reference gate over a corpus, not one example. The corpus here is every command string the
existing deny-list, allowlist and hook tests already judge worth testing, harvested from
those modules, so it grows when they grow. Each string is run as a shell command and as an
MCP tool's path argument through both hooks, under both postures, and the two must agree on
the decision and on the reason. Parity is a property of any string, so a fragment of a
command is as good an input as a whole one.
"""

import importlib
import io
import json
import os
from pathlib import Path

import pytest

from recusal.claude_code import allowlist_policy, run_pretooluse_hook
from recusal.codex import run_codex_hook, starts_interactive
from recusal.deny_list import deny_list_policy

TESTS = Path(__file__).resolve().parent
SOURCES = (
    "test_deny_list",
    "test_deny_list_git_history_loss",
    "test_deny_list_git_worktree_loss",
    "test_deny_list_package_protection",
    "test_claude_code",
    "test_claude_code_allowlist",
    "test_claude_code_robust",
    "test_subversion_hook",
    "test_allowlist_predicate_contract",
    "test_allowlist_predicate_precedence",
)


def _strings(value, depth=0):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple, set, frozenset)) and depth < 3:
        for item in value:
            yield from _strings(item, depth + 1)


def _harvest():
    """Every string in an upper-case list or tuple constant of the source test modules."""
    found = set()
    for name in SOURCES:
        module = importlib.import_module(
            f"tests.{name}" if (TESTS / "__init__.py").exists() else name
        )
        for attr, value in vars(module).items():
            if attr.isupper() and isinstance(value, (list, tuple, set, frozenset)):
                found.update(s for s in _strings(value) if 0 < len(s) < 2000 and "\x00" not in s)
    return sorted(found)


CORPUS = _harvest()


def test_the_corpus_is_large_enough_to_mean_something():
    # guards the harvest: an import path change must not shrink parity to a handful of cases
    assert len(CORPUS) >= 300, len(CORPUS)


def _claude(policy, tool_name, tool_input, cwd):
    out = io.StringIO()
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": cwd,
    }
    run_pretooluse_hook(policy, stdin=io.StringIO(json.dumps(event)), stdout=out)
    text = out.getvalue().strip()
    if not text:
        return ("defer", None)
    decision = json.loads(text)["hookSpecificOutput"]
    return (decision["permissionDecision"], decision.get("permissionDecisionReason"))


def _codex(policy, tool_name, tool_input, cwd):
    out, err = io.StringIO(), io.StringIO()
    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_use_id": "u",
    }
    code = run_codex_hook(policy, stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err)
    if code == 0:
        assert out.getvalue() == "" and err.getvalue() == ""
        return ("defer", None)
    assert code == 2
    decision = json.loads(out.getvalue())["hookSpecificOutput"]
    assert err.getvalue().strip() == decision["permissionDecisionReason"]
    return (decision["permissionDecision"], decision["permissionDecisionReason"])


POLICIES = {
    "deny-list": lambda root: deny_list_policy(),
    "allowlist": lambda root: allowlist_policy(writable_root=os.path.join(root, "workspace")),
}


@pytest.mark.parametrize("posture", sorted(POLICIES))
@pytest.mark.parametrize("command", CORPUS)
def test_a_shell_command_gets_the_same_ruling_from_both_hooks(
    command, posture, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    policy = POLICIES[posture](str(tmp_path))
    tool_input = {"command": command}
    codex_ruling = _codex(policy, "Bash", tool_input, str(tmp_path))
    if starts_interactive(command):
        # the one place the hooks differ by design: Codex keeps a started shell open for
        # write_stdin, which no hook sees, so the Codex hook refuses it before the policy
        assert codex_ruling[0] == "deny" and "interactive" in codex_ruling[1]
        return
    assert codex_ruling == _claude(policy, "Bash", tool_input, str(tmp_path))


@pytest.mark.parametrize("command", CORPUS)
def test_an_mcp_argument_gets_the_same_ruling_from_both_hooks(command, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy()
    tool_input = {"path": command, "content": "x"}
    assert _codex(policy, "mcp__fs__write_file", tool_input, str(tmp_path)) == _claude(
        policy, "mcp__fs__write_file", tool_input, str(tmp_path)
    )
