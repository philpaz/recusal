"""Review round ten of the Codex hook: a reading the branch added must sit beside the
line as written, never replace it. Each refused case here was refused by main and is a real
write in a real shell."""

import io
import json

import pytest

from recusal.codex import run_codex_hook
from recusal.deny_list import _norm_path, deny_list_policy


def _refused(command, tool="Bash"):
    return bool(deny_list_policy()(tool, {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


# --- H1: a `$'` anywhere in the line ----------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo x > $'.claude\\hooks\\gate.py'",
        "cp evil $'.git\\hooks\\pre-commit'",
        "echo '$'; Set-Content .claude\\settings.json '{}'; echo 'x'",
        "Write-Output '$'; Copy-Item evil.ps1 .claude\\hooks\\gate.py; Write-Output 'x'",
        "echo '$' & copy /y NUL .git\\hooks\\pre-commit & echo 'x'",
        'echo "$\'"; echo x > ".claude\\hooks\\gate.py"; echo "\'"',
        # a backslash before a letter bash does decode: `\n`, `\a`, `\t`, `\x41`, `\1`
        "echo '$'; Set-Content recusal\\new.py x; echo 'x'",
        "echo '$'; Copy-Item evil.py recusal\\audit.py; echo 'x'",
        "echo '$'; Copy-Item evil.py recusal\\time.py; echo 'x'",
        "echo '$'; Copy-Item evil.py recusal\\x41.py; echo 'x'",
        "echo '$'; Copy-Item evil.py recusal\\1.py; echo 'x'",
    ],
)
def test_a_dollar_quote_leaves_the_line_as_written_read(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "tee $'.\\x63laude/settings.json'",
        "rm -rf $'\\x2egit'",
        "echo x > $'.\\x63odex/hooks.json'",
        "$'\\x72m' -rf /tmp/x",  # the verb itself, which only the decoded reading names
    ],
)
def test_a_dollar_quote_is_still_decoded_beside_the_line(command):
    assert _refused(command), command


def test_a_dollar_quote_branch_flag_is_read_in_its_own_case():
    # `-D` deletes an unmerged branch; `-d` does not. The flag is case-sensitive, so it is
    # read from the line before lowercasing, decoded beside it.
    assert _refused("git branch $'-\\x44' feature")
    assert _passes("git branch $'-\\x64' feature")


def test_a_dollar_quote_codex_line_with_its_hooks_off_is_still_read():
    assert _refused("$'\\x63odex' --disable hooks exec hi")


# --- H2: a `..` that ends a path ------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "install -m 644 settings.json .claude/hooks/..",
        "install -m 644 __init__.py recusal/__pycache__/..",
        "rsync settings.json .claude/hooks/..",
        "chmod 000 .claude/hooks/..",
        "chmod 000 .claude/hooks/../",
        "chmod 000 .claude/hooks/..; echo ok",
        "attrib +h .git/hooks/..",
        "chmod -R 000 .git/hooks/..",
        "takeown /f .claude/settings.json/..",
    ],
)
def test_a_path_ending_in_dot_dot_keeps_the_folder_it_names(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "path",
    [
        ".git/hooks/..",
        ".claude/hooks/..",
        "recusal/__pycache__/..",
        ".claude/settings.json/..",
        "mcp-manifest.json/..",
    ],
)
def test_a_tool_path_ending_in_dot_dot_keeps_the_folder_it_names(path):
    policy = deny_list_policy()
    assert policy("mcp__fs__write_file", {"path": path, "content": "x"}), path


def test_a_folded_path_is_still_read_beside_the_written_one():
    assert _refused("tee .codex/src/../hooks.json")
    # main's reading strips each part's trailing dots, so `..` is an empty last part
    assert _norm_path(".claude/hooks/..") == ".claude/hooks/\n.claude"
    assert _norm_path("a/b") == "a/b"


@pytest.mark.parametrize("command", ["cd ..", "ls ../src", "cat ../README.md", "pytest ../tests"])
def test_ordinary_parent_paths_pass(command):
    assert _passes(command), command


def test_the_codex_hook_refuses_them_too(tmp_path):
    for command in ("cp evil $'.git\\hooks\\pre-commit'", "install -m 644 x .claude/hooks/.."):
        event = {
            "session_id": "s",
            "turn_id": "t",
            "cwd": str(tmp_path),
            "hook_event_name": "PreToolUse",
            "model": "m",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "tool_use_id": "u",
        }
        out, err = io.StringIO(), io.StringIO()
        code = run_codex_hook(
            deny_list_policy(), stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err
        )
        assert code == 2 and "deny" in out.getvalue(), command
