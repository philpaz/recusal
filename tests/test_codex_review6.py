"""Review round six of the Codex hook: each case is a finding the review showed, or the
ordinary work that must keep passing beside it."""

import time

import pytest

from recusal._sessions import starts_interactive
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


# --- F1: the terminal under another descriptor ---------------------------------------------
# Codex gives a terminal session's program the same terminal on its input, output and error
# (utils/pty: stdin, stdout and stderr are each a clone of the one slave), so any of them is
# the input `write_stdin` sends.

TERMINAL_BY_ANOTHER_NAME = [
    "bash <&2",
    "bash 0<&1",
    "bash 3<&0 <&3",
    "bash </dev/stderr",
    "bash < /dev/stdout",
    "bash < /dev/pts/0",
    "bash < /dev/./stderr",
    "python3 /dev/stderr",
    'bash < "$(tty)"',
    "bash < `tty`",
    "bash </proc/$PPID/fd/0",
    "bash </proc/self/fd/2",
]


@pytest.mark.parametrize("command", TERMINAL_BY_ANOTHER_NAME)
def test_the_terminal_under_another_descriptor_is_the_session_input(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        "bash < script.sh",
        "bash </dev/null",
        "python3 < /dev/null",
        "bash <&-",
        "python3 tools/x.py < input.txt",
        "bash script.sh 2>/dev/stderr",
        "python3 script.py > /dev/stdout",
    ],
)
def test_a_program_given_a_file_or_nothing_still_passes(command):
    assert starts_interactive(command) is None, command


# --- F2: PowerShell's own statement forms --------------------------------------------------

PWSH_STATEMENTS = [
    "$x = py -3.12",
    "$x += python",
    "$env:A = python",
    "Write-Output (py -3.12)",
    "if ($true) { py -3.12 }",
    "1 | ForEach-Object { py -3.12 }",
    "try { py -3.12 } catch {}",
    'iex "py -3.12"',
    "Invoke-Expression 'python'",
    "& { python }",
]


@pytest.mark.parametrize("command", PWSH_STATEMENTS)
def test_powershell_statement_forms_are_read(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        "$x = py --version",
        "Write-Output (py -c 'print(1)')",
        "if ($LASTEXITCODE -ne 0) { Write-Host failed }",
        "Get-ChildItem | ForEach-Object { $_.Name }",
        'iex "git status"',
        "$v = python -c 'import sys; print(sys.version)'",
        "(cd sub && make test)",
        "f() { make test; }; f",
        "EDITOR=vim git status",
        'git log --format="%h (%an)"',
        "npm run build -- --watch=false",
    ],
)
def test_powershell_statement_forms_doing_ordinary_work_pass(command):
    assert starts_interactive(command) is None, command


# --- F3: a pager or an editor after a pipe -------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat README.md | less",
        "git diff | vim -",
        "grep -rn x . | less -R",
        "echo hi | more",
        "git log < /dev/null | less",
        "cat a | sort | nano -",
    ],
)
def test_a_pager_or_an_editor_after_a_pipe_reads_the_terminal(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        "cat README.md | head -20",
        "git diff | cat",
        "grep -rn x . | sort | uniq -c",
        "ls | wc -l",
        # an interpreter after a pipe reads its program from the pipe
        "echo 'print(1)' | python3",
        "cat build.sh | bash",
    ],
)
def test_a_pipeline_into_an_ordinary_filter_passes(command):
    assert starts_interactive(command) is None, command


# --- F4: HOME before a Codex on Linux and macOS ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "HOME=/tmp/h codex exec 'touch x'",
        "env HOME=/tmp/h codex exec 'touch x'",
        "export HOME=/tmp/h; codex exec hi",
        "set -gx HOME /tmp/h; codex exec hi",
        "read HOME <<< /tmp/h; export HOME; codex exec hi",
        "HOME=/tmp/h /usr/local/bin/codex exec hi",
        "$env:HOME = 'C:\\h'; codex exec hi",
    ],
)
def test_home_set_for_a_codex_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "HOME=/tmp/h make test",
        "echo $HOME; codex --version",
        "cd $HOME/src && codex exec 'fix the tests'",
        "export HOMEBREW_NO_AUTO_UPDATE=1; codex --version",
        "XDG_CACHE_HOME=/tmp/c codex --version",
        "ls ~/.codex",
    ],
)
def test_home_read_or_set_without_a_codex_passes(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


# --- F5: no backtracking blow-up on the setter rule --------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "set" + " --a" * 26 + " x; codex",
        "set" + " -a" * 200 + " x; codex",
        "read" + " -r" * 200 + " x; codex",
        "Set-Item " + "x" * 2000 + "; codex",
    ],
)
def test_the_codex_home_rule_reads_a_long_line_quickly(command):
    started = time.perf_counter()
    deny_list_policy()("Bash", {"command": command})
    assert time.perf_counter() - started < 1, command


# --- F7: cmd's caret and call, and bash's $'...' word --------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cmd /c p^y -3.12",
        "cmd /c call py -3.12",
        "cmd /c ^p^y^t^h^o^n",
        "$'bash'",
        "bash -c $'python3'",
        "$'pyth\\x6fn'",
    ],
)
def test_cmd_and_ansi_c_spellings_of_a_program_are_read(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    ["cmd /c call build.bat", "echo $'a\\tb'", "printf $'%s\\n' x", "cmd /c echo a^&b"],
)
def test_cmd_and_ansi_c_ordinary_work_passes(command):
    assert starts_interactive(command) is None, command


# --- F8: a command handed on is read once, in its shell's grammar ---------------------------


@pytest.mark.parametrize(
    "head", ["cmd /c " * 6, "eval " * 6, "eval cmd /c " * 3, "bash -c 'pwsh -Command " * 2]
)
def test_a_command_handed_on_is_not_read_twice_at_every_level(head):
    command = head + "x" * (32_000 - len(head))
    started = time.perf_counter()
    starts_interactive(command)
    assert time.perf_counter() - started < 2, head
