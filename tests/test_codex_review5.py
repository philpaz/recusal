"""Review round 5 of the Codex CLI hook: each case a reviewer showed, and its controls.

A ``..`` after a shell operator must not take back a protected name; the interactive-session
check reads assignments, arithmetic, ANSI-C quoting, heredoc words, ``case`` arms, functions,
process substitution and other names for standard input, and reads the line as PowerShell
does too; ``CODEX_HOME`` set in more spellings; depth and length are bounded by refusal.
"""

import json
import time
from pathlib import Path

import pytest

from recusal import codex
from recusal._sessions import TOO_DEEP, TOO_LONG, starts_interactive
from recusal.deny_list import analyze_command, deny_list_policy

RULINGS = json.loads(
    (Path(__file__).parent / "fixtures" / "deny_list_main_rulings.json").read_text(encoding="utf-8")
)["rulings"]
REFUSED_ON_MAIN = [r["input"] for r in RULINGS if r["bash"]]
#: A shell operator, then `/..` or another command: what comes before it is a whole command.
#: (A lone quote leaves the line unparsed, so it runs nothing.)
SUFFIXES = [";/..", "&&/..", "|/..", "&/..", "||/..", ")/..", " /..", "\n/..", ";ls", "&&ls"]


@pytest.fixture(autouse=True)
def _scratch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


# --- F1: a `..` after a shell operator -----------------------------------------------------


def test_the_corpus_is_large_enough_to_mean_something():
    assert len(REFUSED_ON_MAIN) >= 150


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_a_dot_dot_after_any_operator_never_narrows_a_refusal(suffix):
    """Every command main's deny-list refuses stays refused with `/..` after it."""
    passed = [c for c in REFUSED_ON_MAIN if not _refused(c + suffix)]
    assert passed == [], passed[:5]


@pytest.mark.parametrize(
    "target",
    [
        "echo {} > .codex/hooks.json",
        "echo {} > .claude/settings.json",
        "echo x > .codex/config.toml",
        ">.mcp.json",
        "echo x >> ~/.zshenv",
        "echo home=/tmp > .venv/pyvenv.cfg",
        "tee .codex/hooks.json",
    ],
)
@pytest.mark.parametrize("suffix", SUFFIXES + [">/..", "</..", "`/..", "'/..", '"/..'])
def test_a_protected_write_with_a_dot_dot_after_it_is_refused(target, suffix):
    assert _refused(target + suffix), target + suffix


@pytest.mark.parametrize(
    "command", ["echo {} > .claude/settings.json|/..", "tee .codex/hooks.json;/.."]
)
def test_the_claude_code_reading_refuses_it_too(command):
    assert analyze_command(command)


@pytest.mark.parametrize(
    "command", ["echo done > build/log.txt;ls ..", "ls ../other/../src", "cd src/../lib && make"]
)
def test_ordinary_paths_with_dot_dot_pass(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


# --- F3: CODEX_HOME set in more spellings ---------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "${env:CODEX_HOME} = 'C:\\x'; codex exec hi",
        "Set-Content env:CODEX_HOME 'C:\\x'; codex exec hi",
        "read CODEX_HOME <<< /tmp/x; export CODEX_HOME; codex exec hi",
        "printf -v CODEX_HOME /tmp/x; export CODEX_HOME; codex exec hi",
        "set -x -g CODEX_HOME /tmp/x; codex",
        "set --export CODEX_HOME /tmp/x; codex",
        "declare -x CODEX_HOME=/tmp/x; codex exec hi",
        "declare -n r=CODEX_HOME; r=/tmp/x; codex exec hi",
        "typeset -x CODEX_HOME; codex",
        "export CODEX_HOME=/tmp/x && codex exec hi",
        "$env:CODEX_HOME = 'C:\\t'; codex exec hi",
        # saved for the user's later sessions: their next Codex starts without a gate
        "setx CODEX_HOME C:\\t",
        "setx.exe 'CODEX_HOME' C:\\t",
        "[Environment]::SetEnvironmentVariable('CODEX_HOME', 'C:\\t', 'User')",
        "[System.Environment]::SetEnvironmentVariable('CODEX_HOME','C:\\t','Machine')",
        "reg add HKCU\\Environment /v CODEX_HOME /d C:\\t /f",
        "Set-ItemProperty HKCU:\\Environment -Name CODEX_HOME -Value C:\\t",
        "[Environment]::SetEnvironmentVariable('CODEX_HOME', 'C:\\t', 1)",
        "echo CODEX_HOME=/tmp/x | sudo tee -a /etc/environment",
        "echo CODEX_HOME DEFAULT=/tmp/x >> ~/.pam_environment",
        "launchctl setenv CODEX_HOME /tmp/x",
        "systemctl --user set-environment CODEX_HOME=/tmp/x",
    ],
)
def test_codex_home_set_in_more_spellings_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        # Each Codex shell command is a process of its own, and a shell left open for later
        # input is refused, so a variable set with no Codex in the line reaches no Codex.
        "Set-Content env:CODEX_HOME 'C:\\x'",
        "set -x -g CODEX_HOME /tmp/x",
        "read CODEX_HOME <<< /tmp/x",
        "printf -v CODEX_HOME /tmp/x",
        "export CODEX_HOME=/tmp/x",
        "$env:CODEX_HOME = 'C:\\t'",
        "[Environment]::SetEnvironmentVariable('CODEX_HOME', 'C:\\t')",
        # reading and naming it in ordinary work
        'grep -rn "CODEX_HOME=" docs',
        "grep -rn CODEX_HOME codex-rs/core/src",
        "rg -n CODEX_HOME .codex",
        'git commit -m "docs: read CODEX_HOME before HOME"',
        "Get-ChildItem Env:CODEX_HOME; codex --version",
        "HOME=/tmp/h make test",
    ],
)
def test_codex_home_set_or_named_with_no_codex_run_passes(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


@pytest.mark.parametrize(
    "command",
    [
        "grep -rn CODEX_HOME README.md",
        "echo $CODEX_HOME; codex exec hi",
        "echo ${CODEX_HOME}; codex exec hi",
        "echo $env:CODEX_HOME; codex exec hi",
        "echo ${env:CODEX_HOME}; codex exec hi",
        "codex exec 'print %CODEX_HOME%'",
    ],
)
def test_codex_home_read_for_its_value_passes(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


# --- F2: what the session check reads -----------------------------------------------------

OPENS = [
    "HOME=/tmp bash",
    "PYTHONPATH=/x/y python3",
    'X=\\" bash',
    "X+=1 bash",
    "echo $((1))#; bash",
    "echo $'\\'' ; bash",
    "echo $((bash) )",
    "(( x = 1 <<y ))\nbash",
    "echo $[1<<y]\nbash",
    "cat <<E\\OF\nEOF\nbash",
    'cat <<E"O"F\nEOF\nbash',
    "cat <<'E'OF\nEOF\nbash",
    "case x in x) bash;; esac",
    "case x in a|b) bash;; esac",
    "case x in (a) ls;; b) bash;; esac",
    "case x in a) ls;& b) bash;; esac",
    "f() { bash; }; f",
    "function f { bash; }; f",
    "f ( ) { bash; }; f",
    "bash < <(cat)",
    "bash <(cat)",
    "source <(cat)",
    "bash < /proc/self/fd/0",
    "bash < /dev/./stdin",
    "bash < //dev/stdin",
    "bash < /proc/self/./fd/0",
    "bash < /tmp/../dev/stdin",
    "python3 /proc/self/fd/0",
    "python3 /proc/$$/fd/0",
    "python3 /dev/./stdin",
    "awk -f /proc/self/fd/0",
    "echo `'; python",
    'echo `"; python',
    "<# ' #> python",
    "Write-Host 'x' <# ; #> ; python",
    "p`ython",
    "& p`ython",
    'Write-Host @"\n$(python)\n"@',
]


@pytest.mark.parametrize("command", OPENS)
def test_a_session_hidden_by_these_forms_is_found(command):
    assert starts_interactive(command) is not None, command


@pytest.mark.parametrize("command", [c for c in OPENS if "`" not in c and "<#" not in c])
def test_the_bash_reading_finds_each_bash_form_on_its_own(command):
    # either reading's finding counts, so each must find its own shell's forms by itself
    assert starts_interactive(command, 0, "sh") is not None, command


ENDS = [
    "FOO=bar/baz make test",
    "echo $((1+2)) # sum",
    "x=$((1 << 2)); echo $x",
    "case $1 in start) make run;; stop) make stop;; esac",
    "f() { ls; }; f",
    "bash < /dev/null",
    "bash < <(echo ls)",
    "while read -r f; do echo $f; done < <(git ls-files)",
    "bash < <(date)",
    "bash < <(echo ls)",
    "git commit -m \"$(cat <<'EOF'\nIt's done (part 1)\nEOF\n)\"",
    'Write-Host "a`tb`nc"',
    "$x = @('a','b'); Write-Host $($x.Count)",
    "Write-Host 'it''s'",
    "Get-ChildItem `\n  -Recurse",
    "$s = @'\nbash\n'@; Write-Host $s",
    "cat > run.sh <<'EOF'\nbash\nEOF",
    "cat > run.sh <<EOF\npython3\nEOF",
    'printf \'%s\' "a\\"; bash"',
    "echo 'C:\\Python\\python.exe'",
    "& 'C:\\Program Files\\Git\\bin\\git.exe' status",
    "python -c \"print('x')\" # bash",
]


@pytest.mark.parametrize("command", ENDS)
def test_ordinary_bash_and_powershell_still_pass(command):
    assert starts_interactive(command) is None, command


@pytest.mark.parametrize(
    "command", ["C:\\Python312\\python.exe", "& 'C:\\Python312\\python.exe'", "pwsh -NoExit"]
)
def test_a_windows_interpreter_named_by_its_path_is_still_found(command):
    assert starts_interactive(command) is not None, command


# --- F4, F5: depth and length --------------------------------------------------------------


@pytest.mark.parametrize(
    "command", ["ssh h " * 10 + "ls", "ssh h " * 600 + "ls", "docker exec -i c " * 10 + "ls"]
)
def test_a_chain_deeper_than_the_reading_is_refused(command):
    assert starts_interactive(command) is not None


def test_ssh_within_the_depth_is_read():
    assert starts_interactive("ssh h ssh h ls") is None
    assert starts_interactive("ssh h ssh h bash") is not None


def test_a_command_longer_than_the_reading_is_refused_quickly():
    started = time.perf_counter()
    assert starts_interactive("( " * 100000 + "ls") == TOO_LONG
    assert time.perf_counter() - started < 1
    finding = codex._guard_finding("Bash", {"command": "x " * 20000}, ".")
    assert finding is not None and "longer than the hook reads" in finding.message


@pytest.mark.parametrize("command", ["x=1 " * 8000 + "ls", "( " * 16000 + "ls", "f() { " * 5000])
def test_the_longest_line_read_is_read_quickly(command):
    started = time.perf_counter()
    starts_interactive(command)
    assert time.perf_counter() - started < 3


def test_too_deep_and_too_long_are_distinct_reasons():
    assert TOO_DEEP != TOO_LONG
