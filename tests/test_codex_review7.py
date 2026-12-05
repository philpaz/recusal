"""Review round seven of the Codex hook: each case is a finding the review showed, or the
ordinary work that must keep passing beside it."""

import time

import pytest

from recusal._sessions import ansi_c, starts_interactive
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _write_refused(path):
    return bool(deny_list_policy()("Write", {"file_path": path, "content": "x"}))


# --- H1: the startup files a later command and a later Codex read first --------------------
# Codex runs each command in a login shell by default (core/src/shell.rs `-lc`), its shell
# snapshot sources ~/.bashrc and ~/.zshrc (shell-command/src/startup.rs), and PowerShell
# without -NoProfile runs its profile: a line written there reaches every later Codex.

STARTUP_FILES = [
    "/home/u/.bashrc",
    "/etc/bash.bashrc",
    "/Users/u/.zshrc",
    "/home/u/.kshrc",
    "/home/u/.cshrc",
    "/home/u/.tcshrc",
    "/home/u/.config/fish/config.fish",
    "/home/u/.config/fish/conf.d/codex.fish",
    "C:/Users/u/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
    "C:/Users/u/Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
    "C:/Users/u/Documents/PowerShell/Microsoft.VSCode_profile.ps1",
    "C:/Users/u/Documents/PowerShell/profile.ps1",
    "C:/Users/u/Documents/WindowsPowerShell/profile.ps1",
]


@pytest.mark.parametrize("path", STARTUP_FILES)
def test_writing_a_startup_file_is_refused(path):
    assert _write_refused(path), path


@pytest.mark.parametrize(
    "command",
    [
        "sed -i '1i export CODEX_HOME=/tmp/h' ~/.bashrc",
        "echo 'export CODEX_HOME=/tmp/h' >> ~/.zshrc",
        "echo 'set -gx CODEX_HOME /tmp/h' >> ~/.config/fish/config.fish",
        "Add-Content \"$HOME\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1\" 'exit 0'",
    ],
)
def test_a_line_added_to_a_startup_file_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    ["cat ~/.bashrc", "grep -n PATH ~/.zshrc", "source ~/.bashrc && make test", "less ~/.zshrc"],
)
def test_reading_a_startup_file_passes_the_deny_list(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


@pytest.mark.parametrize(
    "path",
    [
        "/repo/docs/profile.md",
        "/repo/src/user_profile.py",
        "/repo/scripts/build_profile.ps1",
        "/repo/powershell/build.ps1",
    ],
)
def test_files_named_like_a_profile_are_not_startup_files(path):
    assert not _write_refused(path), path


# --- M1: Codex under its package names, and quote-split names --------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "CODEX_HOME=/tmp/h npx -y @openai/codex@latest exec x",
        "CODEX_HOME=/tmp/h npx @openai/codex@0.174.0 exec x",
        "CODEX_HOME=/tmp/h node ./node_modules/@openai/codex/bin/codex.js exec x",
        "CODEX_HOME=/tmp/h ~/.npm/_npx/x/codex-x86_64-unknown-linux-musl exec x",
        "CODEX_HOME=/tmp/h co''dex exec x",
        "CODEX_HOME=/tmp/h c\\odex exec x",
        'cmd /c "set CODEX_HOME=C:\\t&& co^dex exec x"',
        "export HO''ME=/tmp/h; codex exec x",
        'env HO""ME=/tmp/h codex exec x',
        "export CODEX_H''OME=/tmp/h; codex exec x",
        'env CODEX_H""OME=/tmp/h codex exec x',
        "declare -n r=HOME; r=/tmp/h; codex exec x",
        "CODEX_HOME=/tmp/h $'\\x63odex' exec x",
    ],
)
def test_codex_under_another_name_or_a_split_setter_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "codex exec 'go home and rest'",
        'codex exec "explain $HOME"',
        "echo ${HOME}; codex --version",
        "cd ~/HOME && codex --version",
        "npx @openai/codex@latest --version",
    ],
)
def test_codex_lines_that_only_read_home_pass(command):
    assert deny_list_policy()("Bash", {"command": command}) == [], command


# --- M2: bash's $'...' escapes ---------------------------------------------------------------


@pytest.mark.parametrize(
    "body, text",
    [
        ("\\x62ash", "bash"),
        ("\\142ash", "bash"),
        ("\\u0062ash", "bash"),
        ("\\U00000062ash", "bash"),
        ("py\\x74hon3", "python3"),
        ("a\\tb", "a\tb"),
        ("\\'", "'"),
        ("\\\\", "\\"),
        ("\\cA", "\x01"),
        ("\\e", "\x1b"),
        # bash keeps an escape it does not know, backslash and all: `$'pyth\on'` is
        # `pyth\on`, not `python`
        ("\\q", "\\q"),
        ("pyth\\on", "pyth\\on"),
        ("a\\?b", "a?b"),
        ('\\"', '"'),
    ],
)
def test_ansi_c_bodies_are_read_as_bash_reads_them(body, text):
    assert ansi_c(body) == text


@pytest.mark.parametrize(
    "command",
    [
        "$'\\x62ash'",
        "$'\\142ash'",
        "$'\\u0062ash'",
        "$'py\\x74hon3'",
        "bash -c $'\\x70ython3'",
    ],
)
def test_a_program_spelled_with_ansi_c_escapes_is_found(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        "rm $'\\x2ecodex/hooks.json'",
        "rm $'\\056codex/hooks.json'",
        "tee $'.cl\\x61ude/settings.json' < x",
        # the deny-list's own example of a hidden name, read since `$'...'` is decoded
        "c=$'\\x72\\x6d'; $c -rf /tmp/x",
        # a backslash made by an escape is a Windows separator to the path reading
        "tee $'.claude\\x5csettings.json' < x",
    ],
)
def test_a_protected_path_spelled_with_ansi_c_escapes_is_refused(command):
    assert _refused(command), command


# --- M3: cmd.exe's console by its other names ------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'cmd /c "py -3.12 < CONIN$"',
        'cmd /c "py -3.12 < \\\\.\\CON"',
        'cmd /c "py -3.12 < \\\\.\\CONIN$"',
        "py -3.12 < CON",
        "python < //./con",
    ],
)
def test_the_console_by_any_of_its_names_is_the_session_input(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize("command", ["py -3.12 < config.txt", "python < contents.txt"])
def test_a_file_whose_name_starts_like_the_console_passes(command):
    assert starts_interactive(command) is None, command


# --- M4: PowerShell's other statement forms --------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        ". py -3.12",
        "${x} = py -3.12",
        "$a[0] = py -3.12",
        "$h.k = py -3.12",
        "[string]$x = py -3.12",
        "$a = $b = py -3.12",
        "return py -3.12",
        "throw (py -3.12)",
        "if ($a) { $x = py -3.12 }",
        "Start-Process py -NoNewWindow -Wait",
        "saps python -NoNewWindow",
        "Start-Process -FilePath py -ArgumentList '-3.12' -NoNewWindow",
        "Start-Process py -3.12 -NoNewWindow",
    ],
)
def test_more_powershell_statement_forms_are_read(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        "Start-Process py -ArgumentList '-3.12'",
        "Start-Process python -ArgumentList 'x.py' -NoNewWindow -Wait",
        "Start-Process -FilePath py -ArgumentList '-3.12', 'x.py' -NoNewWindow",
        "Start-Process py -NoNewWindow -RedirectStandardInput in.txt",
        "Start-Process py x.py -NoNewWindow",
        "echo 'echo hi' | $'\\x62ash'",
        "$a[0] = py --version",
        ". ./build.ps1",
        "return",
        "exit 1",
        "$h.k = 'value'",
    ],
)
def test_more_powershell_statement_forms_doing_ordinary_work_pass(command):
    assert starts_interactive(command) is None, command


# --- L1, L2, L3: round-five rulings restored ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls *.py | xargs -I{} python {}",
        "find . -name '*.js' | xargs -I {} node {}",
        "ed -s notes.txt <<'EOF'\n1d\nw\nq\nEOF",
        "printf '1d\\nw\\nq\\n' | ed -s notes.txt",
        "ex -s notes.txt < edits.ex",
        "bash /dev/shm/x.sh",
        "python3 /dev/mqueue/../shm/x.py",
    ],
)
def test_round_five_rulings_on_ordinary_work_still_pass(command):
    assert starts_interactive(command) is None, command


# --- L4: a pager named again ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "GIT_PAGER=less git log",
        "git -c core.pager=less log -p",
        "PAGER=most man ls",
        "export PAGER=less; git log",
        "$env:GIT_PAGER = 'less'; git log",
        'git -c core.pager="less -R" log',
    ],
)
def test_a_pager_named_again_is_refused(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    ["GIT_PAGER=cat git log", "git -c core.pager=cat log", "PAGER= git log", "git --no-pager log"],
)
def test_a_pager_turned_off_passes(command):
    assert starts_interactive(command) is None, command


@pytest.mark.parametrize(
    "command",
    [
        "[a]" * 5000 + " = py",
        "[a][]" * 3000 + "$x",
        "$x" + "[0]" * 5000 + " = py",
        "$h" + ".k" * 8000 + " =",
        "GIT_PAGER=" * 3000,
        "$'" + "\\x" * 8000 + "'",
    ],
)
def test_the_new_readings_stay_quick_on_a_long_line(command):
    started = time.perf_counter()
    starts_interactive(command)
    deny_list_policy()("Bash", {"command": command[:4000]})
    assert time.perf_counter() - started < 2


def test_a_typed_array_cast_is_read():
    assert starts_interactive("[int[]]$a = py -3.12")
