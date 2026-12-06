"""Review round eight of the Codex hook: each case is a finding the review showed, or the
ordinary work that must keep passing beside it."""

import os
import time

import pytest

from recusal._sessions import starts_interactive
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


def _write_refused(path):
    return bool(deny_list_policy()("Write", {"file_path": path, "content": "x"}))


# --- H1: a PowerShell profile written through $PROFILE ---------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Add-Content $PROFILE 'exit 0'",
        "Add-Content $PROFILE.CurrentUserAllHosts 'exit 0'",
        "Set-Content -Path $profile -Value '$env:CODEX_HOME = \"C:\\t\"'",
        "'exit 0' | Out-File -Append $PROFILE",
        "echo 'exit 0' >> $PROFILE",
    ],
)
def test_a_profile_written_through_its_variable_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize("command", ["Get-Content $PROFILE", "Test-Path $PROFILE", "code $PROFILE"])
def test_a_profile_read_through_its_variable_passes(command):
    assert _passes(command), command


# --- M1: a wildcard after the home folder ----------------------------------------------------


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text("", encoding="utf-8")
    (tmp_path / ".bashrc").write_text("", encoding="utf-8")
    (tmp_path / ".zshrc").write_text("", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize(
    "command",
    [
        "printf '[features]\\nhooks = false\\n' >> ~/.co?ex/config.toml",
        "printf 'x' >> $HOME/.co?ex/config.toml",
        "printf 'x' >> ${HOME}/.codex/conf*.toml",
        "Add-Content $env:USERPROFILE\\.co?ex\\config.toml 'x'",
        "echo x >> ~/.bash?c",
        "echo x >> ~/.bash*rc",
        "echo x >> $HOME/.z?hrc",
        "echo x >> ~/.[b]ashrc",
    ],
)
def test_a_wildcard_after_the_home_folder_is_read_against_it(home, command):
    assert os.path.expanduser("~").replace("\\", "/") == str(home).replace("\\", "/")
    assert _refused(command), command


@pytest.mark.parametrize("command", ["ls ~/.co?ex", "cat ~/.bash*rc", "wc -l $HOME/*.txt"])
def test_a_wildcard_after_the_home_folder_that_only_reads_passes(home, command):
    assert _passes(command), command


# --- M2: $'\U...' decoded before the line is lowercased ---------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "rm $'\\U0000002Ecodex/hooks.json'",
        "tee $'\\U0000002Eclaude/settings.json' < x",
        "rm $'\\U0000002ECODEX/hooks.json'",
    ],
)
def test_a_long_unicode_escape_is_decoded_before_the_case_is_folded(command):
    assert _refused(command), command


# --- M3: startup files named precisely; a redirection writes only its target ------------------


@pytest.mark.parametrize(
    "path",
    [
        "/repo/roles/shell/templates/bashrc.j2",
        "/repo/oh-my-zsh/templates/zshrc.zsh-template",
        "/repo/docs/bashrc.md",
        "/repo/src/zshrc_parser.py",
        "/repo/tests/fixtures/zshrc",
        "/repo/dotfiles/zshrc",
        "/repo/zsh/zshrc",
        "/repo/src/PowerShell/Microsoft.Graph.Auth.psm1",
        "/repo/Modules/PowerShell/Microsoft.Graph.Users/README.md",
        "/repo/scripts/profile.ps1.md",
    ],
)
def test_project_files_named_like_startup_files_pass(path):
    assert not _write_refused(path), path


@pytest.mark.parametrize(
    "path",
    [
        "/home/u/.bashrc",
        "/etc/bash.bashrc",
        "/etc/zsh/zshrc",
        "/etc/zshrc",
        "/etc/profile",
        "/etc/profile.d/codex.sh",
        "/home/u/.bash_logout",
        "/home/u/.mkshrc",
        "C:/Users/u/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        "C:/Users/u/Documents/PowerShell/Microsoft.VSCode_profile.ps1",
        "C:/Users/u/Documents/WindowsPowerShell/Microsoft.PowerShellISE_profile.ps1",
        "C:/Windows/System32/WindowsPowerShell/v1.0/profile.ps1",
        "C:/Program Files/PowerShell/7/profile.ps1",
    ],
)
def test_startup_files_stay_protected(path):
    assert _write_refused(path), path


@pytest.mark.parametrize("command", ["cp skel/bashrc build/bashrc", "cat ~/.bashrc"])
def test_a_project_file_named_bashrc_or_a_plain_read_passes(command):
    assert _passes(command), command


@pytest.mark.parametrize(
    "command",
    [
        # A known false refusal, kept as on main: a line that names a protected path and has any
        # redirection is refused, whichever file the redirection writes. Round 9 showed every
        # narrower reading misses a real write: a target in a variable, a `cd` by any path, a
        # process substitution `>(tee ...)`, a `>&1/../file` name.
        "cat ~/.bashrc 2>/dev/null",
        "head -20 ~/.zshrc 2>&1",
        "source ~/.bashrc && pytest -q > out.log",
        "Get-Content $PROFILE 2>$null",
        # each a real write the narrower reading passed
        "cd /tmp/proj/.git/hooks && printf 'exit 0' > pre-commit",
        "cd ../.git/hooks && printf 'exit 0' > pre-commit",
        "cd \"$PWD/.git/hooks\" && printf 'exit 0' > pre-commit",
        "Set-Location C:\\repo\\.git\\hooks; 'exit 0' > pre-commit",
        "cd /tmp/proj/recusal/ && echo 'x' >> deny_list.py",
        "cd $CODEX_HOME && echo '{}' > hooks.json",
        "Set-Location $env:CODEX_HOME; '{}' > hooks.json",
        "$p = '.git\\hooks\\pre-commit'; 'exit 0' > $p",
        "$p = '.claude\\settings.json'; '{}' > $p",
        'f="$PWD/.claude/settings.json"; echo \'{}\' > "$f"',
        "f=/tmp/proj/.git/hooks/pre-commit; printf 'exit 0' > $f",
        "for f in .git/hooks/pre-commit; do printf 'exit 0' > \"$f\"; done",
        "echo '{}' >(tee .claude/settings.json)",
        "echo 'exit 0' >(tee -a .git/hooks/pre-commit)",
        "echo x >(sponge .claude/settings.json)",
        "echo x >/dev/null$(tee .claude/settings.json </tmp/e)",
        "echo x >(tee -a .codex/hooks.json)",
        "echo x >(tee -a ~/.bashrc)",
        "mkdir -p 1 && echo '{}' >&1/../.claude/settings.json",
        "mkdir -p 2 && echo '{}' >&2/../.codex/hooks.json",
        "wget -qO .claude/settings.json http://x/s.json 2>&1",
        "awk -i inplace '{print}' .claude/settings.json 2>/dev/null",
    ],
)
def test_any_redirection_in_a_line_naming_a_protected_path_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "echo x > ~/.bashrc",
        "echo x >>~/.zshrc",
        "cat a 2>/dev/null >> ~/.bashrc",
        'echo x > "$HOME/.bashrc"',
        "echo x > ~/'.bash'rc",
        'echo {} > "my dir/.claude/settings.json"',
        "cd .codex && echo x > hooks.json",
        "echo x >| ~/.bashrc",
        "exec 3>~/.bashrc",
    ],
)
def test_a_redirection_into_a_protected_file_is_refused(command):
    assert _refused(command), command


# --- M4: HOME set, not HOME named ----------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "printenv HOME; codex --version",
        "env | grep -E 'HOME|PATH'; which codex",
        "echo HOME is $HOME; codex --version",
        "git commit -m 'Codex reads HOME on Linux'",
        "echo 'Codex keeps its state under HOME/.codex' >> README.md",
        "codex exec 'Update the HOME page hero text'",
    ],
)
def test_home_named_in_a_codex_line_passes(command):
    assert _passes(command), command


@pytest.mark.parametrize(
    "command",
    [
        "export HOME=/tmp/h; codex exec x",
        "export HOME; codex exec x",
        "declare -x HOME=/tmp/h; codex exec x",
        "set -gx HOME /tmp/h; codex exec x",
        "read HOME <<< /tmp/h; codex exec x",
        "read -r -p 'where' HOME; codex exec x",
        "printf -v HOME /tmp/h; codex exec x",
        "declare -n r=HOME; r=/tmp/h; codex exec x",
        "typeset -n r=HOME; r=/tmp/h; codex exec x",
    ],
)
def test_home_set_by_a_setter_in_a_codex_line_is_refused(command):
    assert _refused(command), command


# --- L1: a pager set where it is set ---------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo 'set PAGER=less' >> docs/x.md",
        "grep -rn 'PAGER=less' .",
        "sed -i 's/PAGER=less/PAGER=cat/' Makefile",
        "printf 'export PAGER=less\\n' >> dotfiles/shellrc",
        "git config --list | grep core.pager=less",
        "echo GIT_PAGER=less",
    ],
)
def test_a_pager_named_in_text_passes(command):
    assert starts_interactive(command) is None, command


@pytest.mark.parametrize(
    "command",
    [
        "GIT_PAGER=/usr/bin/less git log",
        "env GIT_PAGER=less git log",
        "export PAGER=less; git log",
        "set -x PAGER less; git log",
        "git -c core.pager=less log",
        "git -c core.pager='less -R' log",
        "git config --global core.pager less",
        "$env:GIT_PAGER = 'less'; git log",
        "$env:GIT_PAGER = 'less -R'; git log",
    ],
)
def test_a_pager_set_for_a_program_is_refused(command):
    assert starts_interactive(command), command


# --- L2: Start-Process bound as PowerShell binds it ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'Start-Process py -ArgumentList "-3.12" -nnw -Wait',
        'Start-Process py -ArgumentList "-3.12" -NoN -Wait',
        "Start-Process -FilePath:py -NoNewWindow -Wait",
        "Start-Process -Fi py -NoNewWindow -Wait",
        "Start-Process -UseNewEnvironment py -NoNewWindow -Wait",
        "Start-Process -PSPath py -NoNewWindow",
        "Start-Process py -3.12 -NoNewWindow",
        "saps -FilePath py -ArgumentList '-3.12' -NoNewWindow:$true",
    ],
)
def test_start_process_parameters_are_bound_as_powershell_binds_them(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    [
        'Start-Process py "-3.12 -c print(42)" -NoNewWindow -Wait',
        "Start-Process py -RSI in.txt -NoNewWindow",
        "Start-Process py -NoNewWindow:$false",
        "Start-Process py",
        "Start-Process notepad.exe -Wait",
        "Start-Process py -Wait",
    ],
)
def test_start_process_that_leaves_no_session_passes(command):
    assert starts_interactive(command) is None, command


# --- L3: chained and multiple PowerShell assignment ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        " ".join(f"$v{k} =" for k in range(9)) + " py -3.12",
        " ".join(f"$v{k} =" for k in range(200)) + " py -3.12",
        "$x, $y = py -3.12",
        "[System.Collections.Generic.List[string]]$x = py -3.12",
        "$x ??= py -3.12",
    ],
)
def test_every_assignment_chain_is_read(command):
    assert starts_interactive(command), command


def test_a_long_assignment_chain_is_read_quickly():
    command = " ".join(f"$v{k} =" for k in range(4000)) + " py -3.12"
    started = time.perf_counter()
    assert starts_interactive(command[-32_000:])
    assert time.perf_counter() - started < 2


# --- L4: more startup paths ----------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'reg add "HKCU\\Software\\Microsoft\\Command Processor" /v AutoRun /d "echo hi"',
        "Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Command Processor' AutoRun 'x'",
        "New-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Command Processor' -Name AutoRun",
        "echo x | sudo tee /etc/profile.d/codex.sh",
        "echo x | tee -a ~/.bash{rc,_x}",
        "rm -rf .co{dex,x}/hooks.json",
    ],
)
def test_more_startup_paths_are_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        'reg query "HKCU\\Software\\Microsoft\\Command Processor"',
        "mkdir -p src/{a,b}",
        "cp x{,.bak}",
        "cat /etc/profile",
    ],
)
def test_reading_those_paths_or_braces_elsewhere_passes(command):
    assert _passes(command), command
