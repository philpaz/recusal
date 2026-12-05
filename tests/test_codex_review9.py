"""Review round nine of the Codex hook: each case is a finding the review showed, or the
ordinary work that must keep passing beside it."""

import time

import pytest

from recusal._sessions import starts_interactive
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


# --- F5: HOME by every setter ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for HOME in /tmp/x; do codex exec hi; done",
        "select HOME in /tmp/x; do codex exec hi; break; done <<< 1",
        "declare -gn r=HOME; r=/tmp/x; codex exec hi",
        "declare -n -g r=HOME; r=/tmp/x; codex exec hi",
        "typeset -nx r=HOME; r=/tmp/x; codex exec hi",
        "printf -vHOME %s /tmp/x; codex exec hi",
        "set -x HOME /tmp/x; codex exec hi",
    ],
)
def test_home_set_by_any_setter_in_a_codex_line_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "codex exec 'set HOME in the docs'",
        "codex exec 'for HOME users, read the guide'",
        "declare -n r=HOMEDIR; codex --version",
        "for h in $HOME/a; do codex --version; done",
    ],
)
def test_home_named_in_text_in_a_codex_line_passes(command):
    assert _passes(command), command


def test_the_nameref_setter_reads_a_long_option_quickly():
    command = "declare -" + "n" * 4000 + " r=HOME; codex"
    started = time.perf_counter()
    _refused(command[:4090])
    assert time.perf_counter() - started < 1


# --- F6: Codex's folder in its other spellings ------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Set-Content ${env:CODEX_HOME}\\hooks.json '{}'",
        "Remove-Item ${env:CODEX_HOME}\\hooks.json",
        "'{}' > ${env:CODEX_HOME}\\hooks.json",
        "echo '{}' > ${CODEX_HOME:-$HOME/.codex}/hooks.json",
        "rm -f ${CODEX_HOME%/}/hooks.json",
        "echo '[features]' >> \"${CODEX_HOME:?}/config.toml\"",
    ],
)
def test_codex_home_in_its_other_spellings_is_protected(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command", ["ls ${CODEX_HOME:-$HOME/.codex}", "cat ${env:CODEX_HOME}\\config.toml"]
)
def test_reading_codex_home_in_its_other_spellings_passes(command):
    assert _passes(command), command


# --- F7: Set-ItemProperty's alias --------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "sp 'HKCU:\\Software\\Microsoft\\Command Processor' AutoRun 'C:\\t\\x.cmd'",
        "sp .claude/settings.json IsReadOnly $false",
    ],
)
def test_set_item_property_by_its_alias_is_a_write(command):
    assert _refused(command), command


# --- F9: Start-Process as PowerShell 5.1 binds it -----------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Start-Process \u2013NoNewWindow bash",
        "Start-Process \u2014NoNewWindow \u2013FilePath bash",
        "Start-Process -NoNewWindow -c x bash",
        "Start-Process -NoNewWindow -ProgressAction SilentlyContinue bash",
    ],
)
def test_start_process_dashes_and_parameters_bind_as_powershell_binds_them(command):
    assert starts_interactive(command), command


@pytest.mark.parametrize(
    "command",
    ["Start-Process \u2013NoNewWindow bash \u2013ArgumentList 'x.sh'", "Start-Process bash"],
)
def test_start_process_with_a_script_or_a_window_passes(command):
    assert starts_interactive(command) is None, command
