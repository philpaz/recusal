"""Review round fourteen of the Codex hook: `apply_patch` wherever a program can start it,
every word of a change of folder, a network path however it is written long, dot names as
the shell that runs the line reads them, and a word read once per line."""

import os
import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".claude").mkdir()
    return tmp_path


# --- 1: `apply_patch` started from any position ------------------------------------------


@pytest.mark.parametrize(
    "prefix",
    [
        "time",
        "exec",
        "env",
        "command",
        "nohup",
        "nice",
        "timeout 9",
        "!",
        "X=1",
        "sudo",
        "bash -c '",
        'sh -c "',
        "cmd /c",
        "xargs -0 -a ../p.txt",
        "Start-Process",
    ],
)
def test_a_patch_started_by_another_program_in_a_control_folder_is_refused(prefix):
    for policy in (deny_list_policy(), deny_list_policy(patch_tool=True)):
        assert policy("Bash", {"command": f"cd .codex && {prefix} apply_patch < ../p.txt"}), prefix


# --- 2: every word of a change of folder -------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        "Set-Location -Path:.codex",
        "Set-Location -LiteralPath:.codex",
        "Set-Location -Path:'.codex'",
        "cd -Path:.codex",
        "sl -LiteralPath:.codex",
        "Push-Location -Path:.codex",
        "Push-Location -StackName s .codex",
        "pushd -StackName s .codex",
    ],
)
def test_a_powershell_change_of_folder_by_option_value_is_read(change):
    patch = "@'\n*** Begin Patch\n*** Update File: hooks.json\n@@\n-a\n+b\n*** End Patch\n'@ | apply_patch"
    assert _refused(f"{change}\n{patch}"), change
    assert _refused(f"{change}\nRemove-Item hooks.json"), change


def test_the_folder_of_each_reading_is_found():
    assert ".codex" in deny_list._cd_targets("Set-Location -Path:.codex")
    assert ".codex" in deny_list._cd_targets("Push-Location -StackName s .codex")
    assert ".codex" in [m.group(2) for m in deny_list._CD.finditer("sl -LiteralPath:'.codex'")]
    # a quoted value with a blank: only the shell's reading of the words has it whole
    assert "a b/.codex" in deny_list._cd_targets('cd -LiteralPath:"a b/.codex"')


def test_a_change_into_an_ordinary_folder_passes():
    for command in ("cd src && rm build.log", "Set-Location -Path:src; Remove-Item x.log"):
        assert _passes(command), command


# --- 3: a network path written long -----------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "\\\\?\\\\\\203.0.113.9\\share\\*",
        "\\\\.\\\\\\203.0.113.9\\share\\*",
        "\\\\?\\\\\\203.0.113.9\\share\\abc~1",
        "//?///203.0.113.9/share/abc~1",
        "\\\\.\\GLOBALROOT\\Device\\Mup\\203.0.113.9\\share\\abc~1",
        "\\\\?\\Volume{0}\\203.0.113.9\\*",
    ],
)
def test_no_long_spelling_of_a_network_path_is_read(path, monkeypatch):
    touched = []
    for name in ("realpath", "exists", "lexists", "isdir"):
        real = getattr(deny_list.os.path, name)

        def spy(*args, _real=real, **kwargs):
            touched.append(str(args[0]) if args else "")
            return _real(*args, **kwargs)

        monkeypatch.setattr(deny_list.os.path, name, spy)
    real_scandir = deny_list.os.scandir

    def scandir(p="."):
        touched.append(str(p))
        return real_scandir(p)

    monkeypatch.setattr(deny_list.os, "scandir", scandir)
    deny_list_policy()("Bash", {"command": f"type {path}"})
    assert not [t for t in touched if "203.0.113.9" in t], touched


def test_a_local_path_written_long_is_still_read():
    assert not deny_list._reaches_network("\\\\?\\C:\\Users\\x\\*")
    assert not deny_list._reaches_network("//./c:/x")
    assert deny_list._reaches_network("\\\\?\\\\\\host\\s")


# --- 4: dot names, as the shell reads them ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp * dest/",
        "cp -r * dest/",
        "cp -r */ dest/",
        "cp ./* dest/",
        "mv * dest/",
        "rm -f *",
        "cp ?????? dest/",
    ],
)
def test_bash_wildcards_skip_dot_names(project, command, monkeypatch):
    # bash and zsh never reach `.git` or `.codex` with these (Git Bash, round 14)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    (project / "src").mkdir()
    (project / "a.txt").write_text("x")
    assert _passes(command), command


@pytest.mark.parametrize("command", ["rm -f .c*x/hooks.json", "cp evil .*/hooks.json"])
def test_a_dot_wildcard_still_reaches_a_dot_folder_under_bash(project, command, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(command), command


def test_windows_reads_dot_names_as_powershell():
    assert deny_list._DOT_NAMES_MATCH is (os.name == "nt")


# --- 5: a word read once per line -------------------------------------------------------


def test_many_repeated_wildcards_are_judged_quickly(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for i in range(500):
        (tmp_path / f"f{i}.txt").write_text("x")
    calls = []
    real = deny_list.os.path.realpath
    monkeypatch.setattr(
        deny_list.os.path, "realpath", lambda p, *a, **k: calls.append(p) or real(p, *a, **k)
    )
    globs = []
    real_glob = deny_list._bounded_glob
    monkeypatch.setattr(
        deny_list, "_bounded_glob", lambda *a, **k: globs.append(a[0]) or real_glob(*a, **k)
    )
    started = time.perf_counter()
    assert _passes("ls " + " ".join(["*"] * 200) + " " + " ".join(["f*"] * 200))
    # the same word read once, not once for every one of its 200 times
    assert len(globs) <= 4, len(globs)
    # each of the 500 names resolved once, not once for every word that reaches it
    assert len(calls) <= 1000, len(calls)
    assert time.perf_counter() - started < 20
