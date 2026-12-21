"""Review round fifteen of the Codex hook: the `\\??\\` spelling of a path, a volume by its
own name, bash's switches that make a wildcard reach dot names, a backslash escape, a change
of folder inside another word, and modules that compile without a warning."""

import os
import pathlib
import warnings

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
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    return tmp_path


def _spy_disk(monkeypatch):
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
    return touched


# --- 1: `\??\` --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "\\??\\UNC\\203.0.113.9\\share\\abc~1",
        "\\??\\unc/203.0.113.9/share/abc~1",
        "/??/UNC/203.0.113.9/share/abc~1",
        "\\??\\UNC\\203.0.113.9\\share\\*",
    ],
)
def test_the_nt_spelling_of_a_network_path_is_never_read(path, monkeypatch):
    touched = _spy_disk(monkeypatch)
    deny_list_policy()("Bash", {"command": f"type {path}"})
    assert not [t for t in touched if "203.0.113.9" in t], touched


def test_the_nt_spelling_of_a_drive_is_read():
    assert not deny_list._reaches_network("\\??\\C:\\Users")
    assert deny_list._reaches_network("\\??\\UNC\\host\\s")


# --- 2: a volume by its own name --------------------------------------------------------


def _volume_of_this_drive():
    import ctypes

    buffer = ctypes.create_unicode_buffer(64)
    drive = os.path.splitdrive(os.getcwd())[0] + "\\"
    kernel32 = getattr(ctypes, "windll").kernel32
    assert kernel32.GetVolumeNameForVolumeMountPointW(drive, buffer, len(buffer))
    return buffer.value  # \\?\Volume{...}\


@pytest.mark.skipif(os.name != "nt", reason="a volume's own name is Windows'")
def test_a_wildcard_under_a_volume_name_is_read_on_its_drive(project):
    volume = _volume_of_this_drive()
    rest = str(project)[3:]  # past `C:\`
    for tail in ("\\.c?dex\\hooks.json", "\\.g?t\\hooks\\pre-commit"):
        assert _refused(f"Remove-Item {volume}{rest}{tail}"), tail
    assert _passes(f"Get-ChildItem {volume}{rest}\\*.txt")


def test_a_wildcard_under_a_device_path_not_read_is_refused():
    findings = deny_list_policy()(
        "Bash", {"command": "Remove-Item \\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\x\\.c?dex\\h"}
    )
    assert [f.check for f in findings] == ["too_many_names"]
    findings = deny_list_policy()("Bash", {"command": "Remove-Item \\\\?\\Volume{0}\\x\\*"})
    assert [f.check for f in findings] == ["too_many_names"]


def test_a_network_wildcard_is_still_not_read_and_not_refused():
    assert _passes("dir \\\\203.0.113.9\\share\\*.txt")
    assert _passes("dir \\\\?\\UNC\\203.0.113.9\\share\\*.txt")


# --- 3: bash's switches and a backslash escape ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "shopt -s dotglob; rm -f ?codex/hooks.json",
        "GLOBIGNORE=x; rm -f *codex/hooks.json",
        "GLOBIGNORE=x rm -f *codex/hooks.json",
        "setopt globdots; rm -f *codex/hooks.json",
        "setopt glob_dots; rm -f *codex/hooks.json",
        "shopt -s dotglob; rm -f ?git/hooks/pre-commit",
        "shopt -s dotglob; cp evil.json ?claude/settings.json",
        "rm -f *codex(D)/hooks.json",
    ],
)
def test_a_dot_switch_makes_a_wildcard_reach_dot_names(project, command, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(command), command


@pytest.mark.parametrize("command", ["rm -f .\\c?dex/hooks.json", "rm -f \\.c?dex/hooks.json"])
def test_an_escaped_dot_reaches_the_dot_folder(project, command, monkeypatch):
    for dots in (False, True):
        monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", dots)
        assert _refused(command), (command, dots)


def test_without_a_switch_bash_wildcards_still_skip_dot_names(project, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    (project / "src").mkdir()
    assert _passes("cp * dest/")
    assert _passes("shopt -s nullglob; cp * dest/")


# --- 4: a change of folder inside another word ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "grep -sL TODO --exclude-dir .git -r . > files.txt",
        "grep -rln TODO --exclude-dir .git src | xargs sed -i s/a/b/",
    ],
)
def test_a_change_of_folder_word_inside_another_word_is_not_one(command):
    assert _passes(command), command


@pytest.mark.parametrize(
    "command",
    [
        "cd .claude && rm settings.json",
        "x-cd .claude && rm settings.json",
        "sl .codex; rm hooks.json",
    ],
)
def test_a_change_of_folder_into_a_control_folder_is_refused(command):
    # `x-cd .claude`: main's rule, kept as main wrote it
    assert _refused(command), command


# --- 5: modules that compile without a warning ------------------------------------------


def test_every_module_compiles_without_a_warning():
    root = pathlib.Path(deny_list.__file__).parent
    for path in sorted(root.glob("*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            compile(path.read_bytes(), str(path), "exec")
