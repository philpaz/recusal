"""Review round thirteen of the Codex hook: PowerShell's wildcards, `site-packages` without
its `/`, a change of folder with options, a network path written long, the Codex allowlist
gate's own tools, and what the defaults keep as main had it."""

import pytest

from recusal import codex, deny_list
from recusal.claude_code import CODEX_ALLOWLIST_READ_ONLY_TOOLS, allowlist_policy
from recusal.deny_list import deny_list_policy

PATCH = "*** Begin Patch\n*** Update File: hooks.json\n@@\n-a\n+b\n*** End Patch"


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
    return tmp_path


# --- 1: PowerShell's wildcards match dot names ------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Set-Content -Path ?codex\\hooks.json -Value '{}'",
        "Set-Content -Path *\\hooks.json -Value '{}'",
        "'{}' > ?codex\\hooks.json",
        "Remove-Item ?git\\hooks\\pre-commit",
        "Clear-Content *\\hooks.json",
    ],
)
def test_a_powershell_wildcard_reaches_a_dot_folder(project, command, monkeypatch):
    # as on Windows, where PowerShell is Codex's shell (round 14: elsewhere, bash's rule)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    assert _refused(command), command


def test_ordinary_wildcards_in_a_repository_pass(project):
    (project / "src").mkdir()
    (project / "a.log").write_text("x")
    for command in ("ls *", "cat *.log", "grep -n x src/*", "wc -l *"):
        assert _passes(command), command


# --- 2: site-packages without its `/` ---------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp evil.pth /usr/lib/python3/dist-packages",
        "cp evil.pth C:/Python312/Lib/site-packages",
        "Copy-Item evil.pth -Destination C:\\Python312\\Lib\\site-packages",
        "mv evil.pth ~/.local/lib/python3.12/site-packages",
        "install -m 644 evil.pth /usr/lib/python3/dist-packages",
    ],
)
def test_a_copy_into_site_packages_without_its_slash_is_refused(command):
    assert _refused(command), command


def test_a_wildcard_keeps_its_trailing_slash(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".venv" / "Lib" / "site-packages").mkdir(parents=True)
    for command in (
        "cp evil.pth .venv/Lib/site?packages/",
        "cp evil.pth .venv/Lib/site*/",
    ):
        assert _refused(command), command
    # the slash itself, where only a name with it is protected
    assert deny_list._bounded_glob(".venv/Lib/site*/", [100]) == [".venv/Lib/site-packages/"]


@pytest.mark.parametrize(
    "command",
    [
        "cp evil.fish ~/.config/fish/conf.d",
        "Copy-Item evil.fish $HOME\\.config\\fish\\conf.d",
        "mv evil.fish .config/fish/conf.d",
    ],
)
def test_a_copy_into_fishs_start_folder_without_its_slash_is_refused(command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "pip install requests",
        "ls .venv/lib/python3.12/site-packages",
        "npm install",
        "cp site-packages-report.txt out/",
    ],
)
def test_ordinary_package_work_passes(command):
    assert _passes(command), command


# --- 3: a change of folder with options -------------------------------------------------


@pytest.mark.parametrize(
    "change",
    ["cd -P .codex &&", "cd -L .codex &&", "cd -- .codex &&", "Set-Location -PassThru .codex;"],
)
def test_a_patch_after_a_change_of_folder_with_options_is_refused(project, change):
    assert _refused(f"{change} apply_patch <<'EOF'\n{PATCH}\nEOF"), change


@pytest.mark.parametrize("change", ["cd -P .git &&", "Set-Location -Pa .git;"])
def test_a_write_after_a_change_of_folder_with_options_is_refused(change):
    assert _refused(f"{change} rm hooks/pre-commit"), change


def test_options_are_skipped_to_the_folder():
    assert deny_list._cd_targets("cd -P x && ls") == ["x", "x"]
    assert deny_list._cd_targets("cd - && ls") == []


# --- 4: a network path written long -----------------------------------------------------


def test_a_long_network_path_is_never_read(monkeypatch):
    touched = []
    for name in ("realpath", "exists", "lexists", "isdir"):
        real = getattr(deny_list.os.path, name)

        def spy(*args, _real=real, _name=name, **kwargs):
            touched.append(str(args[0]) if args else "")
            return _real(*args, **kwargs)

        monkeypatch.setattr(deny_list.os.path, name, spy)
    real_scandir = deny_list.os.scandir

    def scandir(path="."):
        touched.append(str(path))
        return real_scandir(path)

    monkeypatch.setattr(deny_list.os, "scandir", scandir)
    for line in (
        "type \\\\?\\UNC\\203.0.113.9\\share\\abc~1",
        "type \\\\.\\UNC\\203.0.113.9\\share\\abc~1",
        "type //?/UNC/203.0.113.9/share/abc~1",
        "dir \\\\?\\UNC\\203.0.113.9\\share\\*",
    ):
        deny_list_policy()("Bash", {"command": line})
    assert not [t for t in touched if "203.0.113.9" in t], touched


# --- 5: the Codex allowlist gate passes Codex's tools that write nothing -----------------


@pytest.mark.parametrize("tool", ["update_plan", "view_image", "request_user_input", "spawn_agent"])
def test_the_codex_allowlist_passes_tools_that_write_nothing(tool, tmp_path):
    policy = allowlist_policy(
        writable_root=str(tmp_path),
        read_only_tools=CODEX_ALLOWLIST_READ_ONLY_TOOLS,
        patch_tool=True,
    )
    assert policy(tool, {"plan": [], "path": "x.png", "message": "hi"}) == []
    # the default allowlist lists none of them, as main did
    assert allowlist_policy(writable_root=str(tmp_path))(tool, {})


def test_the_codex_allowlist_gate_names_them(tmp_path):
    source = codex.gate_source("allowlist", str(tmp_path))
    assert "read_only_tools=CODEX_ALLOWLIST_READ_ONLY_TOOLS" in source
    compile(source, "gate.py", "exec")


# --- 6: the default reads a tool named apply_patch as main did ---------------------------


@pytest.mark.parametrize(
    "tool_input",
    [
        {"command": "ls -la"},
        {"type": "create_file", "path": "notes.md", "diff": "+hello"},
        {"patch": "--- a/x\n+++ b/x\n"},
    ],
)
def test_the_default_passes_what_main_passed(tool_input):
    assert deny_list_policy()("apply_patch", tool_input) == []


def test_the_codex_gate_refuses_text_that_is_no_patch():
    findings = deny_list_policy(patch_tool=True)("apply_patch", {"command": "ls -la"})
    assert [f.check for f in findings] == ["patch_unreadable"]


# --- 7: many short wildcard words are ordinary ------------------------------------------


def test_many_index_words_pass(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    body = "\n".join(f"x{i} = data[{i % 10}]" for i in range(260))
    assert _passes(f"cat > calc.py <<'EOF'\n{body}\nEOF")


def test_each_folder_is_read_once_in_a_line(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for i in range(40):
        (tmp_path / f"f{i}.txt").write_text("x")
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 100)
    # 30 different words over a folder of 40 would read 1,200 entries; read once, 40
    assert _passes("echo " + " ".join(f"f{i}*.txt" for i in range(30)))


# --- 8: `apply_patch` named, not run ----------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # round 14: named beside a protected path it is a write again (any position can run
        # it); named elsewhere it is a read
        "grep -n apply_patch src/app.py",
        "rg apply_patch docs/",
        "git log -S apply_patch -- src/",
    ],
)
def test_naming_apply_patch_is_a_read(command):
    assert _passes(command), command


@pytest.mark.parametrize(
    "command",
    [
        "cd .codex && apply_patch < ../fix.patch",
        "cd .codex; apply_patch < ../fix.patch",
        "if true; then cd .codex; apply_patch < x; fi",
        "if cd .codex; then apply_patch < x; fi",
        "for f in a; do cd .codex && apply_patch < $f; done",
    ],
)
def test_running_apply_patch_in_a_control_folder_is_refused(command):
    assert _refused(command), command


# --- 9: PowerShell's argument array -----------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "& codex @('--disable','hooks') exec x",
        "Start-Process codex -ArgumentList '--disable','hooks','exec','x'",
        'codex @("--disable", "codex_hooks") exec x',
    ],
)
def test_hooks_off_in_an_argument_array_is_refused(command):
    assert _refused(command), command
