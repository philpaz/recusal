"""Review round twelve of the Codex hook: what the Codex gate relaxes stays the Codex gate's,
and the new readings see what a shell sees."""

import io
import json
import os
import time

import pytest

from recusal import codex, deny_list
from recusal.claude_code import allowlist_policy
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

PATCH = "*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** End Patch\n"


def _refused(command):
    return bool(deny_list_policy()("Bash", {"command": command}))


def _passes(command):
    return deny_list_policy()("Bash", {"command": command}) == []


def _codex_policy():
    return deny_list_policy(read_only_tools=CODEX_READ_ONLY_TOOLS, patch_tool=True)


# --- 6: the defaults are main's; the Codex gate sets its own ---------------------------------


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("view_image", {"path": ".claude/settings.json"}),
        ("spawn_agent", {"message": "delete .git/hooks/pre-commit"}),
        ("request_user_input", {"question": "write .claude/settings.json"}),
        ("update_plan", {"plan": [{"step": "edit .git/hooks/pre-commit"}]}),
    ],
)
def test_the_default_list_reads_these_tools_as_main_did(tool, tool_input):
    assert deny_list_policy()(tool, tool_input), tool
    assert _codex_policy()(tool, tool_input) == [], tool


@pytest.mark.parametrize(
    "text", ["rm -rf ~", "echo x > .claude/settings.json", PATCH.replace("+hello", "+rm -rf ~")]
)
def test_the_default_policy_reads_an_apply_patch_command_as_main_did(text):
    assert deny_list_policy()("apply_patch", {"command": text}), text


def test_the_codex_policy_refuses_text_that_is_no_patch():
    findings = _codex_policy()("apply_patch", {"command": "rm -rf ~"})
    assert findings and findings[0].check == "patch_unreadable"


def test_the_default_allowlist_does_not_list_apply_patch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    root = str(tmp_path)
    assert allowlist_policy(writable_root=root)("apply_patch", {"command": PATCH})
    assert (
        allowlist_policy(writable_root=root, patch_tool=True)("apply_patch", {"command": PATCH})
        == []
    )


def test_the_codex_gate_sets_its_own_tools_and_patch_reading():
    source = codex.gate_source()
    assert "read_only_tools=CODEX_READ_ONLY_TOOLS" in source and "patch_tool=True" in source
    allow = codex.gate_source("allowlist", os.path.abspath(os.sep))
    assert "patch_tool=True" in allow


def test_the_codex_policy_lets_a_sub_agent_prompt_through(tmp_path):
    event = {
        "session_id": "s",
        "turn_id": "t",
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "tool_name": "spawn_agent",
        "tool_input": {"message": "explain .codex/hooks.json"},
        "tool_use_id": "u",
    }
    out = io.StringIO()
    code = codex.run_codex_hook(
        _codex_policy(), stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=io.StringIO()
    )
    assert code == 0, out.getvalue()


# --- F1: a wildcard word with quotes, or bash's classes -------------------------------------


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".codex" / "config.toml").write_text("")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    return tmp_path


@pytest.mark.parametrize(
    "command",
    [
        "echo '{}' > .c*x\"/hooks.json\"",
        "echo '{}' > \".\"c*x/hooks.json",
        "echo '{}' > .[^x]odex/hooks.json",
        "echo '{}' > .[[:alpha:]]odex/hooks.json",
        "printf '[features]\\nhooks = false\\n' >> .c*x/\"\"config.toml",
        "tee .c?dex'/hooks.json'",
        'Set-Content .c*x/"hooks.json" x',
        'echo x > .cl*e"/settings.json"',
    ],
)
def test_a_quoted_or_classed_wildcard_reaches_the_protected_name(project, command):
    assert _refused(command), command


def test_a_quoted_wildcard_after_the_home_folder(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "config.toml").write_text("")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(tmp_path)
    for command in (
        'printf x >> "$HOME"/.co?ex/config.toml',
        'printf x >> "${HOME}"/.co?ex/config.toml',
        'printf x >> ~/"".co?ex/config.toml',
    ):
        assert _refused(command), command


def test_bash_classes_read_as_fnmatch_ranges():
    assert deny_list._bash_pattern(".[^x]odex") == ".[!x]odex"
    assert deny_list._bash_pattern(".[[:alpha:]]odex") == ".[a-zA-Z]odex"
    assert deny_list._bash_pattern("[[:nonesuch:]]") == "[\x01-\U0010ffff]"


# --- F2: the word budget refuses; every name kept --------------------------------------------


@pytest.mark.parametrize("pad", ["[ ", "x~1 "])
def test_a_name_behind_many_cheap_words_is_refused(project, pad):
    line = "echo " + pad * 256 + "; rm .c*x/hooks.json"
    findings = deny_list_policy()("Bash", {"command": line})
    assert findings, pad


def test_a_name_behind_decoy_folders_is_refused(project):
    for i in range(64):
        (project / f".a{i:02d}" / "hooks").mkdir(parents=True)
    assert _refused("rm .*/hooks*")


def test_a_short_name_is_guessed_past_the_budget_too(project):
    line = "echo " + "x~1 " * 256 + "; Remove-Item CODEX~9\\hooks.json"
    assert _refused(line)


# --- F3: a patch applied in a control folder after any change of folder ----------------------


@pytest.mark.parametrize(
    "command",
    [
        "cd .c*x; apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: hooks.json\n@@\n-a\n+b\n*** End Patch\nEOF",
        'Set-Location .codex; apply_patch "*** Begin Patch\n*** Update File: hooks.json\n@@\n-a\n+b\n*** End Patch"',
        'sl .codex; apply_patch "x"',
        'Push-Location .codex; apply_patch "x"',
        "cd .codex && apply_patch < ../fix.patch",
        'cd .codex && apply_patch "$(cat ../fix.patch)"',
    ],
)
def test_a_patch_applied_in_a_control_folder_is_refused(project, command):
    assert _refused(command), command


@pytest.mark.parametrize(
    "change", ["sl ./x/../.git", "Set-Location -Path ./x/../.git", "Push-Location ./x/../.git"]
)
def test_a_patch_is_read_under_a_powershell_change_of_folder(project, change):
    # neither the line nor the patch names `.git/hooks`: only the folder the patch runs in does
    patch = "*** Begin Patch\n*** Update File: hooks/pre-commit\n@@\n-a\n+b\n*** End Patch"
    assert _refused(f'{change}; apply_patch "{patch}"'), change


def test_a_patch_applied_in_a_project_folder_passes(project):
    (project / "src").mkdir()
    assert _passes("cd src && apply_patch < ../fix.patch")


# --- F4: a `..` after a folder name with a blank ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo '{}' > \".codex/a b/../hooks.json\"",
        "echo '{}' > .codex/a\\ b/../hooks.json",
        'Set-Content ".codex/a b/../hooks.json" x',
    ],
)
def test_a_dot_dot_after_a_name_with_a_blank_is_folded(command):
    assert _refused(command), command


# --- F5: a link reached by a wildcard --------------------------------------------------------


def test_a_link_named_like_a_control_folder_is_read_by_its_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cfgstore").mkdir()
    (tmp_path / "cfgstore" / "hooks.json").write_text("{}")
    try:
        os.symlink(tmp_path / "cfgstore", tmp_path / ".codex", target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("this account cannot make a link")
        import _winapi  # a junction needs no privilege on Windows

        _winapi.CreateJunction(str(tmp_path / "cfgstore"), str(tmp_path / ".codex"))
    assert _refused("rm .c*x/hooks.json")
    assert _refused("rm .c?dex/hooks.json")


# --- F8: a network path is never read --------------------------------------------------------


def test_a_network_path_is_never_read(monkeypatch):
    touched = []
    for name in ("realpath", "exists", "lexists", "scandir", "isdir"):
        real = getattr(deny_list.os.path, name, None) or getattr(deny_list.os, name)
        target = deny_list.os.path if hasattr(deny_list.os.path, name) else deny_list.os

        def spy(*args, _real=real, _name=name, **kwargs):
            touched.append((_name, str(args[0]) if args else ""))
            return _real(*args, **kwargs)

        monkeypatch.setattr(target, name, spy)
    for line in (
        "type \\\\203.0.113.9\\share\\a~1",
        "ls //203.0.113.9/share/*",
        "dir \\\\203.0.113.9\\share\\*",
    ):
        deny_list_policy()("Bash", {"command": line})
    assert not [t for t in touched if "203.0.113.9" in t[1]], touched


def test_a_long_local_path_is_still_read(project):
    long = "\\\\?\\" + str(project).replace("/", "\\") + "\\.c*x\\hooks.json"
    assert _refused("echo x > " + long)


# --- F9: ordinary work ------------------------------------------------------------------------


def test_a_large_folder_of_files_is_ordinary(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "images").mkdir()
    for i in range(17_000):
        (tmp_path / "images" / f"{i}.png").touch()
    started = time.perf_counter()
    assert _passes("ls images/*.png | wc -l")
    assert time.perf_counter() - started < 10


@pytest.mark.parametrize(
    "command",
    [
        "grep -n 'hooks = false' ~/.codex/config.toml",
        "rg -n hooks.state .codex/config.toml",
        "cat codex/config.toml | grep 'hooks = false'",
    ],
)
def test_reading_codex_config_is_not_starting_codex(command):
    assert _passes(command), command


@pytest.mark.parametrize(
    "command",
    ["codex --disable hooks exec hi", "/usr/local/bin/codex -c features.hooks=false exec hi"],
)
def test_codex_started_with_hooks_off_is_still_refused(command):
    assert _refused(command), command
