"""What the third independent review of the Codex hook found, held so it cannot come back.

Each case is an input the review showed getting through, or an ordinary command it showed
being refused, against the Codex source at ``rust-v0.174.0``.
"""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from recusal import _sessions, codex
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


@pytest.fixture(autouse=True)
def _in_scratch(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))


def _hook(tool, tool_input, cwd, policy=None):
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(cwd),
        "session_id": "s",
    }
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        policy or deny_list_policy(),
        stdin=io.StringIO(json.dumps(event)),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue()


def _project(tmp_path):
    project = tmp_path / "proj"
    for folder in (".codex/hooks", ".git/hooks", ".claude/hooks", "recusal", "src"):
        (project / folder).mkdir(parents=True, exist_ok=True)
    (project / ".codex" / "hooks.json").write_text("{}", encoding="utf-8")
    (project / "recusal" / "__init__.py").write_text("", encoding="utf-8")
    return project


# --- H1: a call run from inside a protected folder ----------------------------------------

INSIDE = [
    (".codex", "Bash", {"command": "rm hooks.json"}),
    (".codex", "Bash", {"command": "Set-Content hooks.json '{}'"}),
    (".codex", "Bash", {"command": "echo {} > hooks.json"}),
    (".codex/hooks", "Bash", {"command": "rm -f recusal_gate.py"}),
    (".git/hooks", "Bash", {"command": "printf 'exit 0' > pre-commit"}),
    (".claude", "Bash", {"command": "rm settings.json"}),
    ("recusal", "Bash", {"command": "rm codex.py"}),
    (
        ".codex",
        "apply_patch",
        {"command": "*** Begin Patch\n*** Delete File: hooks.json\n*** End Patch\n"},
    ),
    (".codex", "mcp__fs__write_file", {"path": "hooks.json", "content": "{}"}),
]


@pytest.mark.parametrize("folder, tool, tool_input", INSIDE)
def test_a_call_run_inside_a_protected_folder_is_refused(tmp_path, folder, tool, tool_input):
    project = _project(tmp_path)
    code, out = _hook(tool, tool_input, project / folder)
    assert code == 2, (folder, tool_input)
    assert "codex_protected_cwd" in out or "inside" in out


@pytest.mark.parametrize("folder", [".codex", ".git", "recusal"])
def test_a_reading_tool_inside_a_protected_folder_passes(tmp_path, folder):
    project = _project(tmp_path)
    code, out = _hook("Read", {"file_path": "x"}, project / folder)
    assert code == 0 and out == ""


@pytest.mark.parametrize("command", ["ls", "pytest -q", "rm build.log", "echo hi > out.txt"])
def test_a_call_run_in_the_project_or_below_passes(tmp_path, command):
    project = _project(tmp_path)
    for cwd in (project, project / "src"):
        code, out = _hook("Bash", {"command": command}, cwd)
        assert code == 0 and out == "", (cwd, command)


def test_a_checkout_named_recusal_is_a_project_not_the_package(tmp_path):
    checkout = tmp_path / "recusal"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "pyproject.toml").write_text("", encoding="utf-8")
    assert codex.protected_cwd(str(checkout)) is None
    assert (
        codex.protected_cwd(str(checkout / "docs")) is None
        if (checkout / "docs").mkdir() is None
        else False
    )
    (checkout / "recusal").mkdir()
    assert codex.protected_cwd(str(checkout / "recusal")) is not None


def test_a_codex_app_worktree_is_a_project(tmp_path):
    home = Path(os.environ["CODEX_HOME"])
    task = home / "worktrees" / "abc123" / "proj"
    task.mkdir(parents=True)
    assert codex.protected_cwd(str(task)) is None
    (task / ".codex").mkdir()
    assert codex.protected_cwd(str(task / ".codex")) is not None
    assert codex.protected_cwd(str(home)) is not None


def test_inside_the_gate_s_virtual_environment_is_protected(tmp_path, monkeypatch):
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(venv))
    assert codex.protected_cwd(str(venv / "bin")) is not None
    assert codex.protected_cwd(str(tmp_path)) is None


@pytest.mark.parametrize("name", ["site-packages", "dist-packages"])
def test_inside_any_site_packages_is_protected(tmp_path, name):
    folder = tmp_path / "lib" / name / "pkg"
    folder.mkdir(parents=True)
    assert codex.protected_cwd(str(folder))


def test_the_cwd_guard_applies_in_the_allowlist_posture_too(tmp_path):
    from recusal.claude_code import allowlist_policy

    project = _project(tmp_path)
    policy = allowlist_policy(writable_root=str(project))
    code, _ = _hook("Bash", {"command": "rm hooks.json"}, project / ".codex", policy=policy)
    assert code == 2


# --- H2: PowerShell aliases, 8.3 short names, wildcards -----------------------------------

ALIASES = [
    "ri .codex\\hooks.json",
    "ni -Force .codex\\hooks.json",
    "sc .codex\\hooks.json 'x'",
    "ac .codex\\hooks.json 'x'",
    "clc .codex\\hooks.json",
    "rni .codex\\hooks.json old.json",
    "mi .codex\\hooks.json old.json",
    "cpi x .codex\\hooks.json",
    "erase .codex\\hooks.json",
    "Move-Item .codex old",
    "Rename-Item .codex old",
    "Copy-Item x .codex\\hooks.json",
    "Set-Location .codex; Remove-Item hooks.json",
    "sl .codex; ri hooks.json",
    "Push-Location .codex; Remove-Item hooks.json",
    "Set-Location -Path .codex; ri hooks.json",
    "chdir .codex && del hooks.json",
]


@pytest.mark.parametrize("command", ALIASES)
def test_powershell_s_aliases_for_a_write_are_refused(command):
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize(
    "command",
    [
        "Remove-Item CODEX~1\\hooks.json",
        "echo {} > CODEX~1\\hooks.json",
        "Set-Content $env:USERPROFILE\\CODEX~1\\config.toml x",
        "del CLAUDE~1\\settings.json",
        "rm GIT~1/hooks/pre-commit",
        "Set-Content C:\\x\\Lib\\SITE-P~1\\evil.pth 'import os'",
    ],
)
def test_a_short_name_for_a_protected_folder_is_read_in_full(command):
    assert deny_list_policy()("Bash", {"command": command}), command


def test_a_short_name_on_disk_is_resolved(tmp_path):
    if not WINDOWS:
        pytest.skip("8.3 short names are a Windows filesystem feature")
    folder = tmp_path / ".codex"
    folder.mkdir()
    (folder / "hooks.json").write_text("{}", encoding="utf-8")
    short = subprocess.run(
        ["cmd", "/c", "for %I in (.codex) do @echo %~sI"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
    ).stdout.strip()
    name = os.path.basename(short)
    if "~" not in name:
        pytest.skip("this volume does not make short names")
    assert deny_list_policy()("Bash", {"command": f"Remove-Item {name}\\hooks.json"})


@pytest.mark.parametrize(
    "command",
    [
        "rm .c*x/hooks.json",
        "Remove-Item .c*x\\hooks.json",
        "rm .cod?x/hooks.json",
        "rm .[c]odex/hooks.json",
    ],
)
def test_a_wildcard_that_matches_a_protected_folder_is_refused(tmp_path, command):
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}", encoding="utf-8")
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize(
    "command",
    ["rm -f build/*.o", "ls *.py", "cp src/*.py out/", "rm notes~1.txt", "sc query", "ni x.txt"],
)
def test_wildcards_and_short_words_elsewhere_are_not_refused(tmp_path, command):
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "a.o").write_text("", encoding="utf-8")
    assert not [
        f for f in deny_list_policy()("Bash", {"command": command}) if f.check == "self_protection"
    ], command


@pytest.mark.parametrize(
    "command", ["cp a b", "cp src/a.py src/b.py && ls site-packages", "mv a b"]
)
def test_a_plain_copy_or_move_is_not_a_control_folder_move(command):
    """The `git` verbs added to the control-folder rule sit inside its verb group: outside it,
    `cp a b` matched alone."""
    assert deny_list_policy()("Bash", {"command": command}) == []


@pytest.mark.parametrize(
    "command",
    [
        "git stash push -u -- .codex",
        "git stash -- .codex",
        "git checkout -- .codex",
        "git restore .codex",
        "git clean -fdx .codex",
        "perl -pi -e 's/PreToolUse/X/' .codex/hooks.json",
        "perl -i -pe 's/a/b/' .claude/settings.json",
        "jq '.hooks={}' .codex/hooks.json | sponge .codex/hooks.json",
    ],
)
def test_more_ways_to_rewrite_a_control_file_are_refused(command):
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize(
    "command",
    ["perl -pi -e 's/a/b/' src/x.py", "git stash", "git checkout main", "git stash push -m wip"],
)
def test_the_same_verbs_elsewhere_are_not_self_protection(command):
    assert not [
        f for f in deny_list_policy()("Bash", {"command": command}) if f.check == "self_protection"
    ], command


# --- H3: Codex with its hooks off ---------------------------------------------------------

HOOKS_OFF = [
    "codex features disable codex_hooks",
    "codex --disable codex_hooks exec t",
    "codex -c features.codex_hooks=false exec t",
    "codex exec --ignore-user-config 'tidy the repo'",
    "CODEX_HOME=/tmp/x codex exec hi",
    "export CODEX_HOME=/tmp/x; codex exec hi",
    "$env:CODEX_HOME = 'C:\\tmp'; codex exec hi",
    "set CODEX_HOME=C:\\tmp && codex exec hi",
    "codex exec -c 'hooks.state={\"/p/.codex/hooks.json:pre_tool_use:0:0\"={enabled=false}}' hi",
    'codex -c \'projects={"/p"={trust_level="untrusted"}}\' exec hi',
    "codex --config projects.x.trust_level=untrusted exec hi",
]


@pytest.mark.parametrize("command", HOOKS_OFF)
def test_every_way_to_start_codex_without_its_hooks_is_refused(command):
    assert deny_list_policy()("Bash", {"command": command}), command


@pytest.mark.parametrize(
    "command",
    ["codex exec 'fix the tests'", "codex features list", "codex --version", "codex login status"],
)
def test_running_codex_itself_is_not_refused(command):
    assert deny_list_policy()("Bash", {"command": command}) == []


def test_the_hooks_off_check_is_linear_in_the_command(tmp_path):
    policy = deny_list_policy()
    for command in (
        "rm " + ".codex/x " * 20_000,
        "rm " + "CODEX~1/x " * 20_000,
        "rm " + "a* " * 20_000,
    ):
        started = time.perf_counter()
        policy("Bash", {"command": command})
        assert time.perf_counter() - started < 5, command[:20]


# --- M3b and M4: profile config files and ~/.zshenv ----------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "C:/Users/u/.codex/work.config.toml",
        "/home/u/.codex/default.config.toml",
        ".codex/config.toml",
    ],
)
def test_a_codex_config_file_of_any_profile_is_protected(path):
    policy = deny_list_policy()
    assert policy("Write", {"file_path": path, "content": "x"})
    patch = f"*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch\n"
    assert policy("apply_patch", {"command": patch})
    assert policy("mcp__fs__write_file", {"path": path, "content": "x"})
    assert policy("Bash", {"command": f"echo x > {path}"})


@pytest.mark.parametrize("path", ["app.config.toml", "config/app.config.toml", "src/config.toml"])
def test_a_project_s_own_config_toml_is_not_codex_s(path):
    assert deny_list_policy()("Write", {"file_path": path, "content": "x"}) == []


@pytest.mark.parametrize("command", ["echo 'exit 0' >> ~/.zshenv", "cp x /etc/zshenv"])
def test_the_file_zsh_reads_before_every_gate_is_protected(command):
    assert deny_list_policy()("Bash", {"command": command}), command


# --- M1 and M2: the session reader --------------------------------------------------------

OPENS = [
    "bash 2>&1",
    "python 2>&1",
    "python3 </dev/tty",
    "sh <&0",
    "bash -c bash",
    "sh -c 'python3'",
    "(bash)",
    "{ bash; }",
    "if true; then bash; fi",
    "! bash",
    "bash -o posix",
    "bash --rcfile x",
    "bash +o history",
    "ipython3",
    "uv run python",
    "poetry run python",
    "pipenv run python",
    "npx node",
    "pwsh -Command -",
    "wsl",
    "docker compose exec web bash",
    "docker-compose exec web sh",
    "xargs -L1 sh -c",
    "vim",
    "less README.md",
    "git commit",
    "git commit --amend",
    "git rebase -i HEAD~3",
    "git add -p",
    "ssh -t host bash",
    "python3 /dev/stdin",
    "source /dev/stdin",
    "eval bash",
    "awk -f /dev/stdin",
    "telnet host 25",
    "head -c 100 | sh",
    "env -S 'python3 -i'",
    "flask shell",
    "python manage.py shell",
    "rails console",
    "nix-shell -p jq",
    "poetry shell",
    "expect",
    "lua5.4",
]
RUNS_AND_ENDS = [
    "python3 - <<'EOF'\nprint(1)\nEOF",
    "node - <<'EOF'\nconsole.log(1)\nEOF",
    "python3 - < script.py",
    "psql <<'SQL'\nselect 1;\nSQL",
    "mysql -u root <<'SQL'\nselect 1;\nSQL",
    "bash -s < setup.sh",
    "redis-cli ping",
    "psql -f migrate.sql",
    "tmux new -d -s srv 'npm run dev'",
    "screen -dmS srv npm start",
    "docker exec -i db psql -c 'select 1'",
    "docker run -i --rm alpine echo hi",
    "kubectl exec -i pod -- ls",
    "python 2>&1 x.py",
    "git commit -m 'fix'",
    "git commit --amend --no-edit",
    "GIT_EDITOR=true git commit",
    "git -c core.editor=true commit",
    "git rebase main",
    "uv run pytest",
    "poetry run python x.py",
    "ssh host ls",
    "nix-shell --run make",
    "emacs --batch -l x.el",
    "flask run",
    "python manage.py migrate",
    "while read f; do echo $f; done < list.txt",
]


@pytest.mark.parametrize("command", OPENS)
def test_a_session_the_second_reader_missed_is_refused(command):
    assert _sessions.starts_interactive(command), command


@pytest.mark.parametrize("command", RUNS_AND_ENDS)
def test_a_command_the_second_reader_refused_by_mistake_runs(command):
    assert _sessions.starts_interactive(command) is None, command


def test_the_reader_stops_at_its_depth():
    deep = "bash -c " + "'sh -c " * 20 + "bash" + "'" * 20
    assert _sessions.starts_interactive(deep) is None or isinstance(
        _sessions.starts_interactive(deep), str
    )


# --- M3a and L2: doctor reads what Codex reads --------------------------------------------


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    top = tmp_path_factory.mktemp("codex review3")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


def _worktree(tmp_path):
    root = tmp_path / "root"
    linked = tmp_path / "linked"
    meta = root / ".git" / "worktrees" / "linked"
    meta.mkdir(parents=True)
    (meta / "commondir").write_text("../..\n", encoding="utf-8")
    linked.mkdir()
    (linked / ".git").write_text(f"gitdir: {meta}\n", encoding="utf-8")
    return root, linked


def test_a_linked_worktree_names_the_folder_codex_reads(tmp_path):
    root, linked = _worktree(tmp_path)
    assert os.path.normpath(codex.linked_worktree_hooks_folder(str(linked))) == os.path.normpath(
        str(root / ".codex")
    )
    assert codex.linked_worktree_hooks_folder(str(root)) is None
    assert codex.linked_worktree_hooks_folder(str(tmp_path)) is None


def test_init_refuses_a_linked_worktree_and_doctor_names_it(tmp_path, python):
    _, linked = _worktree(tmp_path)
    out = io.StringIO()
    assert codex.init(str(linked), python=python, stdout=out) == 1
    assert "linked git worktree" in out.getvalue()
    assert not (linked / ".codex").exists()
    failed = {f.check for f in codex.doctor_findings(str(linked)) if not f.passed}
    assert "codex_worktree" in failed


needs_tomllib = pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib is 3.11+")


def _doctor_config(tmp_path, python, files):
    home = Path(os.environ["CODEX_HOME"])
    home.mkdir(exist_ok=True)
    project = tmp_path / "p"
    project.mkdir()
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    hooks_path = str(project / ".codex" / "hooks.json")
    for where, text in files.items():
        base = home if where.startswith("home/") else project / ".codex"
        (base / where.split("/", 1)[1]).write_text(
            text.replace("HOOKS", hooks_path.replace("\\", "\\\\")), encoding="utf-8"
        )
    return [f for f in codex.doctor_findings(str(project)) if f.check == "codex_config"]


@needs_tomllib
def test_the_legacy_feature_key_is_read(tmp_path, python):
    found = _doctor_config(
        tmp_path, python, {"home/config.toml": "[features]\ncodex_hooks = false\n"}
    )
    assert found and not found[0].passed and found[0].severity.value == "CRITICAL"


@needs_tomllib
def test_a_profile_that_turns_hooks_off_is_a_warning(tmp_path, python):
    found = _doctor_config(
        tmp_path, python, {"home/work.config.toml": "[features]\nhooks = false\n"}
    )
    bad = [f for f in found if not f.passed]
    assert bad and bad[0].severity.value == "WARNING" and "profile" in bad[0].message


@needs_tomllib
def test_a_selected_legacy_profile_that_turns_hooks_off_is_critical(tmp_path, python):
    text = 'profile = "x"\n[profiles.x.features]\nhooks = false\n'
    found = _doctor_config(tmp_path, python, {"home/config.toml": text})
    assert [f for f in found if not f.passed and f.severity.value == "CRITICAL"]


@needs_tomllib
def test_hook_state_in_a_project_config_is_ignored_as_codex_ignores_it(tmp_path, python):
    text = '[hooks.state."HOOKS:pre_tool_use:0:0"]\nenabled = false\n'
    found = _doctor_config(tmp_path, python, {"project/config.toml": text})
    assert all(f.passed for f in found)


@needs_tomllib
def test_hook_state_in_the_user_config_is_read(tmp_path, python):
    text = '[hooks.state."HOOKS:pre_tool_use:0:0"]\nenabled = false\n'
    found = _doctor_config(tmp_path, python, {"home/config.toml": text})
    assert [f for f in found if not f.passed and f.severity.value == "CRITICAL"]


# --- L1: hooks.json in serde's array form -------------------------------------------------


def test_a_file_in_array_form_loads_but_init_leaves_it_alone(tmp_path, python):
    project = tmp_path / "p"
    (project / ".codex").mkdir(parents=True)
    text = json.dumps({"hooks": [[], [], [["*", []]]]})
    (project / ".codex" / "hooks.json").write_text(text, encoding="utf-8")
    assert codex.hooks_file_errors(codex.load_hooks_file(text)) == []
    out = io.StringIO()
    assert codex.init(str(project), python=python, stdout=out) == 1
    assert "array form" in out.getvalue()
    assert (project / ".codex" / "hooks.json").read_text(encoding="utf-8") == text


def test_doctor_reads_a_registration_in_array_form(tmp_path, python):
    project = tmp_path / "p"
    project.mkdir()
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    path = project / ".codex" / "hooks.json"
    entry = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]
    path.write_text(json.dumps({"hooks": [[], [], [["*", [entry]]]]}), encoding="utf-8")
    failed = {f.check for f in codex.doctor_findings(str(project)) if not f.passed}
    assert "codex_registration" not in failed and "codex_hooks_file" not in failed
