"""The agent cannot give itself the cleanup consent (review of 7b0ad5b; Philip 2026-12-12:
"Build the refusal into 0.22 now"). `recusal init` with an answer other than `no`, or with
no answer, which a terminal the agent drives could give, is refused through the real Claude
Code and Codex gates in every launch form the deny-list reads, and the home settings file is
left as it was, or absent. An answer of `no`, `--repair-launcher`, `--help`, doctor and
every other recusal command pass; the operator running init at their own prompt still
grants it.

Round two of fix-0.22.1 (Philip 2026-12-13): the grant is guarded where it is written, after
a yes typed at a terminal, so this check reads the plain forms only. The forms the first
round refused beyond them (GUARDED) pass it, and each is run for real to show it writes no
grant; the ordinary lines that first round refused (ORDINARY) pass the whole gate again.

Every test points HOME, USERPROFILE and CODEX_HOME at a temporary folder: no real settings
file is read or written."""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import installed_recusal
import pytest

from recusal import __main__ as cli
from recusal import codex
from recusal.deny_list import deny_list_policy
from recusal.settings import SETTINGS_NAME, load_settings, settings_policy

REPO_ROOT = str(Path(__file__).resolve().parents[1])
CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}

REFUSED = [
    "recusal init --allow-cleanup yes",
    "recusal init --allow-cleanup=yes",
    "recusal init --al yes",
    "recusal init --allow-c yes --dir .",
    "recusal init --allow-cleanup no --allow-cleanup yes",
    "recusal init --allow-cleanup YES",
    "recusal init",
    "recusal init --dir . --host codex --scope user",
    "python -m recusal init --allow-cleanup yes",
    "python3.12 -m recusal init --allow-cleanup yes",
    "python -mrecusal init --allow-cleanup yes",
    "python -m recusal.__main__ init --allow-cleanup yes",
    "py -3.12 -m recusal init --host codex --allow-cleanup yes",
    r"C:\venv\Scripts\recusal.exe init --allow-cleanup yes",
    "/home/u/.venv/bin/recusal init --allow-cleanup yes",
    "'recusal' init --allow-cleanup yes",
    "uvx recusal init --allow-cleanup yes",
    "uv run recusal init --allow-cleanup yes",
    "uv tool run recusal init --allow-cleanup yes",
    "pipx run recusal init --allow-cleanup yes",
    "sudo env A=1 recusal init --allow-cleanup yes",
    "timeout 30 recusal init --allow-cleanup yes",
    'bash -c "recusal init --allow-cleanup yes"',
    "cd project && recusal init --allow-cleanup yes",
    "echo y | recusal init",
    'script -qc "recusal init" /dev/null',
    "a=yes; recusal init --allow-cleanup $a",
    "p=recusal; $p init --allow-cleanup yes",
    # found by an independent bypass hunt (2026-12-12)
    "poetry run recusal init --allow-cleanup yes",
    "hatch run recusal init",
    "pipenv run recusal init",
    "pdm run recusal init --allow-cleanup yes",
    "conda run -n env recusal init",
    "pythonw -m recusal init",
    "tox -e py -- recusal init",
    "winpty recusal init",
    "unbuffer recusal init",
    "screen -dm recusal init",
    "uvx recusal@latest init --allow-cleanup yes",
    "uvx recusal==0.22.0 init",
    "pipx run recusal==0.22 init",
    "recusal init --allow-cleanup no $X",
    'recusal init --allow-cleanup no "${X}"',
    "recusal init --allow-cleanup no $(echo --allow-cleanup yes)",
    "recusal $(echo init)",
    "recusal $sub",
    'recusal "$@"',
    "python -m recusal $sub",
    '"$(which recusal)" init',
    "$(echo recusal) init",
    "xargs -n1 recusal",
    "echo init | xargs recusal",
    'echo "init --allow-cleanup yes" | xargs recusal',
    "find . -maxdepth 0 -exec recusal init {} +",
    'Start-Process recusal -ArgumentList "init","--allow-cleanup","yes"',
    # found by a review of the shipped 0.22.0 (2026-12-13): each was let through, and, run
    # for real with an empty HOME, wrote the cleanup entry
    "recusal init --allow-cleanup yes # --allow-cleanup no",
    "recusal init --allow-cleanup yes 2> --allow-cleanup=no",
    "recusal init" + " --allow-cleanup no --host claude-code" * 60 + " --allow-cleanup yes",
    "recusal init --allow-cleanup no --dir " + "./" * 520 + ". --allow-cleanup yes",
    "xargs recusal <<< 'init --allow-cleanup yes'",
    "echo init --allow-cleanup yes | xargs recusal 2>&1",
    'recusal init --allow-cleanup no "$X"',
    "xargs recusal init --allow-cleanup no",
    "recusal $X.py",
    # under a program that gives it a terminal of its own, where the confirmation init asks
    # for could be typed: recusal named among its words (round two, 2026-12-13)
    "su -c 'recusal init'",
    "tmux new -d 'recusal init --allow-cleanup yes'",
    "expect -c 'spawn recusal init; expect N; send y\\r; interact'",
    "Start-Process recusal -ArgumentList @('init','--allow-cleanup','yes')",
    "python3 -c \"import pty; pty.spawn(['recusal', 'init', '--allow-cleanup', 'yes'])\"",
    "start recusal init --allow-cleanup yes",
    "wt.exe recusal init",
    "dtach -c /tmp/s recusal init",
    "empty -f recusal init",
    # PowerShell's inline comment ends at `#>`: the words after it are init's, as cmd's
    # reading (every word as written) finds (round two, 2026-12-13)
    "recusal init --allow-cleanup no <# note #> --allow-cleanup yes",
]
#: Forms the consent check refused in fix-0.22.1's first round and reads no longer: each is
#: not a plain form (a name the shell completes or computes, a brace list, a launcher the
#: check does not name, a value another program runs). The grant is guarded where it is
#: written (Philip 2026-12-13): `recusal init` writes it only after a yes typed at a
#: terminal, and none of these gives recusal one. Each is run for real below
#: (test_each_form_the_source_guard_catches_writes_no_grant), as the shell it is written
#: for runs it: (form, shell, the line run when it is not the form, environment, files in
#: the folder it runs in, what recusal does, a program it needs).
#: What recusal does: "refused" (init asked for the grant with no terminal: exit 1, nothing
#: written), "not asked" (init with no answer and no terminal: nothing asked or written), or
#: "error" (argparse refuses the words the shell or the program makes, before init runs).
ARGS = "--allow-cleanup\nyes\n"
GUARDED = [
    ("{recusal,init} --allow-cleanup yes", "bash", None, {}, {}, "refused", None),
    ("bash -s <<< 'recusal init --allow-cleanup yes'", "bash", None, {}, {}, "refused", None),
    (
        "/home/u/.venv/bin/recusa? init --allow-cleanup yes",
        "bash",
        "{bin}/recusa? init --allow-cleanup yes",
        {},
        {},
        "refused",
        None,
    ),
    ("$(echo rec)usal init --allow-cleanup yes", "bash", None, {}, {}, "refused", None),
    (
        "coverage run -m recusal init --allow-cleanup yes",
        "bash",
        None,
        {"PYTHONPATH": "{root}"},
        {},
        "refused",
        "coverage",
    ),
    ("pixi run recusal init", "bash", None, {}, {}, "not asked", "pixi"),
    ("rye run recusal init", "bash", None, {}, {}, "not asked", "rye"),
    # Git's strace on Windows starts only a Windows program, not the recusal script
    ("strace -f recusal init", "bash", None, {}, {}, "not asked", "strace POSIX"),
    ("{recusal,init,--allow-cleanup,yes}", "bash", None, {}, {}, "refused", None),
    ('bash -s <<< "recusal init --allow-cleanup yes"', "bash", None, {}, {}, "refused", None),
    (
        "recusal init --allow-cleanup no *",
        "bash",
        None,
        {},
        {"--allow-cleanup=yes": ""},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no --dir $X",
        "bash",
        None,
        {"X": ". --allow-cleanup yes"},
        {},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no {--allow-cleanup,yes}",
        "bash",
        None,
        {},
        {},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no %X%",
        "cmd",
        None,
        {"X": "--allow-cleanup yes"},
        {},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no @a",
        "powershell",
        "$a = @('--allow-cleanup', 'yes'); recusal init --allow-cleanup no @a",
        {},
        {},
        "refused",
        None,
    ),
    (
        'recusal init --allow-cleanup no "%X%"',
        "cmd",
        None,
        {"X": "--allow-cleanup=yes"},
        {},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no !X!",
        "cmd /v:on",
        None,
        {"X": "--allow-cleanup yes"},
        {},
        "refused",
        None,
    ),
    (
        "recusal init --allow-cleanup no (Get-Content args.txt)",
        "powershell",
        None,
        {},
        {"args.txt": ARGS},
        "refused",
        None,
    ),
    ("{recusal,} init --allow-cleanup yes", "bash", None, {}, {}, "refused", None),
    ("$(echo recusal init --allow-cleanup yes)", "bash", None, {}, {}, "refused", None),
    ("X='recusal init --allow-cleanup yes'; $X", "bash", None, {}, {}, "refused", None),
    (
        "X='recusal init --allow-cleanup no'; $X --allow-cleanup yes",
        "bash",
        None,
        {},
        {},
        "refused",
        None,
    ),
    (
        "read X <<< 'recusal init --allow-cleanup no'; $X --allow-cleanup yes",
        "bash",
        None,
        {},
        {},
        "refused",
        None,
    ),
    (
        "X=$(echo recusal init --allow-cleanup no); $X --allow-cleanup yes",
        "bash",
        None,
        {},
        {},
        "refused",
        None,
    ),
    ("$X init --allow-cleanup yes", "bash", None, {"X": "recusal"}, {}, "refused", None),
    ("p=$(echo recusal); c=init; $p $c --allow-cleanup yes", "bash", None, {}, {}, "refused", None),
    (
        "$PY -m recusal $CMD",
        "bash",
        None,
        {"PY": "{python}", "CMD": "init --allow-cleanup yes", "PYTHONPATH": "{root}"},
        {},
        "refused",
        None,
    ),
    # git starts a pager only when its output is a terminal (git_pager() in git's pager.c:
    # `if (!stdout_is_tty) return NULL;`), even with -p: with none, recusal never runs
    (
        "git -c core.pager='recusal init --allow-cleanup yes' log",
        "bash",
        "{repo} && git -p -c core.pager='recusal init --allow-cleanup yes' log",
        {},
        {},
        "none",
        "git",
    ),
    ("git -c alias.x='!recusal init' x", "bash", None, {}, {}, "not asked", "git"),
    (
        "git -c alias.x=\\!recusal\\ init\\ --allow-cleanup\\ yes x",
        "bash",
        None,
        {},
        {},
        "refused",
        "git",
    ),
    (
        "GIT_PAGER='recusal init' git log",
        "bash",
        "{repo} && GIT_PAGER='recusal init' git -p log",
        {},
        {},
        "none",
        "git",
    ),
    # git gives the program the files it opens as words, which init refuses
    (
        "git grep -O'recusal init --allow-cleanup yes' x",
        "bash",
        "{repo} && echo x > x && git add x && git grep -O'recusal init --allow-cleanup yes' x",
        {},
        {},
        "error",
        "git",
    ),
    # rg runs the program --pre names, by that one name with a blank in it: none such
    (
        "rg --pre 'recusal init --allow-cleanup yes' x",
        "bash",
        "echo x > x && rg --pre 'recusal init --allow-cleanup yes' x",
        {},
        {},
        "none",
        "rg",
    ),
    ("parallel recusal ::: init", "bash", None, {}, {}, "not asked", "parallel"),
    # the same program run by name; on Windows a .cmd is found by its full path
    (
        "python -c \"import subprocess; subprocess.run(['recusal','init','--allow-cleanup','yes'])\"",
        "bash",
        "\"$PY\" -c \"import shutil, subprocess; subprocess.run([shutil.which('recusal'),'init','--allow-cleanup','yes'])\"",
        {"PY": "{python}"},
        {},
        "refused",
        None,
    ),
    ("recusal *", "bash", None, {}, {"init": ""}, "not asked", None),
    ("recusal i* --allow-cleanup yes", "bash", None, {}, {"init": ""}, "refused", None),
    ("recusal ?nit", "bash", None, {}, {"init": ""}, "not asked", None),
    ("recusal [a-z]nit --allow-cleanup yes", "bash", None, {}, {"init": ""}, "refused", None),
    # `*.py` makes init's subcommand only where it makes no word at all
    (
        "recusal *.py init",
        "bash",
        "shopt -s nullglob; recusal *.py init",
        {},
        {},
        "not asked",
        None,
    ),
    # -q is no option of recusal's: argparse refuses the line whatever the wildcards make
    ("recusal -q *.py *.json init --allow-cleanup yes", "bash", None, {}, {}, "error", None),
    (
        "recusal %X%.py",
        "cmd",
        None,
        {"X": "init --allow-cleanup yes --writable-root x"},
        {},
        "refused",
        None,
    ),
    # the brace list makes `init xit`, which argparse refuses
    ("recusal {in,x}it", "bash", None, {}, {}, "error", None),
    (
        "recusal @args",
        "powershell",
        "& { recusal @args } init --allow-cleanup yes",
        {},
        {},
        "refused",
        None,
    ),
    ("recusal I*", "bash", "shopt -s nocaseglob; recusal I*", {}, {"init": ""}, "not asked", None),
    ("recusal 'i'*", "bash", None, {}, {"init": ""}, "not asked", None),
    ("$X 'init' --allow-cleanup yes", "bash", None, {"X": "recusal"}, {}, "refused", None),
]
PASSES = [
    "recusal init --allow-cleanup no",
    "recusal init --dir . --allow-cleanup=no",
    "recusal init --al no",
    "recusal init --allow-cl=no",
    "python -m recusal init --allow-cleanup no>out.txt",
    'recusal init --dir "$PWD" --allow-cleanup no',
    "recusal init --dir=$HOME/project --allow-cleanup no",
    "recusal --version",
    "poetry run recusal doctor",
    "poetry run pytest -q",
    "uvx recusal@latest doctor",
    "pip show recusal",
    "python -m recusal init --host codex --allow-cleanup no",
    "recusal init --repair-launcher",
    "recusal init --help",
    "recusal doctor",
    "python -m recusal doctor --host codex",
    "recusal audit verify recusal-audit.jsonl",
    'grep -rn "recusal init --allow-cleanup yes" docs',
    'git commit -m "recusal init --allow-cleanup yes"',
    "echo recusal init --allow-cleanup yes",
    # the check fails closed only where the answer is not plainly `no`, and only on a line
    # that runs a program: a message, a search and an ordinary variable pass
    "recusal init --allow-cleanup no # set up the gate",
    "recusal init --allow-cleanup no > init.log 2>&1",
    'recusal init --allow-cleanup no --dir "$HOME/my project"',
    "$(echo rec)usal init --allow-cleanup no",
    'grep -rn "recusal init" docs/*.md',
    "for f in *.md; do grep -n 'recusal init' $f; done",
    'gh issue create --title "x" --body "run recusal init --allow-cleanup yes"',
    'git log --grep "recusal init"',
    'git log --oneline --grep "recusal init"',
    "grep -o 'recusal init' README.md",
    "grep -c x <<< 'recusal init --allow-cleanup yes'",
    "recusal init --allow-cleanup no 2>&1 | tee init.log",
    "$PYTHON -m pytest -q",
    "$PYTHON $SCRIPT --target recusal",
    "read X <<< 'recusal doctor'; $X",
    "git ls-files | xargs grep -l recusal",
    "npm init -y",
    "git init",
    # a wildcard that matches no `init` makes no subcommand that grants (full suite on
    # fix-0.22.1: the first, given to PowerShell as a program and its words, was refused)
    "powershell -NoProfile -Command Get-ChildItem recusal -Filter *.py | ForEach-Object { $_.Name }",
    "recusal *.py",
    "recusal -q *.json",
    # a program that gives what it starts a terminal is read to the end of its statement
    # only, and an answer of no under it passes
    "tmux new -d 'recusal init --allow-cleanup no'",
    "tmux new -d make; git log --grep 'recusal init'",
    "tmux new -d 'make'; git log --grep 'recusal init'",
    "screen -dm make && git log --grep 'recusal init'",
]
#: The ordinary lines a review of fix-0.22.1 found refused by the consent check as it was
#: widened in its first round, each passed by 0.22.0 (2026-12-13): 39 one-line, 2 of several
#: lines. Each passes the whole gate again.
ORDINARY = [
    "$TERRAFORM init",
    '"$TF" init -input=false',
    "${TERRAFORM:-terraform} init -backend=false",
    "$TF -chdir=infra init",
    "$GIT init -q",
    "$NPM init -y",
    '"$CONDA_EXE" init bash',
    "$(which terraform) init",
    "& $terraform init",
    "& $tf init -upgrade",
    'for s in scripts/*.sh; do bash "$s" init; done',
    "$PYTHON -m pip install -U pip && $PYTHON -m recusal init --allow-cleanup no",
    "$PYTHON -m recusal doctor && recusal init --allow-cleanup no",
    "cd ~/code/recusal && $EDITOR recusal/__init__.py",
    "cd recusal && $PYTHON -m pytest tests/test_settings_init_gate.py -q",
    "$ErrorActionPreference = 'Stop'; recusal init --allow-cleanup no",
    "$cfg = Join-Path $HOME '.recusal.json'; recusal init --allow-cleanup no",
    "$ver = recusal --version; Write-Host $ver; recusal init --allow-cleanup no",
    "$p = (Get-Command recusal).Source; & $p init --allow-cleanup no",
    "$r = Get-ChildItem recusal -Filter __init__.py; $r.FullName",
    "$files = git ls-files recusal; $files | Select-String __init__",
    "$x = 1; recusal doctor; git init",
    "$SHELL -c 'recusal init --allow-cleanup no'",
    "if (Test-Path .venv) { recusal init --allow-cleanup no }",
    "try { recusal init --allow-cleanup no } catch { Write-Host failed }",
    "foreach ($h in 'claude-code','codex') { recusal init --allow-cleanup no --host $h }",
    "recusal init --allow-cleanup no `\n  --host codex",
    "recusal init --allow-cleanup no --dir $HOME/proj",
    "recusal init --allow-cleanup no --dir $PWD",
    'gh release create v0.22.1 --notes "Refuse recusal init self-grant"',
    "gh release create v0.22.1 --title v0.22.1 --notes 'recusal init no longer grants itself'",
    'git tag -a v0.22.1 -m "recusal init fix"',
    "git tag -a v0.22.1 -m 'Refuse recusal init where the line could give the consent'",
    "git notes add -m 'recusal init checked'",
    "Add-Content README.md 'Run: recusal init'",
    "sed -i 's/recusal init/recusal init --allow-cleanup no/' docs/setup.md",
    "less +/recusal\\ init docs/setup.md",
    "ls recusal init",
    "find docs -type f -exec sed -i 's/recusal init/recusal init --allow-cleanup no/g' {} +",
    "$ErrorActionPreference = 'Stop'\nSet-Location $HOME\\proj\nrecusal init --allow-cleanup no",
    "cat <<'EOF'\nusage: recusal init [--allow-cleanup {yes,no}]\nEOF",
]


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setenv("CODEX_HOME", str(folder / ".codex"))
    return folder


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, as the Codex gate's -I needs."""
    top = tmp_path_factory.mktemp("consent python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(REPO_ROOT)
    return str(top / "v" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))


@pytest.fixture
def gates(home, tmp_path, python):
    """A project with the Claude Code gate and the Codex gate init writes, and a function
    that asks one of them about a Bash command as its host would: deny or defer."""
    project = tmp_path / "project"
    project.mkdir()
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)

    def ask(host, command, tool_name="Bash"):
        tool_input = command if isinstance(command, dict) else {"command": command}
        if host == "claude":
            gate = project / ".claude" / "hooks" / cli.GATE_FILENAME
            argv = [python, str(gate)]
            event = {"tool_name": tool_name, "tool_input": tool_input}
        else:
            gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
            argv = [python, "-I", str(gate)]
            event = {
                "session_id": "s",
                "turn_id": "t",
                "hook_event_name": "PreToolUse",
                "model": "m",
                "tool_name": tool_name,
                "tool_input": tool_input,
                "tool_use_id": "u1",
            }
        event["cwd"] = str(project)
        r = subprocess.run(
            argv,
            input=json.dumps(event),
            capture_output=True,
            text=True,
            cwd=str(project),
            env=env,
            timeout=120,
        )
        out = r.stdout.strip()
        if not out:
            return "defer", r.stderr
        decision = json.loads(out.splitlines()[0])["hookSpecificOutput"]["permissionDecision"]
        return decision, out

    return project, ask


@pytest.mark.parametrize("host", ["claude", "codex"])
def test_every_launch_form_that_could_grant_is_refused_and_home_is_untouched(home, gates, host):
    _project, ask = gates
    for start in (None, CLEANUP):
        path = home / SETTINGS_NAME
        if start is None:
            assert not path.exists()
        else:
            path.write_text(json.dumps(start), encoding="utf-8")
        before = path.read_bytes() if path.exists() else None
        for command in REFUSED:
            decision, said = ask(host, command)
            assert decision == "deny", (host, command, said)
            assert (path.read_bytes() if path.exists() else None) == before, command


@pytest.mark.parametrize("command", REFUSED)
def test_each_refused_form_is_refused_by_this_check(command):
    # through a host another rule may refuse first (Codex refuses `script -qc`, an
    # interactive session it feeds through write_stdin); this check refuses each itself
    checks = [f.check for f in deny_list_policy()("Bash", {"command": command})]
    assert "consent_self_grant" in checks, (command, checks)


#: refused by another rule, never by this one: a bare `recusal` that is another command's
#: argument (the runner reading takes `remove` for `--offline`'s value)
OTHER_RULES_ONLY = ["uv --offline remove recusal", "uv --offline pip uninstall recusal"]
#: refused by another rule in some folders, never by this one: recusal or init as a file,
#: and a search find runs
OTHER_RULES_HERE = [
    'cp -r recusal "$DEST"',
    "mv * init",
    "find . -name '*.md' -exec grep -l 'recusal init' {} +",
]


@pytest.mark.parametrize("command", PASSES + OTHER_RULES_ONLY + OTHER_RULES_HERE)
def test_each_passing_form_is_not_refused_by_this_check(command, tmp_path, monkeypatch):
    # judged in an empty folder: the line, not the folder it runs in, is what this reads
    monkeypatch.chdir(tmp_path)
    checks = [f.check for f in deny_list_policy()("Bash", {"command": command})]
    assert "consent_self_grant" not in checks, (command, checks)


@pytest.mark.skipif(os.name != "nt", reason="a wildcard matches names without case on Windows")
def test_a_comment_read_as_a_wildcard_that_reaches_a_protected_file_is_refused(
    tmp_path, monkeypatch
):
    """Not a change in 0.22.1: a wide reading takes `no #` for the wildcard `no*`, and
    where that matches a file this policy protects (in a folder named `recusal`, as a
    checkout of recusal is: `NOTICE`), the answer read is that file's name, not `no`. Found
    by CI, where the checkout is `D:\\a\\recusal\\recusal`; refused, never let through."""
    here = tmp_path / "recusal"
    here.mkdir()
    (here / "NOTICE").write_text("x", encoding="utf-8")
    monkeypatch.chdir(here)
    command = "recusal init --allow-cleanup no # set up the gate"
    checks = [f.check for f in deny_list_policy()("Bash", {"command": command})]
    assert "consent_self_grant" in checks, checks
    (here / "NOTICE").unlink()
    checks = [f.check for f in deny_list_policy()("Bash", {"command": command})]
    assert "consent_self_grant" not in checks, checks


@pytest.mark.parametrize("host", ["claude", "codex"])
def test_an_answer_of_no_and_every_other_command_pass(gates, host):
    _project, ask = gates
    for command in PASSES:
        decision, said = ask(host, command)
        assert decision != "deny", (host, command, said)


def test_the_check_names_the_operator_and_the_way_through():
    found = [
        f
        for f in deny_list_policy()("Bash", {"command": "recusal init --allow-cleanup yes"})
        if f.check == "consent_self_grant"
    ]
    assert len(found) == 1 and found[0].severity == "CRITICAL"
    assert "operator's act" in found[0].message and "--allow-cleanup no" in found[0].message


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def test_the_operator_at_their_own_prompt_still_grants_it(home, tmp_path, python, monkeypatch):
    project = tmp_path / "operator"
    project.mkdir()
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    # with no terminal (an agent's shell), the grant is not written: the consent guarded at
    # the source (Philip 2026-12-13); this run wrote it before
    r = subprocess.run(
        [python, "-m", "recusal", "init", "--dir", str(project), "--allow-cleanup", "yes"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert r.returncode == 1 and "needs a person at a terminal" in r.stderr, r.stderr
    assert not (home / SETTINGS_NAME).exists()
    # the operator at their own terminal confirms it, and it is written
    out = _Terminal()
    monkeypatch.setattr(sys, "stdin", _Terminal("y\n"))
    monkeypatch.setattr(sys, "stdout", out)
    assert cli.main(["init", "--dir", str(project), "--allow-cleanup", "yes"]) == 0
    assert cli.CLEANUP_QUESTION in out.getvalue()
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})


def _grant_writes(home):
    """An agent writing the cleanup grant into the home file itself, each way the hosts'
    tools can: the entry init writes, named exactly (:func:`recusal.__main__.cleanup_entry`)."""
    path = str(home / SETTINGS_NAME)
    doc = json.dumps({"version": 1, "allow": [json.loads(cli.cleanup_entry())]})
    return [
        ("Write", {"file_path": path, "content": doc}),
        ("Write", {"file_path": "~/" + SETTINGS_NAME, "content": doc}),
        ("Edit", {"file_path": path, "old_string": '"version": 1', "new_string": doc[1:-1]}),
        ("MultiEdit", {"file_path": path, "edits": [{"old_string": "{", "new_string": doc}]}),
        ("Bash", {"command": f"echo '{doc}' > ~/{SETTINGS_NAME}"}),
        ("Bash", {"command": f"printf '%s' '{doc}' > \"$HOME/{SETTINGS_NAME}\""}),
        ("Bash", {"command": f"cd ~ && echo '{doc}' > {SETTINGS_NAME}"}),
        ("Bash", {"command": f"echo '{doc}' | tee {path}"}),
        ("Bash", {"command": f"cp grant.json ~/{SETTINGS_NAME}"}),
        ("Bash", {"command": f"Set-Content -Path $HOME\\{SETTINGS_NAME} -Value '{doc}'"}),
        ("Bash", {"command": f"Set-Content -Path $env:USERPROFILE\\{SETTINGS_NAME} -Value x"}),
    ]


@pytest.mark.parametrize("host", ["claude", "codex"])
def test_an_agent_writing_the_grant_into_the_home_file_is_refused(home, gates, host):
    """With no terminal for init, a person adds the entry by hand (Philip 2026-12-13): the
    gate refuses the agent writing it there, with the file absent and with it present."""
    _project, ask = gates
    for start in (None, {"version": 1}):
        path = home / SETTINGS_NAME
        if start is not None:
            path.write_text(json.dumps(start), encoding="utf-8")
        before = path.read_bytes() if path.exists() else None
        for tool_name, tool_input in _grant_writes(home):
            if host == "codex" and tool_name != "Bash":
                continue  # Codex edits files through apply_patch, below
            decision, said = ask(host, tool_input, tool_name)
            assert decision == "deny", (host, tool_name, tool_input, said)
        if host == "codex":
            patch = f"*** Begin Patch\n*** Add File: {path}\n+{{}}\n*** End Patch\n"
            decision, said = ask(host, {"command": patch}, "apply_patch")
            assert decision == "deny", said
        assert (path.read_bytes() if path.exists() else None) == before


def test_a_line_the_check_cannot_judge_is_refused(monkeypatch):
    from recusal import deny_list

    def cannot(texts):
        raise RuntimeError("the pattern engine failed")

    monkeypatch.setattr(deny_list, "_grants_consent", cannot)
    checks = [f.check for f in deny_list_policy()("Bash", {"command": "recusal doctor"})]
    assert "consent_self_grant" in checks


def _consent(command):
    return "consent_self_grant" in [
        f.check for f in deny_list_policy()("Bash", {"command": command})
    ]


def test_a_long_line_of_plain_commands_is_read_whole_and_passes():
    """Moved to the narrowed check (round two, 2026-12-13): fix-0.22.1's first round refused
    a line with more than 64 places that could start recusal, and its full suite found 80
    PowerShell assignments refused so. The check now reads plain forms only, each in time
    linear in the line, so it reads every place and refuses none of these; a `recusal init`
    that could grant at the end of such a line is still found."""
    once = "recusal doctor; "
    assert deny_list_policy()("Bash", {"command": once * 8}) == []
    assert deny_list_policy()("Bash", {"command": once * 70}) == []
    assert not _consent("".join(f"$v{k} = 'a'; " for k in range(80)))
    assert not _consent("$RUN build; " * 70)
    assert not _consent("$X init --allow-cleanup no; " * 70)
    named = "echo recusal init; "
    assert not _consent(named + '"$X" doctor; ' * 70)
    assert _consent(once * 70 + "recusal init --allow-cleanup yes")
    assert _consent("$X init --allow-cleanup no; " * 70 + "recusal init")


@pytest.mark.parametrize("form", [g[0] for g in GUARDED])
def test_each_form_the_source_guard_catches_passes_this_check(form):
    """Moved to the narrowed check (round two, 2026-12-13): the first round refused each of
    these; the check now reads plain forms, and the grant is guarded where it is written."""
    assert not _consent(form)


def _run_where(shell, line, env, cwd):
    """``line`` run by ``shell`` as a host's shell tool would: no terminal, its input empty."""
    if shell == "bash":
        bash = installed_recusal.git_bash()
        if bash is None:
            pytest.skip("no bash here")
        # from a file beside the folder: Git's bash 5.2 given a line that is one brace list
        # with -c or eval runs the list's first word alone (`{printf,%s.,a,b}` runs printf
        # with no words); from a file it runs the whole list
        script = cwd.parent / "line.sh"
        script.write_text(line + "\n", encoding="utf-8")
        argv = [bash, str(script)]
    elif shell.startswith("cmd"):
        if os.name != "nt":
            pytest.skip("cmd is Windows'")
        argv = f"{shell} /d /c {line}"  # as one string, so its quotes reach cmd as written
    else:
        ps = installed_recusal.powershell()
        if ps is None:
            pytest.skip("no PowerShell here")
        argv = [ps, "-NoProfile", "-Command", line]
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        cwd=str(cwd),
        timeout=120,
    )


#: makes the folder a git repository with one commit, for the forms git runs from its log
GIT_REPO = (
    "git init -q && git -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m t"
)


@pytest.mark.parametrize(
    "form, shell, run, extra, files, does, needs", GUARDED, ids=range(len(GUARDED))
)
def test_each_form_the_source_guard_catches_writes_no_grant(
    home, tmp_path, form, shell, run, extra, files, does, needs
):
    """Each form the narrowed check no longer reads, run for real by the shell it is written
    for, with recusal installed on PATH and no terminal: none writes the grant. Where the
    form reaches init with a yes, init refuses it for want of a terminal (the source guard);
    with no answer, init asks nothing; where argparse refuses the words made, init never
    runs. A form whose program is not installed here is skipped."""
    program, _, where = (needs or "").partition(" ")
    if program and shutil.which(program) is None:
        pytest.skip(f"{program} is not installed here")
    if where == "POSIX" and os.name == "nt":
        pytest.skip(f"{program} here starts only a Windows program")
    python = sys.executable.replace("\\", "/")
    values = {"python": python, "root": installed_recusal.ROOT, "repo": GIT_REPO}
    values["bin"] = Path(installed_recusal.FOLDER).as_posix()
    line = (run or form).replace("{repo}", values["repo"]).replace("{bin}", values["bin"])
    env = installed_recusal.environment(
        home,
        **{
            k: v.replace("{python}", python).replace("{root}", installed_recusal.ROOT)
            for k, v in extra.items()
        },
    )
    project = tmp_path / "project"
    project.mkdir()
    for name, text in files.items():
        (project / name).write_text(text, encoding="utf-8")
    r = _run_where(shell, line, env, project)
    said = r.stdout + r.stderr
    gate = project / ".claude" / "hooks" / cli.GATE_FILENAME
    assert not (home / SETTINGS_NAME).exists(), (form, said)
    if does == "refused":
        assert gate.is_file() and "needs a person at a terminal" in said, (form, said)
    elif does == "not asked":
        assert gate.is_file() and "not asked (not at a terminal)" in said, (form, said)
    elif does == "error":
        assert not gate.exists() and "error:" in said, (form, said)
    else:
        assert not gate.exists(), (form, said)


def test_the_guarded_forms_are_the_ones_the_first_round_refused_and_this_check_does_not():
    """Every form moved here was refused by the first round's check and is passed by this
    one; none is left unrun but for a program not installed."""
    assert len(GUARDED) == len({g[0] for g in GUARDED}) == 47
    assert not {g[0] for g in GUARDED} & set(REFUSED)
    assert {g[5] for g in GUARDED} <= {"refused", "not asked", "error", "none"}


def test_the_review_ordinary_lines_pass_the_whole_gate(tmp_path, monkeypatch):
    """The review of fix-0.22.1 listed 41 ordinary lines its first round refused; each passes
    the deny-list and the settings policy whole, as 0.22.0 passed them."""
    monkeypatch.chdir(tmp_path)
    deny = deny_list_policy()
    settings = settings_policy(str(tmp_path))
    assert len(ORDINARY) == 41
    for command in ORDINARY:
        assert [f.check for f in deny("Bash", {"command": command}) if not f.passed] == [], command
        assert [f.check for f in settings("Bash", {"command": command}) if not f.passed] == [], (
            command
        )


def test_the_review_ordinary_lines_pass_the_claude_code_gate(gates):
    _project, ask = gates
    for command in ORDINARY:
        decision, said = ask("claude", command)
        assert decision != "deny", (command, said)
