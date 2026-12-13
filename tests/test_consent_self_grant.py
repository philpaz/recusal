"""The agent cannot give itself the cleanup consent (review of 7b0ad5b; Philip 2026-12-12:
"Build the refusal into 0.22 now"). `recusal init` with an answer other than `no`, or with
no answer, which a terminal the agent drives could give, is refused through the real Claude
Code and Codex gates in every launch form the deny-list reads, and the home settings file is
left as it was, or absent. An answer of `no`, `--repair-launcher`, `--help`, doctor and
every other recusal command pass; the operator running init at their own prompt still
grants it.

Every test points HOME, USERPROFILE and CODEX_HOME at a temporary folder: no real settings
file is read or written."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import __main__ as cli
from recusal import codex
from recusal.deny_list import deny_list_policy
from recusal.settings import SETTINGS_NAME, load_settings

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
    # found by a review of the shipped 0.22.0 (2026-12-13): each was let through, and the
    # first nine, run for real with an empty HOME, wrote the cleanup entry
    "recusal init --allow-cleanup yes # --allow-cleanup no",
    "recusal init --allow-cleanup yes 2> --allow-cleanup=no",
    "recusal init" + " --allow-cleanup no --host claude-code" * 60 + " --allow-cleanup yes",
    "recusal init --allow-cleanup no --dir " + "./" * 520 + ". --allow-cleanup yes",
    "{recusal,init} --allow-cleanup yes",
    "xargs recusal <<< 'init --allow-cleanup yes'",
    "echo init --allow-cleanup yes | xargs recusal 2>&1",
    "bash -s <<< 'recusal init --allow-cleanup yes'",
    "/home/u/.venv/bin/recusa? init --allow-cleanup yes",
    "$(echo rec)usal init --allow-cleanup yes",
    "coverage run -m recusal init --allow-cleanup yes",
    "pixi run recusal init",
    "rye run recusal init",
    "strace -f recusal init",
    "su -c 'recusal init'",
    "tmux new -d 'recusal init --allow-cleanup yes'",
    "expect -c 'spawn recusal init; expect N; send y\\r; interact'",
    "{recusal,init,--allow-cleanup,yes}",
    'bash -s <<< "recusal init --allow-cleanup yes"',
    # a word the shell could make into `--allow-cleanup yes` after the answer: a file name
    # (`touch -- --allow-cleanup=yes`), a variable, a list or words read from stdin
    "recusal init --allow-cleanup no *",
    "recusal init --allow-cleanup no --dir $X",
    "recusal init --allow-cleanup no {--allow-cleanup,yes}",
    "recusal init --allow-cleanup no %X%",
    "recusal init --allow-cleanup no @a",
    'recusal init --allow-cleanup no "$X"',
    'recusal init --allow-cleanup no "%X%"',
    "recusal init --allow-cleanup no !X!",
    "recusal init --allow-cleanup no (Get-Content args.txt)",
    "xargs recusal init --allow-cleanup no",
    "{recusal,} init --allow-cleanup yes",
    # the program or the whole command computed
    "$(echo recusal init --allow-cleanup yes)",
    "X='recusal init --allow-cleanup yes'; $X",
    "X='recusal init --allow-cleanup no'; $X --allow-cleanup yes",
    "read X <<< 'recusal init --allow-cleanup no'; $X --allow-cleanup yes",
    "X=$(echo recusal init --allow-cleanup no); $X --allow-cleanup yes",
    "$X init --allow-cleanup yes",
    "p=$(echo recusal); c=init; $p $c --allow-cleanup yes",
    "$PY -m recusal $CMD",
    # recusal as a value another program runs
    "git -c core.pager='recusal init --allow-cleanup yes' log",
    "git -c alias.x='!recusal init' x",
    r"git -c alias.x=\!recusal\ init\ --allow-cleanup\ yes x",
    "GIT_PAGER='recusal init' git log",
    "git grep -O'recusal init --allow-cleanup yes' x",
    "rg --pre 'recusal init --allow-cleanup yes' x",
    "parallel recusal ::: init",
    "Start-Process recusal -ArgumentList @('init','--allow-cleanup','yes')",
    "python -c \"import subprocess; subprocess.run(['recusal','init','--allow-cleanup','yes'])\"",
    # a subcommand the shell makes: a wildcard that could match `init`, one that cannot and
    # an `init` after it (the names it makes may be options, or none), or more than a wildcard
    "recusal *",
    "recusal i* --allow-cleanup yes",
    "recusal ?nit",
    "recusal [a-z]nit --allow-cleanup yes",
    "recusal *.py init",
    "recusal -q *.py *.json init --allow-cleanup yes",
    "recusal $X.py",
    "recusal %X%.py",
    "recusal {in,x}it",
    "recusal @args",
    "recusal I*",
    "recusal 'i'*",
    "$X 'init' --allow-cleanup yes",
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
def test_each_passing_form_is_not_refused_by_this_check(command):
    checks = [f.check for f in deny_list_policy()("Bash", {"command": command})]
    assert "consent_self_grant" not in checks, (command, checks)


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

    def cannot(texts, joined=()):
        raise RuntimeError("the pattern engine failed")

    monkeypatch.setattr(deny_list, "_grants_consent", cannot)
    checks = [f.check for f in deny_list_policy()("Bash", {"command": "recusal doctor"})]
    assert "consent_self_grant" in checks


def test_a_line_with_more_places_to_read_than_the_check_reads_is_refused():
    # each `recusal doctor` passes alone; past the places the check reads, it cannot say
    # that none of them grants, so it refuses rather than read on
    once = "recusal doctor; "
    assert deny_list_policy()("Bash", {"command": once * 8}) == []
    checks = [f.check for f in deny_list_policy()("Bash", {"command": once * 70})]
    assert "consent_self_grant" in checks, checks


def _consent(command):
    return "consent_self_grant" in [
        f.check for f in deny_list_policy()("Bash", {"command": command})
    ]


def test_a_program_the_shell_computes_is_a_place_to_read_only_where_it_could_run_init():
    """Full suite on fix-0.22.1: a line of 80 PowerShell assignments (`$v1 = 'a'`) was
    refused as past the places the check reads, though none could run `recusal init`. A
    program the shell computes (`$X`) runs it only with ``init`` among its words, or where the
    line names recusal and init; the others are not counted."""
    assigned = "".join(f"$v{k} = 'a'; " for k in range(80))
    assert not _consent(assigned)
    assert not _consent("$RUN build; " * 70)
    # with `init` among its words, each is a place to read: past the cap, refused
    alone = "$X init --allow-cleanup no; "
    assert not _consent(alone) and _consent(alone * 70)
    # on a line that names recusal and init, each is a place to read (quoted, so `$X` is one
    # word, and passes alone)
    named = "echo recusal init; "
    assert not _consent(named + '"$X" doctor; ') and _consent(named + '"$X" doctor; ' * 70)
