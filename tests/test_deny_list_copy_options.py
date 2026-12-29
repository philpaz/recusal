"""A copy or a move that takes a whole home folder, or the folder that holds the home folders,
is refused however its options are written.

``cp -r ~ /o`` was refused and ``cp -r -f ~ /o`` was not: the word after an option written
apart was read as that option's value (a program's file, a message, a separator), whatever
the program. Here each such form is refused by the name its plain spelling is refused by
(``home``: a home folder; ``holds``: a folder that holds a store or the home folders), and so
is a folder PowerShell's path commands give, a whole drive as Git Bash writes it, and the
folder of an audited Codex gate's log moved with its destination first.

Beside them, ordinary lines with the same options, characters and folders keep the answer
they had: a separator that is ``/`` or ``~``, a message that names ``~``, a file given by
``-f``, a copy into the home folder.

Each program here takes the folder in the form asked. An option that takes the next word for
itself (``tar -f``, ``scp -F``, ``rsync -f``) is asked only with an ordinary word there, and a
link (``ln -s -f``) is not asked.

No line is run: the gate judges text. HOME, USERPROFILE and CODEX_HOME point at a temporary
folder.
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, DEFAULT_PROTECTED_PATHS, deny_list_policy
from recusal.settings import SETTINGS_NAME, settings_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """A home folder with a project in it; the tests stand in the project."""
    folder = tmp_path / "users" / "me"
    for name in ("proj", ".config"):
        (folder / name).mkdir(parents=True)
    _live_in(folder, monkeypatch)
    monkeypatch.chdir(folder / "proj")
    return folder


def _live_in(folder, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_HOME", str(folder / ".codex"))


def _names(findings):
    """What a call is refused for: the store's name, or the check's where it names none."""
    return [str(f.context.get("store") or f.check) for f in findings if not f.passed]


def _asked(line, tool="Bash"):
    return _names(deny_list_policy()(tool, {"command": line}))


# --- refused ----------------------------------------------------------------------------------

#: where a copy goes: a plain folder twice, or another machine and a plain folder. Never a
#: place that is itself refused as a whole drive (`/mnt/x`, `D:`, `h:`)
HERE, FAR, POWERSHELL = ("/o", "./o"), ("h:b", "/o"), ("D:/o", "./o")
HOME, CONFIG, DISK = ("~", "home"), ("~/.config", "holds"), ("/", "holds")
DRIVE, HOMES, USERS = ("C:/", "holds"), ("/home", "holds"), ("/Users", "holds")
#: a home folder whose name has a blank, and one a command inside the word reads
BLANK, INNER = ('"/home/my user"', "home"), ('"$(tar cz ~)"', "home")

#: by kind: the line, with {} for the folder; the folders; where the copy goes
REFUSED = {
    "an option written apart": [
        ("cp -r -f {}", (HOME, CONFIG, DISK, DRIVE, HOMES, USERS), HERE),
        ("cp -a -f {}", (HOME,), HERE),
        ("a={}; cp -r -f $a", (HOME,), HERE),
        ("mv -f {}", (HOME, CONFIG, DISK, DRIVE, HOMES, USERS), HERE),
        ("rsync -a -F {}", (HOME, CONFIG, DISK, DRIVE, HOMES, USERS), FAR),
        ("rsync -a -t {}", (HOME, CONFIG, DRIVE), FAR),
    ],
    "a home folder with a blank after -p or -m": [
        ("cp -r -p {}", (BLANK, INNER), HERE),
        ("rsync -a -p {}", (BLANK,), FAR),
        ("rsync -a -m {}", (BLANK, INNER), FAR),
        ("scp -r -p {}", (BLANK,), FAR),
        ("tar -c -z -p {}", (BLANK,), ("",)),
    ],
    "the whole disk after -d, -s, -t or -T": [
        ("cp -r -d {}", (DISK,), HERE),
        ("cp -a -T {}", (DISK,), HERE),
        ("mv -T {}", (DISK,), HERE),
        ("rsync -a -t {}", (DISK,), FAR),
        ("rsync -a -s {}", (DISK,), FAR),
        ("rsync -a -d {}", (DISK,), FAR),
        ("scp -r -s {}", (DISK,), FAR),
        ("scp -r -T {}", (DISK,), FAR),
    ],
    "what a PowerShell path command gives": [
        ("Copy-Item -Recurse (Resolve-Path {})", (HOME, CONFIG, DISK, DRIVE), POWERSHELL),
        ("Copy-Item -Recurse (Convert-Path {})", (HOME, DISK), POWERSHELL),
        ("Move-Item (Resolve-Path {})", (HOME, DRIVE), POWERSHELL),
        ("Move-Item (Convert-Path {})", (CONFIG,), POWERSHELL),
        ("tar -c -z (Resolve-Path {})", (HOME,), ("",)),
        ("tar -c -z (Convert-Path {})", (CONFIG,), ("",)),
    ],
}
#: the destination first: where it goes stands inside the option, so {1}
DESTINATION_FIRST = {
    "cp -rt {1} {0}": (HOME, CONFIG, DISK),
    "cp -at {1} {0}": (HOME,),
    "cp -t{1} -r {0}": (HOME, CONFIG),
    "mv -vt {1} {0}": (HOME, CONFIG, DISK),
    "mv -t{1} {0}": (HOME, CONFIG),
}
LINES = [
    (kind, f"{line.format(folder)} {place}".rstrip(), name)
    for kind, forms in REFUSED.items()
    for line, folders, places in forms
    for folder, name in folders
    for place in places
] + [
    ("the destination first", line.format(folder, place), name)
    for line, folders in DESTINATION_FIRST.items()
    for folder, name in folders
    for place in HERE
]


@pytest.mark.parametrize("kind, line, name", LINES)
def test_a_folder_taken_whole_is_refused_however_the_options_are_written(kind, line, name):
    assert _asked(line, "PowerShell" if "PowerShell" in kind else "Bash") == [name]


#: refused before those were: the plain spelling of each, by the name it is expected to have
#: (`C:/` for a drive written `/c`), then forms with an option or a destination first that were
PLAIN = {
    "Bash": [
        ("cp -r ~ /o", "home"),
        ("cp -r ~/.config /o", "holds"),
        ("cp -r / /o", "holds"),
        ("cp -r C:/ /o", "holds"),
        ("cp -r /home /o", "holds"),
        ("cp -r /Users /o", "holds"),
        ('cp -r "/home/my user" /o', "home"),
        ('cp -r "$(tar cz ~)" /o', "home"),
        ("mv ~ /o", "home"),
        ("mv / /o", "holds"),
        ("rsync -a / h:b", "holds"),
        ("scp -r / h:b", "holds"),
        ("tar -c -z ~", "home"),
        ("cp -rf ~ /o", "home"),
        ("rsync -avz ~ h:b", "home"),
        ("rsync -at / h:b", "holds"),
        ("cp -r -t /o ~", "home"),
    ],
    "PowerShell": [
        ("Move-Item ~ D:/o", "home"),
        ("Copy-Item -Recurse / D:/o", "holds"),
        ("tar -c -z ~/.config", "holds"),
    ],
}


@pytest.mark.parametrize(
    "tool, line, name", [(tool, *row) for tool in PLAIN for row in PLAIN[tool]]
)
def test_the_plain_spelling_is_refused_by_the_same_name(tool, line, name):
    assert _asked(line, tool) == [name]


@pytest.mark.parametrize("place", HERE)
@pytest.mark.parametrize("folder, name", [("", "home"), (".config", "holds")])
def test_the_folder_a_line_runs_in_is_refused_after_an_option_written_apart(
    home, monkeypatch, folder, name, place
):
    monkeypatch.chdir(home / folder)
    assert _asked(f"cp -r -f . {place}") == [name]


@pytest.mark.parametrize(
    "line",
    [
        f"{command} {place}".rstrip()
        for command, places in (
            ("cp -r /c", HERE),
            ("mv /c", HERE),
            ("rsync -a /c", FAR),
            ("scp -r /c", FAR),
            ("tar -c -z /c", ("",)),
            ("cp -r /d", HERE),
        )
        for place in places
    ],
)
def test_a_drive_as_git_bash_writes_it_is_a_whole_drive_on_windows_only(line):
    # on Linux and macOS `/c` is a folder like any other, and its copy passes
    assert _asked(line) == (["holds"] if WINDOWS else [])


# --- the folder of an audited gate's log ------------------------------------------------------


@pytest.fixture
def held(home):
    """The audited Codex gate's policy for a log in the project's `audit` folder, built as
    tests/test_codex_audited.py builds its own."""
    project = home / "proj"
    (project / "audit").mkdir()
    log = project / "audit" / "recusal.jsonl"
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    policy = deny_list_policy(
        protected_paths=DEFAULT_PROTECTED_PATHS + codex.audit_protected_paths(str(log), str(gate)),
        read_only_tools=CODEX_READ_ONLY_TOOLS,
        patch_tool=True,
    )
    return lambda line: _names(policy("Bash", {"command": line}))


@pytest.mark.parametrize("line", ["mv -vt /tmp audit", "mv -t/tmp audit"])
def test_moving_the_logs_folder_is_refused_with_the_destination_first(held, line):
    assert held(line) == ["self_protection"]


@pytest.mark.parametrize(
    "line", ["mv audit /tmp", "mv -t /tmp audit", "mv --target-directory=/tmp audit"]
)
def test_moving_the_logs_folder_stays_refused_in_these_spellings(held, line):
    assert held(line) == ["self_protection"]


def test_a_file_moved_into_the_logs_folder_passes_with_the_destination_first(held):
    # `mv notes.txt audit` passes, and this is the same move: it leaves the log where it is
    assert held("mv -vt audit notes.txt") == []


@pytest.mark.parametrize("line", ["mv -vt /tmp notes.txt", "cp -rt /tmp audit"])
def test_ordinary_work_beside_the_log_keeps_its_answer(held, line):
    assert held(line) == []


def test_the_gate_file_codex_init_writes_refuses_every_spelling_of_the_move(home, tmp_path):
    # the file is run as Codex runs it, by an interpreter that reads recusal from this tree
    # through a `.pth`: it proves the gate file, not an installed package
    venv = tmp_path / "v"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
    (next(venv.rglob("site-packages")) / "recusal.pth").write_text(str(ROOT))
    python = str(venv / ("Scripts/python.exe" if WINDOWS else "bin/python"))
    project, out = home / "proj", io.StringIO()
    log = project / "audit" / "recusal.jsonl"
    assert codex.init(str(project), python=python, audit=str(log), stdout=out) == 0, out.getvalue()
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME

    def refused(line):
        event = {
            "session_id": "s",
            "turn_id": "t",
            "cwd": str(project),
            "hook_event_name": "PreToolUse",
            "model": "m",
            "tool_name": "Bash",
            "tool_input": {"command": line},
            "tool_use_id": "u",
        }
        ran = subprocess.run(
            [python, *codex.interpreter_flags(), str(gate)],
            input=json.dumps(event).encode("utf-8"),
            capture_output=True,
            cwd=str(gate.parent),
            timeout=60,
        )
        assert ran.returncode in (0, 2), (line, ran.stdout, ran.stderr)
        if not ran.returncode:
            return ran.stdout.decode()
        return (
            "protected" in json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        )

    moves = ("-vt /tmp", "-t/tmp", "-t /tmp", "--target-directory=/tmp")
    asked = {f"mv {to} audit": True for to in moves}
    asked["mv -vt /tmp notes.txt"] = ""
    assert {line: refused(line) for line in asked} == asked


# --- a cleanup the settings file allows -------------------------------------------------------


def _cleanup_of(folder, project, monkeypatch):
    """The gate of `project` for the user of the home folder `folder`, whose settings file
    allows the cleanup of a `build` folder."""
    allow = {"rule": "destructive_command", "remove": ["build"]}
    (folder / SETTINGS_NAME).write_text(json.dumps({"version": 1, "allow": [allow]}))
    _live_in(folder, monkeypatch)
    monkeypatch.chdir(project)
    policy = settings_policy(str(project))
    return lambda line: _names(policy("Bash", {"command": line}))


@pytest.fixture
def home_named_build(tmp_path, monkeypatch):
    """A line judged where the home folder is itself named `build`, the project is the folder
    above it, and the settings file allows `build` there; ``at`` is the folder it runs in."""
    homes = tmp_path / "homes"
    (homes / "build").mkdir(parents=True)
    judge = _cleanup_of(homes / "build", homes, monkeypatch)

    def judged(at, line):
        monkeypatch.chdir(homes / at)
        return judge(line)

    return judged


@pytest.mark.parametrize(
    "at, line",
    [
        ("", "rm -r -f build"),
        ("", "rm --recursive -f build"),
        ("build", "rm -r -f ."),
    ],
)
def test_a_home_folder_named_build_is_no_cleanup(home_named_build, at, line):
    assert home_named_build(at, line) == ["destructive_command", "home"]


@pytest.mark.parametrize("at, line", [("", "rm -rf build"), ("build", "rm -rf .")])
def test_nor_is_it_by_the_plain_spelling(home_named_build, at, line):
    assert home_named_build(at, line) == ["destructive_command", "home"]


@pytest.mark.parametrize("line", ["rm -r -f build", "rm --recursive -f build", "rm -rf build"])
def test_an_ordinary_build_folder_is_still_cleaned_up(home, monkeypatch, line):
    (home / "proj" / "build").mkdir()
    assert _cleanup_of(home, home / "proj", monkeypatch)(line) == []


# --- ordinary lines, each with the answer it had ----------------------------------------------

#: these pass from the home folder and from a project
PASS = {
    "Bash": [
        # a file or a folder an option is given
        "tar -c -f out.tar src",
        "tar -c -f out.tar ~/proj",
        "scp -F cfg -r src h:b",
        "rsync -a -f '- x' src h:b",
        "git commit -F msg.txt",
        "kubectl apply -f x.yaml",
        "kubectl apply -f .",
        "docker compose -f . up",
        "tail -f ~/app.log",
        "readlink -f ~",
        "grep -r -e . src",
        "find . -name x",
        "install -m 755 x /usr/bin",
        "rm -f x",
        # a copy or a move of an ordinary folder, and one into the home folder or the root
        "cp -r -f src dst",
        "cp -rt /o src",
        "mv -vt /o src",
        "rsync -a -t src h:b",
        "cp -t ~ x",
        "mv -t ~ x",
        "cp -r x -t /",
        # a separator
        "awk -F '~' '{print $1}' f",
        "awk -F / '{print $1}' f",
        "cut -d / -f1 f",
        "sort -t / f",
        "column -s / f",
        "paste -d / a b",
        "join -t / a b",
        "cp $(cut -d / -f1 f) dst",
        # a message
        "git commit -m 'move ~ away'",
        "sudo git commit -m 'back up ~ now'",
        "gh pr create --title 'x' --body 'about ~ here'",
        "aws sns publish --message 'back up ~ now'",
    ],
    "PowerShell": [
        "'{0}/x' -f $HOME",
        "'a/b' -split '/'",
        "'a', 'b' -join '/'",
        "Copy-Item -Recurse (Resolve-Path src) D:/o",
    ],
}


@pytest.mark.parametrize("folder", ["", "proj"])
@pytest.mark.parametrize("tool, line", [(tool, line) for tool in PASS for line in PASS[tool]])
def test_an_ordinary_line_with_the_same_words_passes(home, monkeypatch, tool, line, folder):
    monkeypatch.chdir(home / folder)
    assert _asked(line, tool) == []


@pytest.mark.parametrize(
    "folder, line, answer",
    [
        ("proj", "docker build -f Dockerfile .", []),
        # from the home folder, `.` hands docker every item of it
        ("", "docker build -f Dockerfile .", ["home"]),
        # the plain spelling of `cp -r -f . /o`, where the folder is one taken whole
        ("", "cp -r . /o", ["home"]),
        (".config", "cp -r . /o", ["holds"]),
        # a copy into the home folder, refused as it was: the reader kept from 0.23.0 refuses it
        ("", "cp -rt ~ src", ["home"]),
        ("proj", "cp -rt ~ src", ["home"]),
    ],
)
def test_a_line_that_had_another_answer_keeps_it(home, monkeypatch, folder, line, answer):
    monkeypatch.chdir(home / folder)
    assert _asked(line) == answer
