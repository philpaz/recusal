"""The line Codex gives to a POSIX system's shell. Where a session names no shell the host takes
``$SHELL -lc``, and that need not be a POSIX sh: fish reads neither ``$?`` nor sh's braces. So
the line is one plain call, a program and quoted words, and what needs sh stands inside a word
that ``/bin/sh -c`` is given."""

import json
import re
import shlex
import shutil
import subprocess

import installed_recusal
import pytest
from started_gates import PASSES, REFUSED, WINDOWS, World

from recusal import codex

NAMES = ["plain", "a blank", "it's", "a $HOME", "a `b`", "é"]
#: A word every shell here reads alike: plain letters, or text in single quotes, with a single
#: quote itself in double ones.
WORD = re.compile(r"""(?:[A-Za-z0-9_@%+=:,./-]|'[^']*'|"'")+""")


@pytest.mark.parametrize("name", NAMES)
def test_the_line_is_one_call_of_sh_with_quoted_words(name):
    python, gate = f"/opt/{name}/bin/python", f"/home/{name}/recusal_gate.py"
    line = codex.hook_commands(python, gate)["command"]
    words = line.split("/bin/sh", 1)
    assert words[0] == "" and shlex.split(line)[:2] == ["/bin/sh", "-c"], line
    rest, at = line, 0
    while rest:
        word = WORD.match(rest)
        assert word, (at, rest)
        rest = rest[word.end() :]
        assert not rest or rest[0] == " " and rest[1:2] not in ("", " "), rest
        rest = rest[1:]
        at += 1
    # fish reads a backslash in single quotes, sh does not
    assert "\\" not in line and "\n" not in line


def _world(top):
    top.mkdir()
    world = World(top, base=False)
    world.put(world.env.site, "0.0.1")
    world.init(world.project("the project's"), world.env)
    return world


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    """The interpreter and the project in folders whose name holds all of it."""
    return _world(tmp_path_factory.mktemp("login") / "it's a $HOME `b` é")


def _shell(name):
    found = shutil.which(name)
    if name == "sh":
        found = installed_recusal.git_bash() if WINDOWS else "/bin/sh"
    if found is None:
        pytest.skip(f"{name} is not installed")
    return found


def _registered(world):
    file = world.top / "the project's" / ".codex" / "hooks.json"
    return json.loads(file.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]


def _ask(world, shell, what, command=None):
    project = world.top / "the project's"
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "turn_id": "t",
        "model": "m",
        "permission_mode": "default",
        "cwd": str(project),
        "tool_name": "Bash",
        "tool_input": what,
    }
    ran = subprocess.run(
        [shell, "-lc", command or _registered(world)["command"]],
        input=json.dumps(event).encode("utf-8"),
        capture_output=True,
        timeout=120,
        cwd=str(project),
        env=world.variables(),
    )
    return ran.returncode, ran.stderr.decode("utf-8", "replace")


@pytest.mark.parametrize("name", ["sh", "fish", "zsh"])
def test_the_line_answers_in_every_login_shell(world, name):
    shell = _shell(name)
    passes, refused = _ask(world, shell, PASSES), _ask(world, shell, REFUSED)
    kept = world.env.exe.with_name("kept")
    world.env.exe.rename(kept)
    try:
        gone = _ask(world, shell, PASSES)
    finally:
        kept.rename(world.env.exe)
    assert passes[0] == 0, passes
    assert refused[0] == 2 and "Recusal refused" in refused[1], refused
    assert "did not run" not in refused[1], "the gate ran, and its words are enough"
    assert gone[0] == 2 and "recusal" in gone[1].lower(), gone


@pytest.mark.parametrize("name", ["it's", "a blank"])
def test_the_line_answers_from_a_folder_with_such_a_name(tmp_path, name):
    world = _world(tmp_path / name)
    shell = _shell("sh")
    passes, refused = _ask(world, shell, PASSES), _ask(world, shell, REFUSED)
    assert passes[0] == 0, passes
    assert refused[0] == 2 and "Recusal refused" in refused[1], refused
    assert "did not run" not in refused[1], "the gate ran, and its words are enough"


@pytest.mark.parametrize("name", ["sh", "fish", "zsh"])
def test_without_a_bin_sh_the_host_is_told_of_a_failure(world, name):
    """Nothing of the line runs then, so the end is the outer shell's own: 127, the same for a
    call that passes. The host reads 2 as a refusal and 127 as a hook that failed, and what a
    failed hook means is what is registered beside the line."""
    handler = _registered(world)
    line = handler["command"]
    assert line.startswith("/bin/sh ")
    gone = "/no-such-folder/sh" + line[len("/bin/sh") :]
    for what in (PASSES, REFUSED):
        code, words = _ask(world, _shell(name), what, gone)
        assert code == 127 and "no-such-folder" in words, (code, words)
    assert handler["onFailure"] == "block"
