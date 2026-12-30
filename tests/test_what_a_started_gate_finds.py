"""Smaller things of the look and of what a started gate loads, each with real starts: a look that
breaks, two ``pyvenv.cfg`` files, a Python that is too old, a gate file that is gone, the folder
a repair writes, and that what runs is this checkout."""

import ast
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import started_gates
from released_gates import HERE, Made, repair, write
from started_gates import (
    BASE,
    CLAUDE,
    CODEX,
    HOSTS,
    POSIX,
    POWERSHELL,
    ROOT,
    WINDOWS,
    asked,
    cleared,
    imports,
    look_world,
)

from recusal.__main__ import GATE_FILENAME

LAUNCHERS = (POSIX, POWERSHELL) if WINDOWS else (POSIX,)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    return look_world(tmp_path_factory.mktemp("finds"))


@pytest.fixture
def world(made):
    yield made
    cleared(made)


@pytest.mark.parametrize("how", LAUNCHERS)
def test_a_launcher_does_not_go_on_where_the_look_breaks(world, how):
    """The first interpreter's ``pyvenv.cfg`` holds a byte that is no text. What it has is not
    known, so it is not "nothing found", and the next one's recusal does not judge."""
    order = ("py", "python", "python3") if how == POWERSHELL else ("python3", "python", "py")
    first = world.environment(f"broken {how[8:12]}")
    with open(first.top / "pyvenv.cfg", "ab") as fh:
        fh.write(b"note = \xff\n")
    started = subprocess.run([str(first.exe), "-I", "-S", "-c", ""], env=world.variables())
    if started.returncode != 0:
        pytest.skip("this Python does not start with such a pyvenv.cfg")
    world.put(world.env.site, HERE)
    found = {name: world.env.exe if i else first.exe for i, name in enumerate(order)}
    shims = world.shims(f"shims broken {how[8:12]}", how, **found)
    answer = world.ask(how, world.top / "env project", path=[shims])
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("beside", ["true", "false"])
def test_the_pyvenv_cfg_beside_the_interpreter_comes_before_the_one_above(world, how, beside):
    world.put(world.the_base().site, BASE)
    world.shares("true" if beside == "false" else "false")
    above = world.env.top / "pyvenv.cfg"
    near = world.env.exe.parent / "pyvenv.cfg"
    text = re.sub(
        r"(?m)^(include-system-site-packages = ).*$",
        lambda line: line.group(1) + beside,
        above.read_text(encoding="utf-8"),
    )
    near.write_text(text, encoding="utf-8")
    try:
        today = imports(world, how, world.env, world.top / "env project")
        answer = asked(world, how, "env")
    finally:
        near.unlink()
    assert today == (BASE if beside == "true" else None), "the set-up"
    wanted = ("pass", {BASE}) if today else ("refused", set())
    assert (answer.kind, answer.loaded) == wanted, answer.words


def test_a_python_that_is_too_old_has_no_recusal_for_the_launcher(world):
    """Asked with ``--look``, the gate file of a project says 1 there: go on to the next. A
    recusal stands where the look of each version goes, so only the version can end it with 1:
    the folder's name holds the version everywhere but on Windows."""
    here = "python%d.%d" % sys.version_info[:2]
    folders = []
    for version in ("python3.9", "python3.8"):
        parts = [part.replace(here, version, 1) for part in world.env.site.parts[-3:]]
        folders.append(world.env.site.parents[2].joinpath(*parts))
    gate = world.top / "env project" / ".claude" / "hooks" / GATE_FILENAME

    def ends(version):
        code = f"import sys; sys.version_info = {version}; sys.argv = [sys.argv[1], '--look']; "
        code += "exec(compile(open(sys.argv[0], encoding='utf-8').read(), 'gate', 'exec'))"
        argv = [str(world.env.exe), "-I", "-S", "-c", code, str(gate)]
        return subprocess.run(argv, env=world.variables(), stdin=subprocess.DEVNULL).returncode

    made = [f.parent for f in folders if not f.parent.exists()]
    try:
        for folder in dict.fromkeys(folders):
            world.put(folder, HERE)
        assert ends("(3, 9, 0, 'final', 0)") == 0, "the set-up"
        assert ends("(3, 8, 20, 'final', 0)") == 1
    finally:
        for folder in made:
            shutil.rmtree(str(folder), ignore_errors=True)


@pytest.mark.parametrize("how", LAUNCHERS)
def test_a_launcher_says_that_the_gate_file_is_missing(world, how):
    world.put(world.env.site, HERE)
    gate = world.top / "env project" / ".claude" / "hooks" / GATE_FILENAME
    kept = gate.with_name("kept")
    gate.rename(kept)
    try:
        answer = asked(world, how, "env")
    finally:
        kept.rename(gate)
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    said = re.compile(r"missing|not there|not found|no gate|no such|does not exist|is gone")
    assert GATE_FILENAME in answer.words and said.search(answer.words), answer.words


def test_a_repair_writes_the_folder_that_is_installed_not_the_one_it_runs_from(world):
    """``python -m recusal`` in a folder that holds a checkout runs the checkout's."""
    world.put(world.env.site, HERE)
    project = world.project("holds a checkout")
    write(world, project, Made(CODEX, "0_23_2_codex_deny_list"))
    world.put(project, "9", info=False)
    ran = repair(world, project, "--host", "codex")
    assert ran.returncode == 0, (ran.stdout, ran.stderr)
    gate = next((project / ".codex" / "hooks").glob("*.py")).read_text(encoding="utf-8")
    # by the folder, not its spelling: Python 3.9 and 3.10 write `lib` for `Lib` on Windows
    written = [
        ast.literal_eval(line.split("=", 1)[1].strip())
        for line in gate.splitlines()
        if line.startswith("_RECUSAL_FOLDER = ")
    ]
    assert len(written) == 1 and os.path.samefile(written[0], world.env.site), written


@pytest.mark.parametrize("how", [CLAUDE, CODEX])
def test_every_module_a_started_gate_loads_is_this_checkout_s(world, how):
    package = world.put(world.env.site, HERE)
    answer = asked(world, how, "env")
    assert answer.kind == "pass" and len(answer.ends) == 1, answer.words
    loaded = {
        name: Path(places[0])
        for name, places in answer.ends[0]["modules"].items()
        if name.split(".")[0] == "recusal"
    }
    assert {"recusal", "recusal.deny_list", "recusal.settings"} <= set(loaded)
    for name, file in loaded.items():
        assert package.resolve() in file.resolve().parents, (name, file)
        here = (ROOT / "recusal" / file.resolve().relative_to(package.resolve())).read_bytes()
        if name != "recusal":  # its own says which copy it is, and leaves the mark read here
            assert file.read_bytes() == here, name


@pytest.mark.parametrize("made_of", ["this release", "0.23.2 itself"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_says_that_the_recusal_it_finds_is_older_than_the_gate(
    world, how, made_of, monkeypatch
):
    """0.23.2 is whole and loads, and has no ``_gate_start``, which a gate with the start asks. A
    person has it where one environment got the new release and the gate runs with another. A
    copy of this release without that module stands for it where 0.23.2 itself is not at hand."""
    if made_of == "0.23.2 itself":
        monkeypatch.setattr(started_gates, "ROOT", started_gates.release_0_23_2())
    package = world.put(world.env.site, "0.23.2")
    if made_of == "this release":
        # what its other modules take from that one is there under another name
        (package / "_gate_start.py").rename(package / "_of_another_name.py")
        for file in package.glob("*.py"):
            text = file.read_text(encoding="utf-8")
            if "from ._gate_start import " in text:
                text = text.replace("from ._gate_start import ", "from ._of_another_name import ")
                file.write_text(text, encoding="utf-8")
    answer = asked(world, how, "env")
    # exit 2, for either host
    assert (answer.kind, answer.loaded) == ("refused", {"0.23.2"}), answer.words
    words = " ".join(answer.words.split())
    assert os.path.normcase(str(world.env.site)) in os.path.normcase(words), words
    assert "older than this gate file" in words, words
