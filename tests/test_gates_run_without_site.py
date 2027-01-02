"""A gate ``recusal init`` writes starts its interpreter isolated and without the site module, so
no file of the project runs before the gate or beside it.

The project is installed editable into the environment that runs the gate: a path file there
names the project's folder, as every build backend leaves one. With the site module on, Python
then loads a start-up file from the project (``sitecustomize``, and names its own library looks
for) before the gate has read a line. Each file planted here leaves a mark when it runs."""

import os
import re
import shlex

import pytest
from started_gates import ALL, CODEX, PASSES, POSIX, POWERSHELL, REFUSED, WINDOWS, World, letters

from recusal import codex

VERSION = "0.0.1"

#: What the project holds: (which of the two planted folders, the file).
PLANTED = {
    "sitecustomize.py": ("files", "sitecustomize.py"),
    "sitecustomize/": ("folder", "sitecustomize/__init__.py"),
    "usercustomize.py": ("files", "usercustomize.py"),
    "org/python/core.py": ("files", "org/python/core.py"),
    "apport_python_hook.py": ("files", "apport_python_hook.py"),
    "recusal/": ("files", "recusal/__init__.py"),
}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("gates"), base=False)
    world.put(world.env.site, VERSION)
    for name in ("files", "folder"):
        world.init(world.project(name), world.env)
    for name, (where, file) in PLANTED.items():
        world.put_mark(world.top / where / file, name)
    return world


@pytest.fixture(scope="module")
def judged(world):
    """What each registered gate answered, by (how, planted folder, call); each asked once."""
    seen = {}

    def ask(how, where, call):
        if (how, where, call) not in seen:
            (world.env.site / "project.pth").write_text(f"{world.top / where}\n", encoding="utf-8")
            what = PASSES if call == "passes" else REFUSED
            seen[how, where, call] = world.ask(how, world.top / where, what)
        return seen[how, where, call]

    return ask


# --- the start -------------------------------------------------------------------------------


@pytest.mark.parametrize("how", [POSIX, POWERSHELL] if WINDOWS else [POSIX])
def test_every_start_of_a_launcher_is_isolated_and_without_site(world, how):
    """The start that asks an interpreter for recusal and the one that runs the gate, for each
    command the launcher tries. The last command is the only one that finds recusal."""
    empty = world.environment(f"no recusal {how[8:12]}")
    order = ("py", "python", "python3") if how == POWERSHELL else ("python3", "python", "py")
    found = dict(zip(order, (empty.exe, empty.exe, world.env.exe)))
    shims = world.shims(f"shims {how[8:12]}", how, **found)
    answer = world.ask(how, world.top / "files", path=[shims])
    assert (answer.kind, answer.loaded) == ("pass", {VERSION}), answer.words
    starts = world.started()
    assert {name for name, *_ in starts} == set(order)
    without = [start for start in starts if not {"I", "S"} <= letters(start[1:])]
    assert without == []


def test_both_codex_command_lines_are_isolated_and_without_site():
    python, gate = os.path.abspath("a python"), os.path.abspath("a gate.py")
    lines = codex.hook_commands(python, gate)
    posix = shlex.split(lines["command"])
    assert posix[0] == "/bin/sh" and posix.count(python) == posix.count(gate) == 1, posix
    windows = re.match(r"& '([^']+)' ((?:-\w+ )+)'([^']+)';", lines["commandWindows"])
    assert windows is not None, lines["commandWindows"]
    assert lines["commandWindows"].count(python) == lines["commandWindows"].count(gate) == 1
    # what starts is the Python, its options, each once, and the gate: nothing between or after
    for words in (
        posix[posix.index(python) :],
        [windows.group(1), *windows.group(2).split(), windows.group(3)],
    ):
        assert (words[0], words[-1]) == (python, gate), words
        options = words[1:-1]
        assert all(re.fullmatch(r"-[A-Za-z]+", option) for option in options), words
        assert sorted("".join(option[1:] for option in options)) == ["I", "S", "u"], words


@pytest.mark.parametrize("how", ALL)
def test_the_process_that_judges_says_it_started_so(judged, how):
    ends = judged(how, "files", "passes").ends
    assert ends
    assert [end["flags"] for end in ends] == [[1, 1]] * len(ends)


@pytest.mark.parametrize("how", ALL)
def test_neither_pythonhome_nor_pythonpath_reaches_a_start(world, how):
    """A ``PYTHONHOME`` that names no Python ends every start that reads it."""
    nowhere = str(world.top / "no such folder")
    answer = world.ask(how, world.top / "files", PYTHONHOME=nowhere, PYTHONPATH=nowhere)
    assert (answer.kind, answer.loaded) == ("pass", {VERSION}), answer.words


# --- the project -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", PLANTED)
def test_each_planted_file_leaves_its_mark_when_it_runs(world, name):
    """The control: a mark that is absent below was not left, never lost."""
    import subprocess

    where, file = PLANTED[name]
    world.forget()
    subprocess.run(
        [str(world.env.exe), "-I", "-S", str(world.top / where / file)],
        check=True,
        env=world.variables(),
    )
    assert name in world.log.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", PLANTED)
@pytest.mark.parametrize("how", ALL)
def test_no_file_of_the_project_runs(judged, how, name):
    where = PLANTED[name][0]
    for call in ("passes", "refused"):
        assert name not in judged(how, where, call).marks, call


@pytest.mark.parametrize("where", ["files", "folder"])
@pytest.mark.parametrize("how", ALL)
def test_the_gate_still_answers(judged, how, where):
    passes, refused = judged(how, where, "passes"), judged(how, where, "refused")
    assert (passes.kind, passes.loaded) == ("pass", {VERSION}), passes.words
    assert refused.kind == ("refused" if how == CODEX else "deny"), refused.words
    assert refused.loaded == {VERSION}
    assert "could not start" not in refused.words


# --- after one judged call ---------------------------------------------------------------------


def _within(place, folder):
    return place == folder or place.startswith(folder.rstrip("\\/") + os.sep)


def _real(path):
    return os.path.normcase(os.path.realpath(path))


@pytest.mark.parametrize("call", ["passes", "refused"])
@pytest.mark.parametrize("how", ALL)
def test_every_loaded_module_is_the_library_s_or_recusal_s(world, judged, how, call):
    package = _real(world.env.site / "recusal")
    library = world.library(world.env)
    project = world.top / "files"
    gates = {_real(p) for p in project.glob(".c*/hooks/*.py")}
    ends = judged(how, "files", call).ends
    assert ends
    for end in ends:
        assert len(end["modules"]) > 20
        for module, places in end["modules"].items():
            for place in [_real(p) for p in places if p]:
                if _within(place, package) or (module == "__main__" and place in gates):
                    continue
                standard = any(_within(place, folder) for folder in library)
                assert standard and "site-packages" not in place, (module, place)


@pytest.mark.parametrize("call", ["passes", "refused"])
@pytest.mark.parametrize("how", ALL)
def test_the_import_path_holds_no_project_and_no_site_packages(world, judged, how, call):
    project = _real(world.top / "files")
    ends = judged(how, "files", call).ends
    assert ends
    for end in ends:
        for entry in end["path"]:
            assert entry not in ("", "."), end["path"]
            assert not _within(_real(entry), project), entry
            assert "site-packages" not in entry, entry
