"""The Claude Code plugin's gate, started by the command its ``hooks.json`` registers: isolated,
without the site module, and with the recusal of the plugin's own folder and no other."""

import json
import os
import shutil

import pytest
from started_gates import (
    _TAIL,
    PASSES,
    POSIX,
    REFUSED,
    ROOT,
    World,
    letters,
)

OTHER = "9.9.9"


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    """A copy of the plugin whose recusal leaves marks, an environment with another recusal in
    it, and a project installed editable there, with a start-up file."""
    world = World(tmp_path_factory.mktemp("plugin"), base=False)
    world.put(world.env.site, OTHER)
    project = world.project("project")
    world.put_mark(project / "sitecustomize.py", "sitecustomize.py")
    (world.env.site / "project.pth").write_text(f"{project}\n", encoding="utf-8")
    mark = world.mark("site") + "\n"
    (world.env.site / "site_was_read.pth").write_text(mark, encoding="utf-8")
    return world


@pytest.fixture
def plugin(made, tmp_path):
    folder = tmp_path / "plugin"
    ignore = shutil.ignore_patterns("__pycache__", "*.png")
    shutil.copytree(str(ROOT / "claude-plugin"), str(folder), ignore=ignore)
    init = folder / "vendor" / "recusal" / "__init__.py"
    tail = _TAIL.format(log=str(made.log), version="the plugin's")
    init.write_text(init.read_text(encoding="utf-8") + tail, encoding="utf-8")
    return folder


def _ask(world, plugin, what, path=None):
    project = world.top / "project"
    hooks = json.loads((plugin / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    command = hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "cwd": str(project),
        "tool_name": "Bash",
        "tool_input": what,
    }
    env = world.variables(path or [world.env.exe.parent])
    env.update(CLAUDE_PLUGIN_ROOT=plugin.as_posix(), CLAUDE_PROJECT_DIR=project.as_posix())
    return world.start(POSIX, command, json.dumps(event), env, project)


def test_the_plugin_judges_with_its_own_recusal(made, plugin):
    passes, refused = _ask(made, plugin, PASSES), _ask(made, plugin, REFUSED)
    assert (passes.kind, passes.loaded) == ("pass", {"the plugin's"}), passes.words
    assert (refused.kind, refused.loaded) == ("deny", {"the plugin's"}), refused.words


def test_every_start_of_the_plugin_is_isolated_and_without_site(made, plugin):
    name = "shims for the plugin"
    shims = made.shims(name, POSIX, python3=made.env.exe, python=made.env.exe, py=made.env.exe)
    assert _ask(made, plugin, PASSES, path=[shims]).kind == "pass"
    starts = made.started()
    assert starts
    assert [start for start in starts if not {"I", "S"} <= letters(start[1:])] == []


def test_neither_the_project_nor_a_path_file_runs(made, plugin):
    assert _ask(made, plugin, PASSES).marks == set()


def test_after_one_call_only_the_library_and_the_plugin_are_loaded(made, plugin):
    vendor = os.path.normcase(os.path.realpath(str(plugin)))
    library = made.library(made.env)
    answer = _ask(made, plugin, PASSES)
    assert answer.ends
    for end in answer.ends:
        for module, places in end["modules"].items():
            for place in [os.path.normcase(os.path.realpath(p)) for p in places if p]:
                own = place.startswith(vendor + os.sep)
                standard = any(place.startswith(f.rstrip("\\/") + os.sep) for f in library)
                assert own or (standard and "site-packages" not in place), (module, place)
        assert not [p for p in end["path"] if "site-packages" in p or p in ("", ".")]


@pytest.mark.parametrize("damage", ["gone", "raises", "ends the process with 0"])
def test_a_plugin_whose_recusal_does_not_load_refuses(made, plugin, damage):
    vendored = plugin / "vendor" / "recusal"
    if damage == "gone":
        shutil.rmtree(str(vendored))
    else:
        line = "raise SystemExit(0)" if "0" in damage else "raise RuntimeError('made to fail')"
        init = vendored / "__init__.py"
        init.write_text(line + "\n" + init.read_text(encoding="utf-8"), encoding="utf-8")
    answer = _ask(made, plugin, PASSES)
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
