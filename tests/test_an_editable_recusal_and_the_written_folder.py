"""An editable recusal, and the folder ``init`` writes into a Codex gate.

A folder that holds recusal's dist-info and no package is an editable install: only a path file
leads to the checkout, and a start without the site module does not read it. The look stops
there. Claude Code's gate refuses and says so, since nothing under ``.claude`` may name a folder
of this machine. Codex's goes from there to the folder ``init`` wrote, and to nothing else. The
same folder is the last one Codex's look comes to where it finds nothing at all."""

import os
import re
import shutil

import pytest
from started_gates import (
    BASE,
    CHECKOUT,
    CODEX,
    ENV,
    HOSTS,
    POSIX,
    POWERSHELL,
    REPAIR,
    WINDOWS,
    asked,
    cleared,
    imports,
    look_world,
)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    return look_world(tmp_path_factory.mktemp("look"))


@pytest.fixture
def world(made):
    yield made
    cleared(made)


# --- the sign of an editable install -------------------------------------------------------------


@pytest.mark.parametrize("how", (POSIX, POWERSHELL) if WINDOWS else (POSIX,))
@pytest.mark.parametrize(
    "name, where, shares, behind",
    [
        ("base", "user", "false", True),
        ("env", "env", "true", True),
        ("env", "env", "false", True),
        ("base", "base", "false", False),
    ],
    ids=["user's folder", "sharing environment", "environment", "base"],
)
def test_claude_code_refuses_an_editable_install_and_says_so(
    world, how, name, where, shares, behind
):
    """The ordinary start reads the checkout. The look must not pass over the folder and let
    the base's recusal judge instead."""
    python = world.env if name == "env" else world.the_base()
    if where == "user":
        site = world.user_site(python)
        site.mkdir(parents=True, exist_ok=True)
    else:
        site = python.site
    world.put_editable(site, CHECKOUT)
    if behind:
        world.put(world.the_base().site, BASE)
    world.shares(shares)
    today = imports(world, how, python, world.top / f"{name} project")
    assert today == CHECKOUT, "the set-up"
    answer = asked(world, how, name)
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert re.search("editable", answer.words, re.IGNORECASE), answer.words


@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_that_only_a_path_file_leads_to_is_refused_in_words(world, tmp_path, how):
    """A whole one, with its dist-info beside it, in another folder of packages. A gate starts
    without reading a path file, so that none can run before it: the call is refused."""
    elsewhere = tmp_path / "dist-packages"
    elsewhere.mkdir()
    world.put(elsewhere, CHECKOUT)
    (world.env.site / "elsewhere.pth").write_text(f"{elsewhere}\n", encoding="utf-8")
    assert imports(world, how, world.env, world.top / "env project") == CHECKOUT, "the set-up"
    answer = asked(world, how, "env")
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert re.search(r"recusal gate\b.*\brecusal\b", answer.words, re.I | re.S), answer.words
    assert "Traceback" not in answer.words, answer.words


def test_codex_never_looks_in_the_user_s_folder_for_the_sign_either(world):
    base = world.the_base()
    site = world.user_site(base)
    site.mkdir(parents=True, exist_ok=True)
    world.put_editable(site, CHECKOUT)
    world.put(base.site, BASE)
    answer = asked(world, CODEX, "base")
    assert (answer.kind, answer.loaded) == ("pass", {BASE}), answer.words


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize(
    "beside",
    [
        "recusal_openai-0.4.0.dist-info",
        "recusal_openai_agents-0.4.0.dist-info",
        "recusal_langgraph-0.4.0.dist-info",
        "recusal-openai-0.4.0.dist-info",
        "~ecusal-0.23.2.dist-info",
        "~ecusal",
    ],
)
def test_only_recusal_s_own_name_is_the_sign(world, how, beside):
    """An adapter's dist-info, or what a broken uninstall left, stops nothing: the look goes on
    to the folder behind it."""
    world.put_info(world.env.site, beside)
    world.put(world.the_base().site, BASE)
    world.shares("true")
    answer = asked(world, how, "env")
    assert (answer.kind, answer.loaded) == ("pass", {BASE}), answer.words


def _unreadable(info):
    """Every file of a dist-info made one that no reader can take: garbage, a folder in a
    file's place, and off Windows no permission to read."""
    for name in ("RECORD", "direct_url.json", "INSTALLER"):
        (info / name).write_bytes(b"\xff\xfe\x00{[" * 50)
    (info / "METADATA").unlink()
    (info / "METADATA").mkdir()
    if not WINDOWS:
        for file in info.iterdir():
            if file.is_file():
                file.chmod(0)


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("package", [True, False], ids=["with the package", "the sign alone"])
def test_the_sign_is_read_by_its_name_and_no_file_in_it_is_opened(world, how, package):
    if package:
        world.put(world.env.site, ENV, info=False)
    _unreadable(world.put_info(world.env.site, "recusal-0.23.2.dist-info"))
    world.put(world.the_base().site, BASE)
    world.shares("true")
    answer = asked(world, how, "env")
    if package:
        assert (answer.kind, answer.loaded) == ("pass", {ENV}), answer.words
    else:
        assert (answer.kind, answer.loaded) == ("refused", set()), answer.words


# --- the folder init wrote, for Codex --------------------------------------------------------------


@pytest.fixture
def written(world, tmp_path_factory):
    """Projects whose Codex gate was written while recusal stood where the test put it."""
    made = []

    def init(name):
        project = world.project(name)
        made.append(project)
        world.init(project, world.env)
        return project

    yield init
    for project in made:
        shutil.rmtree(str(project))


def _codex(world, project):
    return world.ask(CODEX, project)


def test_codex_judges_by_the_written_folder_where_recusal_is_editable(world, written):
    world.put_editable(world.env.site, CHECKOUT)
    answer = _codex(world, written("editable"))
    assert (answer.kind, answer.loaded) == ("pass", {CHECKOUT}), answer.words


def test_codex_judges_by_the_written_folder_where_the_look_finds_nothing(world, written):
    world.put_editable(world.env.site, CHECKOUT)
    project = written("nothing found")
    for entry in ("_editable_impl_recusal.pth", "recusal-9.9.9.dist-info"):
        path = world.env.site / entry
        shutil.rmtree(str(path)) if path.is_dir() else path.unlink()
    answer = _codex(world, project)
    assert (answer.kind, answer.loaded) == ("pass", {CHECKOUT}), answer.words


def test_a_wheel_put_in_after_an_editable_install_judges(world, written):
    """The written folder still holds the old checkout, and the look comes first."""
    checkout = world.put_editable(world.env.site, CHECKOUT)
    project = written("then a wheel")
    for entry in ("_editable_impl_recusal.pth", "recusal-9.9.9.dist-info"):
        path = world.env.site / entry
        shutil.rmtree(str(path)) if path.is_dir() else path.unlink()
    world.put(world.env.site, ENV)
    assert (checkout / "recusal").is_dir()
    answer = _codex(world, project)
    assert (answer.kind, answer.loaded) == ("pass", {ENV}), answer.words


@pytest.mark.parametrize("behind", [True, False], ids=["another in the base", "no other"])
def test_a_wheel_that_became_editable_is_refused(world, written, behind):
    """The sign sends the look to the written folder and nowhere else, and the package is no
    longer there."""
    world.put(world.env.site, ENV)
    project = written("then editable")
    world.empty(world.env.site)
    world.put_editable(world.env.site, CHECKOUT)
    if behind:
        world.put(world.the_base().site, BASE)
        world.shares("true")
    answer = _codex(world, project)
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert REPAIR.search(answer.words), answer.words


def test_a_written_folder_that_is_gone_is_refused(world, written):
    world.put_editable(world.env.site, CHECKOUT)
    project = written("gone")
    shutil.rmtree(str(world.top / "checkout"))
    answer = _codex(world, project)
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert REPAIR.search(answer.words), answer.words


def test_a_written_folder_that_is_gone_is_no_matter_where_the_look_finds_one(world, written):
    world.put_editable(world.env.site, CHECKOUT)
    project = written("gone and found")
    world.empty(world.env.site)
    world.put(world.env.site, ENV)
    assert not (world.top / "checkout").exists()
    answer = _codex(world, project)
    assert (answer.kind, answer.loaded) == ("pass", {ENV}), answer.words


def test_the_written_folder_is_one_line_of_the_gate_file(world, written):
    """Two gates written for two folders differ in one line, and it names the folder."""
    world.put(world.env.site, ENV)
    first = written("one folder")
    world.empty(world.env.site)
    world.put_editable(world.env.site, CHECKOUT)
    second = written("another folder")
    texts = [
        next((p / ".codex" / "hooks").glob("*.py")).read_text(encoding="utf-8").splitlines()
        for p in (first, second)
    ]
    assert len(texts[0]) == len(texts[1])
    differ = [pair for pair in zip(*texts) if pair[0] != pair[1]]
    assert len(differ) == 1, differ
    for line, folder in zip(differ[0], (world.env.site, world.top / "checkout")):
        spelled = line.replace("\\\\", "\\").replace("\\", "/")
        assert os.path.normcase(folder.as_posix()).replace("\\", "/") in os.path.normcase(
            spelled
        ).replace("\\", "/")
