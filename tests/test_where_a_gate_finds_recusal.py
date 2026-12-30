"""Which recusal judges, where more than one is installed: the one the host's start has always
imported, or none and the call is refused. Never another one in silence.

A gate started without the site module has to find the package itself. For Claude Code the order
is Python's own: with a ``pyvenv.cfg``, the environment's folder, then, where that file shares
the system's packages, the user's folder and the base's; with none, the user's folder and the
interpreter's own. Codex has always started its gate isolated, so for it the user's folder is
never looked in.

Every row asks a registered gate about ``git status``. That it passes says a policy judged it;
the mark each copy leaves says which. Every row also asks today's ordinary start which recusal
it imports, so a row whose set-up is not what it says fails by its own words."""

import shutil
import sys
from typing import NamedTuple, Optional

import pytest
from started_gates import (
    BASE,
    CODEX,
    ENV,
    HOSTS,
    POSIX,
    USER,
    WINDOWS,
    asked,
    cleared,
    imports,
    look_world,
)

BESIDE = "0.0.55555"
PLACES = {"env": ENV, "user": USER, "base": BASE, "beside": BESIDE}
#: From Python 3.14 on, the folder of ``pyvenv.cfg`` is the environment's, also where the file
#: stands beside the interpreter; before, it is the one above the interpreter's.
FROM_3_14 = sys.version_info >= (3, 14)
#: The recusal of an environment with one in both of those folders, and with one in the second.
OF_BOTH, OF_ABOVE = (BESIDE, None) if FROM_3_14 else (ENV, ENV)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    return look_world(tmp_path_factory.mktemp("look"))


@pytest.fixture
def world(made):
    yield made
    cleared(made)


# --- the order -------------------------------------------------------------------------------


class Row(NamedTuple):
    python: str  # which interpreter runs the gate: the environment's or the base's
    holds: str  # where a recusal stands
    shares: Optional[str]  # the environment's line for the base's packages; None: no line
    claude: Optional[str]
    codex: Optional[str]
    beside: bool = False
    no_user: Optional[str] = None  # PYTHONNOUSERSITE


ROWS = {
    "only the environment": Row("env", "env", "false", ENV, ENV),
    "all three, not shared": Row("env", "env user base", "false", ENV, ENV),
    "all three, shared": Row("env", "env user base", "true", ENV, ENV),
    "the file beside the interpreter": Row(
        "env", "env base", "false", OF_ABOVE, OF_ABOVE, beside=True
    ),
    "beside, and a folder there": Row(
        "env", "env beside base", "false", OF_BOTH, OF_BOTH, beside=True
    ),
    "beside, shared, and both": Row(
        "env", "env beside base", "true", OF_BOTH, OF_BOTH, beside=True
    ),
    "beside, shared": Row("env", "base", "true", BASE, BASE, beside=True),
    "user and base, not shared": Row("env", "user base", "false", None, None),
    "base, shared": Row("env", "base", "true", BASE, BASE),
    "base, shared in capitals": Row("env", "base", "TRUE", BASE, BASE),
    "base, no line": Row("env", "base", None, BASE, BASE),
    "user and base, shared": Row("env", "user base", "true", USER, BASE),
    "user and base, no line": Row("env", "user base", None, USER, BASE),
    "user, shared": Row("env", "user", "true", USER, None),
    "user and base, shared, user off": Row("env", "user base", "true", BASE, BASE, no_user="1"),
    "no file: base": Row("base", "base", "false", BASE, BASE),
    "no file: user": Row("base", "user", "false", USER, None),
    "no file: user and base": Row("base", "user base", "false", USER, BASE),
    "no file: user and base, user off": Row("base", "user base", "false", BASE, BASE, no_user="1"),
    "no file: user, user off": Row("base", "user", "false", None, None, no_user="1"),
    "no file: user, off set to nothing": Row("base", "user base", "false", USER, BASE, no_user=""),
}


def _wanted(row, how):
    return row.codex if how == CODEX else row.claude


def _judges(row, how):
    """The one a started gate loads. A Codex gate also has in writing the folder ``init`` found,
    the environment's here, and comes to it last: also where the environment changed since."""
    kept = ENV if how == CODEX and "env" in row.holds.split() else None
    return _wanted(row, how) or kept


def _set_up(world, row, how):
    python = world.env if row.python == "env" else world.the_base()
    if row.python == "env" and row.shares != "false" and _wanted(row, how) is None:
        # the base's packages are read as well, and only a base made here is sure to have none
        world.the_base()
    for place in row.holds.split():
        if place == "user":
            site = world.user_site(python)
            site.mkdir(parents=True, exist_ok=True)
        else:
            site = {"env": world.env.site, "beside": world.beside()}.get(place)
            site = site or world.the_base().site
            site.mkdir(parents=True, exist_ok=True)
        world.put(site, PLACES[place])
    world.shares(row.shares, beside=row.beside)
    return python, {} if row.no_user is None else {"PYTHONNOUSERSITE": row.no_user}


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", ROWS)
def test_the_recusal_that_judges_is_the_one_the_host_s_start_imports(world, name, how):
    row = ROWS[name]
    python, extra = _set_up(world, row, how)
    project = world.top / f"{row.python} project"
    ordinary = imports(world, how, python, project, **extra)
    assert ordinary == _wanted(row, how), "the set-up"
    wanted = _judges(row, how)
    answer = asked(world, how, row.python, **extra)
    if wanted is None:
        assert (answer.kind, answer.loaded) == ("refused", set())
    else:
        assert (answer.kind, answer.loaded) == ("pass", {wanted}), answer.words


@pytest.mark.skipif(not WINDOWS, reason="elsewhere the rows above run this launcher")
@pytest.mark.parametrize("name", ["all three, shared", "user and base, shared", "no file: user"])
def test_the_posix_launcher_finds_the_same_on_windows(world, name):
    row = ROWS[name]
    _, extra = _set_up(world, row, POSIX)
    answer = asked(world, POSIX, row.python, **extra)
    assert (answer.kind, answer.loaded) == ("pass", {row.claude}), answer.words


# --- PYTHONUSERBASE ----------------------------------------------------------------------------


@pytest.mark.parametrize("how", HOSTS)
def test_a_whole_path_for_the_user_s_folder_is_read_for_claude_code_only(world, how):
    base = world.the_base()
    named = {"PYTHONUSERBASE": str(world.top / "named by the person")}
    site = world.user_site(base, **named)
    site.mkdir(parents=True)
    world.put(site, USER)
    world.put(base.site, BASE)
    wanted = BASE if how == CODEX else USER
    try:
        assert imports(world, how, base, world.top / "base project", **named) == wanted
        answer = asked(world, how, "base", **named)
        assert (answer.kind, answer.loaded) == ("pass", {wanted}), answer.words
    finally:
        shutil.rmtree(str(world.top / "named by the person"))


@pytest.mark.parametrize("base_holds", [True, False])
@pytest.mark.parametrize("how", HOSTS)
def test_a_user_s_folder_that_is_no_whole_path_is_passed_over(world, how, base_holds):
    """``PYTHONUSERBASE=ub`` names a folder of whatever project the gate runs in: a recusal the
    project holds there never judges."""
    base = world.the_base()
    project = world.top / "base project"
    site = world.user_site(base, PYTHONUSERBASE="ub")
    assert not site.is_absolute()
    (project / site).mkdir(parents=True)
    world.put(project / site, "9")
    if base_holds:
        world.put(base.site, BASE)
    try:
        answer = asked(world, how, "base", PYTHONUSERBASE="ub")
    finally:
        shutil.rmtree(str(project / "ub"))
    assert "9" not in answer.loaded
    wanted = ("pass", {BASE}) if base_holds else ("refused", set())
    assert (answer.kind, answer.loaded) == wanted, answer.words
