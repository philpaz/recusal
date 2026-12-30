"""Which interpreter a launcher of Claude Code takes.

It tries its commands in turn and goes on where one finds no recusal, to the last. A recusal that
is damaged, or one only a path file leads to, is found: the launcher refuses there and does not
take the good one the next interpreter has. A folder named recusal that is no package and has no
dist-info beside it is nothing found."""

import pytest
from started_gates import DAMAGED, NOTHING, POSIX, POWERSHELL, WINDOWS, World

HERE, OTHER = "0.0.1", "0.0.333"
LAUNCHERS = (POSIX, POWERSHELL) if WINDOWS else (POSIX,)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("next"), base=False)
    world.init(world.project("project"))
    return world


@pytest.fixture
def world(made):
    yield made
    made.empty(made.env.site)


@pytest.mark.parametrize("last", [1, 2])
@pytest.mark.parametrize("how", LAUNCHERS)
def test_a_launcher_goes_on_where_the_look_finds_nothing(world, how, last):
    """The first commands name an interpreter with no recusal, the last tried one that has it."""
    order = ("py", "python", "python3") if how == POWERSHELL else ("python3", "python", "py")
    name = f"{last} {how[8:12]}"
    empty = world.environment(f"none {name}")
    world.put(world.env.site, HERE)
    found = {c: empty.exe if i < last else world.env.exe for i, c in enumerate(order)}
    shims = world.shims(f"shims {name}", how, **found)
    answer = world.ask(how, world.top / "project", path=[shims])
    assert (answer.kind, answer.loaded) == ("pass", {HERE}), answer.words
    assert [n for n in dict.fromkeys(s[0] for s in world.started())] == list(order[: last + 1])


def _first_then_good(world, how, name):
    """A first interpreter for the test to fill, and shims that name one with a good recusal
    for every command after it."""
    order = ("py", "python", "python3") if how == POWERSHELL else ("python3", "python", "py")
    first = world.environment(f"first {name}")
    world.put(world.env.site, HERE)
    found = {c: world.env.exe if i else first.exe for i, c in enumerate(order)}
    return first, world.shims(f"shims first {name}", how, **found)


@pytest.mark.parametrize("how", LAUNCHERS)
@pytest.mark.parametrize("name", [*DAMAGED, "is editable"])
def test_a_launcher_does_not_pass_over_a_damaged_or_an_editable_recusal(world, how, name):
    """Only "nothing found" goes on to the next interpreter."""
    number = [*DAMAGED, "is editable"].index(name)
    first, shims = _first_then_good(world, how, f"{number} {how[8:12]}")
    if name == "is editable":
        world.put_editable(first.site, OTHER)
    else:
        DAMAGED[name](world.put(first.site, OTHER))
    answer = world.ask(how, world.top / "project", path=[shims])
    assert HERE not in answer.loaded, answer.words
    assert answer.kind != "pass"


@pytest.mark.parametrize("how", LAUNCHERS)
@pytest.mark.parametrize("name", NOTHING)
def test_a_launcher_goes_on_past_a_folder_that_is_no_package(world, how, name):
    first, shims = _first_then_good(world, how, f"nothing {NOTHING.index(name)} {how[8:12]}")
    DAMAGED[name](world.put(first.site, OTHER, info=False))
    answer = world.ask(how, world.top / "project", path=[shims])
    assert (answer.kind, answer.loaded) == ("pass", {HERE}), answer.words


@pytest.mark.parametrize("how", LAUNCHERS)
def test_a_launcher_refuses_only_after_the_last(world, how):
    shims = world.shims(
        f"all without {how[8:12]}",
        how,
        python3=world.env.exe,
        python=world.env.exe,
        py=world.env.exe,
    )
    answer = world.ask(how, world.top / "project", path=[shims])
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert {start[0] for start in world.started()} == {"python3", "python", "py"}
