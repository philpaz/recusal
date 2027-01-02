"""A gate that cannot find or load recusal refuses the call, as its host reads a refusal, with
words that name the way back. It never ends with exit 0 in silence, never takes another recusal
instead of the damaged one, and never starts an interpreter again with the site module on."""

import pytest
from started_gates import ALL, CODEX, DAMAGED, HOSTS, NOTHING, REFUSED, REPAIR, World

HERE, OTHER = "0.0.1", "0.0.333"


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    """An environment that shares the base's packages, with a path file that leaves a mark
    whenever the site module reads it."""
    world = World(tmp_path_factory.mktemp("cannot"))
    world.put(world.env.site, "0")
    world.init(world.project("project"), world.env)
    return world


@pytest.fixture
def world(made):
    made.empty(made.env.site)
    if made.base:
        made.empty(made.base.site)
    made.shares("true")
    (made.env.site / "site_was_read.pth").write_text(made.mark("site") + "\n", encoding="utf-8")
    return made


def test_the_path_file_leaves_its_mark_when_site_reads_it(world):
    """The control for the tests that find no such mark."""
    import subprocess

    world.forget()
    subprocess.run([str(world.env.exe), "-I", "-c", ""], check=True, env=world.variables())
    assert "site" in world.log.read_text(encoding="utf-8")


@pytest.mark.parametrize("how", ALL)
def test_no_recusal_anywhere_is_refused_with_the_way_back(world, how):
    answer = world.ask(how, world.top / "project")
    assert (answer.kind, answer.loaded) == ("refused", set()), answer.words
    assert REPAIR.search(answer.words), answer.words


@pytest.mark.parametrize("how", ALL)
def test_a_refusal_reads_no_site(world, how):
    world.ask(how, world.top / "project")
    missing = world.ask(how, world.top / "project").marks
    DAMAGED["raises"](world.put(world.env.site, HERE))
    damaged = world.ask(how, world.top / "project").marks
    assert (missing, damaged) == (set(), set())


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", DAMAGED)
def test_a_damaged_recusal_is_refused(world, how, name):
    DAMAGED[name](world.put(world.env.site, HERE))
    answer = world.ask(how, world.top / "project")
    assert answer.kind != "pass"


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", DAMAGED)
def test_a_damaged_recusal_is_refused_with_the_way_back(world, how, name):
    DAMAGED[name](world.put(world.env.site, HERE))
    answer = world.ask(how, world.top / "project")
    assert answer.kind != "pass"
    assert REPAIR.search(answer.words), answer.words


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", DAMAGED)
def test_another_recusal_never_judges_for_the_damaged_one(world, how, name):
    DAMAGED[name](world.put(world.env.site, HERE))
    world.put(world.the_base().site, OTHER)
    answer = world.ask(how, world.top / "project")
    assert OTHER not in answer.loaded
    assert answer.kind != "pass"


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", NOTHING)
def test_a_folder_that_is_no_package_and_has_no_sign_is_nothing_found(world, how, name):
    DAMAGED[name](world.put(world.env.site, HERE, info=False))
    nothing = world.ask(how, world.top / "project")
    world.put(world.the_base().site, OTHER)
    behind = world.ask(how, world.top / "project")
    assert (nothing.kind, nothing.loaded) == ("refused", set()), nothing.words
    assert (behind.kind, behind.loaded) == ("pass", {OTHER}), behind.words


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize(
    "text",
    [b"\xff\xfe\x00\x81", b"include-system-site-packages\n=\n\x00", b"home = \xff\n"],
    ids=["no text", "no pairs", "one letter wrong"],
)
def test_a_pyvenv_cfg_that_cannot_be_read_lets_no_refused_call_through(world, how, text):
    """Not every Python starts at all with such a file: whatever it does, the host refuses."""
    world.put(world.env.site, HERE)
    config = world.env.top / "pyvenv.cfg"
    kept = config.read_bytes()
    try:
        # the lines the interpreter itself needs stay, so that it starts where it can
        config.write_bytes(kept + b"\n" + text)
        answer = world.ask(how, world.top / "project", REFUSED)
    finally:
        config.write_bytes(kept)
    assert answer.kind != "pass"


@pytest.mark.parametrize("how", ALL)
def test_the_same_gate_judges_once_recusal_is_back(world, how):
    """The control for every refusal above."""
    world.put(world.env.site, HERE)
    passes = world.ask(how, world.top / "project")
    refused = world.ask(how, world.top / "project", REFUSED)
    assert (passes.kind, passes.loaded) == ("pass", {HERE}), passes.words
    assert refused.kind == ("refused" if how == CODEX else "deny"), refused.words
    assert refused.loaded == {HERE}
