"""``--repair-launcher --host codex`` with an option that says something else than what is
registered. The repair changes the start and nothing else: it says so and ends as a wrong usage
does, or keeps the interpreter and the record the gate has."""

import json

import pytest
from released_gates import HERE, Made, files, record, repair, write
from started_gates import CODEX, PASSES, World

OTHER = "0.0.22"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("options"), base=False)
    world.put(world.env.site, HERE)
    world.other = world.environment("other")
    world.put(world.other.site, OTHER)
    return world


@pytest.mark.parametrize("option", ["--python", "--audit"])
def test_a_repair_keeps_what_is_registered_whatever_else_it_is_given(world, option):
    project = world.project(f"repaired with {option[2:]}")
    write(world, project, Made(CODEX, "0_23_2_codex_deny_list_audited"))
    wrote = files(project, CODEX)
    another = project / "another record.jsonl"
    given = world.other.exe if option == "--python" else another
    ran = repair(world, project, "--host", "codex", option, str(given))
    if ran.returncode != 0:
        assert ran.stderr.strip()
        assert files(project, CODEX) == wrote
    answer = world.ask(CODEX, project, PASSES)
    assert (answer.kind, answer.loaded) == ("pass", {HERE}), answer.words
    if ran.returncode == 0:
        assert [end["flags"] for end in answer.ends] == [[1, 1]], answer.words
    assert not another.exists()
    lines = record(project).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["action"]
