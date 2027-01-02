"""``doctor`` finds the recusal a gate runs with by the text of the gate's own start. That text is
the start this release writes, which is the one in the gate file ``init`` made, and inside
``doctor`` it ends where it has chosen a folder: no recusal is loaded from there."""

import sys

import pytest
import released_gates
import test_doctor_says_what_the_gate_reads as rows
from started_gates import CODEX, HOSTS

from recusal import _gate_recusal, _gate_start

made = rows.made
world = rows.world


@pytest.mark.parametrize("how", HOSTS)
def test_the_text_is_this_release_s_start_and_ends_before_anything_loads(world, how, monkeypatch):
    rows.put(world, world.env.site, True)
    project = world.top / "env project"
    gate = released_gates.gate_file(project, how).read_text(encoding="utf-8")
    texts, imported = [], []

    def compiled(text, name, kind):
        texts.append(text)
        return compile(text, name, kind)

    def taken(name, *more):
        imported.append(name)
        return __import__(name, *more)

    monkeypatch.setattr(_gate_recusal, "compile", compiled, raising=False)
    monkeypatch.setattr(_gate_recusal, "__import__", taken, raising=False)
    ours = {name: module for name, module in sys.modules.items() if name.startswith("recusal")}

    said = rows.doctor(world, how, project)

    assert rows.state(said) == "sure", said.of(rows.LINE)  # it came to the folder
    assert texts, "doctor ran no start"
    host = _gate_start.CODEX if how == CODEX else _gate_start.CLAUDE
    look = _gate_start.start_text(host, "").split("_RECUSAL_FOLDER = ''\n", 1)[-1]
    for text in texts:
        assert text in gate  # line for line the one that judges
        assert look.partition("def _recusal_start(")[2] in text
    # Python's own library alone: nothing of recusal, by its name or from the folder chosen
    assert not [name for name in imported if name.partition(".")[0] == "recusal"]
    assert ours == {name: m for name, m in sys.modules.items() if name.startswith("recusal")}
    top = str(world.top).lower()
    files = [str(getattr(m, "__file__", None) or "").lower() for m in list(sys.modules.values())]
    assert not [file for file in files if file.startswith(top)]
