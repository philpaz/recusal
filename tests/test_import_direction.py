"""Which way the imports run (0.23 architecture review, recommendation 4). The kernel and the
log know nothing of what is built on them: ``recusal/evidence.py`` and ``recusal/audit.py``,
and every recusal module they import in turn, import nothing from the transparency-log,
checkpoint, witness or delivery modules. ``recusal/tlog.py`` imports the standard library
only, so it can be read, and run, on its own.

Read from the source with ``ast``, so an import inside a function counts as much as one at
the top of the file."""

import ast
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "recusal"
LAYERED = {"tlog", "checkpoint", "witness", "deliver", "tlog_witness", "tlog_deliver"}
TLOG_ALLOWED = {"base64", "binascii", "hashlib", "re", "typing"}


def _imports(module):
    """(recusal modules, other top-level modules) that ``recusal/<module>.py`` imports."""
    tree = ast.parse((PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
    ours, others = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top, _, rest = alias.name.partition(".")
                if top == "recusal":
                    ours.add(rest.split(".")[0] if rest else "__init__")
                else:
                    others.add(top)
        elif isinstance(node, ast.ImportFrom):
            name = node.module or ""
            if node.level:  # from . import x / from .x import y
                if name:
                    ours.add(name.split(".")[0])
                else:
                    ours.update(alias.name for alias in node.names)
            elif name.split(".")[0] == "recusal":
                rest = name.split(".")[1:]
                ours.update([rest[0]] if rest else [a.name for a in node.names])
            elif name != "__future__":
                others.add(name.split(".")[0])
    return ours, others


def _closure(start):
    seen, todo = set(), [start]
    while todo:
        module = todo.pop()
        if module in seen or not (PACKAGE / f"{module}.py").is_file():
            continue
        seen.add(module)
        todo.extend(_imports(module)[0])
    return seen


@pytest.mark.parametrize("module", ["evidence", "audit"])
def test_the_kernel_and_the_log_import_nothing_built_on_them(module):
    reached = _closure(module)
    assert module in reached
    assert reached.isdisjoint(LAYERED), sorted(reached & LAYERED)


def test_tlog_imports_the_standard_library_only():
    ours, others = _imports("tlog")
    assert ours == set()
    assert others <= TLOG_ALLOWED, sorted(others - TLOG_ALLOWED)
    if sys.version_info >= (3, 10):
        assert others <= set(sys.stdlib_module_names)


def test_the_reader_sees_every_form_of_import(tmp_path, monkeypatch):
    # the test's own reader, held to the forms it must catch
    folder = tmp_path / "recusal"
    folder.mkdir()
    (folder / "a.py").write_text(
        "import os\nfrom . import b\nfrom .c import x\nimport recusal.d\n"
        "from recusal import e\nfrom recusal.f import y\n"
        "def later():\n    from .tlog import Tree\n    import json\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(sys.modules[__name__], "PACKAGE", folder)
    assert _imports("a") == ({"b", "c", "d", "e", "f", "tlog"}, {"os", "json"})
