"""Which way the imports run (0.23 architecture review, recommendation 4). The kernel and the
log know nothing of what is built on them: ``recusal/evidence.py`` and ``recusal/audit.py``,
and every recusal module they import in turn, import nothing from the transparency-log,
checkpoint, witness, signing or delivery modules. ``recusal/tlog.py`` imports the standard
library only, so it can be read, and run, on its own.

The core stays free of dependencies (``dependencies = []``, pinned in
tests/test_adapter_packages.py): every module imports the standard library alone, but one.
``recusal/_signing.py`` is the only importer of ``cryptography`` (the ``witness`` extra), and
only inside its functions, so ``import recusal`` and every module work where cryptography is
not installed; that is run, not only read, with cryptography blocked by a meta-path finder.

Read from the source with ``ast``, so an import inside a function counts as much as one at
the top of the file."""

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "recusal"
LAYERED = {
    "tlog",
    "checkpoint",
    "witness",
    "deliver",
    "tlog_witness",
    "tlog_deliver",
    "_signing",
}
TLOG_ALLOWED = {"base64", "binascii", "hashlib", "re", "typing"}
MODULES = sorted(path.stem for path in PACKAGE.glob("*.py"))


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
    assert LAYERED <= set(MODULES)  # one given another name would not be looked for
    assert reached.isdisjoint(LAYERED), sorted(reached & LAYERED)


def test_tlog_imports_the_standard_library_only():
    ours, others = _imports("tlog")
    assert ours == set()
    assert others <= TLOG_ALLOWED, sorted(others - TLOG_ALLOWED)
    if sys.version_info >= (3, 10):
        assert others <= set(sys.stdlib_module_names)


def test_cryptography_is_imported_by_the_signing_module_alone():
    importers = {module for module in MODULES if "cryptography" in _imports(module)[1]}
    assert importers == {"_signing"}


def _crypto_imports_outside_functions(source):
    """The lines of each ``cryptography`` import in ``source`` that is not inside a function."""
    tree = ast.parse(source)
    inside = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inside.update(id(inner) for inner in ast.walk(node) if inner is not node)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names = [node.module or ""]
        else:
            continue
        if any(n.split(".")[0] == "cryptography" for n in names) and id(node) not in inside:
            found.append(node.lineno)
    return found


def test_the_signing_module_imports_cryptography_only_inside_its_functions():
    source = (PACKAGE / "_signing.py").read_text(encoding="utf-8")
    assert _crypto_imports_outside_functions(source) == []
    # the check's own negative control: one at the top, one under a class, one in a function
    planted = (
        "import cryptography\nclass A:\n    from cryptography import x\n"
        "def f():\n    from cryptography.hazmat import y\n"
    )
    assert _crypto_imports_outside_functions(planted) == [1, 3]


@pytest.mark.skipif(sys.version_info < (3, 10), reason="sys.stdlib_module_names is 3.10+")
@pytest.mark.parametrize("module", MODULES)
def test_every_module_imports_the_standard_library_alone_but_signing_s_one(module):
    others = _imports(module)[1] - ({"cryptography"} if module == "_signing" else set())
    # tomllib joined the standard library in 3.11; codex.py alone imports it, under ImportError,
    # and says so in a WARNING, so on 3.9 and 3.10 it is allowed there and nowhere else
    allowed = {"tomllib"} if module == "codex" else set()
    stdlib = set(sys.stdlib_module_names) | allowed
    assert others <= stdlib, sorted(others - stdlib)


#: Run in a fresh interpreter: a finder that refuses cryptography, then every recusal module.
BLOCKED = r"""
import importlib, sys

class _Refuse:
    def find_spec(self, name, path=None, target=None):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("cryptography is not installed here (blocked for the test)")
        return None

sys.meta_path.insert(0, _Refuse())
import recusal
for name in sys.argv[1:]:
    importlib.import_module("recusal." + name)
from recusal import _signing
assert not _signing.available()
try:
    _signing.generate_key("example.org/a", "never-written.key")
except _signing.SigningUnavailable as exc:
    print("refused:", exc)
assert not any(m == "cryptography" or m.startswith("cryptography.") for m in sys.modules)
print("imported", len(sys.argv) - 1)
"""


def test_every_module_imports_where_cryptography_is_not_installed(tmp_path):
    home = str(tmp_path)
    env = dict(os.environ, HOME=home, USERPROFILE=home, CODEX_HOME=home)
    env["PYTHONPATH"] = str(PACKAGE.parent)
    names = [m for m in MODULES if m not in ("__init__", "__main__")] + ["__main__"]
    done = subprocess.run(
        [sys.executable, "-c", BLOCKED, *names],
        capture_output=True,
        text=True,
        cwd=home,
        env=env,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    assert f"imported {len(names)}" in done.stdout
    assert (
        'refused: signing and checking signatures need the witness extra: pip install "recusal[witness]"'
        in done.stdout
    )
    assert not (tmp_path / "never-written.key").exists()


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
