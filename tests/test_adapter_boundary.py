"""Drift lock 2 of the 0.18.0 kernel: an adapter reads no signature and walks no wrapper.

The kernel owns every reading of a tool (``recusal.invocation.judge_tool``,
``judged_parameters``, ``refusal_reason``); an adapter owns its framework's wiring. This
file scans the source of every adapter package (``adapters/*/src/**/*.py``) for the
constructs that read a tool, and fails on one that no entry below allows:

- the attributes ``__wrapped__``, ``__code__``, ``__closure__``, ``__globals__``,
  ``__func__``, ``__defaults__``, ``__kwdefaults__``, ``__signature__``,
  ``__text_signature__``, ``cell_contents``, ``co_*`` and ``default``, read as an
  attribute or named in a string, a dotted path of names included (``getattr``,
  ``hasattr``, ``inspect.getattr_static``, ``operator.attrgetter``, ``vars(...)[...]``,
  ``__dict__[...]``, a membership test);
- a ``getattr``, ``hasattr``, ``inspect.getattr_static`` or ``operator.attrgetter`` whose
  name is not a literal (``"__wr" + "apped__"``);
- calls of ``inspect.signature``, ``inspect.Signature``, ``getfullargspec``,
  ``getcallargs``, ``getclosurevars``, ``unwrap``, ``ismethod``,
  ``typing.get_type_hints``, and ``.bind`` or ``.bind_partial``: by that name, through a
  name imported for one (``from inspect import signature as sig``) or assigned one
  (``read = inspect.signature``), through ``getattr`` on its module; and such a function
  read off its module without a call;
- the names ``POSITIONAL_ONLY``, ``POSITIONAL_OR_KEYWORD``, ``KEYWORD_ONLY``,
  ``VAR_POSITIONAL`` and ``VAR_KEYWORD``, and any read of ``.kind``;
- a ``.signature`` or ``._signature`` read as an attribute, or named for a getter
  (``getattr(spec, "signature")``, ``operator.attrgetter("_spec.signature")``): the
  signature a framework's own object keeps of the tool (the ADK's ``CallableSpec``,
  the Agents SDK's ``FuncSchema``), which is the tool's signature all the same. An annotation read off a parameter
  (``.annotation``) is not in the list: every adapter reads those to validate values,
  not to decide what runs;
- a name with a leading underscore of ``recusal.invocation``, imported from it or read
  as an attribute of a name bound to it (however it was imported), and ``getattr`` on
  that module.

Not found: code that reaches those through anything else (``eval``, a module of the
adapter's own in between, an object that hands ``inspect`` on).

Two lists allow a construct, each a literal here, so that a change to either is a
reviewed diff. :data:`FRAMEWORK` allows a function that reads the FRAMEWORK's own object
(never the tool's), pinned by a hash of a normalised form of its syntax tree
(:func:`normalised`): any edit to the function fails until its entry is changed.
:data:`TRANSITIONS` is today's inventory of what moves into the kernel, each entry with
the kernel release that moves it (``moves_in``), each function pinned the same way
(:data:`TRANSITION_HASHES`): an entry fails once its adapter's declared floor is at or
above that release, a listed function fails once it is edited, and a construct in a
function with no entry fails. Lock 3 holds the sentences an adapter adds after the kernel's reason
(``FRAMEWORK_CONTEXT``) to framework facts, never advice."""

import ast
import hashlib
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTERS = ROOT / "adapters"

ATTRIBUTES = frozenset(
    {
        "__wrapped__",
        "__code__",
        "__closure__",
        "__globals__",
        "__func__",
        "__defaults__",
        "__kwdefaults__",
        "__signature__",
        "__text_signature__",
        "cell_contents",
        "default",
    }
)
CALLS = frozenset(
    {
        "signature",
        "Signature",
        "getfullargspec",
        "getcallargs",
        "getclosurevars",
        "unwrap",
        "ismethod",
        "get_type_hints",
        "bind",
        "bind_partial",
    }
)
KINDS = frozenset(
    {"POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD", "KEYWORD_ONLY", "VAR_POSITIONAL", "VAR_KEYWORD"}
)
GETTERS = frozenset({"getattr", "hasattr", "getattr_static", "attrgetter"})

#: The names an object keeps a signature of the tool under: found as an attribute, and
#: as a getter's argument.
KEPT_SIGNATURES = frozenset({"signature", "_signature"})


#: Modules whose functions of :data:`CALLS` and :data:`GETTERS` read a tool, by the name a
#: file imports them under.
MODULES = frozenset({"inspect", "typing", "functools", "operator", "builtins"})


def _banned_attribute(name: str) -> bool:
    return name in ATTRIBUTES or name.startswith("co_")


def _banned_string(value: str) -> bool:
    """Whether a string names an attribute of the list: itself, or a part of a dotted
    path of names (``operator.attrgetter("fn.__wrapped__")``). ``default`` only as a
    getter's argument (:func:`_constructs`): a framework's JSON schema has keys of that
    name."""
    if value == "default":
        return False
    if _banned_attribute(value):
        return True
    return bool(re.fullmatch(r"[A-Za-z_][\w.]*", value)) and any(
        _banned_attribute(part) and part != "default" for part in value.split(".")
    )


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _held_callable(value: ast.AST, bindings) -> str:
    """The function of :data:`CALLS` or :data:`GETTERS` an expression stands for, or "":
    an attribute of a module of :data:`MODULES` (``inspect.signature``), a name bound to
    one (an alias), a builtin getter by its name, or ``getattr(inspect, "signature")``."""
    if (
        isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and value.value.id in bindings.modules
        and value.attr in CALLS | GETTERS
    ):
        return value.attr
    if isinstance(value, ast.Name):
        if value.id in bindings.aliases:
            return bindings.aliases[value.id]
        if value.id in GETTERS:
            return value.id
    if (
        isinstance(value, ast.Call)
        and _call_name(value.func) in GETTERS
        and len(value.args) >= 2
        and isinstance(value.args[0], ast.Name)
        and value.args[0].id in bindings.modules
        and isinstance(value.args[1], ast.Constant)
        and value.args[1].value in CALLS | GETTERS
    ):
        return str(value.args[1].value)
    return ""


def _bindings(tree: ast.AST):
    """What a file binds: the names it binds ``recusal.invocation`` and ``recusal`` to, the
    names of the modules of :data:`MODULES`, and every name it binds to a function of
    :data:`CALLS` or :data:`GETTERS` (``from inspect import signature as sig``, ``read =
    inspect.signature``, ``read = getattr(inspect, "signature")``), in any scope."""
    import types

    bindings = types.SimpleNamespace(invocation=set(), recusal=set(), modules=set(), aliases={})
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            for alias in node.names:
                if node.module == "recusal" and alias.name == "invocation":
                    bindings.invocation.add(alias.asname or alias.name)
                elif node.module in MODULES and alias.name in CALLS | GETTERS:
                    bindings.aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "recusal.invocation" and alias.asname:
                    bindings.invocation.add(alias.asname)
                elif alias.name in ("recusal", "recusal.invocation"):
                    bindings.recusal.add(alias.asname or "recusal")
                elif alias.name in MODULES:
                    bindings.modules.add(alias.asname or alias.name)
    changed = True
    while changed:  # an alias of an alias, to the end
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                held = _held_callable(node.value, bindings)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if held and isinstance(target, ast.Name) and target.id not in bindings.aliases:
                        bindings.aliases[target.id] = held
                        changed = True
    return bindings


#: The name the reviewer's probe calls; the bindings are what :func:`_constructs` takes.
_modules_named_invocation = _bindings


def _of_invocation(node: ast.AST, bindings) -> bool:
    """Whether ``node`` is ``recusal.invocation`` under a name the file binds."""
    if isinstance(node, ast.Name):
        return node.id in bindings.invocation
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "invocation"
        and isinstance(node.value, ast.Name)
        and node.value.id in bindings.recusal
    )


def _constructs(node: ast.AST, bindings, docstrings: set) -> set:
    """Every construct of the list above that ``node`` holds, as strings."""
    found = set()
    called = {id(each.func) for each in ast.walk(node) if isinstance(each, ast.Call)}
    for each in ast.walk(node):
        if isinstance(each, ast.Attribute):
            if _banned_attribute(each.attr):
                found.add(f".{each.attr}")
            if each.attr in KINDS:
                found.add(each.attr)
            if each.attr == "kind":
                found.add(".kind")
            if each.attr.startswith("_") and _of_invocation(each.value, bindings):
                found.add(f"invocation.{each.attr}")
            if id(each) not in called and _held_callable(each, bindings) in CALLS:
                found.add(f"{each.attr} (held)")
            elif each.attr in KEPT_SIGNATURES and (
                each.attr != "signature" or id(each) not in called
            ):
                # a signature some object keeps (a framework's schema or spec of the
                # tool), read as an attribute and not by a call of ``inspect.signature``
                found.add(".signature")
        elif isinstance(each, ast.Name) and each.id in KINDS:
            found.add(each.id)
        elif isinstance(each, ast.Constant) and type(each.value) is str:
            # a name of the list held in a string, wherever it is (a getter's argument, a
            # key of ``vars(...)`` or ``__dict__``, a membership test)
            if id(each) not in docstrings and _banned_string(each.value):
                found.add(f"'{each.value}'")
        elif isinstance(each, ast.Call):
            name = _call_name(each.func)
            held = _held_callable(each.func, bindings)
            for which in (name, held):
                if which in CALLS:
                    found.add(f"{which}()")
            getter = name if name in GETTERS else held if held in GETTERS else ""
            if getter and each.args:
                if _of_invocation(each.args[0], bindings):
                    found.add("getattr(invocation)")
                names = each.args if getter == "attrgetter" else each.args[1:2]
                for argument in names:
                    if not (isinstance(argument, ast.Constant) and type(argument.value) is str):
                        found.add(f"{getter}(a name that is not a literal)")
                    elif argument.value == "default":
                        found.add("'default'")
                    elif (
                        set(argument.value.split(".")) & KEPT_SIGNATURES
                        and _held_callable(each, bindings) not in CALLS
                    ):
                        # the same signature, named in a string for a getter (a dotted
                        # path of names included); ``getattr(inspect, "signature")`` is
                        # the function itself, found above
                        found.add(".signature")
        elif isinstance(each, ast.ImportFrom) and each.level == 0:
            for alias in each.names:
                if each.module == "recusal.invocation" and alias.name.startswith("_"):
                    found.add(f"import {alias.name}")
                elif each.module in MODULES and alias.name in CALLS:
                    found.add(f"import {alias.name}")
    return found


def _docstrings(tree: ast.AST) -> set:
    """The ``id()`` of every docstring constant: words, not code."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                found.add(id(body[0].value))
    return found


def _functions(tree: ast.Module):
    """Each function of a module, at any depth, by its qualified name; each assignment of
    one name at the module's level as ``<module>.NAME``, and the module's other
    statements outside any function or class as ``<module>``; each class body's as
    ``Class.<body>``."""
    rest = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        target = _assigned_name(node)
        if target is not None:
            yield f"<module>.{target}", [node]
        else:
            rest.append(node)
    yield "<module>", rest

    def visit(body, prefix):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{node.name}"
                inner = [
                    n
                    for n in node.body
                    if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                ]
                yield (
                    name,
                    [
                        node.args,
                        *node.decorator_list,
                        *inner,
                        *([node.returns] if node.returns else []),
                    ],
                )
                yield from visit(node.body, f"{name}.")
            elif isinstance(node, ast.ClassDef):
                name = f"{prefix}{node.name}"
                rest = [
                    n
                    for n in node.body
                    if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                ]
                yield f"{name}.<body>", [*node.bases, *node.decorator_list, *rest]
                yield from visit(node.body, f"{name}.")

    yield from visit(tree.body, "")


def _assigned_name(node: ast.AST):
    """The one name a module-level assignment binds, or None."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
    elif isinstance(node, ast.AnnAssign):
        target = node.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def normalised(node: ast.AST) -> str:
    """A serialisation of a syntax tree that is the same on every interpreter the main
    test matrix runs (3.9 to 3.15): the node's class name, then each field in
    ``_fields`` order, a field whose value is None or an empty list left out; nodes and
    lists in turn; a constant as the ``repr`` of its type's name and its value; no
    positions. ``ast.dump`` is not that: Python 3.12.5 prints empty fields
    (``posonlyargs=[]``) that 3.13.18 leaves out."""
    if isinstance(node, ast.AST):
        parts = []
        for name in node._fields:
            value = getattr(node, name, None)
            if value is None or (isinstance(value, list) and not value):
                continue
            parts.append(f"{name}={normalised(value)}")
        return f"{type(node).__name__}({', '.join(parts)})"
    if isinstance(node, list):
        return "[" + ", ".join(normalised(each) for each in node) + "]"
    return repr((type(node).__name__, node))


def function_hash(path: str, qualified: str) -> str:
    """The sha256 of the normalised tree of one function of an adapter's source (the
    whole definition), of one module-level assignment (``<module>.NAME``), or of the
    statements :func:`_functions` reads as ``<module>`` or as ``Class.<body>``."""
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    if qualified == "<module>" or qualified.endswith(".<body>"):
        parts = dict(_functions(tree))[qualified]
        return hashlib.sha256(normalised(parts).encode("utf-8")).hexdigest()
    node = _find(tree, qualified)
    assert node is not None, (path, qualified)
    return hashlib.sha256(normalised(node).encode("utf-8")).hexdigest()


def _find(tree: ast.AST, qualified: str):
    body = tree.body  # type: ignore[attr-defined]
    if qualified.startswith("<module>."):
        name = qualified.split(".", 1)[1]
        return next((n for n in body if _assigned_name(n) == name), None)
    node = None
    for part in qualified.split("."):
        node = next(
            (
                n
                for n in body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and n.name == part
            ),
            None,
        )
        if node is None:
            return None
        body = node.body
    return node


def _minimum_python(directory: Path) -> tuple:
    text = (directory / "pyproject.toml").read_text(encoding="utf-8")
    found = re.search(r'requires-python\s*=\s*">=(\d+)\.(\d+)"', text)
    assert found, directory
    return int(found.group(1)), int(found.group(2))


def _floor(directory: Path) -> tuple:
    text = (directory / "pyproject.toml").read_text(encoding="utf-8")
    found = re.search(r'"recusal>=(\d+)\.(\d+)\.(\d+),<1"', text)
    assert found, directory
    return tuple(int(part) for part in found.groups())


def sources():
    """Every adapter source file, as ``(repository path, tree or None)``: None where the
    running interpreter cannot parse a file of an adapter whose minimum Python is above
    it (it is checked on the lanes that can)."""
    for path in sorted(ADAPTERS.glob("*/src/**/*.py")):
        directory = path.relative_to(ADAPTERS).parts[0]
        relative = path.relative_to(ROOT).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            if sys.version_info[:2] < _minimum_python(ADAPTERS / directory):
                yield relative, None
                continue
            raise
        yield relative, tree


def inventory() -> dict:
    """Every construct of the list above in every adapter function:
    ``{(path, function): {construct, ...}}``, and the paths that could not be parsed
    here under the key ``("<skipped>", path)``."""
    found: dict = {}
    for path, tree in sources():
        if tree is None:
            found[("<skipped>", path)] = set()
            continue
        names = _bindings(tree)
        docstrings = _docstrings(tree)
        for qualified, nodes in _functions(tree):
            constructs = set()
            for node in nodes:
                constructs |= _constructs(node, names, docstrings)
            if constructs:
                found[(path, qualified)] = constructs
    return found


# --- the allow-lists ----------------------------------------------------------------------

#: Functions that read the framework's own object, never the tool's:
#: ``(path, function, construct, framework object, sha256 of the normalised tree)``.
FRAMEWORK: list = [
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "<module>._FORMS",
        ".__code__",
        "the two wrappers LlamaIndex puts around a function",
        "7cc27aa4202f7f24be5aade597e4fa818e48b4011aad52b0c5e8f1371006c62c",
    ),
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "GatedFunctionTool.__init__",
        "getattr(a name that is not a literal)",
        "the attributes of a stock FunctionTool",
        "ab76741b2ddf5e44037e7afa2a492b141b66e34b3527eb60f457fc358d446ebf",
    ),
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_own_function",
        "'__code__'",
        "the wrapper LlamaIndex put around a function",
        "8793eb986e6532ffb7dcbfe11499e5ae21a7f1578fea6af24a67b56ef10f0d24",
    ),
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_own_function",
        ".__closure__",
        "the wrapper LlamaIndex put around a function",
        "8793eb986e6532ffb7dcbfe11499e5ae21a7f1578fea6af24a67b56ef10f0d24",
    ),
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_own_function",
        ".cell_contents",
        "the wrapper LlamaIndex put around a function",
        "8793eb986e6532ffb7dcbfe11499e5ae21a7f1578fea6af24a67b56ef10f0d24",
    ),
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_own_function",
        ".co_freevars",
        "the wrapper LlamaIndex put around a function",
        "8793eb986e6532ffb7dcbfe11499e5ae21a7f1578fea6af24a67b56ef10f0d24",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._GENERATED_NAMES",
        "'__signature__'",
        "the names pydantic generates on an args_schema model class",
        "0daba61bbf960da43e4e63f45da452f947b55d403130c710c1085503ad517c8a",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_canonical_field",
        ".default",
        "a pydantic FieldInfo of the tool's args_schema (FieldInfo.default)",
        "2abb5cda9461fdb685b5c3b97e02e10fb2e1d2d93613f5eb28e1e7421865a1f7",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_code",
        ".__code__",
        "a CrewAI function's code object (its hook entry, through tracing wrappers)",
        "6638c8def969e3a5fb8742ce10dad9215dc43c2d08f03dbb418c0d433bfc3a28",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_code",
        "unwrap()",
        "a CrewAI function's code object (its hook entry, through tracing wrappers)",
        "6638c8def969e3a5fb8742ce10dad9215dc43c2d08f03dbb418c0d433bfc3a28",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_custom_lookup",
        "getattr(a name that is not a literal)",
        "the class of a CrewAI tool object against CrewAI's stock class",
        "b32c83c321c109a61fa5ceff04fa18cc7a0c11ea19992870341bc17b4db14c0e",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_entry_wrappers",
        "'__code__'",
        "CrewAI's before-tool-call entry and the wrappers around it",
        "37cbd55eb03a7345c6334353c05f44a0658573dbacda8779d899f6368630fe3e",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_entry_wrappers",
        "'__func__'",
        "CrewAI's before-tool-call entry and the wrappers around it",
        "37cbd55eb03a7345c6334353c05f44a0658573dbacda8779d899f6368630fe3e",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_entry_wrappers",
        "'__wrapped__'",
        "CrewAI's before-tool-call entry and the wrappers around it",
        "37cbd55eb03a7345c6334353c05f44a0658573dbacda8779d899f6368630fe3e",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_field_default",
        ".default",
        "a pydantic FieldInfo of the tool's args_schema (FieldInfo.default)",
        "9e605a1c14a8d0cc1d54d1b46206c16da0f321da419af2d2416cf0a6402b8b12",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_identity_problem",
        "'__func__'",
        "the CrewAI hook function the gate registered",
        "1c44c0dd7b3c77c35964898c20ad5aaffc73ef7f52f624ced95af39161a3ffa5",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_prepared",
        ".default",
        "a pydantic FieldInfo of the tool's args_schema (FieldInfo.default)",
        "9f9bc5a6a76258297cdcebbe5ff9838b96fc50e18a5dddbe64c7198d5f3a6d70",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_unsupported_field",
        ".default",
        "a pydantic FieldInfo of the tool's args_schema (FieldInfo.default)",
        "e9f972113edf807631d6532cf6213f295acba7a83ed46cc32fb2a65a61e0f41c",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_unsupported_schema",
        "getattr(a name that is not a literal)",
        "the tool's args_schema model class against stock pydantic",
        "8efcd3d3377f2423e4387e58ea406bd1434808bbe5a8dfe857c7c19c1844e5fe",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_unsupported_tool",
        "getattr(a name that is not a literal)",
        "the class of a CrewAI tool object against CrewAI's stock class",
        "0d21e9dcc860b315af56733b5e716fa72525a530c6d95b0a7d5308b4e4955b9d",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_always_validated",
        ".signature",
        "the ADK's CallableSpec of the tool (FunctionTool._spec), read as "
        "FunctionTool._preprocess_args_with_validation reads it, to validate values",
        "04e5761e2b917367d7945b59fd2d6fdd9282e22cc1d16442396eed1d141fc7a9",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_unstock_function_tool",
        "getattr(a name that is not a literal)",
        "the class of an ADK tool object against FunctionTool",
        "ec219c9645118062a8eba4790d9196d7cedf080a86dc35d277cd96265110a2e1",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._HOLDER_TAKES",
        ".kind",
        "StructuredTool._run and Tool._run of langchain-core (the _HOLDER_TAKES set)",
        "0053d22edc523098cbab44092c46d3a469bfcf28e6b21879af70beb989d9efe7",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._HOLDER_TAKES",
        "KEYWORD_ONLY",
        "StructuredTool._run and Tool._run of langchain-core (the _HOLDER_TAKES set)",
        "0053d22edc523098cbab44092c46d3a469bfcf28e6b21879af70beb989d9efe7",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._HOLDER_TAKES",
        "getattr(a name that is not a literal)",
        "StructuredTool._run and Tool._run of langchain-core (the _HOLDER_TAKES set)",
        "0053d22edc523098cbab44092c46d3a469bfcf28e6b21879af70beb989d9efe7",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._HOLDER_TAKES",
        "signature()",
        "StructuredTool._run and Tool._run of langchain-core (the _HOLDER_TAKES set)",
        "0053d22edc523098cbab44092c46d3a469bfcf28e6b21879af70beb989d9efe7",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._THREAD_TAKES",
        "signature()",
        "langchain-core's run_in_executor",
        "c8fc56266d5eadb3d8fb1b6bb7e94914a6caf269892adf370ab25254ccea8cb6",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        ".__closure__",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        ".__code__",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        ".cell_contents",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        ".co_consts",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        ".co_freevars",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_calls_an_mcp_server",
        "getattr(a name that is not a literal)",
        "the closure of a tool langchain-mcp-adapters builds",
        "9ad2fc3579347cf18abfdc99216d9db1b7213586286b56121c69abecde5850aa",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_faithful",
        "getattr(a name that is not a literal)",
        "the fields of a pydantic model or dataclass value the parse step produced",
        "e7af74cf304f5493c667058b0b0dde58ca46ecdf1d1761715e78a0a89d1bb61a",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_lifecycle_refusal",
        "getattr(a name that is not a literal)",
        "the class of a langchain tool object against its stock methods",
        "2bca27638a01b64c2dd9e5e5fdb58e4544c02cd187e7d9a1964703336899f964",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "is_gated",
        "'__func__'",
        "a LangGraph ToolNode's bound method",
        "00264f2eb49a28554c79241830b0e14c93c7b47f23fe4236d0d6025fbc0f7e8b",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "is_gated",
        "getattr(a name that is not a literal)",
        "a LangGraph ToolNode's bound method",
        "00264f2eb49a28554c79241830b0e14c93c7b47f23fe4236d0d6025fbc0f7e8b",
    ),
    (
        "adapters/openai-agents-mcp/src/recusal_openai_agents_mcp/_schema.py",
        "_as",
        "getattr(a name that is not a literal)",
        "the attributes of a jsonschema validator",
        "da6d36f140b3c0d59e228e144288f54e60f8052f8c5522d2d8d37bf58ded0f3c",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._ASYNC_DECORATOR_CODE",
        ".__code__",
        "the standard library's wrapper for an async context manager written as a decorator",
        "a2434083f91c9d5cc175279c5d835275ebedb7011c5ffa5630a154d829350378",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._ASYNC_DECORATOR_CODE",
        ".co_consts",
        "the standard library's wrapper for an async context manager written as a decorator",
        "a2434083f91c9d5cc175279c5d835275ebedb7011c5ffa5630a154d829350378",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_agent_tool_adapter",
        "getattr(a name that is not a literal)",
        "the SDK's agent-tool invoker (its type adapter)",
        "85554adb128a96af6f51c9ea075c346259389bae16f5a00f79f24216010d5c80",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_agent_tool_adapter",
        "getclosurevars()",
        "the SDK's agent-tool invoker (its type adapter)",
        "85554adb128a96af6f51c9ea075c346259389bae16f5a00f79f24216010d5c80",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_agent_tool_adapter_holder",
        "'__code__'",
        "the SDK's agent-tool invoker (the scope the SDK wraps it in from 0.27.0)",
        "23cc0623eb86b7f477321da41a417b596f3902a752011c0e6265c721de4cd1d2",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_agent_tool_adapter_holder",
        "getclosurevars()",
        "the SDK's agent-tool invoker (the scope the SDK wraps it in from 0.27.0)",
        "23cc0623eb86b7f477321da41a417b596f3902a752011c0e6265c721de4cd1d2",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_parameter_fields",
        ".__func__",
        "the before-validator on the parameter model the SDK generates (its own decoder)",
        "a6385fe061b9f66886bf96e45dc9ac332921327b4b0ac559abf9f6b197ac2b97",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_schema_changed",
        ".signature",
        "the signature the SDK's schema kept when the tool was made, compared whole",
        "3fdbfcb2561a49833bc8e1df38f7b9809e26801f3ff71660f4fc558fa6d4d513",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_schema_changed",
        "signature()",
        "the SDK's own call that built the kept signature (function_schema), made again",
        "3fdbfcb2561a49833bc8e1df38f7b9809e26801f3ff71660f4fc558fa6d4d513",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_sdk_schema",
        "getclosurevars()",
        "the SDK's own argument-preparation function (its schema)",
        "6c7f58ee1b24aa21c1c7b50130514ef4e6630b2a73e9466a73061b91a65265de",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_settings_reason",
        "getattr(a name that is not a literal)",
        "the fields of the agent's model settings",
        "0ea88896b18dd74468d74f8bd69c2c4225cf7122ccbd1ac280c6e8fae7fb613e",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_attributes",
        "getattr(a name that is not a literal)",
        "the attributes of a toolset or capability object",
        "d224fbf0d10b8ad4c073e4215278bc25b4496a51e8e5e308b2c897942ec98731",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_changes_arguments",
        "getattr(a name that is not a literal)",
        "the hooks of a capability against pydantic-ai's stock Hooks",
        "9fb6078a031e422b357420081fedb4e18921113dea76b3254d49ce25c88bf53c",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_rewriter_after",
        "getattr(a name that is not a literal)",
        "the hooks of a capability class",
        "2e38fbc67f7801b4e916fcc6366a677a32cf11407a04f79e768dd76fe65ed147",
    ),
]

#: Entries written before 0.19.0 was released say "dated 0.19.0" for what is 0.20.0 here.
#: Today's inventory of what moves into the kernel: ``(path, function, construct,
#: moves_in)``. ``0.18.0`` for the copies of rules R0 to R5b, K and H, their reasons and
#: the completion of values (``recusal-google-adk``, ``recusal-openai``,
#: ``recusal-openai-agents`` and ``recusal-pydantic-ai`` have none left); ``0.20.0``, the
#: later MINOR of decision D7, for the dispatch, proxy, partialmethod and walk
#: duplicates, and for the readings the kernel of 0.18.0 does not answer alone (how a
#: tool is declared, for ``recusal-openai``; whether a parameter is variadic, for
#: ``recusal-openai-agents``; for ``recusal-pydantic-ai``, which names a callable on the
#: way fills otherwise than from the arguments, whether one takes ``*args`` or
#: ``**kwargs`` where a tool is given its schema by hand, and which of the function's
#: parameters are positional-only or its ``*args``). ``recusal-langgraph`` and
#: ``recusal-crewai`` still hold copies of the rules 0.18.0 moved. They are dated 0.20.0 since
#: those packages came to require 0.19.0 for its audit log and not for its reading of a tool.
TRANSITIONS: list = [
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_converted",
        "get_type_hints()",
        "0.20.0",
    ),
    ("adapters/llamaindex/src/recusal_llamaindex/_gate.py", "_converted", "unwrap()", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "<module>._DECLARED", "'__code__'", "0.20.0"),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._DECLARED",
        "'__signature__'",
        "0.20.0",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._DECLARED",
        "'__text_signature__'",
        "0.20.0",
    ),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", "'__wrapped__'", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", ".__func__", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", "ismethod()", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", ".__func__", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", ".__wrapped__", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", "ismethod()", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", "signature()", "0.20.0"),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_refuse_declared_signature",
        "'__signature__'",
        "0.20.0",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_refuse_partialmethod",
        "getattr(a name that is not a literal)",
        "0.20.0",
    ),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", ".kind", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "POSITIONAL_ONLY", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "VAR_KEYWORD", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "VAR_POSITIONAL", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", ".kind", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", "VAR_KEYWORD", "0.20.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", "VAR_POSITIONAL", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_completed", ".default", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_completed", ".kind", "0.20.0"),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_completed",
        "POSITIONAL_ONLY",
        "0.20.0",
    ),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_fills_itself", "signature()", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_hints", "get_type_hints()", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_innermost", "'__wrapped__'", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_innermost", ".__wrapped__", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_namespace", "'__globals__'", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_single_input", ".kind", "0.20.0"),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_single_input",
        "POSITIONAL_OR_KEYWORD",
        "0.20.0",
    ),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_stacked", "'__wrapped__'", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", ".kind", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", "VAR_KEYWORD", "0.20.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", "VAR_POSITIONAL", "0.20.0"),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_walk_refusal",
        "getattr(a name that is not a literal)",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._VARIADIC",
        "VAR_KEYWORD",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._VARIADIC",
        "VAR_POSITIONAL",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".__closure__",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".__code__",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".cell_contents",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".co_freevars",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_function",
        ".__code__",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_function",
        ".co_freevars",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_method",
        "ismethod()",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_held_partialmethod",
        "getattr_static(a name that is not a literal)",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        ".kind",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        ".signature",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        "KEYWORD_ONLY",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        "VAR_POSITIONAL",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".__code__",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".co_consts",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".co_name",
        "0.20.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_steps",
        "'__wrapped__'",
        "0.20.0",
    ),
    ("adapters/openai-agents/src/recusal_openai_agents/_gate.py", "_steps", ".__func__", "0.20.0"),
    ("adapters/openai-agents/src/recusal_openai_agents/_gate.py", "_steps", "ismethod()", "0.20.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_cached", ".__func__", "0.20.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_cached", "ismethod()", "0.20.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", ".__func__", "0.20.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", ".__wrapped__", "0.20.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", "ismethod()", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_calls_through_an_object",
        ".kind",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_calls_through_an_object",
        "VAR_POSITIONAL",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_carried_through_an_object",
        "'__wrapped__'",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        ".__func__",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        "getattr_static(a name that is not a literal)",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        "ismethod()",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        "signature()",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_holds_wrapped",
        "'__wrapped__'",
        "0.20.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_kinds", ".kind", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_kinds",
        "POSITIONAL_ONLY",
        "0.20.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_kinds", "VAR_POSITIONAL", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_object_call",
        ".__func__",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_object_call",
        "ismethod()",
        "0.20.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_positional", ".kind", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
        "POSITIONAL_ONLY",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
        "POSITIONAL_OR_KEYWORD",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_same_callable",
        "'__func__'",
        "0.20.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", "'__wrapped__'", "0.20.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", ".__func__", "0.20.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", "ismethod()", "0.20.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_variadic", ".kind", "0.20.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_variadic", "VAR_KEYWORD", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_variadic",
        "VAR_POSITIONAL",
        "0.20.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_view", "'__wrapped__'", "0.20.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_view", "signature()", "0.20.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_without_its_own_wrapped",
        "'__signature__'",
        "0.20.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_without_its_own_wrapped",
        "'__wrapped__'",
        "0.20.0",
    ),
]


#: The sha256 of each function :data:`TRANSITIONS` lists (:func:`function_hash`), as it
#: was inventoried: a listed function cannot be edited, or come to read a tool in another
#: way, before the release that moves it without a reviewed change here.
TRANSITION_HASHES: dict = {
    (
        "adapters/llamaindex/src/recusal_llamaindex/_gate.py",
        "_converted",
    ): "e8255ede1fa85230858dd630816ebfc2e0b8de31f9f7c1f71fbb8f80e9bf33c7",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._DECLARED",
    ): "8f3f3913891c6294f79f5c982126c2a6f6521bf56cdd7b7bf91ec08698e626f1",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_next_callables",
    ): "9e5da316ef1d5f4a130747e9696453ae3cd77d6621d216732984ae2b2d9eb01e",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_own_parameters",
    ): "b2802d328f3fb41abd0f65e7a69d119de4ee26b619856c9304c86a8d61d66051",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_refuse_declared_signature",
    ): "2eaccb16533e788627e0f32cde08e6812713ad999cef77aadcbda962b36e3631",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_refuse_partialmethod",
    ): "f395f1788049a2209671d58a6962fa3ae3f4c1d598b8407328dd9be106a3a55c",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_undeclared",
    ): "3876e76cbcb91941d7f45afa323632ffd9aa15c8b38e5a57668b71a3fd952f64",
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_variadic",
    ): "2223a99a843e79e2cdad67fd98277f2a4a36064ff04d196d10aef895361e1713",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_completed",
    ): "06af1b410a643d7a868c239b4ebdb3de3557e29ffdfc056791a58a2f63b47054",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_fills_itself",
    ): "4acd50b073c9a01f078a7b3dd49cc67ad950e45645d00b4e272115af896a3496",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_hints",
    ): "708a5c570fb2aea737f88774335145f22e1401009a3e68002426e328c343890d",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_innermost",
    ): "295f67fae8a34968f45c9005f3ac6f31836ba921265b43fd034cd3d37410b0c2",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_namespace",
    ): "b729b705620888dd71a7f7ba41e639737f2bd85adef728a53ee1952ab9f24e59",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_single_input",
    ): "85eb22c36e40d1e46597592d284e56c06699bfab7820473f5ed7916da4a02e45",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_stacked",
    ): "fff5ac2dee5d314920e6ed438dd51df2dd96f80331ca83a4eacc327e1dc1a56c",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_variadic",
    ): "a9f6d23f4938b4220f8e6997d0134e894b3e29b13f514e09c2cad7fb076085d8",
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_walk_refusal",
    ): "4cb0067cf37b0a8cad46d0bab934ef0ec741764fb11c47c1220e29dbf3eaefcd",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._VARIADIC",
    ): "c20065964d08105dbcfd938e0cc0b4ea024b57bce269c4e7a422c46e2562eb3e",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
    ): "830b9a10b0bdf1aa128b1606c229bfcb312c702cf83072a962da0521c40d481c",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_function",
    ): "4e363b5ec7fced039d9ce264ed7c3aba08da5e459206ffc404816af758a87ad1",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_method",
    ): "6c05e1a7b5e2aa0c4a0703cf8db4652385264fce7ed3884dcad4721bde6b19b3",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_held_partialmethod",
    ): "dd333e8044d05a2829a1fd0323c2d42d187736107891c5cec6286a6c9e019b3f",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
    ): "f44a5c7ac1d82eb8e8f606915edce77d0ddb2863b4bc511b7132ff231baaa9c5",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
    ): "fbc7317ba388f4aa3af372ac059dbfb646580bd8556db9b6aca961ad4ae266a3",
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_steps",
    ): "775443b809605a18bea4e316d8d5d598da4bc065bc50faa135f64e261aff62d3",
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_cached",
    ): "cf5da5e3d7d05150bfba17a44b3d62b5d390bb20f7e15a53e540885897f19952",
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_declared",
    ): "552c777c932f00cf414ed684636f66c01314ebdc6a9d102d96e097fed462279e",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_calls_through_an_object",
    ): "b82a1b56d12f2ce32eba2a5aff55f8e236b48ca5d10581fbe80b8a8c5d4a4dc5",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_carried_through_an_object",
    ): "19e586228c8dbd164b8a2440f7755f8354bc2ece3830dfe9fb70e9aab5602cc7",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
    ): "7622515fb11ab23039a5c95a39160b17af376c1419834310bf72ad20afb590e1",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_holds_wrapped",
    ): "2032b53625b79282079d803744ce67898378e2101d9071e815b0b77474434fb0",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_kinds",
    ): "20d15a62ff6cd42b7f514d9d883868c1ad84510c75ec2b451f2c3607d3af6245",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_object_call",
    ): "2697d6ee6b6718b6e7132c32d975e6dfa71a85914fd06aa421f617fa6830e3cd",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
    ): "e128f3871b7980e3e04fde44b73d1941a5e7bca1343a3647f0b15bacebdb915d",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_same_callable",
    ): "7b0b66cd947d99790677ce34a1b2a124423250db47529eedd09c2c37f6f50881",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_steps",
    ): "98b31d5761cf95902255a067108f2af83f1e3799c5f508a0c4e7f77893c7cd02",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_variadic",
    ): "2223a99a843e79e2cdad67fd98277f2a4a36064ff04d196d10aef895361e1713",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_view",
    ): "947eb400f22c3a5f0ce2189e8d69a3b8cb6e57cd4ba330cd01b2cea5aef1a637",
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_without_its_own_wrapped",
    ): "17af4219cfecbc88dcef4979ced97caa80f7bd14f766036957c64db2da4ddb41",
}


def _release(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def test_every_construct_of_an_adapter_is_allowed_by_an_entry():
    allowed = {(p, f, c) for p, f, c, _o, _h in FRAMEWORK} | {
        (p, f, c) for p, f, c, _m in TRANSITIONS
    }
    missing = sorted(
        (path, function, construct)
        for (path, function), constructs in inventory().items()
        if path != "<skipped>"
        for construct in constructs
        if (path, function, construct) not in allowed
    )
    assert missing == [], missing


def test_no_entry_outlives_what_it_allows():
    """The lists are the inventory as it is: an entry whose construct is gone fails, so
    the lists only shrink as the moves are made."""
    found = inventory()
    skipped = {path for kind, path in found if kind == "<skipped>"}
    entries = [(p, f, c) for p, f, c, _o, _h in FRAMEWORK] + [
        (p, f, c) for p, f, c, _m in TRANSITIONS
    ]
    stale = [
        (path, function, construct)
        for path, function, construct in entries
        if path not in skipped and construct not in found.get((path, function), set())
    ]
    assert stale == [], stale


def test_a_framework_entry_is_the_function_as_it_was_reviewed():
    skipped = {path for kind, path in inventory() if kind == "<skipped>"}
    for path, function, _construct, _object, digest in FRAMEWORK:
        if path in skipped:
            continue
        assert function_hash(path, function) == digest, (path, function)


def test_a_transition_entry_ends_once_the_adapter_requires_the_release_that_moves_it():
    for path, function, construct, moves_in in TRANSITIONS:
        directory = ADAPTERS / Path(path).relative_to("adapters").parts[0]
        assert _floor(directory) < _release(moves_in), (path, function, construct, moves_in)


def test_a_transition_entry_is_the_function_as_it_was_inventoried():
    skipped = {path for kind, path in inventory() if kind == "<skipped>"}
    assert set(TRANSITION_HASHES) == {(p, f) for p, f, _c, _m in TRANSITIONS}
    for (path, function), digest in sorted(TRANSITION_HASHES.items()):
        if path in skipped:
            continue
        assert function_hash(path, function) == digest, (path, function)


def test_every_transition_names_a_release_that_moves_it():
    for entry in TRANSITIONS:
        assert entry[3] == "0.20.0", entry


def test_the_adapter_that_moved_first_reads_no_tool():
    """``recusal-google-adk`` requires ``recusal`` 0.18.0 and asks ``judged_parameters``
    and ``refusal_reason``: no transition entry is left for it, and the two constructs
    of the list its source holds read the ADK's own objects, each under a pinned
    framework entry: the class of a tool against ``FunctionTool``, and the signature the
    ADK's ``CallableSpec`` keeps of the tool, which ``_always_validated`` reads as the
    ADK's own validation does, for the types to validate values against. That one is a
    reading of the tool's signature through the ADK's object, and is what the gate keeps
    of it: no default, no kind and no wrapper is read there."""
    directory = "adapters/google-adk/"
    assert _floor(ADAPTERS / "google-adk") >= (0, 18, 0)
    assert [entry for entry in TRANSITIONS if entry[0].startswith(directory)] == []
    assert [key for key in TRANSITION_HASHES if key[0].startswith(directory)] == []
    found = {
        (path, function, construct)
        for (path, function), constructs in inventory().items()
        if path.startswith(directory)
        for construct in constructs
    }
    assert found == {(p, f, c) for p, f, c, _o, _h in FRAMEWORK if p.startswith(directory)}
    assert {(function, construct) for _, function, construct in found} == {
        ("_always_validated", ".signature"),
        ("_unstock_function_tool", "getattr(a name that is not a literal)"),
    }


def test_the_second_adapter_to_move_reads_a_tool_only_for_how_it_is_declared():
    """``recusal-openai`` requires ``recusal`` 0.18.0 and asks ``judged_parameters`` and
    ``refusal_reason``. It reads no framework object's signature, so it has no framework
    entry, and every transition entry dated 0.18.0 is gone with the code it allowed.
    What is left of its inventory is two functions, neither edited since it was
    inventoried, which read how the tool is DECLARED and nothing of what a call to it
    runs with: ``_declared``, for the refusal of an ``async def`` tool and of a generator
    function (this gate calls tools synchronously, and calling either would run none of
    its body), and ``_cached``, for the refusal of a list or an object handed to a
    ``functools.lru_cache``. Both look through a bound method and the wrappers that only
    pass a call on, a walk of the kind decision D7 leaves to the later MINOR, and the
    kernel of 0.18.0 answers neither question. ``_declared`` was inventoried under
    0.18.0 and is dated 0.20.0 here, with ``_cached``: neither is a copy of rules R0 to
    R5b, K or H, a reason text or a completion of values, which is what 0.18.0 moved."""
    directory = "adapters/openai/"
    assert _floor(ADAPTERS / "openai") >= (0, 18, 0)
    assert [entry for entry in FRAMEWORK if entry[0].startswith(directory)] == []
    left = {entry for entry in TRANSITIONS if entry[0].startswith(directory)}
    gate = "adapters/openai/src/recusal_openai/_gate.py"
    assert left == {
        (gate, "_cached", ".__func__", "0.20.0"),
        (gate, "_cached", "ismethod()", "0.20.0"),
        (gate, "_declared", ".__func__", "0.20.0"),
        (gate, "_declared", ".__wrapped__", "0.20.0"),
        (gate, "_declared", "ismethod()", "0.20.0"),
    }
    assert {key for key in TRANSITION_HASHES if key[0].startswith(directory)} == {
        (gate, "_cached"),
        (gate, "_declared"),
    }
    found = {
        (path, function, construct)
        for (path, function), constructs in inventory().items()
        if path.startswith(directory)
        for construct in constructs
    }
    assert found == {(p, f, c) for p, f, c, _m in left}


def test_the_third_adapter_to_move_reads_a_tool_for_three_questions_and_a_variadic_parameter():
    """``recusal-openai-agents`` requires ``recusal`` 0.18.0 and asks ``judged_parameters``
    and ``refusal_reason``: its copies of rules R5b and K (``_kept_receiver``, the level
    check of ``_wrapper_refusal``) and the reason texts for the kernel's refusals are
    gone with the entries that allowed them, and so is ``_opaque_decorator``, which only
    worded one of those reasons.

    What is left of its inventory is dated 0.20.0, and no line of code of it was edited
    since it was inventoried: one sentence of the docstring of ``_steps`` names the
    function that now refuses what it raises, and its pinned hash was changed for that
    sentence alone. The first part is what decision D7 leaves to the later MINOR: the walk
    of the gate's own three questions (a single-dispatch function, a
    ``functools.partialmethod``, a weak proxy). The second part is ``_judged_names`` with
    ``_VARIADIC``, which reads the kinds of the signature the SDK's own schema keeps of
    the tool, to refuse a variadic parameter and to name the values the SDK prepared by
    position and by keyword. It was inventoried under 0.18.0 and is dated 0.20.0 here:
    the kernel of 0.18.0 asks whether a parameter is variadic only together with three
    questions this gate must not ask (``by_name``: a positional-only parameter, an
    annotation outside the kernel's supported data types, a default outside the JSON
    domain), since it judges the values as the SDK prepared them and 0.2.5 gates such
    tools. The framework entries are the four functions that read the SDK's own
    objects, none edited, and one that is new: ``_schema_changed`` compares the
    signature the SDK's schema keeps of the tool with ``inspect.signature`` of the
    function as it stands, the call the SDK built the kept one with, whole, and reads no
    parameter of either. It holds a kind that
    changes after the tool was made, which 0.2.5 refused by its own level check and the
    kernel does not return."""
    directory = "adapters/openai-agents/"
    assert _floor(ADAPTERS / "openai-agents") >= (0, 18, 0)
    gate = "adapters/openai-agents/src/recusal_openai_agents/_gate.py"
    left = {entry for entry in TRANSITIONS if entry[0].startswith(directory)}
    assert {entry[3] for entry in left} == {"0.20.0"}
    assert {(function, construct) for _, function, construct, _ in left} == {
        ("<module>._VARIADIC", "VAR_KEYWORD"),
        ("<module>._VARIADIC", "VAR_POSITIONAL"),
        ("_judged_names", ".kind"),
        ("_judged_names", ".signature"),
        ("_judged_names", "KEYWORD_ONLY"),
        ("_judged_names", "VAR_POSITIONAL"),
        ("_closure_value", ".__closure__"),
        ("_closure_value", ".__code__"),
        ("_closure_value", ".cell_contents"),
        ("_closure_value", ".co_freevars"),
        ("_dispatch_function", ".__code__"),
        ("_dispatch_function", ".co_freevars"),
        ("_dispatch_method", "ismethod()"),
        ("_held_partialmethod", "getattr_static(a name that is not a literal)"),
        ("_singledispatch_wrapper_code", ".__code__"),
        ("_singledispatch_wrapper_code", ".co_consts"),
        ("_singledispatch_wrapper_code", ".co_name"),
        ("_steps", "'__wrapped__'"),
        ("_steps", ".__func__"),
        ("_steps", "ismethod()"),
    }
    assert {key[1] for key in TRANSITION_HASHES if key[0].startswith(directory)} == {
        function for _, function, _, _ in left
    }
    framework = {(p, f, c) for p, f, c, _o, _h in FRAMEWORK if p.startswith(directory)}
    assert {(function, construct) for _, function, construct in framework} == {
        ("<module>._ASYNC_DECORATOR_CODE", ".__code__"),
        ("<module>._ASYNC_DECORATOR_CODE", ".co_consts"),
        ("_agent_tool_adapter", "getattr(a name that is not a literal)"),
        ("_agent_tool_adapter", "getclosurevars()"),
        ("_agent_tool_adapter_holder", "'__code__'"),
        ("_agent_tool_adapter_holder", "getclosurevars()"),
        ("_parameter_fields", ".__func__"),
        ("_schema_changed", ".signature"),
        ("_schema_changed", "signature()"),
        ("_sdk_schema", "getclosurevars()"),
        ("_settings_reason", "getattr(a name that is not a literal)"),
    }
    found = {
        (path, function, construct)
        for (path, function), constructs in inventory().items()
        if path.startswith(directory)
        for construct in constructs
    }
    assert found == framework | {(p, f, c) for p, f, c, _m in left}
    assert {path for path, _, _ in found} == {gate}


def test_the_fourth_adapter_to_move_reads_a_tool_only_for_what_the_kernel_does_not_answer():
    """``recusal-pydantic-ai`` requires ``recusal`` 0.18.0 and asks ``judged_parameters``
    and ``refusal_reason``: its copies of rules R1 to R5b and K (``_opaque``,
    ``_opaque_wrapper``, ``_as_bound``, ``_bound_past_a_wrapper``,
    ``_bound_over_a_wrapper``, ``_keyword_past_a_parameter``, ``_another_signature``,
    ``_unreadable_step``), the completion of values from the levels it read
    (``_with_defaults``, now completed from what the kernel gives) and the reason texts
    for the kernel's refusals (``_walk_reason``, ``_declared_reason``, ``_DECLARED``,
    ``_UNDECLARE``) are gone with the entries that allowed them, and so are the walk
    duplicates nothing calls any more (``_descriptor_cause``, ``_base_alone``).

    What is left of its inventory is dated 0.20.0. Two functions with an entry are new
    (``_kinds``, ``_carried_through_an_object``; ``_variadic_by_hand`` is new too, with no
    construct of the list), and one kept function is edited (``_filled_otherwise``, whose
    walk that raises now refuses where it let the call through); every other one is as
    it was inventoried. The kernel of 0.18.0 gives the names and defaults of the
    parameters a judged call fills and nothing else of the levels on the way, and three
    questions this gate asks after the kernel has read the tool need more: which names a
    callable on the way fills otherwise than from the arguments (the run context, the
    object of a method, a value a ``functools.partial`` binds by position), which the
    arguments may then not give (``_filled_otherwise``, with the walk it reads, ``_view``
    and ``_steps``, and ``_variadic``, ``_positional`` and ``_without_its_own_wrapped``
    under them); whether a callable on the way takes ``*args`` or ``**kwargs`` where the
    tool was given its schema by hand (``_variadic``); and which of the function's own
    parameters are positional-only and which is its ``*args`` (``_kinds``: 0.2.2 asked it
    inside ``_with_defaults``). And one question the kernel of 0.18.0 reads past: a
    callable object on the way whose own ``__call__`` takes ``*args`` or ``**kwargs`` and
    names nothing it wraps (``_calls_through_an_object``, with ``_object_call`` and
    ``_holds_wrapped``, dated 0.20.0 already), asked of the tool's walk and of the walk of
    each name a ``functools.partial`` carries (``_carried_through_an_object``, which asks
    what 0.2.2's ``_carried_cause`` asked of those names): under a cache named again for
    another function, or behind a carried name, the kernel reads such an object, and the
    function behind it ran a default no policy judged. ``_view``, ``_variadic``,
    ``_positional`` and ``_filled_otherwise`` were inventoried under 0.18.0 and are dated
    0.20.0 here, for those questions alone. ``_steps``, ``_without_its_own_wrapped`` and
    ``_same_callable`` were dated 0.20.0 already. The framework entries are the three
    functions that read Pydantic AI's own objects, none edited."""
    directory = "adapters/pydantic-ai/"
    assert _floor(ADAPTERS / "pydantic-ai") >= (0, 18, 0)
    gate = "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py"
    left = {entry for entry in TRANSITIONS if entry[0].startswith(directory)}
    assert {entry[3] for entry in left} == {"0.20.0"}
    assert {(function, construct) for _, function, construct, _ in left} == {
        ("_calls_through_an_object", ".kind"),
        ("_calls_through_an_object", "VAR_POSITIONAL"),
        ("_carried_through_an_object", "'__wrapped__'"),
        ("_filled_otherwise", ".__func__"),
        ("_filled_otherwise", "getattr_static(a name that is not a literal)"),
        ("_filled_otherwise", "ismethod()"),
        ("_filled_otherwise", "signature()"),
        ("_kinds", ".kind"),
        ("_kinds", "POSITIONAL_ONLY"),
        ("_kinds", "VAR_POSITIONAL"),
        ("_holds_wrapped", "'__wrapped__'"),
        ("_object_call", ".__func__"),
        ("_object_call", "ismethod()"),
        ("_positional", ".kind"),
        ("_positional", "POSITIONAL_ONLY"),
        ("_positional", "POSITIONAL_OR_KEYWORD"),
        ("_same_callable", "'__func__'"),
        ("_steps", "'__wrapped__'"),
        ("_steps", ".__func__"),
        ("_steps", "ismethod()"),
        ("_variadic", ".kind"),
        ("_variadic", "VAR_KEYWORD"),
        ("_variadic", "VAR_POSITIONAL"),
        ("_view", "'__wrapped__'"),
        ("_view", "signature()"),
        ("_without_its_own_wrapped", "'__signature__'"),
        ("_without_its_own_wrapped", "'__wrapped__'"),
    }
    assert {key[1] for key in TRANSITION_HASHES if key[0].startswith(directory)} == {
        function for _, function, _, _ in left
    }
    framework = {(p, f, c) for p, f, c, _o, _h in FRAMEWORK if p.startswith(directory)}
    assert {(function, construct) for _, function, construct in framework} == {
        ("_attributes", "getattr(a name that is not a literal)"),
        ("_changes_arguments", "getattr(a name that is not a literal)"),
        ("_rewriter_after", "getattr(a name that is not a literal)"),
    }
    found = {
        (path, function, construct)
        for (path, function), constructs in inventory().items()
        if path.startswith(directory)
        for construct in constructs
    }
    assert found == framework | {(p, f, c) for p, f, c, _m in left}
    assert {path for path, _, _ in found} == {gate}


def test_negative_control_a_signature_an_object_keeps_is_found():
    source = (
        "import inspect\n"
        "def f(tool, schema):\n"
        "    a = inspect.signature(tool)\n"
        "    return [p.annotation for p in schema.signature.parameters.values()], "
        "tool._spec.signature\n"
    )
    tree = ast.parse(source)
    assert _constructs(tree, _bindings(tree), _docstrings(tree)) == {"signature()", ".signature"}
    # the forms the second review found the scan missed: a getter with the name in a
    # string, a dotted path, and the name with a leading underscore
    for evasion in (
        "def f(spec):\n    return getattr(spec, 'signature').parameters\n",
        "def f(spec):\n    return getattr(spec, '_signature', None)\n",
        "import operator\ndef f(tool):\n    return operator.attrgetter('_spec.signature')(tool)\n",
        "def f(spec):\n    return spec._signature.parameters\n",
        "def f(spec):\n    return hasattr(spec, 'signature')\n",
    ):
        tree = ast.parse(evasion)
        found = _constructs(tree, _bindings(tree), _docstrings(tree))
        assert found == {".signature"}, (evasion, found)
    # and what is none of them: the function of ``inspect`` reached by a getter, which
    # is found as the call it is; a word in a sentence
    tree = ast.parse("import inspect\ndef f(t):\n    return getattr(inspect, 'signature')(t)\n")
    assert _constructs(tree, _bindings(tree), _docstrings(tree)) == {"signature()"}
    tree = ast.parse("def f(t):\n    return 'its signature cannot be read'\n")
    assert _constructs(tree, _bindings(tree), _docstrings(tree)) == set()


# --- lock 3: what an adapter says after the kernel's reason -------------------------------

#: An imperative that opens a sentence of advice.
_ADVICE_VERBS = (
    "Register",
    "Write",
    "Give",
    "Pass",
    "Hand",
    "Put",
    "Delete",
    "Remove",
    "Drop",
    "Make",
    "Declare",
    "Rename",
    "Use",
    "Wrap",
)
_ADVICE_WORDS = ("instead", "in its place", "plain function", "should", "must")


def advises(sentence: str) -> bool:
    """Whether ``sentence`` is advice: it begins with an imperative of the list above, or
    holds one of the words above."""
    words = sentence.strip()
    return words.split(" ", 1)[0] in _ADVICE_VERBS or any(w in words for w in _ADVICE_WORDS)


def _framework_context(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "FRAMEWORK_CONTEXT" for t in targets):
                yield ast.literal_eval(node.value)


def test_an_adapter_adds_framework_facts_after_the_kernels_reason_never_advice():
    """No adapter defines ``FRAMEWORK_CONTEXT`` before it moves to ``judge_tool``; each
    one that does is held to it here from that move on."""
    for path, tree in sources():
        if tree is None:
            continue
        for sentences in _framework_context(tree):
            assert isinstance(sentences, tuple), path
            for sentence in sentences:
                assert not advises(sentence), (path, sentence)


def test_negative_control_the_advice_pattern():
    assert not advises("the SDK calls the tool by position")
    for sentence in (
        "Register the function itself",
        "Hand the object on",
        "call it from a plain function",
        "the wrapper should take `*args`",
        "use a partial instead",
    ):
        assert advises(sentence), sentence


# --- negative controls of the scan --------------------------------------------------------


def test_negative_control_the_scan_finds_each_construct():
    source = (
        "import inspect\n"
        "from recusal import invocation\n"
        "from recusal.invocation import _reached\n"
        "def reads(tool, p):\n"
        "    '''__wrapped__ in words is not code'''\n"
        "    a = tool.__wrapped__\n"
        "    b = getattr(tool, '__code__', None)\n"
        "    c = inspect.signature(tool).bind(x=1)\n"
        "    d = p.kind is p.POSITIONAL_ONLY\n"
        "    e = p.default\n"
        "    f = getattr(invocation, 'own_parameters')\n"
        "    g = '__closure__' in vars(tool)\n"
        "    h = p.kind.name == 'KEYWORD_ONLY'\n"
        "    return tool.__code__.co_varnames\n"
    )
    tree = ast.parse(source)
    (function,) = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    found = _constructs(function, _modules_named_invocation(tree), _docstrings(tree))
    assert found == {
        ".__wrapped__",
        "'__code__'",
        "signature()",
        "bind()",
        ".kind",
        "POSITIONAL_ONLY",
        ".default",
        "getattr(invocation)",
        "'__closure__'",
        ".__code__",
        ".co_varnames",
    }, found
    module = _constructs(tree, _bindings(tree), _docstrings(tree))
    assert "import _reached" in module


#: Ways to read a tool that the first form of the scan missed (the review of ``c10e9fb``),
#: each with what the scan finds in it now.
EVASIONS = {
    "from inspect import signature as sig\ndef f(tool):\n    return sig(tool).parameters\n": {
        "import signature",
        "signature()",
    },
    "import inspect\nread = inspect.signature\ndef f(tool):\n    return read(tool)\n": {
        "signature (held)",
        "signature()",
    },
    "import inspect\ndef f(tool):\n    return getattr(inspect, 'signature')(tool)\n": {
        "signature()",
    },
    "def f(tool):\n    return getattr(tool, '__wr' + 'apped__', None)\n": {
        "getattr(a name that is not a literal)",
    },
    "def f(p, k):\n    kind = p.kind\n    return kind == k\n": {".kind"},
    "from recusal import invocation\ndef f(tool):\n    return invocation._refuse_by_the_rule\n": {
        "invocation._refuse_by_the_rule",
    },
    "import recusal.invocation as inv\ndef f(tool):\n    return inv._walk(tool, None)\n": {
        "invocation._walk",
    },
    "import recusal\ndef f(tool):\n    return recusal.invocation._held(tool, None)\n": {
        "invocation._held",
    },
    "import operator\ndef f(tool):\n    return operator.attrgetter('fn.__wrapped__')(tool)\n": {
        "'fn.__wrapped__'",
    },
    "g = getattr\ndef f(tool, name):\n    return g(tool, name)\n": {
        "getattr(a name that is not a literal)",
    },
}


@pytest.mark.parametrize("source", sorted(EVASIONS))
def test_negative_control_each_evasion_the_review_found_is_caught(source):
    tree = ast.parse(source)
    found = _constructs(tree, _bindings(tree), _docstrings(tree))
    assert EVASIONS[source] <= found, (source, found)


def test_negative_control_what_reads_no_tool_is_not_caught():
    source = (
        "import inspect\n"
        "def f(schema, name):\n"
        '    """a docstring may say __wrapped__"""\n'
        "    return [p for p in schema.parameters.values() if p.annotation is p.empty], "
        "getattr(schema, 'fields'), schema['default']\n"
    )
    tree = ast.parse(source)
    assert _constructs(tree, _bindings(tree), _docstrings(tree)) == set()


def test_negative_control_the_normalised_hash_sees_an_edit_and_no_position():
    one = ast.parse("def f(a, b=1):\n    return a + b\n").body[0]
    moved = ast.parse(
        "\n\n\ndef f(a,   b=1):\n        return a + b\n".replace("        ", "    ")
    ).body[0]
    edited = ast.parse("def f(a, b=2):\n    return a + b\n").body[0]
    assert normalised(one) == normalised(moved)
    assert normalised(one) != normalised(edited)
    assert "posonlyargs" not in normalised(one) and "lineno" not in normalised(one)


@pytest.mark.parametrize(
    "directory", sorted(p.parent.name for p in ADAPTERS.glob("*/pyproject.toml"))
)
def test_the_floor_and_the_minimum_python_are_read(directory):
    assert _floor(ADAPTERS / directory) >= (0, 14, 0)
    assert _minimum_python(ADAPTERS / directory) >= (3, 10)
