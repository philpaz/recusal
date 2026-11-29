"""Drift lock 2 of the 0.18.0 kernel: an adapter reads no signature and walks no wrapper.

The kernel owns every reading of a tool (``recusal.invocation.judge_tool``,
``judged_parameters``, ``refusal_reason``); an adapter owns its framework's wiring. This
file scans the source of every adapter package (``adapters/*/src/**/*.py``) for the
constructs that read a tool, and fails on one that no entry below allows:

- the attributes ``__wrapped__``, ``__code__``, ``__closure__``, ``__globals__``,
  ``__func__``, ``__defaults__``, ``__kwdefaults__``, ``__signature__``,
  ``__text_signature__``, ``cell_contents``, ``co_*`` and ``default``, read as an
  attribute or named in a string (``getattr``, ``hasattr``, ``inspect.getattr_static``,
  ``operator.attrgetter``, ``vars(...)[...]``, ``__dict__[...]``, a membership test);
- calls of ``inspect.signature``, ``inspect.Signature``, ``getfullargspec``,
  ``getcallargs``, ``getclosurevars``, ``unwrap``, ``ismethod``,
  ``typing.get_type_hints``, and ``.bind`` or ``.bind_partial``;
- the names ``POSITIONAL_ONLY``, ``POSITIONAL_OR_KEYWORD``, ``KEYWORD_ONLY``,
  ``VAR_POSITIONAL`` and ``VAR_KEYWORD``, and ``.kind`` or ``.kind.name`` in a compare;
- a name with a leading underscore imported from ``recusal.invocation``, and ``getattr``
  on that module.

Two lists allow a construct, each a literal here, so that a change to either is a
reviewed diff. :data:`FRAMEWORK` allows a function that reads the FRAMEWORK's own object
(never the tool's), pinned by a hash of a normalised form of its syntax tree
(:func:`normalised`): any edit to the function fails until its entry is changed.
:data:`TRANSITIONS` is today's inventory of what moves into the kernel, each entry with
the kernel release that moves it (``moves_in``): an entry fails once its adapter's
declared floor is at or above that release, and a construct in a function with no entry
fails. Lock 3 holds the sentences an adapter adds after the kernel's reason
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


def _banned_attribute(name: str) -> bool:
    return name in ATTRIBUTES or name.startswith("co_")


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _modules_named_invocation(tree: ast.AST) -> set:
    """The local names a file binds ``recusal.invocation`` to."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "recusal" and node.level == 0:
            names.update(a.asname or a.name for a in node.names if a.name == "invocation")
        elif isinstance(node, ast.Import):
            names.update(
                a.asname for a in node.names if a.name == "recusal.invocation" and a.asname
            )
    return names


def _constructs(node: ast.AST, invocation_names: set, docstrings: set) -> set:
    """Every construct of the list above that ``node`` holds, as strings."""
    found = set()
    for each in ast.walk(node):
        if isinstance(each, ast.Attribute):
            if _banned_attribute(each.attr):
                found.add(f".{each.attr}")
            if each.attr in KINDS:
                found.add(each.attr)
        elif isinstance(each, ast.Name) and each.id in KINDS:
            found.add(each.id)
        elif isinstance(each, ast.Constant) and type(each.value) is str:
            # a name of the list held in a string, wherever it is (a getter's argument, a
            # key of ``vars(...)`` or ``__dict__``, a membership test); ``default`` only
            # as a getter's argument, since a framework's JSON schema has keys of that name
            if (
                id(each) not in docstrings
                and _banned_attribute(each.value)
                and each.value != "default"
            ):
                found.add(f"'{each.value}'")
        elif isinstance(each, ast.Call):
            name = _call_name(each.func)
            if name in CALLS:
                found.add(f"{name}()")
            if name in GETTERS and each.args:
                target = each.args[0]
                if isinstance(target, ast.Name) and target.id in invocation_names:
                    found.add("getattr(invocation)")
                for argument in each.args[1:]:
                    if isinstance(argument, ast.Constant) and argument.value == "default":
                        found.add("'default'")
        elif isinstance(each, ast.Compare):
            for side in (each.left, *each.comparators):
                if isinstance(side, ast.Attribute) and side.attr == "kind":
                    found.add(".kind compared")
                if (
                    isinstance(side, ast.Attribute)
                    and side.attr == "name"
                    and isinstance(side.value, ast.Attribute)
                    and side.value.attr == "kind"
                ):
                    found.add(".kind.name compared")
        elif isinstance(each, ast.ImportFrom) and each.module == "recusal.invocation":
            for alias in each.names:
                if alias.name.startswith("_"):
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
    """The sha256 of the normalised tree of one function of an adapter's source."""
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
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
        names = _modules_named_invocation(tree)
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
        "57e7f0d6b99c743a89ee06b3df89e1a246bedcdf1f07fc7c30250ad902193c85",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_unsupported_field",
        ".default",
        "a pydantic FieldInfo of the tool's args_schema (FieldInfo.default)",
        "e9f972113edf807631d6532cf6213f295acba7a83ed46cc32fb2a65a61e0f41c",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "<module>._HOLDER_TAKES",
        ".kind compared",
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
        "is_gated",
        "'__func__'",
        "a LangGraph ToolNode's bound method",
        "00264f2eb49a28554c79241830b0e14c93c7b47f23fe4236d0d6025fbc0f7e8b",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_agent_tool_adapter",
        "getclosurevars()",
        "the SDK's agent-tool invoker (its type adapter)",
        "c3c9ecc693d216850f2e4d8cf8e8d59914d27d437881cf5fc0a4c18a88c7de7e",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_sdk_schema",
        "getclosurevars()",
        "the SDK's own argument-preparation function (its schema)",
        "6c7f58ee1b24aa21c1c7b50130514ef4e6630b2a73e9466a73061b91a65265de",
    ),
]

#: Today's inventory of what moves into the kernel: ``(path, function, construct,
#: moves_in)``. ``0.18.0`` for the copies of rules R0 to R5b, K and H, their reasons and
#: the completion of values; ``0.19.0``, the later MINOR of decision D7, for the
#: dispatch, proxy, partialmethod and walk duplicates.
TRANSITIONS: list = [
    ("adapters/crewai/src/recusal_crewai/_gate.py", "<module>._DECLARED", "'__code__'", "0.18.0"),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._DECLARED",
        "'__signature__'",
        "0.18.0",
    ),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "<module>._DECLARED",
        "'__text_signature__'",
        "0.18.0",
    ),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", "'__wrapped__'", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", ".__func__", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_next_callables", "ismethod()", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", ".__func__", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", ".__wrapped__", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", "ismethod()", "0.19.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_own_parameters", "signature()", "0.19.0"),
    (
        "adapters/crewai/src/recusal_crewai/_gate.py",
        "_refuse_declared_signature",
        "'__signature__'",
        "0.19.0",
    ),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", ".kind compared", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "POSITIONAL_ONLY", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "VAR_KEYWORD", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_undeclared", "VAR_POSITIONAL", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", ".kind compared", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", "VAR_KEYWORD", "0.18.0"),
    ("adapters/crewai/src/recusal_crewai/_gate.py", "_variadic", "VAR_POSITIONAL", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "<module>._DECLARED",
        "'__code__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "<module>._DECLARED",
        "'__signature__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "<module>._DECLARED",
        "'__text_signature__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_held_naming_the_object",
        "'__wrapped__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_held_naming_the_object",
        "signature()",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_held_values", "'__func__'", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_held_values",
        ".__closure__",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_held_values", ".__code__", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_held_values",
        ".__globals__",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_held_values",
        ".cell_contents",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_held_values", ".co_names", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_hints_read",
        "get_type_hints()",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_keeps_nothing",
        "'__func__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_keeps_nothing",
        "'__wrapped__'",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_kind_mismatch",
        ".kind compared",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_named", ".kind compared", "0.18.0"),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_named", "VAR_KEYWORD", "0.18.0"),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_named", "VAR_POSITIONAL", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_none_defaults_to_write",
        ".default",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        ".__func__",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        ".default",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_past_a_wrapper",
        "ismethod()",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_object_place", ".__func__", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_object_place",
        "signature()",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_positional",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_positional",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_positional",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_prepared", ".default", "0.18.0"),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_prepared", "signature()", "0.18.0"),
    ("adapters/google-adk/src/recusal_google_adk/_gate.py", "_walked_ids", "'__func__'", "0.18.0"),
    (
        "adapters/google-adk/src/recusal_google_adk/_gate.py",
        "_walked_ids",
        "'__wrapped__'",
        "0.18.0",
    ),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_completed", ".default", "0.18.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_completed", ".kind compared", "0.18.0"),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_completed",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_fills_itself", "signature()", "0.18.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_hints", "get_type_hints()", "0.18.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_innermost", "'__wrapped__'", "0.19.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_innermost", ".__wrapped__", "0.19.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_namespace", "'__globals__'", "0.18.0"),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_single_input",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/langgraph/src/recusal_langgraph/_gate.py",
        "_single_input",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_stacked", "'__wrapped__'", "0.19.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", ".kind compared", "0.18.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", "VAR_KEYWORD", "0.18.0"),
    ("adapters/langgraph/src/recusal_langgraph/_gate.py", "_variadic", "VAR_POSITIONAL", "0.18.0"),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._POSITIONAL",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._POSITIONAL",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._VARIADIC",
        "VAR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "<module>._VARIADIC",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".__closure__",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".__code__",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".cell_contents",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_closure_value",
        ".co_freevars",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_function",
        ".__code__",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_function",
        ".co_freevars",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_dispatch_method",
        "ismethod()",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        "KEYWORD_ONLY",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_judged_names",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_kept_receiver",
        "'__wrapped__'",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_kept_receiver",
        ".__func__",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_kept_receiver",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_kept_receiver",
        "ismethod()",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_kept_receiver",
        "signature()",
        "0.18.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_opaque_decorator",
        "signature()",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".__code__",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".co_consts",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_singledispatch_wrapper_code",
        ".co_name",
        "0.19.0",
    ),
    (
        "adapters/openai-agents/src/recusal_openai_agents/_gate.py",
        "_steps",
        "'__wrapped__'",
        "0.19.0",
    ),
    ("adapters/openai-agents/src/recusal_openai_agents/_gate.py", "_steps", ".__func__", "0.19.0"),
    ("adapters/openai-agents/src/recusal_openai_agents/_gate.py", "_steps", "ismethod()", "0.19.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "<module>._DECLARED", "'__code__'", "0.18.0"),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "<module>._DECLARED",
        "'__signature__'",
        "0.18.0",
    ),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "<module>._DECLARED",
        "'__text_signature__'",
        "0.18.0",
    ),
    ("adapters/openai/src/recusal_openai/_gate.py", "_a_named_cache", "'__wrapped__'", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_a_named_cache", ".__func__", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_a_named_cache", "ismethod()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_binds", "ismethod()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_bound_past_a_wrapper", ".__func__", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_bound_past_a_wrapper", ".default", "0.18.0"),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_bound_past_a_wrapper",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_bound_past_a_wrapper",
        "KEYWORD_ONLY",
        "0.18.0",
    ),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_bound_past_a_wrapper",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_bound_past_a_wrapper",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_bound_past_a_wrapper",
        "ismethod()",
        "0.18.0",
    ),
    ("adapters/openai/src/recusal_openai/_gate.py", "_cached", ".__func__", "0.19.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_cached", "ismethod()", "0.19.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", ".__func__", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", ".__wrapped__", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_declared", "ismethod()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_judge", "bind()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_judge", "signature()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_positional", ".kind compared", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_positional", "POSITIONAL_ONLY", "0.18.0"),
    (
        "adapters/openai/src/recusal_openai/_gate.py",
        "_positional",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    ("adapters/openai/src/recusal_openai/_gate.py", "_steps", "'__wrapped__'", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_steps", ".__func__", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_steps", "ismethod()", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_unbound", ".default", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_variadic", ".kind compared", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_variadic", "VAR_KEYWORD", "0.18.0"),
    ("adapters/openai/src/recusal_openai/_gate.py", "_variadic", "VAR_POSITIONAL", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._DECLARED",
        "'__code__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._DECLARED",
        "'__signature__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._DECLARED",
        "'__text_signature__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._UNDECLARE",
        "'__code__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._UNDECLARE",
        "'__signature__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "<module>._UNDECLARE",
        "'__text_signature__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_another_signature",
        ".default",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_another_signature",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_another_signature",
        "signature()",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_as_bound",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_base_alone",
        "'__wrapped__'",
        "0.19.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_binds", "ismethod()", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_over_a_wrapper",
        "'__wrapped__'",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_over_a_wrapper",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_over_a_wrapper",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_over_a_wrapper",
        "VAR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        ".__func__",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        ".default",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_bound_past_a_wrapper",
        "ismethod()",
        "0.18.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_cached", "'__wrapped__'", "0.18.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_cached", ".__func__", "0.18.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_cached", "ismethod()", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_calls_through_an_object",
        ".kind compared",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_calls_through_an_object",
        "VAR_POSITIONAL",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_carried_cause",
        "'__wrapped__'",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_descriptor_cause",
        "ismethod()",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        ".__func__",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        "ismethod()",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_filled_otherwise",
        "signature()",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_holds_wrapped",
        "'__wrapped__'",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_keyword_past_a_parameter",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_keyword_past_a_parameter",
        "KEYWORD_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_keyword_past_a_parameter",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_object_call",
        ".__func__",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_object_call",
        "ismethod()",
        "0.19.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_opaque", ".default", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_opaque",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_opaque",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_opaque",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_opaque",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_positional",
        "POSITIONAL_OR_KEYWORD",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_same_callable",
        "'__func__'",
        "0.19.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", "'__wrapped__'", "0.19.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", ".__func__", "0.19.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_steps", "ismethod()", "0.19.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_variadic",
        ".kind compared",
        "0.18.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_variadic", "VAR_KEYWORD", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_variadic",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_view", "'__wrapped__'", "0.18.0"),
    ("adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py", "_view", "signature()", "0.18.0"),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_with_defaults",
        ".default",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_with_defaults",
        ".kind compared",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_with_defaults",
        "POSITIONAL_ONLY",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_with_defaults",
        "VAR_POSITIONAL",
        "0.18.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_without_its_own_wrapped",
        "'__signature__'",
        "0.19.0",
    ),
    (
        "adapters/pydantic-ai/src/recusal_pydantic_ai/_gate.py",
        "_without_its_own_wrapped",
        "'__wrapped__'",
        "0.19.0",
    ),
]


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


def test_every_transition_names_a_release_that_moves_it():
    for entry in TRANSITIONS:
        assert entry[3] in ("0.18.0", "0.19.0"), entry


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
        ".kind compared",
        "POSITIONAL_ONLY",
        ".default",
        "getattr(invocation)",
        "'__closure__'",
        ".kind.name compared",
        ".__code__",
        ".co_varnames",
    }, found
    module = _constructs(tree, set(), _docstrings(tree))
    assert "import _reached" in module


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
