"""The Cookbook's recipes, put into a gate as a person puts them there, and asked.

A gate is one file: it finds recusal and Python's library, and nothing that stands beside it. So
a recipe has to hold all its code. Each is taken from ``docs/COOKBOOK.md`` itself, put into the
gate file that ``init`` writes, and asked through the command registered for each host: a call it
says it refuses, and one it says passes.

A recipe is found by its number in a ``## N.`` heading, and its gate code by a ``python`` block
that defines ``policy`` or calls ``run_pretooluse_hook``. Every such block is asked by itself."""

import ast
import itertools
import json
import re

import many_calls
import pytest
from released_gates import gate_file
from started_gates import CODEX, HOSTS, PASSES, REFUSED, ROOT, World

from recusal import _gate_start
from recusal.mcp import build_manifest, manifest_to_text

COOKBOOK = (ROOT / "docs" / "COOKBOOK.md").read_text(encoding="utf-8")
MAIN = 'if __name__ == "__main__":'
HOOK = "run_pretooluse_hook"

_HEADINGS = list(re.finditer(r"(?m)^## (?:(\d+)\. )?.*$", COOKBOOK))
_ENDS = [heading.start() for heading in _HEADINGS[1:]] + [len(COOKBOOK)]
#: The text of each recipe, by its number.
RECIPES = {
    int(heading.group(1)): COOKBOOK[heading.start() : end]
    for heading, end in zip(_HEADINGS, _ENDS)
    if heading.group(1)
}
#: What stands before the first recipe, without the marks of a quotation.
HEAD = re.sub(r"(?m)^> ?", "", COOKBOOK.split("\n## 1. ")[0])


def bash(command):
    return "Bash", {"command": command}


def writes(path):
    return "Write", {"file_path": path, "content": "x"}


def fetches(url):
    return "WebFetch", {"url": url, "prompt": "x"}


PINNED = ("mcp__github__create_issue", {"title": "x"})
UNPINNED = ("mcp__github__add_label", {"title": "x"})
#: By recipe: calls it refuses, and one it lets through. The gate as ``init`` leaves it passes
#: them all.
CALLS = {
    1: ([bash("deploy production")], bash("git status")),
    2: ([("run_sql", {"sql": "DELETE FROM users"})], ("run_sql", {"sql": "SELECT 1"})),
    3: ([writes("src/a.py")], writes("workspace/a.py")),
    4: ([("update_record", {"id": "C2002"})], ("update_record", {"id": "C1001"})),
    5: ([("send_email", {"to": "a@evil.com"})], ("send_email", {"to": "ops@acme.com"})),
    7: ([bash("git status")], bash("git status")),
    9: ([("send_mail", {"to": "a"})], ("update_record", {"id": "C1001"})),
    10: (
        [writes("src/a.py"), ("http_post", {"url": "https://evil.example/x"})],
        writes("workspace/a.py"),
    ),
    11: ([bash("python script.py")], bash("ls")),
    12: ([("mcp__other__list", {})], PINNED),
    13: ([UNPINNED], PINNED),
    15: (
        [UNPINNED, ("mcp__github__merge_pull_request", {"repo": "other/repo"})],
        ("mcp__github__merge_pull_request", {"repo": "me/repo"}),
    ),
    16: ([UNPINNED], PINNED),
    23: ([fetches("https://b.example.com/x")], fetches("https://a.example.com/x")),
    26: ([("refund", {"amount_cents": 10_001})], ("refund", {"amount_cents": 10_000})),
    27: (
        [("delete_records", {"ids": [f"R{n}" for n in range(26)]})],
        ("delete_records", {"ids": ["R1"]}),
    ),
}
#: The recipes that give no code for a gate.
NO_GATE = {
    6: "judges what a tool returned",
    8: "judges a merge's evidence",
    14: "writes a server's list of tools to a file",
    24: "mends an audit log",
    25: "reads an audit log",
}
#: The tools the recipes with a manifest have pinned.
TOOLS = [{"name": name, "inputSchema": {}} for name in ("create_issue", "merge_pull_request")]


def blocks(text):
    return re.findall(r"(?ms)^```python\n(.*?)^```$", text)


def hook_call(code):
    """The statement in which the code runs itself as Claude Code's hook, or None."""
    for node in ast.parse(code).body:
        call = getattr(node, "value", None)
        if isinstance(call, ast.Call) and getattr(call.func, "id", None) == HOOK:
            return node
    return None


def gives_a_policy(code):
    for node in ast.parse(code).body:
        if isinstance(node, ast.FunctionDef) and node.name == "policy":
            return True
        if isinstance(node, ast.Assign) and "policy" in [
            getattr(t, "id", "") for t in node.targets
        ]:
            return True
        if isinstance(node, ast.ImportFrom) and "policy" in [
            a.asname or a.name for a in node.names
        ]:
            return True
    return False


def gate_code(text):
    return [code for code in blocks(text) if hook_call(code) or gives_a_policy(code)]


def put(gate, how, code):
    """The recipe below the policy that ``init`` wrote, whose place it takes. One that runs
    itself as the hook runs as it is printed; Codex's gate has an end of its own, and is given
    the policy that the recipe runs."""
    before, after = gate.read_text(encoding="utf-8").split(MAIN)
    hook = hook_call(code)
    if hook is None:
        text = f"{before}{code}\n\n{MAIN}{after}"
    elif how != CODEX:
        text = before + code
    else:
        lines = code.split("\n")
        judged = ast.get_source_segment(code, hook.value.args[0])
        lines[hook.lineno - 1 : hook.end_lineno] = [f"policy = {judged}"]
        text = before + "\n".join(lines) + f"\n\n{MAIN}{after}"
    gate.write_text(text, encoding="utf-8")


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    made = World(tmp_path_factory.mktemp("world"), base=False)
    made.put(made.env.site, "0.0.1")
    return made


NUMBER = itertools.count()


@pytest.fixture()
def project(world):
    made = world.project(f"p{next(NUMBER)}")
    (made / "workspace").mkdir()
    manifest = manifest_to_text(build_manifest({"github": TOOLS}))
    (made / "mcp-manifest.json").write_text(manifest, encoding="utf-8")
    world.init(made, world.env)
    return made


def passes(answer):
    assert (answer.kind, answer.words) == ("pass", ""), answer


def refuses_by_its_rule(how, answer):
    """Judged, by a finding: not a gate that could not start or broke."""
    words = answer.words
    assert answer.kind == ("refused" if how == CODEX else "deny"), answer
    assert re.search(r"\[(FAIL|RETRY)\]", words), words
    assert "Traceback" not in words and "policy error" not in words, words


# --- the recipes ----------------------------------------------------------------------------------


def test_every_recipe_is_asked_or_gives_no_gate():
    """A new recipe needs its two calls here."""
    assert sorted([*CALLS, *NO_GATE]) == sorted(RECIPES)
    assert [number for number in CALLS if not gate_code(RECIPES[number])] == []


@pytest.mark.parametrize("how", HOSTS)
def test_the_gate_without_a_recipe_passes_those_calls(world, project, how):
    """So where a recipe's gate refuses one, the recipe did."""
    calls = [(project, *call) for refused, passed in CALLS.values() for call in [*refused, passed]]
    env = world.variables(CLAUDE_PROJECT_DIR=project.as_posix())
    said = many_calls.ask(world.env.exe, gate_file(project, how), calls, env)
    assert [(call[1:], words) for call, words in zip(calls, said) if words] == []


@pytest.mark.parametrize("number", CALLS)
@pytest.mark.parametrize("how", HOSTS)
def test_a_recipe_in_a_gate_refuses_and_passes_as_it_says(world, project, how, number):
    refused, passed = CALLS[number]
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    count = project / "count.json"
    for code in gate_code(RECIPES[number]):
        if number == 7:  # the file it names is one of the machine's
            line = f"COUNT_FILE = {str(count)!r}"
            code, times = re.subn(r"(?m)^COUNT_FILE = .*$", lambda _: line, code)
            assert times == 1
        gate.write_text(text, encoding="utf-8")
        put(gate, how, code)
        tool, what = passed
        passes(world.ask(how, project, what, tool=tool))
        for tool, what in refused:
            if number == 7:  # a hundred calls were made
                count.write_text(json.dumps({"n": 100}), encoding="utf-8")
            refuses_by_its_rule(how, world.ask(how, project, what, tool=tool))


@pytest.mark.parametrize("how", HOSTS)
def test_so_do_the_two_gates_before_the_recipes(world, project, how):
    """The one that shows where a policy goes, and the one with the ready-made policy."""
    shown, ready = gate_code(HEAD)
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    put(gate, how, shown)
    passes(world.ask(how, project, PASSES))
    gate.write_text(text, encoding="utf-8")
    put(gate, how, ready)
    passes(world.ask(how, project, PASSES))
    refuses_by_its_rule(how, world.ask(how, project, REFUSED))


# --- what the page tells a person to do -----------------------------------------------------------


@pytest.mark.parametrize("number", CALLS)
def test_a_recipe_s_gate_imports_nothing_a_gate_does_not_have(number):
    """By the question that the repair asks of a gate."""
    said = [_gate_start._cannot_take(code) for code in gate_code(RECIPES[number])]
    assert said == [None] * len(said)


#: Told to copy the example, with a few words between.
COPY = re.compile(r"(?i)\b(?:copy|paste)\b(?:\W+\w+){0,4}?\W+(?:examples?|modules?)\b")


@pytest.mark.parametrize("number", sorted(RECIPES))
def test_no_recipe_tells_a_person_to_copy_an_example(number):
    prose = re.sub(r"(?ms)^```.*?^```$", "", RECIPES[number])
    sentences = re.split(r"(?<=[.;:])\s+", " ".join(prose.split()))
    assert [sentence for sentence in sentences if COPY.search(sentence)] == []


def test_no_recipe_changes_the_import_path():
    assert [number for number, text in RECIPES.items() if "sys.path" in text] == []
