"""A recipe of the Cookbook adds its rule to the policy a gate has, and takes nothing from it.

Each is pasted as the page says, above the last part of the gate file that ``init`` wrote, and the
gate is asked for what its first policy refuses. The rule on the page is also held to the tested
example it stands for: the same findings for the same calls. No command here is run."""

import ast
import json
import random
import re
import shutil

import many_calls
import pytest
from released_gates import gate_file
from started_gates import CODEX, HOSTS, PASSES, REFUSED
from test_cookbook_blocks import _link_outside
from test_cookbook_recipes_in_a_gate import (  # noqa: F401 - two of these are fixtures
    CALLS,
    HEAD,
    MAIN,
    RECIPES,
    gate_code,
    hook_call,
    project,
    put,
    world,
)

from examples.action_budget import make_action_budget
from examples.amount_limit_policy import make_amount_limit
from examples.approved_tool_policy import policy as approved_tools
from examples.bulk_change_policy import make_bulk_limit
from examples.composed_policies import make_policy as make_composed
from examples.destructive_shell_policy import make_policy as make_shell
from examples.egress_allowlist import make_egress_allowlist
from examples.sql_scope_policy import policy as sql_scope
from examples.subject_guard import make_subject_guard
from examples.tenant_http_policy import make_tenant_http_policy
from examples.workspace_policy import make_workspace_policy
from recusal import compute_verdict
from recusal.claude_code import allowlist_policy
from recusal.deny_list import deny_list_policy
from recusal.settings import settings_policy

#: Every block of gate code of every recipe, by the recipe's number. Recipe 11 has two.
CODES = [(number, code) for number in CALLS for code in gate_code(RECIPES[number])]
each_code = pytest.mark.parametrize(
    "number, code", CODES, ids=[f"{number}-{code.count(chr(10))} lines" for number, code in CODES]
)
#: The recipes with a pinned manifest, whose record names that and not the settings.
PINNED = (13, 15, 16)


def adds_to_the_policy(code):
    """Each line that makes a policy hands the one there is to the recipe."""
    made = [
        node
        for node in ast.parse(code).body
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "policy"
    ]
    return bool(made) and all(
        isinstance(node.value, ast.Call)
        and "policy"
        in [
            getattr(given, "id", None)
            for given in [*node.value.args, *[k.value for k in node.value.keywords]]
        ]
        for node in made
    )


def recipe(number):
    (code,) = gate_code(RECIPES[number])
    return code


def pasted(code, folder):
    """The code as a gate gets it here: a count is kept in the test's own folder."""
    line = f"COUNT_FILE = {str(folder / 'count.json')!r}"
    return re.sub(r"(?m)^COUNT_FILE = .*$", lambda _: line, code)


def ask(world, project, how, calls):  # noqa: F811
    env = world.variables(CLAUDE_PROJECT_DIR=project.as_posix())
    calls = [(project, *call) for call in calls]
    return many_calls.ask(world.env.exe, gate_file(project, how), calls, env)


def first_policy_s(project, how):  # noqa: F811
    """Calls the policy that ``init`` wrote refuses: a delete of everything, and a write over the
    gate file, by the host's own tool for it and by a command."""
    gate = gate_file(project, how).as_posix()
    if how == CODEX:
        patch = f"*** Begin Patch\n*** Add File: {gate}\n+x\n*** End Patch"
        write = "apply_patch", {"command": patch}
    else:
        write = "Write", {"file_path": gate, "content": "x"}
    return [("Bash", REFUSED), write, ("Bash", {"command": f'echo x > "{gate}"'})]


def reasons(words):
    """What the findings of a refusal say, or "" where it was not a finding that refused."""
    said = re.search(r"\[(?:FAIL|RETRY)\]: ([^\n]+)", words)
    return said.group(1).strip() if said else ""


def test_every_recipe_adds_to_the_policy_and_leaves_the_hook_to_the_gate():
    """As the page says, once, before the first of them."""
    codes = [*CODES, ("the shape shown", gate_code(HEAD)[0])]
    assert [number for number, code in codes if not adds_to_the_policy(code)] == []
    assert [number for number, code in codes if hook_call(code)] == []


@each_code
@pytest.mark.parametrize("how", HOSTS)
def test_the_first_policy_s_refusals_stay(world, project, how, number, code):  # noqa: F811
    calls = first_policy_s(project, how)
    before = ask(world, project, how, calls)
    assert all(map(reasons, before)), before
    put(gate_file(project, how), how, pasted(code, project))
    after = ask(world, project, how, calls)
    for call, said, now in zip(calls, before, after):
        assert reasons(said) in reasons(now), (call, said, now)


@pytest.mark.parametrize("how", HOSTS)
def test_so_do_all_of_them_in_any_order_and_twice(world, project, how):  # noqa: F811
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    first = first_policy_s(project, how)
    # recipe 7 refuses by a count, which stays low here
    theirs = [call for number in CALLS if number != 7 for call in CALLS[number][0]]
    reads = "Read", {"file_path": "notes.txt"}
    before = ask(world, project, how, first)
    for codes in (CODES, CODES[::-1], CODES + CODES):
        order = [number for number, _ in codes]
        gate.write_text(text, encoding="utf-8")
        for _, code in codes:
            put(gate, how, pasted(code, project))
        *said, passed = ask(world, project, how, [*first, *theirs, reads])
        (project / "count.json").unlink()
        assert passed == "", (order, passed)
        for call, words in zip([*first, *theirs], said):
            assert reasons(words), (order, call, words)
            assert "policy error" not in words, (order, call, words)
        for was, now in zip(before, said):
            assert reasons(was) in reasons(now), (order, was, now)


@pytest.mark.parametrize("how", HOSTS)
def test_the_place_matters_as_the_page_says(world, project, how):  # noqa: F811
    """Above the first policy every call is refused, below the last part the recipe is not asked."""
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    (asked,), _ = CALLS[26]
    top = "try:\n    from recusal" if how == CODEX else "from recusal.claude_code import"
    assert text.count(top) == 1
    gate.write_text(text.replace(top, f"{recipe(26)}\n\n{top}"), encoding="utf-8")
    for tool, what in (("Bash", PASSES), asked):
        answer = world.ask(how, project, what, tool=tool)
        assert answer.kind == "refused", answer
    gate.write_text(f"{text}\n\n{recipe(26)}", encoding="utf-8")
    assert world.ask(how, project, asked[1], tool=asked[0]).kind == "pass"
    assert world.ask(how, project, REFUSED).kind != "pass"


@pytest.mark.parametrize("how", HOSTS)
def test_a_policy_in_place_of_the_first_loses_it_without_a_word(world, project, how):  # noqa: F811
    """What the page warns of. The day this fails, the warning is to be written anew."""
    gate = gate_file(project, how)
    before, after = gate.read_text(encoding="utf-8").split(MAIN)
    own = "def policy(tool_name, tool_input):\n    return []\n\n\n"
    gate.write_text(before + own + MAIN + after, encoding="utf-8")
    assert ask(world, project, how, first_policy_s(project, how)) == ["", "", ""]


def test_one_name_in_two_recipes_is_the_same_code():
    """So pasting the second changes nothing in the first."""
    seen = {}
    for number, code in CODES:
        for node in ast.parse(code).body:
            if isinstance(node, ast.FunctionDef):
                text = ast.get_source_segment(code, node)
                assert seen.setdefault(node.name, text) == text, (number, node.name)


# --- the rule on the page and the tested example --------------------------------------------------


def made(number, policy, code=None):
    names = {"policy": policy}
    exec(compile(code or recipe(number), f"recipe {number}", "exec"), names)
    return names["policy"]


def nothing(tool_name, tool_input):
    return []


#: By recipe: the policy it is added to, and the example with the values that the page shows.
EXAMPLES = {
    1: (deny_list_policy, lambda: make_shell(("deploy production",))),
    2: (lambda: nothing, lambda: sql_scope),
    3: (lambda: nothing, lambda: make_workspace_policy("./workspace")),
    4: (lambda: nothing, lambda: make_subject_guard("C1001")),
    5: (lambda: nothing, lambda: make_egress_allowlist({"acme.com", "internal.example"})),
    9: (lambda: nothing, lambda: approved_tools),
    10: (deny_list_policy, lambda: make_composed("./workspace", {"example.com"})),
    23: (
        lambda: nothing,
        lambda: make_tenant_http_policy(
            "C1001",
            {"C1001": {"a.example.com"}, "C2002": {"b.example.com"}},
            ("WebFetch", "http_get"),
        ),
    ),
    26: (lambda: nothing, lambda: make_amount_limit("refund", "amount_cents", 10_000)),
    27: (
        lambda: nothing,
        lambda: make_bulk_limit({"delete_records": "ids", "update_records": "ids"}, 25),
    ),
}
ODD = [None, "", " ", 7, 0, -1, True, 1.5, [], {}, ["x"], "\x00", "x"]
SQL = [
    "DELETE",
    "UPDATE",
    "WITH",
    "DROP",
    "WHERE",
    "FROM",
    "t",
    "deleted_items",
    "(",
    ")",
    "(",
    ")",
]
SQL += [
    ";",
    " ",
    "\n",
    "--",
    "/*",
    "*/",
    "'",
    '"',
    "`",
    "[",
    "]",
    "''",
    "]]",
    "\\",
    "#",
    "$$",
    "$a$",
]
SQL += ["$", "1", "=", "é"]
URL = ["https://", "http://", "ftp://", "HTTPS://", "a.example.com", "b.example.com", "example.com"]
URL += [
    "evil.example",
    "A.",
    ".",
    "@",
    "\\",
    "/",
    "/x",
    ":",
    ":443",
    "[",
    "::1",
    "]",
    "?",
    "#",
    " ",
]
URL += ["\t", "\x7f", "10.0.0.1", "0x7f", "-a.", "é.com", "a" * 64]
MAIL = [
    "a",
    "ops",
    "@",
    "example.com",
    "EXAMPLE.com.",
    "evil.com",
    "acme.com",
    ".",
    ",",
    ";",
    "<",
    ">",
    " ",
    "\n",
]
PATH = ["workspace", "workspace", "/", "/", "..", ".", "src", "a.py", ".env", "KEY.pem", "Secrets"]
PATH += ["id_rsa", "\\", ":", " ", "C:"]
SHELL = ["deploy", "DEPLOY", "production", " ", "\t", "  ", "echo", "-x", '"', ";", "é"]


def inputs(rnd):
    """Calls made of pieces that matter to the rules, and values no rule expects."""

    def text(pieces, most=8):
        return "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, most)))

    for value in ODD:
        for tool, field in (
            ("run_sql", "sql"),
            ("Write", "file_path"),
            ("update_record", "id"),
            ("send_email", "to"),
            ("http_post", "url"),
            ("WebFetch", "url"),
            ("refund", "amount_cents"),
            ("delete_records", "ids"),
        ):
            yield tool, {field: value}
    for tool in ("", " ", "read", "Read", "Bash", "webhook", "refund", "query", "MultiEdit"):
        yield tool, {}
    for _ in range(1500):
        yield rnd.choice(["run_sql", "query"]), {"sql": text(SQL, 14)}
    for _ in range(600):
        yield rnd.choice(["http_post", "webhook", "WebFetch", "http_get"]), {"url": text(URL, 5)}
        fields = ["to", "cc", "bcc", "reply_to"][: rnd.randint(1, 4)]
        yield "send_email", {field: text(MAIL, 4) for field in fields}
        yield rnd.choice(["Write", "Edit", "MultiEdit"]), {"file_path": text(PATH)}
    for _ in range(150):
        yield "Bash", {"command": text(SHELL)}
        yield "refund", {"amount_cents": rnd.randint(9_990, 10_010)}
        yield rnd.choice(["delete_records", "update_records"]), {"ids": ["R"] * rnd.randint(0, 40)}
        yield "update_record", {"id": rnd.choice(["C1001", "C2002", "C1001 ", "c1001"])}


def test_every_recipe_is_held_to_its_example_or_to_rows_of_its_own():
    """12 is asked in test_cookbook_blocks.py; 13, 15 and 16 are the package's own policy, and
    15's rule is one of 12's."""
    assert sorted([*EXAMPLES, 7, 11, 12, *PINNED]) == sorted(CALLS)


@pytest.mark.parametrize("number", EXAMPLES)
def test_the_rule_on_the_page_finds_what_the_example_finds(number, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "workspace").mkdir()
    first, example = EXAMPLES[number]
    page, tested = made(number, first()), example()
    found, clean = 0, 0
    for tool, what in inputs(random.Random(number)):
        said, wanted = page(tool, dict(what)), tested(tool, dict(what))
        assert said == wanted, (tool, what)
        found, clean = found + bool(said), clean + (not said)
    assert found > 5 and clean > 5, (found, clean)


def test_the_count_on_the_page_stops_where_the_example_does(tmp_path):
    counts = iter(range(1, 200))
    page = made(7, nothing, pasted(recipe(7), tmp_path))
    example = make_action_budget(lambda: next(counts), soft=25, hard=100)
    for n in range(1, 103):
        said, wanted = page("Read", {}), example("Read", {})
        verdicts = [compute_verdict(found) for found in (said, wanted)]
        assert [v.passed for v in verdicts] == [n <= 100] * 2, n
        assert [v.retryable for v in verdicts] == [n > 100] * 2, n
        assert bool(said) == (n > 25), n


@pytest.mark.parametrize("code", gate_code(RECIPES[11]), ids=["the library's", "by hand"])
def test_both_allowlists_on_the_page_decide_as_the_package_s_own(code, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "workspace").mkdir()
    page, tested = made(11, nothing, code), allowlist_policy(writable_root="./workspace")
    found, clean = 0, 0
    for tool, what in inputs(random.Random(11)):
        if tool == "MultiEdit":
            continue  # the one by hand does not list it, as its block shows
        said, wanted = page(tool, dict(what)), tested(tool, dict(what))
        # the package's words say more; a path or a command that is not text refuses in both
        assert [f.check for f in said] == [f.check for f in wanted], (tool, what)
        found, clean = found + bool(said), clean + (not said)
    assert found > 5 and clean > 5, (found, clean)


@pytest.mark.parametrize("number", [3, 10])
def test_a_link_that_leaves_the_workspace_is_refused(number, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "workspace").mkdir()
    (tmp_path / "outside").mkdir()
    _link_outside(tmp_path / "workspace", tmp_path / "outside")
    first, example = EXAMPLES[number]
    call = "Write", {"file_path": "workspace/escape/notes.md"}
    said = made(number, first())(*call)
    assert [finding.check for finding in said] == ["path_confinement"]
    assert said == example()(*call)


@each_code
def test_an_audit_record_still_names_the_settings(number, code, tmp_path, monkeypatch):
    """The first policy says which settings it applied; so does the policy with a recipe, but for
    a manifest's, which names the manifest in their place, as recipe 16 says."""
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / ".recusal.json"
    settings.write_text(
        '{"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}', encoding="utf-8"
    )
    first = settings_policy(str(tmp_path), home=str(tmp_path / "home"))
    first("Read", {})
    wanted = first.get_control_identity()
    assert wanted["settings_sources"], wanted
    added = made(number, first, pasted(code, tmp_path))
    added.reset_control_identity()
    added("Read", {})
    if number in PINNED:
        assert list(added.get_control_identity()) == ["manifest_sha256"]
        return
    assert added.get_control_identity() == wanted
    assert added.recusal_identity_keys == first.recusal_identity_keys


# --- recipe 16: the log ---------------------------------------------------------------------------


def last_record(log):
    return json.loads(log.read_text(encoding="utf-8").splitlines()[-1])


CREATE = "mcp__github__create_issue", {"title": "x"}


@pytest.mark.parametrize("how", [how for how in HOSTS if how != CODEX])
def test_the_last_part_of_recipe_16_records_what_the_gate_decides(world, project, how):  # noqa: F811
    gate = gate_file(project, how)
    put(gate, how, recipe(16))
    text = gate.read_text(encoding="utf-8")
    (last,) = re.findall(r"(?ms)^```python\n(if __name__ .*?)^```$", RECIPES[16])
    gate.write_text(text.split(MAIN)[0] + last, encoding="utf-8")
    log = project / "audit.jsonl"
    for (tool, what), decision in ((CREATE, "defer"), (("Bash", REFUSED), "deny")):
        kind = world.ask(how, project, what, tool=tool).kind
        assert kind == ("pass" if decision == "defer" else "deny")
        action = last_record(log)["action"]
        assert (action["decision"], action["tool"]) == (decision, tool), action
        control = action["control"]
        assert control["policy_id"] == "bank-mcp-write-policy", control
        assert bool(control.get("manifest_sha256")) == (tool != "Bash"), control
        assert "settings_sha256" not in control, control


def test_a_recipe_in_codex_s_audited_gate_is_on_its_record(world, project):  # noqa: F811
    audited = world.project(f"{project.name} audited")
    shutil.copy(str(project / "mcp-manifest.json"), str(audited))
    log = audited / "kept" / "audit.jsonl"
    log.parent.mkdir()
    world.init(audited, world.env, audit=str(log))
    put(gate_file(audited, CODEX), CODEX, recipe(16))
    assert world.ask(CODEX, audited, CREATE[1], tool=CREATE[0]).kind == "pass"
    assert last_record(log)["action"]["control"]["manifest_sha256"]
    patch = f"*** Begin Patch\n*** Add File: {log.as_posix()}\n+x\n*** End Patch"
    assert world.ask(CODEX, audited, {"command": patch}, tool="apply_patch").kind == "refused"
