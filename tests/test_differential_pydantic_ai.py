"""The numbers ``recusal-pydantic-ai``'s page states about its differential against 0.2.2
are the numbers ``tools/differential/pydantic_ai.py`` computes, and each family the page
states is as the page states it.

How many calls the script compares needs no framework, so the page is held to those
counts on every lane. The comparison itself needs Pydantic AI and the released gate,
which the script reads out of git at the tag ``recusal-pydantic-ai-v0.2.2``. Where both
are present this file runs the short form of it: the shared table, every stack of one
and two decorators, the stacks over functions that take the run context and over
functions with a positional-only parameter and every member of the nine families,
through both gates and through both routes (the gate as a capability, ``RecusalGate``,
and as a hook function, ``recusal_before_tool_execute``), and holds every finding to
zero. That is what the two Pydantic AI jobs of ``ci.yml`` run, and the two Pydantic AI
rows of the weekly ``compat.yml`` against the newest release (each checks out every tag
for it). In a lane without Pydantic AI that part is skipped and says why; in a clone
without the tag it is skipped too, except under GitHub Actions, where a missing tag
fails. The full run, with the stacks of three decorators and the adapter's own test
files, is the command the page gives (``python tools/differential/pydantic_ai.py
--summary``). With ``RECUSAL_DIFFERENTIAL_FULL=1`` in the environment this file runs the
table, every generated stack and the families too, and holds the results the page states
for the installed Pydantic AI to them.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "differential" / "pydantic_ai.py"
PAGE = ROOT / "adapters" / "pydantic-ai" / "README.md"
HERE = "tests/test_differential_pydantic_ai.py"
FAMILIES = (
    "restating",
    "held",
    "held object",
    "held count",
    "named partial",
    "naming forwarder",
    "class tool",
    "carried name",
    "context restating",
)
#: The heading the page states each family under.
LISTED = {
    "restating": "**A restating wrapper**",
    "held": "**A held wrapper**",
    "held object": "**A held object**",
    "held count": "**A held count**",
    "named partial": "**A named partial**",
    "naming forwarder": "**A naming forwarder**",
    "class tool": "**A class**",
    "carried name": "**A carried name**",
    "context restating": "**A context restating wrapper**",
}


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("recusal_differential_pydantic_ai", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _page():
    return " ".join(PAGE.read_text(encoding="utf-8").split())


def test_the_page_states_the_counts_the_script_computes(script):
    counts = script.counts()
    assert counts["ref"] == "recusal-pydantic-ai-v0.2.2"
    assert counts["routes"] == ["capability", "hooks"]
    assert counts["stacks"] == sum(
        len(calls) * sum(len(script.DECORATORS) ** depth for depth in depths)
        for depths, calls in (
            ((1, 2, 3) if base in script.DEEP else (1, 2), calls)
            for base, (_, calls) in script.BASES.items()
        )
    )
    assert counts["context"] == sum(1 for _ in script.context())
    assert tuple(counts["families"]) == FAMILIES
    assert counts["grids"] == sum(counts["families"].values())
    page = _page()
    assert "`python tools/differential/pydantic_ai.py --summary`" in page
    assert f"at the tag `{counts['ref']}`" in page
    assert f"the {counts['table']} rows of the kernel's shared table" in page
    assert f"{counts['stacks']:,} calls of generated stacks" in page
    assert f"({counts['decorators']} decorators over {counts['bases']} functions" in page
    assert (
        f"{counts['context']:,} calls of stacks of one and two decorators "
        f"({counts['context_decorators']} decorators) over {counts['context_bases']} functions "
        "that take the run context first" in page
    )
    assert counts["positional"] == sum(1 for _ in script.positional())
    assert (
        f"{counts['positional']:,} calls of stacks of one and two decorators over "
        f"{counts['positional_bases']} functions with a positional-only parameter" in page
    )
    families = counts["families"]
    assert (
        f"{counts['grids']:,} calls of the nine families ({families['restating']:,} "
        f"of the restating wrappers, {families['held']:,} of the held wrappers, "
        f"{families['held object']:,} of the held objects, {families['held count']:,} of "
        f"the held counts, {families['named partial']:,} of the named partials, "
        f"{families['naming forwarder']:,} of the naming forwarders, "
        f"{families['class tool']:,} of the classes, {families['carried name']:,} of "
        f"the carried names and {families['context restating']:,} of the context "
        "restating wrappers)" in page
    )


def test_the_generated_sets_are_generated_in_a_fixed_order(script):
    for generate in (script.stacks, script.context, script.positional, script.grids):
        first = [member[0] for member, _ in zip(generate(), range(3))]
        again = [member[0] for member, _ in zip(generate(), range(3))]
        assert first == again and len(set(first)) == 3
    assert sum(1 for _ in script.stacks()) == script.counts()["stacks"]
    names = [member[0] for member in script.grids()]
    assert len(names) == len(set(names)) == script.counts()["grids"]


def test_every_family_has_members_the_page_says_are_read_and_members_it_says_are_refused(script):
    """A family whose rule said the same of every member would hold nothing: each has
    members the page says are refused and members it says are read, and the rule is
    written over the member's choices before either gate is asked."""
    stated: dict = {}
    for name, _build, _args, _limit, _takes, said in script.grids():
        stated.setdefault(name.split(":", 1)[0], set()).add(said)
    assert stated == dict.fromkeys(FAMILIES, {"read", "refused"})


def test_every_cause_a_call_is_newly_refused_for_is_one_the_page_lists(script):
    """The script counts as a finding a call newly refused for a cause that is not in its
    ``CAUSES``, each of which names the family the page lists it under. The page has each
    family, under a heading of its own."""
    page = _page()
    assert set(LISTED) == set(FAMILIES)
    for heading in LISTED.values():
        assert heading in page, heading
    # the seven families newly refused, and the two generated to show nothing changed
    newly = {words.split(":", 1)[0] for words in script.CAUSES.values()}
    assert newly == set(FAMILIES) - {"named partial", "carried name"}
    assert len(script.CAUSES) == 9
    for words in script.CAUSES.values():
        assert LISTED[words.split(":", 1)[0]] in page, words
    # a cause is the first sentences of the kernel's reason, names left out, and is
    # matched whole: the kernel's rules for a method's object past a wrapper open with
    # the same words, and each is a cause of its own, under the family it belongs to
    for cause, words in script.CAUSES.items():
        assert script.reason_class(f"Recusal refused `t`: {cause}") == cause
        assert script.listed_cause(f"Recusal refused `t`: {cause}") == words
        assert script.listed_cause(f"Recusal refused `t`: {cause[:60]}") is None
    # names are left out, and a list of names counts as one
    assert script.reason_class("x: takes `a`, `b`, `c` and `d`") == "takes `*` and `*`"
    assert script.listed_cause("Recusal refused `t`: something no page lists") is None
    assert "newly_refused_by_a_cause_the_page_does_not_list" in script.FINDINGS
    assert "newly_refused_where_the_page_states_no_condition" in script.FINDINGS
    assert "family_not_as_stated" in script.FINDINGS
    assert "refused_then_read" in script.FINDINGS


def _bullet(page, family):
    """The page's words for one family: from its heading to the next family's."""
    start = page.index(LISTED[family])
    ends = [page.find(f" - {LISTED[other]}", start + 1) for other in LISTED]
    ends += [page.find(" Each family's members", start)]
    return page[start : min(end for end in ends if end > start)]


def test_every_newly_refused_shape_is_held_to_a_condition_the_page_states(script):
    """A cause names a family; it does not say which shapes of it the page states. Each
    call of the table and the generated stacks that is newly refused is held to a
    condition of its cause's family (``CONDITIONS``), and each condition is held here to
    the page's own words for that family: a newly refused shape the page does not state
    is a finding of the comparison (``newly_refused_where_the_page_states_no_condition``),
    and a condition whose words the page no longer has fails this test."""
    page = _page()
    newly = {words.split(":", 1)[0] for words in script.CAUSES.values()}
    # the class tool family is newly refused in its own grid alone: no row of the table
    # and no generated stack registers a class
    assert {condition.family for condition in script.CONDITIONS} == newly - {"class tool"}
    decorators = {decorator.__name__ for decorator in script.CONTEXT_DECORATORS}
    rows = {row[0] for row in script.table()}
    bases = set(script.BASES) | set(script.CONTEXT_BASES) | set(script.POSITIONAL_BASES)
    for condition in script.CONDITIONS:
        words = " ".join(condition.words.split())
        assert words in _bullet(page, condition.family), (condition.family, words)
        assert condition.rows or (condition.bases and condition.decorators), condition
        assert set(condition.rows) <= rows, condition.rows
        assert set(condition.bases) <= bases, condition.bases
        for entry in condition.decorators:
            assert set(entry.split("+")) <= decorators, entry
    assert "newly_refused_where_the_page_states_no_condition" in script.FINDINGS
    # how a call's name is read, and how a condition is met
    assert script.shape("method: handon(passthrough(f)) ['limit', 'table']") == (
        "method",
        ("handon", "passthrough"),
    )
    assert script.shape("ctx-names-a-helper") == ("ctx-names-a-helper", ())
    both = script.Condition("held object", "", ("function",), ("class_based+held_static_call",))
    assert both.met_by("function: class_based(held_static_call(f)) ['sql']")
    assert not both.met_by("function: held_static_call(f) ['sql']")
    assert not both.met_by("method: class_based(held_static_call(f)) ['table']")
    # in the order the entry gives, outermost first: the condition for a forwarder over a
    # class-based decorator is not met by the class-based decorator over the forwarder
    assert not both.met_by("function: held_static_call(class_based(f)) ['sql']")
    over = "method, keyword-only limit: first_named_forward(class_based(f)) ['table']"
    under = "method, keyword-only limit: class_based(first_named_forward(f)) ['table']"
    found = script.stated_condition(over, "restating")
    assert found is not None and found.decorators == ("first_named_forward+class_based",)
    assert script.stated_condition(under, "restating") is None
    # a held object with a class-based decorator in the same stack, over it or under it
    for stack in ("class_based(held_static_call(f))", "held_static_call(class_based(f))"):
        assert script.stated_condition(f"function: {stack} ['sql']", "held object") is not None
    # a call newly refused for a family's cause, over a shape no condition of the family
    # states, meets none
    assert script.stated_condition("function: held_static_call(f) ['sql']", "held object") is None
    assert script.stated_condition("ctx-names-a-helper", "held") is not None
    assert script.stated_condition("ctx-names-a-helper", "held object") is None


def test_the_page_states_the_class_based_decorator_rule_l_refuses_over_a_run_context():
    """Rule L refuses a shape no generated set holds: a class-based decorator named for a
    function that takes the run context, that answers every other attribute from it. The
    page states it with the context restating wrappers, and names the shapes of this
    package's own tests that hold it (``tests/test_pydantic_ai_gate.py`` asserts each
    refused)."""
    bullet = _bullet(_page(), "context restating")
    assert "own tests hold (`SlottedSet(purge)`, `Named(purge)`)" in bullet
    assert "that answers every other attribute from it (`__getattr__`)" in bullet
    assert "Without `__getattr__` such a decorator is read." in bullet
    gate = (ROOT / "tests" / "test_pydantic_ai_gate.py").read_text(encoding="utf-8")
    assert "set_slot = logged(SlottedSet(purge))" in gate
    assert "named_over_purge = logged(Named(purge))" in gate


def test_the_script_counts_without_the_framework():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--count"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert '"stacks": ' in result.stdout and result.stdout.count("\n") == 1


def test_the_pydantic_ai_jobs_run_the_comparison_with_every_tag():
    """Both Pydantic AI jobs of ``ci.yml`` run this file, and check out every tag for it
    (``fetch-depth: 0``), so the comparison runs on every pull request. The weekly
    ``compat.yml`` runs the same tests as the pinned lane for every runtime
    (``tests/test_compat_process.py`` holds the two to each other), so its two Pydantic
    AI rows run this file too, against the newest release, and the checkout its rows
    share fetches every tag."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    jobs = [block for block in text.split("\n  pydantic-ai-example-py3")[1:]]
    assert len(jobs) == 2
    for job in jobs:
        job = job.split("\n\n", 1)[0]
        assert HERE in job and "fetch-depth: 0" in job, job[:200]
        assert "persist-credentials: false" in job
        assert "requirements/adapter-pydantic-ai.txt" in job
        assert "tests/test_reading_conformance_pydantic_ai.py" in job
    compat = (ROOT / ".github" / "workflows" / "compat.yml").read_text(encoding="utf-8")
    latest = compat.split("\n  latest:\n", 1)[1].split("\n      - uses: actions/setup-python", 1)[0]
    rows = [line for line in latest.splitlines() if HERE in line and "tests:" in line]
    assert len(rows) == 2 and all("tests/test_pydantic_ai_gate.py" in row for row in rows)
    assert "fetch-depth: 0" in latest.split("\n    steps:\n", 1)[1]


def _both_gates_or_skip(script):
    pytest.importorskip("pydantic_ai", reason="pydantic-ai-slim is not installed")
    shown = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{script.REF}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    if shown.returncode != 0:
        missing = f"the tag {script.REF} is not in this clone (a checkout without tags)"
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail(missing + "; the job must check out every tag (fetch-depth: 0)")
        pytest.skip(missing)


def _no_finding(script, found):
    for kind in script.FINDINGS:
        assert found.get(kind, 0) == 0, (kind, found)


def _held(script, summary):
    """What holds of any run, short or full."""
    assert summary["versions"]["before"] == "0.2.2"
    assert summary["findings"] == 0, summary
    # the two routes are one decision path: every count is the same through both
    assert summary["capability"] == summary["hooks"]
    counts = script.counts()
    for route in script.ROUTES:
        for part in script.PARTS:
            found = summary[route][part]
            _no_finding(script, found)
            # the comparison is not empty on either side
            assert found["read_by_both"] > 0 and found["refused_by_both"] > 0, (route, part)
            assert found["read_then_refused"] > 0, (route, part, found)
            assert sum(found["newly_refused"].values()) == found["read_then_refused"]
        assert summary[route]["table"]["calls"] == counts["table"]
        assert summary[route]["context"]["calls"] == counts["context"]
        assert summary[route]["positional"]["calls"] == counts["positional"]
        assert summary[route]["grids"]["calls"] == counts["grids"]


@pytest.mark.skipif(sys.version_info < (3, 11), reason="Pydantic AI requires Python 3.11+")
def test_nothing_the_released_gate_refused_is_read_on_the_table_the_short_stacks_and_the_families(
    script,
):
    _both_gates_or_skip(script)
    summary = script.run(script.REF, 0, False, False, False)
    _held(script, summary)


def _newly(found):
    newly = found["newly_refused"]
    return (
        f"{newly.get('runs_as_judged', 0):,} ran as judged, {newly.get('raises', 0):,} raised "
        f"and {newly.get('runs_otherwise', 0):,} ran a value no policy judged"
    )


@pytest.mark.skipif(
    os.environ.get("RECUSAL_DIFFERENTIAL_FULL") != "1",
    reason="the full differential takes a long while; set RECUSAL_DIFFERENTIAL_FULL=1",
)
def test_the_page_states_the_results_of_the_full_run(script):
    _both_gates_or_skip(script)
    summary = script.run(script.REF, 0, False, False, True)
    _held(script, summary)
    page = _page()
    version = summary["versions"]["pydantic-ai-slim"]
    if f"Beside `pydantic-ai-slim` {version}, " not in page:
        pytest.skip(f"the page states no results beside pydantic-ai-slim {version}")
    found = summary["capability"]
    table, stacks, context, positional, families = (
        found["table"],
        found["stacks"],
        found["context"],
        found["positional"],
        found["grids"],
    )
    assert stacks["calls"] == script.counts()["stacks"]
    said = (
        f"Beside `pydantic-ai-slim` {version}, 0.2.3 newly refuses "
        f"{table['read_then_refused']} rows of the table ({_newly(table)} under 0.2.2), "
        f"{stacks['read_then_refused']:,} of the generated calls ({_newly(stacks)}), "
        f"{context['read_then_refused']:,} of the calls over a run context "
        f"({_newly(context)}), {positional['read_then_refused']:,} of the calls over a "
        f"positional-only parameter ({_newly(positional)}) and "
        f"{families['read_then_refused']:,} of the calls of the families ({_newly(families)})."
    )
    assert said in page, said
    both = (
        f"Read by both: {table['read_by_both']} rows, {stacks['read_by_both']:,} generated "
        f"calls, {context['read_by_both']:,} calls over a run context, "
        f"{positional['read_by_both']:,} calls over a positional-only parameter and "
        f"{families['read_by_both']:,} calls of the families."
    )
    assert both in page, both
    none = (
        f"Pydantic AI makes no tool of {table['not_a_tool']} rows, "
        f"{stacks['not_a_tool']:,} generated calls, {context['not_a_tool']:,} calls over a "
        f"run context, {positional['not_a_tool']:,} calls over a positional-only parameter "
        f"and {families['not_a_tool']:,} calls of the families"
    )
    assert none in page, none
