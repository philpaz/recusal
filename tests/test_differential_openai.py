"""The numbers ``recusal-openai``'s page states about its differential against 0.2.3 are
the numbers ``tools/differential/openai.py`` computes, and each family the page states
is as the page states it.

How many calls the script compares needs no SDK, so the page is held to those counts on
every lane. The comparison itself needs the OpenAI SDK and the released gate, which the
script reads out of git at the tag ``recusal-openai-v0.2.3``. Where both are present
this file runs the short form of it: the shared table, every stack of one and two
decorators and every member of the five families, through both gates and through both
entry points (``gate_function_calls``, ``gate_tool_calls``), and holds every finding to
zero. That is what the two OpenAI API jobs of ``ci.yml`` run, and the two OpenAI API
rows of the weekly ``compat.yml`` against the newest SDK (each checks out every tag for
it; about a minute where it was written, on Windows, and not timed on a hosted
runner). In a lane without the SDK that part is skipped and says why; in a clone
without the tag it is skipped too, except under GitHub Actions, where a missing tag
fails. The full run, with the stacks of three decorators and the adapter's own test
files, takes several minutes and is the command the page gives (``python
tools/differential/openai.py --summary``). With ``RECUSAL_DIFFERENTIAL_FULL=1`` in the
environment this file runs the table, every generated stack and the families too, and
holds the results the page states to them.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "differential" / "openai.py"
PAGE = ROOT / "adapters" / "openai" / "README.md"
HERE = "tests/test_differential_openai.py"
FAMILIES = ("restating", "held", "held object", "held count", "named partial")


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("recusal_differential_openai", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _page():
    return " ".join(PAGE.read_text(encoding="utf-8").split())


def test_the_page_states_the_counts_the_script_computes(script):
    counts = script.counts()
    assert counts["ref"] == "recusal-openai-v0.2.3"
    assert counts["routes"] == ["responses", "chat"]
    assert counts["stacks"] == sum(
        len(calls) * sum(len(script.DECORATORS) ** depth for depth in depths)
        for depths, calls in (
            ((1, 2, 3) if base in script.DEEP else (1, 2), calls)
            for base, (_, calls) in script.BASES.items()
        )
    )
    assert tuple(counts["families"]) == FAMILIES
    assert counts["grids"] == sum(counts["families"].values())
    page = _page()
    assert "`python tools/differential/openai.py --summary`" in page
    assert f"at the tag `{counts['ref']}`" in page
    assert f"the {counts['table']} rows of the kernel's shared table" in page
    assert f"{counts['stacks']:,} calls of generated stacks" in page
    assert f"({counts['decorators']} decorators over {counts['bases']} functions" in page
    families = counts["families"]
    assert (
        f"{counts['grids']:,} calls of the five families above ({families['restating']:,} "
        f"of the restating wrappers, {families['held']:,} of the held wrappers, "
        f"{families['held object']:,} of the held objects, {families['held count']:,} of "
        f"the held counts and {families['named partial']:,} of the named partials)" in page
    )


def test_the_generated_sets_are_generated_in_a_fixed_order(script):
    for generate in (script.stacks, script.grids):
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
    for name, _build, _args, _limit, said in script.grids():
        stated.setdefault(name.split(":", 1)[0], set()).add(said)
    assert stated == dict.fromkeys(FAMILIES, {"read", "refused"})


def test_every_cause_a_call_is_newly_refused_for_is_one_the_page_lists(script):
    """The script counts as a finding a call newly refused for a cause that is not in
    its ``CAUSES`` or ``EXACT_CAUSES``, each of which names the family the page lists
    it under. The page has each."""
    page = _page()
    listed = {
        "restating": "**A restating wrapper**",
        "held": "**A held wrapper**",
        "held object": "**A held object**",
        "named partial": "**A named partial**",
        "held count": "**A held count**",
    }
    causes = [*script.CAUSES.values(), *script.EXACT_CAUSES.values()]
    for words in causes:
        assert listed[words.split(":", 1)[0]] in page, words
    assert {words.split(":", 1)[0] for words in causes} == set(listed)
    # the cause of a held count is the whole opening of its reason, and other causes
    # start with the same words: it is matched exactly, and they are not taken for it
    (exact,) = script.EXACT_CAUSES
    assert (
        script.listed_cause(f"Recusal refused `t`: {exact}, or its code names, more")
        == (script.EXACT_CAUSES[exact])
    )
    assert script.listed_cause(f"Recusal refused `t`: {exact} something else") is None
    assert all(start != exact for start in script.CAUSES)
    assert script.listed_cause("Recusal refused `t`: something no page lists") is None
    assert "newly_refused_by_a_cause_the_page_does_not_list" in script.FINDINGS
    assert "family_not_as_stated" in script.FINDINGS


def test_this_script_is_not_mistaken_for_the_sdk_it_is_named_after(script):
    """The script is named for the adapter, which is the SDK's name too. Run as a script
    its own directory would lead ``sys.path``, and ``import openai`` would find the
    script: it takes its directory off the path first."""
    assert str(SCRIPT.parent) not in sys.path
    result = subprocess.run(
        [sys.executable, "-c", "import runpy, sys; runpy.run_path(sys.argv[1])", str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(SCRIPT.parent),
    )
    assert result.returncode == 0, result.stderr


def test_the_script_counts_without_the_sdk():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--count"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert '"stacks": ' in result.stdout and result.stdout.count("\n") == 1


def test_the_openai_api_jobs_run_the_comparison_with_every_tag():
    """Both OpenAI API jobs of ``ci.yml`` run this file, and check out every tag for it
    (``fetch-depth: 0``), so the comparison runs on every pull request. The weekly
    ``compat.yml`` runs the same tests as the pinned lane for every runtime
    (``tests/test_compat_process.py`` holds the two to each other), so its two OpenAI
    API rows run this file too, against the newest SDK, and the checkout its rows share
    fetches every tag. The jobs install the OpenAI SDK and no other framework."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    jobs = [block for block in text.split("\n  openai-example-py3")[1:]]
    assert len(jobs) == 2
    for job in jobs:
        job = job.split("\n\n", 1)[0]
        assert HERE in job and "fetch-depth: 0" in job, job[:200]
        assert "persist-credentials: false" in job
        assert "requirements/adapter-openai.txt" in job and "agents" not in job
    compat = (ROOT / ".github" / "workflows" / "compat.yml").read_text(encoding="utf-8")
    latest = compat.split("\n  latest:\n", 1)[1].split("\n      - uses: actions/setup-python", 1)[0]
    rows = [line for line in latest.splitlines() if HERE in line and "tests:" in line]
    assert len(rows) == 2 and all("tests/test_openai_responses_gate.py" in row for row in rows)
    assert "fetch-depth: 0" in latest.split("\n    steps:\n", 1)[1]


def _both_gates_or_skip(script):
    pytest.importorskip("openai", reason="the OpenAI SDK is not installed")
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
    assert summary["versions"]["before"] == "0.2.3"
    assert summary["findings"] == 0, summary
    # the two entry points are one decision path: every count is the same through both
    assert summary["responses"] == summary["chat"]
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
        assert summary[route]["grids"]["calls"] == counts["grids"]


@pytest.mark.skipif(sys.version_info < (3, 10), reason="the OpenAI SDK requires Python 3.10+")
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
    reason="the full differential takes minutes; set RECUSAL_DIFFERENTIAL_FULL=1",
)
def test_the_page_states_the_results_of_the_full_run(script):
    _both_gates_or_skip(script)
    summary = script.run(script.REF, 0, False, False, True)
    _held(script, summary)
    page = _page()
    found = summary["responses"]
    table, stacks, families = found["table"], found["stacks"], found["grids"]
    assert stacks["calls"] == script.counts()["stacks"]
    said = (
        f"0.2.4 newly refuses {table['read_then_refused']} rows of the table "
        f"({_newly(table)} under 0.2.3), {stacks['read_then_refused']:,} of the generated "
        f"calls ({_newly(stacks)}) and {families['read_then_refused']:,} of the calls of "
        f"the families ({_newly(families)})."
    )
    assert said in page, said
    both = (
        f"Read by both: {table['read_by_both']} rows, {stacks['read_by_both']:,} generated "
        f"calls and {families['read_by_both']:,} calls of the families."
    )
    assert both in page, both
