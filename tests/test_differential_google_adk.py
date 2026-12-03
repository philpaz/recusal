"""The numbers ``recusal-google-adk``'s page states about its differential against 0.2.2
are the numbers ``tools/differential/google_adk.py`` computes.

How many tools the script compares needs no SDK, so the page is held to those counts on
every lane. The comparison itself needs the ADK and the released gate, which the script
reads out of git at the tag ``recusal-google-adk-v0.2.2``. Where both are present this
file runs the short form of it: the shared table, every stack of one and two
decorators and the whole family of decorators that name the ADK's context, through
both gates, with the ADK's own argument validation off and on, and holds every finding
to zero. That is what the two Google ADK jobs of ``ci.yml`` run,
and the two Google ADK rows of the weekly ``compat.yml`` against the newest ADK (each
checks out every tag for it; about half a minute where it was written, on Windows, and
not timed on a hosted runner). In a lane without the ADK that
part is skipped and says why; in a clone without the tag it is skipped too, except
under GitHub Actions, where a missing tag fails. The full run, with the stacks of three
decorators and the adapter's own test files, takes several minutes and is the command
the page gives (``python tools/differential/google_adk.py --summary``). With
``RECUSAL_DIFFERENTIAL_FULL=1`` in the environment this file runs the table and every
generated stack too, and holds the results the page states to them.
"""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "differential" / "google_adk.py"
PAGE = ROOT / "adapters" / "google-adk" / "README.md"
HERE = "tests/test_differential_google_adk.py"


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("recusal_differential_google_adk", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _page():
    return " ".join(PAGE.read_text(encoding="utf-8").split())


def test_the_page_states_the_counts_the_script_computes(script):
    counts = script.counts()
    assert counts["ref"] == "recusal-google-adk-v0.2.2"
    assert counts["stacks"] == sum(
        len(calls) * sum(len(script.DECORATORS) ** depth for depth in depths)
        for depths, calls in (
            ((1, 2, 3) if base in script.DEEP else (1, 2), calls)
            for base, (_, calls) in script.BASES.items()
        )
    )
    page = _page()
    assert "`python tools/differential/google_adk.py --summary`" in page
    assert f"at the tag `{counts['ref']}`" in page
    assert f"the {counts['table']} rows of the kernel's shared table" in page
    assert f"{counts['stacks']:,} calls of generated stacks" in page
    assert f"({counts['decorators']} decorators over {counts['bases']} functions" in page
    assert (
        f"{counts['context']} calls of the family of decorators that name the ADK's context "
        f"({counts['context_decorators']} decorators, each alone, under a pass-through and "
        f"over one, over {counts['context_bases']} functions)" in page
    )


def test_the_stacks_are_generated_in_a_fixed_order(script):
    first = [name for name, _, _, _, _ in script.stacks()][:3]
    again = [name for name, _, _, _, _ in script.stacks()][:3]
    assert first == again and len(set(first)) == 3
    assert sum(1 for _ in script.stacks()) == script.counts()["stacks"]


def test_the_script_counts_without_the_sdk():
    result = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--count"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert '"stacks": ' in result.stdout and result.stdout.count("\n") == 1


def test_the_google_adk_jobs_run_the_comparison_with_every_tag():
    """Both Google ADK jobs of ``ci.yml`` run this file, and check out every tag for it
    (``fetch-depth: 0``), so the comparison runs on every pull request. The weekly
    ``compat.yml`` runs the same tests as the pinned lane for every runtime
    (``tests/test_compat_process.py`` holds the two to each other), so its two Google
    ADK rows run this file too, against the newest ADK, and the checkout its rows share
    fetches every tag."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    jobs = [block for block in text.split("\n  google-adk-example-py3")[1:]]
    assert len(jobs) == 2
    for job in jobs:
        job = job.split("\n\n", 1)[0]
        assert HERE in job and "fetch-depth: 0" in job, job[:200]
        assert "persist-credentials: false" in job
    compat = (ROOT / ".github" / "workflows" / "compat.yml").read_text(encoding="utf-8")
    latest = compat.split("\n  latest:\n", 1)[1].split("\n      - uses: actions/setup-python", 1)[0]
    rows = [line for line in latest.splitlines() if HERE in line and "tests:" in line]
    assert len(rows) == 2 and all("tests/test_google_adk_gate.py" in row for row in rows)
    assert "fetch-depth: 0" in latest.split("\n    steps:\n", 1)[1]


def _both_gates_or_skip(script):
    pytest.importorskip("google.adk", reason="google-adk is not installed")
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


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+")
def test_nothing_the_released_gate_refused_is_read_on_the_table_and_the_short_stacks(script):
    _both_gates_or_skip(script)
    summary = script.run(script.REF, 0, False, False, False)
    assert summary["versions"]["before"] == "0.2.2"
    assert summary["findings"] == 0, summary
    assert sorted(script.VALIDATION) == ["validation_off", "validation_on"]
    for mode in script.VALIDATION:
        for part in ("table", "stacks"):
            found = summary[mode][part]
            _no_finding(script, found)
            # the comparison is not empty on either side
            assert found["read_by_both"] > 0 and found["refused_by_both"] > 0, (mode, part)
            assert found["read_then_refused"] > 0, (mode, part, found)
        # the family of decorators that name the ADK's context, in full: as the page
        # says of it (one form read, every other refused), and 0.2.2 read every form
        family = summary[mode]["context"]
        _no_finding(script, family)
        assert family["tools"] == script.counts()["context"]
        assert family["read_by_both"] + family["read_then_refused"] == family["tools"]
        assert family["read_by_both"] == 12 and family.get("refused_by_both", 0) == 0
        assert summary[mode]["table"]["tools"] == script.counts()["table"]
    # with the ADK's validation on, a None written into a call is something to refuse
    off, on = (summary[mode]["stacks"] for mode in script.VALIDATION)
    assert on["read_then_refused"] > off["read_then_refused"]


@pytest.mark.skipif(
    os.environ.get("RECUSAL_DIFFERENTIAL_FULL") != "1",
    reason="the full differential takes minutes; set RECUSAL_DIFFERENTIAL_FULL=1",
)
def test_the_page_states_the_results_of_the_full_run(script):
    _both_gates_or_skip(script)
    summary = script.run(script.REF, 0, False, False, True)
    assert summary["findings"] == 0
    page = _page()
    for mode, words in (
        ("validation_off", "With the validation off, 0.2.3 newly refuses"),
        ("validation_on", "With it on, 0.2.3 newly refuses"),
    ):
        table, stacks = summary[mode]["table"], summary[mode]["stacks"]
        family = summary[mode]["context"]
        for found in (table, stacks, family):
            _no_finding(script, found)
        assert (
            f"Of the {family['tools']} calls of the context family, {family['read_then_refused']} "
            f"are newly refused under either setting" in page
        )
        newly = stacks["newly_refused"]
        assert sum(newly.values()) == stacks["read_then_refused"]
        said = (
            f"{words} {table['read_then_refused']} rows of the table and "
            f"{stacks['read_then_refused']:,} of the generated calls: "
            f"{newly['runs_as_judged']:,} ran as judged, {newly['raises']:,} raised and "
            f"{newly['runs_otherwise']:,} ran a value no policy judged under 0.2.2."
        )
        assert said in page, said
