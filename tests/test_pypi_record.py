"""tools/pypi_record.py keeps a per-day PyPI download record past pypistats' 180-day window.

The pure functions are tested directly. The capture is tested through a fake pypistats and
a fake GitHub contents API: no network, no token.
"""

import base64
import importlib.util
import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def pr():
    spec = importlib.util.spec_from_file_location("pypi_record", ROOT / "tools" / "pypi_record.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _overall(rows):
    """rows: (date, without_mirrors, with_mirrors)"""
    data = []
    for date, without, with_ in rows:
        data.append({"category": "without_mirrors", "date": date, "downloads": without})
        data.append({"category": "with_mirrors", "date": date, "downloads": with_})
    return {"data": data, "package": "x", "type": "overall_downloads"}


def _system(rows):
    """rows: (date, category, downloads)"""
    return {
        "data": [{"category": c, "date": d, "downloads": n} for d, c, n in rows],
        "package": "x",
        "type": "system_downloads",
    }


# --- the packages ------------------------------------------------------------------------------


def test_the_packages_are_read_from_this_repository(pr):
    names = pr.packages()
    assert names[0] == "recusal"
    adapters = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(names) == 1 + len(adapters)
    assert all(n.startswith("recusal-") for n in names[1:])
    assert "recusal-openai-agents" in names and "recusal-llamaindex" in names


def test_project_name_reads_the_project_section_only(pr):
    text = '[tool.x]\nname = "not-this"\n\n[project]\nversion = "1"\nname = "this-one"\n'
    assert pr.project_name(text) == "this-one"
    assert pr.project_name('[tool.x]\nname = "x"\n') is None


# --- pure ----------------------------------------------------------------------------------


def test_a_window_row_carries_mirrors_and_the_os_split(pr):
    rows = pr.window_rows(
        "recusal",
        _overall([("2026-12-01", 100, 130), ("2026-12-02", 7, 7)]),
        _system(
            [
                ("2026-12-01", "Linux", 20),
                ("2026-12-01", "Windows", 5),
                ("2026-12-01", "Darwin", 3),
                ("2026-12-01", "null", 70),
                ("2026-12-01", "FreeBSD", 2),
                ("2026-12-02", "null", 7),
            ]
        ),
    )
    assert rows == {
        ("2026-12-01", "recusal"): (100, 130, 20, 5, 3, 2, 70),
        ("2026-12-02", "recusal"): (7, 7, 0, 0, 0, 0, 7),
    }


def test_csv_round_trips_and_sorts_by_date_then_package(pr):
    table = {
        ("2026-12-02", "recusal"): (1, 2, 0, 0, 0, 0, 1),
        ("2026-12-01", "recusal-crewai"): (3, 3, 1, 1, 1, 0, 0),
        ("2026-12-01", "recusal"): (9, 9, 9, 0, 0, 0, 0),
    }
    text = pr.render(table)
    assert text.splitlines() == [
        pr.HEADER,
        "2026-12-01,recusal,9,9,9,0,0,0,0",
        "2026-12-01,recusal-crewai,3,3,1,1,1,0,0",
        "2026-12-02,recusal,1,2,0,0,0,0,1",
    ]
    assert pr.parse_csv(text) == table
    assert pr.parse_csv("") == {} and pr.parse_csv(pr.HEADER + "\n") == {}


def test_a_short_row_is_refused_rather_than_misread(pr):
    with pytest.raises(ValueError, match="expected 7 values"):
        pr.parse_csv(pr.HEADER + "\n2026-12-01,recusal,1,2\n")


def test_the_window_wins_for_its_rows_and_older_rows_are_kept(pr):
    existing = {
        ("2026-06-01", "recusal"): (5, 5, 5, 0, 0, 0, 0),  # left the 180-day window
        ("2026-12-01", "recusal"): (1, 1, 0, 0, 0, 0, 1),  # captured while partial
    }
    window = {("2026-12-01", "recusal"): (40, 41, 10, 0, 0, 0, 30)}
    merged = pr.merge(existing, window)
    assert merged == {
        ("2026-06-01", "recusal"): (5, 5, 5, 0, 0, 0, 0),
        ("2026-12-01", "recusal"): (40, 41, 10, 0, 0, 0, 30),
    }
    assert existing[("2026-12-01", "recusal")] == (1, 1, 0, 0, 0, 0, 1)  # merge copies


def test_the_summary_totals_each_package_and_all(pr):
    text = pr.summary(
        {
            ("2026-12-01", "recusal"): (100, 130, 20, 5, 3, 2, 70),
            ("2026-12-02", "recusal"): (7, 7, 0, 0, 0, 0, 7),
            ("2026-12-02", "recusal-crewai"): (1000, 1000, 0, 0, 0, 0, 900),
        }
    )
    assert "| recusal | 2026-12-01 | 2026-12-02 | 107 | 137 | 77 |" in text
    assert "| recusal-crewai | 2026-12-02 | 2026-12-02 | 1,000 | 1,000 | 900 |" in text
    assert "| **all** | 2026-12-01 | 2026-12-02 | 1,107 | 1,137 | 977 |" in text
    assert "Nothing is estimated" in text and "upper bound" in text
    assert "No days on record." in pr.summary({})


# --- capture through fakes -------------------------------------------------------------------


class FakeStats:
    def __init__(self, replies):
        self.replies = replies  # package -> (overall, system) | int status
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        package, endpoint = url.rsplit("/", 2)[-2:]
        reply = self.replies[package]
        if isinstance(reply, int):
            return reply, {}
        return 200, reply[0] if endpoint == "overall" else reply[1]


class FakeGitHub:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.puts = []

    def __call__(self, method, path, body=None):
        name = path.split("/contents/", 1)[1].split("?", 1)[0]
        if method == "GET":
            if name not in self.files:
                return 404, {"message": "Not Found"}
            return 200, {
                "content": base64.b64encode(self.files[name].encode()).decode(),
                "sha": f"sha-{name}",
            }
        if method == "PUT":
            assert body["branch"] == "traffic"
            if name in self.files:
                assert body["sha"] == f"sha-{name}", "an update must carry the blob sha"
            else:
                assert "sha" not in body, "a creation carries no sha"
            self.files[name] = base64.b64decode(body["content"]).decode()
            self.puts.append((name, body["message"]))
            return 200, {}
        raise AssertionError(f"unexpected call {method} {path}")


def _stats():
    return FakeStats(
        {
            "recusal": (
                _overall([("2026-12-11", 70, 80), ("2026-12-12", 72, 90)]),
                _system([("2026-12-11", "null", 50), ("2026-12-12", "Linux", 72)]),
            ),
            "recusal-crewai": (
                _overall([("2026-12-12", 7, 7)]),
                _system([("2026-12-12", "null", 7)]),
            ),
            "recusal-codex": 404,
        }
    )


NAMES = ["recusal", "recusal-crewai", "recusal-codex"]


def test_first_capture_writes_the_csv_and_summary_and_names_a_skipped_package(pr):
    gh, out = FakeGitHub(), io.StringIO()
    written = pr.capture(gh, _stats(), "o/r", "traffic", False, names=NAMES, out=out, pause=0)
    assert written == 2
    assert gh.files["pypi.csv"].splitlines() == [
        pr.HEADER,
        "2026-12-11,recusal,70,80,0,0,0,0,50",
        "2026-12-12,recusal,72,90,72,0,0,0,0",
        "2026-12-12,recusal-crewai,7,7,0,0,0,0,7",
    ]
    assert "| **all** | 2026-12-11 | 2026-12-12 | 149 | 177 | 57 |" in gh.files["PYPI.md"]
    assert [m for _, m in gh.puts] == [
        "pypi: downloads through 2026-12-12",
        "pypi: totals through 2026-12-12",
    ]
    assert "recusal-codex: not on pypistats" in out.getvalue()


def test_a_later_capture_keeps_rows_that_left_the_window(pr):
    old = pr.HEADER + "\n2026-06-01,recusal,5,5,5,0,0,0,0\n2026-12-11,recusal,1,1,0,0,0,0,1\n"
    gh = FakeGitHub({"pypi.csv": old, "PYPI.md": "old"})
    pr.capture(gh, _stats(), "o/r", "traffic", False, names=NAMES, out=io.StringIO(), pause=0)
    lines = gh.files["pypi.csv"].splitlines()
    assert "2026-06-01,recusal,5,5,5,0,0,0,0" in lines
    assert "2026-12-11,recusal,70,80,0,0,0,0,50" in lines  # the window revised it
    assert len(lines) == 1 + 4


def test_an_unchanged_window_writes_nothing(pr):
    gh = FakeGitHub()
    pr.capture(gh, _stats(), "o/r", "traffic", False, names=NAMES, out=io.StringIO(), pause=0)
    gh.puts.clear()
    assert (
        pr.capture(gh, _stats(), "o/r", "traffic", False, names=NAMES, out=io.StringIO(), pause=0)
        == 0
    )
    assert gh.puts == []


def test_a_failed_read_stops_the_capture_before_anything_is_written(pr):
    stats = _stats()
    stats.replies["recusal-crewai"] = 502
    gh = FakeGitHub()
    with pytest.raises(RuntimeError, match="recusal-crewai/overall: HTTP 502"):
        pr.capture(gh, stats, "o/r", "traffic", False, names=NAMES, out=io.StringIO(), pause=0)
    assert gh.puts == []


def test_a_dry_run_without_a_token_prints_the_window_and_writes_nothing(pr):
    out = io.StringIO()
    assert pr.capture(None, _stats(), "o/r", "traffic", True, names=NAMES, out=out, pause=0) == 0
    assert "pypi.csv (dry run)" in out.getvalue()


def test_main_refuses_a_capture_without_a_token(pr, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert pr.main(["--repo", "o/r"]) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err
