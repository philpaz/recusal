"""Keep the packages' daily PyPI downloads beyond pypistats.org's 180-day window.

pypistats.org serves per-day download counts for each package, read from PyPI's public
download data, and retains them for 180 days; a day that leaves the window is gone from
that service. This script reads the window for every package this repository publishes
and merges it into one CSV file kept on a data branch (``traffic`` by default, beside the
clone and view record), one row per package per day, so the record accumulates for as
long as the schedule runs. A day already on record is overwritten by the window's value
for it, the same rule as ``tools/traffic_record.py``: the service is the better source for
the days it still holds.

The packages are read from this repository, not listed here: the kernel's
``pyproject.toml`` and every ``adapters/*/pyproject.toml``. A package pypistats does not
know yet (404: never published, or published too recently to be counted) is skipped and
named in the output.

Columns, per package per day: downloads without mirrors (the figure pypistats shows by
default), downloads with mirrors, and the without-mirrors downloads split by the operating
system the installer reported (``no_os`` is a download that reported none, which is the
shape automated fetchers leave). Nothing is estimated: the first capture holds the 180
days pypistats still had, and the record holds nothing older than that.

The file is written through the contents API, never by a git push, exactly as the
traffic record is.

    python tools/pypi_record.py --repo philpaz/recusal            # capture
    python tools/pypi_record.py --repo philpaz/recusal --dry-run  # print, write nothing

``GITHUB_TOKEN`` must be set to write the data branch; a dry run needs none.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
STATS = "https://pypistats.org/api/packages"
USER_AGENT = "recusal-pypi-record (+https://github.com/philpaz/recusal)"
CSV_PATH = "pypi.csv"
SUMMARY_PATH = "PYPI.md"
FIELDS = ("without_mirrors", "with_mirrors", "linux", "windows", "macos", "other_os", "no_os")
HEADER = "date,package," + ",".join(FIELDS)
#: pypistats ``/system`` categories, by column.
OS_COLUMNS = {"Linux": "linux", "Windows": "windows", "Darwin": "macos", "null": "no_os"}

Row = Tuple[int, ...]  # one value per FIELDS entry
Table = Dict[Tuple[str, str], Row]  # (ISO date, package) -> row


# --- the packages ------------------------------------------------------------------------------


def project_name(pyproject_text: str) -> Optional[str]:
    """The ``name`` under ``[project]``; read by hand because Python 3.9 has no tomllib."""
    section = None
    for line in pyproject_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if section == "[project]":
            match = re.match(r'name\s*=\s*"([^"]+)"', stripped)
            if match:
                return match.group(1)
    return None


def packages(root: Path = ROOT) -> List[str]:
    """Every distribution this repository publishes: the kernel, then each adapter."""
    files = [root / "pyproject.toml"] + sorted((root / "adapters").glob("*/pyproject.toml"))
    names = []
    for path in files:
        name = project_name(path.read_text(encoding="utf-8"))
        if name is None:
            raise RuntimeError(f"{path}: no [project] name")
        names.append(name)
    return names


# --- the pure part ----------------------------------------------------------------------------


def parse_csv(text: str) -> Table:
    """Read the record; a blank text or a header alone is an empty table."""
    table: Table = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line == HEADER:
            continue
        date, package, *values = line.split(",")
        if len(values) != len(FIELDS):
            raise ValueError(f"{CSV_PATH}: expected {len(FIELDS)} values, got: {line}")
        table[(date, package)] = tuple(int(v) for v in values)
    return table


def window_rows(package: str, overall: dict, system: dict) -> Table:
    """One package's per-day rows from its pypistats ``/overall`` and ``/system`` replies.

    A day either reply mentions is a day of the window; a column the replies give nothing
    for on that day is zero, which is what pypistats means by leaving it out."""
    days: Dict[str, Dict[str, int]] = {}
    for item in overall.get("data", []):
        category = item["category"]
        if category in ("with_mirrors", "without_mirrors"):
            day = days.setdefault(item["date"], {})
            day[category] = day.get(category, 0) + int(item["downloads"])
    for item in system.get("data", []):
        column = OS_COLUMNS.get(str(item["category"]), "other_os")
        day = days.setdefault(item["date"], {})
        day[column] = day.get(column, 0) + int(item["downloads"])
    return {
        (date, package): tuple(values.get(f, 0) for f in FIELDS) for date, values in days.items()
    }


def merge(existing: Table, window: Table) -> Table:
    """Every row on record, with the window's value winning for the rows it covers."""
    merged = dict(existing)
    merged.update(window)
    return merged


def render(table: Table) -> str:
    lines = [HEADER] + [
        f"{date},{package}," + ",".join(str(v) for v in row)
        for (date, package), row in sorted(table.items())
    ]
    return "\n".join(lines) + "\n"


def summary(table: Table) -> str:
    """A Markdown summary of what the record holds, per package and in all."""
    out = [
        "# PyPI downloads on record",
        "",
        f"Rows: `{CSV_PATH}`, one per package per day, captured daily from pypistats.org by",
        "`.github/workflows/traffic.yml`. pypistats keeps 180 days; this record keeps every",
        "day it has captured. Nothing is estimated; days older than the first capture's",
        "window are not on record.",
        "",
        "`no_os` counts downloads that reported no operating system: the shape automated",
        "fetchers (mirrors, scanners, CI caches) leave, so treat it as an upper bound on",
        "non-human traffic, not a measurement of it.",
        "",
    ]
    if not table:
        out.append("No days on record.")
        return "\n".join(out) + "\n"
    out.append("| package | first day | last day | without mirrors | with mirrors | no OS |")
    out.append("|---|---|---|---:|---:|---:|")
    by_package: Dict[str, List[Tuple[str, Row]]] = {}
    for (date, package), row in table.items():
        by_package.setdefault(package, []).append((date, row))
    totals = [0] * len(FIELDS)
    for package in sorted(by_package):
        rows = sorted(by_package[package])
        sums = [sum(r[i] for _, r in rows) for i in range(len(FIELDS))]
        totals = [t + s for t, s in zip(totals, sums)]
        out.append(
            f"| {package} | {rows[0][0]} | {rows[-1][0]} | {sums[0]:,} | {sums[1]:,} | {sums[6]:,} |"
        )
    days = sorted({d for d, _ in table})
    out.append(
        f"| **all** | {days[0]} | {days[-1]} | {totals[0]:,} | {totals[1]:,} | {totals[6]:,} |"
    )
    return "\n".join(out) + "\n"


# --- the network part --------------------------------------------------------------------------


Request = Callable[[str, str, Optional[dict]], Tuple[int, dict]]
Fetch = Callable[[str], Tuple[int, dict]]


def pypistats_fetch(url: str, attempts: int = 4) -> Tuple[int, dict]:
    """GET a pypistats URL; waits and retries on 429, which the service answers when busy."""
    for attempt in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < attempts - 1:
                time.sleep(10 * (attempt + 1))
                continue
            return exc.code, {}
    return 429, {}


def github_request(token: str) -> Request:
    def call(method: str, path: str, body: Optional[dict] = None) -> Tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request("https://api.github.com" + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8") or "{}")

    return call


def read_file(request: Request, repo: str, branch: str, path: str) -> Tuple[str, Optional[str]]:
    """The file's text and blob sha on the branch, or ``("", None)`` when absent."""
    status, payload = request("GET", f"/repos/{repo}/contents/{path}?ref={branch}", None)
    if status == 404:
        return "", None
    if status != 200:
        raise RuntimeError(f"GET {path}@{branch}: HTTP {status} {payload.get('message', '')}")
    return base64.b64decode(payload["content"]).decode("utf-8"), payload["sha"]


def write_file(
    request: Request, repo: str, branch: str, path: str, text: str, sha: Optional[str], message: str
) -> None:
    body = {
        "message": message,
        "content": base64.b64encode(text.encode("utf-8")).decode("ascii"),
        "branch": branch,
    }
    if sha is not None:
        body["sha"] = sha
    status, payload = request("PUT", f"/repos/{repo}/contents/{path}", body)
    if status not in (200, 201):
        raise RuntimeError(f"PUT {path}@{branch}: HTTP {status} {payload.get('message', '')}")


def read_window(names: List[str], fetch: Fetch, out=sys.stdout, pause: float = 1.0) -> Table:
    """Every published package's pypistats window. A 404 is a package not counted yet; any
    other failure stops the capture, so a partial window is never merged."""
    window: Table = {}
    for name in names:
        replies = {}
        for endpoint in ("overall", "system"):
            status, payload = fetch(f"{STATS}/{name}/{endpoint}")
            if status == 404:
                replies = None
                break
            if status != 200:
                raise RuntimeError(f"GET pypistats {name}/{endpoint}: HTTP {status}")
            replies[endpoint] = payload
        if replies is None:
            print(
                f"{name}: not on pypistats (not published, or not counted yet); skipped", file=out
            )
            continue
        rows = window_rows(name, replies["overall"], replies["system"])
        dates = sorted(d for d, _ in rows)
        print(
            f"{name}: window {dates[0] if dates else '-'}..{dates[-1] if dates else '-'} "
            f"({len(dates)} days)",
            file=out,
        )
        window.update(rows)
        time.sleep(pause)
    return window


def capture(
    request: Optional[Request],
    fetch: Fetch,
    repo: str,
    branch: str,
    dry_run: bool,
    names: Optional[List[str]] = None,
    out=sys.stdout,
    pause: float = 1.0,
) -> int:
    """Merge the current windows into the branch's file. Returns the number of files written."""
    window = read_window(names if names is not None else packages(), fetch, out, pause)
    if request is None:  # a dry run without a token: show the window alone
        text, sha = "", None
    else:
        text, sha = read_file(request, repo, branch, CSV_PATH)
    before = parse_csv(text)
    table = merge(before, window)
    print(f"on record {len(before)} -> {len(table)} package-days", file=out)
    if table == before:
        print("nothing new; files unchanged", file=out)
        return 0
    last = max(d for d, _ in table)
    if dry_run:
        print(f"--- {CSV_PATH} (dry run)\n{render(table)}", file=out)
        print(summary(table), file=out)
        return 0
    assert request is not None
    write_file(
        request, repo, branch, CSV_PATH, render(table), sha, f"pypi: downloads through {last}"
    )
    _, summary_sha = read_file(request, repo, branch, SUMMARY_PATH)
    write_file(
        request,
        repo,
        branch,
        SUMMARY_PATH,
        summary(table),
        summary_sha,
        f"pypi: totals through {last}",
    )
    return 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--branch", default="traffic", help="data branch (default: traffic)")
    parser.add_argument("--dry-run", action="store_true", help="print, write nothing")
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token and not args.dry_run:
        print("GITHUB_TOKEN is not set", file=sys.stderr)
        return 2
    try:
        request = github_request(token) if token else None
        capture(request, pypistats_fetch, args.repo, args.branch, args.dry_run)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
