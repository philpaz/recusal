"""Write the status table at the top of docs/REVIEW-LOG.md from the repository itself.

    python tools/review_status.py

Every cell is read from its own source: the version from the package, the framework
versions from its ``tested-with.txt``, and where its review stands from the README's
Project status table. ``tests/test_review_status.py`` fails when the table is not what
this writes.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "docs" / "REVIEW-LOG.md"
START = "<!-- status table: python tools/review_status.py -->\n"
END = "<!-- end of the status table -->\n"


def _version(init: Path) -> str:
    found = re.search(r'^__version__ = "([^"]+)"$', init.read_text(encoding="utf-8"), re.M)
    assert found is not None, init
    return found.group(1)


def table() -> str:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = [
        "| Package | Version on `main` | Tested with | Security review |",
        "|---|---|---|---|",
        f"| `recusal` | {_version(ROOT / 'recusal' / '__init__.py')} "
        "| no framework: it has no dependencies | The rounds are below. |",
    ]
    for project in sorted((ROOT / "adapters").glob("*/pyproject.toml")):
        home = project.parent
        package = f"recusal-{home.name}"
        status = re.search(rf"^\| \[`{package}`\]\([^)]*\) \| ([^|]+) \| ([^|]+) \|$", readme, re.M)
        assert status is not None, f"{package} has no row in the README's Project status"
        pins = (home / "tested-with.txt").read_text(encoding="utf-8").split()
        version = _version(home / "src" / package.replace("-", "_") / "__init__.py")
        tested = ", ".join(f"`{pin}`" for pin in pins)
        rows.append(
            f"| [`{package}`](../adapters/{home.name}/README.md) | {version} | {tested} "
            f"| {status.group(1).strip()}. {status.group(2).strip()} |"
        )
    return "\n".join(rows) + "\n"


def written(text: str) -> str:
    before, rest = text.split(START, 1)
    _, after = rest.split(END, 1)
    return f"{before}{START}\n{table()}\n{END}{after}"


if __name__ == "__main__":
    LOG.write_text(written(LOG.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
