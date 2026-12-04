"""Each adapter's page says, under its install command, what is judged, what is not, and the
framework version it is tested with. The version is the one this repository's CI installs."""

import re
from pathlib import Path

import pytest

ADAPTERS = Path(__file__).resolve().parents[1] / "adapters"
NAMES = sorted(p.parent.name for p in ADAPTERS.glob("*/pyproject.toml"))


@pytest.mark.parametrize("name", NAMES)
def test_the_opening_names_the_limit_and_the_tested_version(name):
    page = (ADAPTERS / name / "README.md").read_text(encoding="utf-8")
    pins = (ADAPTERS / name / "tested-with.txt").read_text(encoding="utf-8").split()
    # langchain's list starts with the LangGraph it runs on
    pin = next((pin for pin in pins if pin.startswith(f"{name}==")), pins[0])
    after_install = page.split(f"```bash\npip install recusal-{name}\n```\n\n", 1)[1]
    table = after_install.split("\n\n", 1)[0].splitlines()
    assert [line.split("|")[1].strip() for line in table[2:]] == [
        "**Judged**",
        "**Not judged**",
        "**Tested with**",
    ]
    assert re.fullmatch(
        rf"\| \*\*Tested with\*\* \| `{re.escape(pin)}`, \d{{4}}-\d\d-\d\d \|", table[4]
    )
