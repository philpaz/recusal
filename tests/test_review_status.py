"""The status table at the top of docs/REVIEW-LOG.md is what the repository says today."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _tool():
    spec = importlib.util.spec_from_file_location(
        "recusal_review_status", ROOT / "tools" / "review_status.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_status_table_is_current():
    tool = _tool()
    text = tool.LOG.read_text(encoding="utf-8")
    assert tool.written(text) == text, "run: python tools/review_status.py"


def test_the_table_has_the_kernel_and_every_adapter():
    adapters = list((ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(_tool().table().splitlines()) == 2 + 1 + len(adapters)
