"""The first code on the README runs as printed, and comes before the background.

The comparison below it is held to its example in ``tests/test_llamaindex_gate.py``.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENING = (ROOT / "README.md").read_text(encoding="utf-8").split("\n## ", 1)[0]


def test_the_first_python_on_the_page_prints_what_it_says(capsys):
    code = re.search(r"```python\n(.*?)```", OPENING, re.S).group(1)
    exec(compile(code, "README.md", "exec"), {})
    printed = capsys.readouterr().out.strip()
    assert printed and f"# {printed}" in code


def test_the_install_command_and_the_example_come_before_the_background():
    assert OPENING.index("pip install recusal\n") < OPENING.index("```python")
    assert OPENING.index("```python") < OPENING.index("**Status:**")
