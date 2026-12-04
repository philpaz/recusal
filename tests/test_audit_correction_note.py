"""The code in docs/AUDIT-CORRECTION.md prints what the note says it prints."""

import re
from pathlib import Path

NOTE = Path(__file__).resolve().parents[1] / "docs" / "AUDIT-CORRECTION.md"


def test_the_note_prints_what_it_says(tmp_path, monkeypatch, capsys):
    text = NOTE.read_text(encoding="utf-8")
    code = re.search(r"```python\n(.*?)```", text, re.S).group(1)
    printed = re.search(r"```text\n(.*?)```", text, re.S).group(1)
    monkeypatch.chdir(tmp_path)
    exec(compile(code, "AUDIT-CORRECTION.md", "exec"), {})
    assert capsys.readouterr().out == printed
