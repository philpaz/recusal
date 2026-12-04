"""``python3``, ``python`` and ``py`` on a PATH, each with recusal installed, as a launcher needs.

A launcher clears ``PYTHONPATH``, so that variable cannot stand in for an install. These set it
for the one interpreter they start, before whatever the launcher left in it."""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])


def _write(directory, suffix, text):
    directory.mkdir()
    for name in ("python3", "python", "py"):
        shim = directory / (name + suffix)
        shim.write_text(text, encoding="utf-8", newline="")
        shim.chmod(0o755)


def _build():
    top = Path(tempfile.mkdtemp(prefix="recusal-python-"))
    atexit.register(shutil.rmtree, str(top), ignore_errors=True)
    exe = sys.executable.replace("\\", "/")
    _write(
        top / "sh",
        "",
        f'#!/bin/sh\nPYTHONPATH="{ROOT}${{PYTHONPATH+{os.pathsep}$PYTHONPATH}}" exec "{exe}" "$@"\n',
    )
    if os.name != "nt":
        return str(top / "sh")
    keep = f'@if defined PYTHONPATH set "PYTHONPATH={ROOT};%PYTHONPATH%"\r\n'
    alone = f'@if not defined PYTHONPATH set "PYTHONPATH={ROOT}"\r\n'
    _write(top / "cmd", ".cmd", f'{keep}{alone}@"{sys.executable}" %*\r\n')
    return os.pathsep.join([str(top / "cmd"), str(top / "sh")])


PATH = _build() + os.pathsep + os.environ.get("PATH", "")
