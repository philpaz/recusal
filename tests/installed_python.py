"""``python3``, ``python`` and ``py`` on a PATH, each with recusal installed, as a launcher needs.

They start ``EXE``, the interpreter of an environment made here that has this checkout's recusal
as an installed package. No variable stands in for the install: a gate is started isolated, and
a launcher clears ``PYTHONPATH``."""

import atexit
import compileall
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])


def install(environment):
    """This checkout's recusal as a package in ``environment``; returns its site-packages."""
    site = next(Path(environment).rglob("site-packages"))
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(os.path.join(ROOT, "recusal"), str(site / "recusal"), ignore=ignore)
    compileall.compile_dir(str(site / "recusal"), quiet=2)
    return site


def interpreter(environment):
    return Path(environment) / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def without_recusal(folder):
    """The interpreter of a new environment in ``folder`` with nothing installed."""
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(folder)], check=True)
    return str(interpreter(folder))


def _write(directory, suffix, text):
    directory.mkdir()
    for name in ("python3", "python", "py"):
        shim = directory / (name + suffix)
        shim.write_bytes(text.encode("utf-8"))
        shim.chmod(0o755)


def _build():
    top = Path(tempfile.mkdtemp(prefix="recusal-python-"))
    atexit.register(shutil.rmtree, str(top), ignore_errors=True)
    exe = Path(without_recusal(top / "env"))
    install(top / "env")
    _write(top / "sh", "", f'#!/bin/sh\nexec "{exe.as_posix()}" "$@"\n')
    if os.name != "nt":
        return str(exe), str(top / "sh")
    _write(top / "cmd", ".cmd", f'@"{exe}" %*\r\n')
    return str(exe), os.pathsep.join([str(top / "cmd"), str(top / "sh")])


EXE, _SHIMS = _build()
PATH = _SHIMS + os.pathsep + os.environ.get("PATH", "")
