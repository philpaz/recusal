"""A ``recusal`` command on a PATH, as installing the package makes one, that runs this
checkout's recusal: a script for a POSIX shell, a ``.cmd`` for cmd and PowerShell. And the
bash a test runs a shell line in: Git's on Windows, never WSL's.

The command sets ``PYTHONPATH`` for the one interpreter it starts, so a test can clear it."""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Optional

ROOT = str(Path(__file__).resolve().parents[1])


def _build() -> str:
    top = Path(tempfile.mkdtemp(prefix="recusal-command-"))
    atexit.register(shutil.rmtree, str(top), ignore_errors=True)
    root, exe = ROOT.replace("\\", "/"), sys.executable.replace("\\", "/")
    script = top / "recusal"
    script.write_bytes(f'#!/bin/sh\nPYTHONPATH="{root}" exec "{exe}" -m recusal "$@"\n'.encode())
    script.chmod(0o755)
    (top / "recusal.cmd").write_bytes(
        f'@setlocal\r\n@set "PYTHONPATH={ROOT}"\r\n@"{sys.executable}" -m recusal %*\r\n'.encode()
    )
    return str(top)


#: The folder holding the command; put it first on a PATH.
FOLDER = _build()
#: The command as cmd and PowerShell run it.
CMD = os.path.join(FOLDER, "recusal.cmd")


def git_bash() -> Optional[str]:
    """Git's bash on Windows (never WSL's, which runs another system's programs), else the
    bash on PATH; None where there is none."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    if git is None:
        return None
    # Git\cmd\git.exe, Git\mingw64\bin\git.exe; a list, as slicing parents is 3.10 and later
    for top in list(Path(git).resolve().parents)[:3]:
        for candidate in (top / "bin" / "bash.exe", top / "usr" / "bin" / "bash.exe"):
            if candidate.is_file():
                return str(candidate)
    return None


def powershell() -> Optional[str]:
    """Windows PowerShell, else PowerShell 7; None where there is neither."""
    return shutil.which("powershell") or shutil.which("pwsh")


def environment(home: Path, **extra: str) -> dict:
    """This process's environment with the home folders in ``home``, no ``PYTHONPATH``, the
    command first on PATH, and ``extra`` set."""
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    for name in ("HOME", "USERPROFILE"):
        env[name] = str(home)
    env["CODEX_HOME"] = str(home / ".codex")
    env["PATH"] = FOLDER + os.pathsep + env.get("PATH", "")
    env.update(extra)
    return env
