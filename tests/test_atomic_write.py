"""One atomic write for every writer in the package (D-A7 (5): one pattern, one component).

There were three copies: the command line's (``__main__._atomic_write``, also used by
``codex.py`` and the C2SP reference witness), the cleanup consent's in ``settings.py``, and the
chain witness's in ``witness.py``. They now share ``recusal/_atomic.py``. These tests hold the
shared one to what each copy promised, and hold the package to the one copy: no other module
moves a file into place or makes its own temporary file. Likewise one helper makes a new
private file (``_atomic.create_new``: the repair backup, a signing key file)."""

import ast
import os
from pathlib import Path

import pytest

from recusal import __main__ as cli
from recusal._atomic import Changed, atomic_write
from recusal.witness import Witness

PACKAGE = Path(__file__).resolve().parent.parent / "recusal"


def _calls(source):
    """``module.function`` names called in ``source`` (``os.replace``, ``tempfile.mkstemp``)."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                found.add(f"{node.func.value.id}.{node.func.attr}")
    return found


MOVES = {"os.replace", "os.rename", "tempfile.mkstemp", "tempfile.NamedTemporaryFile"}


def test_one_module_alone_moves_a_file_into_place():
    movers = {
        path.name: sorted(_calls(path.read_text(encoding="utf-8")) & MOVES)
        for path in sorted(PACKAGE.glob("*.py"))
    }
    assert {name: found for name, found in movers.items() if found} == {
        "_atomic.py": ["os.replace"]
    }


def test_negative_control_the_lock_sees_a_copy():
    copy = "import os, tempfile\nh, t = tempfile.mkstemp()\nos.replace(t, 'x')\n"
    assert _calls(copy) & MOVES == {"os.replace", "tempfile.mkstemp"}


def _exclusive(source):
    """Whether ``source`` names ``os.O_EXCL``: it makes a new file of its own."""
    return any(
        isinstance(node, ast.Attribute) and node.attr == "O_EXCL"
        for node in ast.walk(ast.parse(source))
    )


def test_one_module_alone_makes_a_new_private_file():
    """The audit log's repair backup and a signing key file are both made by
    ``_atomic.create_new``: created exclusively, mode 0600 on POSIX."""
    makers = [p.name for p in sorted(PACKAGE.glob("*.py")) if _exclusive(p.read_text("utf-8"))]
    assert makers == ["_atomic.py"]
    # the lock's own negative control: it sees one
    assert _exclusive("import os\nos.open('k', os.O_CREAT | os.O_EXCL, 0o600)\n")


def test_a_new_private_file_is_never_one_that_exists(tmp_path):
    from recusal._atomic import create_new

    held = tmp_path / "held"
    held.write_bytes(b"kept")
    with pytest.raises(FileExistsError):
        create_new(str(held))
    assert held.read_bytes() == b"kept"
    fd = create_new(str(tmp_path / "new"))
    os.close(fd)
    if os.name != "nt":
        assert (tmp_path / "new").stat().st_mode & 0o777 == 0o600


def test_a_new_private_file_asks_mode_0600_on_every_platform(monkeypatch, tmp_path):
    """Windows keeps only the write bit of a mode, so the mode asked is pinned here, where
    every platform runs it; the mode the file gets is pinned on POSIX above."""
    from recusal import _atomic

    asked = []
    real = os.open

    def recording(path, flags, mode=0o777):
        asked.append(mode)
        return real(path, flags, mode)

    monkeypatch.setattr(_atomic.os, "open", recording)
    os.close(_atomic.create_new(str(tmp_path / "new")))
    assert asked == [0o600]


def _called_names(source):
    """The plain names called in ``source``: ``atomic_write(...)`` gives ``atomic_write``."""
    return {
        node.func.id
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }


def test_every_former_copy_calls_the_shared_one():
    users = {
        name: bool(
            _called_names((PACKAGE / name).read_text(encoding="utf-8"))
            & {"atomic_write", "_atomic_write"}
        )
        for name in ("__main__.py", "codex.py", "settings.py", "witness.py", "tlog_witness.py")
    }
    assert users == dict.fromkeys(users, True)
    assert cli._atomic_write is atomic_write


def test_bytes_are_written_as_given_and_text_as_utf8_with_newlines(tmp_path):
    path = tmp_path / "f"
    atomic_write(str(path), b"a\r\nb")
    assert path.read_bytes() == b"a\r\nb"
    atomic_write(str(path), "é\nz\n")
    assert path.read_bytes() == "é\nz\n".encode("utf-8")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f"]


def test_expected_bytes_are_compared_as_bytes(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"old\r\n")
    with pytest.raises(Changed, match="changed while"):
        atomic_write(str(path), b"new", expected=b"old\n")  # text would read these as equal
    assert path.read_bytes() == b"old\r\n"
    atomic_write(str(path), b"new", expected=b"old\r\n")
    assert path.read_bytes() == b"new"
    atomic_write(str(tmp_path / "g"), b"first", expected=b"")  # empty: no file
    assert (tmp_path / "g").read_bytes() == b"first"
    assert isinstance(Changed("x"), OSError)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f", "g"]


def test_a_file_planted_under_the_temporary_name_is_neither_written_through_nor_removed(tmp_path):
    path, planted = tmp_path / "settings.json", tmp_path / f".settings.json.{os.getpid()}.tmp"
    path.write_text("old", encoding="utf-8")
    planted.write_text("mine", encoding="utf-8")
    with pytest.raises(FileExistsError):
        atomic_write(str(path), "new")
    assert (path.read_text(encoding="utf-8"), planted.read_text(encoding="utf-8")) == (
        "old",
        "mine",
    )


def test_the_chain_witness_store_is_written_whole_or_not_at_all(tmp_path, monkeypatch):
    witness = Witness(str(tmp_path / "store"), sign=lambda data: "unused")
    target = tmp_path / "store" / "d.json"
    witness._write(str(target), '{"one": 1}')
    assert target.read_text(encoding="utf-8") == '{"one": 1}'

    def full(fd):
        raise OSError("No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        witness._write(str(target), '{"two": 2}')
    assert target.read_text(encoding="utf-8") == '{"one": 1}'
    assert sorted(p.name for p in target.parent.iterdir()) == ["d.json"]


def _home_with(tmp_path, name, mode=None):
    """A home folder for the cleanup consent: empty, or holding a settings file of ``mode``."""
    from recusal.settings import SETTINGS_NAME

    home = tmp_path / name
    home.mkdir()
    if mode is not None:
        held = home / SETTINGS_NAME
        held.write_text('{"version": 1}\n', encoding="utf-8")
        os.chmod(str(held), mode)
    return str(home)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes; Windows keeps only the write bit")
def test_the_cleanup_consent_makes_a_new_home_file_owner_only_and_keeps_one_that_exists(tmp_path):
    """Through 0.22.2 ``recusal init`` wrote the cleanup consent through ``mkstemp``, so a new
    home settings file was its owner's alone (0600). The shared write made a new one with the
    process's default mode until the consent asked for 0600 (``new_mode``). A new file is 0600
    under the usual umask and under none; one that exists keeps its mode (0644 stays 0644);
    and a writer that asks no mode still gets the process's default, as before."""
    from recusal.settings import grant_cleanup

    old = os.umask(0o022)
    try:
        for umask in (0o022, 0o000):
            os.umask(umask)
            path, added = grant_cleanup(_home_with(tmp_path, f"new-{umask:o}"))
            assert added and os.stat(path).st_mode & 0o777 == 0o600, (umask, path)
        os.umask(0o022)
        path, added = grant_cleanup(_home_with(tmp_path, "held", mode=0o644))
        assert added and os.stat(path).st_mode & 0o777 == 0o644, path
        # the other writers ask no mode: a new file takes the process's default
        plain = tmp_path / "plain.json"
        atomic_write(str(plain), "{}\n")
        assert plain.stat().st_mode & 0o777 == 0o644
    finally:
        os.umask(old)


def test_the_cleanup_consent_asks_mode_0600_on_every_platform(monkeypatch, tmp_path):
    """The mode asked for the cleanup consent's file is pinned here, where every platform runs
    it; the mode a new file gets, and that one that exists keeps its own, are pinned on POSIX
    above. A writer that asks no mode makes its file without ``os.open``."""
    from recusal import _atomic
    from recusal.settings import grant_cleanup

    asked = []
    real = os.open

    def recording(path, flags, mode=0o777):
        asked.append(mode)
        return real(path, flags, mode)

    monkeypatch.setattr(_atomic.os, "open", recording)
    grant_cleanup(_home_with(tmp_path, "new"))
    grant_cleanup(_home_with(tmp_path, "held", mode=0o644))
    assert asked == [0o600, 0o600]
    atomic_write(str(tmp_path / "plain.json"), "{}\n")
    assert asked == [0o600, 0o600]
