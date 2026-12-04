"""``recusal audit repair`` under contention, failure and memory limits.

The command removes bytes from an audit log, so each step that protects them is held here:
the append lock, the second look at the tail under it, the exclusive and durable backup,
and a report (never a traceback) when a step fails.
"""

import errno
import io
import json
import os
import stat
import time
import tracemalloc
from contextlib import contextmanager

import pytest

import recusal.__main__ as cli
from recusal import AuditLog, compute_verdict

DAMAGED = b'{"a": 1}\n{"partial":'
OFFSET = len(b'{"a": 1}\n')


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(DAMAGED)
    return path


def _repair(path):
    buf = io.StringIO()
    code = cli.audit_repair_command(str(path), as_json=True, stdout=buf)
    payload = json.loads(buf.getvalue())
    assert payload["exit_code"] == code
    return code, payload


def _backups(path):
    return list(path.parent.glob("*.damaged"))


def _raises(exc):
    def call(*_args, **_kwargs):
        raise exc

    return call


def _assert_untouched(path, payload):
    assert path.read_bytes() == DAMAGED
    assert _backups(path) == []
    assert payload["backup"] is None and payload["repaired"] is False


def test_the_append_lock_is_held_for_the_backup_the_truncation_and_the_verification(
    log, monkeypatch
):
    held = []
    during = []

    @contextmanager
    def lock(path):
        assert path == str(log) + ".lock"
        held.append(path)
        yield
        held.pop()

    real_backup, real_verify = cli._write_damaged_backup, cli._verify_audit_file

    def backup(*args):
        during.append(("backup", bool(held), log.stat().st_size))
        return real_backup(*args)

    def verify(path):
        during.append(("verify", bool(held), log.stat().st_size))
        return real_verify(path)

    monkeypatch.setattr(cli, "_interprocess_lock", lock)
    monkeypatch.setattr(cli, "_write_damaged_backup", backup)
    monkeypatch.setattr(cli, "_verify_audit_file", verify)
    _repair(log)
    assert during == [("backup", True, len(DAMAGED)), ("verify", True, OFFSET)]


def test_a_record_completed_while_the_repair_waits_for_the_lock_is_kept(log, monkeypatch):
    @contextmanager
    def lock(_path):
        with log.open("ab") as fh:
            fh.write(b" 1}\n")
        yield

    monkeypatch.setattr(cli, "_interprocess_lock", lock)
    code, payload = _repair(log)
    assert code == 2 and "changed during repair" in payload["problems"][0]
    assert log.read_bytes() == DAMAGED + b" 1}\n"
    assert _backups(log) == []


def test_a_log_that_grows_while_it_is_copied_is_not_truncated(log, monkeypatch):
    real_copy = cli.shutil.copyfileobj

    def copy(source, target, length):
        with log.open("ab") as fh:
            fh.write(b" 1}\n")
        real_copy(source, target, length)

    monkeypatch.setattr(cli.shutil, "copyfileobj", copy)
    code, payload = _repair(log)
    assert code == 2 and "changed while it was being copied" in payload["problems"][0]
    assert log.read_bytes() == DAMAGED + b" 1}\n"
    assert _backups(log) == []


def test_the_backup_is_created_exclusively(log, monkeypatch):
    """A file that takes the backup's name at the last moment is kept as it is."""
    taken = []
    real_open = os.open

    def occupy_first(path, flags, *args, **kwargs):
        if str(path).endswith(".damaged") and not taken:
            taken.append(path)
            with open(path, "wb") as fh:
                fh.write(b"keep me")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(cli.os, "open", occupy_first)
    code, payload = _repair(log)
    assert code == 2 and "could not create damaged backup" in payload["problems"][0]
    assert log.read_bytes() == DAMAGED
    with open(taken[0], "rb") as fh:
        assert fh.read() == b"keep me"


def test_the_backup_and_then_the_truncated_log_are_synced(log, monkeypatch):
    """The copy is on disk while the log is still whole; the shorter log is synced after."""
    synced = []
    real_fsync = os.fsync

    def fsync(fd):
        info = os.fstat(fd)
        kind = "directory" if stat.S_ISDIR(info.st_mode) else info.st_size
        synced.append((kind, log.stat().st_size))
        return real_fsync(fd)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    _repair(log)
    whole = len(DAMAGED)
    directory = [] if os.name == "nt" else [("directory", whole)]
    assert synced == [(whole, whole), *directory, (OFFSET, OFFSET)]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o664])
def test_the_backup_is_never_open_to_more_readers_than_the_log(log, monkeypatch, mode):
    log.chmod(mode)
    created = []
    real_copy = cli.shutil.copyfileobj

    def copy(source, target, length):
        created.append(stat.S_IMODE(os.fstat(target.fileno()).st_mode))
        real_copy(source, target, length)

    monkeypatch.setattr(cli.shutil, "copyfileobj", copy)
    previous = os.umask(0)
    try:
        _, payload = _repair(log)
    finally:
        os.umask(previous)
    assert created == [0o600]
    assert stat.S_IMODE(os.stat(payload["backup"]).st_mode) == mode


@pytest.mark.parametrize(
    ("target", "error", "said"),
    [
        ("_interprocess_lock", OSError("busy"), "could not lock the audit log: busy"),
        ("_write_damaged_backup", OSError("full"), "could not create damaged backup"),
        ("_write_damaged_backup", MemoryError(), "out of memory"),
        ("_tail_fragment", MemoryError(), "cannot read audit log: out of memory"),
    ],
)
def test_a_failure_before_truncation_names_its_step_and_changes_nothing(
    log, monkeypatch, target, error, said
):
    monkeypatch.setattr(cli, target, _raises(error))
    code, payload = _repair(log)
    assert code == 2 and said in payload["problems"][0]
    _assert_untouched(log, payload)


def test_a_log_too_large_to_verify_is_reported_with_its_backup(log, monkeypatch):
    monkeypatch.setattr(cli, "_verify_audit_file", _raises(MemoryError()))
    code, payload = _repair(log)
    assert code == 1 and payload["verification"] == "failed" and payload["repaired"]
    assert payload["problems"] == ["not enough memory to verify the audit log"]
    with open(payload["backup"], "rb") as fh:
        assert fh.read() == DAMAGED


def test_the_repair_copies_the_log_in_pieces(log, monkeypatch):
    with log.open("wb") as fh:
        fh.write(b'{"a": 1}\n' * 2_000_000 + b"{")
    size = log.stat().st_size
    monkeypatch.setattr(cli, "_verify_audit_file", lambda _path: (True, []))
    tracemalloc.start()
    try:
        code, payload = _repair(log)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert code == 0 and os.path.getsize(payload["backup"]) == size
    assert peak < size / 3


@pytest.mark.skipif(os.name == "nt", reason="Windows has no directory sync")
@pytest.mark.parametrize("supported", [True, False])
def test_a_directory_sync_that_fails_stops_the_repair_unless_unsupported(
    log, monkeypatch, supported
):
    real_fsync = os.fsync
    code_raised = errno.EIO if supported else errno.EINVAL

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(code_raised, "directory sync")
        return real_fsync(fd)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    _, payload = _repair(log)
    if supported:
        _assert_untouched(log, payload)
    else:
        assert payload["repaired"] is True


@pytest.mark.parametrize(
    "tail",
    [
        b'{"b": 2}\r',
        b'\xef\xbb\xbf{"b": 2}',
        b'{"b": "\xff"}',
        b'{"b": ' + b"[" * 200_000 + b"]" * 200_000 + b"}",
        b'{"b": ' + b"7" * 5000 + b"}",
        b'{"b": 2}\x0c',
        b'\x0c{"b": 2}',
        b'stray{"seq": 1, "timestamp": "t", "hash": "h"}',
        b'{"par{"seq": 1, "timestamp": "t", "hash": "h"}',
        b'{"b": 2}\xc2\xa0',
        b'{"b": 2}\x00\x00',
        b'{"b": 2},',
        b'{"b": 2}{"par',
    ],
    ids=lambda tail: repr(tail[:14]),
)
def test_a_tail_that_may_hold_a_complete_record_is_left_alone(log, tail):
    log.write_bytes(b'{"a": 1}\n' + tail)
    code, payload = _repair(log)
    assert code == 1 and "nothing changed" in payload["problems"][0]
    assert log.read_bytes() == b'{"a": 1}\n' + tail and _backups(log) == []


def test_a_record_cut_anywhere_is_repaired_whatever_it_holds(tmp_path):
    inner = AuditLog()
    embedded = inner.append(compute_verdict([]), action={"tool": "x"})
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path))
    audit.append(compute_verdict([]))
    start = path.stat().st_size
    audit.append(compute_verdict([]), action={"entry": embedded, "list": [{"seq": 1}]})
    whole = path.read_bytes()
    line = whole[start:].rstrip(b"\r\n")
    for cut in range(1, len(line)):
        path.write_bytes(whole[:start] + line[:cut])
        assert cli._incomplete_tail(str(path))[2] == "", cut


def test_a_hostile_tail_is_read_in_linear_time(log):
    log.write_bytes(b'{"a": 1}\n' + b'{"seq": 1, "timestamp"' * 50_000)
    began = time.perf_counter()
    cli._incomplete_tail(str(log))
    assert time.perf_counter() - began < 5  # trying each opening takes minutes


def test_a_log_that_grows_after_the_copy_is_not_truncated(log, monkeypatch):
    def sync_directory(_path):
        with log.open("ab") as fh:
            fh.write(b" 1}\n")

    monkeypatch.setattr(cli, "_sync_directory", sync_directory)
    code, payload = _repair(log)
    assert code == 2 and "changed while it was being copied" in payload["problems"][0]
    assert log.read_bytes() == DAMAGED + b" 1}\n" and _backups(log) == []


@pytest.mark.parametrize("error", [ValueError("a value"), RecursionError()])
def test_a_log_the_verifier_cannot_read_is_reported_with_its_backup(log, monkeypatch, error):
    monkeypatch.setattr(cli, "_verify_audit_file", _raises(error))
    code, payload = _repair(log)
    assert code == 1 and payload["verification"] == "failed"
    assert payload["problems"] == [f"the audit log cannot be read ({type(error).__name__})"]
    with open(payload["backup"], "rb") as fh:
        assert fh.read() == DAMAGED


def test_a_failure_after_truncation_names_the_backup(log, monkeypatch):
    monkeypatch.setattr(cli, "_verify_audit_file", _raises(OSError("gone")))
    buf = io.StringIO()
    assert cli.audit_repair_command(str(log), stdout=buf) == 2
    assert ".damaged; repair did not finish: gone" in buf.getvalue()
    assert "untouched" not in buf.getvalue()


def test_an_error_syncing_the_truncated_log_is_in_the_report(log, monkeypatch):
    real_fsync = os.fsync

    def fsync(fd):
        if os.fstat(fd).st_size == OFFSET:
            raise OSError("I/O error")
        return real_fsync(fd)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    code, payload = _repair(log)
    assert code == payload["exit_code"] == 2
    assert payload["repaired"] is True
    assert payload["backup"]
    assert "truncation reported an error: I/O error" in payload["problems"]
    for backup in log.parent.glob("*.damaged"):
        backup.unlink()  # the clock may not have moved on since it was named
    log.write_bytes(DAMAGED)
    buf = io.StringIO()
    assert cli.audit_repair_command(str(log), stdout=buf) == 2
    assert buf.getvalue().count("truncation reported an error: I/O error") == 1


def test_a_symbolic_link_is_refused(log):
    link = log.parent / "link.jsonl"
    try:
        link.symlink_to(log)
    except OSError:
        pytest.skip("this account cannot create a symbolic link")
    code, payload = _repair(link)
    assert code == 1 and "symbolic link" in payload["problems"][0]
    _assert_untouched(log, payload)


@pytest.mark.skipif(os.name == "nt", reason="POSIX groups")
def test_a_backup_that_cannot_take_the_logs_group_stays_with_its_owner(log, monkeypatch):
    log.chmod(0o664)
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        if info.st_size != len(DAMAGED) or info.st_ino != log.stat().st_ino:
            return info
        fields = list(info)
        fields[stat.ST_GID] = info.st_gid + 1
        return os.stat_result(fields)

    monkeypatch.setattr(cli.os, "fstat", fstat)
    monkeypatch.setattr(cli.os, "chown", _raises(PermissionError("group")))
    _, payload = _repair(log)
    assert stat.S_IMODE(os.stat(payload["backup"]).st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="Windows has no directory sync")
def test_a_log_in_a_directory_that_cannot_be_read_is_repaired(log, monkeypatch):
    real_open = os.open

    def open_(path, *args, **kwargs):
        if os.path.isdir(path):
            raise PermissionError("no read")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(cli.os, "open", open_)
    _, payload = _repair(log)
    assert payload["repaired"] is True


@pytest.mark.parametrize("as_json", [True, False])
def test_a_repair_that_could_not_be_synced_is_an_operational_error(tmp_path, monkeypatch, as_json):
    """The chain verifies, and nothing shows that the shorter file reached the disk."""
    path = tmp_path / "audit.jsonl"
    AuditLog(str(path)).append(compute_verdict([]))
    size = path.stat().st_size
    with open(path, "ab") as fh:
        fh.write(b'{"seq": 1, "timest')
    real_fsync = os.fsync

    def fsync(fd):
        if os.fstat(fd).st_size == size:
            raise OSError("I/O error")
        return real_fsync(fd)

    monkeypatch.setattr(cli.os, "fsync", fsync)
    buf = io.StringIO()
    assert cli.audit_repair_command(str(path), as_json=as_json, stdout=buf) == 2
    if as_json:
        payload = json.loads(buf.getvalue())
        assert payload["exit_code"] == 2 and payload["backup"]
        assert payload["repaired"] is True and payload["verification"] == "passed"
    else:
        assert "check the disk before any writer resumes" in buf.getvalue()


@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
def test_repair_keeps_every_complete_record_whatever_ends_its_line(tmp_path, ending):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for _ in range(3):
        log.append(compute_verdict([]))
    first, second, third = path.read_bytes().splitlines()
    kept = first + ending + second + ending
    for cut in (1, 20, len(third) - 1):
        path.write_bytes(kept + third[:cut])
        assert cli.audit_repair_command(str(path), stdout=io.StringIO()) == 0
        assert path.read_bytes() == kept
        for backup in tmp_path.glob("*.damaged"):  # named for the time, which can be the same
            backup.unlink()
        AuditLog(str(path)).append(compute_verdict([]))
        assert cli.audit_verify_command(str(path), stdout=io.StringIO()) == 0
