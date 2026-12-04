"""An append reads the head and writes the entry in ONE file, and what it reports is so.

Each case is a state another process can leave: a log rotated or a lock file deleted while an
entry is written, a file that cannot be looked at, a sink that is down.
"""

import gc
import io
import json
import os
import signal
import sys
import threading
import time

import pytest

import recusal.audit as audit
from recusal import AuditLog, compute_verdict, decide
from recusal.__main__ import audit_verify_command
from recusal.audit import load, verify, verify_file

VERDICT = compute_verdict([])


@pytest.fixture
def path(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for _ in range(3):
        log.append(VERDICT)
    return log.path


def _during_the_append(log, monkeypatch, action):
    """Run ``action`` once the head is read and before the entry is written."""
    build = log._build

    def then(*args):
        monkeypatch.undo()
        action()
        return build(*args)

    monkeypatch.setattr(log, "_build", then)


def test_a_log_rotated_during_an_append_leaves_two_intact_logs(path, monkeypatch):
    log = AuditLog(path, resume="tail")

    def rotate():
        try:
            os.rename(path, path + ".1")
        except PermissionError:
            assert sys.platform == "win32"  # which does not rename a file a writer has open

    _during_the_append(log, monkeypatch, rotate)
    log.append(VERDICT)
    log.append(VERDICT)
    logs = [p for p in (path, path + ".1") if os.path.exists(p)]
    assert [verify_file(p) for p in logs] == [(True, [])] * len(logs)
    assert sum(len(load(p)) for p in logs) == 5


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not delete an open lock file")
def test_a_lock_file_deleted_while_a_writer_holds_it_does_not_fork_the_chain(path, monkeypatch):
    first, second = AuditLog(path, resume="tail"), AuditLog(path, resume="tail")
    other = threading.Thread(target=second.append, args=(VERDICT,))

    def delete_and_append():
        os.unlink(path + ".lock")
        other.start()
        other.join(0.3)  # it takes the new lock file, and waits for the log

    _during_the_append(first, monkeypatch, delete_and_append)
    first.append(VERDICT)
    other.join(10)
    assert not other.is_alive()
    assert verify_file(path) == (True, []) and len(load(path)) == 5


@pytest.mark.skipif(not hasattr(os, "fork"), reason="a forked process inherits the handle")
def test_a_process_forked_during_an_append_does_not_keep_the_log_locked(path, monkeypatch):
    log = AuditLog(path, resume="tail")
    children = []

    def fork():
        pid = os.fork()
        if pid == 0:
            time.sleep(30)
            os._exit(0)
        children.append(pid)

    _during_the_append(log, monkeypatch, fork)
    log.append(VERDICT)
    try:
        other = threading.Thread(target=log.append, args=(VERDICT,), daemon=True)
        other.start()
        other.join(10)
        assert not other.is_alive()
    finally:
        os.kill(children[0], signal.SIGKILL)
        os.waitpid(children[0], 0)
    assert verify_file(path) == (True, [])


def test_a_log_another_writer_created_first_is_not_forked(tmp_path, monkeypatch):
    """With the lock file deleted, two writers can both find no log."""
    log = AuditLog(str(tmp_path / "audit.jsonl"))

    def create():
        other = AuditLog(str(tmp_path / "other.jsonl"))
        other.append(VERDICT)
        os.replace(other.path, log.path)

    _during_the_append(log, monkeypatch, create)
    with pytest.raises(OSError, match="another writer created"):
        log.append(VERDICT)
    log.append(VERDICT)
    assert verify_file(log.path) == (True, []) and len(load(log.path)) == 2


def test_a_log_that_cannot_be_looked_at_is_not_a_new_log(path, monkeypatch):
    log = AuditLog(path, resume="tail")

    def denied(*_args, **_kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(audit.os.path, "getsize", denied)
    try:
        log.append(VERDICT)
    except PermissionError:
        pass
    monkeypatch.undo()
    assert verify_file(path) == (True, [])


def test_a_first_append_that_fails_leaves_no_empty_log(tmp_path, monkeypatch):
    """An empty file is an intact log of no entries. A missing one is not an intact log."""
    log = AuditLog(str(tmp_path / "new.jsonl"))

    def fails():
        raise OSError("no space")

    _during_the_append(log, monkeypatch, fails)
    with pytest.raises(OSError):
        log.append(VERDICT)
    assert not os.path.exists(log.path)


def test_the_mirror_still_verifies_after_a_sink_failed(tmp_path):
    class FailsOnce:
        calls = 0

        def write(self, entry):
            self.calls += 1
            if self.calls == 2:
                raise OSError("unavailable")

    log = AuditLog(str(tmp_path / "audit.jsonl"), sinks=[FailsOnce()])
    for number in range(4):
        if number == 1:
            with pytest.raises(OSError):
                log.append(VERDICT)
        else:
            log.append(VERDICT)
    assert log.entries == load(log.path) and verify(log.entries) == (True, [])


def test_an_edit_that_repeats_a_key_is_found(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    edited = text.replace('"decision": "PASS"', '"decision": "FAIL", "decision": "PASS"', 1)
    assert edited != text
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(edited)
    intact, problems = verify_file(path)
    assert not intact and "name a key twice (line 1)" in " ".join(problems)


@pytest.mark.skipif(
    not hasattr(sys, "get_int_max_str_digits"), reason="this Python reads a number of any length"
)
def test_a_number_too_long_to_read_is_a_verdict_and_not_a_crash(path, tmp_path):
    with open(path, "ab") as fh:
        fh.write(b'{"n": ' + b"9" * 5000 + b"}\n")
    intact, problems = verify_file(path)
    assert not intact and "hold a number too long to read (line 4)" in " ".join(problems)
    assert len(AuditLog(path).entries) == len(load(path)) == 3
    with open(tmp_path / "out.json", "w+", encoding="utf-8") as out:
        assert audit_verify_command(path, as_json=True, stdout=out) == 1
        out.seek(0)
        assert json.load(out)["intact"] is False


def test_a_log_read_while_an_entry_is_half_written_is_read_again(path, monkeypatch):
    with open(path, "rb") as fh:
        whole = fh.read()
    with open(path, "wb") as fh:
        fh.write(whole[:-40])
    real = audit.verify

    def finishes_the_write(entries, **kwargs):
        with open(path, "wb") as fh:
            fh.write(whole)
        return real(entries, **kwargs)

    monkeypatch.setattr(audit, "verify", finishes_the_write)
    assert verify_file(path) == (True, [])


@pytest.mark.skipif(sys.platform == "win32", reason="Windows gives no handle on a directory")
def test_a_new_synced_log_syncs_its_directory_once(tmp_path, monkeypatch):
    synced = []
    monkeypatch.setattr(audit, "_sync_directory", synced.append)
    log = AuditLog(str(tmp_path / "audit.jsonl"), fsync=True)
    log.append(VERDICT)
    log.append(VERDICT)
    assert synced == [str(tmp_path)]


@pytest.mark.parametrize("interruption", [KeyboardInterrupt, SystemExit])
def test_an_append_that_is_interrupted_leaves_the_log_to_the_next_writer(
    path, monkeypatch, interruption
):
    """A signal handler that exits can land anywhere, and the shutdown code may append again.

    A handle left open keeps the log locked, or writes its entry after the next writer's."""

    class Interrupted(io.BufferedRandom):
        flushed = False

        def flush(self):
            if not self.flushed:
                self.flushed = True
                raise interruption
            super().flush()

    def opened(name, mode="r", opener=None, **kwargs):
        if mode == "ab+":
            return Interrupted(io.FileIO(name, mode, opener=opener))
        return open(name, mode, opener=opener, **kwargs)

    log = AuditLog(path)
    monkeypatch.setattr(audit, "open", opened, raising=False)
    try:
        log.append(VERDICT)
        kept = None
    except interruption as exc:
        kept = exc  # its traceback holds the append's frame, and the file in it
    assert kept is not None
    monkeypatch.undo()
    again = threading.Thread(target=AuditLog(path).append, args=(VERDICT,), daemon=True)
    again.start()
    again.join(20)
    assert not again.is_alive(), "the log is still locked"
    del kept
    gc.collect()
    assert verify_file(path) == (True, [])
    assert len(load(path)) == 5


def test_an_interrupt_as_the_file_closes_reaches_the_caller(path, monkeypatch):
    class Interrupted(io.BufferedRandom):
        def close(self):
            was_open = not self.closed
            super().close()
            if was_open:
                raise SystemExit

    def opened(name, mode="r", opener=None, **kwargs):
        if mode == "ab+":
            return Interrupted(io.FileIO(name, mode, opener=opener))
        return open(name, mode, opener=opener, **kwargs)

    monkeypatch.setattr(audit, "open", opened, raising=False)
    with pytest.raises(SystemExit):
        AuditLog(path).append(VERDICT)
    monkeypatch.undo()
    assert verify_file(path) == (True, []) and len(load(path)) == 4


def test_a_correction_names_its_entry_where_the_log_was_renamed_in_between(tmp_path):
    """Both files start at 0, so the number alone would make the correction name itself."""
    path, rotated = tmp_path / "audit.jsonl", tmp_path / "audit.1.jsonl"

    class RotatesAndFails:
        def write(self, entry):
            path.rename(rotated)
            raise OSError("down")

    log = AuditLog(str(path), sinks=[RotatesAndFails()])
    assert decide("t", {}, lambda tool, args: [], audit=log, surface="app")[0] == "deny"
    (first,), (correction,) = load(str(rotated)), load(str(path))
    assert first["action"]["decision"] != "deny" and correction["action"]["decision"] == "deny"
    assert correction["action"]["supersedes_hash"] == first["hash"] != correction["hash"]
    assert verify_file(str(rotated)) == verify_file(str(path)) == (True, [])
