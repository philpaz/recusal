"""One audit log through any sequence of what happens to one.

Two writers, entries cut short, interrupts at each step of a write, sinks that fail or rename the
log as they do, repairs and changed line endings, in any order. After every step each file that was
the log verifies, and holds each entry its caller was told of, once and in order.
"""

import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import recusal.audit as audit
from recusal import AuditLog, compute_verdict, decide
from recusal.__main__ import audit_repair_command
from recusal.audit import AuditFramingError, load, verify_file

VERDICT = compute_verdict([])
WRITER = st.integers(min_value=0, max_value=1)
STEPS = st.one_of(
    st.tuples(st.just("append"), WRITER),
    st.tuples(st.just("reopen"), WRITER, st.sampled_from(["full", "tail"])),
    st.tuples(st.just("rename")),
    st.tuples(st.just("torn"), WRITER, st.integers(min_value=1, max_value=200)),
    st.tuples(
        st.just("endings"),
        st.lists(st.sampled_from([b"\n", b"\r\n", b"\r"]), min_size=1, max_size=4),
        st.booleans(),
    ),
    st.tuples(
        st.just("interrupt"),
        WRITER,
        st.sampled_from(["write", "flush", "close"]),
        st.booleans(),
        st.sampled_from([KeyboardInterrupt, SystemExit, OSError]),
    ),
    st.tuples(st.just("sink"), WRITER, st.booleans()),
)


class Log:
    """The log under test, and what its callers were told."""

    def __init__(self, directory):
        self.directory, self.path = directory, directory / "audit.jsonl"
        self.writers = [AuditLog(str(self.path)), AuditLog(str(self.path), resume="tail")]
        self.number = 0
        self.told = []  # numbers every caller was given
        self.unknown = set()  # numbers of appends that raised: on record once, or not at all
        self.renamed = []  # (path, bytes) of each file the log was
        self.held = None  # an interrupt, until the next step ends: it holds what it interrupted

    def append(self, writer):
        self.number += 1
        self.writers[writer].append(VERDICT, action={"n": self.number})
        self.told.append(self.number)

    def reopen(self, writer, resume):
        self.writers[writer] = AuditLog(str(self.path), resume=resume)

    def rename(self):
        if self.path.exists():
            target = self.directory / f"audit.{len(self.renamed)}.jsonl"
            self.path.rename(target)
            self.renamed.append((target, target.read_bytes()))

    def torn(self, writer, cut):
        """A writer killed partway: every append refuses until the log is repaired."""
        if not (self.path.exists() and load(str(self.path))):
            return
        before = self.path.read_bytes()
        last = [line for line in before.splitlines() if line][-1]
        if before[-1:] not in b"\r\n":
            return  # its last record has no line end: what follows would be joined to it
        self.path.write_bytes(before + last[: min(cut, len(last) - 1)])
        with pytest.raises(AuditFramingError):
            self.writers[writer].append(VERDICT)
        out = io.StringIO()
        assert audit_repair_command(str(self.path), stdout=out) == 0, out.getvalue()
        assert self.path.read_bytes() == before
        for backup in self.directory.glob("*.damaged"):
            backup.unlink()

    def endings(self, endings, last):
        """The file copied by something that changes line ends, or drops the last one."""
        if self.path.exists():
            lines = [line for line in self.path.read_bytes().splitlines() if line]
            ends = [endings[i % len(endings)] for i in range(len(lines))]
            if ends and not last:
                ends[-1] = b""
            self.path.write_bytes(b"".join(map(bytes.__add__, lines, ends)))

    def interrupt(self, writer, step, after, error):
        armed = [True]

        def method(name):
            def call(fh, *args):
                inner = getattr(io.BufferedRandom, name)
                if name != step or not armed[0] or fh.closed:
                    return inner(fh, *args)
                armed[0] = False
                if after:
                    inner(fh, *args)
                raise error("interrupted")

            return call

        handle = type(
            "Handle", (io.BufferedRandom,), {n: method(n) for n in ("write", "flush", "close")}
        )

        asked = []

        def opened(name, mode="r", opener=None, **kwargs):
            asked.append(mode)
            if mode == "ab+":
                return handle(io.FileIO(name, mode, opener=opener))
            return open(name, mode, opener=opener, **kwargs)

        self.number += 1
        with mock.patch.object(audit, "open", opened, create=True):
            try:
                self.writers[writer].append(VERDICT, action={"n": self.number})
            except (KeyboardInterrupt, SystemExit, OSError) as exc:
                self.held = exc
                self.unknown.add(self.number)
            else:
                self.told.append(self.number)
        assert "ab+" in asked, "the log was opened by another name, and nothing was interrupted"

    def sink(self, writer, renames):
        """The sink fails, so the caller is told deny. The record says so, wherever it is."""
        log = self

        class Fails:
            def write(self, entry):
                if renames:
                    log.rename()
                raise OSError("down")

        failing = AuditLog(str(self.path), resume="tail", sinks=[Fails()])
        assert decide("t", {}, lambda tool, args: [], audit=failing, surface="app")[0] == "deny"
        correction = load(str(self.path))[-1]["action"]
        named = [e for e in self.entries() if e["hash"] == correction["supersedes_hash"]]
        assert correction["decision"] == "deny"
        assert {e["action"]["decision"] for e in named} == {"defer"}

    def files(self):
        return [path for path, _ in self.renamed] + ([self.path] if self.path.exists() else [])

    def entries(self):
        return [entry for path in self.files() for entry in load(str(path))]

    def check(self):
        for path, before in self.renamed:
            assert path.read_bytes() == before, "a file that is no longer the log was written to"
        for path in self.files():
            assert verify_file(str(path)) == (True, []), path.read_bytes()
        numbers = [e["action"]["n"] for e in self.entries() if "n" in (e["action"] or {})]
        assert numbers == sorted(set(numbers))
        assert set(self.told) <= set(numbers) <= set(self.told) | self.unknown


@settings(derandomize=True, deadline=None, max_examples=300)
@given(steps=st.lists(STEPS, min_size=1, max_size=12))
def test_any_sequence_leaves_every_log_whole(steps):
    with TemporaryDirectory() as directory:
        log = Log(Path(directory))
        for name, *args in steps:
            getattr(log, name)(*args)
            if name != "interrupt":
                log.held = None
            log.check()
        log.append(0)
        log.held = None
        log.check()
        assert json.loads(log.path.read_bytes().splitlines()[-1])["action"]["n"] == log.number
