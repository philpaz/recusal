"""Generated file endings preserve audit records or refuse without changing bytes."""

import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from recusal import AuditFramingError, AuditLog, compute_verdict
from recusal.__main__ import audit_repair_command, audit_verify_command
from recusal.audit import load, verify_file

DETERMINISTIC = settings(derandomize=True, max_examples=150)
VERDICT = compute_verdict([])


def _record(label):
    entry = AuditLog().append(VERDICT, action={"label": label}, timestamp="2026-01-01T00:00:00")
    return json.dumps(entry, ensure_ascii=True).encode("utf-8")


def _parsed_lines(raw):
    parsed = []
    for line in raw.split(b"\n"):
        try:
            parsed.append(json.loads(line.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            pass
    return parsed


def _tail_must_refuse(before):
    # Predict the outcome from the file's final bytes, independently of append().
    fragment = before.rsplit(b"\n", 1)[-1]
    try:
        for piece in fragment.split(b"\r"):  # a carriage return ends a line too
            text = piece.decode("utf-8").strip()
            if text:
                json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return True
    return False


def _assert_append_boundary(before, resume):
    expects_refusal = _tail_must_refuse(before)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        path.write_bytes(before)
        log = AuditLog(str(path), resume=resume)
        try:
            appended = log.append(VERDICT, action={"label": "new"})
        except AuditFramingError as error:
            assert expects_refusal
            assert path.read_bytes() == before
            fragment = before.rsplit(b"\n", 1)[-1]
            assert error.offset == len(before) - len(fragment)
            assert error.length == len(fragment)
            return

        assert not expects_refusal
        after = path.read_bytes()
        assert after.startswith(before)
        assert after.endswith(b"\n")
        separator = os.linesep.encode("ascii") if before and not before.endswith(b"\n") else b""
        added = after[len(before) :]
        assert added.startswith(separator)
        new_line = added[len(separator) :]
        assert len(new_line.splitlines()) == 1
        assert json.loads(new_line.decode("utf-8")) == appended
        assert _parsed_lines(after) == _parsed_lines(before) + [appended]


@DETERMINISTIC
@example(tail=b"\xff", terminated=False, crlf=False, resume="tail")
@example(tail=b"1", terminated=False, crlf=False, resume="tail")
@example(tail=b"null", terminated=False, crlf=False, resume="full")
@example(tail=b" \t\r", terminated=False, crlf=True, resume="full")
@example(tail=b"{" + b"x" * 65536, terminated=False, crlf=False, resume="tail")
@example(tail=b"x" * 65537, terminated=True, crlf=True, resume="full")
@given(
    tail=st.binary(max_size=1024),
    terminated=st.booleans(),
    crlf=st.booleans(),
    resume=st.sampled_from(["full", "tail"]),
)
def test_arbitrary_endings_never_fuse_or_rewrite_existing_records(tail, terminated, crlf, resume):
    newline = b"\r\n" if crlf else b"\n"
    before = _record("existing") + newline + tail + (newline if terminated else b"")
    _assert_append_boundary(before, resume)


@DETERMINISTIC
@given(
    label=st.text(max_size=100),
    newline=st.sampled_from([b"", b"\n", b"\r\n"]),
    resume=st.sampled_from(["full", "tail"]),
)
def test_complete_records_with_any_terminator_remain_readable(label, newline, resume):
    _assert_append_boundary(_record(label) + newline, resume)


@st.composite
def truncated_records(draw):
    record = _record(draw(st.text(max_size=100)))
    # The empty prefix is a valid empty file, not an interrupted record.
    offset = draw(st.integers(min_value=1, max_value=len(record) - 1))
    return record[:offset]


@DETERMINISTIC
@given(fragment=truncated_records(), resume=st.sampled_from(["full", "tail"]))
def test_every_nonempty_partial_record_refuses_without_a_write(fragment, resume):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        before = _record("existing") + b"\n" + fragment
        path.write_bytes(before)
        log = AuditLog(str(path), resume=resume)
        with pytest.raises(AuditFramingError) as raised:
            log.append(VERDICT)
        assert path.read_bytes() == before
        assert raised.value.offset == len(before) - len(fragment)
        assert raised.value.length == len(fragment)


@pytest.mark.parametrize("resume", ["full", "tail"])
def test_every_byte_offset_of_one_record_is_classified(resume):
    existing = _record("existing") + b"\n"
    record = _record("every offset")
    for offset in range(len(record) + 1):
        before = existing + record[:offset]
        # Empty and complete records append; every nonempty proper prefix refuses.
        assert _tail_must_refuse(before) == (0 < offset < len(record))
        _assert_append_boundary(before, resume)


@DETERMINISTIC
@given(resume=st.sampled_from(["full", "tail"]))
def test_complete_record_larger_than_the_tail_window_is_terminated(resume):
    _assert_append_boundary(_record("x" * 65537), resume)


@DETERMINISTIC
@given(resume=st.sampled_from(["full", "tail"]))
def test_empty_file_appends_without_a_spurious_separator(resume):
    _assert_append_boundary(b"", resume)


@DETERMINISTIC
@given(
    tail=st.binary(max_size=256).filter(lambda fragment: b"\n" not in fragment),
    terminated=st.booleans(),
    crlf=st.booleans(),
)
def test_repair_changes_only_the_incomplete_tail(tail, terminated, crlf):
    newline = b"\r\n" if crlf else b"\n"
    before = _record("repair") + newline + tail + (newline if terminated else b"")
    refuses = _tail_must_refuse(before)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        path.write_bytes(before)
        output = io.StringIO()
        result = audit_repair_command(str(path), as_json=True, stdout=output)
        payload = json.loads(output.getvalue())
        if refuses:
            assert result == 0
            assert payload["verification"] == "passed"
            assert payload["offset"] == before.rfind(b"\n") + 1
            assert Path(payload["backup"]).read_bytes() == before
            assert path.read_bytes() == before[: payload["offset"]]
            assert verify_file(str(path)) == (True, [])
        else:
            assert result == 1
            assert not payload["repaired"]
            assert payload["backup"] is None
            assert path.read_bytes() == before


ENDINGS = st.sampled_from([b"\n", b"\r\n", b"\r"])


@DETERMINISTIC
@example(endings=[b"\n", b"\r"], last=b"\n", resume="tail")  # the next entry forked the chain
@example(endings=[b"\r"], last=b"\r", resume="tail")  # the next append refused
@given(
    endings=st.lists(ENDINGS, max_size=6),
    last=st.sampled_from([b"", b"\n", b"\r\n", b"\r"]),
    resume=st.sampled_from(["full", "tail"]),
)
def test_a_log_that_verifies_takes_the_next_entry_and_still_verifies(endings, last, resume):
    """Every reader of a log ends a line in the same places, whatever its line endings."""
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        log = AuditLog(str(path))
        for _ in range(len(endings) + 1):
            log.append(VERDICT)
        records = [line for line in path.read_bytes().splitlines() if line]
        path.write_bytes(b"".join(r + e for r, e in zip(records, [*endings, last])))
        assert verify_file(str(path)) == (True, [])
        appended = AuditLog(str(path), resume=resume).append(VERDICT)
        assert appended["seq"] == len(records)
        assert verify_file(str(path), expected_head=(len(records) + 1, appended["hash"])) == (
            True,
            [],
        )


@DETERMINISTIC
@given(endings=st.lists(ENDINGS, min_size=1, max_size=4), cut=st.integers(min_value=1))
def test_a_record_cut_short_after_any_line_ending_still_refuses(endings, cut):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        log = AuditLog(str(path))
        for _ in range(len(endings) + 1):
            log.append(VERDICT)
        records = [line for line in path.read_bytes().splitlines() if line]
        last = records.pop()
        before = (
            b"".join(r + e for r, e in zip(records, endings)) + last[: 1 + cut % (len(last) - 1)]
        )
        path.write_bytes(before)
        with pytest.raises(AuditFramingError):
            AuditLog(str(path), resume="tail").append(VERDICT)
        assert path.read_bytes() == before


#: What may sit between or inside lines: every kind of space one reader strips and another
#: might not, other endings, and lines some readers can read and others cannot.
NOISE = st.sampled_from(
    [
        b"",
        b" ",
        b"\t",
        b"\x0b",
        b"\x0c",
        b"\x1c",
        b"\x1f",
        b"\xc2\x85",
        b"\xc2\xa0",
        b"\xe2\x80\xa8",
        b"\x00",
        b"\xff",
        b"\xef\xbb\xbf",
        b"null",
        b"1",
        b'{"seq": 1, "seq": 0}',
        b'{"n": ' + b"9" * 5000 + b"}",
        b"[" * 200_000 + b"]" * 200_000,
        b'{"seq": 0, "timest',
    ]
)


@DETERMINISTIC
@example(
    pieces=[(b"", b"\xc2\xa0", b"\n")], resume="tail"
)  # verified, then the next entry forked it
@given(
    pieces=st.lists(st.tuples(NOISE, NOISE, ENDINGS), min_size=1, max_size=4),
    resume=st.sampled_from(["full", "tail"]),
)
def test_every_reader_and_writer_gives_one_answer(pieces, resume):
    """Whatever surrounds the records, a log that verifies is extended and still verifies, and
    no reader raises on one that does not."""
    with TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        log = AuditLog(str(path))
        for _ in pieces:
            log.append(VERDICT)
        records = [line for line in path.read_bytes().splitlines() if line]
        before = b"".join(a + r + b + end for r, (a, b, end) in zip(records, pieces))
        path.write_bytes(before)
        intact, _ = verify_file(str(path))
        assert intact is (audit_verify_command(str(path), stdout=io.StringIO()) == 0)
        assert not intact or [e["seq"] for e in load(str(path))] == list(range(len(pieces)))
        reopened = AuditLog(str(path), resume=resume)
        try:
            appended = reopened.append(VERDICT)
        except AuditFramingError:
            assert not intact and path.read_bytes() == before
        else:
            assert path.read_bytes().startswith(before)
            assert verify_file(str(path))[0] is intact
            assert not intact or appended["seq"] == len(pieces)
        assert audit_repair_command(str(path), stdout=io.StringIO()) in (0, 1)
        assert not intact or path.read_bytes().startswith(before)
