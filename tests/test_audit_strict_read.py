"""The strict reader that returns what it judged (recusal.audit._read_strict): one read of the
file's bytes, the entries parsed from those bytes, and the verdict ``verify_file`` gives, so a
caller (delivery, the verifier) never builds on a second, tolerant read. ``verify_file`` and
``audit verify`` are unchanged; these tests hold the two readers to the same verdict."""

import hashlib

import pytest

from recusal import audit
from recusal.audit import AuditLog, _read_strict, _unreadable, load, verify_file
from recusal.evidence import Finding, compute_verdict

PASS = compute_verdict([Finding.ok("ok")])


def _log(tmp_path, n=3):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for i in range(n):
        log.append(PASS, action={"call": i})
    return path


def test_one_read_gives_the_bytes_the_entries_and_the_verdict(tmp_path):
    path = _log(tmp_path)
    read = _read_strict(str(path))
    assert read.data == path.read_bytes()
    assert read.entries == load(str(path))
    assert (read.intact, read.problems) == verify_file(str(path)) == (True, [])
    assert hashlib.sha256(read.data).hexdigest() == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    "damage",
    [
        lambda b: b.replace(b'"call": 1', b'"call": 7'),  # an edited entry
        lambda b: b + b"{not json\n",  # an unreadable line
        lambda b: b + b'{"a": 1, "a": 2}\n',  # a key named twice
        lambda b: b.split(b"\n", 1)[1],  # the first entry gone
    ],
)
def test_the_verdict_is_verify_file_s(tmp_path, damage):
    path = _log(tmp_path)
    path.write_bytes(damage(path.read_bytes()))
    read = _read_strict(str(path))
    assert read.intact is False
    assert (read.intact, read.problems) == verify_file(str(path))


def test_what_cannot_be_read_raises_and_has_verify_file_s_words(tmp_path):
    absent = str(tmp_path / "absent.jsonl")
    with pytest.raises(FileNotFoundError) as missing:
        _read_strict(absent)
    assert verify_file(absent) == (False, [_unreadable(absent, missing.value)])
    assert "a missing log is not an intact log" in _unreadable(absent, missing.value)
    path = _log(tmp_path)
    path.write_bytes(path.read_bytes() + b"\xff\xfe\n")
    with pytest.raises(UnicodeDecodeError) as bad:
        _read_strict(str(path))
    assert verify_file(str(path)) == (False, [_unreadable(str(path), bad.value)])
    assert _unreadable(str(path), bad.value).startswith("cannot read audit log at ")


def test_a_log_completed_while_it_was_read_is_read_again(tmp_path, monkeypatch):
    path = _log(tmp_path)
    whole = path.read_bytes()
    path.write_bytes(whole[:-20])  # the last entry half written
    parse = audit._parse_strictly
    reads = []

    def then_finished(lines):
        result = parse(lines)
        reads.append(len(result[0]))
        if len(reads) == 1:
            path.write_bytes(whole)  # the writer finishes the entry
        return result

    monkeypatch.setattr(audit, "_parse_strictly", then_finished)
    read = _read_strict(str(path))
    assert reads == [2, 3]
    assert read.intact and read.data == whole and len(read.entries) == 3


def test_an_intact_read_is_final_even_if_the_log_grows_after_it(tmp_path, monkeypatch):
    path = _log(tmp_path)
    first = path.read_bytes()
    parse = audit._parse_strictly
    reads = []

    def then_appended(lines):
        result = parse(lines)
        reads.append(1)
        AuditLog(str(path)).append(PASS, action={"call": "later"})
        return result

    monkeypatch.setattr(audit, "_parse_strictly", then_appended)
    read = _read_strict(str(path))
    assert len(reads) == 1 and read.intact
    assert read.data == first and len(read.entries) == 3  # the length that was judged
    assert len(path.read_bytes()) > len(first)


def test_a_log_damaged_for_good_is_read_at_most_three_times(tmp_path, monkeypatch):
    path = _log(tmp_path)
    parse = audit._parse_strictly
    reads = []

    def growing(lines):
        result = parse(lines)
        reads.append(1)
        with open(path, "ab") as f:
            f.write(b"{not json\n")  # every read finds more damage
        return result

    path.write_bytes(path.read_bytes() + b"{not json\n")
    monkeypatch.setattr(audit, "_parse_strictly", growing)
    assert _read_strict(str(path)).intact is False
    assert len(reads) == 3
