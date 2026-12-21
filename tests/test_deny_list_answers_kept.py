"""Two things the gate works out once in a call and then gives again: what a line nested in
another names (``recusal/_credentials.py``), and the copies a line's loops make, which both
readers of credential stores are given (``deny_list.py``). Neither may change what a call is
refused for, the steps counted, or a letter of what a reader is given. Compared here over
lines of loops, moves and nested lines, with each kept and with none kept. No line here is
run and no store is opened."""

import hashlib
import itertools
import os

import pytest

from recusal import _credentials, _credentials_0230, deny_list
from recusal.deny_list import deny_list_policy

#: what a nested line holds: from one folder the first names a store, from another the next
HELD = [
    "cat ../.npmrc",
    "cat ../../.npmrc",
    "cat .aws/credentials",
    "cp -r ../bob /tmp/out",
    "cat $f/config",
    "npm test",
]
NESTED = ['echo "$({})"', "bash -c '{}'", 'x="$({})"; echo "$x"', "({})", "eval '{}'"]
#: each holds the same nested line more than once, from one folder or from several
AROUND = [
    "for a in 1 2 3; do for b in x y; do {0}; done; done",
    "cd src; {0}; cd ..; {0}",
    "cd src && {0}; cd ~ && {0}; cd ~/proj/src/a; {0}",
    "for f in .ssh src; do {0}; done; {0}",
    "cd src; make; cd ..; cd ..; {0}; {0}",
    "foreach ($f in 'a', 'b') {{ {0} }}; {0}",
    "export CDPATH=/home; cd me; {0}; {0}",
]
LINES = [
    around.format(nested.format(held))
    for around, nested, held in itertools.product(AROUND, NESTED, HELD)
]
#: and the same nested line where it names two things: from a folder a function may have
#: gone to, then has; and with a loop's name, in the line as written and in each copy
TWICE = [
    ("up() {{ cd ..; }}; {0}; up; {0}", "cp -r ../me /tmp/out", "home"),
    ("for f in a b; do echo $f; done; {0}", "cat ~/$f/config", "kube"),
]
LINES += [around.format(nested.format(held)) for around, held, _ in TWICE for nested in NESTED]


@pytest.fixture
def judge(tmp_path, monkeypatch):
    """A call judged from ``folder`` below the home folder: each finding whole, the steps
    counted for each line, and every text each reader is given, in order."""
    for name in (*(n for n, _ in _credentials.MOVED), "CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    home = "/home/me"
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, home)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.setattr(deny_list, "_READ_SECONDS", float("inf"))
    monkeypatch.setattr(deny_list, "_JUDGE_SECONDS", float("inf"))
    seen = {}

    for reader in (_credentials, _credentials_0230):

        def named(text, *args, _read=reader.named_as_written, _name=reader.__name__, **kwargs):
            seen["texts"].append((_name, text, args[1], tuple(args[3]), args[4]))
            return _read(text, *args, **kwargs)

        monkeypatch.setattr(reader, "named_as_written", named)
    counted = _credentials.counted_work

    class Counted:
        def __enter__(self):
            self.real = counted()
            self.work = self.real.__enter__()
            return self.work

        def __exit__(self, *error):
            seen["steps"].append(self.work[0])
            seen["answers"] = max(seen["answers"], len(_credentials._ANSWERS.get()))
            return self.real.__exit__(*error)

    monkeypatch.setattr(_credentials, "counted_work", Counted)

    def judged(line, tool="Bash", folder="/proj"):
        seen.update(texts=[], steps=[], answers=0)
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: home + folder)
            findings = [repr(f) for f in deny_list_policy()(tool, {"command": line})]
        return findings, list(seen["steps"]), list(seen["texts"])

    judged.seen = seen
    return judged


@pytest.mark.parametrize("folder", ["", "/proj", "/proj/src"])
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_an_answer_kept_is_the_one_reading_it_again_gives(judge, monkeypatch, tool, folder):
    given = 0
    for line in LINES:
        with_it = judge(line, tool, folder)
        given += judge.seen["answers"] > 0
        with monkeypatch.context() as none:
            none.setattr(_credentials, "MAX_ANSWERS", 0)
            assert judge(line, tool, folder) == with_it, line
            assert judge.seen["answers"] == 0
    assert given > len(LINES) // 2  # the comparison is of answers that were kept


@pytest.mark.parametrize(("around", "held", "store"), TWICE)
@pytest.mark.parametrize("nested", NESTED[:2])
def test_an_answer_is_kept_for_what_it_was_asked(judge, around, held, store, nested):
    findings = judge(around.format(nested.format(held)))[0]
    assert len(findings) == 1 and f"'{store}'" in findings[0]


def test_the_answers_kept_are_bounded_and_dropped_with_the_line(judge, monkeypatch):
    nested = "; ".join(f'echo "$(cat f{n}; cat ../x{n})"' for n in range(40))
    whole = judge(nested)
    assert judge.seen["answers"] >= 40 and _credentials._ANSWERS.get() is None
    assert _credentials.MAX_ANSWERS == 1024
    monkeypatch.setattr(_credentials, "MAX_ANSWERS", 7)
    assert judge(nested) == whole and judge.seen["answers"] == 7


def test_a_nested_line_read_again_counts_its_steps_again(judge, monkeypatch):
    # so a line is refused as too much work exactly where it was before an answer was kept
    line = "; ".join(['echo "$(cd a; cd b; cat ../x)"'] * 20)
    with monkeypatch.context() as none:
        none.setattr(_credentials, "MAX_ANSWERS", 0)
        steps = max(judge(line)[1])
        none.setattr(_credentials, "WORK_BUDGET", steps - 1)
        read_again = judge(line)[0]
    assert len(read_again) == 1 and "too_much_work" in read_again[0]
    assert judge(line)[0] == [] and judge.seen["answers"] > 0
    monkeypatch.setattr(_credentials, "WORK_BUDGET", steps - 1)
    assert judge(line)[0] == read_again


@pytest.mark.parametrize("folder", ["", "/proj"])
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_the_second_reader_is_given_what_it_would_have_made_itself(
    judge, monkeypatch, tool, folder
):
    digest = {True: hashlib.sha256(), False: hashlib.sha256()}
    for line in LINES:
        for kept in (True, False):
            with monkeypatch.context() as none:
                if not kept:
                    none.setattr(deny_list, "_MADE_LETTERS", -1)
                findings, steps, texts = judge(line, tool, folder)
            digest[kept].update(repr((findings, steps, texts)).encode())
        assert digest[True].digest() == digest[False].digest(), line


def test_the_copies_are_made_once_for_both_readers_and_again_for_the_next_call(judge, monkeypatch):
    made = []
    copies = deny_list._loop_words

    def making(text, *args, **kwargs):
        made.append(text)
        return copies(text, *args, **kwargs)

    monkeypatch.setattr(deny_list, "_loop_words", making)
    line = "for f in a b; do echo $f; done"
    policy = deny_list_policy()
    judge.seen.update(texts=[], steps=[], answers=0)
    policy("Bash", {"command": line})
    once = made.count(line)
    policy("Bash", {"command": line})
    assert made.count(line) == 2 * once  # nothing is kept past the call
    made.clear()
    monkeypatch.setattr(deny_list, "_MADE_LETTERS", 0)
    policy("Bash", {"command": line})
    assert made.count(line) == once + 1  # too long to keep: the second reader makes its own
