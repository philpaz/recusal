"""The PowerShell reader with what it keeps (a command's walk, the names a set of texts
spells) read beside the same reader keeping nothing, on the same line, names and budget.

The reader keeps a command's walk (:meth:`recusal._powershell._Names.walked`) and the
names each set of texts spells (:meth:`~recusal._powershell._Names.spelled_by`), so a long
line is read once over, not once per command. Each is right only while what it is kept
by holds everything its answer depends on: two reviews found a kept answer shared by two
commands that differ in what the key left out (the folder a move reads for; the parts
looked up, counted apart for each). Here every line is read twice, as shipped and with
both taken afresh each time (`walk`, `spelled_out`, what the reader did before keeping
either), and the two must agree on the names written, on refusing, and on the steps left:
at the whole budget, at exactly what the line takes, one step short, and half. And the
gate itself, which gives the reader what it works out and lists, must judge every line
of the PowerShell review the same both ways, in a home folder and a project of decoys."""

import itertools
import json
from pathlib import Path

import pytest

from recusal import _credentials, _powershell
from recusal.deny_list import deny_list_policy

#: names a policy may protect: the credential set, names of one part (where a move's
#: index of parts on the way and the index of whole names are one), and mixed
NAMES = {
    "credentials": _credentials.NEEDLES,
    "one name of one part": ("hooks.json",),
    "two names of one part": (".netrc", "_netrc"),
    "a name of one part, short": ("abc",),
    "one part and two": ("hooks.json", ".git/hooks"),
}

#: the lines the reviews found, kept as written
FOUND = [
    "cd .ssh id_rsa; cd$x .ssh id_rsa",
    "cd$x .ssh id_rsa; cd .ssh id_rsa",
    "cd id_ rsa; cd$x id_ rsa",
    "cd$x id_ rsa; cd id_ rsa",
    "cd$x id_rsa key.pem .; cd id_rsa key.pem .",
    '$x = "cd"; & $x cd hooks.json; cd hooks.json',
    '$x = "cd"; cd hooks.json; & $x cd hooks.json',
    "$x cd; cd",
    "gci .ssh | gci ~ | f",
    "function f { gci ~ }; f | % Name | f | % Name",
    "$a = $a + 'id_rsa' | gci .ssh",
    "$a = gci ~ | % Name | % { $a + '.npmrc' }",
    # and the shapes each kept walk must not lead on through
    "$d = '~\\.ssh'; gci $d | % Name | % { gc $_ } | % Length",
    "gci ~ | % { $n = $_.Name; gc $n } | % { $_ }",
    "$a = gci ~; $a | % { $b = $_ }; $b | % { $a }",
    "gci ~ | % Name | " * 40,
]


def _lines():
    words = ["hooks.json", "abc", ".netrc", ".ssh", "id_rsa", ".git", "hooks", "cd", "."]
    first = ["cd", "sl", "pushd", "gc", "cd$x", "& $x cd", "gci"]
    out = list(FOUND)
    for a, b in itertools.product(first, repeat=2):
        for w in words:
            out.append(f'$x = "cd"; {a} {w}; {b} {w}')
            out.append(f"{a} {w} | {b} {w}")
    for w, v in itertools.permutations(words[:6], 2):
        out += [
            f"function f {{ gci {w} }}; f | % Name | cd {v} | f",
            f"$d = '{w}'; cd $d; gc {v}; cd$x $d {v}",
            f"gci {w} | % {{ cd $_; gc {v} }} | % {{ $_ + '{v}' }}",
            f"cd {w}; " * 3 + f"gc {v} | gc {w} | sl {v}",
            # a stage that reads a variable the line sets
            f"$d = '~\\{w}'; gci $d | % Name | % {{ gc $_ }} | % Length | gc {v}",
            f"$d = '{v}'; gci {w} | % {{ $d }} | gc $d | % Name",
            # a block's own variable
            f"gci {w} | % {{ $n = $_.Name; gc $n }} | % {{ $_ }} | gc {v}",
            f"gci ~ | % {{ $n = $_ + '{v}' }} | % {{ gc $n }} | cd {w}",
            # a pipe that comes back, and a stage fed more than once
            f"$a = gci {w}; $a | % {{ $b = $_ }}; $b | % {{ $a + '{v}' }}",
            f"$a = gci {w} | % Name; $a | gc; '{v}' | % {{ $a }} | gc",
            # the same texts, given whole or through a pipe
            f"gc {w} {v}; '{w}' | gc {v}; gc {w} {v} | gc {w}",
            f"gci {w} | gc {v}; gci {v} | gc {w}; gc {w} {v}",
        ]
    return list(dict.fromkeys(out))


LINES = _lines()


def _read(line, needles, budget):
    left = [budget]
    try:
        out = _powershell.named(line, needles, budget=left)
    except _powershell.TooMuch:
        out = _powershell.TooMuch
    return out, left[0]


def _gathered_afresh(self, bag):
    # the walk taken whole every time, one step to each command it reaches, as the reader
    # counted before keeping walks; a copy handed out
    texts, sources, reached = self.walk(bag)
    self.budget[0] -= len(reached)
    if self.budget[0] < 0:
        self.budget[0] = -1
        raise _powershell.TooMuch
    return dict(texts), list(sources)


def _afresh(monkeypatch):
    monkeypatch.setattr(_powershell._Names, "gathered", _gathered_afresh)
    monkeypatch.setattr(_powershell._Names, "spelled_by", _powershell._Names.spelled_out)


@pytest.mark.parametrize("label", NAMES)
def test_a_line_read_with_what_the_reader_keeps_is_read_as_afresh(label, monkeypatch):
    needles = NAMES[label]
    whole = _powershell.MAX_STEPS
    differ = []
    for line in LINES:
        _afresh(monkeypatch)
        took = whole - _read(line, needles, whole)[1]
        budgets = sorted({whole, took, took - 1, took // 2} - {-1})
        afresh = [_read(line, needles, b) for b in budgets]
        monkeypatch.undo()
        shipped = [_read(line, needles, b) for b in budgets]
        if shipped != afresh:
            differ.append((line, budgets, shipped, afresh))
    assert differ == []


def test_the_lines_reach_the_shapes_the_reviews_found():
    assert set(FOUND) <= set(LINES)
    assert len(LINES) > 1000


#: every line of the PowerShell review (each run in Windows PowerShell 5.1), and this
#: file's own: the gate works out values (`('.co'+'dex')`) and lists folders for the reader
REVIEW = [
    case["line"]
    for case in json.loads(
        (Path(__file__).parent / "fixtures" / "powershell_review_cases.json").read_text("utf-8")
    )
]


@pytest.fixture
def decoys(tmp_path, monkeypatch):
    """A home folder and a project of this test's own, each holding decoys of the names
    the gate protects; nothing is read from the real home."""
    home, project = tmp_path / "home", tmp_path / "project"
    for box in (home, project):
        (box / ".codex").mkdir(parents=True)
        (box / ".git" / "hooks").mkdir(parents=True)
        for name in (".codex/hooks.json", ".codex/config.toml", ".git/hooks/pre-commit"):
            (box / name).write_text("decoy")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_rsa").write_text("decoy")
    (home / "AppData" / "Roaming").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    for name, _read_as in _credentials.MOVED:
        if name != "APPDATA":
            monkeypatch.delenv(name, raising=False)
    for name in ("HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(project)


def _judged(line):
    return [(f.check, f.message) for f in deny_list_policy()("Bash", {"command": line})]


@pytest.mark.parametrize("part", range(4))
def test_the_gate_judges_a_line_with_what_the_reader_keeps_as_afresh(decoys, part):
    differ = []
    for line in (REVIEW + LINES)[part::4]:
        shipped = _judged(line)
        with pytest.MonkeyPatch.context() as afresh:
            afresh.setattr(_powershell._Names, "gathered", _gathered_afresh)
            afresh.setattr(_powershell._Names, "spelled_by", _powershell._Names.spelled_out)
            if shipped != _judged(line):
                differ.append(line)
    assert differ == []
