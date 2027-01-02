"""A wildcard is compared with a folder's names once in a call, however many readings and copies of the
line ask it.

What is kept is the answer, by all it depends on: the folder and where it is read from, the
wildcard, and how the shell matches it. Asked again it takes as much of the line's budget as before,
so no line is refused or let through otherwise than if it had been asked anew. The rows count
comparisons, not seconds. No line here is run.
"""

import gc
import os
import weakref

import pytest

from recusal import _credentials, deny_list

HEAD = r"""cd garden
export COLOUR=green
BED=$(date +%j); PLOT=$BED/plot
cat > plant.py <<'SEED'
rows = open('bed.txt').read()
def sow(old, new):
    global rows
    rows = rows.replace(old, new)
"""
BODY = r"""LEAF = "$(date)`root`"; sow('$(ls)', "it's")
#: ``${`` holds a mark before its ``}``; a sum may too
  "\\"${{ leaf }}\\"", "`${{ stem }} a", "${{root} b}", "@'\\n$leaf\\n'@", "@\\"\\n$$\\n\\"@# c",
sow('''  if leaf[0] != "<" and dry(leaf):
''', '''  if sun and leaf[0] != "<" and dry(leaf):
''')
  "*.txt", "seed-?0*", '[a-m]*', "leaf\\*.md",
sow('''  if leaf[0] != "<" and dry(leaf):
''', '''  if sun and leaf[0] != "<" and dry(leaf):
''')
bed = "wet"# it isn't "dry
"""
END = r"""print(rows)
SEED
python3 plant.py > plot.txt
for herb in mint sage; do mkdir -p $herb; cp plot.txt $herb; done
for herb in mint sage; do (cd $herb; wc -l plot.txt; sort plot.txt | head -3); done
grep -c "$PLOT" plot.txt 2>&1 | grep -v none | tail -1"""
#: a script written by a here-document, full of quotes and wildcards: it has a plain copy
#: (`deny_list._plainer`), and each of its readings asks the wildcards of the folder it moves into
SCRIPT = HEAD + BODY * 6 + END
LINES = {
    "a script": HEAD + BODY * 2 + END,
    "a name with a quote": "cd garden; ls *.txt seed-?0* \"$(date)\"; echo ${a'b} '[a-m]*'",
    "a comment": 'cd garden; ls *.txt "seed"# it\'s [a-m]*\nls seed-?0*',
}


@pytest.fixture
def garden(tmp_path, monkeypatch):
    """A folder with others in it, one of them of many names, and a home that is not there."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH", "CODEX_HOME"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    for name in ("_READ_SECONDS", "_JUDGE_SECONDS"):  # what is asked here is no time
        monkeypatch.setattr(deny_list, name, float("inf"))
    (tmp_path / "work" / "garden").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "work")
    return tmp_path / "work" / "garden"


def fill(folder, count):
    for number in range(count):
        (folder / f"seed-{number:04}.txt").touch()


@pytest.fixture
def compared(monkeypatch):
    """Each name a wildcard is compared with."""
    asked = []
    real = deny_list.fnmatch.fnmatch

    def told(name, pattern):
        asked.append((name, pattern))
        return real(name, pattern)

    monkeypatch.setattr(deny_list.fnmatch, "fnmatch", told)
    return asked


def refused(line):
    policy = deny_list.deny_list_policy()
    return {f.check for f in policy("Bash", {"command": line}) if not f.passed}


@pytest.mark.parametrize("name", LINES)
def test_a_copy_asks_only_what_it_names_anew(garden, compared, monkeypatch, name):
    fill(garden, 30)
    line = LINES[name]
    assert deny_list._plainer(line), "the set-up"
    refused(line)
    with_a_copy = list(compared)
    compared.clear()
    monkeypatch.setattr(deny_list, "_plainer", lambda text: [])
    refused(line)
    without = list(compared)
    assert without, "the set-up"
    anew = set(with_a_copy) - set(without)
    assert len(with_a_copy) <= len(without) + len(anew)


def test_a_long_script_beside_a_full_folder_passes(garden, compared, monkeypatch):
    """Up to 0.23.2 it passed in half the time a call has to read from disk; the copy asked it all
    once more."""
    fill(garden, 500)
    assert 3000 < len(SCRIPT) < deny_list._MAX_CMD_LEN and deny_list._plainer(SCRIPT), "the set-up"
    folded = []
    real = deny_list._one_folder
    monkeypatch.setattr(deny_list, "_one_folder", lambda s: folded.append(s) or real(s))
    assert refused(SCRIPT) == set()
    # the same name and wildcard once for a file and once for a folder, and in two folders
    assert len(compared) <= 4 * len(set(compared))
    # and whether a name found is a protected one is worked out once for each
    assert len(folded) <= 4 * len(set(folded))


# --- what an answer is kept by ----------------------------------------------------------------------


@pytest.fixture
def call():
    made = deny_list._Call((), lambda *asked: ())
    token = deny_list._CALL.set(made)
    yield made
    deny_list._CALL.reset(token)


def ask(pattern, dot_names=False, no_case=False):
    """What a reading of its own is answered, and what it took of its budget."""
    line = deny_list._line_budget()
    before = line["budget"][:3]
    found = deny_list._bounded_glob(pattern, line["budget"], line["listed"], dot_names, no_case)
    return found, [then - now for then, now in zip(before, line["budget"])]


def test_every_way_of_asking_has_its_own_answer(garden, monkeypatch, call):
    """Each question is asked twice in one call, in turn with those it could be taken for, and
    answered as it is with nothing kept."""
    for folder in ("a", "b", "a/Low", "a/lower", "b/Lone"):
        (garden / folder).mkdir()
    for file in ("a/Lead", "a/leaf", "a/.leek", "b/leek", "b/.Lime"):
        (garden / file).touch()
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)  # as it is but on Windows
    questions = [
        (pattern, dot_names, no_case)
        for pattern in (
            *("garden/a/l*", "garden/b/l*", "garden/a/L*", "garden/a/l*/", "garden/a/*"),
            *("garden/a/.l*", "garden/*/l*", "garden/a/[!l]*", "garden/a/[^l]*"),
        )
        for dot_names in (False, True)
        for no_case in (False, True)
    ]
    both = [ask(*question) for question in questions + questions]
    assert both[: len(questions)] == both[len(questions) :]
    with_a_call = both[: len(questions)]
    token = deny_list._CALL.set(None)
    try:
        alone = [ask(*question) for question in questions]
    finally:
        deny_list._CALL.reset(token)
    assert with_a_call == alone  # the names, and what they took of the budget
    assert len({tuple(found) for found, _took in alone}) > 5, "the set-up"


def test_a_folder_is_the_one_it_is_read_from(garden, monkeypatch, call):
    for place, name in (("a", "one.txt"), ("b", "two.txt")):
        (garden / place / "same").mkdir(parents=True)
        (garden / place / "same" / name).touch()
    found = []
    for place in ("a", "b", "a"):
        monkeypatch.chdir(garden / place)
        found.append(ask("same/*.txt")[0])
    assert found == [["same/one.txt"], ["same/two.txt"], ["same/one.txt"]]


def test_where_the_working_folder_cannot_be_read_nothing_is_kept(garden, monkeypatch, call):
    fill(garden, 3)

    def gone():
        raise FileNotFoundError

    pattern = garden.as_posix() + "/seed-*"
    with monkeypatch.context() as patch:
        patch.setattr(os, "getcwd", gone)
        assert len(ask(pattern)[0]) == 3
    assert not call.folders and not call.matched


@pytest.mark.parametrize("limit", ["_MAX_MATCHES", "_MAX_ENTRIES"])
def test_a_kept_answer_takes_as_much_of_the_budget(garden, monkeypatch, call, limit):
    """A line past the names it may ask of is refused by each of its readings as before."""
    fill(garden, 20)
    assert ask("garden/seed-*")[1] == ask("garden/seed-*")[1] == [21, 20, 0]
    monkeypatch.setattr(deny_list, limit, 19)
    with pytest.raises(deny_list._TooManyNames):
        ask("garden/seed-*")


def test_nothing_is_kept_past_the_call(garden, compared, monkeypatch):
    fill(garden, 10)
    made = []
    real = deny_list._Call

    class Told(real):
        def __init__(self, *given, **named):
            super().__init__(*given, **named)
            made.append(weakref.ref(self))

    monkeypatch.setattr(deny_list, "_Call", Told)
    counts = []
    for count in (10, 10, 11):
        fill(garden, count)
        compared.clear()
        assert refused("ls garden/seed-*") == set()
        counts.append(len(compared))
    assert counts[0] == counts[1] < counts[2]
    gc.collect()
    assert made and all(call() is None for call in made)
    assert deny_list._CALL.get() is None
