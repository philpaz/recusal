"""The pattern for a move or a removal of a control folder (``deny_list._CONTROL_DIR_OP``) is
asked only of a text that holds one of the words it cannot match without
(``_CONTROL_DIR_WORDS``). That may save time and may never change an answer, so it is held
here from each side: every way the pattern matches, with every folder, is still refused; no
word can leave the words while the pattern keeps its folder; and the pattern can get no flag
and no way to match that the words do not cover. No line here is run."""

import re

import pytest

from recusal import deny_list
from recusal.deny_list import analyze_command

#: every folder the pattern guards, as a line may write it
FOLDERS = {
    r"\.claude": [".claude", "./.claude/"],
    r"\.git": [".git", ".git."],
    r"\.codex": [".codex", "~/.codex"],
    r"recusal": ["recusal", "../recusal"],
    r"site-packages": ["site-packages", "lib/site-packages"],
    r"dist-packages": ["dist-packages", "lib/dist-packages"],
    r"fish[\\/]conf\.d": ["~/.config/fish/conf.d", "fish\\conf.d"],
}
#: every way the pattern matches: a verb before the folder, a method called on it after, and
#: a link to the folder the line runs in, which names none
WAYS = {
    "before": ["mv {} x", "git clean {}", "New-Item -ItemType Junction -Path j -Target {}"],
    "after": ["([IO.DirectoryInfo]'{}').Delete($true)"],
    "here": ["New-Item -ItemType Junction -Path j -Target .", "ni -it j -Path j -Target $PWD"],
}
LINES = [
    way.format(f) for w in ("before", "after") for way in WAYS[w] for f in sum(FOLDERS.values(), [])
]
LINES += WAYS["here"]
#: a folder only the path readings spell: a quote inside its name after a Windows separator
LINES.append(r"cpi x .\recu'sal'")
MARK = "control-directory move/remove"


def _marks(line):
    found = [f for f in analyze_command(line) if f.check == "destructive_command"]
    return found[0].context["operations"] if found else []


def _alternatives(pattern):
    """``pattern``'s ways to match, each with how many groups deep each of its letters is."""
    ways, start, depth, deep, i, inside = [], 0, 0, [], 0, False
    while i < len(pattern):
        letter, width = pattern[i], 2 if pattern[i] == "\\" else 1
        if inside:
            inside = letter != "]"
        elif letter == "[":
            inside = True
            width = len(re.match(r"\[\^?\]?", pattern[i:]).group())
        elif letter == "(":
            depth += 1
        elif letter == "|" and not depth:
            ways.append((pattern[start:i], deep[start:i]))
            start = i + 1
        deep += [depth] * width
        depth -= letter == ")" and not inside and width == 1
        i += width
    return [*ways, (pattern[start:], deep[start:])]


def _needs(way, deep, part):
    """Whether ``way`` matches nothing without ``part``: a piece of it at its own level (a
    group is counted one deep from its bracket on) that may not be left out."""
    level = 1 if part.startswith("(") else 0
    return any(
        deep[m.start()] == level and way[m.end() : m.end() + 1] not in ("?", "*", "{")
        for m in re.finditer(re.escape(part), way)
    )


def _uncovered(pattern):
    return [
        way
        for way, deep in _alternatives(pattern)
        if not _needs(way, deep, deny_list._CONTROL_DIR)
        and not _needs(way, deep, deny_list._NEW_ITEM)
    ]


def test_each_folder_of_the_pattern_is_written_here():
    assert [read for read, _ in deny_list._CONTROL_DIRS] == list(FOLDERS)


@pytest.mark.parametrize("line", LINES)
def test_every_way_to_match_with_every_folder_is_refused(line):
    assert MARK in _marks(line)


@pytest.mark.parametrize("read", FOLDERS)
def test_a_folder_the_pattern_reads_holds_its_word_and_no_other_word_stands_in(read):
    # each folder's lines are found by the words, and no longer once its own word is out
    words = [word for other, word in deny_list._CONTROL_DIRS if other != read]
    rest = re.compile("|".join(map(re.escape, words)))
    for folder in FOLDERS[read]:
        text = f"mv {folder} x"
        assert deny_list._CONTROL_DIR_OP.search(text) and deny_list._CONTROL_DIR_WORDS.search(text)
        assert not rest.search(text)


def test_neither_has_a_flag_the_other_lacks():
    # with letters of either case alike, `\u0131` and `\u017f` match `i` and `s`, which no
    # text made lower case holds as such
    plain = re.compile("").flags
    assert deny_list._CONTROL_DIR_OP.flags == plain == deny_list._CONTROL_DIR_WORDS.flags


def test_no_way_to_match_does_without_the_words():
    pattern = deny_list._CONTROL_DIR_OP.pattern
    assert len(_alternatives(pattern)) == 3 and _uncovered(pattern) == []
    # and a way that names none, or names one it may leave out, is seen here
    folder, link = deny_list._CONTROL_DIR, deny_list._NEW_ITEM
    for way in (
        r"\bmv\s+\.ssh\b",
        rf"\bmv\s+{folder}?x",
        rf"\bmv\s+(?!{folder})",
        rf"rm(?:{link})?",
    ):
        assert _uncovered(pattern + "|" + way) == [way]
    for way in (rf"\brmdir\s+{folder}", rf"(?<!\w){link}\s+x"):
        assert _uncovered(pattern + "|" + way) == []


#: a word here and there, so that texts match, nearly match, and hold a word and do not match
VERBS = ["mv", "rm -r", "git stash", "ls", "ni -ItemType J -Path j -Target", "x.delete("]
NEAR = [".gitignore", ".github", "recusal-docs", "recusal.egg-info", "src", ".", "conf.d", "xni"]


def test_the_words_never_lose_a_text_the_pattern_matches():
    texts = [
        f"{verb} {name}{end}"
        for verb in VERBS
        for name in NEAR + sum(FOLDERS.values(), [])
        for end in ("", " x", "; ls", ".Delete($true)", "/hooks x")
    ]
    both = [
        (t, deny_list._CONTROL_DIR_OP.search(t), deny_list._CONTROL_DIR_WORDS.search(t))
        for t in texts
    ]
    assert [t for t, match, held in both if match and not held] == []
    assert sum(bool(m) for _, m, _ in both) > 100 and sum(not h for _, _, h in both) > 50


def test_a_text_that_holds_none_of_the_words_is_not_asked(monkeypatch):
    asked, pattern = [], deny_list._CONTROL_DIR_OP

    class Asked:
        def search(self, text):
            asked.append(text)
            return pattern.search(text)

    monkeypatch.setattr(deny_list, "_CONTROL_DIR_OP", Asked())
    assert MARK not in _marks("for f in a b; do cp $f out/; mv out/$f ..; done")
    assert asked == []
    assert MARK in _marks("cp x y; mv .cla''ude z")  # only the spellings that hold one
    assert asked and all(".claude" in text for text in asked)
