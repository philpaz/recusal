"""What the value a line gives a name is read for: a relative path in it names the file from
where the line stands (``x=../../bob/.npmrc python s.py``), as a full one does. A value whose
first part is a wildcard or worked out by the shell is a pattern or a text far more often
than a file there, and is read so only where it climbs. No line here is run and no store is
opened."""

import os

import pytest

from recusal import _credentials as cr
from recusal import deny_list
from recusal.deny_list import deny_list_policy

BASH, PS = "Bash", "PowerShell"

#: ordinary work from the home folder, where each of these values matches every name there
CLEARED = {
    "a kubectl jsonpath": "kubectl get pods -o jsonpath='{.items[0].metadata.name}'",
    "a star": "a='*'; make",
    "a star, not quoted": "T=*; make",
    "a star and a bracket": "a='*('",
    "a slice in a program's text": "python - <<'EOF'\ns=s[:a]+s[b:]\nEOF",
    "a pattern in a program's text": "python - <<'EOF'\np='([a-z]+)'\nEOF",
    "a name cut short": 'for f in *.txt; do n=${f%.txt}; echo "$n"; done',
    "a link in a text": "a='[x](y)' make",
    "two stars before a folder named ~": "x='*/*/~/../notes.txt' make",
}
#: from a project below the home folder: a value that begins with a plain part, and one that
#: climbs after a wildcard or a name worked out when the line runs
KEPT = [
    (BASH, "export x=../../bob/.npmrc"),
    (BASH, "x=../../bob/.npmrc python s.py"),
    (BASH, "x=../../bob/.npmrc sh -c 'cat $x'"),
    (BASH, "docker run -e K=../../bob/.npmrc img"),
    (BASH, "make X=../../bob/.npmrc"),
    (PS, "$env:X = '../../bob/.npmrc'; npm whoami"),
    (BASH, "x='../../bob/.np*' sh -c 'cat $x'"),
    (BASH, "x='../.np*' sh -c 'cat $x'"),
    (PS, "$env:X = '../../bob/.np*'; sh -c 'cat $X'"),
]
KEPT_FOR_ITS_CLIMB = [
    (BASH, "x='*/../../../bob/.npmrc' python s.py"),
    (BASH, "x='?rc/../../../bob/.npmrc' python s.py"),
    (BASH, "x='[s]rc/../../../bob/.npmrc' make"),
    (BASH, "export x='*/../../.npmrc'"),
    (BASH, "x=$D/../../../bob/.npmrc python s.py"),
    (PS, "$env:X = '*/../../../bob/.npmrc'; npm whoami"),
]


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """The stores a call is refused for, from ``folder`` under the home folder."""
    for name in (*(n for n, _ in cr.MOVED), "CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    home = "/home/me"
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, home)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))

    def stores(folder, tool, line):
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: home + folder)
            found = deny_list_policy()(tool, {"command": line})
        return [f.context.get("store") or f.check for f in found if not f.passed]

    return stores


@pytest.mark.parametrize("what", CLEARED)
def test_a_value_that_begins_with_a_wildcard_is_no_path_where_the_line_stands(judged, what):
    assert judged("", BASH, CLEARED[what]) == []


@pytest.mark.parametrize(("tool", "line"), [*KEPT, *KEPT_FOR_ITS_CLIMB])
def test_a_relative_value_that_names_a_store_is_refused(judged, monkeypatch, tool, line):
    # by the gate's own reader: 0.23.0's reads such a value from the home folder alone
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr,))
    assert judged("/proj", tool, line) == ["npm"]


def test_a_value_that_names_every_item_of_the_home_folder_is_refused(judged):
    assert judged("/a", BASH, "F='../*' make") == ["home"]
    assert judged("/a", BASH, "F='../*.txt' make") == []


def test_a_value_that_begins_with_a_wildcard_and_is_read_in_place_passes_a_stated_limit(judged):
    # a limit, not a line judged safe: run in the home folder, the inner shell expands it
    assert judged("", BASH, "x='.np*' sh -c 'cat $x'") == []
    assert judged("", BASH, "x=.npmrc sh -c 'cat $x'") == ["npm"]
