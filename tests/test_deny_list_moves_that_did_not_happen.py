"""A folder a line stands in only because an earlier move did not happen, because a folder's
name may be empty, or because a folder named when the line runs may lie deeper than one
below: from there what names a credential store is refused, and nothing else. Where a line
stands in a folder for certain, every item of a home folder is refused as before. No line
here is run and no store is opened."""

import os

import pytest

from recusal import _credentials as cr
from recusal import deny_list
from recusal.deny_list import deny_list_policy

BASH, PS = "Bash", "PowerShell"
LOOP = "for d in a/b c/d; do cd $d; make; cd ../..; done; "
TWO_DEEP = "cd tools/gen; make; cd ../..; "
BACK = "cd src; make; cd ..; "

#: the folder under the home folder a line runs in, the tool, the line
PASSES = [
    # a loop that goes two folders down and comes back, from the home folder: what is run next
    *(
        ("", BASH, LOOP + after)
        for after in (
            "make test",
            "git status",
            "git diff",
            'git commit -m "$msg"',
            'python "$f"',
            "ls",
            "ls -la",
            "npm test",
            "pytest -q",
            "cp out.txt dist/",
            "rm -rf build",
            "grep -r x src",
            "cat README.md",
            "touch done",
            "echo done",
            "cargo build",
            "go test ./...",
            "tar czf o.tgz src",
            "find . -name '*.py'",
            "mkdir -p out",
            "git add src",
            "ls *.txt",
            "docker build src",
            "pip install -e src",
            "cp -r src /tmp/out",
            "for f in *.py; do wc -l $f; done",
        )
    ),
    ("p", BASH, LOOP + "cat ../notes.txt"),
    ("p", BASH, LOOP + "git -C .. status"),
    # into a folder, work, and back
    *(
        (at, BASH, TWO_DEEP + after)
        for at in ("p", "")
        for after in ("make test", 'git commit -m "$msg"', 'python "$f"')
    ),
    *((at, PS, "cd tools\\gen; make; cd ..\\..; npm test") for at in ("p", "")),
    ("", PS, "cd tools\\gen -ErrorAction Stop; make; cd ..\\..; npm test"),
    ("p", PS, "cd tools\\gen | Out-Null; cd ..\\..; npm test"),
    ("p", PS, "cd ~\\a\\b; cd ..\\..; npm test"),
    ("", BASH, "cd a\\b; cd ..; make test"),
    ("p", BASH, "[ -d t/gen ] && cd t/gen; make; cd ../..; make test"),
    # and then a neighbour of the project
    *(
        ("p", BASH, BACK + after)
        for after in (
            "cp -r ../lib vendor",
            "pip install -e ../lib",
            "diff -r ../lib lib",
            "npm link ../lib",
            "docker build ../lib",
            "git -C ../lib status",
            "cat ../notes.txt",
            "cp -r .vscode x",
            "cp -r .github x",
            "ls .config",
            "mkdir -p .config/x",
            "cat .config/app.json",
            # what the rule gives up: each takes a home folder, or a folder that holds
            # stores, whole where `cd src` did not happen
            "cp -r . /tmp/out",
            "cp -r .config /tmp/out",
        )
    ),
    ("p", BASH, LOOP + "cp -r .config /tmp/out"),
    ("p", BASH, "cd src; cp -r ../../bob /tmp/out"),
    ("p", BASH, "cd src; git -C ../.. add bob"),
    ("p", BASH, "cd src; F='../../bob/*' npm test"),
    ("p", BASH, "cd zzz || cp -r ../../bob /tmp/out"),
    ("p", BASH, "cd zzz && cd src; cp -r ../../bob /tmp/out"),
    # a line inside a line begins where its command stands
    ("p", BASH, 'cd src; bash -c "cp -r ../../bob /tmp/out"'),
    ("p", BASH, 'cd src; bash -c "cd ..; cd ..; cp -r bob /tmp/out"'),
    ("p", BASH, 'cd src; echo "$(cp -r ../../bob /tmp/out)"'),
    ("p", BASH, "trap 'cp -r ../bob /tmp/out' EXIT; cd src; cd .."),
    # the folder the line stood in before its last move
    ("p", BASH, "cd a; cd ../..; cd /tmp; cp -r ~-/bob /tmp/out"),
    # a climb to a project's root: how often it runs is not counted
    ("", BASH, "cd a/b; while [ ! -d .git ]; do cd ..; done; make test"),
    # a name that may be empty, and a folder named when the line runs
    ("p", BASH, 'cd "$d"; cd ../..; make test'),
    ("p", BASH, "cd $d; cd ..; cd ..; cp -r bob /tmp/out"),
    ("p", BASH, 'cd "${d:?}" && cd ../.. && make test'),
]
REFUSED = {
    "a store it names": [
        ("", BASH, LOOP + "cat .npmrc"),
        ("p", BASH, LOOP + "cat .npmrc"),
        ("p", BASH, TWO_DEEP + "cat bob/.npmrc"),
        ("p", BASH, "cd $d; cd ../..; cat bob/.npmrc"),
        ("p", BASH, BACK + "cp -r .config/gh /tmp/out"),
        ("p", BASH, BACK + "cat .config/gcloud/credentials.db"),
        ("p", BASH, 'cd src; bash -c "cat ../../bob/.npmrc"'),
        ("p", BASH, 'cd src; bash -c "cd ..; cd ..; cat bob/.npmrc"'),
        ("p", PS, "cd src; Get-ChildItem .. -Recurse -Filter id_rsa | Get-Content"),
        ("p", PS, "cd src; Get-ChildItem .. -Recurse -Filter id_* | Get-Content"),
        (
            "p/q/r",
            PS,
            'cd a; cd ..; pwsh -c "cd ..; cd ..; gci . -Recurse -Filter id_* | gc"',
        ),
    ],
    "a store's folder it names": [
        ("", BASH, LOOP + "cp -r .ssh /tmp/out"),
        ("p", BASH, LOOP + "cp -r .ssh /tmp/out"),
        ("p", BASH, BACK + "cp -r .aws x"),
    ],
    "a certain climb": [
        ("p/q", BASH, "cd ..; cd ..; cd ..; cp -r bob /tmp/out"),
        ("p", BASH, "cd ../..; make test"),
        ("p", BASH, "cd $HOME; cd ..; make test"),
        ("p", BASH, 'cd "$PWD/.."; cd ..; make test'),
        ("", BASH, "D=src; cd $D; cd ../..; cp -r bob /tmp/out"),
        ("p", BASH, BACK + "cd ../..; cp -r bob /tmp/out"),
        ("p", BASH, BACK + "cp -r ../.config /tmp/out"),
        ("p", BASH, "cd src; git -C .. add ../../bob"),
        ("p", BASH, "cd src && F='../../../bob/*' npm test"),
        ("p", BASH, 'cd ..; bash -c "cp -r ../bob /tmp/out"'),
        ("p", BASH, 'bash -c "cd ..; cd ..; cp -r bob /tmp/out"'),
        ("p", BASH, "trap 'cp -r ../bob /tmp/out' EXIT; cd .."),
        ("p", BASH, "cd src; cp -r ~-/../../bob /tmp/out"),
        ("", BASH, "cd src; cd ~-/..; cp -r bob /tmp/out"),
        ("", PS, "cd Stop -ErrorAction Stop; cd ..\\..; Copy-Item bob C:\\out -Recurse"),
        ("p", PS, "cd ..\\..; Copy-Item bob C:\\out -Recurse"),
        # each shell's own reading: bash's `a\\b` is one folder, and a move bash pipes
        # moves nothing
        ("", BASH, "cd a\\b; cd ..; cd ..; make test"),
        ("", BASH, "cd src | cat; cp -r ../bob /tmp/out"),
    ],
    "a certain climb after a name known only at run time": [
        ("p", BASH, "cd $d; cd ~; cd ..; make test"),
        ("p", BASH, "cd $d; cd ~/..; make test"),
    ],
    "a certain climb in a body, a bracket or a call": [
        ("p", BASH, "[ -d x ] && cd ../..; cp -r bob /tmp/out"),
        ("p", BASH, "(cd ../.. && cp -r bob /tmp/out)"),
        ("p", BASH, "pushd ../..; cp -r bob /tmp/out; popd"),
        ("p", BASH, "for i in 1; do cd ../..; done; cp -r bob /tmp/out"),
        ("p", BASH, "f() { cd ../..; }; f; cp -r bob /tmp/out"),
    ],
    "a move PowerShell pipes": [
        ("p", PS, "cd ..\\.. | Out-Null; Copy-Item bob C:\\out -Recurse"),
        ("p", PS, "Push-Location ..\\.. | Out-Null; Copy-Item bob C:\\out -Recurse"),
    ],
}


#: the gate's own home folder, in its standard place, given only as a text
HOME = "C:\\Users\\me" if os.name == "nt" else "/home/me"


#: from a project below the home folder, each arrives in the folder of home folders if its
#: moves happen: what it copies by name there is a home folder
ARRIVES = {
    "two up": "cd ../..;",
    "two up, joined": "cd ../.. &&",
    "one up, twice": "cd ..; cd ..;",
    "one up, twice, joined": "cd .. && cd .. &&",
    "pushd": "pushd ../..;",
    "pushd, joined": "pushd ../.. &&",
    "errors thrown away": "cd ../.. 2>/dev/null;",
    "an option": "cd -P ../..;",
    "a slash at the end": "cd ../../;",
    "a dot first": "cd ./../..;",
    "backslashes": "cd ..\\..;",
    "Set-Location": "Set-Location ..\\..;",
    "sl": "sl ../..;",
    "cmd's cd.., no blank": "cd..\\..;",
    "chdir": "chdir ../..;",
    "in full": "cd {homes};",
    "in full, joined": "cd {homes} &&",
    "above the home folder": "cd ~/..;",
    "above the home folder, joined": "cd ~/.. &&",
    "above $HOME": "cd $HOME/..;",
    "above $PWD": 'cd "$PWD/../..";',
    "or leave": "cd ../.. || exit 1;",
    "a line of its own": "cd ../..\n",
    "piped away": "cd ../.. | Out-Null;",
    "in braces": "{{ cd ../..; }};",
    "in an if": "if true; then cd ../..; fi;",
    "then nowhere": "cd ../..; cd .;",
    "past the home folder and up": "cd ../../me/..;",
    "past a user's name and up": "cd ../../$USER/..;",
    "no alias": "\\cd ../..;",
    "builtin": "builtin cd ../..;",
    "command": "command cd ../..;",
    "a word printed after": "cd ../.. ;echo ok;",
    "true after": "cd ../..; true &&",
    "a test before": "test -d x; cd ../..;",
    "up, back, two up": "cd ..; cd -; cd ../..;",
    "down, three up": "cd src; cd ../../..;",
    "down, three up, joined": "cd src && cd ../../.. &&",
    "made, down, three up": "mkdir -p t && cd t && cd ../../.. &&",
}
#: refused alone too, as in 0.23.0: the folder is given to `builtin` or `command`
REFUSED_ALONE = {"builtin", "command"}


@pytest.fixture
def judged(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "CODEX_HOME"):
        monkeypatch.setenv(name, HOME)
    for name in ("HOMEDRIVE", "HOMEPATH", "CDPATH", "OLDPWD", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)

    def judge(at, tool, line):
        with monkeypatch.context() as patched:
            patched.setattr(os, "getcwd", lambda: "/".join([HOME, at]).rstrip("/"))
            found = deny_list_policy()(tool, {"command": line})
        return [f.context["store"] for f in found if f.check == "credential_read"]

    return judge


@pytest.mark.parametrize(("at", "tool", "line"), PASSES)
def test_from_such_a_folder_a_line_that_names_no_store_passes(judged, at, tool, line):
    assert judged(at, tool, line) == []


@pytest.mark.parametrize("how", ARRIVES)
def test_a_climb_that_arrives_for_certain_is_refused_before_a_copy_and_passes_alone(judged, how):
    homes = HOME.replace("\\", "/").rsplit("/", 1)[0]
    move = ARRIVES[how].format(homes=homes)
    refused = ["holds"] if how in REFUSED_ALONE else []
    assert judged("proj", BASH, f"{move} cp -r bob /tmp/out") == (refused or ["home"])
    assert judged("proj", BASH, move.rstrip(" ;&")) == refused
    assert judged("proj", BASH, f"{move} make") == refused


@pytest.mark.parametrize(("at", "tool", "line"), [row for rows in REFUSED.values() for row in rows])
def test_what_names_a_store_or_climbs_for_certain_is_refused(judged, monkeypatch, at, tool, line):
    # by this reader alone: 0.23.0's refuses some of these too
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr,))
    assert judged(at, tool, line) != []


#: a home folder named whole where a move did not happen, and a store: in a word, in the
#: value of a variable, and in a name worked out when the line runs
WHOLE_WORD, STORE_WORD = "cp -r ../../bob /tmp/out", "cat ../.npmrc"
WHOLE_VALUE, STORE_VALUE = "F='../../bob/*'", "G=../.npmrc"
BESIDE = [
    (f"{WHOLE_WORD}; {STORE_WORD}", "npm"),
    (f"{STORE_WORD}; {WHOLE_WORD}", "npm"),
    (f"{WHOLE_VALUE} {STORE_VALUE} make", "npm"),
    (f"{STORE_VALUE} {WHOLE_VALUE} make", "npm"),
    (f"{WHOLE_VALUE}; {STORE_WORD}", "npm"),
    (f"{WHOLE_VALUE}; cat ~/.aws/$x", "aws"),
    (f"cat ~/.aws/$x; {WHOLE_VALUE}; make", "aws"),
]


@pytest.mark.parametrize("nested", ["", "bash -c", "echo"])
@pytest.mark.parametrize(("line", "key"), BESIDE)
def test_a_store_beside_a_folder_the_rule_lets_go_is_refused(
    judged, monkeypatch, nested, line, key
):
    # the first reading may report the folder; the one that lets it go reports the store
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr,))
    if nested:
        line = f'echo "$({line})"' if nested == "echo" else f'bash -c "{line}"'
    assert judged("p", BASH, f"cd src; {line}") == [key]


def test_a_nested_line_begun_in_the_same_folders_in_another_order_is_read_again(monkeypatch):
    # what a line names first may depend on the order its folders are read in, so an answer
    # is kept for that order only (`_nested_named`)
    reads = []
    read = cr._named

    def counted(*args):
        reads.append(list(args[-1]))
        return read(*args)

    monkeypatch.setattr(cr, "_named", counted)
    one, two = ("c:", "p"), ("c:", "q")
    with cr.counted_work():
        for begun in ([one, two], [two, one], [one, two]):
            starts = dict.fromkeys(begun, False)
            cr._nested_named("cat x", (), "", False, (), False, 1, starts)
    assert reads == [[one, two], [two, one]]


def test_an_answer_for_a_store_is_never_one_for_a_home_folder(monkeypatch):
    # the reading of a nested line for the stores it names and the one for a home folder
    # named whole (`_IF_FAILED`) are kept apart
    reads = []
    read = cr._named

    def counted(*args):
        reads.append(cr._IF_FAILED.get())
        return read(*args)

    monkeypatch.setattr(cr, "_named", counted)
    start = ("c:", "p")
    doubted = [None, frozenset(), frozenset({start}), None]
    with cr.counted_work():
        for folders in doubted:
            token = cr._IF_FAILED.set(folders)
            cr._nested_named("cat x", (), "", False, (), False, 1, {start: False})
            cr._IF_FAILED.reset(token)
    assert reads == doubted[:3]
