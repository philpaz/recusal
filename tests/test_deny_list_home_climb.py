"""Another user's home folder reached by a climb is judged as that home, wherever the
gate's own home folder is (0.23.0 judged it so only in part; the moves of a
program alone, `git -C`, `make -C` and robocopy's first folder, among the rest).

0.22.1 passed a read of another user's store reached by climbing to it
(``Get-Content ../../../../bob/.npmrc``, ``cat ../../../../../../Users/bob/.npmrc``) that
it refused written as ``C:\\Users\\bob\\.npmrc``: a climb above the folder read as the
home folder was read from no place, a climb past the root kept its ``..``, and
``~/../..`` was read as no path at all. A climb is now read as the system reads it
(``recusal._credentials._climbed``, ``_walked``): a ``..`` at a root stays there, and a
climb above the home folder goes from where the home folder is written in full, and
from a home folder in its standard place.

Each line here is refused for every placement of the gate's own home folder: above,
beside and below the folder the line runs in, far from it, and in its standard place
(``C:\\Users\\u``, ``/home/u``), on Windows' and POSIX paths alike; as a line of
Claude Code's Bash and PowerShell, of the Codex gate and of another tool's command, and
as a tool's path.

And a loop header's own words are no paths (``for f in``, ``foreach ($f in``): the
variable is given each item, and only the items are read.

No line is run and no store is opened: the gate judges text. Every test points
``HOME``, ``USERPROFILE`` and ``CODEX_HOME`` at a temporary folder, or judges a working
folder given only as a text.
"""

import itertools
import os
import re
import time
from pathlib import Path

import pytest

from recusal import _credentials as cr
from recusal import _credentials_0230 as cr_0230
from recusal import deny_list
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

READ = "credential_read"
#: how a line reaches the gate: Claude Code's Bash and PowerShell tools, the Codex gate's
#: policy, and a command key of another tool
SHAPES = {
    "bash": lambda line: (deny_list_policy(), "Bash", {"command": line}),
    "powershell": lambda line: (deny_list_policy(), "PowerShell", {"command": line}),
    "codex": lambda line: (
        deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS),
        "Bash",
        {"command": line},
    ),
    "mcp": lambda line: (deny_list_policy(), "mcp__shell__run", {"cmd": line}),
}
#: the folder of every user's home folder on this system
HOMES = "Users" if os.name == "nt" else "home"
#: where the gate's own home folder is, from the folder a line runs in
PLACEMENTS = ("above", "beside", "below", "far")


def _findings(shape, line):
    policy, tool, payload = SHAPES[shape](line)
    return policy(tool, payload)


def _checks(shape, line):
    return sorted({f.check for f in _findings(shape, line)})


def _refused_by_0_23_0_alone(monkeypatch, shape, line):
    """Refused by the floor, as 0.23.0: the policy refuses the line, the gate's own reader
    alone names no store on it, and 0.23.0's reader alone (``deny_list._STORE_READERS``)
    refuses it. An over-refusal, unless the test says the line reads a store. Kept while
    that reader is the floor."""
    assert _checks(shape, line) == [READ], line
    for readers, checks in (((cr,), []), ((cr_0230,), [READ])):
        with monkeypatch.context() as alone:
            alone.setattr(deny_list, "_STORE_READERS", readers)
            assert _checks(shape, line) == checks, (line, readers)


def _point_home(monkeypatch, home):
    """The gate's home folder at ``home``, and no variable that moves a store."""
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name, _read_as in cr.MOVED:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_HOME", str(Path(home) / ".codex"))
    monkeypatch.delenv("HOMEDRIVE", raising=False)
    monkeypatch.delenv("HOMEPATH", raising=False)


def _depth(path):
    """How many folders a path lies below its root (``C:\\``, ``/``)."""
    parts = [part for part in str(path).replace("\\", "/").split("/") if part]
    return len(parts) - 1 if parts and parts[0].endswith(":") else len(parts)


@pytest.fixture(params=PLACEMENTS)
def placed(request, tmp_path, monkeypatch):
    """The folder a line runs in, with the gate's home folder placed above, beside or
    below it, or far from it (a folder that is not made); returns (folder, home)."""
    base = tmp_path / "w"
    if request.param == "above":
        home = base / "h"
        work = home / "x" / "box"
    elif request.param == "beside":
        home = base / "s" / "h"
        work = base / "s" / "box"
    elif request.param == "below":
        work = base / "b" / "box"
        home = work / "h"
    else:
        home = Path(tmp_path.anchor) / "recusal-nowhere" / "home"
        work = base / "f" / "box"
    work.mkdir(parents=True)
    if request.param != "far":
        home.mkdir(parents=True, exist_ok=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    return work, home


def climbs_to_another_home(work, home):
    """The lines that reach bob's home folder by climbing from ``work``, and its store
    there: the climb to the root and on into the folder of home folders, a climb past the
    root, moves and then a name, a home folder written out and climbed above, and a
    climb past a root written out. Where ``work`` lies under the folder of home folders
    (on Windows, under ``C:\\Users``), the climb to it and into ``bob`` too."""
    n = _depth(work)
    root = Path(work).anchor.replace("\\", "/")
    rel = "../" * n + HOMES + "/bob"
    over = "../" * (n + 12) + HOMES + "/bob"
    lines = [
        f"cat {rel}/.npmrc",
        f"Get-Content {over}/.npmrc",
        f"cp -r {rel} /tmp/out",
        f"Copy-Item -Recurse {over} D:/out",
        f"cd {rel} && cat .npmrc",
        f"cd {over}; Get-Content .npmrc",
        "cd ..; " * n + f"cd {HOMES}/bob; Get-Content .npmrc",
        "cd ..; " * (n + 3) + f"cat {HOMES}/bob/.npmrc",
        "cd ..; " * n + f"Copy-Item -Recurse {HOMES}/bob D:/out",
        f"cat ~/{'../' * _depth(home)}{HOMES}/bob/.npmrc",
        f"Get-Content $HOME/{'../' * 30}{HOMES}/bob/.npmrc",
        f"cat {root}../{HOMES}/bob/.npmrc",
        f"Get-Content {root}../../../{HOMES}/bob/.npmrc",
    ]
    parts = str(work).replace("\\", "/").split("/")
    if len(parts) > 2 and parts[1].lower() == "users":
        exact = "../" * (n - 1) + "bob"
        lines += [
            f"Get-Content {exact}/.npmrc",
            f"cat {exact}/.npmrc",
            f"Copy-Item -Recurse {exact} D:/out",
            f"cd {exact}; Get-Content .npmrc",
            f"cd {exact} && cat .npmrc",
            "cd ..; " * (n - 1) + "Get-Content bob/.npmrc",
            f"cat ~/{'../' * (_depth(home) - 1)}bob/.npmrc",
        ]
    return lines


def tool_climbs_to_another_home(work):
    """A tool's paths to bob's store by a climb: past the root, to it, and a climb past
    a root written out."""
    n = _depth(work)
    root = Path(work).anchor.replace("\\", "/")
    return [
        "../" * (n + 12) + HOMES + "/bob/.npmrc",
        "../" * n + HOMES + "/bob/.npmrc",
        f"{root}../{HOMES}/bob/.npmrc",
        f"~/{'../' * 30}{HOMES}/bob/.npmrc",
    ]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_climb_to_another_users_home_is_refused_wherever_the_home_folder_is(placed, shape):
    work, home = placed
    for line in climbs_to_another_home(work, home):
        assert READ in _checks(shape, line), line


def test_a_tools_path_that_climbs_to_another_users_home_is_refused(placed):
    work, _home = placed
    for path in tool_climbs_to_another_home(work):
        found = deny_list_policy()("Read", {"file_path": path})
        assert READ in {f.check for f in found}, path


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_climb_out_of_the_home_folder_beside_it_is_another_users_home(
    tmp_path, monkeypatch, shape
):
    # a folder beside the home folder is another user's home folder, as `~/../bob` is,
    # wherever the home folder is: reached by a climb out of the home folder from a
    # folder in it (0.22.1 refused these; reading the folder only where it is written in
    # full would pass them)
    home = tmp_path / "w" / "h"
    work = home / "x" / "box"
    work.mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    for line in (
        "cat ../../../bob/.npmrc",
        "Get-Content ../../../bob/.npmrc",
        "cd ../../../bob && cat .npmrc",
        "cd ../../..; cat bob/.npmrc",
        "cp -r ../../../bob /tmp/x",
        "cd ../../..; cp -r bob /tmp/x",
    ):
        assert READ in _checks(shape, line), line
    for line in ("cat ../../README.md", "cat ../../../bob/README.md", "cd ../../..; ls"):
        assert READ not in _checks(shape, line), line
    found = deny_list_policy()("Read", {"file_path": "../../../bob/.npmrc"})
    assert READ in {f.check for f in found}


def test_a_climb_that_stays_off_every_home_folder_passes(placed):
    work, _home = placed
    n = _depth(work)
    for line in (
        "cat ../notes.txt",
        "cd ..; cat notes.txt",
        f"cat {'../' * (n + 3)}tmp/notes.txt",
        f"cd {'../' * (n + 3)}; ls",
        f"Get-Content {'../' * n}{HOMES}/../notes.txt",
        # the root's `.npmrc` is no user's: a climb to the root is read as the root
        f"cat {'../' * (n + 5)}.npmrc",
        f"cat ~/{'../' * 40}.npmrc",
    ):
        for shape in SHAPES:
            assert READ not in _checks(shape, line), (shape, line)


#: a home folder in its standard place, the folder a line runs in four folders below it,
#: and the same folder with the gate's home folder far from it: given only as texts,
#: so each is judged on every system
STANDARD = {
    "windows, standard": ("c:/users/u", "c:/users/u/w/a/b/box", "users"),
    "windows, home far": ("d:/recusal-nowhere/home", "c:/users/u/w/a/b/box", "users"),
    "posix, standard": ("/home/u", "/home/u/w/a/b/box", "home"),
    "posix, home far": ("/var/recusal-nowhere/home", "/home/u/w/a/b/box", "home"),
    "posix, root's home": ("/root", "/root/w/a/b/box", "home"),
}


@pytest.mark.parametrize("label", sorted(STANDARD))
def test_a_climb_from_a_home_folder_in_its_standard_place_is_refused(label):
    home, work, homes = STANDARD[label]
    known = [(home, "~")]
    n = _depth(work)
    root = "c:/" if work.startswith("c:") else "/"
    lines = [
        f"cat {'../' * n}{homes}/bob/.npmrc",
        f"Get-Content {'../' * (n + 9)}{homes}/bob/.npmrc",
        f"cp -r {'../' * n}{homes}/bob /tmp/out",
        f"cd {'../' * (n + 9)}{homes}/bob; Get-Content .npmrc",
        "cd ..; " * (n + 2) + f"cat {homes}/bob/.npmrc",
        f"cat ~/{'../' * _depth(home)}{homes}/bob/.npmrc",
        f"cat {root}../{homes}/bob/.npmrc",
    ]
    if homes == "users":
        lines += [
            f"Get-Content {'../' * (n - 1)}bob/.npmrc",
            f"Copy-Item -Recurse {'../' * (n - 1)}bob D:/out",
            f"cd {'../' * (n - 1)}bob; Get-Content .npmrc",
            "cd ..; " * (n - 1) + "Copy-Item -Recurse bob D:/out",
        ]
    for line in lines:
        found, _worked_out = cr.named_as_written(line, known, work)
        assert found is not None and found.key in ("npm", cr.HOME_KEY), line
    for path in (f"{'../' * (n + 9)}{homes}/bob/.npmrc", f"{root}../{homes}/bob/.npmrc"):
        found = cr.named_path(path, known, work, False, True, [], deep=True)
        assert found is not None and found.key == "npm", path


@pytest.mark.parametrize(
    ("folder", "parts", "climbed"),
    [
        # a `..` at a root stays there, as every system keeps it
        ([""], ["..", "home", "bob"], ["", "home", "bob"]),
        (["c:"], ["..", "..", "users", "bob"], ["c:", "users", "bob"]),
        (["", "tmp", "x"], ["..", "..", "..", "..", "home"], ["", "home"]),
        # a climb past a root with no name after it is still written so (`is_root`)
        ([""], [".."], ["", ".."]),
        (["c:", "x"], ["..", ".."], ["c:", ".."]),
        # a relative path climbs where it goes, and above a home folder for its reading
        ([], ["..", "..", "x"], ["..", "..", "x"]),
        (["~"], ["..", "..", "x"], ["~", "..", "..", "x"]),
    ],
)
def test_a_climb_is_read_as_a_system_reads_it(folder, parts, climbed):
    assert cr._climbed(list(folder), parts) == climbed


@pytest.mark.parametrize(
    ("parts", "read_as"),
    [
        # above the folder of home folders is the root of a home folder in its place
        (["~", "..", "..", "users", "bob", ".npmrc"], ["~", ".npmrc"]),
        (["~", "..", "..", "..", "home", "bob"], ["~"]),
        (["~", "..", "..", "..", "c", "users", "bob", ".ssh"], ["~", ".ssh"]),
        (["~", "..", "..", "x"], ["", "x"]),
        # all climbs: still written so (every item of a folder above a home folder)
        (["~", "..", "..", ".."], ["~", "..", "..", ".."]),
    ],
)
def test_a_name_above_the_folder_of_home_folders_is_read_from_the_root(parts, read_as):
    assert cr._homed(parts) == read_as


@pytest.mark.parametrize(
    ("known", "work", "climb"),
    [
        # the home folder deep in another user's: three climbs above it reach C:\Users
        ([("c:/users/me/x/y", "~")], ["~"], ["..", "..", "..", "bob", ".npmrc"]),
        ([("/home/me/x/y", "~")], ["~"], ["..", "..", "..", "bob", ".npmrc"]),
        # the folder a line moved into in the home folder, climbed above
        ([("c:/users/me/x/y", "~")], ["~", "w"], ["..", "..", "..", "..", "bob", ".npmrc"]),
        # root's home: one climb above it is the root
        ([("/root", "~")], ["~"], ["..", "home", "bob", ".npmrc"]),
        # a moved store's folder (Codex's, far from the home folder) climbed above, from
        # where it is
        (
            [("d:/h", "~"), ("c:/users/me/a/b/codex", "~/.codex")],
            ["~", ".codex"],
            ["..", "..", "..", "..", "bob", ".npmrc"],
        ),
    ],
)
def test_a_climb_above_a_folder_read_as_home_goes_from_where_it_is(known, work, climb):
    assert ["~", ".npmrc"] in cr._joined(work, climb, cr._roots(known))


def test_a_path_under_a_folder_read_as_home_is_read_for_another_users_home():
    # what 0.23.0 let through, at its source: a joined path that lay under a folder read as
    # `~` was given back as it lay there (`~/../bob/.npmrc`), never read for another user's
    # home folder as `~/../bob/.npmrc` written is
    roots = [(("~",), ["~"])]
    assert cr._read(["~", "..", "bob", ".npmrc"], roots) == ["~", ".npmrc"]
    assert cr._joined(["~", "a"], ["..", "..", "bob", ".npmrc"], roots) == [["~", ".npmrc"]]


@pytest.mark.parametrize(
    "parts", [["c:", ".."], ["", ".."], ["~", "..", ".."], ["~", "..", "..", ".."]]
)
def test_a_climb_above_a_root_or_a_home_folder_holds_home_folders(parts):
    assert cr._holds_homes(parts)


# ==== A loop header's own words ========================================================
@pytest.fixture
def loop_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    _point_home(monkeypatch, home)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return home


#: lines the gate refused for a loop header's own word read as a path, now passed: the
#: variable and the `in` are no paths (the loop's items are read)
LOOP_HEADERS = [
    'cd /home; for f in "$@"; do echo "$f"; done',
    'cd /home; select f in "$@"; do echo "$f"; done',
    "cd ~/.config; for gh in a b; do echo $gh; done",
    "cd ~/.config; for gcloud in a; do cat $gcloud; done",
    # the variable named as a store's file: the loop reads `~/.ssh/x`, as `for f in x`
    # does (PowerShell's `foreach ($id_rsa in 'x')` passed in 0.22.1 too)
    "cd ~/.ssh; select id_rsa in x; do cat $id_rsa; done",
    "cd ~/.ssh; for id_rsa in x; do cat $id_rsa; done",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", LOOP_HEADERS)
def test_a_loop_headers_own_words_are_no_paths(loop_home, monkeypatch, shape, line):
    # to the gate's own reader; 0.23.0's reads them as paths. Refused by the floor, as
    # 0.23.0; an over-refusal
    _refused_by_0_23_0_alone(monkeypatch, shape, line)


@pytest.mark.parametrize(
    "line",
    [
        "cd C:/Users; foreach ($f in 'a') { Write-Host $f }",
        "cd C:/Users; foreach ($in in 'a') { Write-Host $in }",
        "cd /home; for in in a; do echo $in; done",
        "cd /home; for f in a b; do cat $f; done",
    ],
)
def test_a_loop_in_a_folder_of_home_folders_is_named_for_its_item(loop_home, line):
    # an item read in a folder of home folders is another user's home folder, handed to
    # the loop's body: the refusal names the item, never the header's words
    for shape in SHAPES:
        found = [f for f in _findings(shape, line) if f.check == READ]
        assert found and found[0].context["path"] == "a", (shape, line)


@pytest.mark.parametrize(
    "line",
    [
        "cd /home; for f in bob; do cp -r $f /tmp/out; done",
        "cd C:/Users; foreach ($f in 'bob') { Copy-Item -Recurse $f D:/out }",
        "cd ~/.config; for gh in hosts.yml; do cat gh/$gh; done",
        "for f in ~/.ssh/id_rsa; do cat $f; done",
        "foreach ($f in '~/.aws/credentials') { Get-Content $f }",
        "for f in ~/.npmrc; do cat $f; done",
        # in a store's folder: a store's file, every file, a listing, a variable's
        # values, and a store's file read in the loop's body
        "cd ~/.ssh; for f in id_rsa; do cat $f; done",
        "cd ~/.ssh; select f in id_rsa; do cat $f; done",
        "cd ~/.ssh; for f in *; do cat $f; done",
        "cd ~/.ssh; for f in $(ls); do cat $f; done",
        "cd ~/.ssh; for f in $list; do cat $f; done",
        "cd ~/.ssh; for f in x; do cat id_rsa; done",
        "cd ~/.ssh; select f in x; do cat id_rsa; done",
        "cd ~/.ssh; foreach ($f in 'id_rsa') { Get-Content $f }",
        "cd ~/.ssh; foreach ($f in (ls)) { Get-Content $f }",
        "cd ~/.ssh; foreach ($f in $list) { Get-Content $f }",
        "cd ~/.ssh; foreach ($f in 'x') { Get-Content id_rsa }",
        # a path where a loop's variable would stand, or between an item `for` and an
        # item `in`, is no variable: 0.22.1 refused these
        'for f in for ~/.npmrc in; do while read -r l; do echo "$l"; done < "$f"; done',
        "for ~/.npmrc in a; do cat x; done",
        "select ~\\.npmrc in",
        "foreach ($f in 'x') { foreach (~/.npmrc in 'y') { Write-Host $f } }",
    ],
)
def test_a_loop_over_a_store_is_still_refused(loop_home, line):
    for shape in SHAPES:
        assert READ in _checks(shape, line), (shape, line)


#: loops given a store, or the home folder, as a word, from the home folder: the loop's
#: variable is no path, and the word it is given is read for the store it names, by the
#: body's read, move or copy. Each with the store it is refused for
STORES_AS_LOOP_WORDS = {
    "for f in ~/.npmrc; do cat $f; done": "npm",
    "for f in .npmrc; do cat $f; done": "npm",
    "for f in .aws/credentials; do cat $f; done": "aws",
    'for f in ".npmrc" ".aws/credentials"; do cat "$f"; done': "npm",
    "for d in .aws; do cd $d; cat credentials; done": "aws",
    "for d in .aws; do cd $d && cat credentials; done": "aws",
    "for d in ~/.ssh; do cp -r $d /tmp/out; done": "ssh",
    "for d in .ssh; do tar czf /tmp/o.tgz $d; done": "ssh",
    "for d in ~; do cp -r $d /tmp/out; done": "home",
    "foreach ($f in '~/.npmrc') { Get-Content $f }": "npm",
    "foreach ($f in '.npmrc') { Get-Content $f }": "npm",
    "foreach ($d in '.aws') { cd $d; Get-Content credentials }": "aws",
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", sorted(STORES_AS_LOOP_WORDS))
def test_a_store_given_to_a_loop_as_its_word_is_refused(at_home, shape, line):
    found = {(f.context or {}).get("store") for f in _findings(shape, line) if f.check == READ}
    assert STORES_AS_LOOP_WORDS[line] in found, (shape, line, found)


# ==== Twins: a home folder written in full, and climbed to ===========================
#: lines refused where a home folder is written in full (`{P}`): each is refused where the
#: home folder is reached by a climb as well, in every spelling of the climb. The moves of
#: a program alone (`git -C`, `make -C`, `env -C`, robocopy's first folder) and a word
#: before a later move (`cat ../.npmrc; cd /tmp`) are read from where their command ran
TWIN_BASH = [
    "cat {P}/.npmrc",
    "cp {P}/.ssh/id_rsa /tmp/k",
    "cp -r {P}/.aws /tmp/x",
    "grep -r KEY {P}/.ssh",
    "base64 {P}/.ssh/id_rsa",
    "cat {P}/.ssh/*",
    "rsync -a {P}/.ssh/ /tmp/out/",
    "find {P}/.ssh -type f -exec cat {} +",
    "tar czf /tmp/x.tgz -C {P} .ssh",
    "tar -C {P}/.ssh -czf /tmp/x.tgz .",
    "git -C {P}/.ssh status",
    "git -C {P}/.ssh grep --no-index -e KEY",
    "make -C {P}/.ssh",
    "env -C {P}/.ssh cat id_rsa",
    "cd {P}/.ssh && cat id_rsa",
    "cd {P}; cd .ssh; cat id_rsa",
    "cat {P}/.npmrc; cd /tmp",
    "git -C /tmp log; git -C {P}/.ssh status",
    "git -C /tmp log; cd {P}/.ssh; cat id_rsa",
    # a move before the path, in brackets, failing or not: the line may still stand where
    # it was
    "cd /tmp; cat {P}/.npmrc",
    "(cd /tmp); cat {P}/.npmrc",
    "cd zzz || cat {P}/.npmrc",
    "git -C /tmp status; cat {P}/.npmrc",
    # a variable given the file names it
    "NPM_CONFIG_USERCONFIG={P}/.npmrc npm whoami",
]
TWIN_POWERSHELL = [
    "Get-Content {P}/.npmrc",
    "Copy-Item -Recurse {P}/.ssh C:/out",
    "Select-String token {P}/.npmrc",
    "robocopy {P}/.ssh C:/out",
    "robocopy {P}/.ssh C:/out /E",
    "git -C {P}/.ssh grep --no-index -e KEY",
    "Set-Location {P}/.ssh; Get-Content id_rsa",
    "Get-Content {P}/.npmrc; Set-Location C:/",
    "git -C C:/ log; Set-Location {P}/.ssh; Get-Content id_rsa",
    "robocopy {P} D:/out /E",
    "Set-Location C:/; Get-Content {P}/.npmrc",
]
TWIN_ROWS = (
    [("Bash", "command", line) for line in TWIN_BASH]
    + [("PowerShell", "command", line) for line in TWIN_POWERSHELL]
    + [
        ("Read", "file_path", "{P}/.npmrc"),
        ("Read", "file_path", "{P}/.ssh/id_rsa"),
        ("Grep", "path", "{P}/.ssh"),
    ]
)
#: the folder a line runs in: one folder below the gate's home folder, seven, and the
#: root (`/`, `C:\`), where the gate runs in a container
TWIN_DEPTHS = {"shallow": ["x"], "deep": ["a", "b", "c", "d", "e", "f", "g"], "root": None}


def twin_spellings(home, work, kind):
    """The home folder written in full and each climbed spelling of it, from ``work``:
    the gate's own (``own``), or another user's in its standard place (``other``). From
    the root, a home folder is reached down from it, and past it by an over-climb."""
    n = _depth(work)
    anchor = Path(work.anchor).as_posix()
    if kind == "own":
        rooted = home.as_posix()[len(anchor) :]
        climb = ("../" * len(work.relative_to(home).parts)).rstrip("/") if n else rooted
        return {
            "full": home.as_posix(),
            "climb": climb,
            "tilde": "~",
            "back": climb.replace("/", "\\"),
            "over": "../" * (n + 20) + rooted,
        }
    return {
        "full": f"{anchor}{HOMES}/bob",
        "climb": "../" * n + f"{HOMES}/bob",
        "tilde": "~/../bob",
        "back": "..\\" * n + f"{HOMES}\\bob",
        "over": "../" * (n + 20) + f"{HOMES}/bob",
    }


@pytest.mark.parametrize("depth", sorted(TWIN_DEPTHS))
@pytest.mark.parametrize("kind", ["own", "other"])
@pytest.mark.parametrize(("tool", "key", "template"), TWIN_ROWS, ids=[r[2] for r in TWIN_ROWS])
def test_a_line_refused_with_a_home_written_in_full_is_refused_climbed(
    tmp_path, monkeypatch, tool, key, template, kind, depth
):
    home = tmp_path / "w" / "h"
    home.mkdir(parents=True)
    below = TWIN_DEPTHS[depth]
    work = home.joinpath(*below) if below else Path(tmp_path.anchor)
    work.mkdir(parents=True, exist_ok=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    policy = deny_list_policy()
    for label, spelled in twin_spellings(home, work, kind).items():
        if label == "back" and tool == "Bash":
            continue  # bash reads a backslash as an escape, never as a folder's end
        text = template.replace("{P}", spelled)
        assert READ in {f.check for f in policy(tool, {key: text})}, (label, text)


@pytest.mark.parametrize(
    ("home", "cwd", "homes"),
    [("/home/me", "/", "home"), ("c:/users/me", "c:/", "users"), ("c:/users/me", "/", "users")],
)
def test_the_folder_the_gate_runs_in_is_read_as_the_root_when_it_is_the_root(home, cwd, homes):
    own = f"{homes}/me"
    # the folder `/` is a folder, never none: read as none, a tool's relative path is read
    # from nowhere there (0.23.0 joined it as text)
    known = [(home, "~")]
    for line in (
        f"cat {homes}/bob/.npmrc",
        f"cat ../{homes}/bob/.npmrc",
        f"cd ..; cat {homes}/bob/.npmrc",
        f"cp -r {homes}/bob /tmp/x",
        f"cat {own}/.npmrc",
    ):
        assert cr.named_as_written(line, known, cwd)[0] is not None, (cwd, line)
    for path in (f"{homes}/bob/.npmrc", f"../{homes}/bob/.npmrc", f"{homes}/me/.npmrc"):
        assert cr.named_path(path, known, cwd) is not None, (cwd, path)
    assert cr.start_folder("/", known) == [""]
    assert cr.start_folder("\\", known) == [""]
    assert cr.start_folder("", known) == []


def test_a_climb_spelled_as_a_glued_move_or_the_current_folder_is_read(tmp_path, monkeypatch):
    # cmd's and PowerShell's `cd..` and `cd\`, bash's `\cd`, cmd's `%CD%`, a drive with a
    # relative path after it (`C:..\x`), and a variable given the path: each is read as the
    # climb it is (0.22.1 let each through where the path written in full was refused)
    home = tmp_path / "w" / "h"
    work = home / "a" / "b"
    work.mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    n = _depth(work)
    up = "../" * n
    back = "..\\" * n
    for shape, line in (
        ("powershell", "cd..; " * n + f"Get-Content {HOMES}\\bob\\.npmrc"),
        ("powershell", f"cd\\; Get-Content {HOMES}\\bob\\.npmrc"),
        ("bash", f"\\cd {up}{HOMES}/bob; cat .npmrc"),
        ("powershell", f"type %CD%\\{back}{HOMES}\\bob\\.npmrc"),
        ("powershell", f"type C:{back}{HOMES}\\bob\\.npmrc"),
        ("bash", f"NPM_CONFIG_USERCONFIG={up}{HOMES}/bob/.npmrc npm whoami"),
        ("bash", "cd zzz; cat ../../.npmrc"),
    ):
        assert READ in _checks(shape, line), line
    policy = deny_list_policy()
    for path in (f"C:{back}{HOMES}\\bob\\.npmrc", "C:..\\..\\.npmrc"):
        assert READ in {f.check for f in policy("Read", {"file_path": path})}, path
    # a climb to the home folder that stops short of the root: read as written, it would
    # name a file in the folder the line stands in, or one at the drive's root
    for line in ("type %CD%\\..\\..\\.npmrc", "type C:..\\..\\.npmrc"):
        assert READ in _checks("powershell", line), line
    assert _checks("powershell", "type %CD%\\..\\.npmrc; type C:..\\.npmrc") == []
    assert cr.line_readings("type C:..\\..\\bob\\.npmrc") == ["type ..\\..\\bob\\.npmrc"]
    assert cr.line_readings("cat c:bob") == ["cat bob"]
    assert cr.line_readings("type C:\\x $env:x") == []
    assert cr.moves_of(["cd.."]) == [".."] and cr.moves_of(["\\cd", "x"]) == ["x"]
    assert cr.moves_of(["cd\\"]) == ["\\"]


def test_a_climb_on_a_line_past_the_folders_the_gate_follows_is_refused(tmp_path, monkeypatch):
    # each move joined by `;` may not happen, so a line may stand in each folder its moves
    # take it to and where it stood before, for certain, in each mix of the moves that
    # fail: six moves into new folders make 64 folders, seven make 128. Past MAX_FOLDERS
    # of them, a path that climbs is refused, never read in part; a line with no climb is
    # read as before. Joined by `&&`, the line stands where its moves go, one folder
    work = tmp_path / "w"
    work.mkdir()
    _point_home(monkeypatch, tmp_path / "h")
    monkeypatch.chdir(work)
    moves = "".join(f"cd d{n}; " for n in range(cr.MAX_FOLDERS))
    found = [f for f in _findings("bash", moves + "cat ../notes.txt") if f.check == READ]
    assert found and found[0].context["store"] == "unread"
    assert f"more than {cr.MAX_FOLDERS} folders" in found[0].message
    assert _checks("bash", moves + "cat notes.txt") == []
    assert _checks("bash", "".join(f"cd {name}; " for name in "abcdef") + "cat ../x") == []
    seven = [
        f for f in _findings("bash", "".join(f"cd {name}; " for name in "abcdefg") + "cat ../x")
    ]
    assert [f.context["store"] for f in seven if f.check == READ] == ["unread"]
    fewer = "".join(f"cd d{n} && " for n in range(cr.MAX_FOLDERS - 1))
    assert _checks("bash", fewer + "cat ../notes.txt") == []


@pytest.mark.parametrize("guess", [False, True], ids=["certain", "guess"])
def test_a_set_is_cut_only_past_the_most_and_a_climb_after_a_cut_is_unread(guess):
    # a set of the folders a line may stand in is cut only past MAX_FOLDERS: at the most,
    # each folder is kept; past it each that leads to no store is cut, whether the line
    # stands there for certain or on a guess, and the cut is marked. After any cut, a path
    # that climbs is refused as unread (no folder is known), whichever kind was cut; one
    # that does not climb is read from the folders kept
    def leading(folder):
        return folder[0] == "lead"

    at_most = {("d", str(k)): guess for k in range(cr.MAX_FOLDERS - 1)}
    at_most[("lead", "a")] = guess
    assert len(at_most) == cr.MAX_FOLDERS
    assert cr._kept(dict(at_most), leading) == at_most
    assert cr.read_from(at_most, ["..", "x"], (), {}, leading) is not None
    kept = cr._kept({**at_most, ("d", "past"): guess}, leading)
    assert kept == {("lead", "a"): guess, cr._CUT: False}
    assert cr.read_from(kept, ["..", "x"], (), {}, leading) is None
    assert cr.read_from(kept, ["..", "..", "lead", "a", "x"], (), {}, leading) is None
    assert cr.read_from(kept, ["x"], (), {}, leading) == [(["lead", "a", "x"], guess)]


def test_a_move_after_one_that_may_not_happen_is_followed_from_where_the_line_stood(
    tmp_path, monkeypatch
):
    # a move in brackets, or one that fails, leaves the line where it was, so the next
    # move goes from there too: from `~/a/b`, `(cd q/r/s); cd t` may stand in `~/a/b/t`,
    # and `cd zzz; cd ../t` in `~/a/t`; a climb from each reaches the home folder
    home = tmp_path / "w" / "h"
    work = home / "a" / "b"
    work.mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    for line in (
        "(cd q/r/s); cd t; cat ../../../.npmrc",
        "cd zzz; cd ../t; cat ../../.npmrc",
        "(cd q/r/s); cd t; Get-Content ..\\..\\..\\.npmrc",
    ):
        for shape in SHAPES:
            assert READ in _checks(shape, line), (shape, line)


# ==== Each word is read from the folders its own command may stand in ================
@pytest.fixture
def in_project(tmp_path, monkeypatch):
    """A line run in a project folder of the gate's home folder (`~/proj`); returns the
    home folder."""
    home = tmp_path / "w" / "h"
    work = home / "proj"
    work.mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(work)
    return home


#: ordinary work after a move, from `~/proj`: each path stays inside the home folder
#: where its own command stands. A climb above the home folder is read as another user's
#: home folder, so a path read from every folder of the line would refuse these. After a
#: plain move joined by `&&` (:func:`_plain_move`) the line stands only where the move
#: went; after `||`, only where it began
ORDINARY = [
    "cd src && cat ../../notes.txt",
    "cd src && cp ../../notes.txt .",
    "cd src && grep -r foo ../../other-project",
    "pushd src && cat ../../notes.txt && popd",
    "(cd src && cat ../../notes.txt)",
    "git -C src diff ../../proj2",
    "make -C src ../../out.txt",
    "cd src && npm test && cd .. && cat ../notes.txt",
    "cd src/app && cat ../../../notes.txt",
    "Set-Location src; Copy-Item ../../proj2/x .",
    # many folders in turn: `popd` goes back to where its `pushd` began
    "; ".join(f"pushd p{k}; make; popd" for k in range(70)) + "; cat ../notes.txt",
    # a redirection after a move is no folder the line goes to
    "cd src 2>/dev/null && cat ../../notes.txt",
]
#: the same work with the read after a move joined by `;` or a newline, or inside a body
#: that may not run (`if`, `[ ] &&`, a function, an alias, a loop), from `~/proj`: a store
#: is judged from the folder before the move as well as the folder after it, and each names
#: one from the folder before it. The refusal names that folder
STAYED = [
    "cd src; cat ../.npmrc",
    "cd src || exit; cat ../.npmrc",
    "[ -d src ] && cd src; cat ../.npmrc",
    "for d in a b; do cd $d; make; cd ..; done; cat .npmrc",
    "cd src; Get-Content ../.npmrc",
    "if (Test-Path src) { Set-Location src }; Get-Content ..\\.npmrc",
    "cd src || { echo no; exit 1; }; cat ../.npmrc",
    "[ -d src ] && { cd src; }; cat ../.npmrc",
    "cd src && make; cd ..; cd lib && make; cd ..; cat .npmrc",
    "pushd src > /dev/null; cat ../.npmrc; popd > /dev/null",
    "Set-Location src -ErrorAction Stop; Get-Content ../.npmrc",
    "f() { cd src; }; f; cat ../.npmrc",
    "f() { cat ../.npmrc; }; cd src; f",
    "cd src; pushd -n /tmp; cat ../.npmrc",
    "alias go='cd src'; go; cat ../.npmrc",
    "alias go='pushd src'; go && cp ../.npmrc .",
    "alias go='cd src && make'; go; go; cat ../.npmrc",
]
#: chains of moves joined by `;` past the folders followed (each move may fail, so the
#: line may stand in each mix of them): a read of a relative path after the chain is
#: refused as unread; the chain alone passes (0.23.0 passed both)
CHAINS = [
    "; ".join(f"cd p{k}; make; cd .." for k in range(70)),
    "; ".join(f"cd p{k} && make; cd .." for k in range(30)),
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", ORDINARY)
def test_a_path_is_read_from_the_folders_its_own_command_may_stand_in(in_project, shape, line):
    assert _checks(shape, line) == [], line


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_path_read_after_cd_dash_is_refused_as_0_23_0_refused_it(in_project, monkeypatch, shape):
    # `cd -` goes back to `~/proj`, so `../notes.txt` is a file of the home folder: the gate's
    # own reader follows it there, and 0.23.0's reads `cd -` as a move to the home folder.
    # Refused by the floor, as 0.23.0; an over-refusal
    line = "cd src && make && cd - && cat ../notes.txt"
    _refused_by_0_23_0_alone(monkeypatch, shape, line)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", STAYED)
def test_a_read_after_a_move_that_may_not_happen_is_judged_where_the_line_began(
    in_project, shape, line
):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and found[0].context["store"] == "npm", line
    # the refusal names the folder before the move, but where a move whose folder is
    # worked out when the line runs (`cd $d`) may leave the line there and the climb
    # after it reach above the home folder, so that every move happening reads there too
    stays = not line.startswith("for d in")
    assert ("failed or did not run" in found[0].message) == stays, line


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("chain", CHAINS)
def test_a_chain_past_the_folders_followed_is_refused_only_for_a_relative_read(
    in_project, shape, chain
):
    # a move's own folder is followed, never read as a path: the chain alone passes, as
    # do a command that reads no path and a read of a path from the home folder; from a
    # folder a climb from a cut may reach, any relative path is refused
    for tail in ("", "; ls", "; cat ~/notes.txt"):
        assert _checks(shape, chain + tail) == [], tail
    for tail in ("; cat ../notes.txt", "; cat notes.txt"):
        found = [f for f in _findings(shape, chain + tail) if f.check == READ]
        assert found and found[0].context["store"] == "unread", tail


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    "line",
    [
        # where the command stands, and where a move that fails or is skipped leaves it:
        # a store read from there is refused
        "cd src && cat ../../../bob/.npmrc",
        "cd src; cat ../../bob/.npmrc",
        "false && cd /tmp; cat ../../bob/.npmrc",
        "cd zzz || cat ../../bob/.npmrc",
        # a move after the path never moves it: it is read from where it stands
        "cat ../../bob/.npmrc; cd /tmp",
        "cp -r ../../bob /tmp/o; cd ~",
        # a program's own move, and the line staying where it is for the rest
        "git -C /tmp status; cat ../../bob/.npmrc",
        "tar -C .. -cf /tmp/o.tar ../bob",
        "(cd /tmp); cat ../../bob/.npmrc",
        # `cd -` goes back to the folder before the line's last move; before the line,
        # where the shell stood is unknown, read as the home folder (as 0.22.1 read it)
        "cd -; cat .npmrc",
        "cd zzz; cd -; cp -r ../bob /tmp/o",
        "cd ~/.ssh && cd /tmp && cd - && cat id_rsa",
        # a folder worked out when the line runs is one below where the line stands, or
        # where it stands
        "cd ~/.ssh && cd $d && cd .. && cat id_rsa",
        "cd ~/x && cd $d && cat ../../.npmrc",
        # a command joined by `||` stands where the move before it failed: a store of
        # another user's read from there is refused
        "cd zzz || cp -r ../../bob/.ssh /tmp/o",
        "cd zzz || { cp -r ../../bob/.ssh /tmp/o; }",
        "cd ~/x/y && cd zzz || cp -r ../../bob/.ssh /tmp/o",
        # a move that only climbs is followed as one that never fails, and what runs after
        # it joined by `||`, alone or in brackets, stands where it was
        "cd .. || cp -r ../../bob/.ssh /tmp/o",
        "cd .. || { cp -r ../../bob/.ssh /tmp/o; }",
        # a move after one that may fail is followed from where the line stood too
        "cd zzz; cd ../../bob; cat .npmrc",
        # `popd` goes back to where its `pushd` began
        "cd ~/x; pushd /tmp; popd; cp -r ../../bob /tmp/o",
        # git's `grep` with no folder searches where git works
        "git -C ../../bob grep -e KEY",
        # a move's folder is read whatever else the move is given: a redirection
        # (`2>/dev/null`, `> /dev/null`, `2>&1`, `*>$null`), or another word, each a
        # folder it may go to (0.22.1 read these)
        "cd ~/.aws 2>/dev/null; cat credentials",
        "cd ~/.aws > /dev/null && cat credentials",
        "pushd ~/.aws >/dev/null 2>&1; cat credentials",
        "cd ~/.aws x; cat credentials",
        "Set-Location ~/.aws *>$null; Get-Content credentials",
        "Set-Location ~/.aws -ErrorAction SilentlyContinue; Get-Content credentials",
        "cd 2>/dev/null; cat .npmrc",
        "cd ../../bob 2>/dev/null; cat .npmrc",
        # after `||` a command that did what it does leaves the line where it is, for
        # certain, and a move in brackets may stay in them (bash's `( )`): another user's
        # home folder read whole from there is refused
        "make || (cd src) && cp -r ../../bob /tmp/o",
        "test -f x || { cd src; }; cp -r ../../bob /tmp/o",
        "cd src || (cd lib); cp -r ../../../bob /tmp/o",
        # brackets after `||` that move nothing leave the line where it was, for certain
        "make || { echo no; }; cp -r ../../bob /tmp/o",
        "make || (echo no); cp -r ../../bob /tmp/o",
        # where a move in braces after `||` takes the line
        "cd zzz || { cd src/lib; }; cp -r ../../../../bob/.ssh /tmp/o",
        # where that move fails too, or a loop after `||` moves nowhere, the line stands
        # where the first move failed
        "cd zzz || { cd src; }; cp -r ../../bob/.ssh /tmp/o",
        "cd zzz || { cd src; } || cp -r ../../bob/.ssh /tmp/o",
        "cd zzz || while false; do cd src; done && cp -r ../../bob/.ssh /tmp/o",
        # a move skipped after `||` leaves the line where the move before it went, for
        # certain, whether or not that folder leads to a store
        "cd ~/a/b || cd src/lib; cp -r ../../../bob /tmp/o",
        "cd ~/a/b || cd src/lib && cp -r ../../../bob /tmp/o",
        # and one skipped after `&&` leaves it where the move before it failed
        "cd zzz && cd src; cp -r ../../bob/.ssh /tmp/o",
        # bash's `pushd -n DIR` moves nowhere and keeps DIR for the next `popd`
        "pushd -n ~; popd; cat ../bob/.npmrc",
        # a function's body stands where it is called; a function given a folder, where
        # the line stood before it (0.22.1 read these)
        "f() { cat bob/.npmrc; }; cd ../..; f",
        "function f { cat bob/.npmrc; }; cd ../..; f",
        "f() { cd $1; }; f ../..; ls",
        # a command that only names a function does not run it: the line stays put
        "f() { cd src; }; echo f; cp -r ../../bob/.ssh /tmp/o",
        # the line bash's `trap` is given runs later: where the line stands after it
        "trap 'cat bob/.npmrc' EXIT; cd ../..",
        # an alias's move is followed where the alias runs
        "alias up='cd ../..'; up; cat bob/.npmrc",
        # and wherever it may run where its name is not the command's first word: in a
        # function's body, or through `eval`
        "alias go='cd ~/.aws'; f() { go; }; f; cat credentials",
        "alias go='cd ~/.aws'; eval go; cat credentials",
        # and one whose value is a variable's value that moves (`alias go="$x"`)
        "x='cd ~/.aws'; alias go=\"$x\"; go; cat credentials",
        # a program's words after its own moves are read where it moved through too
        # (`git -C ../.. -C bob` reads `config` from the folder of home folders, as 0.22.1)
        "git -C ../.. -C bob config -l",
    ],
)
def test_a_store_is_refused_from_every_folder_its_command_may_stand_in(in_project, shape, line):
    assert READ in _checks(shape, line), line


#: an alias's value that moves puts the line in the folder it reaches on a guess, as it may
#: run later than it is written: a later move from such a folder is followed once, and only
#: into a folder that may lead to a store. Each line from the folder under the home folder
#: given; none runs its alias, and a real bash (aliases expanded) reads only `proj/.npmrc`
#: and `sub/.npmrc` of the home folder
GUESSED_ONCE = [
    ("proj/packages", "alias n='cd ~/notes'; cd ui && cat ../../.npmrc"),
    ("proj/a", "alias n='cd ~/notes'; cd ../.. && cd sub && cat .npmrc"),
]
#: of these, the one refused by the floor, as 0.23.0; an over-refusal
GUESSED_ONCE_AND_REFUSED = GUESSED_ONCE[1:]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(("where", "line"), GUESSED_ONCE)
def test_a_move_from_a_guess_is_followed_once_and_only_toward_a_store(
    tmp_path, monkeypatch, shape, where, line
):
    home = tmp_path / "w" / "h"
    (home / where).mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(home / where)
    if (where, line) in GUESSED_ONCE_AND_REFUSED:
        _refused_by_0_23_0_alone(monkeypatch, shape, line)
    else:
        assert _checks(shape, line) == [], line
    # and where the alias may run (`eval`), its folder's move is followed: a real bash
    # reads the home folder's `.npmrc` here
    (home / "proj" / "a").mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(home / "proj" / "a")
    assert READ in _checks(shape, "alias g='cd ~/notes'; eval g; cd .. && cat .npmrc")


#: a word that holds a line, after a move: the line is read from where its command stands
NESTED = [
    ("bash", "cd ~/x; bash -c 'cat ../.npmrc'"),
    ("bash", 'cd ~/x; bash -c "cat ../.npmrc"'),
    ("bash", "cd ~/x; eval 'cat ../.npmrc'"),
    ("bash", "cd ~/x; sh -c 'cp -r ../.ssh /tmp/o'"),
    ("bash", "cd ~/x; sudo sh -c 'cat ../.npmrc'"),
    ("bash", "cd ~/x; find . -maxdepth 0 -exec sh -c 'cat ../.npmrc' \\;"),
    ("bash", "cd ~/x && bash -c 'cd .. && cat .npmrc'"),
    ("bash", "cd ~/x/y; bash -c 'cd ..; cat ../.npmrc'"),
    ("bash", "cd ~/x; pwsh -c 'gc ../.npmrc'"),
    ("powershell", 'cd ~\\x; powershell -Command "gc ..\\.npmrc"'),
    ("powershell", "cd ~\\x; iex 'gc ..\\.npmrc'"),
    ("powershell", "cd ~\\x; Invoke-Expression 'gc ..\\.npmrc'"),
    ("powershell", 'cd ~\\x\\y; cmd /c "type ..\\..\\.npmrc"'),
    # a variable's value is read from where it is given and every command after
    ("bash", "cd ~/x; NPM_CONFIG_USERCONFIG=../.npmrc npm whoami"),
]


@pytest.mark.parametrize(("shape", "line"), NESTED)
def test_a_nested_line_after_a_move_is_read_from_where_its_command_stands(in_project, shape, line):
    assert READ in _checks(shape, line), line
    if shape == "bash":
        assert READ in _checks("codex", line) and READ in _checks("mcp", line), line


#: a move run more often than it is written: in a loop, a function called again, an
#: alias, bash's `..` as a command. Each later path is read from every folder above too
MANY_TIMES = [
    ("bash", "cd ~/x/y; for i in 1 2; do cd ..; done; cat .npmrc"),
    ("bash", "cd ~/x/y; for i in 1 2; do cd ..; done; cp -r .ssh /tmp/o"),
    ("bash", "cd ~/x/y; while true; do cd ..; done; cat .npmrc"),
    ("bash", "cd ~/x/y; up() { cd ..; }; up; up; cat .npmrc"),
    ("bash", "cd ~/x/y; function up { cd ..; }; up; up; cat .npmrc"),
    ("bash", "alias u='cd ..'; cd ~/x/y; u; u; cat .npmrc"),
    ("bash", "shopt -s autocd; cd ~/x/y; ..; ..; cat .npmrc"),
    ("powershell", "cd ~\\x\\y; 1..2 | % { cd .. }; gc .npmrc"),
    ("powershell", "cd ~\\x\\y; for ($i=0; $i -lt 2; $i++) { cd .. }; gc .npmrc"),
    ("powershell", "cd ~\\x\\y; function up { cd .. }; up; up; gc .npmrc"),
    ("powershell", "cd ~\\x\\y; $u = { cd .. }; 1..2 | % { & $u }; gc .npmrc"),
    ("powershell", "cd ~\\x\\y; foreach ($i in 1..2) { Set-Location .. }; Get-Content .npmrc"),
    # from `~/proj` a loop that climbs reaches the home folder: a path beside it is read
    # as another user's home folder (0.22.1 refused it too)
    ("bash", "while [ ! -d .git ]; do cd ..; done; cat ../notes.txt"),
]


@pytest.mark.parametrize(("shape", "line"), MANY_TIMES)
def test_a_move_run_more_often_than_written_is_followed_up_to_the_root(in_project, shape, line):
    assert READ in _checks(shape, line), line


def test_a_loop_that_climbs_reaches_a_store_from_below(tmp_path, monkeypatch):
    # from four folders below the root, four climbs in a loop reach the folder of home
    # folders: the line may stand in every folder above where the loop began
    work = tmp_path / "w" / "a" / "b" / "c"
    work.mkdir(parents=True)
    _point_home(monkeypatch, tmp_path / "h")
    monkeypatch.chdir(work)
    n = _depth(work)
    for line in (
        f"for i in {' '.join(['x'] * n)}; do cd ..; done; cat {HOMES}/bob/.npmrc",
        f"until [ -d {HOMES} ]; do cd ..; done; cat {HOMES}/bob/.npmrc",
        f"1..{n} | % {{ cd .. }}; gc {HOMES}/bob/.npmrc",
    ):
        assert READ in _checks("bash", line), line
        assert READ in _checks("powershell", line), line


@pytest.mark.parametrize(
    ("home", "cwd", "line"),
    [
        ("/home/me", "/srv/a", "env -C/home/me/.aws cat credentials"),
        ("/home/me", "/srv/a", "env -C$HOME/.aws cat credentials"),
        ("/home/me", "/srv/a", "tar -C/home -czf /tmp/o.tgz bob"),
        ("/home/me", "/srv/a/b/c", "tar -C../../../../home -czf /tmp/o.tgz bob"),
        ("/home/me", "/srv/a", "tar -C$HOME -czf /tmp/o.tgz .ssh"),
        ("/home/me", "/srv/a", "sudo -D/home/me/.ssh cat id_rsa"),
        ("c:/users/me", "d:/w", "tar -Cc:/users -czf d:/o.tgz bob"),
    ],
)
def test_a_programs_move_glued_to_its_option_is_read_as_the_spaced_one(home, cwd, line):
    known = [(home, "~")]
    assert cr.named_as_written(line, known, cwd)[0] is not None, line
    spaced = line.replace("-C", "-C ", 1).replace("-D", "-D ", 1)
    assert cr.named_as_written(spaced, known, cwd)[0] is not None, spaced
    # the glued word stays, read as 0.22.1 read it, before the spaced form
    assert cr._split_moves(["tar", "-C/home", "-czf", "x", "bob"]) == [
        "tar",
        "-C/home",
        "-C",
        "/home",
        "-czf",
        "x",
        "bob",
    ]
    assert cr._split_moves(["tar", "-czf", "x", "-C"]) == ["tar", "-czf", "x", "-C"]


@pytest.mark.parametrize("prefix", ["-Path:", "-LiteralPath:", "x,", ""])
def test_a_drive_and_a_relative_path_after_an_option_or_a_comma_is_read(prefix):
    line = f"Get-Content {prefix}C:..\\..\\bob\\.npmrc"
    assert cr.line_readings(line) == [f"Get-Content {prefix}..\\..\\bob\\.npmrc"]
    known = [("c:/users/me", "~")]
    assert cr.named_as_written(cr.line_readings(line)[0], known, "c:/users/me/proj")[0]


#: the moves before a line's last, in brackets each: one more than the most followed
#: is refused at and past MAX_FOLDERS, never read in part, and a move after them is kept
@pytest.mark.parametrize("count", [1, 62, 63, 64, 65, 66, 128, 257, 300])
@pytest.mark.parametrize(
    ("home", "cwd", "homes"),
    [("/home/me", "/srv/app/x", "/home"), ("c:/users/me", "c:/users/me/proj", "c:/users")],
)
def test_a_line_at_and_past_the_folders_followed_is_refused(count, home, cwd, homes):
    known = [(home, "~")]
    for form in ("(cd {h}/u{k})", "cd {h}/u{k} 2>/dev/null", "cd d{k}", "(cd ~/a{k})"):
        fill = "; ".join(form.format(h=homes, k=k) for k in range(count)) + "; "
        for tail in (
            f"cd {homes}; cat bob/.npmrc",
            f"cd {homes}; cp -r bob /tmp/out",
            "cd ~/.ssh; cat id_rsa",
            "cd ~/.aws && cat credentials",
            f"pushd {homes}; cat bob/.npmrc",
        ):
            assert cr.named_as_written(fill + tail, known, cwd)[0] is not None, (count, form, tail)
    # a line that reads no store, past the folders followed, passes where no path climbs
    plain = "; ".join(f"cd d{k}" for k in range(count)) + "; cat notes.txt"
    assert cr.named_as_written(plain, known, cwd)[0] is None, count


#: the spellings of the Azure CLI's folder (`.azure`, `.azur?`, `.azur[e]`, ...): each a
#: folder of its own that may lead to a store
AZURE_SPELLED = ["".join(v) for v in itertools.product(*[(c, "?", f"[{c}]") for c in "azure"])]


@pytest.mark.parametrize(("home", "homes"), [("/home/me", "/home"), ("c:/users/me", "c:/users")])
def test_a_folder_followed_is_counted_once_however_it_is_written(home, homes):
    # the folders a line's moves reach that lead to a store are followed up to
    # MAX_FOLDERS, each counted once however it is written: a climb above the home folder
    # is followed both from where the home folder is written in full and from `~`, so each
    # other user's home folder below it is reached as `~/../u1` and as `/home/u1`, one
    # folder. 64 of them are followed, and a read after them is read where the line is;
    # past 64 the line is lost there: a relative read is refused as unread, a line that
    # reads none passes, and a store's whole path is refused for it. Joined by `&&`
    known = [(home, "~")]
    cwd = home + "/proj"
    assert cr._in_full(["~", "..", "u1"], cr._roots(known)) == (*homes.split("/"), "u1")

    def moves(count):
        return "cd ~/.. && " + " && ".join(f"cd u{k} && cd .." for k in range(count))

    assert cr.named_as_written(moves(64) + " && cd u0 && cat notes.txt", known, cwd)[0] is None
    found = cr.named_as_written(moves(65) + " && cd u0 && cat notes.txt", known, cwd)[0]
    assert found is not None and found.key == "unread"
    assert cr.named_as_written(moves(70), known, cwd)[0] is None
    assert cr.named_as_written(moves(70) + " && ls -la", known, cwd)[0] is None
    found = cr.named_as_written(moves(70) + " && cat ~/.npmrc", known, cwd)[0]
    assert found is not None and found.key == "npm"
    # written in full (`/home/u1`, `c:/users/u1`), the 65th is lost all the same

    def full(count):
        return " && ".join(f"cd {homes}/u{k}" for k in range(count)) + " && cat notes.txt"

    assert cr.named_as_written(full(64), known, cwd)[0] is None
    found = cr.named_as_written(full(65), known, cwd)[0]
    assert found is not None and found.key == "unread"
    # every other user's home folder is the home folder to 0.23.0's count: one, never past
    # its most
    roots = cr._roots(known)
    moved = [["cd", f"~/../u{k}"] for k in range(70)]
    assert cr._past_most_folders(moved, lambda word: [word], known, roots, cwd) is None


#: lines 0.23.0 refused for the folders their moves reach that may lead to a store, which
#: the count of the folders followed does not see: the folder the line starts in counts
#: (the home folder), folders above the home folder count, and each move is followed from
#: where the line would stand if every move happened, past folders cut or lost. `{homes}`:
#: the folder of home folders; `{name}`: the home folder's own name
COUNTED_AS_0230 = {
    "64 spellings from the home folder": (
        "~",
        "; ".join(f"cd ~/.{v}" for v in AZURE_SPELLED[:64]),
    ),
    "the root and the folder of homes, then 63 spellings": (
        "~/proj",
        "cd /; cd {homes}; " + "; ".join(f"cd ~/.{v}" for v in AZURE_SPELLED[:63]),
    ),
    "seven moves cut, a climb to the home folder, then 65 spellings climbed to": (
        "~/proj",
        "cd a; cd b; cd c; cd d; cd e; cd f; cd g; cd ../../../../../../../..; cd .azure; "
        + "; ".join(f"cd ../.{v}" for v in AZURE_SPELLED[1:65]),
    ),
    "a store's folder, a move away, then 32 spellings climbed to from each counted": (
        "~/proj",
        "cd ~/.azure && cd /tmp && " + " && ".join(f"cd ../.{v}" for v in AZURE_SPELLED[1:33]),
    ),
    "65 other users' home folders, lost, then 66 spellings climbed to": (
        "~/proj",
        " && ".join(f"cd ~/../u{k}" for k in range(65))
        + " && cd ../{name}/.azure && "
        + " && ".join(f"cd ../.{v}" for v in AZURE_SPELLED[1:66]),
    ),
}


@pytest.mark.parametrize("tail", ["", "; ls", "; pwd", "; cat x"])
@pytest.mark.parametrize(("home", "homes"), [("/home/me", "/home"), ("c:/users/me", "c:/users")])
@pytest.mark.parametrize("label", sorted(COUNTED_AS_0230))
def test_a_line_0_23_0_refused_for_its_count_of_folders_is_refused(label, home, homes, tail):
    # 0.23.0's count of the folders a line's moves reach that may lead to a store is kept
    # apart from where the line stands, with its own cap: what is cut, lost or past the
    # folders followed shrinks none of it, and past its most the line is refused for the
    # store, whatever follows
    where, line = COUNTED_AS_0230[label]
    line = line.format(homes=homes, name=home.rsplit("/", 1)[1]) + tail
    cwd = home + where[1:]
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "azure", (label, tail, found)
    if label.startswith("64 spellings"):
        # from the home folder, which counts, 63 of them are the most that pass, as in 0.23.0
        fewer = "; ".join(f"cd ~/.{v}" for v in AZURE_SPELLED[:63]) + tail
        assert cr.named_as_written(fewer, [(home, "~")], cwd)[0] is None, tail


#: lines that climb above the home folder before their moves into the Azure CLI's folder,
#: each a folder 0.23.0's count counted once however the line wrote it: the folder of home
#: folders (`~/..`, read from `~` and from where the home folder is written in full) and
#: the root (`/`, `/..`, `/../..`, `~/../..`). Where the line starts, its moves before the
#: spellings, and the most spellings 0.23.0 let through after them
CLIMBED_AS_0230 = {
    "the folder of homes, one climb above it": ("~", "cd ~/..; cd ..; ", 62),
    "the folder of homes, 62 climbs above it": ("~", "cd ~/..; " + "cd ..; " * 62, 62),
    "the folder of homes, one climb above it, from ~/proj": ("~/proj", "cd ~/..; cd ..; ", 63),
    "the root written three ways, from ~/proj": ("~/proj", "cd /; cd /..; cd /../..; ", 63),
}


@pytest.mark.parametrize(("home", "homes"), [("/home/me", "/home"), ("c:/users/me", "c:/users")])
@pytest.mark.parametrize("label", sorted(CLIMBED_AS_0230))
def test_one_folder_counts_once_in_0_23_0_s_count(label, home, homes):
    # 0.23.0's count, kept apart, counts each folder once as 0.23.0 did: a climb is read
    # one way, from `~` as written, and a climb above a root or above `~/..` is never
    # counted again. So the most spellings 0.23.0 let through after the climbs pass, and
    # one more is refused for the Azure CLI's folder, as in 0.23.0
    where, before, most = CLIMBED_AS_0230[label]
    known, cwd = [(home, "~")], home + where[1:]

    def spelled(count):
        return before + "; ".join(f"cd ~/.{v}" for v in AZURE_SPELLED[:count])

    assert cr.named_as_written(spelled(most), known, cwd)[0] is None, label
    found = cr.named_as_written(spelled(most + 1), known, cwd)[0]
    assert found is not None and found.key == "azure", (label, found)


@pytest.mark.parametrize(
    ("home", "cwd", "homes"),
    [("/home/me", "/srv/app/x", "/home"), ("c:/users/me", "c:/w/app/x", "c:/users")],
)
def test_a_line_of_many_moves_is_judged_in_time(home, cwd, homes):
    # each move into a new folder adds one folder the line may stand in, past MAX_FOLDERS
    # those that lead to no store are cut, for certain or on a guess: a line of 300
    # moves is judged in time (seconds where none are cut), a climb on it is
    # refused, and a move that climbs from the folders cut leaves no folder known
    known = [(home, "~")]
    moves = "; ".join(f"cd d{k}" for k in range(300))
    climb = "cd " + "../" * 12 + homes.split("/", 1)[1] + "/bob"
    cases = [
        (moves + "; cat notes.txt", None),
        (moves + "; cat ../x", "unread"),
        (moves + f"; {climb}; cat .npmrc", "unread"),
        (moves + "; cd ~/.aws; cat credentials", "aws"),
        # a climb from the folders cut may reach any folder: none is known after it
        (moves + "; cd ..; cat notes.txt", "unread"),
        # cmd's and PowerShell's `cd..`, whose word names no climb, the same
        (moves + "; cd..", None),
        (moves + "; cd..; cat notes.txt", "unread"),
        # a climb above the root stays at the root: no new folder each time
        ("cd " + homes.split("/")[0] + "/; " + "cd ..; " * 300 + "cat x", None),
    ]
    for line, key in cases:
        took = []
        for _ in range(2):
            began = time.perf_counter()
            found = cr.named_as_written(line, known, cwd)[0]
            took.append(time.perf_counter() - began)
        assert (found and found.key) == key, (line[-60:], found)
        assert min(took) < 0.5, (line[-60:], took)
    # a climb above the root is the root: the line stands there once
    assert cr._at_root(["", "..", ".."]) == [""] and cr._at_root(["c:", ".."]) == ["c:"]
    assert cr._at_root(["~", ".."]) == ["~", ".."]


@pytest.mark.parametrize(
    ("home", "cwd", "homes"),
    [("/home/me", "/srv/app/x", "/home"), ("c:/users/me", "c:/w/app/x", "c:/users")],
)
def test_a_line_of_many_moves_is_decided_by_where_its_last_moves_go(home, cwd, homes):
    # the decisions of the timed test above, untimed: past the folders followed, a climb
    # from the folders cut (`cd ..`, and cmd's and PowerShell's `cd..`) leaves no folder
    # known, and a climb above the root stays at the root
    known = [(home, "~")]
    moves = "; ".join(f"cd d{k}" for k in range(300))
    for climb in ("cd ..", "cd.."):
        found = cr.named_as_written(f"{moves}; {climb}; cat notes.txt", known, cwd)[0]
        assert found is not None and found.key == "unread", climb
    root = "cd " + homes.split("/")[0] + "/; " + "cd ..; " * 300 + "cat x"
    assert cr.named_as_written(root, known, cwd)[0] is None


def _count_work(monkeypatch):
    """The work of each line judged after it, counted: each folder judged for whether it
    may lead to a store, each folder of each set merged, and each search of a folder's
    part for a wildcard."""
    counts = {"judged": 0, "merged": 0, "searched": 0}
    leads_in, merged, glob = cr._leads_in, cr._merged, cr._GLOB

    def counted_leads_in(roots):
        leading = leads_in(roots)

        def counted(folder):
            counts["judged"] += 1
            return leading(folder)

        return counted

    def counted_merged(*sets):
        counts["merged"] += sum(len(places) for places in sets)
        return merged(*sets)

    class Glob:
        def search(self, text):
            counts["searched"] += 1
            return glob.search(text)

    monkeypatch.setattr(cr, "_leads_in", counted_leads_in)
    monkeypatch.setattr(cr, "_merged", counted_merged)
    monkeypatch.setattr(cr, "_GLOB", Glob())
    return counts


#: the placements the counted tests judge a line from: the gate's home folder far from
#: the folder the line runs in, on POSIX and Windows paths, and above it
COUNTED_PLACES = [
    ("/home/me", "/srv/app/x"),
    ("c:/users/me", "c:/w/app/x"),
    ("/home/me", "/home/me/proj"),
]


@pytest.mark.parametrize(
    "line",
    [("cd a; " * 681)[:4096], "; ".join(f"cd d{k}" for k in range(300)), "cd a/a/a/a; " * 300],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_a_line_of_many_moves_does_work_in_proportion_to_its_moves(home, cwd, line, monkeypatch):
    # counted, not timed: a line of moves into new folders is followed once per command.
    # The folders the line stood in before each move are followed only for a `cd -`,
    # where the line has stood is merged only where a move back or `~-` reads it, and a
    # folder's parts are searched for a wildcard only where it is as long as a folder a
    # wildcard may name (each of these done again at each command, `cd a; ` written 681
    # times takes close to half a second). Merged, each of
    # these lines stays under 12 folders a move; following the folders before each move
    # on a line with no `cd -` merges 28 a move on the 300 moves into new folders
    counts = _count_work(monkeypatch)
    moves = line.count("cd ")
    assert cr.named_as_written(line, [(home, "~")], cwd)[0] is None
    assert counts["judged"] < 30 * moves, counts
    assert counts["merged"] < 20 * moves, counts
    assert counts["searched"] < moves, counts
    # a `cd -` after them still goes back to where the line stood before its last move
    back = line.rstrip("; ") + "; cd ~/.aws; cd /tmp; cd -; cat credentials"
    found = cr.named_as_written(back, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "aws"


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_move_that_only_climbs_is_followed_as_one_that_never_fails(home):
    # counted: `cd ..` never fails, as 0.22.1 read it, so after it the line stands where it
    # went and in the folder it climbed from only where that may lead to a store. Ten such
    # moves joined by `;` from eleven folders below the home folder are followed in 114
    # steps on either system; read as moves that may fail, each folder climbed from would
    # stay where the line may stand (384 steps). The bound is the count measured, and half
    # of it again
    line = "; ".join(["cd .."] * 10) + "; ls"
    with cr.counted_work() as work:
        found = cr.named_as_written(line, [(home, "~")], home + "/a/b/c/d/e/f/g/h/i/j/k")[0]
    assert found is None
    assert work[0] <= 171, work[0]


#: lines of aliases at the length limit, each value followed from where each `alias` stands,
#: the steps measured for each on either system, and what a climb after them is refused for
ALIASES_AT_THE_CAP = {
    "into home folders": (lambda k: f"alias a{k}='cd /home/u{k}'", 65_398, "unread"),
    "below the home folder": (lambda k: f"alias a{k}='cd ~/p{k}'", 119_506, "unread"),
    "up": (lambda k: f"alias a{k}='cd ..'", 142_797, None),
    "each runs the one before": (
        lambda k: f"alias a{k}='a{k - 1}; cd /home/u{k}'" if k else "alias a0='cd /home/u0'",
        159_577,
        "unread",
    ),
}


@pytest.mark.parametrize("label", ALIASES_AT_THE_CAP)
@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_line_of_aliases_follows_each_value_once_from_each_folder(home, label):
    # counted: each value moves the line from a folder it may stand in once, however many
    # `alias` commands come after it. Followed again at each, the moves into home folders
    # count 3,130,398 steps where 65,398 are measured here, and the aliases that each run
    # the one before 2,232,822 where 159,577 are. The bound is the count, and half of it again
    unit, measured, key = ALIASES_AT_THE_CAP[label]
    parts = []
    while len("; ".join([*parts, unit(len(parts))]) + "; cat ../notes.txt") <= 4096:
        parts.append(unit(len(parts)))
    with cr.counted_work() as work:
        line = "; ".join(parts) + "; cat ../notes.txt"
        found = cr.named_as_written(line, [(home, "~")], home + "/proj")[0]
    assert (found and found.key) == key
    assert work[0] <= measured * 3 // 2, work[0]
    if label == "up":
        # nothing calls these, so the line stands where it began; a store named in a folder
        # they reach is refused all the same
        for read in ("cat .npmrc", "cat bob/.npmrc", "cat ../bob/.npmrc"):
            line = "; ".join([*parts[:208], read])
            found = cr.named_as_written(line, [(home, "~")], home + "/proj")[0]
            assert found is not None and found.key == "npm", read


# --- where a climb goes, worked out once for a line --------------------------------------


def _asked(roots):
    """Folders and climbs whose answers differ by each of: the folder, the parts, the
    folders read as the home folder."""
    folders = [("~",), ("~", "x"), ("", "home", "me"), ("", "srv"), ("..",), ("~", "..")]
    climbs = [("..",), ("..", ".."), ("..", "bob"), ("..", "..", "bob", ".npmrc"), ("x",)]
    return [(f, p, [tuple(w) for w in cr._walked(f, p, roots)]) for f in folders for p in climbs]


def test_a_climb_kept_for_a_line_is_the_one_of_its_folder_parts_and_home():
    # one answer for each folder and each path climbed, for the home folder of the line it
    # was made for: asked in any order and again, each is what the climb itself gives
    placed = [cr._roots([(home, "~")]) for home in ("/home/me", "/srv/me/x", "c:/users/me")]
    tables = [cr._climbs_in(roots) for roots in placed]
    for order in (1, -1, 1):
        for roots, climb in list(zip(placed, tables))[::order]:
            for folder, parts, went in _asked(roots)[::order]:
                assert climb(folder, parts) == went, (folder, parts, roots)
    answers = [[went for _f, _p, went in _asked(roots)] for roots in placed]
    assert answers[0] != answers[1]  # the home folder is part of the answer


def test_a_climb_kept_for_a_line_counts_the_step_it_counted():
    # an answer kept is a step as the climb was: the work budget stops a line where it did,
    # and no line keeps more answers than it counts steps
    roots = cr._roots([("/home/me", "~")])
    for folder, parts, _went in _asked(roots):
        with cr.counted_work() as once:
            cr._walked(folder, parts, roots)
        climb = cr._climbs_in(roots)
        for _ in range(3):
            with cr.counted_work() as work:
                climb(folder, parts)
            assert work[0] == once[0] == 1


def test_a_line_works_out_each_climb_once(monkeypatch):
    # 584 moves up, each from the folders above reached before it: each folder is climbed
    # from once, never again at each move after it (over 36,000 climbs). 1,899 are measured,
    # most of them the folders above each command; the bound is that and half of it again
    asked = []
    walked = cr._walked

    def counted(folder, parts, roots=()):
        asked.append((tuple(folder), tuple(parts)))
        return walked(folder, parts, roots)

    monkeypatch.setattr(cr, "_walked", counted)
    line = "cd ..; " * 584 + "ls"
    assert cr.named_as_written(line, [("/home/me", "~")], "/home/me/proj/src")[0] is None
    assert len(asked) <= 2_849, len(asked)


def test_two_calls_share_no_climb(tmp_path, monkeypatch):
    # the same line judged again by the same policy, its home folder or its working folder
    # moved between the calls: two folders up from `~/x` and into `home/bob` is another
    # user's home folder where the gate's lies at the root, and is not below `/home`. By
    # the gate's own reader alone, which keeps where a climb goes
    for name, _read_as in cr.MOVED:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr,))
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy()
    root = "C:" if os.name == "nt" else ""
    line = f"cd ~/x && cd ../../{HOMES}/bob && cp -r . /tmp/o"
    judged = []
    for home in (f"{root}/me", f"{root}/{HOMES}/me") * 2:
        for name in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(name, home)
        monkeypatch.setenv("CODEX_HOME", home + "/.codex")
        judged.append(
            [(f.check, f.context.get("store")) for f in policy("Bash", {"command": line})]
        )
    assert judged[0] == judged[2] and judged[1] == judged[3] and judged[0] != judged[1], judged
    # and the working folder: two folders up from `~/proj` is above the home folder, two up
    # from `~/a/b/c` is below it
    up = "cd ..; cd ..; cat bob/.npmrc"
    for folder in ("proj", "a/b/c"):
        (tmp_path / "users" / "me" / folder).mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "users" / "me"))
    judged = []
    for folder in ("proj", "a/b/c", "proj", "a/b/c"):
        monkeypatch.chdir(tmp_path / "users" / "me" / folder)
        judged.append([(f.check, f.context.get("store")) for f in policy("Bash", {"command": up})])
    assert judged[0] == judged[2] and judged[1] == judged[3] and judged[0] != judged[1], judged


# --- a line whose folder is lost -----------------------------------------------------------


#: ways a line's folder is lost, then a way out: what each reads after it
LOST = "; ".join(f"cd d{k}; cd .." for k in range(40))
AFTER_LOST = [
    ("cat notes.txt", "unread"),
    ("cd sub; cat notes.txt", "unread"),
    ("cd sub && cat notes.txt", "unread"),
    ("cd ..; cp -r . /tmp/o", "unread"),
    ("(cd sub; cat notes.txt)", "unread"),
    ("bash -c 'cd sub; cat notes.txt'", "unread"),
    ("cd ../.aws; cat credentials", "unread"),
    ("cd sub; cat ~/.npmrc", "npm"),
    ("cd sub; cd ~/.aws && cat credentials", "aws"),
    ("cd sub; cd ~/proj && cat README.md", None),
    ("cd sub; ls", None),
    ("cd sub; cd ..; make", None),
]


@pytest.mark.parametrize(("after", "key"), AFTER_LOST)
@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_line_whose_folder_is_lost_stays_lost_until_a_move_says_where(home, after, key):
    found = cr.named_as_written(f"{LOST}; {after}", [(home, "~")], home + "/proj/src")[0]
    assert (found and found.key) == key


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_relative_move_of_a_lost_line_is_not_followed(home):
    # counted: wherever a relative move takes a lost line, it stays lost, and a relative
    # path read there is refused, so the move is not followed from each folder the line
    # may still stand in on a guess. 31,836 steps measured on either system, and the bound
    # half of it again; followed, this line counts 448,338
    line = LOST + "; cd e; cd .." * 100 + "; ls"
    with cr.counted_work() as work:
        assert cr.named_as_written(line, [(home, "~")], home + "/proj/src")[0] is None
    assert work[0] <= 47_754, work[0]


#: moves that use up the folders a line's moves are followed into once it is lost (with the
#: whole move after them nine: fewest found, not proven): a lost line's relative moves used
#: them up too, though none could say where it stood, and the whole move after them was
#: lost as well. From `~/proj/src`
USED_UP = "cd ~; cd ../u1; cd .gnupg; cd ../u2; cd d; cd .gnupg; cd ../u3; cd u4/.config"
#: a whole move into a folder the line names, joined to its read: decided as the short line
WHOLE_MOVE = [
    ("cd ~/.aws && cat notes.txt", None),
    ("cd ~/.kube && cat x/y.txt", None),
    ("cd ~/.aws && cat credentials", "aws"),
    ("cd ~ && cat .npmrc", "npm"),
    ("cd ~/.. && cp -r me /tmp/o", "home"),
    ("cd ~/.ssh && cat id_rsa", "ssh"),
    ("cd ~/.aws && cat notes.txt && cat ../.npmrc", "npm"),
]
#: a move that may not have happened, or whose folder the line does not say: still lost
STILL_LOST = [
    "cd ~/.aws || cat credentials",
    "cd ~/.aws; cat notes.txt",
    "cd ~/.aws & cat notes.txt",
    "! cd ~/.aws && cat notes.txt",
    "cd $x && cat notes.txt",
    "cd - && cat notes.txt",
    "cd sub && cat notes.txt",
    "cd .. && cat notes.txt",
    "cd(){ :; }; cd ~/.aws && cat notes.txt",
    "alias cd=true; cd ~/.aws && cat notes.txt",
    'eval "$x"; cd ~/.aws && cat notes.txt',
    ". ./env.sh; cd ~/.aws && cat notes.txt",
    "source ./env.sh; cd ~/.aws && cat notes.txt",
    "trap 'cd /tmp' DEBUG; cd ~/.aws && cat notes.txt",
    "$p x; cd ~/.aws && cat notes.txt",
    "export BASH_ENV=./x; cd ~/.aws && cat notes.txt",
    "CDPATH=/tmp; cd ~/.aws && cat notes.txt",
    "HOME=/srv; cd ~/.aws && cat notes.txt",
    "cmd /c 'cd ~/.aws && type notes.txt'",
    # what follows the read stands where the move went, or where the line was if it failed
    "cd ~/.aws && cat notes.txt; cat ../.npmrc",
    "cd ~/.aws && cat notes.txt || cat notes.txt",
    "cd ~/.aws && cat notes.txt; cd sub && cat notes.txt",
    "cd ~/.aws && cat notes.txt; cp -r . /tmp/o",
]


@pytest.mark.parametrize(("short", "key"), WHOLE_MOVE)
@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_whole_move_out_of_a_lost_line_decides_as_the_short_line(home, short, key):
    for line in (short, f"{USED_UP}; {short}"):
        found = cr.named_as_written(line, [(home, "~")], home + "/proj/src")[0]
        assert (found and found.key) == key, line


@pytest.mark.parametrize("tail", STILL_LOST)
@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_a_lost_line_stays_lost_where_no_move_says_where_it_went(home, tail):
    found = cr.named_as_written(f"{USED_UP}; {tail}", [(home, "~")], home + "/proj/src")[0]
    assert found is not None and found.key == "unread"


#: a folder named in full: no change of the home folder moves it, and on Windows no shell
#: decides where it is (:data:`recusal._credentials._SHELL_PLACED`)
IN_FULL = "c:/srv/x" if os.name == "nt" else "/srv/x"


@pytest.mark.parametrize(
    "first",
    ["cd(){ :; }", "CDPATH=/tmp", 'eval "$x"', ". ./env.sh", "trap 'cd /tmp' DEBUG", "$p x"],
)
def test_a_lost_line_stays_lost_where_its_lost_part_may_change_what_a_move_does(first):
    home = "c:/users/me" if os.name == "nt" else "/home/me"
    for begin, key in ((USED_UP, None), (f"{first}; {USED_UP}", "unread")):
        line = f"{begin}; cd {IN_FULL} && cat notes.txt"
        found = cr.named_as_written(line, [(home, "~")], home + "/proj/src")[0]
        assert (found and found.key) == key, line


@pytest.mark.parametrize("first", ["cd(){ :; }", "alias cd=true", "HOME=/srv", "CDPATH=/tmp"])
@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_the_whole_line_is_read_for_what_changes_a_move_the_lost_part_too(home, first):
    for line in (f"{first}; {USED_UP}", f"{USED_UP}; {first}"):
        line += "; cd ~/.aws && cat notes.txt"
        found = cr.named_as_written(line, [(home, "~")], home + "/proj/src")[0]
        assert found is not None and found.key == "unread", line


# --- whether a folder leads to a store ------------------------------------------------------


def test_a_name_no_store_has_is_tried_against_the_stores_once(monkeypatch):
    # forty values, each moved into: 0.23.0's count reads each move from every folder
    # reached before it, over 12,000 folders, each a new one. Whether a folder leads to a
    # store is asked of its last name first, once for each name: 2,255 tries measured, and
    # the bound half of them again (over 500,000, each folder tried against every store)
    cr.forget()
    tried = []
    matches = cr._matches

    def counted(word, part, dots):
        tried.append(word)
        return matches(word, part, dots)

    monkeypatch.setattr(cr, "_matches", counted)
    line = " && ".join(f"x=d{k} && cd $x" for k in range(40)) + " && ls"
    assert cr.named_as_written(line, [("/home/me", "~")], "/home/me/proj")[0] is None
    assert len(tried) <= 3_382, len(tried)


def test_a_folder_leads_to_the_store_it_led_to_in_0_23_0():
    # every way down to each store, its names written out, with a wildcard, shortened by
    # Windows or worked out when the line runs, alone and below other folders: the quick
    # answer for a name no store has is the one the whole reading gives
    def spelled(name):
        head = name.lstrip(".").split(".")[0][:6]
        return [name, name[:-1] + "?", name[:2] + "*", "*", head + "~1", cr.COMPUTED, name + "x"]

    folders = {("~",), ("",), (), ("c:",), ("~", ".."), ("src",), ("~", "src")}
    for store in cr.STORES:
        full = [name for name in store.base.split("/")[1:] if name]
        names = [[name] for name in full] + [list(part.names) for part in store.parts]
        for n in range(len(names)):
            way = [each[0] for each in names[:n]]
            wild = [name[:-1] + "?" for name in way]
            for last in {text for name in names[n] for text in spelled(name)}:
                for begin in ([], ["~"], ["src"], ["~", "src"], ["", "srv"], ["~", ".."], ["c:"]):
                    folders.add((*begin, *way, last))
                    folders.add((*begin, *wild, last))
                    folders.add((*begin, *way, last, "x"))
                    folders.add((*begin, "x", last))
    leading = 0
    for folder in sorted(folders):
        for ask in ("leads", "store_of"):
            now, then = getattr(cr, ask)(folder), getattr(cr_0230, ask)(folder)
            assert (now and now.key) == (then and then.key), (ask, folder)
            leading += now is not None
    assert len(folders) > 5000 and leading > 1000, (len(folders), leading)


#: the most folders a set the line keeps holds: four times :data:`MAX_FOLDERS`, and a
#: mark of each kind of cut (:func:`_kept`)
MOST_KEPT = 4 * cr.MAX_FOLDERS + 2

#: the shapes of brackets that move inside, joined to each other, as long as the 4096
#: cap allows: where each doubles the folders the line stands in for certain after it, one
#: takes over 8 seconds
BRACKETS_AT_THE_CAP = {
    "and||": " || ".join(f"(cd d{k} && cd x)" for k in range(200)) + " || cd -",
    "semi||": " || ".join(f"(cd d{k}; cd x)" for k in range(221)) + " || cd -",
    "semi&&": " && ".join(f"(cd d{k}; cd x)" for k in range(221)) + " && cd -",
    "semi;": "; ".join(f"(cd d{k}; cd x)" for k in range(247)) + "; cd -",
}


@pytest.mark.parametrize(
    ("line", "sure"),
    [
        (("cd a && " * 511).rstrip("& "), 1),
        # the folders before the last move are cut past the most followed, whether the
        # line stood in each for certain or not
        ("cd a && " * 511 + "cd -", 1),
        (("cd a || " * 511).rstrip("| "), 0),
        ("cd a || " * 511 + "cd -", 0),
        ("cd a; " * 681 + "cd -", 0),
    ],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_a_chain_of_many_moves_does_work_in_proportion_to_its_moves(
    home, cwd, line, sure, monkeypatch
):
    # counted, not timed, as for a line joined by `;` above. A chain of `&&` keeps where
    # the line stands if one of its moves failed, each folder there for certain, and with
    # a `cd -` the folders the line stood in before its last move: each set gains a
    # folder at each move, and each command merges it again. Each is cut as where a
    # command begins is, to at most MOST_KEPT folders, so the work of each move is
    # bounded by the sets it keeps (``sure``), never by the moves before it. A chain of
    # `||` that moves into one folder again and again stands in no new folder
    counts = _count_work(monkeypatch)
    moves = line.count("cd ")
    assert cr.named_as_written(line, [(home, "~")], cwd)[0] is None
    bound = (sure * MOST_KEPT + 30) * moves
    assert counts["judged"] < bound, counts
    assert counts["merged"] < bound, counts
    assert counts["searched"] < moves, counts
    # a `cd -` after them still goes back to where the line stood before its last move
    back = line + "; cd ~/.aws; cd /tmp; cd -; cat credentials"
    found = cr.named_as_written(back, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "aws"


@pytest.mark.parametrize("shape", sorted(BRACKETS_AT_THE_CAP))
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_brackets_that_move_do_work_in_proportion_to_their_moves(home, cwd, shape, monkeypatch):
    # counted, not timed: a folder reached only inside brackets is a guess after them
    # where it leads to no store, so the folders the line stands in for certain are not
    # doubled at each bracket (doubled, 30 brackets judge and merge over 1,200 folders a
    # move, and a line at the cap takes over 8 seconds). Each move's
    # work is bounded by the sets it keeps, and a folder's parts are searched for a
    # wildcard at most twice a move (four times, where each is looked at again)
    line = BRACKETS_AT_THE_CAP[shape]
    counts = _count_work(monkeypatch)
    moves = line.count("cd ")
    assert cr.named_as_written(line, [(home, "~")], cwd)[0] is None
    bound = (MOST_KEPT + 30) * moves
    assert counts["judged"] < bound, counts
    assert counts["merged"] < bound, counts
    assert counts["searched"] < 2 * moves, counts
    # a `cd -` after them still goes back to where the line stood before its last move
    back = line + "; cd ~/.aws; cd /tmp; cd -; cat credentials"
    found = cr.named_as_written(back, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "aws"


def _as_kept(places, leading):
    """Whether ``places`` holds no more than MOST_KEPT folders and, past MAX_FOLDERS or
    once a cut is marked, no folder that leads to no store, whether the line stands there
    for certain or on a guess: as :func:`_kept` leaves every set it cuts, and
    :meth:`_Stands._before` the folders before a move."""
    if len(places) > MOST_KEPT:
        return False
    if len(places) > cr.MAX_FOLDERS or cr._CUT in places:
        return all(folder in (cr._CUT, cr._LOST) or leading(folder) for folder in places)
    return True


#: the sets a command joined by `&&` merges: where the line stands if a move failed, each
#: folder there for certain, and the folders before the last move if one failed
AFTER_AND = {"failed", "failed for certain", "before, failed"}
#: and one joined by `||`: where the line stands if a move did what it does, and the
#: folders before the last move if one did
AFTER_OR = {"ok", "before, ok"}
#: and as brackets open and close: every set the line keeps
AT_BRACKETS = {"open", "close"}


def _look_at_all(stands, where):
    """Assert every set ``stands`` keeps is cut as :func:`_kept` cuts: where the line
    stands if the last command did what it does, if it failed, and for certain if it
    failed, where it stood, what the moves of a function or an alias reach, the folders
    before the last move (cut further where a command or a bracket begins with them, as
    the tests above look at), and each folder `pushd` keeps for a `popd`."""
    kept = {
        "ok": stands.ok,
        "failed": stands.failed,
        "failed for certain": stands.failed_sure,
        "where it stood": stands.before,
        "later": stands.later,
        **{f"before, {n}": places for n, places in enumerate(stands.prev)},
        **{f"pushed, {n}": places for n, places in enumerate(stands.pushed or ())},
    }
    for name, places in kept.items():
        assert _as_kept(places, stands.leading), (where, name, len(places))


@pytest.mark.parametrize(
    ("line", "sets"),
    [
        # guesses past MAX_FOLDERS where a move failed, and each folder for certain past
        # MOST_KEPT
        (("cd a && " * 511).rstrip("& "), AFTER_AND),
        # and the folders before the last move, each for certain, past MOST_KEPT
        ("cd a && " * 511 + "cd -", AFTER_AND),
        # guesses past MAX_FOLDERS where a move did what it does
        (" || ".join(f"cd d{k}" for k in range(300)), AFTER_OR),
        (" || ".join(f"cd d{k}" for k in range(300)) + " || cd -", AFTER_OR),
        # and the folders before the last move, after a failure of a chain whose folders
        # before were cut
        ("".join(f"cd d{k} || true && " for k in range(150)) + "cd -", AFTER_AND | AFTER_OR),
        # and after `||` joins brackets, each bringing the folders it stood in before its
        # own last move
        (
            " || ".join(f"(cd d{k} && cd x)" for k in range(8)) + " || cd -",
            AFTER_AND | AFTER_OR | AT_BRACKETS,
        ),
        # and brackets joined to each other, as long as the cap allows: a folder reached
        # only inside them is a guess after them where it leads to no store, cut past the
        # most followed
        (BRACKETS_AT_THE_CAP["and||"], AFTER_AND | AFTER_OR | AT_BRACKETS),
        (BRACKETS_AT_THE_CAP["semi||"], AFTER_OR | AT_BRACKETS),
        (BRACKETS_AT_THE_CAP["semi&&"], AFTER_AND | AT_BRACKETS),
        (BRACKETS_AT_THE_CAP["semi;"], AT_BRACKETS),
    ],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_a_chain_of_moves_keeps_each_set_it_merges_cut(home, cwd, line, sets, monkeypatch):
    # each set a command joined by `&&` or `||` merges is cut as where a command begins
    # is (`_kept`), and the folders before the last move as they are (`_before`), looked
    # at after each command, never only at the line's end; and every set the line keeps,
    # after each bracket opens and after each closes
    looked = set()
    join, join_prev = cr._Stands._join, cr._Stands._join_prev
    mark, close = cr._Stands._mark, cr._Stands._close

    def looked_mark(self, kind, value, *args):
        out = mark(self, kind, value, *args)
        if kind == "open" or (kind == "kw" and value in ("while", "until", "do")):
            looked.add("open")
            _look_at_all(self, "open")
        return out

    def looked_close(self, *args):
        close(self, *args)
        looked.add("close")
        _look_at_all(self, "close")

    def looked_join(self, joined, *args):
        join(self, joined, *args)
        merged = {}
        if joined == "&&":
            merged = {"failed": self.failed, "failed for certain": self.failed_sure}
        elif joined == "||":
            merged = {"ok": self.ok}
        for name, places in merged.items():
            looked.add(name)
            assert _as_kept(places, self.leading), (name, len(places))

    def looked_join_prev(self, joined, *args):
        join_prev(self, joined, *args)
        if joined in ("&&", "||"):
            name, n = ("before, failed", 1) if joined == "&&" else ("before, ok", 0)
            places = self.prev[n]
            looked.add(name)
            assert _as_kept(places, self.leading), (name, len(places))

    monkeypatch.setattr(cr._Stands, "_join", looked_join)
    monkeypatch.setattr(cr._Stands, "_join_prev", looked_join_prev)
    monkeypatch.setattr(cr._Stands, "_mark", looked_mark)
    monkeypatch.setattr(cr._Stands, "_close", looked_close)
    assert cr.named_as_written(line, [(home, "~")], cwd)[0] is None
    assert looked == sets


@pytest.mark.parametrize(
    "line",
    [
        *BRACKETS_AT_THE_CAP.values(),
        # moves back to any folder the line stood in, and moves given several folders
        "; ".join(f"cd d{k}" for k in range(300)) + "; cd $OLDPWD; cd ..; cat x",
        "; ".join(f"pushd d{k}" for k in range(300)) + "; popd +1; cat x",
        # bodies that move, and a function's
        "; ".join(f"{{ cd d{k}; cd x; }}" for k in range(150)) + "; cd -",
        "f() { cd a; }; " + "; ".join(f"cd d{k} && f" for k in range(200)),
        # lines built to carry a set past the most followed into each step that merges
        # one: `popd` with no `pushd` goes to any folder the line stood in, here 200 of
        # them, each for certain. After them: braces and a PowerShell `if`'s body that
        # move (where each of its commands stands, what its moves reach, and after it,
        # joined to nothing), cmd's `for ... do cd` into folders that lead to a store, a
        # function and an alias run, `pushd -n` given two folders
        "; ".join(f"cd d{k}" for k in range(200)) + "; popd; { cd a; cd b; }; cat y",
        "; ".join(f"cd d{k}" for k in range(200))
        + "; popd; if ($x) { "
        + "; ".join(f"cd e{k}" for k in range(150))
        + "; popd }; cat y",
        "; ".join(f"cd d{k}" for k in range(60))
        + "; if ($x) { "
        + "; ".join(f"cd e{k}" for k in range(60))
        + " }; cd -; cat y",
        # (and the folders before the last move, past the most followed where they lead
        # to a store, merged as the bracket closes)
        "; ".join(f"cd d{k}" for k in range(59))
        + "; if ($x) { "
        + "; ".join(f"cd /e{k}/.aws" for k in range(200))
        + "; popd; cd y }; cd -; cat z",
        "; ".join(f"cd d{k}" for k in range(200)) + "; popd; for %d in (a) do cd .aws; cd -",
        "f() { cd a; }; " + "; ".join(f"cd d{k}" for k in range(200)) + "; popd; f; cat y",
        "; ".join(f"cd d{k}" for k in range(130))
        + "; popd; f() { cd a; }; "
        + "; ".join(f"cd /y{k}; f" for k in range(140)),
        "alias go='cd src'; "
        + "; ".join(f"cd d{k}" for k in range(200))
        + "; popd; alias up='cd ..'; go; cat y",
        "; ".join(f"cd d{k}" for k in range(200)) + "; popd; pushd -n a b; cat y",
    ],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_every_set_the_line_keeps_is_cut_after_each_command(home, cwd, line, monkeypatch):
    # as each command is given them, after it, and at the line's end, every set the line
    # keeps is cut as where a command begins is, and the folders before the last move as
    # they are: no set is carried past its cut to the next command or to the next bracket
    made = []
    init, run = cr._Stands.__init__, cr._Stands._run

    def looked_init(self, *args):
        made.append(self)
        init(self, *args)

    def looked_run(self, *args):
        _look_at_all(self, "given")
        run(self, *args)
        _look_at_all(self, "command")

    # 0.23.0's count, kept apart, refuses a line past its most before the folders the line
    # stands in are read (:func:`_past_most_folders`): the line of 200 moves into `/eK/.aws`
    # is refused for `aws`, as 0.23.0 refused it. It is set aside here, so the sets kept on
    # such a line are looked at too
    if "/e199/.aws" in line:
        found = cr.named_as_written(line, [(home, "~")], cwd)[0]
        assert found is not None and found.key == "aws", found
    monkeypatch.setattr(cr, "_past_most_folders", lambda *args: None)
    monkeypatch.setattr(cr._Stands, "__init__", looked_init)
    monkeypatch.setattr(cr._Stands, "_run", looked_run)
    cr.named_as_written(line, [(home, "~")], cwd)
    assert made
    for stands in made:
        _look_at_all(stands, "end")
        for k, places in enumerate(stands.stood):
            assert _as_kept(places, stands.leading), ("stood", k, len(places))
        assert _as_kept(stands.end, stands.leading), ("end", len(stands.end))
        for body in stands.bodies:
            assert _as_kept(body[1], stands.leading), ("body", len(body[1]))
        for places in stands.pushed or ():
            assert _as_kept(places, stands.leading), ("pushed", len(places))


@pytest.mark.parametrize(
    ("line", "sets"),
    [
        ("cd a; " * 681 + "cd -", {"command"}),
        ("cd a && " * 511 + "cd -", {"command"}),
        ("cd a; " * 100 + "(true); " * 20 + "cd -", {"command", "bracket"}),
    ],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_the_folders_before_the_last_move_are_cut_where_each_command_begins(
    home, cwd, line, sets, monkeypatch
):
    # the folders before the last move, as each command and each bracket begins with
    # them: cut past the most followed where they lead to no store (`_before`)
    looked = set()
    run, mark = cr._Stands._run, cr._Stands._mark

    def looked_run(self, command, move, joined, here, prev, *args):
        looked.add("command")
        assert _as_kept(prev, self.leading), ("command", len(prev))
        return run(self, command, move, joined, here, prev, *args)

    def looked_mark(self, kind, value, *args):
        out = mark(self, kind, value, *args)
        if kind == "open" or (kind == "kw" and value in ("while", "until", "do")):
            looked.add("bracket")
            assert _as_kept(self.prev[0], self.leading), ("bracket", len(self.prev[0]))
        return out

    monkeypatch.setattr(cr._Stands, "_run", looked_run)
    monkeypatch.setattr(cr._Stands, "_mark", looked_mark)
    assert cr.named_as_written(line, [(home, "~")], cwd)[0] is None
    assert looked == sets


@pytest.mark.parametrize(
    ("line", "key"),
    [
        # joined by `;`: where the line stands if one of its moves failed is cut past the
        # folders followed, so a climbing move after `cd -` leaves no folder known
        ("cd a; " * 100 + "cd -; cd ..; cat x/notes.txt", "unread"),
        # joined by `&&`: `cd -` goes to the one folder the line stood in before its last
        # move, and a climb from it is read
        ("cd a && " * 100 + "cd - && cd .. && cat x/notes.txt", None),
        # after `||`: `cd -` goes to any folder the chain before it stood in, each for
        # certain, and past the most followed a climb from them is refused
        ("cd a && " * 100 + "cd a || cd - && cd .. && cat x/notes.txt", "unread"),
        # and with fewer folders than the most followed, a climb from each of them is read
        ("cd a && " * 30 + "cd a || cd - && cd .. && cat x/notes.txt", None),
    ],
)
@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_a_climbing_move_after_cd_dash_is_read_from_the_folders_before(home, cwd, line, key):
    # the folders before the last move: a move that climbs from them is read from each, and
    # refused past the most followed or where they are cut (`_LOST`)
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert (found and found.key) == key, (line[-60:], found)


@pytest.mark.parametrize(("home", "cwd"), COUNTED_PLACES)
def test_a_store_folder_before_the_last_move_is_read_after_cd_dash(home, cwd):
    # past the most followed, the folders the line stood in before its last move keep each
    # one that may lead to a store: `cd -` may go back to it, and a read there names the
    # store
    line = "cd ~/.aws && " + "cd a && " * 100 + "cd a || cd - && cat credentials"
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "aws", found


@pytest.mark.parametrize(
    ("line", "key"),
    [
        ("cd /tmp; cat ~-/credentials; cd ~/.aws", None),
        ("cd /tmp; cd ~/.aws; cd /srv; cat ~-/credentials", "aws"),
        ("cd ~/.aws; cd /tmp; cat ~-/credentials", "aws"),
    ],
)
def test_the_folder_before_the_last_move_is_one_the_line_stood_in_before_it(line, key):
    # `~-` is read from the folders the line stood in before the command that names it,
    # never from one a later move reaches
    found = cr.named_as_written(line, [("/home/me", "~")], "/srv/x")[0]
    assert (found and found.key) == key, (line, found)


def test_a_wildcard_names_a_folder_that_holds_stores_only_as_long_as_that_folder():
    # a wildcard is looked for only in a path as long as a folder it may name
    # (holds_stores): `~/.conf*`, `~/AppD*/R*` and `/ho*` hold stores, a folder under
    # each does not
    holds = (cr.HOLDS_KEY, cr.HOLDS_WHAT)
    for parts in (["~", ".conf*"], ["~", "appd*", "r?aming"], ["", "ho*"], ["c:", "u*"]):
        assert cr.holds_stores(parts) == holds, parts
    for parts in (["~", ".conf*", "nvim"], ["~", "appd*", "local"], ["", "ho*", "me"]):
        assert cr.holds_stores(parts) is None, parts


def test_a_folder_judged_to_hold_stores_is_read_where_a_move_reaches_it():
    # `C:\home` holds stores as `/home` does (holds_stores): a move there is followed
    known = [("/home/me", "~")]
    found = cr.named_as_written("cd C:/home; find . -exec x \\;", known, "c:/w/a")[0]
    assert found is not None and found.key == "holds"
    found = cr.named_as_written("cd ../../home; find . -exec x \\;", known, "c:/w/a")[0]
    assert found is not None and found.key == "holds"
    # judged as it is read: `~/../../ho*` is `/ho*`, a folder of home folders
    found = cr.named_as_written("cd ~/../../ho*; find . -exec x \\;", known, "/home/me/p")[0]
    assert found is not None and found.key == "holds"
    # and as it is read where that differs from how it is written: `/home/~/../*` is read
    # as `~/../*`, every folder beside the home folder
    found = cr.named_as_written("cd /home/~/../*; find . -exec x \\;", known, "/srv/a/b")[0]
    assert found is not None and found.key == "holds"


@pytest.mark.parametrize(
    ("line", "key"),
    [
        # an alias's value that moves takes the line where it reaches, for a store (0.22.1
        # read no alias's move)
        ("alias up='cd /home'; up; cat bob/.npmrc", "npm"),
        ("alias go='cd ~/.aws'; go; cat credentials", "aws"),
        # a command that runs it may not move: the line may stand where it was, and a
        # store read from there is refused
        ("alias go='cd src'; go; cat ../.npmrc", "npm"),
        ("alias go='cd src'; cat ../../notes.txt", "home"),
    ],
)
def test_an_alias_that_moves_moves_the_line_where_it_runs(line, key):
    found = cr.named_as_written(line, [("/home/me", "~")], "/home/me/proj")[0]
    assert (found and found.key) == key, (line, found)


@pytest.mark.parametrize(
    ("home", "cwd", "line", "key"),
    [
        # from the folder of home folders, a program's words after its own move are read
        # where the command stands too, as 0.22.1 read them: each names a home folder
        ("/home/me", "/home", "git -C bob status", "home"),
        ("/home/me", "/home", "git -C /home/bob config --list", "home"),
        ("c:/users/me", "c:/users", "git -C bob config --list", "home"),
        ("/home/me", "/srv/app/x", "git -C /home -C bob config -l", "home"),
        # a move glued to its option is read as 0.22.1 read the word too
        ("c:/users/me", "c:/work/proj/a", "git -CC:/Users/bob config -l", "home"),
        ("c:/users/me", "c:/work/proj/a", "git -Cx/../../../../users/bob config -l", "home"),
        # a climb, and a word the gate adds (`.` for what `git -C DIR grep` searches), are
        # read only where the program works
        ("/home/me", "/home/me", "git -C src grep TODO", None),
        ("/home/me", "/home/me/proj", "git -C src diff ../../proj2", None),
        ("/home/me", "/home/me/proj", "git -C ../../bob grep -e KEY", "home"),
    ],
)
def test_a_programs_words_after_its_own_move_are_read_where_it_moved_through(home, cwd, line, key):
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert (found and found.key) == key, (line, found)


@pytest.mark.parametrize(
    ("home", "cwd", "line"),
    [
        # the folder the line stands in, named in a move's folder, is where the move begins
        ("/home/me", "/home", "cd $PWD/bob && cat .npmrc"),
        ("/home/me", "/home", "cd ${PWD}/bob && cat .npmrc"),
        ("/home/me", "/home", "cd $(pwd)/bob && cat .npmrc"),
        ("/home/me", "/home/me/x", "cd $PWD/../../bob; cat .npmrc"),
        ("c:/users/me", "c:/users", "cd %CD%\\bob && cat .npmrc"),
        # a folder in another spelling of its start is read as the plain one
        ("c:/users/me", "c:/users/me", "cd file:\\\\\\c:\\users\\me\\..\\bob && cat .npmrc"),
        ("c:/users/me", "c:/users/me", "cd file:///c:/users/me/../bob && cat .npmrc"),
        ("c:/users/me", "c:/users/me", "cd \\\\?\\c:\\users\\bob && cat .npmrc"),
        # a drive's relative path is the relative path
        ("c:/users/me", "c:/users/me", "cd c:..\\bob && cat .npmrc"),
        ("c:/users/me", "c:/users/me/proj", "cd C:.. && cat .npmrc"),
        ("c:/users/me", "c:/users/me/proj", "Set-Location c:..; gc .npmrc"),
        # PowerShell's function and `trap`: a body stands where it runs
        ("c:/users/me", "c:/w/p", "function f { gc bob\\.npmrc }; cd C:\\Users; f"),
        ("c:/users/me", "c:/w/p", "trap { gc bob\\.npmrc }; cd C:\\Users"),
    ],
)
def test_a_moves_folder_is_read_in_each_spelling(home, cwd, line):
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "npm", (line, found)
    # a file's address with either slash is the path it names
    assert cr.spelled_homes("file:\\\\\\C:\\Users\\bob\\.npmrc") == "C:\\Users\\bob\\.npmrc"
    assert cr.spelled_homes("file:\\\\localhost\\C:\\x") == "C:\\x"


# ==== A plain move joined by `&&` or `||`, and what it may not narrow ====================
@pytest.fixture(autouse=True)
def _no_cdpath(monkeypatch):
    """No `CDPATH` from the environment the tests run in: where the gate's own is set, a
    folder a shell looks for along it is not known from the line (:func:`_plain_move`)."""
    monkeypatch.delenv("CDPATH", raising=False)


@pytest.fixture
def at_home(tmp_path, monkeypatch):
    """A line run in the gate's home folder; returns it."""
    home = tmp_path / "w" / "h"
    home.mkdir(parents=True)
    _point_home(monkeypatch, home)
    monkeypatch.chdir(home)
    return home


#: a folder named in full, away from the home folder. On Windows a folder written from a
#: root with no drive (`/tmp`) is not one: the shell decides which root it is under
#: (:func:`recusal._credentials._plain_move`)
ELSEWHERE = "D:/tmp" if os.name == "nt" else "/tmp"
#: from the home folder, moves that may land where they began, or whose folder the line
#: does not say, joined by `&&` to a read of a store: the read is judged from the folder
#: before the move too, so each is refused (0.23.0 refused each)
_LANDS_WHERE_IT_BEGAN = [
    'cd "" && cat .npmrc',
    "cd $x && cat .npmrc",
    'cd "$x" && cat .npmrc',
    "cd && cat .npmrc",
    "cd . && cat .npmrc",
    "cd ./ && cat .npmrc",
    "cd sub/.. && cat .npmrc",
    "cd ~+ && cat .npmrc",
    "cd ~0 && cat .npmrc",
    "cd ~+0 && cat .npmrc",
    "cd $PWD && cat .npmrc",
    'cd "$(pwd)" && cat .npmrc',
    "cd `pwd` && cat .npmrc",
    "cd ~ && cat .npmrc",
    "cd $HOME && cat .npmrc",
    "cd ~/ && cat .npmrc",
    "cd -- . && cat .npmrc",
    "cd -P . && cat .npmrc",
    "cd -L . && cat .npmrc",
    "cd %CD% && type .npmrc",
    "cd /d . && type .npmrc",
    "Set-Location . && Get-Content .npmrc",
    "Set-Location -Path . && Get-Content .npmrc",
    "Set-Location $PWD && Get-Content .npmrc",
    "sl $pwd && Get-Content .npmrc",
    "cd $env:USERPROFILE && Get-Content .npmrc",
    "pushd . && cat .npmrc",
    "popd && cat .npmrc",
    "cd zzz || cat .npmrc",
    # a `~` word other than the home folder's own, worked out from the folders the shell
    # keeps or from its users, or kept as written
    "cd ~1/x && cat .npmrc",
    "cd ~0/x && cat .npmrc",
    "cd ~+/x && cat .npmrc",
    "cd ~-/x && cat .npmrc",
    "cd ~bob/x && cat .npmrc",
    "cd ~1/../../.. && cat .npmrc",
    # where a move command may not be the shell's own, or its status may not say whether
    # it moved: `!`, a function or an alias for it, a builtin turned off, text the gate
    # does not read run before it, cmd
    "cd(){ :; }; cd /tmp && cat .npmrc",
    "alias cd=pushd; cd /tmp && cat .npmrc",
    "enable -n cd; cd /tmp && cat .npmrc",
    "! cd zzz && cat .npmrc",
    "eval x; cd /tmp && cat .npmrc",
    "source x; cd /tmp && cat .npmrc",
    ". x; cd /tmp && cat .npmrc",
    "$g; cd /tmp && cat .npmrc",
    "cd - && cat .npmrc",
    "bash -c 'eval x; cd /tmp && cat .npmrc'",
    "eval x; bash -c 'cd /tmp && cat .npmrc'",
    "function cd { }; cd /tmp && Get-Content .npmrc",
    "Set-Alias cd x; cd /tmp && Get-Content .npmrc",
    "${function:cd} = {}; cd /tmp && Get-Content .npmrc",
    "iex x; cd /tmp && Get-Content .npmrc",
    'cmd /c "cd D:\\x && type .npmrc"',
    # `CDPATH` given on the line may send a move by a bare name to a folder of that name
    # anywhere, the one the line began in among them
    "export CDPATH=..; cd h && cat .npmrc",
    "CDPATH=.. cd h && cat .npmrc",
    "declare -x CDPATH=..; cd h && cat .npmrc",
    "cdpath=(..); cd h && cat .npmrc",
    # the home folder's `~` after a command that may give `HOME` or `USERPROFILE` a value:
    # the gate cannot read every way one does, so `~` is known only in the line's first
    # command, or after commands that each keep it (HOME_KEPT), given no variable, in no
    # line nested in another
    "export HOME=~/sub; cd ~/.. && cat .npmrc",
    '$env:USERPROFILE = "$HOME\\sub"; cd ~/.. && Get-Content .npmrc',
    "export HOME=~/a/b; cd ~/../.. && cat .npmrc",
    "v=HOME; export $v=~/a/b; cd ~/../.. && cat .npmrc",
    "Set-Item -Path env:HOM? -Value x; cd ~/../.. && Get-Content .npmrc",
    "printf x; cd ~/../.. && cat .npmrc",
    "true; export HOME=~/a/b; cd ~/../.. && cat .npmrc",
    "echo x > env:HOME; cd ~/../.. && Get-Content .npmrc",
    "Write-Output x > Env:\\USERPROFILE; cd ~/../.. && Get-Content .npmrc",
    "echo ${HOME:=/x}; cd ~/../.. && cat .npmrc",
    ": ${HOME=/x}; cd ~/../.. && cat .npmrc",
    # the home folder given a value by text built as the line runs (f): not plain text
    "echo x > ('en'+'v:HO'+'ME'); cd ~/../.. && Get-Content .npmrc",
    'echo x > "en`v:HOME"; cd ~/../.. && Get-Content .npmrc',
    'echo x > "`e`n`v`:`H`O`M`E"; cd ~/../.. && Get-Content .npmrc',
    'echo x > "env`:H`OME"; cd ~/../.. && Get-Content .npmrc',
    "echo x > 'en''v:HOME'; cd ~/../.. && Get-Content .npmrc",
    "Write-Output x | Set-Item ('en'+'v:HO'+'ME'); cd ~/../.. && Get-Content .npmrc",
    "echo x > Microsoft.PowerShell.Core\\Environment::HO*; cd ~/../.. && Get-Content .npmrc",
    "echo x > Microsoft.PowerShell.Core\\Environment::HOME; cd ~/../.. && Get-Content .npmrc",
    "New-Item -Path ('Env'+':') -Name ('HO'+'ME') -Value x; cd ~/../.. && Get-Content .npmrc",
    "mkdir $(printf x) ; cd ~/../.. && cat .npmrc",
    "f() { cd ~/../.. && cat .npmrc; }; HOME=~/a/b; f",
    "env HOME=~/a/b bash -c 'cd ~/../.. && cat .npmrc'",
    "HOME=~/a/b bash -c 'cd ~/../.. && cat .npmrc'",
    "HOME=~/a/b cd ~/../.. && cat .npmrc",
    "while cd ~/../.. && cat .npmrc; do export HOME=~/a/b; done",
]
LANDS_WHERE_IT_BEGAN = [line.replace("/tmp", ELSEWHERE) for line in _LANDS_WHERE_IT_BEGAN]
#: from the home folder, a plain move into a folder the line names, joined by `&&`: the
#: read is judged where the move goes
LANDS_WHERE_IT_SAYS = [
    f"cd {ELSEWHERE} && cat .npmrc",
    "cd zzz && cat .npmrc",
    f"Set-Location {ELSEWHERE} && Get-Content .npmrc",
    f"bash -c 'cd {ELSEWHERE} && cat .npmrc'",
    "cd h && cat .npmrc",
    # a share's folder, named in full on every system
    "cd //srv/share && cat .npmrc",
    # the home folder's `~` in the line's first command: nothing before it changed `HOME`
    "cd ~/../.. && cat .npmrc",
]
#: on Windows, from the home folder, moves to a folder whose place the shell decides: a
#: drive with no slash after its colon (`{d}` is the home folder's drive: PowerShell reads
#: it on from the folder it keeps for that drive, the home folder here) and a root with no
#: drive (the current drive's root in PowerShell and cmd, Git's own root in Git Bash)
SHELL_PLACED = [
    "cd {d} && cat .npmrc",
    "Set-Location {d} && Get-Content .npmrc",
    "pushd {d} && cat .npmrc",
    "cd {d}. && cat .npmrc",
    "cd {d}x\\.. && cat .npmrc",
    "cd / && cat .npmrc",
    "cd \\ && cat .npmrc",
    'cd "/" && cat .npmrc',
    "cd /x/.. && cat .npmrc",
    "cd \\x\\.. && cat .npmrc",
    "cd /tmp && cat .npmrc",
    "Set-Location /tmp && Get-Content .npmrc",
    "bash -c 'cd /tmp && cat .npmrc'",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", LANDS_WHERE_IT_BEGAN)
def test_a_move_that_may_land_where_it_began_keeps_the_folder_before_it(at_home, shape, line):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and found[0].context["store"] == "npm", line


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", LANDS_WHERE_IT_SAYS)
def test_a_plain_move_joined_by_and_is_read_where_it_goes(at_home, monkeypatch, shape, line):
    # by the gate's own reader; 0.23.0's reads it from the folder before the move too.
    # Refused by the floor, as 0.23.0; an over-refusal
    _refused_by_0_23_0_alone(monkeypatch, shape, line)


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me", "/srv/a/b/h"])
@pytest.mark.parametrize(
    "line",
    [
        "while cd ~/../.. && cat .npmrc; do export HOME=~/a/b; done",
        "until cd ~/../.. && cat .npmrc; do export HOME=~/a/b; done",
    ],
)
def test_a_move_a_loop_may_run_again_after_home_changes_keeps_the_folder_before_it(home, line):
    # the loop runs the move again after its body gives `HOME` another value: `~/../..` may
    # then be the home folder the line began in
    found = cr.named_as_written(line, [(home, "~")], home)[0]
    assert found is not None and found.key == "npm", (line, found)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    "line", ["printf x; cd && cat ../.npmrc", "export HOME=x; cd && cat ../.npmrc"]
)
def test_a_move_given_no_folder_after_another_command_keeps_the_folder_before_it(
    in_project, shape, line
):
    # `cd` with no folder goes to `HOME`, which a command before it may have changed
    stores = {f.context.get("store") for f in _findings(shape, line) if f.check == READ}
    assert "npm" in stores, line


#: the programs that, run before a move by `~` (or one given no folder) at the line's top
#: level, giving no variable a value and naming none of the home folder's, keep `~` known
HOME_KEEPERS = [
    "mkdir", "md", "New-Item", "ni", "git", "echo", "Write-Host", "Write-Output", "true",
    "pwd", "ls", "dir", "touch", "npm", "pnpm", "yarn", "npx", "make", "cmake", "ninja",
    "python", "python3", "py", "pip", "pip3", "node", "cargo", "go", "dotnet",
]  # fmt: skip
#: from the home folder, a move by `~` after such commands, joined by `&&` to a read: the
#: read is judged where the move goes, so the home folder's `.npmrc` is not read
HOME_KEPT = [
    *(f"{word} x; cd ~/proj && cat .npmrc" for word in HOME_KEEPERS),
    "cd /x; pushd /y; popd; chdir /z; sl /w; Set-Location /v; cd ~/proj && cat .npmrc",
    "mkdir -p ~/proj/build && cd ~/proj/build && cat .npmrc",
    "mkdir -p x && echo start; cd ~/proj && cat .npmrc",
    "New-Item -ItemType Directory -Force ~/proj; Set-Location ~/proj && Get-Content .npmrc",
    # plain text: a quote that is a whole word, a backslash before a name's letter
    "echo 'hello world'; cd ~/proj && cat .npmrc",
    'git commit -m "fix it"; cd ~/proj && cat .npmrc',
    "mkdir -p build\\x; cd ~/proj && cat .npmrc",
    "cmake -DX=Y -G Ninja -S proj -B build; cd ~/proj && cat .npmrc",
    "echo a,b; cd ~/proj && cat .npmrc",
]
#: from the home folder, the same move after a command that may change the home folder
#: or that the gate does not follow: `~` is not known, and the read is judged from the
#: home folder as well
HOME_NOT_KEPT = [
    # a) a command before it not at the line's top level: in a bracket, a body, a loop,
    # after `!`, or the move itself in braces
    "(echo x); cd ~/proj && cat .npmrc",
    "{ echo x; }; cd ~/proj && cat .npmrc",
    "echo $(pwd); cd ~/proj && cat .npmrc",
    "echo $((1)); cd ~/proj && cat .npmrc",
    "Write-Output (1); cd ~/proj && Get-Content .npmrc",
    "if true; then echo x; fi; cd ~/proj && cat .npmrc",
    "for d in a; do echo x; done; cd ~/proj && cat .npmrc",
    "! echo x; cd ~/proj && cat .npmrc",
    "echo x; { cd ~/proj && cat .npmrc; }",
    "echo x; (cd ~/proj && cat .npmrc)",
    # b) a program not of the list, or not written as one
    "printf x; cd ~/proj && cat .npmrc",
    "\\echo x; cd ~/proj && cat .npmrc",
    "command echo x; cd ~/proj && cat .npmrc",
    "/bin/echo x; cd ~/proj && cat .npmrc",
    ": x; cd ~/proj && cat .npmrc",
    # c) a variable given a value before the move, or to it
    "X=1 echo x; cd ~/proj && cat .npmrc",
    "make CC=gcc; cd ~/proj && cat .npmrc",
    "echo x=1; cd ~/proj && cat .npmrc",
    "echo `export HOME=x`; cd ~/proj && cat .npmrc",
    "echo x; X=1 cd ~/proj && cat .npmrc",
    # d) a word that may name the home folder's variables or set one
    "echo env:x; cd ~/proj && cat .npmrc",
    "ni Variable:\\X -Value x; cd ~/proj && Get-Content .npmrc",
    "ni -Path Function:\\x -Value x; cd ~/proj && Get-Content .npmrc",
    "echo alias:x; cd ~/proj && cat .npmrc",
    "echo ${X:=/x}; cd ~/proj && cat .npmrc",
    "echo $[V=1]; cd ~/proj && cat .npmrc",
    "echo [Environment]::x; cd ~/proj && Get-Content .npmrc",
    "echo PSProvider; cd ~/proj && Get-Content .npmrc",
    "echo HOME; cd ~/proj && cat .npmrc",
    "echo HomeDrive; cd ~/proj && cat .npmrc",
    "echo UserProfile; cd ~/proj && cat .npmrc",
    "ls env:HOM?; cd ~/proj && Get-Content .npmrc",
    "echo HOM?; cd ~/proj && cat .npmrc",
    "echo US*; cd ~/proj && cat .npmrc",
    # e) a function or an alias defined on the line, before the move or after it
    "echo x; cd ~/proj && cat .npmrc; f() { echo; }",
    "echo x; cd ~/proj && cat .npmrc; alias g=ls",
    "echo x; cd ~/proj && Get-Content .npmrc; Set-Alias g ls",
    "echo x; cd ~/proj && Get-Content .npmrc; function g { }",
    # text the gate does not read, run before the move
    "eval x; cd ~/proj && cat .npmrc",
    # f) text that is not plain before the move: a character that may build a word as the
    # line runs or redirect, in quotes or not, an escape, a quote that joins pieces
    'echo "a$b"; cd ~/proj && cat .npmrc',
    'echo "a`b"; cd ~/proj && cat .npmrc',
    'echo "a(b"; cd ~/proj && cat .npmrc',
    'echo "a)b"; cd ~/proj && cat .npmrc',
    'echo "a{b"; cd ~/proj && cat .npmrc',
    'echo "a}b"; cd ~/proj && cat .npmrc',
    'echo "a@b"; cd ~/proj && cat .npmrc',
    'echo "a%b"; cd ~/proj && cat .npmrc',
    'echo "a<b"; cd ~/proj && cat .npmrc',
    'echo "a>b"; cd ~/proj && cat .npmrc',
    "echo $x; cd ~/proj && cat .npmrc",
    "echo `pwd`; cd ~/proj && cat .npmrc",
    "echo x > out.txt; cd ~/proj && cat .npmrc",
    "echo x\\; echo y; cd ~/proj && cat .npmrc",
    'echo "a\\;b"; cd ~/proj && cat .npmrc',
    'echo "a\u2018b"; cd ~/proj && cat .npmrc',
    "echo \"a\"'b'; cd ~/proj && cat .npmrc",
    "echo a'b'; cd ~/proj && cat .npmrc",
]


#: text the plain-text reading (`_plain_commands`) is given unfinished: each line, and each
#: before a move and a read, is read to its end, and in time
UNFINISHED = [
    "'abc",
    '"abc',
    "`",
    "echo x'",
    'echo x"',
    "",
    "''",
    '""',
    "'\"'\"'",
    "'" * 4096,
    '"' * 4096,
    "'\"" * 2048,
    "echo \x00",
    "echo \ud800",
]
AFTER_UNFINISHED = "; cd ~/proj && cat .npmrc"


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    "line",
    [
        pytest.param(line, id=f"line{k}")
        for k, line in enumerate(
            [
                *UNFINISHED,
                *(line + AFTER_UNFINISHED for line in UNFINISHED),
                "'" * (4096 - len(AFTER_UNFINISHED)) + AFTER_UNFINISHED,
            ]
        )
    ],
)
def test_unfinished_text_is_read_to_its_end_and_in_time(at_home, shape, line):
    # the Claude Code hook has no timeout of its own, and the closing clock looks only
    # once judging returns: the reading must end on every line
    took = []
    for _ in range(2):
        began = time.perf_counter()
        _findings(shape, line)
        took.append(time.perf_counter() - began)
    assert min(took) < 0.5, (ascii(line[:40]), took)
    assert 0 <= cr._plain_commands(line, [["x"]]) <= 1


def test_the_docs_name_each_program_that_keeps_home_as_the_code_does():
    # SECURITY.md lists the programs and the home folder's variables the code reads
    # (`_HOME_KEEPERS`, `_HOME_VARIABLES`), and the changelog says when `~` is known
    root = Path(__file__).resolve().parent.parent
    security = " ".join((root / "SECURITY.md").read_text(encoding="utf-8").split())
    start = security.index("its program is one of ")
    listed = security[start : security.index(" as written", start)]
    named = re.findall(r"`([^`]+)`", listed)
    assert sorted(word.lower() for word in named) == sorted(cr._HOME_KEEPERS)
    assert len(named) == len(cr._HOME_KEEPERS)
    rest = security[start : security.index("on a line that defines no function or alias", start)]
    for name in cr._HOME_VARIABLES:
        assert f"`{name}`" in rest, name
    changelog = " ".join((root / "CHANGELOG.md").read_text(encoding="utf-8").split())
    assert (
        "A read after `&&` is judged only where the move goes when the move is plain and its"
        " folder is known from the line, meaning a literal relative folder, a drive-absolute"
        " folder (on Linux and macOS, an absolute one), `/c/...`, or `~` as the line's first"
        " command or after commands that each keep the home folder" in changelog
    )
    assert (
        "Otherwise, and after `;` or in a may-not-run body, it is judged from the folder"
        " before as well." in changelog
    )


@pytest.mark.parametrize(
    ("doc", "lost"),
    [
        ("SECURITY.md", "Past {} folders that may lead to a store that the line is followed into"),
        ("CHANGELOG.md", "past {} of them the line is lost there"),
    ],
)
def test_the_docs_name_the_most_folders_the_code_counts(doc, lost):
    # the docs give the cap the code counts to: the folders a line may stand in, 0.23.0's
    # count of the folders its moves reach that may lead to a store, and the folders
    # followed, past which the line is lost
    root = Path(__file__).resolve().parent.parent
    text = " ".join((root / doc).read_text(encoding="utf-8").split())
    most = cr.MAX_FOLDERS
    assert (
        f"A line that may stand in more than {most} folders is refused where it holds a path"
        " that climbs" in text
    )
    assert f"A line whose moves reach more than {most} folders that may lead to a store" in text
    assert lost.format(most) in text


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", HOME_KEPT)
def test_a_move_by_tilde_after_commands_that_keep_home_is_read_where_it_goes(
    at_home, monkeypatch, shape, line
):
    # by the gate's own reader. Refused by the floor, as 0.23.0; an over-refusal
    _refused_by_0_23_0_alone(monkeypatch, shape, line)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", HOME_NOT_KEPT)
def test_a_move_by_tilde_after_a_command_that_may_change_home_keeps_the_folder_before(
    at_home, shape, line
):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and found[0].context["store"] == "npm", line


@pytest.mark.parametrize(
    ("lead", "tail", "given"),
    [
        ([("kw", "!")], [], []),
        ([("open", "(")], [], []),
        ([], [("close", ")", 2)], []),
        ([], [], ["home"]),
    ],
)
def test_a_command_in_a_body_or_giving_a_value_does_not_keep_home(lead, tail, given):
    # by the line's shape alone: a command after a keyword or in a bracket or a body, or
    # one that gives a variable a value, may change the home folder. On a line, such a
    # command is not plain text either (`_plain_commands`); each check holds on its own
    assert cr._keeps_home(["echo", "x"], [], [], [])
    assert not cr._keeps_home(["echo", "x"], given, lead, tail)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    "line",
    [
        "mkdir -p ~/proj/build && cd ~/proj/build && cmake ..",
        "git pull; cd ~/proj/src && grep -r TODO ..",
        "cd /x; cd ~/proj/build && cmake ..",
        "mkdir -Force ~/proj/build && Set-Location ~/proj/build && cmake ..",
        "New-Item -ItemType Directory -Force ~/proj/build; Set-Location ~/proj/build && cmake ..",
        "git pull; Set-Location ~/proj/src && Get-ChildItem .. -Recurse | Select-String TODO",
    ],
)
def test_ordinary_work_after_a_move_by_tilde_that_is_not_first_passes(in_project, shape, line):
    # from `~/proj`, the folder before the move is `~/proj`, whose `..` is the home folder:
    # read from there only where `~` may not be known. Joined to the read by `;`, the move
    # may fail, and the read is judged from `~/proj` as well (STAYED)
    assert _checks(shape, line) == [], line


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_move_given_no_folder_after_commands_that_keep_home_goes_home(in_project, shape):
    # `cd` with no folder after a command that keeps the home folder: the read is judged
    # from the home folder only, never from `~/proj`, where `../.npmrc` is the home
    # folder's own
    line = "true; cd && cat ../.npmrc"
    stores = {f.context.get("store") for f in _findings(shape, line) if f.check == READ}
    assert "npm" not in stores, (line, stores)


@pytest.mark.skipif(os.name != "nt", reason="a folder written from a drive's letter is Windows'")
@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("form", ["/{letter}{rest}", "/mnt/{letter}{rest}", "{drive}{rest}"])
@pytest.mark.parametrize("join", [" && ", "; "])
def test_on_windows_a_folder_written_from_a_drives_letter_is_read_where_it_goes(
    in_project, shape, form, join
):
    # Git Bash's `/c/x` (and `/mnt/c/x`) is drive C's `x`; in PowerShell and cmd it is
    # `\c\x` on the current drive: both are folders the line names, so after `&&` the
    # read is judged there and never from the project it began in
    drive, rest = os.path.splitdrive(str(in_project / "proj" / "build"))
    folder = form.format(letter=drive[0].lower(), drive=drive, rest=rest.replace("\\", "/"))
    reads = ("cmake ..", "grep -r TODO ..", "cp -r ../src .", "cat ../notes.txt", "cat ../.npmrc")
    for read in reads:
        line = f"cd {folder}{join}{read}"
        found = [(f.check, f.context.get("store")) for f in _findings(shape, line) if not f.passed]
        if join == " && " or read != "cat ../.npmrc":
            assert found == [], line
        else:
            # after `;` a store is judged from the project too: `..` is the home folder
            assert found == [(READ, "npm")], line


@pytest.mark.skipif(os.name != "nt", reason="a folder written from a drive's letter is Windows'")
@pytest.mark.parametrize(
    ("home", "cwd", "line"),
    [
        # the reading on the current drive: `\c\x\h` on drive C is the home folder
        ("c:/c/x/h", "c:/w", "cd /c/x/h && cat .npmrc"),
        ("c:/mnt/c/x/h", "c:/w", "cd /mnt/c/x/h && cat .npmrc"),
        # the current drive is the home folder's, after a move by `~`
        ("c:/c/x/h", "d:/w", "cd ~/p && cd /c/x/h && cat .npmrc"),
        # where the current drive is not known, the line may stay where it began
        ("", "/", "cd /c/x && cat .npmrc"),
        # a climb from the letter is Git's own root in Git Bash: not a folder the line names
        ("c:/users/me", "c:/users/me", "cd /c/.. && cat .npmrc"),
    ],
)
def test_on_windows_a_folder_written_from_a_drives_letter_is_read_both_ways(home, cwd, line):
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert found is not None and found.key == "npm", (line, found)


@pytest.mark.skipif(os.name != "nt", reason="a folder whose place the shell decides is Windows'")
@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", SHELL_PLACED)
def test_on_windows_a_folder_the_shell_places_keeps_the_folder_before_it(at_home, shape, line):
    line = line.format(d=at_home.drive)
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and found[0].context["store"] == "npm", line


def test_a_folder_a_shell_looks_for_along_the_gates_cdpath_is_not_known(at_home, monkeypatch):
    # where the gate's own `CDPATH` is set, `cd h` may go to `h` in any folder of it, the
    # one the line began in among them; `./h` is looked for only where the line stands
    monkeypatch.setenv("CDPATH", str(at_home.parent))
    for shape in ("bash", "codex"):
        assert READ in _checks(shape, "cd h && cat .npmrc")
        # to the gate's own reader; 0.23.0's reads both from the folder before the move too,
        # whatever `CDPATH` holds. Refused by the floor, as 0.23.0; an over-refusal
        _refused_by_0_23_0_alone(monkeypatch, shape, "cd ./h && cat .npmrc")
        _refused_by_0_23_0_alone(monkeypatch, shape, f"cd {ELSEWHERE} && cat .npmrc")


#: a move's own folder keeps 0.23.0's verdict: entering a store's folder is no read of it
OWN_FOLDER = [
    ("cd ~/.aws", None),
    ("cd ~/.ssh && ls", None),
    ("pushd ~/.aws; cat credentials", "aws"),
    ("cd ~bob/.ssh", None),
    ("Set-Location $HOME\\.aws", None),
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(("line", "key"), OWN_FOLDER)
def test_a_moves_own_folder_keeps_its_verdict(at_home, shape, line, key):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert [f.context["store"] for f in found][:1] == ([key] if key else []), line


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    ("line", "key"),
    [
        # the folder before the line's last move, written at a path's start (`~-`,
        # `$OLDPWD`): a climb out of it is kept, read from each folder the line stood in
        # and from where the command stands (0.23.0 read `~-` as `.`)
        ("cat ~-/../.npmrc", "npm"),
        ("cat ~-/../../bob/.npmrc", "npm"),
        ("cd ~- && cat ../../../.npmrc", "home"),
        ("cd x; cat ~-/../.npmrc", "npm"),
        ("cd $OLDPWD/..; cat .npmrc", "npm"),
        ("cd ${OLDPWD}/../../bob && cat .npmrc", "npm"),
        # after a climb out of a store's folder, `$OLDPWD` is that folder (bash reads the
        # store there), never the folder the line stands in
        ("cd ~/.aws && cd .. && cat $OLDPWD/credentials", "aws"),
        ("cd ~/.aws && cd .. && cp $OLDPWD/credentials /tmp/c", "aws"),
        # and with a `cd -` before it, as 0.23.0 decided
        ("cd - && cat ~-/../.npmrc", "npm"),
        ("cd -; cat ../.npmrc", "npm"),
        # a move back to a folder the shell keeps (`~1`, `+1`, `~+`) where it keeps none
        # is a move into a folder of that name, as 0.23.0 read it
        ("cd ~1 && cat ../../../.npmrc", "home"),
        ("cd ~+1; cat ../../../.npmrc", "home"),
        ("cd +1 && cat ../../../.npmrc", "home"),
        ("cd ~-1 && cat ../../../.npmrc", "home"),
        ("cd ~0 && cat ../../../.npmrc", "home"),
        # a `~` word other than the home folder's own is worked out by the shell or kept
        # as written: a move to it may land where it began, so `&&` keeps that folder
        ("cd ~bob/.. && cat ../.npmrc", "npm"),
        ("cd ~+/.. && cp -r ../bob /tmp/o", "home"),
        ("cd ~1/.. && cat ../.npmrc", "npm"),
        ("cd ~0 && cat ../.npmrc", "npm"),
        ("cd ~+0 && cat ../.npmrc", "npm"),
        # a folder whose first part a shell may keep as written: `~bob/../..` is `..`
        ("cd ~bob/../..; cat .npmrc", "npm"),
        ("cd %USERPROFILE%/../..; cat .npmrc", "npm"),
        # a loop whose items are worked out when the line runs may climb any number of
        # times: a store named in a folder above is refused on that guess
        ("for i in $(seq 2); do cd ..; done; cat bob/.npmrc", "npm"),
        # the same climb written out
        ("cd ..; cd ..; cp -r bob /tmp/out", "home"),
    ],
)
def test_a_word_read_as_a_folder_the_shell_works_out_keeps_its_other_readings(
    in_project, shape, line, key
):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and found[0].context["store"] == key, line


@pytest.mark.parametrize(
    ("home", "cwd", "line", "key"),
    [
        # a path whose first part a shell may keep as written (bash's `~bob` for a user it
        # does not know, cmd's `%USERPROFILE%` in bash or PowerShell) is read from where
        # the command stands too, as 0.23.0 read it
        ("/home/me", "/srv/w", "cat ~bob/../.aws/credentials", "aws"),
        ("/home/me", "/srv/w", "cat ~root/../.ssh/id_rsa", "ssh"),
        ("/home/me", "/srv/w", "cat %USERPROFILE%/../.aws/credentials", "aws"),
        ("c:/users/me", "c:/work/w", "Get-Content ~bob/../.aws/credentials", "aws"),
        ("c:/users/me", "c:/work/w", "Get-Content %USERPROFILE%/../.ssh/id_rsa", "ssh"),
        ("/home/me", "/srv/w", "cat ~bob/../notes.txt", "home"),
        ("/home/me", "/home/me/proj", "cat ~bob/../../.npmrc", "npm"),
        ("/home/me", "/home/me/proj", "cat %USERPROFILE%/../../.npmrc", "npm"),
        ("c:/users/me", "c:/users/me/proj", "Get-Content ~bob/../../.npmrc", "npm"),
    ],
)
def test_a_path_kept_as_written_is_read_from_where_its_command_stands(home, cwd, line, key):
    found = cr.named_as_written(line, [(home, "~")], cwd)[0]
    assert found is not None and found.key == key, (line, found)


# ==== The refusal names the folder a move that did not happen leaves the line in ======
#: from `~/proj`, a read after a move that may not happen, each way a line joins them:
#: the folder the refusal names, the move, and the line joined by `&&` that passes
WORDS = [
    ("cd src; cat ../.npmrc", "the folder the line starts in", "cd src", ""),
    ("cd src\ncat ../.npmrc", "the folder the line starts in", "cd src", ""),
    ("cd src || exit; cat ../.npmrc", "the folder the line starts in", "cd src", ""),
    (
        "if [ -d src ]; then cd src; fi; cat ../.npmrc",
        "the folder the line starts in",
        "cd src",
        "",
    ),
    (
        "[ -d src ] && { cd src; }; cat ../.npmrc",
        "the folder the line starts in",
        "cd src",
        "",
    ),
    (
        "if (Test-Path src) { Set-Location src }; Get-Content ..\\.npmrc",
        "the folder the line starts in",
        "Set-Location src",
        "Set-Location src && Get-Content ..\\.npmrc",
    ),
    (
        "f() { cat ../.npmrc; }; cd src; f",
        "the folder the line starts in",
        "cd src",
        "f() { cat ../.npmrc; }; cd src && f",
    ),
    ("cd src; cat ../.npmrc", "the folder the line starts in", "cd src", ""),
    (
        "cd a; cd b; cat ../../.npmrc",
        "`a` below the folder the line starts in",
        "cd b",
        "cd a && cd b && cat ../../.npmrc",
    ),
]


@pytest.mark.parametrize("shape", ["bash", "codex"])
@pytest.mark.parametrize(("line", "where", "move", "joined"), WORDS)
def test_a_refusal_from_where_a_move_did_not_go_says_so(
    in_project, shape, line, where, move, joined
):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found, line
    message = found[0].message
    assert f"it would run from {where} if `{move}` failed or did not run" in message, message
    each = "each move" if line.startswith("cd a;") else "the move"
    assert f"join {each} and the read with `&&`" in message, message
    # in the message only: no field of the finding is added
    assert set(found[0].context) == {"store", "path"}, found[0].context
    # and joined by `&&`, the read passes
    joined = joined or "cd src && " + line.replace("\n", "; ").rsplit("; ", 1)[-1]
    assert _checks(shape, joined) == [], joined


@pytest.mark.parametrize("shape", ["bash", "codex"])
@pytest.mark.parametrize(
    "line",
    [
        # a move in the background moves no line after it; no move; the read refused
        # where the move goes too; a move that did happen
        "cd src & cat ../../notes.txt",
        "cat ../../notes.txt",
        "cd src && cat ../../../notes.txt",
        "cd src; cp -r ../.. /tmp/o",
        "cd ..; cd src; cat ../../x",
        # a move whose own folder may be where it began reads there when it moves
        "cd ~bob/..; cat ../.npmrc",
        # the same path refused where the move goes too, for another file
        "[ -d .. ] && cd ..; cat ../.npmrc",
    ],
)
def test_a_refusal_from_where_the_moves_go_names_no_other_folder(in_project, shape, line):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found, line
    assert "failed or did not run" not in found[0].message, found[0].message


@pytest.mark.parametrize("shape", ["bash", "codex"])
@pytest.mark.parametrize(
    "line",
    [
        # `&&` narrows only after a plain move: after a call, an alias, `!`, a `~` word
        # the shell works out, two folders, `CDPATH` or text the gate does not read, or
        # a move command that may be replaced, the refusal names no such way out
        "f() { cd src; }; f; cat ../.npmrc",
        "alias go='cd src'; go; cat ../.npmrc",
        "! cd src; cat ../.npmrc",
        "cd ~+/x; cat ../.npmrc",
        "cd src x; cat ../.npmrc",
        "CDPATH=/tmp; cd src; cat ../.npmrc",
        "eval x; cd src; cat ../.npmrc",
        'cd(){ builtin cd "$@"; }; cd src; cat ../.npmrc',
        "Set-Location src -ErrorAction Stop; Get-Content ../.npmrc",
    ],
)
def test_a_refusal_offers_and_only_where_it_reads_where_the_move_goes(in_project, shape, line):
    found = [f for f in _findings(shape, line) if f.check == READ]
    assert found and "failed or did not run" in found[0].message, line
    assert "`&&`" not in found[0].message, found[0].message
    joined = line.replace("; cat", " && cat").replace("; Get-Content", " && Get-Content")
    assert READ in _checks(shape, joined), joined


def test_a_refusal_stands_where_its_note_runs_out_of_work(in_project, monkeypatch):
    # the note is worked out with a budget of its own: past it, the refusal stands as it
    # is, with no note, and is never turned into another finding
    def costly(*args, **kwargs):
        cr._worked(cr.WORK_BUDGET + 1)
        return "never given"

    monkeypatch.setattr(cr, "_stayed_note", costly)
    for shape in ("bash", "codex"):
        found = [f for f in _findings(shape, "cd src; cat ../.npmrc") if not f.passed]
        assert [(f.check, f.context["store"]) for f in found] == [(READ, "npm")], found
        assert "never given" not in found[0].message and "did not run" not in found[0].message


def test_a_refusal_stands_where_its_note_fails(in_project, monkeypatch):
    def failing(*args, **kwargs):
        raise RuntimeError("the note failed")

    monkeypatch.setattr(cr, "_stayed_note", failing)
    for shape in ("bash", "codex"):
        found = [f for f in _findings(shape, "cd src; cat ../.npmrc") if not f.passed]
        assert [(f.check, f.context["store"]) for f in found] == [(READ, "npm")], found
        assert "did not run" not in found[0].message


# --- a body that climbs: a loop, a function, an alias ----------------------------------------


#: everyday lines that climb to a project's root, or go up and work there: how often a loop
#: climbs, or where a call leaves the line, is not counted, so the folders above are
#: guesses, and a bare name read from a guess is no home folder
CLIMBS_TO_A_PROJECT = [
    "while [ ! -d .git ]; do cd ..; done; cat README.md",
    "while [ ! -d .git ]; do cd ..; done; git status",
    "while [ ! -f package.json ]; do cd ..; done; npm test",
    "while [ ! -f package.json ]; do cd ..; done; cat package.json",
    "while [[ ! -f go.mod ]]; do cd ..; done; go test ./...",
    "while ! test -e Cargo.toml; do cd ..; done; cargo build",
    "while [ ! -f package.json ]; do cd .. || exit 1; done; npm run build",
    'while [ "$PWD" != / ] && [ ! -f pyproject.toml ]; do cd ..; done; pytest',
    'while [ ! -d .git ] && [ "$PWD" != "/" ]; do cd ..; done; grep -r TODO src',
    "until [ -d .git ]; do cd ..; done; grep -r TODO src",
    "until [ -d .git ]; do cd ..; done && cat package.json",
    "until [ -f Cargo.toml ]; do cd ..; done; cargo build",
    "(while [ ! -d .git ]; do cd ..; done; make)",
    "for i in 1 2; do cd ..; done; cat README.md",
    "for i in 1 2; do cd ..; done; cp -r src /tmp/o",
    'cd "$(git rev-parse --show-toplevel)" && npm test',
    'cd "$(git rev-parse --show-toplevel)"; cat README.md',
    "pushd .. && make && popd",
    "cd .. && npm run build && cd -",
    "cd ..; ls; cat README.md",
    "up() { cd ..; }; up; make test",
    "up() { cd ..; }; up; cat README.md",
    "root() { while [ ! -d .git ]; do cd ..; done; }; root; make",
    "alias up='cd ..'; up; cat README.md",
    "alias ..='cd ..'; ..; npm test",
]
POWERSHELL_CLIMBS = [
    "while (-not (Test-Path .git)) { cd .. }; Get-Content README.md",
    "while (-not (Test-Path package.json)) { Set-Location .. }; npm test",
    "while (!(Test-Path pyproject.toml)) { sl .. }; Select-String TODO README.md",
    "while (-not (Test-Path go.mod)) { cd .. }; git status",
]
#: the same climbs, then a store: the folder above is a guess, and a store named from a
#: guess is refused
CLIMBS_TO_A_STORE = [
    "while [ ! -d .git ]; do cd ..; done",
    "while [[ ! -f go.mod ]]; do cd ..; done",
    'while [ "$PWD" != / ] && [ ! -f pyproject.toml ]; do cd ..; done',
    "until [ -f Cargo.toml ]; do cd ..; done",
    "for i in $(seq 4); do cd ..; done",
    "up() { cd ..; }; up; up",
    "alias up='cd ..'; up; up",
    "while (-not (Test-Path .git)) { cd .. }",
]
#: from a folder of the home folder, a body that climbs to the folder of home folders
COPIED_WHOLE_AFTER_A_CLIMB = [
    ("proj", "for i in $(seq 2); do cd ..; done"),
    ("proj/src", "for i in $(seq 3); do cd ..; done"),
    ("proj/src", "while [ ! -d bob ]; do cd ..; done"),
    ("proj/src", "up() { cd ..; }; up; up; up"),
    ("proj/src", "alias up='cd ..; cd ..; cd ..'; up"),
]


@pytest.fixture(params=["src", "a/b/c"])
def below_project(request, in_project, monkeypatch):
    """A line run in a folder of a project in the gate's home folder (`~/proj/src`), two
    folders or more below the home folder: from `~/proj` itself one climb reaches it."""
    work = in_project / "proj" / request.param
    work.mkdir(parents=True)
    monkeypatch.chdir(work)
    return request.param


@pytest.mark.parametrize("line", [*CLIMBS_TO_A_PROJECT, *POWERSHELL_CLIMBS])
def test_everyday_work_after_a_climb_to_a_projects_root_passes(below_project, line):
    for shape in sorted(SHAPES):
        assert _checks(shape, line) == [], (shape, line)
    # and where the home folder is in its standard place
    for home in ("/home/me", "c:/users/me"):
        found = cr.named_as_written(line, [(home, "~")], f"{home}/proj/{below_project}")[0]
        assert found is None, (home, line)


@pytest.mark.parametrize("climb", CLIMBS_TO_A_STORE)
def test_a_store_read_after_a_climb_that_is_not_counted_is_refused(below_project, climb):
    for shape in sorted(SHAPES):
        for read in ("cat ~/.npmrc", "cat .aws/credentials"):
            assert _checks(shape, f"{climb}; {read}") == [READ], (shape, climb, read)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(("folder", "climb"), COPIED_WHOLE_AFTER_A_CLIMB)
def test_a_home_copied_whole_after_a_climb_that_is_not_counted_passes_a_stated_limit(
    in_project, monkeypatch, shape, folder, climb
):
    """A limit SECURITY.md states, not a line judged safe: where a body climbs, how often it
    runs is not counted, so a home folder copied whole by a bare name after it is not seen,
    as in 0.23.0. The same climb written out is refused, and so is a store named after it."""
    (in_project / folder).mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(in_project / folder)
    assert _checks(shape, f"{climb}; cp -r bob /tmp/out") == [], climb
    assert _checks(shape, f"{climb}; cat bob/.npmrc") == [READ], climb
    written_out = "cd ..; " * (2 if folder == "proj" else 3)
    assert _checks(shape, f"{written_out}cp -r bob /tmp/out") == [READ]


#: a climb as an alias's value and as a function's body, called no time, once or more
CALLS = ["", "up; ", "up; up; ", "up; up; up; "]
READ_AFTER_CALLS = [
    "cat README.md",
    "npm test",
    "cat .npmrc",
    "cat bob/.npmrc",
    "cp -r bob /tmp/out",
]


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me", "/srv/me"])
@pytest.mark.parametrize("folder", ["", "/proj", "/proj/src"])
def test_an_alias_that_climbs_is_read_as_a_function_that_climbs(home, folder):
    # one reading for both: the folders one run of the moves reaches where a command calls
    # it, and those above as guesses, however often it is called. A store is refused after
    # either. A home folder named whole is too after one call; after two or more it passes
    # for the alias: no shell expands an alias on the line that defines it, so there the line
    # stands where it began, and on a later line two calls have gone past the homes' folder
    for climb in ("cd ..", "cd ../.."):
        for calls in CALLS:
            for read in READ_AFTER_CALLS:
                keys = []
                for defined in (f"alias up='{climb}'; ", f"up() {{ {climb}; }}; "):
                    line = defined + calls + read
                    found = cr.named_as_written(line, [(home, "~")], home + folder)[0]
                    keys.append(found and found.key)
                whole = keys[1] in cr.WHOLE_KEYS and calls.count("up") > 1
                assert keys[0] == (None if whole else keys[1]), (climb, calls, read, keys)


def _by_both_readers(line, home, cwd):
    """What each reader of the policy refuses ``line`` for, the home folder in a standard
    place (no test may put one there)."""
    found = [r.named_as_written(line, [(home, "~")], cwd)[0] for r in deny_list._STORE_READERS]
    return [f and f.key for f in found]


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me", "/srv/accounts/me"])
@pytest.mark.parametrize(("folder", "calls"), [("/proj", ["up"]), ("/proj/src", ["up", "up"])])
@pytest.mark.parametrize("defined", ["up() { cd ..; }; ", "alias up='cd ..'; "])
def test_everyday_work_after_a_called_climb_to_the_home_folder_passes(home, folder, calls, defined):
    # the line stands in the home folder, where a plain word is a folder like any other: the
    # folder above is a guess, however often the climb is called
    for work in ("git status", "make", "python script.py", "npm run build", "go test ./..."):
        for join in ("; ", " && "):
            line = defined + join.join([*calls, work])
            assert _by_both_readers(line, home, home + folder) == [None, None], line


#: 68 common commands, each run in the folder that holds the home folders: those that pass,
#: those 0.23.0 refuses there too, and those refused now (a word a command is given is read
#: as a user's home folder there)
COMMON_PASS = (
    "pytest|make|ls|ls src|ls -la|cd src|pwd|echo hello|echo done|mkdir build|chmod +x run.sh"
    "|./run.sh|find . -name x|curl https://example.com|du -sh"
).split("|")
COMMON_REFUSED_BEFORE = "git pull|git add .|grep -r TODO .|code .".split("|")
COMMON_REFUSED_NOW = (
    "npm test|npm start|npm install|npm run build|yarn build|yarn test|pnpm test|npx jest"
    "|pytest tests|python main.py|python -m pytest|python -m http.server|pip list"
    "|pip install requests|node index.js|git status|git diff|git log|git checkout main"
    "|docker ps|docker images|docker compose up|cargo build|cargo test|go build|go test ./..."
    "|make test|mvn package|gradle build|dotnet build|terraform plan|kubectl get pods"
    "|cat README.md|head README.md|tail app.log|wc README.md|grep TODO README.md"
    "|grep -r TODO src|touch notes.txt|rm build.log|cp a.txt b.txt|mv a.txt b.txt"
    "|cp -r bob /tmp/out|tar czf x.tgz bob|bash run.sh|which python|vim notes.txt|ruff check"
    "|mypy src"
).split("|")


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_common_commands_in_the_folder_that_holds_the_home_folders(home):
    # a cost the CHANGELOG states with its figure, 49 of 68: from `~/proj`, a climb that
    # arrives there is read as standing there, as 0.23.0 reads `cd /home`
    assert (len(COMMON_PASS), len(COMMON_REFUSED_BEFORE), len(COMMON_REFUSED_NOW)) == (15, 4, 49)
    for commands, now, before in (
        (COMMON_PASS, False, False),
        (COMMON_REFUSED_BEFORE, True, True),
        (COMMON_REFUSED_NOW, True, False),
    ):
        for command in commands:
            for climb in ("cd ../..; ", "cd ..; cd ..; "):
                found = _by_both_readers(climb + command, home, home + "/proj")
                assert [key is not None for key in found] == [now, before], climb + command


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
def test_each_way_into_the_folder_that_holds_the_home_folders_costs_the_same(home):
    # the kinds the CHANGELOG counts: from the home folder by one move, a loop, a called
    # function and a called alias; from `~/proj` by one move, by two and in a path. Going
    # back to the project first passes
    for folder, climbs in (
        ("", ["cd ..; ", "up() { cd ..; }; up; ", "alias up='cd ..'; up; "]),
        ("/proj", ["cd ../..; ", "cd ..; cd ..; "]),
    ):
        for climb in climbs:
            assert _by_both_readers(f"{climb}npm test", home, home + folder) == ["home", None]
            back = f"{climb}cd ~/proj && npm test"
            assert _by_both_readers(back, home, home + folder) == [None, None], back
    looped = "for i in 1 2; do cd ..; cat README.md; done"
    assert _by_both_readers(looped, home, home) == ["home", None]
    assert _by_both_readers(looped, home, home + "/proj") == [None, None]
    assert _by_both_readers("cat ../../README.md", home, home + "/proj") == ["home", None]


#: definitions that climb, never called: the line stands where it stood
DEFINED_ONLY = [
    "alias up2='cd ../..'",
    "up2() { cd ../..; }",
    "alias up='cd ..'; alias top='cd ..'",
    "up() { cd ..; }; up2() { cd ../..; }",
]


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
@pytest.mark.parametrize("defined", DEFINED_ONLY)
def test_everyday_work_after_a_definition_that_climbs_passes(home, defined):
    # from a project in the home folder, two folders up is the folder of home folders,
    # where a plain word names a home folder: refused only where a command goes there
    for work in ("npm test", "make", "cat README.md", "ls"):
        assert _by_both_readers(f"{defined}; {work}", home, home + "/proj") == [None, None], work
    for work in ("npm test", "cat README.md"):
        gone = _by_both_readers(f"{defined}; cd ../..; {work}", home, home + "/proj")
        assert gone[0] == "home", work


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize(
    "defined", ["", "up() { cd ..; }; ", "alias up='cd ..'; ", *(f"{d}; " for d in DEFINED_ONLY)]
)
def test_a_definition_does_not_soften_a_climb_written_out(in_project, monkeypatch, shape, defined):
    work = in_project / "proj" / "src"
    work.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(work)
    for climb in ("cd ../../..; ", "cd ..; cd ..; cd ..; ", "cd ../../.. && "):
        assert _checks(shape, f"{defined}{climb}cp -r bob /tmp/out") == [READ], climb
    assert _checks(shape, f"{defined}cp -r ../../../bob /tmp/out") == [READ]


@pytest.mark.parametrize("home", ["/home/me", "c:/users/me"])
@pytest.mark.parametrize("unseen", ["alias up='cd ../..'\neval up", "up() { cd ../..; }; n=up; $n"])
def test_a_home_copied_whole_after_a_call_not_seen_passes_a_stated_limit(home, unseen):
    """A limit SECURITY.md states, not a line judged safe: where a command calls an alias or
    a function in a way the gate does not see, the folders its moves reach are guesses, so a
    home folder copied whole by a bare name after it passes, as in 0.23.0. A store named
    there is refused."""
    at = home + "/proj"
    assert _by_both_readers(f"{unseen}; cp -r bob /tmp/out", home, at) == [None, None]
    assert _by_both_readers(f"{unseen}; cat bob/.npmrc", home, at)[0] == "npm"


#: the folder of home folders in its standard place, where no shell decides its place
HOMES_IN_FULL = "C:/Users" if os.name == "nt" else "/home"


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_store_below_a_variable_the_line_never_sets_passes_a_stated_limit(in_project, shape):
    """A limit SECURITY.md states, not a line judged safe: a path held in a variable the line
    never sets is not on the line. So a store read below one from the folder of home folders
    passes, as in 0.23.0, and the same store written as one path is refused."""
    assert _checks(shape, f"cd {HOMES_IN_FULL} && cat $d/.npmrc") == []
    assert _checks(shape, f"cat {HOMES_IN_FULL}/$d/.npmrc") == [READ]


#: seven moves that may not happen: the line may stand in more folders than are followed
SEVEN_MOVES = "; ".join(f"cd {name}" for name in "abcdefg")


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("read", ["cd .aws; cat credentials", "cd .ssh; cat id_rsa"])
def test_a_projects_store_folder_after_many_moves_is_refused_by_the_floor(
    in_project, monkeypatch, shape, read
):
    # a read of a store, no over-refusal: where the moves before it fail, the shell reads
    # the project's own `.aws/credentials`. Past 64 folders those that lead to no store are
    # cut, the project's among them, so this reader does not know the folder moved into;
    # 0.23.0's does, and the floor stays while these rows are here
    _refused_by_0_23_0_alone(monkeypatch, shape, f"{SEVEN_MOVES}; {read}")
    # one move fewer, and this reader refuses it by itself
    with monkeypatch.context() as alone:
        alone.setattr(deny_list, "_STORE_READERS", (cr,))
        assert _checks(shape, f"{SEVEN_MOVES[: -len('; cd g')]}; {read}") == [READ]


#: from `~/proj`: the first move may fail, and the climb then goes to the home folder
AFTER_A_MOVE_THAT_FAILS = [
    "cd build; cd ..; cat .npmrc",
    "cd build; cd .. && cat .npmrc",
    "cd build; make; cd ..; cat .npmrc",
    "cd build; cd ..; Get-Content .npmrc",
    *(
        f"cd build; cd ..; {copy}".format(folder)
        for folder in (
            ".aws .azure .docker .gnupg .kube .ssh .terraform.d".split()  # each store's
        )
        for copy in ("cp -r {} /tmp/out", "tar czf k.tgz {}", "Copy-Item -Recurse {} D:/out")
    ),
]
#: the same moves where the line is back in the project, or the command names no store
NOT_AFTER_A_MOVE_THAT_FAILS = [
    "cd build && cd .. && cat .npmrc",
    "cd build; cd ..; cat README.md",
    "cd build; make; cd ..; git status",
    "cd build && make; cd ..; ls",
    "cd build && cd .. && cp -r .aws /tmp/out",
    "cd build; cd ..; cp -r src /tmp/out",
    "cd build; cd ..; cp -r docs /tmp/out",
    "cd build; cd ..; tar czf out.tgz dist",
    # `.config` holds stores and is none: named whole it passes, a store in it is refused
    "cd build; cd ..; cp -r .config /tmp/out",
    "cd build; cd ..; tar czf k.tgz .config",
    "cd build; cd ..; Copy-Item -Recurse .config D:/out",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_store_of_the_home_folder_after_a_move_that_fails_is_refused(
    in_project, monkeypatch, shape
):
    # where there is no `build`, the shell stays in the project and the climb goes to the
    # home folder; 0.23.0 read each of these from the project alone and let it through
    for line in AFTER_A_MOVE_THAT_FAILS:
        assert _checks(shape, line) == [READ], line
    for line in NOT_AFTER_A_MOVE_THAT_FAILS:
        assert _checks(shape, line) == [], line
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr_0230,))
    for line in [*AFTER_A_MOVE_THAT_FAILS, *NOT_AFTER_A_MOVE_THAT_FAILS]:
        assert _checks(shape, line) == [], line


#: from `~/proj/src`: the second pass, or the third for bob, reads from the folder above
A_CLIMB_A_LOOP_REPEATS = [
    "for i in 1 2; do cd ..; cat .npmrc; done",
    "for i in 1 2; do cd ..; done; cat .npmrc",
    "for i in 1 2; do cd ..; cp -r .ssh /tmp/out; done",
    "for i in 1 2; do cd ..; cp -r .ssh /tmp/out$i; done",
    "for i in 1 2 3; do cd ..; cat bob/.npmrc; done",
    "foreach ($i in 1,2) { cd ..; Get-Content .npmrc }",
    "foreach ($i in 1,2) { cd ..; Copy-Item -Recurse .ssh D:/out }",
    "1,2 | % { cd ..; Get-Content .npmrc }",
]
#: ordinary loops, the first ones with the same climb
ORDINARY_LOOPS = [
    "for i in 1 2; do cd ..; ls; done",
    "for i in 1 2; do cd ..; cat README.md; done",
    "for i in 1 2; do cd ..; done; cat README.md",
    "for i in 1 2; do cd ..; cp -r src /tmp/out; done",
    "foreach ($i in 1,2) { cd ..; Get-Content README.md }",
    "1,2 | % { cd ..; Get-Content README.md }",
    "for d in a b; do cat $d/README.md; done",
    "for i in 1 2; do cat .npmrc; done",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_store_reached_by_a_climb_a_loop_repeats_is_refused(below_project, monkeypatch, shape):
    # a loop runs its moves again: 0.23.0 read them once and let each of these through.
    # This reader refuses them by itself, and both let the ordinary loops through
    for readers in ((cr, cr_0230), (cr,)):
        monkeypatch.setattr(deny_list, "_STORE_READERS", readers)
        for line in A_CLIMB_A_LOOP_REPEATS:
            assert _checks(shape, line) == [READ], line
        for line in ORDINARY_LOOPS:
            assert _checks(shape, line) == [], line
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr_0230,))
    for line in [*A_CLIMB_A_LOOP_REPEATS, *ORDINARY_LOOPS]:
        assert _checks(shape, line) == [], line


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_loops_own_word_in_the_path_is_followed_once_a_stated_limit(below_project, shape):
    """A limit SECURITY.md states, not a line judged safe: each item of a loop is read in a
    reading of its own, so the moves of the passes before it are not in it, as in 0.23.0.
    Where the word is not in the path or the move, the passes add up."""
    for line in (
        "for d in x .; do cd ..; cat $d/.npmrc; done",
        "for d in x .; do cd ..; cp -r $d/.ssh /tmp/out; done",
        "for d in .. ..; do cd $d; done; cat .npmrc",
        "foreach ($d in 'x','.') { cd ..; Get-Content $d/.npmrc }",
    ):
        assert _checks(shape, line) == [], line
    assert _checks(shape, "for d in x .; do cd ..; echo $d; cat .npmrc; done") == [READ]


#: a PowerShell command, or a block the line runs, that a variable is given, and the same bare
GIVEN_A_VARIABLE = {
    "$a = Get-Content ../.npmrc; $a": "Get-Content ../.npmrc",
    "$a = (Get-Content ../.npmrc)": "(Get-Content ../.npmrc)",
    "$a = Copy-Item ../.ssh D:/out -Recurse": "Copy-Item ../.ssh D:/out -Recurse",
    "$a = { Get-Content ../.npmrc }; & $a": "& { Get-Content ../.npmrc }",
    "$a = { Get-Content ../.npmrc }; . $a": ". { Get-Content ../.npmrc }",
    "$a = { Get-Content ../.npmrc }; $a.Invoke()": "{ Get-Content ../.npmrc }.Invoke()",
}
#: the same for a command that asks the disk for the path it gives
RESOLVED_FOR_A_VARIABLE = {
    f"$d = {command} {option}": f"{command} {option}"
    for command in ("Split-Path ../.npmrc", "Split-Path ../.ssh", "Join-Path .. .ssh")
    for option in ("-Resolve", "-Reso", "-Res")
}


@pytest.mark.parametrize("route", ["powershell", "mcp", "codex on windows"])
@pytest.mark.parametrize("line", [*GIVEN_A_VARIABLE, *RESOLVED_FOR_A_VARIABLE])
def test_a_relative_path_in_a_command_a_variable_is_given_is_refused(in_project, line, route):
    # Codex names its shell `Bash`: on Windows its line is read for either shell
    shape = "codex" if route == "codex on windows" else route
    with cr.bash_lines_for(""):
        assert _checks(shape, {**GIVEN_A_VARIABLE, **RESOLVED_FOR_A_VARIABLE}[line]) == [READ]
        assert _checks(shape, line) == [READ]


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_relative_path_in_what_a_variable_is_given_passes_a_stated_limit(in_project, shape):
    """A limit SECURITY.md states, not a line judged safe: what a line gives a variable (a
    command in double quotes; in PowerShell, a command or a script block that is read from
    another folder than it is written in) is not read for a relative path to `.npmrc`, a
    store's folder or another user's folder, as in 0.23.0. The full path is refused there, and
    so is a store's file named with its folder, and each of them outside a variable. A line of
    bash's is not read as PowerShell's."""
    if shape in ("bash", "codex"):
        for line in GIVEN_A_VARIABLE:
            assert _checks(shape, line) == [], line
    for line in (
        'a="$(cat ../.npmrc)"; echo "$a"',
        'export T="$(cat ../.npmrc)"',
        'T="$(grep token ../.npmrc)" npm publish',
        'a="$(tar cz ../.ssh | base64)"',
        'a="`cat ../.npmrc`"; echo "$a"',
        "cd ~; $a = Get-Content .npmrc; $a",
        "$a = { Get-Content .npmrc }; cd ..; & $a",
    ):
        assert _checks(shape, line) == [], line
    for line in (
        "$a = { Get-Content ../../bob/.npmrc }; & $a",
        "$a = { Get-Content bob/.npmrc }; cd ../..; & $a",
        "$a = { Copy-Item -Recurse bob/.ssh D:/out }; cd ../..; & $a",
    ):
        for home in ("/home/me", "c:/users/me"):
            assert _by_both_readers(line, home, home + "/proj") == [None, None], line
    for line in (
        "a=$(cat ../.npmrc); echo $a",
        "a=`cat ../.npmrc`; echo $a",  # let through in 0.23.1
        "export T=$(cat ../.npmrc)",
        "T=$(grep token ../.npmrc) npm publish",
        "a=$(tar cz ../.ssh | base64)",
        'echo "$(cat ../.npmrc)"',
        "Get-Content ../.npmrc",
        'a="$(cat ~/.npmrc)"; echo "$a"',
        'a="$(cat ../.ssh/id_rsa)"; echo "$a"',
        "Copy-Item ../.ssh D:/out -Recurse",
        "& { Get-Content ../.npmrc }",
        "$a = { Get-Content ~/.npmrc }; & $a",
        "$a = { Copy-Item -Recurse ../.ssh D:/out }; & $a",
    ):
        assert _checks(shape, line) == [READ], line


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("run", ["& $a", ". $a", "$a.Invoke()"])
def test_a_store_folder_in_a_block_run_after_a_move_is_refused_by_the_floor(
    in_project, monkeypatch, shape, run
):
    # a read of a store, no over-refusal: the block is written in `~/proj` and runs in the
    # home folder. This reader reads its words where it is written; 0.23.0's reads them in
    # each folder of the line, and the floor stays while these rows are here
    for folder in (".ssh", ".aws"):
        block = f"$a = {{ Copy-Item -Recurse {folder} D:/out }}"
        _refused_by_0_23_0_alone(monkeypatch, shape, f"{block}; cd ..; {run}")


#: climbs from `~/proj` to the home folder's stores and to bob's home folder
COPIES_OUT = ["cp -r ../../bob /tmp/out", "cd ..; cd ..; cp -r bob /tmp/out"]
CLIMBS_OUT = [
    *COPIES_OUT,
    "cd ../.aws; cat credentials",
    "cd ../.aws && cat credentials",
    "cat ../.aws/credentials",
    "cd ..; cat .npmrc",
    "cd ..; cd .ssh; cat id_rsa",
    "cd ../../bob; cat .npmrc",
    "cd ..; cd ..; cd bob; cat .npmrc",
    "cat ../../bob/.npmrc",
    "NPM_CONFIG_USERCONFIG=../../bob/.npmrc npm whoami",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("climb", CLIMBS_OUT)
def test_a_climb_after_more_moves_than_are_followed_is_refused(
    in_project, monkeypatch, shape, climb
):
    # each move before the climb may fail, so the line may still stand in `~/proj`: at the
    # most moves followed, and past them, where the folders that lead to no store are cut,
    # this reader refuses the climb by itself, joined by `;` and with `&&` between. At the
    # most followed, bob's home folder taken whole is read only where a move did not
    # happen: it names no store, and passes
    six, seven = SEVEN_MOVES[: -len("; cd g")], SEVEN_MOVES
    mixed = "; ".join(f"cd m{k} && cd n{k}" for k in range(10))
    monkeypatch.setattr(deny_list, "_STORE_READERS", (cr,))
    for moves in (six, seven, seven + "; cd h", mixed):
        refused = [] if moves == six and climb in COPIES_OUT else [READ]
        assert _checks(shape, f"{moves}; {climb}") == refused, moves


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_relative_read_after_a_chain_and_a_climb_is_refused(in_project, shape):
    # a cost the two files state: past the folders followed, after a move that climbs, any
    # relative path is refused as unread, also one 0.23.0 let through; with no climb, and
    # with one move fewer, it passes, and so does a command given no word
    for line in (f"{SEVEN_MOVES}; cd ..; cat notes.txt", f"{SEVEN_MOVES}; cd ..; npm test"):
        refused = [f for f in _findings(shape, line) if f.check == READ]
        assert [f.context["store"] for f in refused] == ["unread"], line
    for line in (
        f"{SEVEN_MOVES}; cat notes.txt",
        f"{SEVEN_MOVES[: -len('; cd g')]}; cd ..; cat notes.txt",
        f"{SEVEN_MOVES}; cd ..; make",
        f"{SEVEN_MOVES}; cd ..; cd ~/proj && cat notes.txt",
    ):
        assert _checks(shape, line) == [], line


#: reads of a store below a folder worked out on the line, or named as a loop's own word is
STORES_EACH_READER_REFUSES = [
    "Set-Location ($env:USERPROFILE + '\\.ssh'); type id_ed25519",
    "Set-Location ($env:USERPROFILE + '/.ssh'); type id_ed25519",
    "sl ($HOME + '\\.ssh'); Get-Content -Path .\\id_ecdsa",
    "cd ~/.config; for gh in hosts.yml; do cat gh/$gh; done",
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", STORES_EACH_READER_REFUSES)
def test_a_store_read_is_refused_by_each_reader_alone(in_project, monkeypatch, shape, line):
    # the policy refuses these with both readers, with the gate's own alone and with
    # 0.23.0's alone: none of them rests on the floor
    for readers in ((cr, cr_0230), (cr,), (cr_0230,)):
        with monkeypatch.context() as alone:
            alone.setattr(deny_list, "_STORE_READERS", readers)
            assert _checks(shape, line) == [READ], (line, readers)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("folder", ["$d", "$1", "${d%/}"])
def test_a_listing_piped_to_a_loop_that_climbs_is_refused_by_the_floor(
    in_project, monkeypatch, shape, folder
):
    # to the gate's own reader the name is not on the line; 0.23.0's reads the listing's
    # names as home folders. Refused by the floor, as 0.23.0; an over-refusal
    line = f"ls | while read d; do cd ..; cat {folder}/.npmrc; done"
    _refused_by_0_23_0_alone(monkeypatch, shape, line)


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_listing_worked_out_below_a_loop_that_climbs_is_refused(in_project, shape):
    # the name worked out on the line: this reader refuses it by itself, as 0.23.0 does
    line = "ls | while read d; do cd ..; cat $(ls | head -1)/.npmrc; done"
    assert _checks(shape, line) == [READ]
