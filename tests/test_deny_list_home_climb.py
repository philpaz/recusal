"""Another user's home folder reached by a climb is judged as that home, wherever the
gate's own home folder is.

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

import os
from pathlib import Path

import pytest

from recusal import _credentials as cr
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
    # the 0.22.1 miss at its source: a joined path that came to lie under a folder read as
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
]


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("line", LOOP_HEADERS)
def test_a_loop_headers_own_words_are_no_paths(loop_home, shape, line):
    assert _checks(shape, line) == [], line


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
    ],
)
def test_a_loop_over_a_store_is_still_refused(loop_home, line):
    for shape in SHAPES:
        assert READ in _checks(shape, line), (shape, line)
