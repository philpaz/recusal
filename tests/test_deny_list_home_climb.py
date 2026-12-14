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
    # the variable named as a store's file: the loop reads `~/.ssh/x`, as `for f in x`
    # does (PowerShell's `foreach ($id_rsa in 'x')` passed in 0.22.1 too)
    "cd ~/.ssh; select id_rsa in x; do cat $id_rsa; done",
    "cd ~/.ssh; for id_rsa in x; do cat $id_rsa; done",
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
    # 0.22.2's first build read the folder `/` as no folder, so a tool's relative path was
    # read from nowhere there (0.22.1 joined it as text); a shell line's never was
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
    # each move may not happen, so a line may stand in each folder its moves make from the
    # ones before: past MAX_FOLDERS of them, a path that climbs is refused, never read in
    # part; a line with no climb is read as before
    work = tmp_path / "w"
    work.mkdir()
    _point_home(monkeypatch, tmp_path / "h")
    monkeypatch.chdir(work)
    moves = "".join(f"cd {name}; " for name in "abcdefg")
    found = [f for f in _findings("bash", moves + "cat ../notes.txt") if f.check == READ]
    assert found and found[0].context["store"] == "unread"
    assert f"more than {cr.MAX_FOLDERS} folders" in found[0].message
    assert _checks("bash", moves + "cat notes.txt") == []
    assert _checks("bash", "".join(f"cd {name}; " for name in "abcdef") + "cat ../x") == []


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
