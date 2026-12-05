"""Review round nineteen of the Codex hook: one budget and one deadline for every reading of
a line; a loop read in more of its forms, one item to a line; computed pieces after a
redirect, before a later wildcard, side by side, in backticks and as bash's special
parameters; `**` five folders down and at a word's end; more spellings of the case switch."""

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


def _refused(command):
    return bool(_findings(command))


def _checks(command):
    return [f.check for f in _findings(command)]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("")
    (tmp_path / "src").mkdir()
    (tmp_path / "README.md").write_text("")
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: one budget and one deadline for the line ----------------------------------------


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for i in range(100):
        (tmp_path / f"f{i:03d}q").write_text("")
    return tmp_path


def test_the_comparison_cap_is_the_lines_not_each_readings(folder, monkeypatch):
    # two readings (as written, and with its quotes joined) compare 100 names each
    monkeypatch.setattr(deny_list, "_MAX_MATCHES", 150)
    assert _checks('ls "f"*q') == ["too_many_names"]
    assert _checks("ls f*q") == []


def test_names_resolved_are_capped(folder, monkeypatch):
    monkeypatch.setattr(deny_list, "_MAX_RESOLVED", 50)
    assert _checks("ls f*q") == ["too_many_names"]
    monkeypatch.setattr(deny_list, "_MAX_RESOLVED", 100)
    assert _checks("ls f*q") == []


def test_a_line_past_its_deadline_is_refused(folder, monkeypatch):
    monkeypatch.setattr(deny_list, "_READ_SECONDS", -1.0)
    assert _checks("ls f*q") == ["too_many_names"]
    assert _checks("ls f000q") == []  # no wildcard: nothing to read


def test_the_refusal_names_every_cap(folder, monkeypatch):
    monkeypatch.setattr(deny_list, "_READ_SECONDS", -1.0)
    (finding,) = _findings("ls f*q")
    for cap in (deny_list._MAX_ENTRIES, deny_list._MAX_MATCHES, deny_list._MAX_RESOLVED):
        assert str(cap) in finding.message
    assert "seconds" in finding.message


# --- 3: loops ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in .c?dex\ndo cp evil.json $f/hooks.json\ndone",
        "for f in .c?dex; do\ncp evil.json $f/hooks.json\ndone",
        "for f in .c?dex; { cp evil.json $f/hooks.json; }",
        "for f in .c?dex; do cp evil.json ${f%/}/hooks.json; done",
        "for f in .c?dex; do cp evil.json ${f:-x}/hooks.json; done",
        r"for /d %d in (.c?dex) do copy /y evil.json %~d\hooks.json",
        r"for /d %d in (.c?dex) do copy /y evil.json %~fd\hooks.json",
        r"for /d %d in (x=.c?dex) do copy /y evil.json %d\hooks.json",
        r"for /d %d in (.c?dex=x) do copy /y evil.json %d\hooks.json",
        "for f in "
        + " ".join(f"x{i}" for i in range(80))
        + " .c?dex; do cp evil.json $f/hooks.json; done",
    ],
)
def test_a_loop_body_is_read_in_more_forms(project, dots, command):
    assert _refused(command), command


def test_cmds_recursive_loop_is_read_as_a_walk(project, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    assert _refused(r"for /r %f in (hook?.json) do copy /y evil.json %f")


def test_a_long_read_only_loop_is_judged_not_refused_as_long(project, dots):
    items = " ".join(str(i) for i in range(64))
    command = f'for f in {items}; do grep -c "$f" .c?dex/hooks.json README.md src/a.py; done'
    assert len(command) < deny_list._MAX_CMD_LEN
    assert "command_too_long" not in _checks(command)


# --- 2: computed pieces -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo EVIL >${x}.c?dex/hooks.json",
        "echo EVIL >$x.c?dex/hooks.json",
        "echo EVIL 1>$x.c?dex/hooks.json",
        "echo EVIL >>$x.c?dex/hooks.json",
        "echo EVIL &>$x.c?dex/hooks.json",
        "echo EVIL >|$x.c?dex/hooks.json",
        "cp evil.json $x.codex/hook?.json",
        "cat evil.json | tee $x.codex/hook?.json",
        "cp evil.json ./$@.c?dex/hooks.json",
        "cp evil.json ./$*.c?dex/hooks.json",
        "cp evil.json ./$(:)$x.c?dex/hooks.json",
        "cp evil.json ./${x}${y}.c?dex/hooks.json",
        "cp evil.json ./$x$y.c?dex/hooks.json",
        "cp evil.json ./`:`.c?dex/hooks.json",
    ],
)
def test_more_computed_pieces_are_read(project, dots, command):
    assert _refused(command), command


# --- 4: `**` -------------------------------------------------------------------------------


def test_globstar_reads_five_folders_down(project):
    site = project / "venv" / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (site / "distutils-precedence.pth").write_text("")
    assert _refused("shopt -s globstar; echo 'import os' | tee **/distutils-precedence.pth")


def test_globstar_walks_no_dot_folder_unless_the_line_says_so(project, dots, monkeypatch):
    # bash's `**` skips `.git` without `dotglob`; PowerShell's is one `*`, which reaches
    # `.git` itself but nothing inside it: walking it read past the budget on a real repo
    deep = project / ".git" / "objects" / "ab"
    deep.mkdir(parents=True)
    for i in range(200):
        (deep / f"{i:038d}").write_text("")
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 100)
    assert _findings("wc -l **/*.ts") == []


def test_a_final_globstar_names_every_file_below(project):
    assert _refused("shopt -s globstar dotglob; echo EVIL | tee **")


# --- 7: the case switch ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "shopt -s nocase$(:)glob; cp evil.json .CODE?/hooks.json",
        "shopt -s no${x}caseglob; cp evil.json .CODE?/hooks.json",
        "cp evil.json (#i).CODE?/hooks.json",
    ],
)
def test_more_case_switches_are_read(project, monkeypatch, command):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    monkeypatch.setattr(deny_list.fnmatch, "fnmatch", deny_list.fnmatch.fnmatchcase)
    assert _refused(command), command


@pytest.mark.parametrize(
    "command",
    [
        "shopt -s dot$(:)glob; cp evil.json *codex/hooks.json",
        "shopt -s dot${x}glob; cp evil.json *codex/hooks.json",
    ],
)
def test_a_dot_switch_through_a_substitution_is_read(project, monkeypatch, command):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(command), command


# --- round twenty: loops read as whole copies of the line ---------------------------------


def test_nested_loops_past_the_cap_are_refused_quickly(project, dots):
    import time

    items = " ".join(str(i) for i in range(256))
    command = (
        f"for %a in ({items}) do for f in {items}; do for g in 0 1 2 3; {{ echo $g .g?t; }}; done"
    )
    started = time.monotonic()
    assert _checks(command) == ["too_many_names"]
    assert time.monotonic() - started < 5


def test_loops_within_the_cap_are_read(project, dots):
    assert _refused("for a in x y; do for b in .c?dex z; do cp evil.json $b/hooks.json; done; done")


def test_a_loop_of_items_within_the_cap_are_read(project, dots):
    # 200 items: every copy read, none refused for the cap
    items = " ".join(f"x{i}" for i in range(199)) + " .c?dex"
    assert "too_many_names" not in _checks(f"for f in {items}; do cp evil.json $f/hooks.json; done")
    assert _refused(f"for f in {items}; do cp evil.json $f/hooks.json; done")
    plain = " ".join(f"x{i}" for i in range(200))
    assert _findings(f"for f in {plain}; do echo $f; done") == []


def test_a_loop_of_more_items_than_the_cap_is_refused_not_read_in_part(project, dots):
    items = " ".join(f"x{i}" for i in range(deny_list._LOOP_ITEMS)) + " .c?dex"
    assert _checks(f"for f in {items}; do cp evil.json $f/hooks.json; done") == ["too_many_names"]


@pytest.mark.parametrize(
    "command",
    [
        # the folder a loop enters, then a write after it: one copy of the line holds both
        "for d in .c?dex y; do cd $d; : "
        + " ".join(f"w{i}" for i in range(600))
        + "; done; echo {} > hooks.json",
        "for d in .codex y; do cd $d; done; echo {} > hooks.json",
    ],
)
def test_what_a_loop_does_to_the_rest_of_the_line_is_read(project, dots, command):
    assert len(command) < deny_list._MAX_CMD_LEN
    assert _refused(command), command


def test_a_reading_past_the_limit_is_refused_whole(project, dots):
    # quotes joined and a computed piece read as a wildcard: never judged a line at a time
    filler = ": " + "w " * 2040
    command = "x=o; cd .c${x}dex\n" + filler[: 4096 - 40] + "\necho {} > hooks.json"
    assert len(command) <= deny_list._MAX_CMD_LEN
    assert _refused(command)


@pytest.mark.parametrize("root", [".", "..", r".\\", "%cd%"])
@pytest.mark.parametrize("item", ["hooks.json", "*.json"])
def test_cmds_recursive_loop_from_a_named_folder_is_read(project, monkeypatch, root, item):
    # cmd matches each item, wildcard or not, in every folder below the root
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    if root == "..":
        monkeypatch.chdir(project / "src")
    assert _refused(f"for /r {root} %f in ({item}) do type nul > %f")


# --- ordinary lines pass ------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in src/*.py; do\n  python -m py_compile $f\ndone",
        "for f in a b c; { echo $f; }",
        r"for %f in (*.txt) do type %~nxf",
        "echo done >$out.log",
        "cp README.md ./$dest/",
        "ls **",
        "echo `date` > stamp.txt",
        'Write-Host "row-$i`tdone"; Write-Host "row-$j`tdone"',
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
