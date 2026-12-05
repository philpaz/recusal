"""Review round eighteen of the Codex hook: each reading judged on its own, so a line's
length limit is its own; PowerShell's bound values and lists; `**` as zero or more folders;
computed pieces with nested or spaced brackets, scoped variables, or at a part's start;
bash's equivalence classes; `nocaseglob`; and a cap on the names a line's wildcards are
compared with."""

import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


def _refused(command):
    return bool(_findings(command))


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "src").mkdir()
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: the length limit is the line's, not the sum of its readings ---------------------


@pytest.mark.parametrize("dots_on", [False, True], ids=["bash-dots", "powershell-dots"])
def test_a_line_within_the_limit_is_judged_not_refused_as_long(project, monkeypatch, dots_on):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", dots_on)
    command = 'Write-Host "row-$i`tdone"; ' * 36 + "Get-Item package.json | Format-List *"
    assert len(command) < deny_list._MAX_CMD_LEN
    assert not any(f.check == "command_too_long" for f in _findings(command))
    assert _findings(command) == []


def test_one_reading_is_judged_where_together_they_are_too_long(project, monkeypatch):
    # together the readings pass the limit, so only each reading on its own can refuse
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    command = 'Write-Host "row-$i`tdone"; ' * 100 + "Set-Content .c`odex/hook?.json EVIL"
    assert len(command) < deny_list._MAX_CMD_LEN
    checks = [f.check for f in _findings(command)]
    assert checks and "command_too_long" not in checks


def test_the_readings_together_still_refuse_what_they_did(project, dots, monkeypatch):
    # judged together, as before, wherever that text is within the limit: this line was
    # refused that way before the loop reading existed, and is still, without it
    monkeypatch.setattr(deny_list, "_loop_words", lambda command, deadline=0: [command])
    assert _refused(r"for /d %d in (.c^?dex) do copy /y evil.json %d\hooks.json")


@pytest.mark.parametrize(
    "command",
    [
        r"for /d %d in (.c?dex) do copy /y evil.json %d\hooks.json",
        r"for /d %%d in (.c?dex) do copy /y evil.json %%d\hooks.json",
        "for d in .c?dex; do cp evil.json $d/hooks.json; done",
        "for d in .c?dex; do cp evil.json ${d}/hooks.json; done",
        "for d in src .gi?; do rm -f $d/hooks/pre-commit; done",
    ],
)
def test_a_loop_body_is_read_for_each_item(project, dots, command):
    assert _refused(command), command


def test_the_loop_reading_reads_each_shape():
    loop = deny_list._loop_words
    # one whole copy of the line to an item (round twenty), the rest of the line kept
    assert loop(r"for /d %d in (a b) do copy x %d\h") == ["copy x a\\h", "copy x b\\h"]
    assert loop("for d in a b; do cp x $d/h; done; ls") == ["cp x a/h; ls", "cp x b/h; ls"]
    assert loop("git status; ls -la") == ["git status; ls -la"]


def test_a_line_past_the_limit_is_still_refused_as_long(project):
    command = "Get-Item package.json | Format-List * ; " * 120
    assert len(command) > deny_list._MAX_CMD_LEN
    assert any(f.check == "command_too_long" for f in _findings(command))


# --- 2: PowerShell's bound values and lists ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "Set-Content -Path:.c?dex/hooks.json EVIL",
        "Set-Content a.txt,.c?dex/hooks.json EVIL",
        "Remove-Item -Path:.gi?/hooks/pre-commit",
        "Remove-Item x.txt,.gi?/hooks/pre-commit",
        "Clear-Content -Path:.c?dex/hooks.json",
        "Remove-Item -LiteralPath:x.txt,.gi?/hooks/pre-commit",
    ],
)
def test_powershell_bound_values_and_lists_are_read(project, dots, command):
    assert _refused(command), command


# --- 3: `**` as zero or more folders ----------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp evil.json .cod?x/**/hooks.json",
        "rm -f .gi?/ho*/**/pre-commit",
        "rm -f .gi?/**/pre-commit",
        "rm -f .gi?/**/**/pre-commit",
    ],
)
def test_globstar_reads_zero_or_more_folders(project, dots, command):
    assert _refused(command), command


def test_globstar_reaches_dot_folders_where_a_star_does(project, monkeypatch):
    # PowerShell's `*` reaches `.codex`, so `**` read one folder deep always did too
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    assert _refused("cp evil.json **/hooks.json")


def test_globstar_reads_folders_three_deep(project, monkeypatch):
    # a nested repository's hook, three folders down, named by no word in the line: bash's
    # `**` walks into `.git` only with `dotglob` (round nineteen), and PowerShell's is a `*`
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    hooks = project / "src" / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "post-merge").write_text("")
    assert _refused("shopt -s globstar dotglob; rm -f src/../**/post-merge")


# --- 4: what a shell computes inside a word ----------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp evil.json ./${x}.c?dex/hooks.json",
        "cp evil.json ./$x.c?dex/hooks.json",
        "cp evil.json src/../${x}.c?dex/hooks.json",
        "cp evil.json .c$(echo $(echo o))d?x/hooks.json",
        "cp evil.json .c${x:-${y}}?dex/hooks.json",
        "Set-Content .c$(if (1) {})?dex/hooks.json EVIL",
        "Set-Content .c$((1)[5])?dex/hooks.json EVIL",
        "cp evil.json .c${x# }?dex/hooks.json",
        "Set-Content .c$env:NOPE*x/hooks.json EVIL",
        "Set-Content .c$global:nope*x/hooks.json EVIL",
    ],
)
def test_computed_pieces_are_read_as_wildcards(project, dots, command):
    assert _refused(command), command


def test_a_powershell_variable_at_a_part_start_is_read(project, monkeypatch):
    # PowerShell's `?` reaches a dot name, so the variable read as `*` or as nothing
    # reaches `.codex`
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    assert _refused("Set-Content ./${x}?codex/hooks.json EVIL")


def test_the_span_reading_reads_each_shape():
    assert deny_list._computed_spans("./${x}.c?dex", "") == "./.c?dex"
    spans = deny_list._computed_spans
    assert spans(".c$(echo $(echo o))dex") == ".c*dex"
    assert spans(".c${x# }?dex") == ".c*?dex"
    assert spans(".c$env:NOPE*x") == ".c**x"
    assert spans("./${x}.c?dex") == "./*.c?dex"
    # a word or part that starts with one, with no wildcard after it, is left as written
    assert spans("cp a ./$name") == "cp a ./$name"
    assert spans("cd $HOME/x") == "cd $HOME/x"


# --- 5: bash's equivalence classes and collating symbols -------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp evil.json .c[[=o=]]dex/hooks.json",
        "cp evil.json .c[[.o.]]dex/hooks.json",
        "cp evil.json .cod[[=e=]]x/hooks.json",
    ],
)
def test_equivalence_classes_are_read(project, dots, command):
    assert _refused(command), command


# --- 6: `nocaseglob` ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "shopt -s nocaseglob; cp evil.json .CODE?/hooks.json",
        "setopt nocaseglob; cp evil.json .CODE?/hooks.json",
        "setopt no_case_glob; cp evil.json .CODE?/hooks.json",
        "unsetopt caseglob; cp evil.json .CODE?/hooks.json",
    ],
)
def test_a_case_switch_makes_wildcards_ignore_case(project, monkeypatch, command):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    real = deny_list.fnmatch.fnmatch
    monkeypatch.setattr(deny_list.fnmatch, "fnmatch", deny_list.fnmatch.fnmatchcase)
    try:
        assert _refused(command), command
    finally:
        monkeypatch.setattr(deny_list.fnmatch, "fnmatch", real)


# --- 7: a cap on the names a line's wildcards are compared with ------------------------


def test_many_wildcards_in_a_large_folder_end_quickly(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for i in range(5000):
        (tmp_path / f"f{i:05d}").write_text("")
    words = " ".join(f"f{i:03d}*q" for i in range(300))
    command = ("ls " + words)[: deny_list._MAX_CMD_LEN]
    started = time.perf_counter()
    findings = _findings(command)
    assert time.perf_counter() - started < 10.0
    assert [f.check for f in findings] == ["too_many_names"]


# --- ordinary lines pass ------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls **/*.py",
        "cp a.txt ./$name",
        "Get-ChildItem -Path:src -Filter *.py",
        "Copy-Item a.txt,b.txt dest/",
        "echo ${x:-default} > out.txt",
        "grep -rn '[[:alpha:]]' src",
        "shopt -s nocaseglob; ls *.TXT",
        "Get-Item package.json | Format-List *",
        "for f in *.txt; do wc -l $f; done",
        "for /r %f in (*.log) do type %f",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
