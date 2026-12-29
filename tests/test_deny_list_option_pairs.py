"""An option's letters say nothing of the word after them until the program is known: ``-f`` is
a format in PowerShell, a file's place to ``readlink`` and "force" to ``cp``. So a home folder,
a folder that holds stores or a root after an option is let go only for a pair of program and
option, or for a shape such as a format item, and is judged everywhere else as it is without the
option. Lines are given to the policy as text; none is run."""

import itertools
import os

import pytest

from recusal import _credentials, deny_list
from recusal.deny_list import PROTECTED_FOLDER, deny_list_policy

HOME = "/home/me"


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """The stores a line is refused for, and the other checks that refuse it."""
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, HOME)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))

    def stores(line, tool="Bash", at=f"{HOME}/proj", **options):
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: at)
            found = deny_list_policy(**options)(tool, {"command": line})
        return [f.context.get("store") or f.check for f in found if not f.passed]

    return stores


# --- an option a copier takes, apart, before the folder ---------------------------------------


@pytest.mark.parametrize(
    "folder, store", [("~", "home"), ("~/.config", "holds"), ("/home", "holds")]
)
@pytest.mark.parametrize(
    "line",
    [
        "cp -r -f {} /o/x",
        "sudo cp -r -f {} /o/x",
        "mv -f {} /o/x",
        "rsync -a -F {} h:b",
        "ln -s -f {} /o/x",
        "gzip -f {}",
        "restic backup -f {}",
        "$MV -f {} /o/x",
        "a={}; cp -r -f $a /o/x",
        "ln -s {} /o/x",
        "ln -s -f {} link",
        "echo $(cp -r -f {} /o/x)",
        "export H=$(cp -r -f {} /o/x)",
    ],
)
def test_a_folder_after_a_programs_own_f_is_judged(judged, line, folder, store):
    assert judged(line.format(folder)) == [store]


def test_the_folder_stood_in_is_judged_after_f_too(judged):
    assert judged("cp -r -f . /o/x", at=HOME) == judged("cp -r . /o/x", at=HOME) == ["home"]
    assert judged("cp -r -f . /o/x") == []


@pytest.mark.parametrize("given", ['"/home/my user"', '"$(tar cz ~)"'])
@pytest.mark.parametrize(
    "line",
    [
        "cp -r -p {} /o/x",
        "rsync -a -p {} h:b",
        "rsync -a -m {} h:b",
        "scp -r -p {} h:b",
        "tar -c -z -p {}",
        "gsutil cp -r -p {} gs://b",
    ],
)
def test_a_quoted_folder_after_a_programs_own_p_or_m_is_no_message(judged, line, given):
    assert judged(line.format(given)) == ["home"]


@pytest.mark.parametrize(
    "line",
    [
        "cp -r -f / /o/x",
        "cp -a -T / /o/x",
        "mv -f / ./o",
        "scp -r -T / h:b",
        "scp -r -s / h:b",
        "rsync -a -t / h:b",
        "rsync -a -s / h:b",
        "rsync -a -d / h:b",
        "rsync -a -split / h:b",
        "tar -c -z -s /",
    ],
)
def test_the_root_after_a_programs_own_option_is_no_separator(judged, line):
    assert judged(line) == ["holds"]


# --- the destination written first ------------------------------------------------------------


@pytest.mark.parametrize("folder, store", [("~", "home"), ("~/.config", "holds")])
@pytest.mark.parametrize(
    "line",
    [
        "cp -rt /o/x {}",
        "cp -Rvt /o/x {}",
        "cp -t/o/x -r {}",
        "cp -rt/o/x {}",
        "cp -tout -r {}",
        "cp -r --target-directory=/o/x {}",
        "cp -r --target=/o/x {}",
        "install -ct /o/x {}",
        "install -Dt /o/x {}",
        "cp -split /o/x {}",
        "mv -vt /o/x {}",
        "mv -t/o/x {}",
        "rsync -a -t {} h:b",
        "rsync -a -t {} /o/x",
        "cp -rT {} /o/x",
    ],
)
def test_what_is_copied_is_told_from_where_it_goes(judged, line, folder, store):
    assert judged(line.format(folder)) == [store]


@pytest.mark.parametrize(
    "word, named",
    [
        ("-t", True),
        ("-rt", True),
        ("-Dvt", True),
        ("--target-directory", True),
        ("--target", True),
        ("-ct", True),
        ("-Dt", True),
        ("-split", True),
        ("--target-directory=/o", False),
        ("--target=/o", False),
        ("-t/o", False),
        ("-rt/o", False),
        ("-tout", False),
        ("-T", None),
        ("-rT", None),
        ("--t", True),
        ("--", None),
        ("--no-target-directory", None),
        # an option whose value is glued to it, and PowerShell's own
        ("-Dm755", None),
        ("-S.t", None),
        ("-gt", None),
        ("-mt", None),
        ("-ot", None),
        ("-LiteralPath", None),
        ("-PassThru", None),
        ("-Destination", None),
        ("-Filter", None),
        ("-Container", None),
    ],
)
def test_where_things_go_is_named_by_a_small_t_alone(word, named):
    assert _credentials.names_target(word) is named


@pytest.mark.parametrize(
    "line, held",
    [
        # the protected folder is moved
        ("mv -vt /tmp audit", True),
        ("mv -t/tmp audit", True),
        ("mv -vt/tmp audit", True),
        ("mv -t /tmp audit", True),
        ("mv --target-directory=/tmp audit", True),
        ("mv --target /tmp audit", True),
        ("mv -T audit /tmp/a", True),
        ("mv -T audit /tmp", True),
        ("git mv -v audit old", True),
        # something is moved into it
        ("mv -vt audit notes.txt", False),
        ("mv -taudit notes.txt", False),
        ("mv -t audit notes.txt", False),
        ("mv -T notes.txt audit", False),
        ("mv -T x audit", False),
        ("mv --target-directory=audit notes.txt", False),
        ("mv notes.txt audit", False),
    ],
)
def test_a_protected_folder_is_told_from_where_a_move_goes(tmp_path, monkeypatch, line, held):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "audit").mkdir()
    policy = deny_list_policy(protected_paths=(PROTECTED_FOLDER + str(tmp_path / "audit"),))
    assert bool(policy("Bash", {"command": line})) is held


# --- one word, two shells: `-Lit` is `-L -i -t` to bash, `-LiteralPath` to PowerShell ---------


@pytest.fixture
def alone(monkeypatch):
    """The gate's own reader of stores, without 0.23.0's: it answers for itself."""
    monkeypatch.setattr(deny_list, "_STORE_READERS", (_credentials,))


SHELLS = ("Bash", "PowerShell", "mcp__shell__run")


@pytest.mark.parametrize(
    "line, refused_in",
    [
        # the folder is what PowerShell copies; bash puts `D:/o` there
        ("cp -Lit ~ D:/o -Recurse", "PowerShell mcp__shell__run"),
        ("cp -Recurse -Lit ~ D:/o", "PowerShell mcp__shell__run"),
        ("mv -Lit ~ D:/o", "PowerShell mcp__shell__run"),
        ("mv -What ~ D:/o", "PowerShell mcp__shell__run"),
        ("cp -rt ~ D:/o", "PowerShell mcp__shell__run"),
        # bash copies the folder; to PowerShell it is where `D:/o` goes
        ("cp -Lit D:/o ~", "Bash mcp__shell__run"),
        ("cp -Rt D:/o ~", "Bash mcp__shell__run"),
        ("cp -rt D:/o ~", "Bash mcp__shell__run"),
        ("cp -rt/o ~", "Bash mcp__shell__run"),
        # the same to both
        ("cp -t D:/o ~", "Bash PowerShell mcp__shell__run"),
        ("cp --target-directory D:/o ~", "Bash PowerShell mcp__shell__run"),
        ("cp -t ~ D:/o", ""),
        ("cp -Recurse D:/o ~", ""),
        # PowerShell has no `ln` and no `install` of its own: the program reads the cluster
        ("ln -st D:/o ~", "Bash PowerShell mcp__shell__run"),
        ("install -Dt D:/o ~", "Bash PowerShell mcp__shell__run"),
        # a line of the other shell, run by this one
        ("pwsh -c 'cp -Lit ~ D:/o -Recurse'", "Bash PowerShell mcp__shell__run"),
        ("powershell.exe -c 'mv -Lit ~ D:/o'", "Bash PowerShell mcp__shell__run"),
        ("bash -c 'cp -rt D:/o ~'", "Bash PowerShell mcp__shell__run"),
        ("git-bash.exe -c 'cp -rt D:/o ~'", "Bash PowerShell mcp__shell__run"),
        ("cp -Lit x.sh ~", "Bash mcp__shell__run"),
    ],
)
def test_a_cluster_is_read_as_the_shell_of_the_line_reads_it(judged, alone, line, refused_in):
    for tool in SHELLS:
        assert bool(judged(line, tool)) is (tool in refused_in.split()), tool


@pytest.mark.parametrize("order", list(itertools.permutations(SHELLS)))
@pytest.mark.parametrize("kept_on", [False, True], ids=["as run", "answers kept on"])
def test_no_answer_made_for_one_shell_is_given_to_another(
    judged, alone, monkeypatch, order, kept_on
):
    """The same line asked for each shell in one process. Answers are dropped as a call ends,
    but one judged in another thread may find them: ``kept_on`` drops none. ``cp -rt D:/o ~``
    passes in PowerShell, whose own ``cp`` on Windows knows no ``-t``: off Windows PowerShell
    runs the program, the cluster is real, and the line passes all the same (a limit)."""
    if kept_on:
        monkeypatch.setattr(deny_list, "_forget_paths", lambda: None)
    _credentials.forget()
    # to PowerShell `/o` is what is copied: on Windows a root of a drive, as `/d` is one
    rooted = judged("cp -r /o D:/x", "PowerShell")
    asked = {
        "cp -Lit ~ D:/o -Recurse": ([], ["home"], ["home"]),
        'echo "$(cp -Lit ~ D:/o -Recurse)"': ([], ["home"], ["home"]),
        "cp -rt /o ~": (["home"], rooted, rooted or ["home"]),
        "cp -rt D:/o ~": (["home"], [], ["home"]),
        # PowerShell writes the folder into a text with `-f`; bash gives it to the program
        "mv '{0}x' -f ~ D:/o": (["home"], [], []),
        "gzip '{0}x' -f ~": (["home"], [], []),
        "cp -r '{0}' -f ~ D:/o": (["home"], [], []),
        "echo \"$(mv '{0}x' -f ~ D:/o)\"": (["home"], [], []),
    }
    for line, answers in asked.items():
        expected = dict(zip(SHELLS, answers))
        assert {tool: judged(line, tool) for tool in order} == expected, line
    _credentials.forget()


@pytest.mark.parametrize(
    "line, either",
    [('echo "$(cp -rt D:/o ~)"', True), ("echo \"$(mv '{0}x' -f ~ D:/o)\"", False)],
)
def test_a_nested_answer_is_kept_by_the_shell_it_is_for(judged, line, either):
    """One reading of one line, asked for each shell while its answers are still held."""
    for order in itertools.permutations(("bash", "powershell", "")):
        with _credentials.counted_work():
            found = {}
            for shell in order:
                token = _credentials._SHELL.set(shell)
                try:
                    found[shell] = bool(_credentials.named(line, (), "D:/w"))
                finally:
                    _credentials._SHELL.reset(token)
        assert found == {"bash": True, "powershell": False, "": either}, order


@pytest.mark.parametrize("line", ["mv -Lit audit /tmp", "mv -vt /tmp audit"])
def test_a_protected_folder_moved_in_either_shell_is_held(tmp_path, monkeypatch, line):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "audit").mkdir()
    policy = deny_list_policy(protected_paths=(PROTECTED_FOLDER + str(tmp_path / "audit"),))
    held = {tool for tool in SHELLS if policy(tool, {"command": line})}
    assert held == {"mcp__shell__run", "PowerShell" if "-Lit" in line else "Bash"}


# --- PowerShell's own name for the folder itself ----------------------------------------------


@pytest.mark.parametrize("folder, store", [("~", "home"), ("~/.config", "holds"), ("/", "holds")])
@pytest.mark.parametrize("cmdlet", ["Resolve-Path", "Convert-Path", "rvpa", "cvpa"])
@pytest.mark.parametrize(
    "line",
    [
        "Copy-Item -Recurse ({}) D:/o/x",
        "Copy-Item -Recurse ({}).Path D:/o/x",
        "Copy-Item -Recurse ({}) -Destination D:/o/x",
        "Copy-Item -Recurse (({}).Path + '/*') D:/o/x",
        "Move-Item ({}) ./o",
        "Compress-Archive ({}) o.zip",
        "robocopy ({}) D:/o/x /E",
        "tar -c -z ({})",
        "scp -r ({}) h:b",
    ],
)
def test_a_folder_given_by_its_resolved_path_is_judged(judged, line, cmdlet, folder, store):
    assert judged(line.format(f"{cmdlet} {folder}"), "PowerShell") == [store]


@pytest.mark.parametrize(
    "line",
    [
        "Resolve-Path ~",
        "$h = Resolve-Path ~",
        "Join-Path ~ proj",
        "Split-Path ~/proj",
        "cd (Resolve-Path ~)",
        "Write-Host (Resolve-Path ~)",
        "git -C (Resolve-Path ~) status",
        "Copy-Item -Recurse (Resolve-Path .) D:/o/x",
        "Copy-Item -Recurse (Resolve-Path ~/proj) D:/o/x",
        # where things go
        "Copy-Item x -Destination (Resolve-Path ~)",
        "Copy-Item x (Resolve-Path ~)",
        "Copy-Item (Resolve-Path x) (Resolve-Path ~).Path",
        "robocopy (Resolve-Path src) (Resolve-Path ~) /E",
        # a folder below it
        "Copy-Item (Join-Path (Resolve-Path ~) proj) D:/o/x",
        "Copy-Item -Recurse ((Resolve-Path ~).Path + '/proj') D:/o/x",
        "Copy-Item -Recurse ((Resolve-Path ~).Path+'/.vscode') D:/o/x",
    ],
)
def test_a_resolved_path_that_hands_no_folder_over_passes(judged, line):
    assert judged(line, "PowerShell") == []


@pytest.mark.parametrize(
    "line",
    [
        "robocopy (Resolve-Path ~) D:\\o /E",
        "Compress-Archive -Path (Resolve-Path ~) -DestinationPath D:\\o.zip",
        "Copy-Item -Recurse (Resolve-Path ~) ~\\backup",
        "Copy-Item -Recurse (Get-Item ~) D:/o/x",
        "Copy-Item -Recurse (gi ~) D:/o/x",
        "Copy-Item -Recurse (Get-Item ~).FullName D:/o/x",
        "Copy-Item -Recurse (Join-Path ~ '') D:/o/x",
        "Copy-Item -Recurse (Join-Path ~ 'proj\\..') D:/o/x",
        "Copy-Item -Recurse ([Environment]::GetFolderPath('UserProfile')) D:/o/x",
    ],
)
def test_the_home_folder_given_by_another_command_is_judged(judged, line):
    assert judged(line, "PowerShell") == ["home"]


@pytest.mark.parametrize("folder", ["(Get-Location)", "(pwd)", "$PWD", "(Resolve-Path .)"])
def test_the_folder_stood_in_given_by_a_command_is_judged(judged, folder):
    line = f"Copy-Item -Recurse {folder} D:/o/x"
    assert judged(line, "PowerShell", at=HOME) == ["home"]
    assert judged(line, "PowerShell") == []


def test_a_folder_copied_into_itself_by_its_resolved_path_passes(judged):
    assert judged("Copy-Item (Resolve-Path D:\\o) D:\\o", "PowerShell") == []


@pytest.mark.parametrize(
    "line",
    [
        "Copy-Item -Recurse ((Resolve-Path ~).Path + '\\proj\\..') D:/o/x",
        "Copy-Item -Recurse (Split-Path ~\\x) D:/o/x",
    ],
)
def test_a_home_folder_worked_out_of_a_longer_path_still_passes_and_pins_a_gap(judged, line):
    """The path these build is not worked out, so the home folder it comes back to is not seen."""
    assert judged(line, "PowerShell") == []


# --- a drive written as a switch --------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="only Git Bash on Windows reads /c as a drive")
@pytest.mark.parametrize(
    "line",
    [
        "cp -r {} /o",
        "cp -r {} ./o",
        "mv {} ./o",
        "rsync -a {} h:b",
        "scp -r {} h:b",
        "tar -c -z {}",
        "zip -r o.zip {}",
        "install {} ./o",
    ],
)
def test_a_drive_given_to_a_program_that_takes_no_switch_is_judged(judged, line):
    assert judged(line.format("/c")) == judged(line.format("/c/")) == ["holds"]


@pytest.mark.parametrize(
    "line",
    [
        # where things go
        "cp src/* /o",
        "cp -t /o src",
        "cp -rt /o src",
        "mv src /o",
        "rsync -a src/ /o",
        "scp h:x /o",
        "install -m 755 x /o",
        # a switch
        "cmd /c copy x y",
        "copy /y x y",
        "move /y x y",
        "xcopy src D:/o/x /e /i",
        "robocopy src D:/o/x /e",
        "findstr /s /i key f",
        "taskkill /f /im x",
        # looked at, not taken
        "ls /c",
        "cd /c && ls",
    ],
)
def test_one_letter_after_a_slash_that_is_no_drive_taken_passes(judged, line):
    assert judged(line) == []


# --- messages ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "git commit -m {}",
        "hg commit -m {}",
        "svn commit -m {}",
        "jj describe -m {}",
        "alembic revision -m {}",
        "docker commit -m {} c i",
        "npm version -m {} patch",
        "sudo svn commit -m {}",
        "mytool --message {}",
        "mytool --title {}",
        "mytool --body {}",
        "mytool --prompt {}",
        "glab mr create --title {}",
        "python x.py --prompt {}",
        "aws sns publish --message {}",
    ],
)
def test_a_message_may_speak_of_the_home_folder(judged, line):
    assert judged(line.format("'use ~ here'")) == []
    assert judged(line.format('"in /home/my user"')) == []


@pytest.mark.parametrize("option", ["--message", "--title", "--body", "--prompt"])
def test_a_store_a_message_names_is_still_named(judged, option):
    assert judged(f"mytool {option} 'see ~/.ssh'") == ["ssh"]


@pytest.mark.parametrize(
    "folder, store", [("~", "home"), ('"/home/my user"', "home"), ("/", "holds")]
)
@pytest.mark.parametrize("option", ["--message", "--title", "--body", "--prompt"])
@pytest.mark.parametrize("program", ["cp -r", "mv", "rsync -a", "scp -r", "tar -c -z"])
def test_a_program_that_takes_folders_away_takes_no_message(judged, program, option, folder, store):
    assert judged(f"{program} {option} {folder} h:b") == [store]


@pytest.mark.parametrize("line", ["docker run -m {} i", "npm install -m {}"])
def test_m_is_a_message_of_one_command_of_docker_and_npm(judged, line):
    assert judged(line.format("'use ~ here'")) == ["home"]


@pytest.mark.parametrize(
    "line",
    ["rsync -a sort -t / h:b", "echo $(cp -r readlink -f ~ /o/x)"],
)
def test_a_folder_beside_a_pairs_own_word_still_passes_and_pins_a_gap(judged, line):
    """The words of a bare ``$( )`` are read as the outer command's, with no mark of where they
    begin, so a word that is a program's name before the option is taken for it."""
    assert judged(line) == []


# --- what still passes ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        # a separator, also in a command whose output another is given
        "awk -F '~' '{print $1}' f",
        "gawk -F / '{print $1}' f",
        "cut -d / -f 1 f",
        "sort -t / -k 2 f",
        "paste -d / a b",
        "join -t / a b",
        "column -s / -t f",
        "nl -s / f",
        "seq -s / 1 3",
        "tr -s / < f",
        "column -s / -t f | xargs rm",
        "cp $(cut -d / -f1 f) dst",
        "cp $(awk -F '~' '{print $1}' f) dst",
        "cp $(tr -d / < f) dst",
        # a file's place, printed
        "readlink -f ~",
        "sudo readlink -f ~",
        "H=$(readlink -f ~)",
        'H="$(readlink -f ~)"',
        "export H=$(readlink -f ~)",
        "echo $(readlink -f ~)",
        # a message or a prompt
        'git commit -m "move $(date) ~ away"',
        'sudo git commit -m "move $(date) ~ away"',
        "gh issue create --title 'a ~ b' --body 'c ~ d'",
        "aws sns publish --message 'back up ~ now'",
        'read -p "copy ~ now? " x',
        'claude -p "summarize ~ now"',
        'timeout 60 claude -p "summarize ~ now"',
        "sudo claude -p 'x ~ y'",
        "/usr/bin/claude -p 'x ~ y'",
        # a destination
        "cp x -t /",
        "cp -t ~ x",
        "mv -t ~ x",
        "install -Dm755 -t ~ x",
        "cp -rt /o/x src",
        "mv -vt /o/x src",
        "rsync -a -t src h:b",
        "cp -r -f src dst",
    ],
)
def test_a_pair_of_program_and_option_keeps_its_line(judged, line):
    assert judged(line) == []


@pytest.mark.parametrize("line", ["kubectl apply -f .", "docker compose -f . up"])
def test_settings_read_from_the_home_folder_pass(judged, line):
    assert judged(line, at=HOME) == []


@pytest.mark.parametrize(
    "line",
    [
        "'{0}/x' -f $HOME",
        "$p = '{0}/x' -f $HOME",
        "$p = $fmt -f $HOME",
        "Copy-Item ('{0}/x' -f $HOME) D:/o/x",
        "$x -split '/'",
        "'a','b' -join '/'",
        "Copy-Item ($p -split '/')[0] D:/o/x",
        "Import-Csv f -Delimiter '/'",
        "cp x -Destination ~",
        "cp -LiteralPath x ~",
    ],
)
def test_a_powershell_format_a_split_or_a_destination_passes(judged, line):
    assert judged(line, "PowerShell") == []


@pytest.mark.parametrize(
    "line, tool",
    [
        ("$fmt -f $HOME", "PowerShell"),
        ("Copy-Item ($fmt -f $HOME) D:/o/x", "PowerShell"),
        ('npx claude -p "summarize ~ now"', "Bash"),
        ("python x.py -m 'use ~ here'", "Bash"),
        ("mv $(readlink -f ~) /o/x", "Bash"),
    ],
)
def test_a_pair_that_is_not_listed_is_refused_a_stated_cost(judged, line, tool):
    """The rule fails closed: a program the list does not hold is refused, though some of these
    copy nothing. The last one does."""
    assert judged(line, tool) == ["home"]
