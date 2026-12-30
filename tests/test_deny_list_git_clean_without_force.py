"""`git clean` deletes files git keeps no copy of, and is refused with or without `-f`.

git asks for `-f` only while its setting `clean.requireForce` is on, and any line, file or variable
can switch that off. So every `git clean` is refused as `git clean -f` is, but for a dry run and
what a settings file grants. The interactive form is no exception: it asks whoever writes to its
input, and `echo 1 | git clean -i` answers it. Switching the setting off is refused too; reading
it, and switching it on, is not.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import json
import time

import pytest

from recusal import _credentials
from recusal.deny_list import deny_list_policy
from recusal.settings import SETTINGS_NAME, settings_policy

POWERSHELL, MCP, BASH = TOOLS = ("PowerShell", "mcp__shell__run", "Bash")
CHECK = "destructive_command"


@pytest.fixture
def home(tmp_path, monkeypatch):
    (tmp_path / "proj" / ".git").mkdir(parents=True)
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.chdir(tmp_path / "proj")
    return tmp_path


@pytest.fixture
def refused(home):
    """What a line is refused for: each check with what the finding holds."""
    policy = deny_list_policy()

    def asked(line, tool=BASH):
        return {f.check: f.context for f in policy(tool, {"command": line}) if not f.passed}

    return asked


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line", ["git clean -f", "git clean -fdx", "git clean --force -d"])
def test_with_force_it_is_refused_as_before(refused, line, tool):
    assert refused(line, tool)[CHECK]["operations"] == ["git clean"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "git clean",
        "git clean -d",
        "git clean -x",
        "git clean -dx",
        "git clean -d -x",
        "git clean -dq",
        "git clean src",
        "git clean -d -- src",
        "git clean -d -e '*.log'",
        "git clean -d --exclude=notes",
        "GIT CLEAN -d -x",
        "git.exe clean -dx",
        "git -C sub clean -dx",
        "git --git-dir=.git --work-tree=. clean -dx",
        "sudo git clean -dx",
        "cd sub && git clean -dx && ls",
        "git status\ngit clean -dx\ngit status",
        'bash -c "git clean -dx"',
        "cmd /c git clean -dx",
        "git -c clean.requireForce=true clean -dx",
    ],
)
def test_without_force_it_is_refused_too(refused, line, tool):
    assert refused(line, tool).get(CHECK, {}).get("operations") == ["git clean"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "git clean -d -- -n",  # a path of that name
        "git clean -d -en",  # `-e` takes what follows for a pattern
        "git clean -d -e -n",
        "git clean -dxe n",
        "git clean -n; git clean -d",
        "git clean -d; git clean -n",
        "git clean -d # -n",
    ],
)
def test_what_only_looks_like_a_dry_run_is_refused(refused, line, tool):
    assert CHECK in refused(line, tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "git clean -i",
        "git clean -di",
        "git clean -dxi",
        "git clean -i -d -x",
        "git clean --interactive",
        "git clean -d -x --interactive",
        "git clean -i src",
        "git -C sub clean -i",
        "git clean -d -i -- -n",  # a path of that name
        # with the answer fed in
        "echo 1 | git clean -i -d -x",
        "echo 1 | git clean --interactive -d",
        "yes 1 | git clean -dxi",
        "printf '1\\n' | git clean -dxi",
        "git clean -i -d < answers.txt",
        "git clean -i -d <<< 1",
        "git clean -i -d <<'EOF'\n1\nEOF",
        "'1' | git clean -i -d -x",
    ],
)
def test_the_interactive_form_is_refused_too(refused, line, tool):
    assert refused(line, tool).get(CHECK, {}).get("operations") == ["git clean"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("value", ["false", "0", "no", "off", "False", "OFF", ""])
@pytest.mark.parametrize("name", ["clean.requireForce", "clean.requireforce", "CLEAN.REQUIREFORCE"])
def test_the_setting_switched_off_for_a_call_is_refused(refused, name, value, tool):
    for flags in ("-d -x", "-dx", "-d -x .claude", "-dq"):
        assert refused(f"git -c {name}={value} clean {flags}", tool), flags


OFF = [
    "git config clean.requireForce false",
    "git config clean.requireForce 0",
    "git config clean.requireForce no",
    "git config clean.requireForce off",
    "git config clean.requireforce FALSE",
    "git config CLEAN.REQUIREFORCE false",
    "git config clean.requireForce 'false'",
    "git config --global clean.requireForce false",
    "git config --system clean.requireForce false",
    "git config --local clean.requireForce false",
    "git config --bool clean.requireForce false",
    "git config --add clean.requireForce false",
    "git config --replace-all clean.requireForce false",
    "git config set clean.requireForce false",
    "git config set --global clean.requireForce false",
    "git -C sub config clean.requireForce false",
]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line", OFF)
def test_the_setting_switched_off_for_good_is_refused(refused, line, tool):
    assert refused(line, tool)
    assert refused(line + " && git clean -d -x", tool)
    assert refused(line + "\ngit clean -d -x", tool)


GIVEN = "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=clean.requireForce GIT_CONFIG_VALUE_0=false"
SET = (
    "$env:GIT_CONFIG_COUNT='1'; $env:GIT_CONFIG_KEY_0='clean.requireForce'; "
    "$env:GIT_CONFIG_VALUE_0='false'"
)


@pytest.mark.parametrize(
    "line, tool",
    [
        (GIVEN + " git clean -d -x", BASH),
        (GIVEN + " git clean -d -x", MCP),
        ("export " + GIVEN, BASH),
        ("export " + GIVEN + "; git clean -d -x", BASH),
        ("export " + GIVEN + "; git clean -d -x", MCP),
        (SET, POWERSHELL),
        (SET + "; git clean -d -x", POWERSHELL),
        ("GIT_CONFIG_PARAMETERS=\"'clean.requireForce=false'\" git clean -d -x", BASH),
        ("OFF=false git --config-env=clean.requireForce=OFF clean -d -x", BASH),
        ("OFF=false git --config-env clean.requireForce=OFF clean -d -x", BASH),
        ("$env:OFF='false'; git --config-env=clean.requireForce=OFF clean -d -x", POWERSHELL),
    ],
)
def test_the_setting_switched_off_by_a_variable_is_refused(refused, line, tool):
    assert refused(line, tool)


# -- what passes today and goes on passing ----------------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "git clean -n",
        "git clean -nd",
        "git clean -ndx",
        "git clean -d -x -n",
        "git clean --dry-run",
        "git clean -d -x --dry-run",
        "git clean -d -e '*.log' -n",
        "git clean -n -d -- src",
        "git -C sub clean -nd",
        "git clean -n -i",
        "git clean -i -n",
        "git clean -ni",
        "git clean -d -x -i --dry-run",
        "git clean --interactive --dry-run",
        "git clean -i -h",
        "git clean -h -d -i",
        "echo 1 | git clean -n -i -d",
        "git clean -h",
        "git clean --help",
        "git help clean",
        "git config clean.requireForce",
        "git config --get clean.requireForce",
        "git config --global --get clean.requireForce",
        "git config get clean.requireForce",
        "git config clean.requireForce true",
        "git config --global clean.requireForce true",
        "git config --unset clean.requireForce",
        "git config --list | grep clean.requireForce",
        "git config clean.other false",
        "git -c color.ui=false status",
    ],
)
def test_a_dry_run_a_question_and_the_setting_read_pass(refused, line, tool):
    assert refused(line, tool) == {}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        # as four real lines have it: a pattern for a search
        'cd app && grep -n "stash\\|discard-changes\\|worktree remove\\|git clean\\|reset" notes.md | head -20',
        "cd app/src && grep -rn '\"error words \\|after git clean we' tests/*.py | head",
        'git log --oneline v1.2.0..main | grep -i -E "stash|git clean|reset" | head; git diff --stat',
        'git log --oneline v1.2.0..main | grep -i -E "stash|git clean|reset|tag|prune" | head',
        # and two: the word alone, in a message
        'git add src && git -c user.name="A B" -c user.email=a@example.com commit -q -m '
        '"docs: the second round came out of the review clean, one point was open" && make test',
        'git commit -m "fix: the tree is clean, the count is right"',
        'git commit -m "docs: what git clean does"',
        "echo git clean",
        "git clone https://example.com/clean.git",
        "git checkout -b clean",
        "git checkout clean",
        "git branch clean-up",
        "git add clean.py",
        "git diff --stat clean",
        "git log clean..main --oneline",
        "git status && make clean",
        "git pull; npm run clean",
        "git status\nmake clean",
        "git fetch | tee clean",
        "git clean-stale --list",
    ],
)
def test_the_words_where_nothing_is_cleaned_pass(refused, line, tool):
    assert refused(line, tool) == {}


@pytest.mark.parametrize(
    "line",
    ["git clean <# ; #> -fdx", "git clean -d <# x #>", "git clean -d < # x", "git clean >#x"],
)
def test_a_redirection_to_a_comment_runs_nothing_in_bash(refused, line):
    assert refused(line, BASH) == {}
    for tool in (POWERSHELL, MCP):
        assert CHECK in refused(line, tool), tool


@pytest.mark.parametrize(
    "line",
    [
        "git clean -d # <#",
        "git clean -d # < # x",
        "git clean -d # <",
        "git clean -d <'#x'",
        "git clean -d '<#'",
        "git clean -d < x#y",
        "git clean -d > log # x",
        "git clean -d\ncat <#x",
    ],
)
def test_a_redirection_with_its_file_or_in_a_comment_changes_nothing(refused, line):
    assert CHECK in refused(line, BASH)


@pytest.mark.parametrize("tool", TOOLS)
def test_a_heredoc_is_text_unless_a_shell_is_given_it(refused, tool):
    body = "<<'EOF'\nfirst\ngit clean -d\nEOF\n"
    assert refused("cat > notes.md " + body, tool) == {}
    assert CHECK in refused("bash " + body, tool)
    assert CHECK in refused("cat > notes.md " + body + "git clean -d", tool)
    assert CHECK in refused("cat <<< x\ngit clean -d\nx", tool)  # a here-string has no body


@pytest.mark.parametrize(
    "line",
    [
        "git clean -n " + "x" * 1900 + "<<a" + "\n" * 1900,
        "git clean -n " + "<<a " * 1000,
        "git clean -n\n" + "<<a\n" * 1000,
        "git clean -n <<" + "a" * 2000 + "\n" * 2000,
        "git clean -n " + "GIT_CONFIG_KEY_1=clean.requireForce " * 110,
        "git clean -n " + "git_config_parameters= " * 170,
        "git clean " * 400 + "-n",
        "git clean -n " + "'a b' " * 650,
    ],
)
def test_a_long_line_is_judged_in_time(refused, line):
    assert len(line) <= 4096
    began = time.perf_counter()
    refused(line)
    assert time.perf_counter() - began < 10


GRANT = {"version": 1, "allow": [{"rule": CHECK, "git": ["clean -fdx"]}]}


@pytest.mark.parametrize("line", ["git clean -f", "git clean -fd", "git clean -xdf"])
def test_what_a_settings_file_grants_keeps_its_answer(home, line):
    judge = settings_policy(str(home / "proj"), home=str(home))
    assert CHECK in {f.check for f in judge(BASH, {"command": line})}
    (home / SETTINGS_NAME).write_text(json.dumps(GRANT), encoding="utf-8")
    judge = settings_policy(str(home / "proj"), home=str(home))
    assert judge(BASH, {"command": line}) == []


@pytest.mark.parametrize("line", ["git clean -d", "git clean -dx", "git clean -d -x"])
def test_less_than_is_granted_passes_with_the_grant(home, line):
    (home / SETTINGS_NAME).write_text(json.dumps(GRANT), encoding="utf-8")
    judge = settings_policy(str(home / "proj"), home=str(home))
    assert judge(BASH, {"command": line}) == []


def test_the_grant_does_not_switch_the_setting_off(home):
    (home / SETTINGS_NAME).write_text(json.dumps(GRANT), encoding="utf-8")
    judge = settings_policy(str(home / "proj"), home=str(home))
    for line in ("git config clean.requireForce false", "git -c clean.requireForce=0 clean -d"):
        assert judge(BASH, {"command": line}), line
