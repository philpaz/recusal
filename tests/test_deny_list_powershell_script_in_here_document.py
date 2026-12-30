"""A script that a here-document of bash hands to PowerShell is read as PowerShell reads it.

`powershell -Command - <<'E'` runs the lines up to `E` in PowerShell. A command there is refused as
it is on a line of its own, though a quote or a number sign before it is easily misread, and though
the line around it is one that a POSIX shell runs. The same forms with an ordinary script pass.

Each line is asked for four callers of the tool `Bash`: a bare call of the policy, where nobody
has said which shell it is, the hook of Claude Code, and the hook of Codex on Windows and off it.

In the forms below `~B~` stands for the script. No line is run: each is text the gate is asked
about, from a made-up home folder.
"""

import io
import json

import pytest
import test_deny_list_powershell_comment_quoting as quoting
import test_deny_list_powershell_quote_reading as quotes

from recusal import _credentials, claude_code, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

folders = quoting.folders
WRITTEN = quoting.WRITTEN
WRITE = "Set-Content ('.cla' + 'ude/settings.json') x"
DOUBLE = quotes.DOUBLE

#: who asks about a line of a tool named `Bash`: a caller the gate knows nothing about, and hosts
UNKNOWN, CLAUDE = "an unknown caller", "Claude Code"
CODEX_ON_WINDOWS, CODEX_ELSEWHERE = "Codex on Windows", "Codex off Windows"
CALLERS = (UNKNOWN, CLAUDE, CODEX_ON_WINDOWS, CODEX_ELSEWHERE)

HANDED = [
    "powershell -Command - <<'E'\n~B~\nE",
    'powershell -Command - <<"E"\n~B~\nE',
    "powershell -Command - <<E\n~B~\nE",
    "powershell -Command - <<-'E'\n\t~B~\n\tE",
    "powershell -Command - <<-E\n~B~\nE",
    "pwsh -Command - <<'E'\n~B~\nE",
    "pwsh -Command - <<E\n~B~\nE",
    "pwsh -Command - <<-'E'\n~B~\nE",
    "powershell -NoProfile -File - <<'E'\n~B~\nE",
    "<<'E' powershell -Command -\n~B~\nE",
    "powershell <<'E'\n~B~\nE",
    "powershell <<E\n~B~\nE",
    "pwsh <<'E'\n~B~\nE",
    "pwsh <<-E\n~B~\nE",
]
#: a pipe into a shell is refused for itself, and the script in it for its own check too
PIPED = [
    "cat <<'E' | powershell -Command -\n~B~\nE",
    "cat <<E | powershell -Command -\n~B~\nE",
    "cat <<-'E' | powershell -Command -\n~B~\nE",
    "cat <<'E' | pwsh -Command -\n~B~\nE",
    "cat <<E | pwsh\n~B~\nE",
]
SCRIPTS = {
    "a comment with an inch mark": 'echo "a"# 5" wide\n' + WRITE,
    "a comment with an apostrophe": "echo 'a'# it's\n" + DOUBLE,
    "an apostrophe in a name": "$q = ${a'b}; " + WRITE,
    "a quote in a name": '$q = ${a"b}; ' + WRITE,
    "a number sign in a name": "$q = ${#}; " + WRITE,
    "a blank in a here-string's first line": '$q = @" \nsay "a\n"@; ' + WRITE,
}
#: every text, name and comment that is easily misread, with the write after it that it may hide
EVERY = {
    **{text: f"$q = {text}; {WRITE}" for text in quotes.IN_A_NAME + quotes.IN_ONE_TEXT},
    **{said: f"{said}\n{DOUBLE if chr(39) in said else WRITE}" for said in quotes.IN_A_COMMENT},
}
HARMLESS = [
    "Get-ChildItem src | Select-Object -First 5",
    "$r = Get-Date -Format 'yyyy'\nWrite-Host \"It's $r\" # don't stop",
    "Write-Host \"a\"# 5\" wide\nSet-Content ('no' + 'tes.txt') x",
    "$q = ${#}; Set-Content ('no' + 'tes.txt') x",
    '$q = @" \nsay "a\n"@; Set-Content notes.txt $q',
]


#: commands that need no quote to be read, and what each is refused for
ACTS = {
    "Remove-Item -Recurse -Force C:/": "destructive_command",
    "Set-Content .claude/settings.json x": WRITTEN,
    "Get-Content ~/.npmrc": quoting.READ,
}
#: what may stand before them: nothing, or a sign that is easily misread
BEFORE = [
    "",
    "echo (1)# it's\n",
    'echo "a"# 5" wide\n',
    "$q = ${a'b}\n",
    '$q = @" \nsay "a\n"@\n',
]
#: more ways to name PowerShell
NAMED = [
    "powershell -Command - <<'E'",
    "powershell.exe -NoProfile -Command - <<'E'",
    "pwsh -Command - <<'E'",
    'pwsh -c - <<"E"',
    "powershell <<E",
    "powershell <<-E",
    "<<E powershell",
    "cat <<E | powershell -Command -",
    "cat <<'E' | pwsh",
    "POWERSHELL.EXE <<E",
    "/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe <<'E'",
    "P=pwsh; $P -Command - <<'E'",
]
#: and to run it by a name that a reader does not see is its own
HIDDEN = [
    "power''shell -Command - <<'E'",
    "pow\\ershell -Command - <<'E'",
    "P=power; ${P}shell -Command - <<'E'",
    "/c/*/powershel?.exe -Command - <<'E'",
    "$1 -Command - <<'E'",
    "powershell_ise <<'E'",
    "pwsh7 -Command - <<'E'",
]


@pytest.fixture
def asked_by(folders, monkeypatch):
    """The checks a line of the tool `Bash` is refused for, by who asks."""
    home, work = folders
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(work)
    policy = deny_list_policy()
    codex_policy = deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS)

    def by_a_hook(line, caller):
        found = []

        def judge(tool, tool_input):
            findings = (policy if caller == CLAUDE else codex_policy)(tool, tool_input)
            found.extend(f.check for f in findings if not f.passed)
            return findings

        event = {
            "session_id": "s",
            "turn_id": "t",
            "transcript_path": None,
            "cwd": str(work),
            "hook_event_name": "PreToolUse",
            "model": "m",
            "permission_mode": "default",
            "tool_name": "Bash",
            "tool_input": {"command": line},
            "tool_use_id": "u",
        }
        given, out = io.StringIO(json.dumps(event)), io.StringIO()
        if caller == CLAUDE:
            refused = claude_code.run_pretooluse_hook(judge, stdin=given, stdout=out) is not None
        else:
            monkeypatch.setattr(codex, "_WINDOWS", caller == CODEX_ON_WINDOWS)
            code = codex.run_codex_hook(judge, stdin=given, stdout=out, stderr=io.StringIO())
            refused = code == 2
        assert refused == bool(found), line
        return set(found)

    def checks(line, caller):
        if caller == UNKNOWN:
            return {f.check for f in policy("Bash", {"command": line}) if not f.passed}
        return by_a_hook(line, caller)

    return checks


def _is_refused(asked_by, line):
    missed = [caller for caller in CALLERS if WRITTEN not in asked_by(line, caller)]
    assert not missed, f"passes for {missed}: {line!r}"


@pytest.mark.parametrize("write", [WRITE, DOUBLE])
@pytest.mark.parametrize("form", ["~B~", *HANDED, *PIPED])
def test_a_write_with_nothing_before_it_is_refused(asked_by, form, write):
    _is_refused(asked_by, form.replace("~B~", write))


@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("form", HANDED + PIPED)
def test_a_script_handed_to_powershell_hides_no_write(asked_by, form, script):
    _is_refused(asked_by, form.replace("~B~", SCRIPTS[script]))


@pytest.mark.parametrize("text", EVERY)
def test_no_text_in_a_script_handed_to_powershell_hides_a_write(asked_by, text):
    _is_refused(asked_by, HANDED[0].replace("~B~", EVERY[text]))


@pytest.mark.parametrize("before", BEFORE)
@pytest.mark.parametrize("name", NAMED)
def test_a_plain_command_handed_to_powershell_is_refused(asked_by, name, before):
    for act, check in ACTS.items():
        line = f"{name}\n{before}{act}\nE"
        missed = [caller for caller in CALLERS if check not in asked_by(line, caller)]
        assert not missed, f"passes for {missed}: {line!r}"


@pytest.mark.parametrize("before", BEFORE)
@pytest.mark.parametrize("name", HIDDEN)
def test_a_plain_command_handed_to_a_hidden_name_is_refused(asked_by, name, before):
    """For what does not matter: that it is refused does."""
    for act in ACTS:
        line = f"{name}\n{before}{act}\nE"
        passed = [caller for caller in CALLERS if not asked_by(line, caller)]
        assert not passed, f"passes for {passed}: {line!r}"


@pytest.mark.parametrize("script", HARMLESS)
@pytest.mark.parametrize("form", HANDED + PIPED)
def test_an_ordinary_script_adds_nothing(asked_by, form, script):
    line = form.replace("~B~", script)
    kept = {"pipe_to_shell"} if form in PIPED else set()
    assert {c: asked_by(line, c) for c in CALLERS} == {c: kept for c in CALLERS}
