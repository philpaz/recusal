"""PowerShell reads a curly quote as a quote, a long dash as a dash and every special blank as a
blank. A line that may be PowerShell's is judged as written and, where nothing refuses it, once
more with those letters turned (:data:`recusal.deny_list._POWERSHELL_LETTERS`), a dash only
where PowerShell reads one (:data:`recusal.deny_list._POWERSHELL_TURNED`). Every letter here is
written as an escape."""

import io
import json
import os
import time

import pytest

from recusal import _credentials, _credentials_0230, codex, deny_list
from recusal.deny_list import deny_list_policy

SINGLE = "\u2018\u2019\u201a\u201b"
DOUBLE = "\u201c\u201d\u201e"
DASHES = "\u2013\u2014\u2015"
BLANKS = "\x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B)))
#: what looks like one and is read as itself: 5.1's parser, asked of every character
LOOKALIKES = "\xad\u180e\u200b\u2010\u2011\u2012\u201f\u2032\u2060\u2212\ufeff\uff02\uff07\uff0d"
#: how the lines below are written: the letter each mark stands for
MARKS = {
    "<<": "\u201c",
    ">>": "\u201d",
    "{{": "\u2018",
    "}}": "\u2019",
    "~n": "\u2013",
    "~m": "\u2014",
    "~b": "\xa0",
    "~e": "\x85",
}
PLAIN = {"<<": '"', ">>": '"', "{{": "'", "}}": "'", "~n": "-", "~m": "-", "~b": " ", "~e": " "}
TURNING = ["PowerShell", "mcp__shell__run"]  # a tool whose line may be PowerShell's
READERS = {
    "as shipped": deny_list._STORE_READERS,
    "the gate's own alone": (_credentials,),
    "the kept one alone": (_credentials_0230,),
}


def _written(line, marks=MARKS):
    for mark, letter in marks.items():
        line = line.replace(mark, letter)
    return line


def _in_letters(value):
    if isinstance(value, dict):
        return {k: _in_letters(v) for k, v in value.items()}
    return [_written(v) for v in value] if isinstance(value, list) else _written(value)


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    folder = tmp_path / "me" / "work" / "proj"
    (tmp_path / "me" / ".codex").mkdir(parents=True)
    folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "me"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "me" / "AppData" / "Roaming"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "me" / ".codex"))
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def judged(monkeypatch):
    """The lines :func:`analyze_command` is asked of, in order: each reading begins there."""
    asked, analyze = [], deny_list.analyze_command

    def seen(command, *rest):
        asked.append(command)
        return analyze(command, *rest)

    monkeypatch.setattr(deny_list, "analyze_command", seen)
    return asked


def _named(findings):
    return sorted({f.context.get("store") or f.check for f in findings if not f.passed})


def _found(line, tool="PowerShell"):
    return _named(deny_list_policy()(tool, {"command": line}))


# --- the letters ---------------------------------------------------------------------------------


def test_the_letters_are_the_ones_powershell_reads_so():
    turned = {chr(k): chr(v) for k, v in deny_list._POWERSHELL_LETTERS.items()}
    want = {**dict.fromkeys(SINGLE, "'"), **dict.fromkeys(DOUBLE, '"')}
    want.update({**dict.fromkeys(DASHES, "-"), **dict.fromkeys(BLANKS, " ")})
    assert turned == want
    assert len(turned) == 29
    assert not any(ch in turned for ch in LOOKALIKES)


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    "line",
    [f"Get-Content {q}~/.npmrc{q}" for q in SINGLE + DOUBLE]
    + [f"Get-Content {q}~/.npmrc'" for q in SINGLE]
    + [f'Get-Content "~/.npmrc{q}' for q in DOUBLE]
    + [f"Remove-Item '/x y' {d}Recurse {d}Force" for d in DASHES]
    + [f"Get-Content{b}~/.npmrc" for b in BLANKS],
    ids=ascii,
)
def test_each_letter_is_read_as_powershell_reads_it(tool, line):
    found = _found(line, tool)
    assert found != []
    assert found == _found(line.translate(deny_list._POWERSHELL_LETTERS), tool)


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("letter", LOOKALIKES, ids=ascii)
def test_a_letter_that_only_looks_like_one_is_not_turned(tool, letter):
    for line in (
        f"Get-Content {letter}~/.npmrc{letter}",
        f"Get-Content{letter}~/.npmrc",
    ):
        assert _found(line, tool) == [], ascii(line)
    for form in ("git branch {}D x", "git push {}-force"):
        assert _found(form.format("-"), tool) == ["destructive_command"], form
        assert _found(form.format(letter), tool) == [], form


# --- the lines ------------------------------------------------------------------------------------

#: each passed, both readers and every tool, while its plain twin was refused
PASSED = [
    "Get-Content <<~/.npmrc>>",
    r"Get-Content ~nLiteralPath <<$HOME\.aws\credentials>>",
    r"Copy-Item ~nPath <<$HOME>> ~nDestination D:\o ~nRecurse",
    r"Copy-Item <<$HOME\.ss>>h D:\o ~nRecurse",
    r"Get-Content <<$HOME\.s>><<sh\id_rsa>>",
    r"Remove-Item <<~\.ssh>> ~nRecurse",
    r"Remove-Item <<.cla>><<ude\settings.json>>",
    "cat <<../../.npmrc>>",
    "Get-Content~b~/.npmrc",
    "Get-Content~e~/.npmrc",
]
#: refused before too
REFUSED = [
    r"Get-Content <<$HOME\.ssh\id_rsa>>",
    r"Get-Content {{~\.ssh\id_rsa}}",
    r"gc ~\.ssh\id_rsa ~nRaw",
    r"Get-Content ~nPath ~\.ssh\id_rsa",
    r"Get-Content ~nPath:~\.ssh\id_rsa",
    r"Copy-Item ~nPath ~\.ssh ~nDestination D:\o ~nRecurse",
    r"Get-Content <<$(<<$HOME>>)\.ssh\id_rsa>>",
    "Remove-Item .claude ~nRecurse ~nForce",
    "Remove-Item <<.claude>> ~nRecurse",
    r"Set-Content ~nPath .claude\settings.json ~nValue <<{}>>",
    r"Set-Content <<.claude\settings.json>> <<{}>>",
    "Move-Item <<.claude>> <<x>>",
    "cp <<$HOME/.ssh/id_rsa>> /o",
]
#: a line of bash's that runs PowerShell
RUN_FROM_BASH = [
    ('pwsh -Command "Get-Content {{~/.npmrc}}"', "npm"),
    ("powershell -c 'gc <<$HOME/.aws/credentials>>'", "aws"),
    ("pwsh -Command Get-Content~b~/.npmrc", "npm"),
    ('powershell.exe -NoProfile -Command "Copy-Item {{$HOME/.npmrc}} D:/o"', "npm"),
    ("bash -c \"pwsh -c 'gc <<~/.npmrc>>'\"", "npm"),
]


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("line", PASSED + REFUSED)
def test_a_line_in_those_letters_is_refused(tool, line):
    assert _found(_written(line), tool) != []


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("line", PASSED)
def test_it_is_refused_for_what_its_plain_twin_is(tool, line):
    assert _found(_written(line), tool) == _found(_written(line, PLAIN), tool)


@pytest.mark.parametrize("line", PASSED)
def test_bash_reads_none_of_them(line):
    assert _found(_written(line), "Bash") == []


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize(("line", "store"), RUN_FROM_BASH)
def test_a_line_that_runs_powershell_is_read_so(tool, line, store):
    assert _found(_written(line), tool) == [store]


@pytest.mark.parametrize(
    "given",
    [
        {"command": ["Get-Content", "<<~/.npmrc>>"]},
        {"command": "pwsh", "args": ["-Command", "Get-Content {{~/.npmrc}}"]},
        {"script": "Get-Content {{~/.npmrc}}"},
        {"input": {"cmd": "Get-Content {{~/.npmrc}}"}},
    ],
)
def test_it_is_so_wherever_a_tool_carries_the_line(given):
    given = {k: _in_letters(v) for k, v in given.items()}
    assert _named(deny_list_policy()("mcp__shell__run", given)) == ["npm"]


# --- every store, by its own name -------------------------------------------------------------------


def _paths(store):
    base = {_credentials.HOME: "~/", _credentials.APPDATA: "$env:APPDATA/"}.get(store.base, "~/")
    below = "/a.json" if store.deep else ""
    return [
        base + "/".join([*(part.names[0] for part in store.parts[:-1]), last]) + below
        for last in store.parts[-1].names
    ]


STORES = [(path, store.key) for store in _credentials.STORES for path in _paths(store)]


def test_every_store_of_the_table_is_asked():
    assert {key for _, key in STORES} == set(_credentials.KEYS)
    assert len(STORES) >= len(_credentials.STORES)


@pytest.mark.parametrize("readers", READERS)
@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(("path", "key"), STORES)
def test_a_store_is_named_in_those_letters_as_in_plain_ones(monkeypatch, tool, readers, path, key):
    monkeypatch.setattr(deny_list, "_STORE_READERS", READERS[readers])
    shapes = ["Get-Content <<{}>>", "gc {{{{{}}}}} ~nRaw"]
    for shape in shapes + ["Get-Content~b{}"] * (" " not in path):
        line = shape.format(path)
        plain = _found(_written(line, PLAIN), tool)
        assert _found(_written(line), tool) == plain, line
        assert plain == [key] or readers == "the kept one alone", line


# --- Codex --------------------------------------------------------------------------------------------


def _hook(folder, line, tool, readers, monkeypatch):
    monkeypatch.setattr(deny_list, "_STORE_READERS", READERS[readers])
    named, judge = [], deny_list_policy(patch_tool=True)

    def kept(name, tool_input):
        findings = judge(name, tool_input)
        named.extend(_named(findings))
        return findings

    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(folder),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool,
        "tool_input": {"command": line},
        "tool_use_id": "u",
    }
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(kept, stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err)
    return code, named


@pytest.mark.parametrize("readers", READERS)
@pytest.mark.parametrize(
    ("windows", "tool", "refused"),
    [
        (True, "Bash", True),  # Codex runs PowerShell there, and does not say so
        (False, "Bash", False),
        (True, "mcp__shell__run", True),
        (False, "mcp__shell__run", True),
    ],
)
def test_the_codex_hook(project, monkeypatch, windows, tool, refused, readers):
    monkeypatch.setattr(codex, "_WINDOWS", windows)
    line = _written("Get-Content {{~/.npmrc}} ~nRaw")
    answer = (2, ["npm"]) if refused else (0, [])
    assert _hook(project, line, tool, readers, monkeypatch) == answer
    prose = _written("git commit -m 'it is done ~n all of <<it>>'")
    assert _hook(project, prose, tool, readers, monkeypatch) == (0, [])


# --- what still passes ----------------------------------------------------------------------------------

PROSE = [
    "git commit -m <<it}}s done>>",
    'git commit -m "it}}s done ~n all of it"',
    "git commit -m 'don}}t stop ~m go on'",
    'git commit -m "don}}t read ~/.npmrc"',
    "Write-Host <<hello, it}}s me>>",
    "Write-Host {{hello ~n you}}",
    'Write-Host "a ~m b, <<c>>"',
    "Write-Host <<~/.npmrc>>",
    "@'\nit}}s <<quoted>> ~n here ~m there\n'@ | Set-Content notes.md",
    '@"\nit}}s <<quoted>> ~n here ~m there\n"@ | Set-Content notes.md',
    "$t = @'\ndon}}t `run` this ~n no\n'@\nWrite-Host $t",
    "git commit -m @'\nwe}}ve <<fixed>> it ~n at last\n\nSecond line, it}}s fine.\n'@",
    'gh pr create --title "a ~n b" --body "it}}s a <<test>> ~m really"',
    "echo it}}s",
    "echo 'x' # it}}s a note ~n fine",
    "# it}}s a note\nGet-ChildItem",
    "Get-ChildItem ~nRecurse ~nFilter <<*.py>>",
    "Select-String {{a|b}} notes.md",
    "python -c \"print('it}}s')\"",
    "Set-Content notes.md '10~b000'",
]


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize("line", PROSE)
def test_prose_in_those_letters_passes(tool, line):
    assert _found(_written(line), tool) == []


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("dash", DASHES, ids=ascii)
@pytest.mark.parametrize("line", ["git push {}n", "git branch {}d x"])
def test_an_option_that_does_no_harm_is_turned_and_passes(judged, tool, dash, line):
    """A dry run, and a removal that git itself refuses for a branch not merged."""
    assert _found(line.format(dash), tool) == []
    assert line.format("-") in judged
    judged.clear()
    assert _found(line.format(dash), "Bash") == []
    assert line.format("-") not in judged


def test_a_dash_no_shell_turns_for_a_copy_passes():
    """``cp -rt D:/o ~`` with a long dash, where the tool may run either shell: bash's own `-rt`
    names where things go, so the home folder would be what is copied. No shell reads it so:
    PowerShell 5.1 refuses the parameter, a program it starts is given the dash as it is, and
    bash never turns one. PowerShell 7 off Windows, where `cp` is the program, was not run."""
    line = "cp {}rt D:/o ~"
    assert _found(line.format("-"), "mcp__shell__run") == ["home"]
    for tool in ("Bash", *TURNING):
        assert _found(line.format("\u2013"), tool) == [], tool


# --- stated costs, and a name that may be missing ---------------------------------------------------------


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    "line",
    [
        "git branch ~nD x",  # PowerShell gives a program the dash as it is: git reads a name
        "git push ~n~nforce",
        "Write-Host 'never run git clean ~nfdx here'",
        'git commit -m "say why git clean ~nfdx is refused"',
        "@'\nnever run git clean ~nfdx\n'@ | Set-Content notes.md",
        "# never git reset ~m~mhard\nls",
    ],
)
def test_a_dangerous_option_told_of_with_a_long_dash_is_refused_a_stated_cost(tool, line):
    assert _found(_written(line), tool) == _found(_written(line, PLAIN), tool)
    assert _found(_written(line), tool) == ["destructive_command"]
    assert _found(_written(line), "Bash") == []


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    ("line", "named", "plain"),
    [
        (
            "Remove-Item .claude ~nRecurse; Get-Content <<~/.npmrc>>",
            ["destructive_command"],
            ["destructive_command", "npm"],
        ),
        (
            "git reset --hard; gc <<~/.npmrc>>",
            ["destructive_command"],
            ["destructive_command", "npm"],
        ),
        (
            r"Get-Content ~/.ssh/id_rsa; Remove-Item <<.cla>><<ude\settings.json>>",
            ["ssh"],
            ["destructive_command", "self_protection", "ssh"],
        ),
    ],
)
def test_a_line_refused_as_written_is_not_read_again_so_a_reason_may_be_missing(
    tool, line, named, plain
):
    assert _found(_written(line), tool) == named
    assert _found(_written(line, PLAIN), tool) == plain


# --- a clean whose option is none -------------------------------------------------------------------------

#: 5.1, run: it gives a program each of these signs as it is. git reads a path in the word, so the
#: clean is no dry run, and it removes that path where no `-f` is asked for
CLEANS_OF_A_PATH = [f"git clean {letter}fdx" for letter in LOOKALIKES] + [
    "git clean \u2013n",
    "git clean \u2013nn",
    "git clean \u2010n",
    "git clean \u2013fdx",
    'git clean \u2013"fdx"',
]


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize("line", CLEANS_OF_A_PATH, ids=ascii)
def test_a_clean_whose_option_is_only_a_path_is_refused_as_written(judged, tool, line):
    assert _found(line, tool) == ["destructive_command"]
    assert judged.count(line) == 1
    assert not any("git clean -" in text for text in judged)  # not for its letters turned


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
def test_the_same_clean_with_a_true_dash_is_judged_by_its_option(tool):
    assert _found("git clean -fdx", tool) == ["destructive_command"]
    for dry in ("git clean -n", "git clean -nn"):
        assert _found(dry, tool) == [], dry


# --- which dash is turned ---------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("dash", DASHES, ids=ascii)
@pytest.mark.parametrize(
    "after", ["F", "f", "_", "?", "\u00e9", "\u00df", "\u0436", "\u4e2d"], ids=ascii
)
def test_a_long_dash_is_turned_before_a_letter_an_underscore_and_a_question_mark(
    judged, tool, dash, after
):
    """A letter as PowerShell's parser takes one: of any script, not a to z alone."""
    assert _found(f"Write-Host x {dash}{after}a", tool) == []
    assert f"Write-Host x -{after}a" in judged


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("dash", DASHES, ids=ascii)
@pytest.mark.parametrize(
    "rest",
    ["", " y", "\xa0y", '"y"', "'y'", "`y", "$y", "($y)", "{y}", "@y", "0", ".5", "=y", "/y"],
)
def test_a_long_dash_before_anything_else_is_not_turned(judged, tool, dash, rest):
    """PowerShell reads no parameter there, so the line is not read again for it."""
    line = f"Write-Host x {dash}{rest}"
    assert _found(line, tool) == []
    assert not any(text.startswith("Write-Host x -") for text in judged)
    assert "\xa0" in rest or judged.count(line) == 1


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("dash", DASHES, ids=ascii)
def test_a_search_for_a_long_dash_is_read_once(judged, tool, dash):
    line = f'for f in a b c; do grep -c "{dash}" $f.md; done; echo "a {dash} b"'
    assert _found(line, tool) == []
    count = len(judged)
    judged.clear()
    assert _found(line, "Bash") == []
    assert len(judged) == count


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize(
    "line",
    [
        "git commit -m 'fast~nbut right'",
        'git commit -m "one word~manother, and ~nthis"',
        "Write-Host <<a well~nknown word>>",
    ],
)
def test_a_word_joined_by_a_long_dash_passes_in_prose(tool, line):
    assert _found(_written(line), tool) == []


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize("dashes", ["~n~n", "~m~n", "-~n", "~n-"])
def test_dashes_in_a_row_before_a_name_are_refused_a_stated_cost(tool, dashes):
    """No PowerShell command takes them as a parameter, and a program is given them as they
    are: 5.1, run. They are how `--force` comes out of an editor, so they stay refused."""
    line = _written(f"git push {dashes}force")
    assert _found(line, tool) == ["destructive_command"]


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    "line",
    [
        'Remove-Item x ~n"Recurse"',
        "Remove-Item x ~n'Recurse'",
        "Remove-Item x ~n`Recurse",
        'git branch ~n"D" x',
        'git push ~n~n"force"',
    ],
)
def test_a_long_dash_before_a_quote_or_a_backtick_passes_as_no_parameter(tool, line):
    """5.1, run: `Remove-Item` refuses the word and keeps the folder, and a program is given
    the long dash."""
    assert _found(_written(line), tool) == []


@pytest.mark.parametrize("tool", TURNING)
def test_a_program_given_a_long_dash_from_a_variable_passes(tool):
    line = '$d="{0}"; git push "$d${{d}}force"'
    assert _found(line.format("\u2013"), tool) == []  # 5.1, run: it is given the long dashes
    assert _found(line.format("-"), tool) == ["destructive_command"]


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    "line",
    ['iex ("Remove-Item x {}" + "Recurse")', 'iex ("rm x {}" + "Recurse")'],
)
def test_a_parameter_joined_to_its_long_dash_and_run_later_passes_a_stated_limit(tool, line):
    """The dash and the name are parted on the line, and PowerShell joins and runs them: 5.1
    does remove the folder. The same line with a plain dash is refused."""
    assert _found(line.format("\u2013"), tool) == []
    assert _found(line.format("-"), tool) == ["destructive_command"]


#: what a long line can be made of, for the pattern that finds the signs to turn
LONG_RUNS = {
    "plain dashes": "-",
    "long dashes": "\u2013",
    "every dash": "-\u2013\u2014\u2015",
    "a dash and a long dash in turn": "-\u2013",
    "dashes with a digit": "\u20131",
    "dashes with a question mark": "\u2013?",
    "dashes with a letter": "\u2013a",
    "dashes with a blank": "\u2013 ",
    "letters past ASCII": "\u00e9",
    "curly quotes": "\u201c",
    "special blanks": "\xa0",
}


@pytest.mark.parametrize(
    "end", ["", "a", "?"], ids=["as it is", "a letter after it", "a question mark after it"]
)
@pytest.mark.parametrize("run", LONG_RUNS)
def test_the_signs_to_turn_are_found_in_one_pass_of_a_long_line(run, end):
    """The work grows with the line, not with the square of a run in it: the letters are turned
    before anything asks how long the line is. By the square, 100,000 dashes take a minute."""
    piece = LONG_RUNS[run]
    line = piece * (100_000 // len(piece)) + end
    began = time.perf_counter()
    deny_list._POWERSHELL_TURNED.sub("x", line)
    assert time.perf_counter() - began < 5  # a hundredth of a second: room for a busy machine


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize("run", LONG_RUNS)
def test_a_line_too_long_to_judge_is_refused_at_once_whatever_it_is_made_of(tool, run):
    piece = LONG_RUNS[run]
    line = "rm " + piece * (50_000 // len(piece))
    began = time.perf_counter()
    assert "command_too_long" in _found(line, tool)
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize("tool", TURNING)
def test_a_curly_apostrophe_ends_a_single_quoted_message_a_stated_cost(tool):
    """As it does for PowerShell: what follows it is no text any more."""
    line = _written("git commit -m 'don}}t read ~/.npmrc'")
    assert _found(line, tool) == _found("git commit -m 'don't read ~/.npmrc'", tool) == ["npm"]
    assert _found(line, "Bash") == []


# --- what a finding shows -----------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", TURNING)
def test_a_finding_shows_the_line_as_it_was_given(tool):
    line = _written("Remove-Item <<~/.ssh>> ~nRecurse # ") + "\u2019x" * 200
    findings = [f for f in deny_list_policy()(tool, {"command": line}) if not f.passed]
    assert _named(findings) == ["destructive_command", "ssh"]
    shown = [f.context["command"] for f in findings if "command" in f.context]
    assert shown and all(line.startswith(text) for text in shown)
    assert len(findings) == len({f.check for f in findings})  # each said once


@pytest.mark.parametrize("tool", TURNING)
@pytest.mark.parametrize(
    "line",
    [
        pytest.param(  # what the folder holds
            "Get-ChildItem <<$HOME>> | Copy-Item ~nDestination D:/o",
            marks=pytest.mark.skipif(
                os.name != "nt", reason="PowerShell lists no dot name here without -Force"
            ),
        ),
        "Get-ChildItem <<$HOME>> -Force | Copy-Item ~nDestination D:/o",  # and on every system
        "Set-Content (<<.cla{0}/settings.json>> ~nf <<ude>>) x",  # what the format makes
    ],
)
def test_a_finding_of_a_text_worked_out_shows_the_line_as_it_was_given(tool, line):
    line = _written(line)
    findings = [f for f in deny_list_policy()(tool, {"command": line}) if not f.passed]
    shown = [f.context["command"] for f in findings if "command" in f.context]
    assert shown and all(
        line.startswith(text) and len(text) >= min(len(line), 120) for text in shown
    )


# --- the work ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", ["Bash", *TURNING])
@pytest.mark.parametrize(
    "line",
    [
        "Get-Content notes.txt",
        "Get-Content 'caf\u00e9.txt'",
        "git branch \u2010D x",
        "Write-Host 'ok'",
    ],
    ids=ascii,
)
def test_a_line_without_such_a_letter_is_read_once(judged, tool, line):
    assert _found(line, tool) == []
    assert judged.count(line) == 1
    count = len(judged)
    judged.clear()
    with pytest.MonkeyPatch.context() as none:
        none.setattr(deny_list, "_POWERSHELL_LETTERS", {}, raising=False)
        assert _found(line, tool) == []
    assert len(judged) == count


def test_a_line_with_one_is_read_twice_and_only_where_it_may_be_powershells(judged):
    line, turned = "Get-Content \u201cnotes.txt\u201d", 'Get-Content "notes.txt"'
    for tool in TURNING:
        judged.clear()
        assert _found(line, tool) == []
        assert (judged.count(line), judged.count(turned)) == (1, 1)
    judged.clear()
    assert _found(line, "Bash") == []
    assert (judged.count(line), judged.count(turned)) == (1, 0)


def test_a_line_refused_as_written_is_read_once(judged):
    line = "git reset --hard; gc \u201cnotes.txt\u201d"
    assert _found(line) == ["destructive_command"]
    assert 'git reset --hard; gc "notes.txt"' not in judged


def test_the_length_a_line_may_have_is_the_same(judged):
    most = deny_list._MAX_CMD_LEN
    line = "Write-Host \u201c" + "x" * (most - 13) + "\u201d"
    assert len(line) == most
    assert _found(line) == []
    judged.clear()
    assert _found(line + " ") == ["command_too_long"]
    assert not any('"' in text for text in judged)


def test_both_readings_are_in_the_calls_one_time(monkeypatch):
    now, analyze = [1000.0], deny_list.analyze_command

    def slow(command, *rest):
        now[0] += 16.0 * (command[-1] in '"\u201d')  # each of the two takes this long
        return analyze(command, *rest)

    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list, "analyze_command", slow)
    assert _found("Write-Host \u201cok\u201d", "Bash") == []
    now[0] = 1000.0
    assert "too_slow_to_judge" in _found("Write-Host \u201cok\u201d")
