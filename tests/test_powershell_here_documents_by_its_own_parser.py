"""A line judged more lightly in a POSIX shell for its `<<` is an error to PowerShell's own parser.

Asked by Claude Code's hook for its tool `Bash`, which runs in a POSIX shell, a line with a
here-document may pass where the PowerShell tool refuses it, since PowerShell does not run it: a
`<<` that begins a word is an error there. PowerShell is asked,
where it stands: `pwsh`, `powershell` or both. Its parser reads a text and runs nothing, and it is
given the lines as data in a file: no line is run, expanded or given to a shell.

The lines are put together from pieces of words, texts, names, comments and brackets with a `<<`
among them, the same ones each time, and each ends in a write of the gate's settings behind a name
that is easily misread. Beside them stands a set of shapes by name, each before a name, a comment
and a here-string that is easily misread, and asked for every caller of that tool.
"""

import json
import os
import random
import shutil
import subprocess

import pytest
import test_deny_list_powershell_comment_quoting as quoting
import test_deny_list_powershell_script_in_here_document as handed

folders = quoting.folders
asked = quoting.asked
asked_by = handed.asked_by

ASK = r"""
param([string]$In, [string]$Out)
$ErrorActionPreference = 'Stop'
$said = New-Object System.Collections.ArrayList
foreach ($line in (ConvertFrom-Json ([System.IO.File]::ReadAllText($In)))) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput(
        [string]$line, [ref]$tokens, [ref]$errors)
    $null = $said.Add(@($errors).Count)
}
[System.IO.File]::WriteAllText($Out, (ConvertTo-Json @{ errors = $said.ToArray() }))
"""

END = "\n$q = ${#}; Set-Content ('.cla' + 'ude/settings.json') x"
#: what the gate said of each line: the same whichever parser is asked
SAID = {}
SIGNS = ["<<", "<<E", "<<EOF", "<< EOF", "<<'EOF'", "<<-EOF", "<<<"]
#: what may stand before the sign, and after it, against it or apart
BEFORE = [
    *("", "a", "echo", "echo a", "echo -n", "echo $x", "echo 'a'", 'echo "a"', "echo a'b'", "$x"),
    *("$x = 1", "$x[0]", "(1)", "echo (1)", "@(1)", "{1}", "[int]", "echo a,", "echo a=", "1"),
    *("a`", "echo a`", "echo `'", 'echo `"', "a#b", "echo a#b", "$x#b", "echo $x#b", "1#b"),
    *("echo 'a'#b", "{1}#b", "# a", "echo a #", "echo a,#", "echo --%", "git --% log", "cat"),
    *("echo 'a", 'echo "a', "echo 'it''s", 'echo "a `"', 'echo "$(1)', "$t = @'\na", '$t = @"\na'),
    *("${a", "echo ${a", "<# a", "echo a<# ", "x=$(cat", "echo x=$(cat", 'echo "$(cat', "$(cat"),
    *("& { cat", "if ($x) { cat", "echo a;", "echo a |", "echo a &&", "$x -shl", "echo a\n"),
]
AFTER = [
    *("", ";", "; echo b", " b", "\nhi\nEOF", "\nit's\nEOF", ' "b"', " 'b'", " # b", " > n.txt"),
    *("'", '"', "' b", ')"', ")", "\nhi\nEOF\n)", "\n'@", '\n"@', "}", "} b", " #>", " | cat"),
]

#: shapes with a `<<` that are easily put on the wrong side, a curly quote of each kind among them
SHAPES = [
    "echo --%; x <<E",
    "break a:a<<<x",
    "break =<<'E'",
    "$a=<<#",
    "echo \u201ca <<E\u201d",
    "echo \u201ea <<E\u201d",
    "echo \u2018a <<E\u2019",
    "a$(cat <<E)",
    'a"$(cat <<E)"',
    'x="$(cat <<E)"',
    "a$(cat <<E\nhi\nE\n)",
    'x="$(cat <<E\nhi\nE\n)"',
]
SCRIPTS = [
    handed.SCRIPTS[name]
    for name in (
        "a number sign in a name",
        "a comment with an inch mark",
        "a blank in a here-string's first line",
    )
]


def made_lines(count=2000):
    """Lines that differ, drawn from the pieces: always the same ones."""
    draw, lines = random.Random(20), {}
    while len(lines) < count:
        before, after = draw.choice(BEFORE), draw.choice(AFTER)
        sign = draw.choice(["", " "]) + draw.choice(SIGNS)
        ahead = draw.choice(["", "", "echo z; ", "echo 'x'\n", "# it's\n"])
        lines[ahead + before + sign + after + END] = None
    return list(lines)


@pytest.fixture(scope="module", params=["pwsh", "powershell"])
def is_an_error(request, tmp_path_factory):
    """Whether each line is an error to PowerShell's own parser."""
    program = shutil.which(request.param)
    if program is None:
        pytest.skip(f"no {request.param} on this computer")
    folder = tmp_path_factory.mktemp("parser")
    script, given, answer = folder / "ask.ps1", folder / "in.json", folder / "out.json"
    script.write_text(ASK, encoding="ascii")
    quiet = {"POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off"}
    env = {**os.environ, **quiet, "HOME": str(folder), "USERPROFILE": str(folder)}
    options = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]

    def ask(lines):
        given.write_text(json.dumps(lines), encoding="ascii")
        command = [program, *options, str(script), str(given), str(answer)]
        subprocess.run(command, check=True, env=env, timeout=300)
        counts = json.loads(answer.read_text(encoding="utf-8-sig"))["errors"]
        assert len(counts) == len(lines)
        return [count > 0 for count in counts]

    return ask


def test_the_parser_tells_an_accepted_sign_from_an_error(is_an_error):
    lines = ["cat <<EOF\nhi\nEOF", "echo a <<E", "echo a<<E", "echo 'a <<E'", "echo a # <<E"]
    assert is_an_error(lines) == [True, True, False, False, False]


def test_a_named_shape_that_powershell_accepts_hides_no_command(asked_by, is_an_error):
    lines = [f"{shape}\n{script}" for shape in SHAPES for script in SCRIPTS]
    accepted = [line for line, wrong in zip(lines, is_an_error(lines)) if not wrong]
    assert len(accepted) >= 24
    passed = {
        line: missed
        for line in accepted
        if (missed := [c for c in handed.CALLERS if quoting.WRITTEN not in asked_by(line, c)])
    }
    assert not passed, f"{len(passed)} lines that PowerShell runs pass: {passed}"


def test_a_line_let_pass_for_its_here_document_is_an_error(asked, asked_by, is_an_error):
    lines = made_lines()
    assert len(lines) >= 2000
    if not SAID:
        for x in lines:
            told = asked(x, quoting.POWERSHELL), asked_by(x, handed.CLAUDE)
            SAID[x] = [quoting.WRITTEN in checks for checks in told]
    refused = [x for x in lines if SAID[x][0]]
    error = dict(zip(refused, is_an_error(refused))) if refused else {}
    # enough lines that PowerShell runs, and that the PowerShell tool refuses, to tell anything
    assert sum(not wrong for wrong in error.values()) >= 300
    passed = [x for x in refused if not SAID[x][1]]
    run = [x for x in passed if not error[x]]
    assert not run, f"{len(run)} lines that PowerShell runs pass, the first: {run[:3]}"
    assert len(passed) >= 300, "no here-document of bash is told from PowerShell's own lines"
