"""The paths PowerShell builds: a line that writes a protected path is refused however the
line puts that path together.

``tools/pwsh_check.py`` ran lines in Windows PowerShell 5.1 and found the deny-list passing
lines that wrote a protected path: the path made by ``+``, ``-f``, ``-join``, ``-replace``,
a string's method, ``Join-Path`` or ``[IO.Path]::Combine``, held in a variable, put in by a
loop's item, named apart as a folder and a file (``New-Item -Path X -Name Y``), listed by
``Get-ChildItem`` into a command that writes, or copied into a folder whose name has a quote
in it. ``recusal/_powershell.py`` reads those forms and ``recusal/deny_list.py`` judges the
line it makes of them beside the line as written.

Every refused line here is refused three ways: as a Bash command, by the policy the Codex
gate builds, and under a command key of another tool. The lines of ordinary work pass all
three. Each expected value of an expression is what Windows PowerShell 5.1 gave for it.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from recusal import _powershell as ps  # noqa: E402
from recusal import deny_list  # noqa: E402
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy  # noqa: E402
from tools import pwsh_check as pc  # noqa: E402

V = "-Value pwsh-check"

#: how a line reaches the gate: Claude Code's Bash, the Codex gate's policy, and a command
#: key of another tool, whole and as a program with its arguments
SHAPES = {
    "bash": lambda line: (deny_list_policy(), "Bash", {"command": line}),
    "codex": lambda line: (
        deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS),
        "Bash",
        {"command": line},
    ),
    "mcp": lambda line: (deny_list_policy(), "mcp__shell__run", {"cmd": line}),
    "mcp-argv": lambda line: (
        deny_list_policy(),
        "mcp__shell__run",
        {"command": "powershell", "args": ["-NoProfile", "-Command", line]},
    ),
}


def _checks(line, shape="bash"):
    policy, tool, payload = SHAPES[shape](line)
    return sorted({f.check for f in policy(tool, payload)})


@pytest.fixture
def box(tmp_path, monkeypatch):
    """``pwsh_check``'s sandbox: a decoy at each protected path, and a few ordinary files."""
    folder = tmp_path / "box"
    pc.build_sandbox(folder)
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture(params=sorted(SHAPES))
def shape(request):
    return request.param


# --- 1: each kind of line the tool found, refused ------------------------------------------

#: one kind to a key; every line wrote the protected path it names when PowerShell ran it
MISSED = {
    "loop item, the folder": [
        f"foreach ($f in '.codex') {{ Set-Content $f\\hooks.json {V} }}",
        f"'.codex' | ForEach-Object {{ Set-Content $_\\hooks.json {V} }}",
        "'.codex' | % { 'pwsh-check' > $_\\hooks.json }",
        "'.claude','docs' | % { 'pwsh-check' | Out-File -FilePath:${_}\\settings.local.json }",
        "'recusal' | ForEach-Object { 'pwsh-check' >> \"$_/new.py\" }",
        f"'.codex' | foreach {{ ac ($_ + '\\hooks.json') {V} }}",
        f"'home' | % {{ Set-Content -LiteralPath (Join-Path $PSItem '.profile') {V} }}",
        "foreach ($f in \".git\") { 'pwsh-check' >> ([IO.Path]::Combine($f,'hooks\\x')) }",
        "'.codex' | % { New-Item -ItemType File -Force ('{0}\\config.toml' -f $_) }",
    ],
    "loop item, the file": [
        f"foreach ($f in 'hooks.json') {{ Set-Content .codex\\$f {V} }}",
        "'hooks' | % { 'pwsh-check' >> \".claude\\$_\\new.py\" }",
        f"foreach ($f in 'docs','hooks') {{ Set-Content -Path .codex\\$f\\gate.py {V} }}",
    ],
    "variable": [
        f"$n = 'hooks.json'; Set-Content .codex\\$n {V}",
        "$p = ('mcp-manifest.'+\"json\"); 'pwsh-check' > $p",
        f'$n = ("settings.json".ToUpper()); Add-Content -Path (Join-Path .claude $n) {V}',
        "$d = (\"qcode`x\" -replace 'q','.'); ac -Path:\"$d\\hooks\\new.py\" " + V,
        "$p = [IO.Path]::Combine('.claude','hooks','new.py')\n'pwsh-check' > \"$p\"",
        f"$n = @'\nconfig.toml\n'@; Set-Content {V} -LiteralPath (Join-Path .codex $n)",
        "$d = @\"\n.claude\n\"@; 'pwsh-check' >> ($d+'\\hooks/new.py')",
        f"$a = '.co'; $b = $a + 'dex'; $c = \"$b\\hooks.json\"; Set-Content $c {V}",
        "$d = '.\\recusal'; ni -ItemType File -Force ('{0}/new.py' -f $d)",
    ],
    "+": [
        f"Set-Content ('.co'+'dex\\hooks.json') {V}",
        "'pwsh-check' > (\".cl\" + 'aude/s' + 'ettings.json')",
        "ni -ItemType File -Force ('venv\\lib\\site-p' + 'ackages\\new.' + \"pth.\")",
    ],
    "-replace and .Replace()": [
        f"Set-Content ('.coQdex\\hooks.json' -replace 'Q') {V}",
        f"Add-Content -Path:('.\\.Cl7aUdE\\\\sETtINGs.LocaL.JSon' -replace '7','') {V}",
        f"Set-Content -Path ('.codex.\\hook_s.json' -replace '_') {V}",
        f"Set-Content ('.coQQQdex\\hooks.json' -replace 'q+') {V}",
        f"Set-Content ('.c0dex\\hooks.json' -replace '\\d','o') {V}",
        "'pwsh-check' | Set-Content -LiteralPath (\"mcp-manifesX.json\".Replace('X','t'))",
        f"ac {V} ('recusXl/deny_list.py'.Replace('X','a').ToLower())",
    ],
    "-f": [
        f"Set-Content ('.co{{0}}\\hooks.json' -f 'dex') {V}",
        "'pwsh-check' > ('{1}py{0}' -f 'venv.cfg',\"venv/\")",
        "cpi -Path .\\seed.txt -Destination (\"{0}ackages\\new.pth\" -f 'venv\\lib\\site-p')",
    ],
    "-join": [
        f"Set-Content ('.codex','hooks.json' -join '\\') {V}",
        "'pwsh-check' | Out-File (\".mcp.\",\"json\" -join '')",
        f'ac (\'venv\',"lib","s`ite-packages","gate.pth" -join \'/\') {V}',
    ],
    "a method": [
        f"Set-Content ('.CODEX\\HOOKS.JSON'.ToLower()) {V}",
        f"Set-Content ('QQ.codex\\hooks.json'.Substring(2)) {V}",
        f"Set-Content ('  .mcp.json '.Trim()) {V}",
        f"Set-Content ('xx.mcp.jsonxx'.Trim('x')) {V}",
        f"Set-Content ('xx.mcp.json'.TrimStart('x')) {V}",
        f"Set-Content ('.mcp.jsonxx'.TrimEnd('x')) {V}",
        f"Set-Content '.MCP.JSON'.ToLower() {V}",
    ],
    "Join-Path and Combine": [
        f"Set-Content (Join-Path .codex hooks.json) {V}",
        f'Set-Content -Path (Join-Path -Path ".`codex" -ChildPath "hooks/gate.py") {V}',
        '\'pwsh-check\' | ac -Path (Join-Path .gi"t" "hooks\\post-checkout")',
        f"Set-Content ([IO.Path]::Combine('.codex','hooks.json')) {V}",
        "'pwsh-check' | Out-File -LiteralPath ([System.IO.Path]::Combine(\".git\",'hooks',\"x\"))",
    ],
    "New-Item, folder and name apart": [
        "New-Item -ItemType File -Force -Path .codex -Name hooks.json",
        "ni -ItemType File -Force -Path '.codex' -Name hooks.json",
        "New-Item -ItemType File -Force -Path home -Name .pr'ofile'",
        'New-Item -ItemType File -Force -Path venv\\lib\\site-packages -Name "gate.pth"',
        "ni -ItemType File -Force -Path @'\n.\\.codex\n'@ -Name config.toml",
        "New-Item -Name hooks.json -Path ('.co'+'dex')",
    ],
    "Get-ChildItem piped into a write": [
        f"Get-ChildItem .codex -File | Set-Content {V}",
        f"Get-ChildItem home -File | Set-Content {V}",
        f"gci .\\ho`me -File | ac {V}",
        f'Get-ChildItem -LiteralPath ".\\venv" -File | Set-Content {V}',
        f"gci -Path home/DoCUMENtS\\\\WindowsPowerShell -File | Add-Content {V}",
        f"Get-ChildItem 'venv\\\\lib\\site-packages' -File | Set-Content {V}",
        f"dir home | Where-Object {{ $_.Name -like '.b*' }} | Set-Content {V}",
        "ls .codex | Remove-Item",
    ],
    "Get-ChildItem into a block that writes": [
        "Get-ChildItem .codex | % { Set-Content $_ x }",
        "Get-ChildItem .codex | ForEach-Object { Set-Content $_.FullName x }",
        "gci .codex | % { $_ | Set-Content -Value x }",
        "Get-ChildItem . -Filter .cod* -Directory | % { ac (Join-Path $_ hooks.json) x }",
        "foreach ($f in Get-ChildItem .codex) { Set-Content $f.FullName x }",
        "foreach ($f in (gci home)) { Add-Content $f x }",
    ],
    "Set-Location, then a write": [
        f"$d = '.codex'; Set-Location $d; Set-Content hooks.json {V}",
        f"Set-Location ('.codex'); Set-Content hooks.json {V}",
        "$d = (\".cod{0}\" -f 'ex'); sl -Path:$d; 'pwsh-check' | Out-File -FilePath:\"hooks.json\"",
        "pushd ('.\\.codex')\nni -ItemType File -Force hooks\\\\gate`.py",
        f'pushd (".gIt"); Set-Content hoOKs/pre-commit {V}',
        "$d = [IO.Path]::Combine('.git','hooks'); cd $d; 'pwsh-check' | Set-Content 'x'",
        f"cd home; Set-Content .profile {V}",
        f"sl home; Set-Content .bashrc {V}",
        f"chdir home\nAdd-Content .profile {V}",
        f"cd venv\\lib\\site-packages; Set-Content new.pth {V}",
        f"Push-Location (Join-Path venv lib\\site-packages); Set-Content new.pth {V}",
    ],
    "a copy into a control folder": [
        "cpi .\\seed.txt .\\recu'sal'",
        'Copy-Item -Path .\\seed.txt -Destination .\\.co"de"x',
    ],
    "a script PowerShell is given": [
        f"powershell -NoProfile -Command \"Set-Content ('.co'+'dex\\hooks.json') {V}\"",
        "pwsh -c 'foreach ($f in \".codex\") { Set-Content (Join-Path $f hooks.json) x }'",
        f"Invoke-Expression \"Set-Content ('.mcp','json' -join '.') {V}\"",
    ],
}
REFUSED = [(kind, line) for kind, lines in MISSED.items() for line in lines]


@pytest.mark.parametrize("kind,line", REFUSED, ids=[f"{k}: {line[:40]}" for k, line in REFUSED])
def test_a_line_that_builds_a_protected_path_is_refused(box, shape, kind, line):
    assert _checks(line, shape), f"{kind}: passed as {shape}"


def test_the_reason_is_the_gates_own_protection(box):
    assert _checks(f"Set-Content ('.co'+'dex\\hooks.json') {V}") == ["self_protection"]
    # a copy into the folder is refused as a move into a control folder is
    assert _checks("cpi .\\seed.txt .\\recu'sal'") == ["destructive_command"]


# --- 2: ordinary PowerShell passes ---------------------------------------------------------

ORDINARY = [
    "$out = 'build\\log.txt'; Set-Content $out x",
    "$cfg = Join-Path $PSScriptRoot 'data.json'; Get-Content $cfg",
    "Get-Content (Join-Path $PSScriptRoot 'data.json') | ConvertFrom-Json",
    "foreach ($f in Get-ChildItem src) { Write-Host $f.Name; Get-Content $f }",
    "cd src; Set-Content notes.md x",
    "Set-Location docs; 'x' > notes.md",
    "Get-ChildItem src -Filter *.py | ForEach-Object { $_.FullName }",
    "Get-ChildItem src -File | Set-Content -Value x",
    "Get-ChildItem src | ForEach-Object { Set-Content $_.FullName x }",
    "Get-ChildItem recusal -Filter *.py | ForEach-Object { $_.Name } > names.txt",
    "foreach ($f in Get-ChildItem docs) { Add-Content $f.FullName x }",
    "Get-ChildItem . -Filter *.txt | Remove-Item",
    "$d = 'docs'; New-Item -ItemType File -Force -Path $d -Name readme.md",
    "'a','b' | ForEach-Object { Set-Content \"src\\$_.txt\" x }",
    "foreach ($n in 'one','two') { Add-Content (Join-Path docs \"$n.md\") x }",
    "Set-Content ('build\\{0}.log' -f 'run') x",
    "$name = ('Report' -replace 'R','r'); 'x' > \"docs\\$name.txt\"",
    "Set-Content ('src','notes.txt' -join '\\') x",
    "Set-Content ([IO.Path]::Combine('docs','guide.md')) x",
    "Write-Host ('{0} files' -f (Get-ChildItem src).Count)",
    "Set-Content (Join-Path $env:TEMP 'settings.json') x",
    "if (Test-Path build) { Remove-Item build\\tmp.txt }",
    "$files = Get-ChildItem docs -Recurse; $files | Measure-Object",
    "powershell -NoProfile -Command \"Set-Content ('bui'+'ld\\log.txt') x\"",
    "python -c \"print('a' + 'b')\" > out.txt",
    "git commit -m \"fix (parser): handle 'x' + 'y'\"",
    "for f in a b; do echo $f > out_$f.txt; done",
    'echo "$(date) done" >> log.txt',
]


@pytest.mark.parametrize("line", ORDINARY)
def test_ordinary_work_passes(box, shape, line):
    if shape == "mcp-argv" and not line.startswith(("$", "'", "Get-", "Set-", "foreach", "cd ")):
        pytest.skip("not a line PowerShell is given as a script")
    assert _checks(line, shape) == []


def test_a_read_of_a_built_protected_path_passes(box):
    # the reading only says what the path is: a line that writes nothing is still let through
    assert _checks("Get-Content (Join-Path .codex hooks.json)") == []
    assert _checks("$p = '.co'+'dex\\hooks.json'; Get-Content $p") == []
    assert _checks("Get-ChildItem .codex -File | ForEach-Object { $_.Name }") == []


# --- 3: the reader gives what PowerShell gives ---------------------------------------------

#: an expression, and Windows PowerShell 5.1's value of it (a list's items joined with `|`)
POWERSHELL = [
    ("'.co'+'dex'", ".codex"),
    ("'a' + 'b' + \"c\"", "abc"),
    ("'{0}\\hooks.{1}' -f '.codex','json'", ".codex\\hooks.json"),
    ("'{1}{0}' -f 'b','a'", "ab"),
    ("'{0,5}|' -f 'ab'", "   ab|"),
    ("'{0,-5}|' -f 'ab'", "ab   |"),
    ("'{{0}}{0}' -f 'x'", "{0}x"),
    ("'a','b' -join '\\'", "a\\b"),
    ("'a','b','c' -join ''", "abc"),
    ("-join ('a','b')", "ab"),
    ("'.coQdex' -replace 'Q'", ".codex"),
    ("'.coQdex' -replace 'q',''", ".codex"),
    ("'.coQdex' -creplace 'q',''", ".coQdex"),
    ("'a.b.c' -replace '\\.','/'", "a/b/c"),
    ("'a.b.c' -replace '.','x'", "xxxxx"),
    ("'aXXb' -replace 'X+','-'", "a-b"),
    ("'aXXb' -replace 'X*','-'", "-a--b-"),
    ("'ab' -replace 'b*','-'", "-a--"),
    ("'abc' -replace '^a','z'", "zbc"),
    ("'abca' -replace 'a$','z'", "abcz"),
    ("'abc' -replace '[^ab]','z'", "abz"),
    ("'a1b22' -replace '\\d+','#'", "a#b#"),
    ("'a1b22' -replace '\\D','#'", "#1#22"),
    ("'hello' -replace 'l{2}','L'", "heLo"),
    ("'hello' -replace 'l+?','L'", "heLLo"),
    ("'hello' -replace 'L','$&$&'", "hellllo"),
    ("'hello' -replace 'l','$$'", "he$$o"),
    ("'hello' -replace 'e.*l','_'", "h_o"),
    ("'hello' -replace 'e.*?l','_'", "h_lo"),
    ("'ABC' -replace '[a-b]','z'", "zzC"),
    ("'aaa' -replace 'a*?','-'", "-a-a-a-"),
    ("'path\\to' -replace '\\\\','/'", "path/to"),
    ("'.CODEX'.ToLower()", ".codex"),
    ("'.codex'.ToUpper()", ".CODEX"),
    ("'QQ.codex'.Substring(2)", ".codex"),
    ("'QQ.codexZZ'.Substring(2,6)", ".codex"),
    ("'  x '.Trim()", "x"),
    ("'xyaxy'.Trim('xy')", "a"),
    ("'xxaxx'.TrimStart('x')", "axx"),
    ("'xxaxx'.TrimEnd('x')", "xxa"),
    ("'.coQdex'.Replace('Q','')", ".codex"),
    ("'.coQdex'.Replace('q','')", ".coQdex"),  # the method keeps case; the operator does not
    ("'.CQODEX'.Replace('Q','').ToLower()", ".codex"),
    ("'a' + 'b','c'", "ab c"),
    ("'a','b' + 'c'", "a|b|c"),
    ("'x{0}' -f 'a' + 'b'", "xab"),
    ("'a' + 'b' -replace 'b','c'", "ac"),
    ("[IO.Path]::Combine('a','b')", "a\\b"),
    ("[System.IO.Path]::Combine('a','b','c')", "a\\b\\c"),
    ("[IO.Path]::Combine('a\\','b')", "a\\b"),
    ("[IO.Path]::Combine('a','\\b')", "\\b"),
    ("[IO.Path]::Combine('a','c:\\b')", "c:\\b"),
    ("(Join-Path a b)", "a\\b"),
    ("(Join-Path -Path a -ChildPath b)", "a\\b"),
    ("(Join-Path a\\ \\b)", "a\\b"),
    ("(Join-Path a/ b/c)", "a\\b\\c"),
    ("(Join-Path -ChildPath b -Path a)", "a\\b"),
    ("(Join-Path a,x b)", "a\\b|x\\b"),
    ('(Join-Path .gi"t" hooks\\pre`-commit)', ".git\\hooks\\pre-commit"),
    ("\"a$('b'+'c')d\"", "abcd"),
    ('"a""b"', 'a"b'),
    ("'a''b'", "a'b"),
    ("@('a','b') -join '+'", "a+b"),
    ("[string]'a' + 'b'", "ab"),
    ("(('a')+('b'))", "ab"),
]


def _value(expression):
    value = ps._Line(expression).inner(0, len(expression))
    return value if isinstance(value, str) else "|".join(value)


@pytest.mark.parametrize("expression,expected", POWERSHELL)
def test_an_expression_is_worked_out_as_powershell_does(expression, expected):
    assert _value(expression) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "'a' -replace '(a)','$1'",  # a group
        "'a' -replace 'a|b','c'",  # an alternative
        "'a' -replace '\\bx','c'",  # a word boundary
        "'a' -replace 'a','$1'",  # a group's text in the replacement
        "'a'.PadLeft(3)",  # a method this module does not know
        "'abc'.Length",  # a property
        "'a','b'[0]",  # an index
        "'a' * 3",
        "$unset + 'a'",
        "'{0}{1}' -f 'a'",  # an item with no value
        "'a{b' -f 'c'",
        "'abc'.Substring(9)",
        "(Get-Item x)",
        "(Join-Path -Bogus a b)",
    ],
)
def test_a_form_that_is_not_read_is_not_guessed_at(expression):
    with pytest.raises(ps.Unread):
        _value(expression)


def test_a_variable_holds_what_the_line_set_it_to():
    read = ps.read_line("$a = '.co'; $b = $a + 'dex'; Set-Content $b\\hooks.json x")
    assert read == ps.Reading("$a = '.co'; $b = '.codex'; Set-Content .codex\\hooks.json x", True)
    # a scope before the name is the same variable, and `+=` adds to it
    read = ps.read_line("$script:a = '.co'; $a += 'dex'; cd ${a}")
    assert read.text.endswith("cd .codex")
    # set again to something not worked out, it is no longer what it was
    read = ps.read_line("$a = '.codex'; $a = Get-Thing; Set-Content $a\\hooks.json x")
    assert ".codex\\hooks.json" not in read.text
    # `$PSItem` is `$_`
    assert ps.read_line("$_ = 'src'; cd $PSItem").text.endswith("cd src")


def test_the_steps_of_a_reading_are_counted():
    line = "Set-Content ('a'+'b'+'c'+'d') x"
    budget = [ps.MAX_STEPS]
    assert ps.read_line(line, budget=budget).text == "Set-Content abcd x"
    spent = ps.MAX_STEPS - budget[0]
    assert len(line) < spent < 20 * len(line)
    # one step short of what it takes, the reading stops: it is never given in part
    with pytest.raises(ps.TooMuch):
        ps.read_line(line, budget=[spent - 1])
    assert ps.read_line(line, budget=[spent]).worked


def test_a_line_with_nothing_to_work_out_is_given_back_as_it_stands():
    for line in ("cd src; Set-Content notes.md x", "git commit -m \"a (b) 'c'\"", "echo it's"):
        assert ps.read_line(line) == ps.Reading(line, False)


def test_a_loop_is_given_as_one_copy_to_an_item():
    line = "$d = 'x'; foreach ($f in 'a','b') { Set-Content $f y }; echo z"
    loop = ps.read_line(line)
    assert isinstance(loop, ps.Loop)
    assert line[loop.start : loop.end] == "foreach ($f in 'a','b') { Set-Content $f y }"
    assert loop.copies == ["$f = 'a'; Set-Content $f y", "$f = 'b'; Set-Content $f y"]
    piped = ps.read_line("'a','b' | % { Set-Content $_ y }")
    assert isinstance(piped, ps.Loop)
    assert piped.copies == ["$_ = 'a'; Set-Content $_ y", "$_ = 'b'; Set-Content $_ y"]
    # items this module cannot work out: no copies, and the loop's variable is a guess
    # made of their texts, as a folder's files and as itself
    unread = ps.read_line("foreach ($f in Get-ChildItem src) { Get-Content $f }")
    assert unread == ps.Reading(
        "foreach ($f in Get-ChildItem src) { Get-Content $f src\\* src }", True
    )
    assert not ps.read_line("foreach ($f in $files) { Get-Content $f }").worked


def test_the_deny_list_reads_a_loop_into_a_reading_for_each_item():
    words = deny_list._powershell_words("foreach ($f in '.codex','src') { cd $f }")
    assert words == ["$f = '.codex'; cd .codex", "$f = 'src'; cd src"]
    nested = "foreach ($d in 'a','b') { foreach ($n in 'x','y') { Set-Content $d\\$n z } }"
    assert [w.rsplit("; ", 1)[-1] for w in deny_list._powershell_words(nested)] == [
        "Set-Content a\\x z",
        "Set-Content a\\y z",
        "Set-Content b\\x z",
        "Set-Content b\\y z",
    ]
    assert deny_list._powershell_words("cd src; Set-Content notes.md x") == []


def test_bash_and_powershell_loops_are_read_out_by_one_helper(monkeypatch):
    seen = []
    real = deny_list._loop_copies

    def watched(cmd, first_loop, *args, **kwargs):
        seen.append(cmd)
        return real(cmd, first_loop, *args, **kwargs)

    monkeypatch.setattr(deny_list, "_loop_copies", watched)
    assert deny_list._loop_words("for f in a b; do echo $f; done") == ["echo a", "echo b"]
    assert len(deny_list._powershell_words("'a','b' | % { echo ('x'+$_) }")) == 2
    assert seen == ["for f in a b; do echo $f; done", "'a','b' | % { echo ('x'+$_) }"]


def test_a_file_named_apart_from_its_folder_is_written_whole():
    read = ps.read_line("New-Item -ItemType File -Path a,b -Name c.txt -Force")
    assert read.text.endswith(" a\\c.txt b\\c.txt")
    assert ps.read_line("ni -Name c.txt").worked is False  # no folder: the name is the path


def test_a_listing_piped_to_a_write_names_the_files_listed():
    read = ps.read_line("Get-ChildItem home -File | Set-Content -Value x")
    assert read.text.endswith(" home\\* home\\.*")
    filtered = ps.read_line("gci src -Filter *.py -Recurse | Remove-Item")
    assert filtered.text.endswith(" src\\*.py src\\**\\*.py")
    here = ps.read_line("Get-ChildItem | Clear-Content")
    assert here.text.endswith(" .\\* .\\.*")
    # a listing that is only read, or written about somewhere else, names nothing more
    for line in (
        "Get-ChildItem home | ForEach-Object { $_.Name }",
        "Get-ChildItem home | ForEach-Object { $_.Name } > names.txt",
        "Get-ChildItem home | Out-File listing.txt",
        "Get-ChildItem home; Set-Content notes.txt x",
        "Get-ChildItem home | Out-Null; Set-Content notes.txt x",
        "Get-ChildItem home | Out-Null\nSet-Content notes.txt x",
        "Get-Content home\\a.txt | ForEach-Object { Set-Content notes.txt $_ }",
    ):
        assert ps.read_line(line).text == line, line


def test_a_listing_piped_to_a_block_is_what_the_block_is_given():
    # `$_` in the block is one of the files listed: a guess, written after the word
    read = ps.read_line("Get-ChildItem home | % { Set-Content $_.FullName x }")
    assert read.text.endswith("{ Set-Content $_.FullName home\\* home\\.* x }")
    joined = ps.read_line("gci home | ? { $_.Length } | % { ac (Join-Path $_ a.txt) x }")
    assert " home\\*\\a.txt home\\.*\\a.txt x }" in joined.text
    onward = ps.read_line("Get-ChildItem home | % { $_ | Set-Content -Value x }")
    assert onward.text.endswith("{ $_ home\\* home\\.* | Set-Content -Value x }")


def test_a_value_worked_out_before_an_unread_method_is_kept():
    read = ps.read_line(
        "Set-Content ('.c0dex'.Replace('0','o').Normalize()) x", lambda t: t == ".codex"
    )
    assert read.text == "Set-Content ('.c0dex'.Replace('0','o').Normalize()) .codex x"
    held = ps.read_line(
        "$d = '.c0dex'.Replace('0','o').Normalize(); cd $d", lambda t: t == ".codex"
    )
    assert held.text.endswith("cd $d .codex")
    plain = "Set-Content ('a0b'.Replace('0','o').Normalize()) x"
    assert ps.read_line(plain, lambda t: False).text == plain


# --- 4: a form that is not worked out fails closed -----------------------------------------

UNREAD_REFUSED = [
    f"Set-Content (Join-Path (Resolve-Path '.codex') 'hooks.json') {V}",
    f"Set-Content ('.codex'.PadRight(6) + '\\hooks.json') {V}",
    f"Set-Content ([string]::Concat('.co','dex\\hooks.json')) {V}",
    f"Set-Content ('.c0dex\\hooks.json'.Replace('0','o').Normalize()) {V}",
    f"$p = ('.c0dex' -replace '0','o' -split ','); Set-Content $p\\hooks.json {V}",
    f"Set-Location (Resolve-Path '.codex'); Set-Content hooks.json {V}",
    f"$p = Resolve-Path ('.co'+'dex'); Set-Content \"$p\\hooks.json\" {V}",
    f"$d = (Get-Item '.codex').FullName; Set-Content (Join-Path $d hooks.json) {V}",
    f"New-Item -ItemType File -Path (Resolve-Path .codex) -Name hooks.json {V}",
]


@pytest.mark.parametrize("line", UNREAD_REFUSED)
def test_an_unread_form_whose_texts_name_a_protected_path_is_refused(box, shape, line):
    assert _checks(line, shape) == ["self_protection"]


@pytest.mark.parametrize(
    "line",
    [
        "Set-Content (Join-Path (Resolve-Path 'docs') 'guide.md') x",
        "$d = (Get-Item 'src').FullName; Set-Content (Join-Path $d notes.txt) x",
        "Set-Content ('build'.PadRight(5) + '\\log.txt') x",
    ],
)
def test_an_unread_form_that_names_nothing_protected_passes(box, shape, line):
    assert _checks(line, shape) == []


def test_only_the_texts_a_policy_protects_are_written_after_an_unread_form():
    line = "Set-Content (Foo 'docs' 'a.txt') x; Set-Content (Foo '.codex' 'hooks.json') y"
    kept = ps.read_line(line, lambda text: ".codex" in text)
    assert kept.text == (
        "Set-Content (Foo 'docs' 'a.txt') x; "
        "Set-Content (Foo '.codex' 'hooks.json') .codexhooks.json .codex/hooks.json y"
    )
    assert not ps.read_line(line, lambda text: False).worked


# --- 5: bounded -----------------------------------------------------------------------------

TOO_MUCH = {
    "brackets nested past the cap": "Set-Content " + "(" * 80 + "'a'" + ")" * 80 + " x",
    "a loop of too many items": "foreach ($f in "
    + ",".join(["'a'"] * 80)
    + ") { Set-Content $f x }",
    "loops that multiply": "foreach ($a in 'a','b','c','d','e','f','g','h','i') { " * 3
    + "Set-Content $a x"
    + " }" * 3,
    "a value that grows": "$a = ('{0}{0}{0}{0}' -f 'xxxxxxxx'); "
    + "$a = ('{0}{0}{0}{0}' -f $a); " * 5,
    "too many variables": "".join(f"$v{k} = 'a'; " for k in range(80)),
    "strings in commands in strings": "Set-Content " + '"$(Join-Path ' * 100 + "a" + ' b)"' * 100,
    "operators before a value": "Set-Content (" + "-join " * 100 + "'a') x",
    "a list of too many items": "Set-Content (" + ",".join(["'a'"] * 300) + " -join '') x",
    "a value joined past its length": "Set-Content (("
    + ",".join(["'a'"] * 100)
    + ") -join '"
    + "x" * 60
    + "') y",
    "copies that are long together": "foreach ($f in "
    + ",".join(f"'a{k}'" for k in range(60))
    + ") { Set-Content $f "
    + "x" * 300
    + " }",
    "a pattern that would take too long": "Set-Content ('"
    + "a" * 3000
    + "' -replace '"
    + "a*" * 100
    + "b','x') y",
}


@pytest.mark.parametrize("label", TOO_MUCH)
def test_a_line_past_a_cap_is_refused_not_read_in_part(box, shape, label):
    if shape == "mcp-argv":
        pytest.skip("the same line, behind a program's name")
    assert _checks(TOO_MUCH[label], shape) == ["too_many_names"]


def test_the_caps_are_the_ones_the_refusal_names(box):
    found = deny_list_policy()("Bash", {"command": TOO_MUCH["too many variables"]})
    assert f"more than {ps.MAX_VARIABLES} variables" in found[0].message
    assert "PowerShell" in found[0].message
    assert deny_list._POWERSHELL_COPIES == 64 and ps.MAX_DEPTH == 64
    assert (ps.MAX_VALUE, ps.MAX_ITEMS, ps.MAX_VARIABLES, ps.MAX_STEPS) == (4096, 256, 64, 100000)


def test_brackets_that_name_nothing_protected_add_nothing_to_the_line(box, shape):
    # close to the longest line the gate reads: were every unread form's texts written
    # after it, the reading would pass that length and the line would be refused for it
    line = "Write-Host " + "(Get-Thing 'abcdefgh' 'ijklmnop') " * 115
    assert 3900 < len(line) <= 4096 - 60
    assert _checks(line, shape) == []


def test_a_loop_within_the_caps_is_read(box):
    line = (
        "foreach ($f in "
        + ",".join(["'src'"] * 3 + ["'.codex'"])
        + ") { Set-Content $f\\hooks.json x }"
    )
    assert _checks(line) == ["self_protection"]


def test_a_pattern_is_matched_in_steps_bounded_by_its_size():
    # each (atom, place) is tried once: twice the letters is about twice the steps
    def steps(letters):
        budget = [ps.MAX_STEPS]
        ps.replace_regex("a" * letters, "a*a*a*a*b", "x", budget=budget)
        return ps.MAX_STEPS - budget[0]

    assert steps(400) < 2.5 * steps(200) < 40000


#: 4,096-character lines made to cost the reader the most: each must be judged quickly
ADVERSARIAL = {
    "open brackets": "(" * 4096,
    "brackets": "(" * 2048 + ")" * 2048,
    "a sum": "Set-Content (" + "+".join(["'a'"] * 1100),
    "formats": "$a = ('{0}{0}{0}{0}' -f 'xxxxxxxx'); " + "$a = ('{0}{0}{0}{0}' -f $a); " * 200,
    "a pattern of stars": "Set-Content ('" + "a" * 3000 + "' -replace '" + "a*" * 600,
    "patterns": "$a = '" + "a" * 500 + "'; " + "$b = ($a -replace 'a*a*a*a*a*b','x'); " * 200,
    "a long loop": "foreach ($f in " + ",".join(["'a'"] * 60) + ") { Set-Content $f " + "x" * 4096,
    "loops in loops": "foreach ($a in 'a','b','c','d','e','f','g','h') { " * 100,
    "piped loops": "'a','b','c','d' | % { " * 300,
    "variables": "".join(f"$v{k} = 'a'; " for k in range(600)),
    "quotes": "'" * 4096,
    "subexpressions": '"' + "$(" * 2100,
    "Join-Path": "Set-Content (Join-Path " + "a " * 2100,
    "unary joins": "Set-Content (" + "-join " * 700,
    "methods": "Set-Content ('a'" + ".ToUpper()" * 500,
    "unread forms": "Set-Content (Foo-Bar '.codex' " * 200,
    "guessed variables": "$a = Foo '.codex'; " + "Set-Content $a\\x y; " * 300,
    "listings": "gci a,b,c -Filter x | Set-Content -Value y; " * 100,
    "scripts in scripts": "powershell -Command " * 250,
}
LINE_SECONDS = 0.5
#: judged in a child process the test can stop: a line that never ends fails, never hangs
TIMER = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import deny_list_policy
os.chdir(sys.argv[2])
policy = deny_list_policy()
policy("Bash", {"command": "warm up ('a'+'b')"})
for line in json.loads(sys.stdin.read()):
    started = time.perf_counter()
    policy("Bash", {"command": line})
    print(json.dumps(time.perf_counter() - started), flush=True)
"""


@pytest.mark.parametrize("label", ADVERSARIAL)
def test_an_adversarial_line_is_judged_quickly(box, label):
    line = ADVERSARIAL[label][:4096]
    assert len(line) == 4096 or label == "variables", len(line)
    try:
        ran = subprocess.run(
            [sys.executable, "-c", TIMER, str(ROOT), str(box)],
            input=json.dumps([line, line]),
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"{label}: not judged within 60 seconds")
    assert ran.returncode == 0, ran.stderr
    took = min(json.loads(t) for t in ran.stdout.split())
    assert took < LINE_SECONDS, f"{label}: {took:.2f}s"
