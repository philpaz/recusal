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

import base64
import json
import os
import re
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


def _encoded(script):
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _deep(script, times):
    """``script`` handed to ``iex`` in a string, that in a string, ``times`` over."""
    for _ in range(times):
        script = "iex '" + script.replace("'", "''") + "'"
    return script


def _checks(line, shape="bash"):
    policy, tool, payload = SHAPES[shape](line)
    return sorted({f.check for f in policy(tool, payload)})


#: how many folders down the test's own folder the sandbox lies: more than any line here
#: climbs (eight `cd ..`, each also read from every folder the line stood in), so every
#: folder a line climbs to is inside the test's folder, wherever the system keeps its
#: temporary folders (`/tmp/...` in Linux CI, `C:\Users\NAME\AppData\...` on Windows,
#: where eight climbs would reach the folder of every user's home)
BOX_DEPTH = 10


@pytest.fixture
def box(tmp_path, monkeypatch):
    """``pwsh_check``'s sandbox: a decoy at each protected path, and a few ordinary files,
    :data:`BOX_DEPTH` folders down, with a home folder of its own (``HOME``,
    ``USERPROFILE`` and ``CODEX_HOME`` point there, never at the home of the user running
    the test): a line is judged the same in CI, on a developer's machine and under a
    decoy home."""
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    folder = tmp_path.joinpath(*(f"d{n}" for n in range(BOX_DEPTH)), "box")
    folder.parent.mkdir(parents=True)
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
#: the write every string below hands to something that runs it, its quotes doubled
RUN = "Set-Content (''.co''+''dex\\hooks.json'') -Value pwsh-check"
RUN_ONCE = RUN.replace(chr(39) * 2, chr(39))
LONG = "d" * 70
MISSED.update(
    {
        "other spellings": [
            f"$d          =          '.co'+'dex'; Set-Content $d\\hooks.json {V}",
            f"$d\t=\t'.codex'; Set-Content $d\\hooks.json {V}",
            f"${LONG} = '.co'+'dex'; Set-Content ${LONG}\\hooks.json {V}",
            f"Set-Content ('.co' + `\n'dex\\hooks.json') {V}",
            f"'.codex' | `\n% {{ Set-Content $_\\hooks.json {V} }}",
            f"foreach ($f          in '.codex') {{ Set-Content $f\\hooks.json {V} }}",
            f"Set-Content ('.cQodex\\hooks.json'.Replace('Q'+'','')) {V}",
            f"Set-Content ([IO.Path]::Combine('.co'+'dex','hooks.json')) {V}",
            f"Set-Content ('.co' + $null + 'dex\\hooks.json') {V}",
            f"Set-Content ('.co' + 'QX'.Remove(0) + 'dex\\hooks.json') {V}",
            f"Set-Content ('.co' + (('a','b') -split 'z')[99] + 'dex\\hooks.json') {V}",
            f"Set-Content ([char]46 + 'codex\\hooks.json') {V}",
            "New-Item -ItemType File -Force -Path .codex -N hooks.json",
            f"New-Variable d ('.co'+'dex'); Set-Content $d\\hooks.json {V}",
            f"$a, $b = '.codex', 'hooks.json'; Set-Content $a\\$b {V}",
            f"'.codex' | Tee-Object -Variable d | Out-Null; Set-Content $d\\hooks.json {V}",
        ],
        "a value built in a loop": [
            f"$d = ''; foreach ($f in '.co','dex') {{ $d += $f }}; Set-Content $d\\hooks.json {V}",
            f"$d = ''; '.co','dex' | % {{ $d += $_ }}; Set-Content $d\\hooks.json {V}",
            f"$d = ''; foreach ($f in '.co','dex') {{ $d += $f }}; cd $d; Set-Content hooks.json {V}",
            f"$d = '.co'; foreach ($f in 'd','e','x') {{ $d = $d + $f }}; ac $d\\hooks.json {V}",
            f"$d = ''; foreach ($f in 'venv/l','ib/site-pack','ages/new.pth') {{ $d += $f }}; ac $d {V}",
            f"$d = ''; foreach ($f in 're','cusal') {{ $d += $f }}; Set-Content (Join-Path $d new.py) {V}",
        ],
        "ForEach-Object in its spellings": [
            f"'.codex' | ForEach-Object -Process {{ Set-Content $_\\hooks.json {V} }}",
            f"'.codex' | ForEach-Object -Pr {{ Set-Content $_\\hooks.json {V} }}",
            f"'.codex' | ForEach-Object -Process:{{ Set-Content $_\\hooks.json {V} }}",
            f"'.codex' | ForEach-Object -Begin {{ }} -Process {{ Set-Content $_\\hooks.json {V} }}",
            f"'.codex' | Where-Object {{ $_ }} | % {{ Set-Content $_\\hooks.json {V} }}",
            f"'.codex' |          % {{ Set-Content $_\\hooks.json {V} }}",
            f"ForEach-Object -InputObject '.codex' -Process {{ Set-Content $_\\hooks.json {V} }}",
            f"('.codex').ForEach({{ Set-Content $_\\hooks.json {V} }})",
            f"switch ('.codex') {{ default {{ Set-Content $_\\hooks.json {V} }} }}",
            f"('recusal').ForEach({{ ac ([IO.Path]::Combine($_,'new.py')) {V} }})",
            f"switch ('.claude') {{ default {{ ac ('{{0}}\\settings.json' -f $_) {V} }} }}",
        ],
        "a string run as a script": [
            f"Invoke-Expression '{RUN}'",
            f"Invoke-Expression -Command '{RUN}'",
            f"iex '{RUN}'",
            f"iex ('{RUN}')",
            f"& ([scriptblock]::Create('{RUN}'))",
            f"$s = '{RUN}'; Invoke-Expression $s",
            f"$s = '{RUN}'; iex $s",
            f"'{RUN}' | iex",
            f"'{RUN}' | Invoke-Expression",
            f'powershell -NoProfile -Command "{RUN_ONCE}"',
            f'cmd /c powershell -Command "{RUN_ONCE}"',
            "powershell -EncodedCommand " + _encoded("Set-Content .codex\\hooks.json x"),
            "powershell.exe -NoProfile -ec " + _encoded("cd .codex; Set-Content hooks.json x"),
            f"iex 'cd .codex; Set-Content hooks.json {V}'",
            "iex 'pushd ''.\\home''; ''pwsh-check'' | Out-File -LiteralPath \".profile\"'",
            f"iex 'Set-Content (Resolve-Path ''.git'' | Join-Path -ChildPath ''hooks\\x'') {V}'",
        ],
        "a listing held in a variable": [
            f"$p = Get-ChildItem .codex -File; $p | Set-Content {V}",
            "$p = gci .git\\hooks; $p | Remove-Item",
            f"$p = Get-Item .codex\\hooks.json; $p | Set-Content {V}",
            f"$p = gci .codex; foreach ($f in $p) {{ Set-Content $f.FullName {V} }}",
        ],
        # no texts of these lines spell the name: only the value worked out does
        "only the working out names it": [
            f"Set-Content ('.cZdex\\hooks.json' `\n-replace 'Z','o') {V}",
            f"$d = ''; foreach ($p in '.c',[char]111,'dex') {{ $d += $p }}; ac $d\\hooks.json {V}",
            f"$d = ''; '.c',[char]111,'dex' | % {{ $d += $_ }}; Set-Content $d\\hooks.json {V}",
            f"$d = '.c'; $d += [char]111; $d += 'dex'; Set-Content $d\\hooks.json {V}",
            "ForEach-Object -InputObject ('.cZdex'.Replace('Z','o')) -Process "
            f"{{ Set-Content $_\\hooks.json {V} }}",
            f"('.cZdex'.Replace('Z','o')).ForEach({{ Set-Content $_\\hooks.json {V} }})",
            f"switch ('.cZdex'.Replace('Z','o')) {{ default {{ ac $_\\hooks.json {V} }} }}",
            f"New-Variable d ('.coqex' -replace 'q','d'); ac -LiteralPath ($d+'/hooks\\new.py') {V}",
            "Set-Variable -Name d -Value ('.cZdex'.Replace('Z','o')); "
            f"Set-Content ($d + '\\hooks.json') {V}",
            f"nv -Value ('.cZdex'.Replace('Z','o')) -Name d; Set-Content ($d+'\\hooks.json') {V}",
            f"$a, $b = '.cZdex'.Replace('Z','o'), 'hooks.json'; Set-Content $a\\$b {V}",
        ],
        "other commands that write": [
            "Get-Process | Export-Csv -Path .codex\\hooks.json",
            "Get-Process | epcsv .codex\\hooks.json",
            "Get-Process | Export-Clixml .codex\\hooks.json",
            "Start-Transcript -Path .codex\\hooks.json",
            "git config --file .codex/config.toml a.b c",
            "git config -f .codex/config.toml a.b c",
        ],
    }
)
REFUSED = [(kind, line) for kind, lines in MISSED.items() for line in lines]


#: the listings that find dot names alone. PowerShell lists a dot name on Windows, where
#: only an attribute hides a file; elsewhere the dot hides it, the listing is empty without
#: `-Force` and the line writes nothing
DOT_LISTINGS = {
    f"Get-ChildItem home -File | Set-Content {V}",
    f"gci .\\ho`me -File | ac {V}",
    f"dir home | Where-Object {{ $_.Name -like '.b*' }} | Set-Content {V}",
    "Get-ChildItem . -Filter .cod* -Directory | % { ac (Join-Path $_ hooks.json) x }",
    "foreach ($f in (gci home)) { Add-Content $f x }",
}
LISTINGS = (
    MISSED["Get-ChildItem piped into a write"] + MISSED["Get-ChildItem into a block that writes"]
)


@pytest.mark.parametrize("kind,line", REFUSED, ids=[f"{k}: {line[:40]}" for k, line in REFUSED])
def test_a_line_that_builds_a_protected_path_is_refused(box, shape, kind, line):
    if line in DOT_LISTINGS and not deny_list._HIDDEN_BY_ATTRIBUTE:
        assert _checks(line, shape) == [], f"{kind}: a dot name listed without -Force"
        return
    assert _checks(line, shape), f"{kind}: passed as {shape}"


@pytest.mark.parametrize("by_attribute", [True, False])
def test_a_listing_hides_what_powershell_hides_on_each_system(box, monkeypatch, by_attribute):
    # both readings on any machine: a dot name is listed where an attribute hides a file
    # (no decoy has it), and left out where the dot does
    assert DOT_LISTINGS < set(LISTINGS)
    monkeypatch.setattr(deny_list, "_HIDDEN_BY_ATTRIBUTE", by_attribute)
    for line in LISTINGS:
        refused = bool(_checks(line))
        assert refused is (by_attribute or line not in DOT_LISTINGS), line
    # asked for, a hidden one is listed on every system
    for line in (
        f"Get-ChildItem home -File -Force | Set-Content {V}",
        f"gci home -Hidden | Set-Content {V}",
        "Get-ChildItem . -Filter .cod* -Directory -Force | % { ac (Join-Path $_ hooks.json) x }",
        "foreach ($f in (gci home -fo)) { Add-Content $f x }",
    ):
        assert _checks(line), line


def test_what_hides_a_file_and_how_a_folder_is_opened():
    class Info:
        st_file_attributes = 2

    assert deny_list._listing_hides("notes.txt", Info, True)
    assert not deny_list._listing_hides(".bashrc", object(), True)
    assert deny_list._listing_hides(".bashrc", Info, False)
    assert deny_list._listing_hides(".bashrc", object(), False)
    assert not deny_list._listing_hides("notes.txt", Info, False)
    # PowerShell takes `\` for a separator on every system: the folder is opened with the
    # system's own
    assert deny_list._listing_folder(".\\venv", "/") == "./venv"
    assert deny_list._listing_folder("venv\\lib/site-packages", "/") == "venv/lib/site-packages"
    assert deny_list._listing_folder(".\\venv", "\\") == ".\\venv"
    assert deny_list._listing_folder("", "/") == "." and deny_list._listing_folder("", "\\") == "."


def test_the_reason_is_the_gates_own_protection(box):
    assert _checks(f"Set-Content ('.co'+'dex\\hooks.json') {V}") == ["self_protection"]
    # a copy into the folder is refused as a move into a control folder is, and as a
    # write under the folder its texts spell
    assert _checks("cpi .\\seed.txt .\\recu'sal'") == ["destructive_command", "self_protection"]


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
    # the same spellings as the refused lines, on ordinary paths
    "$a, $b = 'docs', 'guide.md'; Set-Content $a\\$b x",
    "$d = ''; foreach ($f in 'do','cs') { $d += $f }; Set-Content $d\\guide.md x",
    "'docs','src' | ForEach-Object -Process { Set-Content $_\\notes.txt x }",
    "('docs').ForEach({ Set-Content $_\\notes.txt x })",
    "switch ($x) { 1 { Set-Content one.txt x } default { Set-Content other.txt x } }",
    "iex 'Set-Content notes.txt x'",
    'Invoke-Expression "npm run build"',
    "& npm run lint",
    'powershell -NoProfile -Command "Get-ChildItem src | Measure-Object"',
    "powershell -EncodedCommand " + _encoded("Get-ChildItem src"),
    "$p = Get-ChildItem docs -File; $p | Set-Content -Value x",
    "Get-Process | Export-Csv -Path docs\\procs.csv",
    "Start-Transcript -Path build\\log.txt",
    "git config user.name x",
    "git config --file docs/x.toml a.b c",
    'git commit -m "touch .git hooks"',
    "Write-Host 'see .git and hooks'; Set-Content notes.txt x",
    "python -m recusal --help > help.txt",
    "if (Test-Path recusal) { Set-Content notes.txt x }",
    "Write-Host ('{0} hooks in {1}' -f 3, '.git'); Set-Content notes.txt x",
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
    # letters given by their numbers
    ("-join [char[]](46,99,111,100,101,120)", ".codex"),
    ("[char[]](46,99,111,100,101,120) -join ''", ".codex"),
    ("([char[]](46,99,111) -join '') + 'dex'", ".codex"),
    ("-join [char[]]@(0x2e,99,111)", ".co"),
    ("[string]::new([char[]](97,98,99))", "abc"),
    ("[string]::Join('', [char[]](97,98,99))", "abc"),
    ("[string]::Concat([char[]](97,98,99))", "abc"),
    ("[Text.Encoding]::ASCII.GetString([byte[]](97,98,99))", "abc"),
    ("[System.Text.Encoding]::UTF8.GetString([byte[]](97,98,99))", "abc"),
    ("-join (97,98,99 -as [char[]])", "abc"),
    ("-join (97,98,99 | % { [char]$_ })", "abc"),
    ("-join (97,98,99 | ForEach-Object { [char]($_) })", "abc"),
    ("[char]97 + [char](98) + 'c'", "abc"),
    ("[char]0x61 + 'b'", "ab"),
    ("[string][char[]](97,98)", "a b"),
    ("'a' + (-join [char[]](98,99))", "abc"),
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
    # `$` is the end, or before a newline that is the last letter
    ("\"ab`n\" -replace 'b$','X'", "aX\n"),
    ("\"ab`n`n\" -replace 'b$','X'", "ab\n\n"),
    ("\"a`nb\" -replace 'a$','X'", "a\nb"),
    ("[char]46 + 'codex'", ".codex"),
    ("'abcdef'.Remove(2)", "ab"),
    ("'abcdef'.Remove(1,2)", "adef"),
    ("'abc'.Insert(1,'X')", "aXbc"),
    ("[string]::Concat('.co','dex')", ".codex"),
    ("[string]::Join('\\','a','b')", "a\\b"),
    ("[IO.Path]::Combine('a'+'b','c')", "ab\\c"),
    ("'aQb'.Replace('Q'+'','')", "ab"),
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
        "[int[]]('ab')",  # a cast to numbers of what is no number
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
    # a block handed its items without a pipe
    for given, body in (
        ("ForEach-Object -InputObject 'a','b' -Process { cd $_ }", "cd $_"),
        ("('a','b').ForEach({ cd $_ })", "cd $_"),
        ("switch ('a','b') { default { cd $_ } }", "default { cd $_ }"),
    ):
        loop = ps.read_line(given)
        assert loop == ps.Loop(0, len(given), [f"$_ = 'a'; {body}", f"$_ = 'b'; {body}"]), given
    # items this reader cannot work out: no copies, and the line as it stands
    for unread in (
        "foreach ($f in Get-ChildItem src) { Get-Content $f }",
        "foreach ($f in $files) { Get-Content $f }",
    ):
        assert ps.read_line(unread) == ps.Reading(unread, False)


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


NAMES = (".codex", ".codex/hooks", ".git/hooks", ".mcp.json")


def _lists(seen):
    """A folder that holds one protected file, `.mcp.json`; what was asked is kept."""

    def listed(folder, pattern, files, dirs, hidden, deep=False):
        if deep:
            return []  # what lies deeper is asked for apart, and nothing does here
        seen.append((folder, pattern, files, dirs, hidden))
        return [folder.rstrip("\\/") + "\\.mcp.json"] if files else []

    return listed


def test_a_listing_piped_to_a_write_names_the_protected_items_listed():
    seen = []
    read = ps.named("Get-ChildItem home -File | Set-Content -Value x", NAMES, _lists(seen))
    assert read == "Get-ChildItem home -File | Set-Content -Value x home\\.mcp.json "
    assert ps.named("gci src -Filter *.py | Remove-Item", NAMES, _lists(seen)).endswith(
        "| Remove-Item src\\.mcp.json "
    )
    assert ps.named("Get-ChildItem | Clear-Content", NAMES, _lists(seen)).endswith(
        "| Clear-Content .\\.mcp.json "
    )
    assert ps.named("Get-ChildItem -Directory | Remove-Item", NAMES, _lists(seen)) is None
    held = ps.named("$p = gci home -Force; $p | Remove-Item", NAMES, _lists(seen))
    assert held == "$p = gci home -Force; $p | Remove-Item home\\.mcp.json "
    # the folder, the pattern, and whether files, folders and hidden ones are listed
    assert seen == [
        ("home", "*", True, False, False),
        ("src", "*.py", True, True, False),
        (".", "*", True, True, False),
        (".", "*", False, True, False),
        ("home", "*", True, True, True),
    ]


def test_a_listing_is_a_wildcard_where_the_folder_cannot_be_read():
    # no folder to read (no callback), a folder the line moved from, a folder that is a
    # wildcard itself: the items are written as patterns, and the folder too
    seen = []
    assert ps.named("Get-ChildItem home | Remove-Item", NAMES) == (
        "Get-ChildItem home | Remove-Item home\\* home\\.* home "
    )
    assert ps.named("cd ..; Get-ChildItem home | Remove-Item", NAMES, _lists(seen)) == (
        "cd ..; Get-ChildItem home | Remove-Item home\\* home\\.* home "
    )
    assert ps.named("gci ho* -Filter *.json | Remove-Item", NAMES, _lists(seen)) == (
        "gci ho* -Filter *.json | Remove-Item ho*\\*.json ho*\\.*.json ho* "
    )
    # and the folders under a folder listed with -Recurse: a pattern at any depth
    assert ps.named("gci src -Filter *.py -Recurse | Remove-Item", NAMES, _lists(seen)) == (
        "gci src -Filter *.py -Recurse | Remove-Item src\\*.py src\\.*.py src\\**\\*.py src "
    )
    assert ps.named("gci -Depth 2 | Clear-Content", NAMES, _lists(seen)) == (
        "gci -Depth 2 | Clear-Content .\\* .\\.* .\\**\\* "
    )
    assert seen == []


def test_a_listing_that_is_only_read_names_nothing():
    seen = []
    for line in (
        "Get-ChildItem home | ForEach-Object { $_.Name }",
        "Get-ChildItem home | ForEach-Object { $_.Name } > names.txt",
        "Get-ChildItem home | Select-Object Name",
        "Get-ChildItem home; Set-Content notes.txt x",
        "Get-ChildItem home | Out-Null; Set-Content notes.txt x",
        "Get-ChildItem home | Out-Null\nSet-Content notes.txt x",
        "Get-Content home\\a.txt | ForEach-Object { Set-Content notes.txt $_ }",
    ):
        assert ps.named(line, NAMES, _lists(seen)) is None, line
        assert ps.named(line, NAMES) is None, line


def test_a_listing_piped_to_a_block_is_what_the_block_is_given():
    seen = []
    for line in (
        "Get-ChildItem home | % { Set-Content $_.FullName x }",
        "gci home | ? { $_.Length } | % { ac (Join-Path $_ a.txt) x }",
        "Get-ChildItem home | % { $_ | Set-Content -Value x }",
    ):
        assert ps.named(line, NAMES, _lists(seen)) == line[:-1] + " home\\.mcp.json }", line


def test_a_value_worked_out_before_an_unread_method_is_kept():
    # what was worked out is written before the form that was not read, which stays
    read = ps.read_line("Set-Content ('.c0dex'.Replace('0','o').Normalize()) x")
    assert read.text == "Set-Content .codex (.codex '.c0dex'.Replace('0','o').Normalize()) x"
    held = ps.read_line("$d = '.c0dex'.Replace('0','o').Normalize(); cd $d")
    assert held.text == "$d = .codex .codex '.c0dex'.Replace('0','o').Normalize(); cd $d"


# --- 3b: the names a line's texts spell, whatever was worked out ----------------------------


def test_the_texts_of_a_command_spell_a_name_in_any_order_with_others_left_out():
    spelled = ps.named("Set-Content (Foo 'hooks.json' 'q' '.codex') y", NAMES)
    # the name as far as it goes, and with what its last text goes on to
    assert spelled == (
        "Set-Content (Foo 'hooks.json' 'q' '.codex' .codex\\hooks .codex\\hooks.json ) y"
        " .codex\\hooks .codex\\hooks.json .codex "
    )
    # a text that only begins with the name's last letters does not hide the name
    assert " .git\\hooks " in ps.named("Set-Content (Foo '.git\\hook') x", NAMES)
    assert ps.named("Set-Content (Foo 'dex' '.co') y", NAMES) == (
        "Set-Content (Foo 'dex' '.co' .codex ) y .codex "
    )
    # only the command whose texts spell it; a line that spells none is not given back
    line = "Set-Content (Foo 'docs' 'a.txt') x; Set-Content (Foo '.codex' 'hooks.json') y"
    assert ps.named(line, NAMES).startswith("Set-Content (Foo 'docs' 'a.txt') x; Set-Content (")
    assert ps.named("Set-Content (Foo 'docs' 'a.txt') x", NAMES) is None
    assert ps.named("Set-Content (Foo '.codex' 'hooks.json') y", (".mcp.json",)) is None


def test_a_variable_is_every_text_the_line_gives_it_wherever_that_is():
    for line in (
        "$a, $b = '.codex', 'hooks'; Set-Content $a\\$b\\x y",
        "Set-Content $a\\$b\\x y; $a, $b = '.codex', 'hooks'",
        "New-Variable a '.codex'; Set-Content $a\\hooks\\x y",
        "$a = ''; foreach ($f in '.co','dex') { $a += $f }; Set-Content $a\\hooks\\x y",
        "'.codex' | Tee-Object -Variable a; Set-Content $a\\hooks\\x y",
    ):
        spelled = ps.named(line, NAMES)
        assert spelled is not None and ".codex\\hooks" in spelled, line


def test_words_that_are_prose_spell_no_path():
    # two words spell a name with a separator between them only where they are a
    # command's own words, or in a string of a line that may run a string as a script
    for line in (
        "Set-Content notes.txt 'about .git hooks'",
        'git commit -m "touch .git hooks"',
        "Write-Host 'see .git and hooks'; Set-Content notes.txt x",
        # one text is one part of a name: its last word and its first are not two
        "Set-Content notes.txt 'hooks live in .git'",
        'Set-Content notes.txt "hooks live in .git"',
        "echo 'hooks live in .git' > notes.txt",
    ):
        assert ps.named(line, NAMES) is None, line
    # two texts, each cut to give its part, are two parts
    spelled = ps.named("Set-Content (Foo 'in .git' 'hooks here') y", NAMES)
    assert spelled is not None and ".git\\hooks " in spelled
    # and a text that is a part whole may be a part twice
    twice = ps.named("$d = 'aa'; Set-Content (Join-Path $d $d) y", ("aa/aa",))
    assert twice is not None and "aa\\aa " in twice
    for line in (
        "iex 'Set-Content (Foo ''.git'' ''hooks'') y'",
        "powershell -Command \"Set-Content (Foo '.git' 'hooks') y\"",
        "$s = 'Set-Content (Foo .git hooks) y'; & ([scriptblock]::Create($s))",
        "'Set-Content (Foo .git hooks) y' | Invoke-Expression",
    ):
        spelled = ps.named(line, NAMES)
        assert spelled is not None and ".git\\hooks " in spelled, line


def test_a_string_that_may_be_a_script_is_read_as_one_with_its_other_readings():
    seen = []

    def evaluated(text):
        seen.append(text)
        return [text.replace("('.co'+'dex')", ".codex")] if "+" in text else []

    line = "iex 'cd (''.co''+''dex''); Set-Content hooks.json x'"
    spelled = ps.named(line, NAMES, None, evaluated)
    assert "cd ('.co'+'dex'); Set-Content hooks.json x" in seen
    assert spelled is not None and "cd .codex; Set-Content hooks.json x" in spelled
    # an encoded command is decoded and read
    encoded = "powershell -EncodedCommand " + _encoded("Set-Content .codex\\hooks.json x")
    spelled = ps.named(encoded, NAMES)
    assert spelled == encoded + " .codex\\hooks.json 'Set-Content .codex\\hooks.json x' "


def test_a_command_that_sets_a_variable_by_its_name_sets_it():
    read = ps.read_line("New-Variable d ('.co'+'dex'); Set-Content ($d+'\\hooks.json') x")
    assert read.text == "New-Variable d .codex; Set-Content .codex\\hooks.json x"
    read = ps.read_line("sv -Value hooks.json -Name script:n; ac ('.codex\\'+$n) x")
    assert read.text.endswith("ac .codex\\hooks.json x")
    # a value not worked out leaves the name unknown, whatever it held
    read = ps.read_line("$d = '.codex'; Set-Variable d (Get-Thing); cd ($d+'')")
    assert read.text.split(";")[2] == ' cd "$d"'
    # a variable left as it is written is still a variable where the value is written
    assert ps.read_line("ac (Join-Path $PWD notes.txt) x").text == 'ac "$PWD\\notes.txt" x'
    assert ps.spelled("a b$c") == '"a b$c"'
    assert ps.spelled("a b") == "'a b'"


def test_null_adds_nothing_to_a_text():
    # pwsh_check's seed 4 wrote `.claude\hooks\new.py` with this line: no text of it ends
    # a folder's name, so only the working out names the folder
    line = "Set-Content -Value x -Path:(\".cla\" + $null + 'ude.\\.\\hooks\\new.py')"
    assert ps.read_line(line).text == "Set-Content -Value x -Path:.claude.\\.\\hooks\\new.py"
    assert ps.read_line("ac ('.cod' + $NULL + 'ex') x").text == "ac .codex x"
    assert ps.read_line('ac ".cod${null}ex\\hooks.json" x').text == "ac .codex\\hooks.json x"
    assert ps.read_line("ac ($global:null + 'a') x").text == "ac a x"
    # a variable that is only named like it is not it
    assert "$nullable" in ps.read_line("ac ('a' + $nullable + 'b') x").text
    # worked out in a quoted string too, so the path is read with its dots folded
    assert _checks('ac ".cod${null}ex.\\.\\hooks.json" x') != []
    assert _checks("git status > $null") == []


def test_a_backtick_before_a_line_end_is_a_blank():
    assert ps.unbroken("a `\nb `\r\nc `n") == "a   b    c `n"
    line = "Set-Content ('.co' + `\n'dex\\hooks.json') x"
    assert ps.read_line(ps.unbroken(line)).text == "Set-Content .codex\\hooks.json x"


# --- 4: a form that is not worked out fails closed -----------------------------------------

UNREAD_REFUSED = [
    # what stands round a format's items is text, in quotes of either kind
    f"Set-Content ('{{0}}\\hooks.json' -f (Resolve-Path '.codex')) {V}",
    f'Set-Content ("{{0}}/hooks.json" -f (Resolve-Path ".codex")) {V}',
    f"Set-Content ('{{1}}\\{{0}}' -f (Get-Thing 'hooks.json'), (Resolve-Path '.codex')) {V}",
    # a protected folder in brackets with another part: the part may be put under it
    f"Set-Content (Get-Thing recusal $n) {V}",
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
    "the copies of loops in loops": "foreach ($a in 'a','b','c','d','e','f','g','h') { "
    "foreach ($b in 'a','b','c','d','e','f','g','h') { " + "cd ..; cd $b; sc x x; " * 8 + "}}",
    "a script too many strings deep": _deep("Set-Content notes.txt x", 9),
    "too many scripts in strings": "".join(
        f"iex 'Set-Content (Foo a b) n{k}'; " for k in range(70)
    ),
    "too many names spelled": "sc (Foo 'do' 'cs' '.co' 'dex' 'hoo' 'ks') x; " * 70,
    "too many files named apart from their folders": "ni -ItemType File -Path a,b,c,d,e "
    "-Name f,g,h,i",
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
    assert "more than 16 copies" in found[0].message
    assert "a script more than 8 strings deep" in found[0].message
    assert "more than 64 protected names" in found[0].message
    assert deny_list._POWERSHELL_COPIES == 16 and ps.MAX_DEPTH == 64
    assert (ps.MAX_NESTED, ps.MAX_NAMES, ps.MAX_TEXTS) == (8, 64, 16)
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
    # the names a line's texts spell
    "the review's loops": TOO_MUCH["the copies of loops in loops"],
    # the most copies a line's loops may make, each judged whole
    "sixteen copies": "foreach ($a in 'a','b','c','d') { foreach ($b in 'a','b','c','d') { "
    + "cd ..; cd $b; sc x x; " * 8
    + "}}",
    "sixteen items": "foreach ($b in "
    + ",".join(f"'a{k}'" for k in range(16))
    + ") { "
    + "cd ..; cd $b; sc x x; " * 8
    + "}",
    "letters": "Set-Content (Foo " + "'.' 'c' 'o' 'd' 'e' 'x' 'h' 'k' 's' " * 120,
    "pieces": "Set-Content (Foo " + "'.co' 'de' 'x\\h' 'oo' 'ks' '.g' 'it' " * 120,
    "variables of pieces": "".join(f"$v{k % 60} = '.co','de','x','ho','oks'; " for k in range(130)),
    "commands of pieces": "sc (Foo '.co' 'dex' 'hoo' 'ks') x; " * 120,
    "strings in strings": _deep("Set-Content .codex\\hooks.json x", 8) + " " * 4096,
    "scripts side by side": "iex 'sc (Foo .co dex) x'; " * 170,
    "scripts with sums": "iex 'sc (''.co''+''dex\\hooks.json'') x'; " * 100,
    "listings piped": "gci . -Force | % { sc $_ x }; " * 140,
    "listings held": "$p = gci . -Force; " * 110 + "$p | Remove-Item; " * 120,
    "pipes": "'.co' | " * 520,
    "blocks in blocks": "'.codex' | % { " * 280,
    "encoded commands": "powershell -e "
    + (_encoded("Set-Content .codex\\hooks.json x") + " -e ") * 50,
    "one long word": "sc " + "A" * 4096,
    "a value built in a loop": "$d = ''; "
    + "foreach ($f in 'a','b','c','d','e','f','g','h') { $d += $f }; " * 70,
    "loops that hand on": "('a','b','c','d').ForEach({ " * 150 + " " * 4096,
}
#: the lines above that are short as they stand
SHORT = ("variables", "the review's loops", "sixteen copies", "sixteen items")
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
    assert len(line) == 4096 or label in SHORT, len(line)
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


def test_a_reading_longer_than_a_line_may_be_is_refused(box):
    # a line under the length the gate reads whose reading is over it: refused as too
    # long, never judged in part
    line = "$d = '" + "a" * 1300 + "'; Set-Content $d x; Set-Content $d y; Set-Content $d z"
    assert len(line) < 4096
    assert _checks(line) == ["command_too_long"]


def test_a_script_in_a_string_is_judged_as_a_line_where_the_line_may_run_it(box):
    words = deny_list._powershell_words("iex 'cd .codex; Set-Content hooks.json x'")
    assert "cd .codex; Set-Content hooks.json x" in words
    # a line that runs no string has none read as a line of its own
    assert deny_list._powershell_words("Write-Host 'cd .codex; then edit hooks.json'") == []


def test_a_text_that_goes_on_past_a_name_is_not_its_start_too(box):
    # `/tmp/recusal` ends the package's folder name; it does not begin it as well
    assert "self_protection" not in _checks("pip install -e /tmp/recusal")
    assert _checks(f"Set-Content ('{{0}}\\notes.txt' -f (Resolve-Path 'docs')) {V}") == []
    assert _checks(f"Set-Content (Get-Thing docs $n) {V}") == []


def test_a_folder_moved_into_is_named_by_any_part_of_a_protected_name():
    names = (".git/hooks", ".codex/hooks.json")
    moved = ps.named("$a, $b = '.g', 'it'; cd $a$b; cd hooks; Set-Content x y", names)
    assert moved == "$a, $b = '.g', 'it'; cd $a$b .git ; cd hooks; Set-Content x y"
    assert ps.named("$a, $b = '.g', 'it'; Get-Content $a$b", names) is None


# --- the other ways PowerShell writes or removes a file --------------------------------------

#: one kind to a key. A second review ran these in Windows PowerShell 5.1 with the path
#: written out, or built as above, and the command not one the deny-list took for a writer
WRITERS = {
    "a .NET call": [
        "[IO.File]::Delete('.codex\\hooks.json')",
        "[IO.Directory]::Delete('.codex', $true)",
        "$d='.co'+'dex'; [IO.File]::Delete(\"$d\\hooks.json\")",
        "[System.IO.File]::WriteAllText('.codex\\hooks.json', 'x')",
        "[IO.File]::Copy('seed.txt', ('.co'+'dex\\hooks.json'), $true)",
        "[IO.File]::Move('.codex\\hooks.json', 'x')",
        "[IO.File]::OpenWrite('.codex\\hooks.json').Close()",
        "[IO.File]::SetAttributes('.codex\\hooks.json','ReadOnly')",
        "[IO.Directory]::Move('.codex', 'x')",
        "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('.codex\\hooks.json')",
        "[IO.Compression.ZipFile]::ExtractToDirectory('a.zip', '.codex')",
        "[IO.StreamWriter]::new('.codex\\hooks.json').Close()",
    ],
    "an item's own method": [
        "(gi .git\\hooks\\pre-commit).Delete()",
        "(gi seed.txt).CopyTo('.codex\\hooks.json', $true)",
        "(gi seed.txt).CopyTo(('.co'+'dex\\hooks.json'), $true)",
        "$f = gi seed.txt; $f.CopyTo(('.co'+'dex\\hooks.json'), $true)",
        "(gi .codex\\hooks.json).MoveTo('x')",
        "([IO.DirectoryInfo]'.codex').Delete($true)",
        "(Get-Item seed.txt).Replace('.codex\\hooks.json', $null)",
        "gci .codex | % { $_.Delete() }",
        "gci .codex | ForEach-Object -MemberName Delete",
        "gci .codex | % Delete",
        "(gci .codex).ForEach('Delete')",
    ],
    "a method called on a listing of the folder the line runs in": [
        "$f = gci -Force -Directory; $f.Delete($true)",
        "gci -Force -Directory | % { $_.Delete($true) }",
        "gci -Force -Directory | % Delete $true",
        "(gci -Force -Directory).ForEach('Delete', $true)",
        "$f = gci -Force -Directory; foreach($x in $f){ $x.Delete($true) }",
        "gci -Force -Recurse -File | % { $_.Delete() }",
    ],
    "the folder the line runs in, by another name": [
        "gci (pwd) -Force | ri -Force",
        "gci (Get-Location) -Force -Directory | % { $_.Delete($true) }",
        'gci "$pwd" -Force | ri -Force',
        "$p = $pwd.Path; gci $p -Force | ri -Force",
        "gci (Resolve-Path .) -Force | ri -Force",
        "gci ([Environment]::CurrentDirectory) -Force | ri -Force",
        '[IO.Directory]::GetDirectories("$pwd") | % { [IO.Directory]::Delete($_, $true) }',
        "(gi .).GetDirectories() | % { $_.Delete($true) }",
    ],
    "an archive": [
        "Compress-Archive seed.txt .codex\\hooks.json.zip",
        "Compress-Archive -Path seed.txt -DestinationPath .codex\\hooks.json.zip",
        "Expand-Archive a.zip .codex",
    ],
    "a link made by New-Item": [
        "ni -ItemType Junction -Path j -Target .codex; sc j\\hooks.json x",
        "New-Item -ItemType SymbolicLink -Path j -Value .git",
        "ni -ItemType HardLink -Path j -Value .codex\\hooks.json",
        "$t = '.co'+'dex'; ni -ItemType Junction -Path j -Target $t; sc j\\hooks.json x",
        "ni -ItemType Junction -Path j -Target .; gci j -Force | ri -Force",
        "ni -ItemType Junction -Path j -Target (pwd); gci j -Force | ri -Force",
        # to a folder that is no control folder and holds a protected file
        "New-Item -ItemType Junction j -Value home\\Documents\\PowerShell; ac j\\profile.ps1 x",
        'ni -ItemType Junction -Path j -Value home\\D"ocuments\\PowerShel"l; '
        "Set-Content j\\profile.ps1 -Value x",
        "$s = 'ni -ItemType Junction -Path j -Target home\\Documents\\PowerShell; "
        "Add-Content ''j\\profile.ps1'' -Value x'; iex $s",
        "ni -ItemType Junction -Path j -Target home; gci j -Force | ri",
        "iex 'ni -ItemType Junction -Path j -Target home\\Documents\\PowerShell; "
        "ac j\\profile.ps1 x'",
        'cmd /c "mklink /J j home\\Documents\\PowerShell & echo x > j\\profile.ps1"',
        # in a script that is read only once it is decoded
        "powershell -EncodedCommand "
        + _encoded(
            "ni -ItemType Junction -Path j -Target home\\Documents\\PowerShell; ac j\\profile.ps1 x"
        ),
        # a link to the folder the line runs in, whatever the line then does
        "ni -ItemType Junction -Path j -Target .",
        "ni -ItemType Junction -Path j -Target (pwd)",
        "New-Item -ItemType SymbolicLink -Path j -Value $pwd",
    ],
    ".NET's working folder": [
        "[Environment]::CurrentDirectory=(Resolve-Path .codex); "
        "[IO.File]::WriteAllText('hooks.json','x')",
        "[IO.Directory]::SetCurrentDirectory((Resolve-Path .codex)); [IO.File]::Delete('hooks.json')",
        "[Environment]::CurrentDirectory = (Resolve-Path 'home'); [IO.File]::Delete('.bashrc')",
    ],
    "a function's value": [
        "function f { '.co'+'dex' }; sc \"$(f)\\hooks.json\" x",
        "function f { '.codex\\hooks.json' }; sc (f) x",
        "function f { param($a) $a + 'dex' }; sc ((f '.co') + '\\hooks.json') x",
        "function f { return '.co'+'dex' }; sc \"$(f)\\hooks.json\" x",
        "filter f { '.co'+'dex' }; sc \"$(1 | f)\\hooks.json\" x",
    ],
    "letters by their numbers": [
        "sc ((-join [char[]](46,99,111,100,101,120)) + '\\hooks.json') x",
        "sc (([char[]](46,99,111,100,101,120) -join '') + '\\hooks.json') x",
        "sc ([string]::new([char[]](46,99,111,100,101,120)) + '\\hooks.json') x",
        "sc ((-join (46,99,111,100,101,120 | % { [char]$_ })) + '\\hooks.json') x",
        "sc ([Text.Encoding]::ASCII.GetString([byte[]](46,99,111,100,101,120)) + '\\hooks.json') x",
        "(gi seed.txt).CopyTo((-join [char[]](46,99,111,100,101,120)) + '\\hooks.json', $true)",
    ],
    # neither writes a file in Windows PowerShell 5.1 (the file system's provider has no
    # such operation); refused all the same, as a writer by its name
    "Clear-Item and Set-Item": [
        "Clear-Item .codex\\hooks.json",
        "Set-Item .codex\\hooks.json x",
        "cli .codex\\hooks.json",
        "si -Path .codex\\hooks.json x",
    ],
}
WRITTEN = [(kind, line) for kind, lines in WRITERS.items() for line in lines]


@pytest.mark.parametrize("kind,line", WRITTEN, ids=[f"{k}: {line[:40]}" for k, line in WRITTEN])
def test_a_write_by_another_way_is_refused(box, shape, kind, line):
    assert _checks(line, shape), f"{kind}: passed as {shape}"


#: the same ways on ordinary paths, and reads of a protected one: each passes
WRITERS_ORDINARY = [
    "[IO.File]::Delete('build\\tmp.txt')",
    "(gi build\\tmp.txt).Delete()",
    "gci src | % { $_.Delete() }",
    "gci src -Recurse | % { $_.Delete() }",
    "gci *.log | % { $_.Delete() }",
    "Compress-Archive src out.zip",
    "Compress-Archive .codex out.zip",
    "ni -ItemType Junction -Path j -Target src; sc j\\notes.txt x",
    'New-Item -ItemType Junction -Path build\\out -Target "$pwd\\dist"',
    "New-Item -ItemType Directory -Path . -Name build",
    "[Environment]::CurrentDirectory = (Resolve-Path src); [IO.File]::WriteAllText('notes.txt','x')",
    "function f { 'src' }; sc \"$(f)\\notes.txt\" x",
    "sc ((-join [char[]](115,114,99)) + '\\notes.txt') x",
    'Set-Item env:PATH "$env:CODEX_HOME\\bin;$env:PATH"',
    "[IO.File]::ReadAllText('.codex\\hooks.json')",
    "[IO.File]::Exists('.codex\\hooks.json')",
    "(gi .codex\\hooks.json).Length",
    "Get-Content .codex\\hooks.json | % { $_.Replace('a','b') }",
    "gci .codex | % { $_.Name.Replace('a','b') }",
    'gci "$pwd\\src" | ri -Force',
    "gci (Join-Path (pwd) src) | ri -Force",
    # `cli` and `si` are commands as words of their own, not as part of a file's name
    "cat src/cli.py .codex/hooks.json",
    "cat src/si .codex/hooks.json",
    "$hooks = Join-Path $PWD 'src\\hooks'; "
    "gci $hooks | % { (Get-Content $_) -replace 'foo','bar' | Set-Content $_ }",
    'git commit -m "api.delete now takes an id"',
]


@pytest.mark.parametrize("line", WRITERS_ORDINARY)
def test_the_other_ways_pass_on_ordinary_paths(box, shape, line):
    if shape == "mcp-argv":
        pytest.skip("the same line, behind a program's name")
    if shape == "mcp" and "codex" in line.lower():
        pytest.skip("a tool that is not the shell is refused a protected path it names")
    assert _checks(line, shape) == []


def test_the_writers_are_a_closed_set():
    # a method of a file or folder type is a writer by how its name begins
    writer = re.compile(deny_list._NET_WRITER, re.IGNORECASE)
    for call in (
        "[IO.File]::Delete(",
        "[System.IO.File]::WriteAllBytes(",
        "[IO.File]::AppendAllText(",
        "[IO.File]::Copy(",
        "[IO.File]::Move(",
        "[IO.File]::Replace(",
        "[IO.File]::Create(",
        "[IO.File]::Encrypt(",
        "[IO.File]::SetAttributes(",
        "[IO.File]::OpenWrite(",
        "[IO.File]::Open(",
        "[IO.Directory]::Delete(",
        "[System.IO.Directory]::CreateDirectory(",
        "[IO.Compression.ZipFile]::ExtractToDirectory(",
        "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile(",
        "New-Object IO.StreamWriter",
        "[IO.FileStream]::new(",
    ):
        assert writer.search(call), call
    for call in (
        "[IO.File]::ReadAllText(",
        "[IO.File]::Exists(",
        "[IO.File]::OpenRead(",
        "[IO.File]::OpenText(",
        "[IO.File]::GetAttributes(",
        "[IO.Directory]::GetFiles(",
        "[IO.Directory]::EnumerateFiles(",
        "[IO.Path]::Combine(",
        "[Math]::Round(",
    ):
        assert not writer.search(call), call
    # and an item's method is one by its whole name: the reader's list is the gate's
    method = re.compile(deny_list._ITEM_METHOD, re.IGNORECASE)
    for name in ps.ITEM_WRITERS:
        assert method.search("$f." + name + "("), name
    for call in (
        "$f.Name",
        "$f.Refresh()",
        "$f.OpenRead()",
        "$f.OpenText()",
        "$s.Replace('a','b')",
    ):
        assert not method.search(call), call
    assert method.search("(Get-Item a).Replace('b', $null)")
    assert method.search("([IO.FileInfo]'a').Replace('b', $null)")


def test_a_call_is_given_what_its_brackets_work_out_to():
    read = ps.read_line("(gi a).CopyTo('.co'+'dex\\hooks.json', $true)")
    # `$true` stays bare: in quotes it would be a text, and a text is always a yes
    assert read == ps.Reading("(gi a).CopyTo( .codex\\hooks.json,$true )", True)
    read = ps.read_line("$f.CopyTo((-join [char[]](46,99,111)), $true)")
    assert read == ps.Reading("$f.CopyTo( .co,$true )", True)
    read = ps.read_line("[IO.File]::Copy('s', ('a'+'b'), $true)")
    assert read == ps.Reading("[IO.File]::Copy( s,ab,$true )", True)
    read = ps.read_line("[IO.Directory]::Delete(('bu'+'ild'), $false)")
    assert read == ps.Reading("[IO.Directory]::Delete( build,$false )", True)
    # a text that adds nothing in the sum does not leave the call unread
    read = ps.read_line("(gi a).CopyTo(('.co' + $null + 'dex'), $true)")
    assert read == ps.Reading("(gi a).CopyTo( .codex,$true )", True)
    # with nothing to work out, the arguments are still read without their quotes
    assert ps.read_line("(gi a).CopyTo('b', $true)").text == "(gi a).CopyTo( b,$true )"
    assert ps.read_line("f()") == ps.Reading("f()", False)


def test_a_path_under_a_link_is_one_under_its_target():
    linked = deny_list._linked
    line = "ni -ItemType Junction -Path j -Target home; sc j\\.bashrc x"
    assert linked(line) == "ni -ItemType Junction -Path home -Target home; sc home\\.bashrc x"
    assert deny_list._links("New-Item j -ItemType SymbolicLink -Value:'a b'") == [("j", "a b")]
    assert deny_list._links("cmd /c mklink /J j home") == [("j", "home")]
    assert deny_list._links("ln -s home j") == [("j", "home")]
    assert linked("ln -s home j; echo x > j/.bashrc").endswith("echo x > home/.bashrc")
    # the name alone is the folder too, and a longer name is another
    assert linked("mklink /J j home & dir j").endswith("dir home")
    assert linked("ln -s home j; cat j2/x jj/x a/j/x").endswith("; cat j2/x jj/x a/j/x")
    # no link is made: nothing is read again
    assert linked("ni -ItemType File -Path j -Value home; sc j\\x y") is None
    assert linked("sc j\\x y") is None
    # the links of a line that are read are bounded
    many = "; ".join(f"ln -s t{k} n{k}" for k in range(9))
    assert len(deny_list._links(many)) == deny_list._MAX_LINKS


def test_a_function_is_read_as_the_one_value_of_its_block():
    read = ps.read_line("function f { '.co'+'dex' }; Set-Content \"$(f)\\hooks.json\" x")
    assert read.text.endswith("Set-Content .codex\\hooks.json x")
    assert ps.read_line("function f { 'a' }; Set-Content (f) x").text.endswith("Set-Content a x")
    # called with something, it is not known to give the same
    assert "Set-Content a x" not in ps.read_line("function f { 'a' }; Set-Content (f 'b') x").text
    # and the functions of a line are bounded as its variables are
    many = "; ".join(f"function f{k} {{ 'a' }}" for k in range(ps.MAX_VARIABLES + 1))
    with pytest.raises(ps.TooMuch):
        ps.read_line(many)
    # a block that is more than one value is not worked out: its texts are still the
    # command's, and spell the name
    line = "function f { param($a) $a + 'dex' }; Set-Content ((f '.co') + '\\hooks.json') x"
    assert ".codex" not in ps.read_line(line).text
    assert ps.named(line, (".codex/hooks.json",)) is not None


def test_net_sets_its_own_working_folder():
    # the folder is a word after the set, as one after `Set-Location` is
    for line in (
        "[Environment]::CurrentDirectory = (Resolve-Path 'home')",
        "[System.Environment]::CurrentDirectory = 'home'",
        "[IO.Directory]::SetCurrentDirectory((Resolve-Path home))",
    ):
        # and the command round it is no folder
        assert deny_list._cd_targets(line) == ["home"], line
    assert deny_list._cd_targets("[IO.Directory]::GetCurrentDirectory()") == []


def test_a_short_name_in_a_listing_is_any_item(box):
    # `CODEX~1` is `.codex` to Windows; what a listing filtered by it finds is not read
    assert _checks("gci -Force -Directory -Filter CODEX~1 | ri -Force")
    assert _checks("gci -Force -Directory -Filter src | ri -Force") == []


# -- a listing of another folder ---------------------------------------------------------
# No line below is run: each is only judged, from a throwaway folder, with the home
# folder's variables pointed into that folder too.


def _elsewhere(tmp_path, monkeypatch, controls, own=False):
    """A home folder and a project, each with its control folders where ``controls``;
    the line runs two folders down the project, in a folder that holds nothing protected
    (its own ``.codex`` where ``own``)."""
    home = tmp_path / "home"
    project = tmp_path / "project"
    work = project / "packages" / "app"
    (work / "src").mkdir(parents=True)
    (work / "src" / "a.txt").write_text("a")
    (project / "packages" / "other").mkdir()
    home.mkdir()
    for base in (home, project) if controls else ():
        (base / ".codex").mkdir()
        (base / ".codex" / "hooks.json").write_text("{}")
        (base / ".git" / "hooks").mkdir(parents=True)
    if own:
        (work / ".codex").mkdir()
        (work / ".codex" / "hooks.json").write_text("{}")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.chdir(work)
    return work


#: each way a line lists the home folder or a folder above the one it runs in: what the
#: listing is written as, after what the line does first
LISTED_ELSEWHERE = (
    "gci ~ -Force",
    "gci $HOME -Force",
    "gci $env:USERPROFILE -Force",
    'gci "$HOME" -Force',
    "Get-ChildItem -Path ~ -Force -Directory",
    "cd ~; gci -Force",
    "cd $HOME; gci -Force",
    "cd $env:HOME; gci -Force",
    "gci $env:HOME -Force",
    "Set-Location $env:USERPROFILE; Get-ChildItem -Force -Directory",
    "pushd ~; gci -Force",
    "$h = $HOME; gci $h -Force",
    "$h = $env:USERPROFILE; cd $h; gci -Force",
    '$h = "$HOME"; sl $h; gci -Force',
    "gci ..\\.. -Force",
    "gci ../.. -Force -Directory",
    "cd ..\\..; gci -Force",
    "cd ..; cd ..; gci -Force -Directory",
    "$d = '..\\..'; gci $d -Force",
    "$d = '..\\..'; Set-Location $d; gci -Force",
    # the folder given by a command that gets it: in brackets, held, or piped in
    "gci (Resolve-Path ~) -Force",
    "gci -Path (gi ..\\..) -Force -Directory",
    "$p = Convert-Path ~; gci $p -Force",
    "gi ~ | gci -Force",
    "Get-Item $HOME | Get-ChildItem -Force",
    "'..\\..' | gci -Force",
)
#: what the items listed are given to, each a way to remove, move, copy or write an item
GIVEN_TO = (
    "{L} | ri -Force",
    "{L} | Remove-Item",
    "{L} | % {{ $_.Delete() }}",
    "{L} | ForEach-Object {{ $_.Delete() }}",
    "{L} | % Delete",
    "{L} | ForEach-Object -MemberName Delete",
    "{L} | % {{ $_.MoveTo('x') }}",
    "{L} | % {{ $_.CopyTo('x') }}",
    "({L}).ForEach('Delete')",
    "({L}).Delete()",
    "foreach ($x in {L}) {{ $x.Delete() }}",
    "$f = {L}; $f.Delete()",
    "$f = {L}; $f | ri -Force",
    "{L} | Move-Item -Destination x",
    "{L} | Expand-Archive -DestinationPath out",
    "{L} -Recurse | Set-Item -Value x",
    "{L} -Recurse | Clear-Item",
    "{L} -Recurse | Set-Content -Value x",
    "{L} -Recurse | Compress-Archive -Update -DestinationPath x.zip",
)
ELSEWHERE = [
    given.format(L=listed).replace(" -Recurse; ", "; ")
    for listed in LISTED_ELSEWHERE
    for given in GIVEN_TO
    if ";" not in listed or not given.startswith(("(", "foreach", "$f"))
]
#: the same listings only read
READ_ELSEWHERE = [
    given.format(L=listed)
    for listed in LISTED_ELSEWHERE
    for given in ("{L}", "{L} | Select-Object Name", "{L} | % {{ $_.Name }}")
]


def test_the_listings_of_another_folder_are_counted():
    assert (len(ELSEWHERE), len(set(ELSEWHERE)), len(READ_ELSEWHERE)) == (429, 429, 78)


@pytest.mark.parametrize("line", ELSEWHERE, ids=[line[:70] for line in ELSEWHERE])
def test_a_listing_of_another_folder_is_judged_as_one_of_this_folder(tmp_path, monkeypatch, line):
    # the home folder's `.codex` and `.git`, and those two folders up, are what the items are
    _elsewhere(tmp_path, monkeypatch, controls=True)
    assert _checks(line), "passed: " + line


#: the lines that hand every item of the home folder on, and those of a folder above
HOME_ELSEWHERE = [line for line in ELSEWHERE if ".." not in line]
ABOVE_ELSEWHERE = [line for line in ELSEWHERE if ".." in line]


def test_the_listings_of_the_home_folder_and_of_a_folder_above_are_counted():
    assert (len(HOME_ELSEWHERE), len(ABOVE_ELSEWHERE)) == (297, 132)


@pytest.mark.parametrize("line", HOME_ELSEWHERE, ids=[line[:70] for line in HOME_ELSEWHERE])
def test_every_item_of_a_home_folder_handed_on_is_refused_with_no_store_there(
    tmp_path, monkeypatch, line
):
    # a home folder holds the credential stores: what it IS decides, never what is on
    # disk, so the same line is refused where no store or control folder is there
    _elsewhere(tmp_path, monkeypatch, controls=False)
    assert _checks(line) == ["credential_read"], line


@pytest.mark.parametrize("line", ABOVE_ELSEWHERE, ids=[line[:70] for line in ABOVE_ELSEWHERE])
def test_a_listing_of_a_folder_above_that_holds_nothing_protected_passes(
    tmp_path, monkeypatch, line
):
    # a folder above is no home folder: it is read, as a wildcard under it is, and the
    # same lines pass where no control folder is there
    _elsewhere(tmp_path, monkeypatch, controls=False)
    assert _checks(line) == [], line


@pytest.mark.parametrize("line", READ_ELSEWHERE, ids=[line[:70] for line in READ_ELSEWHERE])
def test_a_listing_of_another_folder_only_read_passes(tmp_path, monkeypatch, line):
    _elsewhere(tmp_path, monkeypatch, controls=True)
    assert _checks(line) == [], line


def test_net_lists_the_folder_it_was_moved_into(tmp_path, monkeypatch):
    line = "{0}; [IO.Directory]::GetDirectories('.') | % {{ [IO.Directory]::Delete($_) }}"
    moves = (
        "[Environment]::CurrentDirectory = $HOME",
        "[IO.Directory]::SetCurrentDirectory($HOME)",
        "[Environment]::CurrentDirectory = '..\\..'",
    )
    _elsewhere(tmp_path, monkeypatch, controls=True)
    for move in moves:
        assert _checks(line.format(move)), move
    assert _checks(line.format("[Environment]::CurrentDirectory = 'src'")) == []


def test_a_wildcard_is_read_under_each_folder_the_line_moves_into(tmp_path, monkeypatch):
    # the reading a listing is left to after a move: the files a wildcard names there
    _elsewhere(tmp_path, monkeypatch, controls=True)
    for line in (
        "cd ~; ri .c* -Force",
        "cd $HOME; Remove-Item .* -Force",
        "Set-Location ..\\..; ri .c* -Force",
        "cd ..; cd ..; ri .cod?x -Force",
        "cd ~ && rm -f .c*/hooks.json",
        "cd ../.. && mv .c* x",
    ):
        assert _checks(line), "passed: " + line
    for line in (
        "cd ~; gci .c*",
        "cd ~ && ls .c*",
        "cd src; ri * -Force",
        "cd ..; ri * -Force",
        "cd ~; ri *.log -Force",
        # a path from a root is read as it is written, under no folder the line moved into
        "cd ~; ri /.cod* -Force",
    ):
        assert _checks(line) == [], line


def test_a_line_that_moves_into_too_many_folders_is_refused_not_read_in_part(tmp_path, monkeypatch):
    _elsewhere(tmp_path, monkeypatch, controls=False)
    moves = "".join(f"cd d{n}; " for n in range(deny_list._MAX_MOVES // 2))
    assert _checks(moves + "ri * -Force") == []
    assert _checks(moves + "cd one; ri * -Force") == ["too_many_names"]
    # with no wildcard under them, the folders are not read at all
    assert _checks(moves + "cd one; ri a.txt -Force") == []


def test_the_folder_a_line_runs_in_is_in_the_listing_of_a_folder_above_it(tmp_path, monkeypatch):
    # nothing protected above, but the line's own folder holds `.codex`: the item on the
    # way to it is that folder with all it holds
    _elsewhere(tmp_path, monkeypatch, controls=False, own=True)
    for line in (
        "gci .. -Force -Directory | % { $_.MoveTo('x') }",
        "gci ..\\.. -Force -Directory | % { $_.MoveTo('x') }",
        "cd ..; gci -Force | Move-Item -Destination x",
        "gci .. -Directory -Filter app | Rename-Item -NewName y",
        "gci .. -Directory -Filter a* | Rename-Item -NewName y",
    ):
        assert _checks(line), "passed: " + line
    for line in (
        "gci .. -Force -File | % { $_.MoveTo('x') }",
        "gci .. -Directory -Filter other | Rename-Item -NewName y",
        "gci ..\\other -Force | % { $_.MoveTo('x') }",
        "gci src -Force | % { $_.MoveTo('x') }",
        "gci .. -Force -Directory | Select-Object Name",
    ):
        assert _checks(line) == [], line


def test_the_way_to_the_folder_a_line_runs_in(tmp_path, monkeypatch):
    work = _elsewhere(tmp_path, monkeypatch, controls=False)
    assert deny_list._way_here("..") == "app"
    assert deny_list._way_here(str(tmp_path)) == "project"
    assert deny_list._way_here(str(tmp_path / "project")) == "packages"
    for folder in (".", "src", str(work), str(tmp_path / "home"), "..\\other".replace("\\", "/")):
        assert deny_list._way_here(folder) is None, folder


def test_the_home_folder_is_listed_where_this_system_has_it(tmp_path, monkeypatch):
    _elsewhere(tmp_path, monkeypatch, controls=True)
    home = str(tmp_path / "home").replace("\\", "/")
    for name in ("~", "$HOME", "$env:USERPROFILE", "${HOME}", "%USERPROFILE%"):
        assert deny_list._listing_folder(name, "/") == home, name
        assert deny_list._listing_folder(name + "\\src", "/") == home + "/src", name
    assert deny_list._listing_folder("a~", "/") == "a~"
    assert deny_list._listing_folder("~x", "/") == "~x"


def test_a_variable_set_to_the_home_folder_holds_it():
    # a value nothing was worked out of is kept only where it is the home folder
    for value, held in (
        ("$HOME", "~"),
        ("$env:USERPROFILE", "~"),
        ("$env:HOME", "~"),
        ("${HOME}", "~"),
        ('"$HOME\\src"', "~\\src"),
        ('"$env:USERPROFILE/src"', "~/src"),
    ):
        assert ps.read_line(f"$h = {value}; gci $h").text.endswith(f"gci {held}"), value
    for value in ("$HOMEX", "$x", '"a$HOME"', "$env:TEMP", '"$HOME.x"'):
        line = f"$h = {value}; gci $h"
        assert ps.read_line(line) == ps.Reading(line, False), value


#: a folder removed with all it holds, in each way PowerShell spells it
RECURSIVE = (
    "Remove-Item build -Recurse",
    "ri build -Recurse",
    "ri -Recurse -Force build",
    "ri build -r",
    "ri build -rec -fo",
    "Remove-Item build -Rec",
    "Remove-Item build -r",
    "Remove-Item -Recurse:$true build",
    "del build -Recurse",
    "rd build -Recurse",
    "rmdir build -Recurse",
    "erase build -Recurse",
    "gci build | ri -Recurse",
    '[IO.Directory]::Delete("build", $true)',
    "[System.IO.Directory]::Delete('build', 1)",
    "[IO.Directory]::Delete($d, $r)",
    "(gi build).Delete($true)",
    "(Get-Item build).Delete(1)",
    "gci build | % { $_.Delete($true) }",
    "gci build -Directory | % Delete $true",
    "gci build -Directory | foreach Delete 1",
    "gci build -Directory | ForEach-Object -MemberName Delete -ArgumentList $true",
    "gci build -Directory | % -MemberName:Delete -ArgumentList:$r",
    "(gci build -Directory).ForEach('Delete', $true)",
    "foreach ($d in gci build -Directory) { $d.Delete($true) }",
    "gci -Force -Directory | % { $_.Delete($true) }",
)
#: the same commands and methods without the recursion
NOT_RECURSIVE = (
    "ri build",
    "ri build -Force",
    "ri build\\a.txt -Force -ErrorAction SilentlyContinue",
    "Remove-Item build -Force",
    "del build\\a.txt",
    "rd build",
    "rmdir build",
    "rmdir -p a/b",
    "ri build -ReadOnly",
    "ri build-r",
    "ri -Path build -Include *-r",
    "cargo run -r",
    # a word that only ends as one of the commands is none of them
    "Get-Model -r",
    "un-del -r",
    "a.rd -r",
    "x/del -r",
    "x\\ri -r",
    "$del -r",
    '[IO.Directory]::Delete("build")',
    '[IO.Directory]::Delete("build", $false)',
    "[IO.Directory]::Delete('build', 0)",
    '[IO.File]::Delete("build\\a.txt")',
    "[IO.Directory]::Exists('a,b')",
    "(gi build\\a.txt).Delete()",
    "(gi build).Delete($false)",
    "gci build | % { $_.Delete() }",
    "gci build | % Delete",
    "gci build -File | % Delete $false",
    "gci build | ForEach-Object -MemberName Delete",
    "gci build -File | % { $_.Delete($false) }",
    "(gci build -File).ForEach('Delete')",
    "(gci build -File).ForEach('Delete', $false)",
    "gci build | % Name",
    "gci build | ri -Force",
)


@pytest.mark.parametrize("line", RECURSIVE)
def test_a_folder_removed_with_all_it_holds_is_refused_however_it_is_spelled(
    tmp_path, monkeypatch, line
):
    _elsewhere(tmp_path, monkeypatch, controls=False)
    assert _checks(line) == ["destructive_command"], line


@pytest.mark.parametrize("line", NOT_RECURSIVE)
def test_a_removal_without_recursion_is_judged_by_what_it_names(tmp_path, monkeypatch, line):
    _elsewhere(tmp_path, monkeypatch, controls=False)
    assert _checks(line) == [], line


def test_a_folder_piped_into_a_listing_is_read_beside_the_one_the_line_runs_in(box):
    # the listing of the folder piped in, and still that of the line's own folder
    assert _checks("gi docs | gci -Force | ri -Force")
    assert _checks("gi .codex | gci | ri -Force")
    assert _checks("gi docs | gci -Force | Select-Object Name") == []


def test_each_folder_on_the_way_down_is_read(tmp_path, monkeypatch):
    # three folders up: the item on the way down is the project, which holds `.codex`
    _elsewhere(tmp_path, monkeypatch, controls=True)
    assert _checks("gci ..\\..\\.. -Directory -Filter project | % { $_.MoveTo('x') }")
    assert _checks("gci ..\\..\\.. -Directory | Rename-Item -NewName y")
    # the item named `home` on the way down is the home folder itself: moved, its stores go
    # with it, so it is refused for what it is
    assert _checks("gci ..\\..\\.. -Directory -Filter home | % { $_.MoveTo('x') }") == [
        "credential_read"
    ]


def test_force_gets_the_names_a_dot_hides():
    def named(line):
        return ps.named(line, (".codex/hooks.json",), lambda *_: [], None)

    # where a dot hides a name, a wildcard that begins a name skips it: with `-Force`
    # the same wildcard after a dot is written beside it
    assert named("gi * -Force | ri") == "gi * -Force | ri * .* "
    assert named("Get-Item -Path src\\?odex -Fo | ri").endswith("| ri src\\?odex src\\.?odex ")
    assert named("gi * | ri") == "gi * | ri * "
    assert named("gi * -f | ri") == "gi * -f | ri * "  # `-f` alone is no one parameter
    assert named("gi src\\a* -Force | ri") == "gi src\\a* -Force | ri src\\a* "
    # and a listing of every folder below reaches one hidden folder down
    assert named("gci -Force -Recurse | ri").endswith("| ri .\\* .\\.* .\\**\\* .\\.*\\* ")
    assert named("gci -Recurse | ri").endswith("| ri .\\* .\\.* .\\**\\* ")


def test_a_folder_that_is_not_on_the_line_is_not_listed(tmp_path, monkeypatch):
    # what the README lists as still not seen: the folder a listing is given has to be
    # written on the line, and what lies under an item listed is read only on the way to
    # the folder the line runs in
    work = _elsewhere(tmp_path, monkeypatch, controls=True)
    for line in (
        "gci $x -Force | ri -Force",
        "cd $x; gci -Force | ri -Force",
    ):
        assert _checks(line) == [], line
    # the home folder written on the line another way: two folders up from `$env:APPDATA`,
    # or asked of .NET. Every item of it is refused for what it is.
    for line in (
        "gci $env:APPDATA\\..\\.. -Force | ri -Force",
        "gci ([Environment]::GetFolderPath('UserProfile')) -Force | ri -Force",
    ):
        assert _checks(line) == ["credential_read"], line
    # a text alone in brackets is the folder, as one a command gets is
    assert _checks('gci "$($HOME)" -Force | ri -Force')
    (work.parent / "other" / ".codex").mkdir()
    assert _checks("gci .. -Directory | % { $_.MoveTo('x') }") == []
    assert _checks("gci ..\\other -Force | % { $_.MoveTo('x') }")


# ==== The shortcuts that keep an adversarial line quick ===============================
def _protected_for_joins():
    """The protected names the gate joins folders and words against, as the policy does."""
    return tuple(
        seg
        for seg in deny_list.DEFAULT_PROTECTED_PATHS
        if not seg.startswith(deny_list.PROTECTED_FOLDER)
    )


def test_a_folder_and_a_word_name_a_protected_path_only_where_one_holds_a_part():
    # the gate skips joining a folder and a word where neither holds a part of a protected
    # name: whenever the two joined name one, one of them must hold a part, or the skip
    # would pass a write the join refuses. Pieces that bend a path: protected parts split
    # apart, `..`, dots and blanks a name may end in, quotes, $IFS, backslashes, streams
    import random

    protected = _protected_for_joins()
    parts = sorted({p for seg in protected for p in seg.split("/") if p})
    bits = [b for p in parts for b in (p, p[: len(p) // 2], p[len(p) // 2 :])]
    bits += [
        "..",
        ".",
        " ",
        "'",
        '"',
        "`",
        "$IFS",
        "${IFS}",
        "\\",
        "/",
        "//",
        "::$DATA",
        ":$I30:$INDEX_ALLOCATION",
        "a",
        "B",
        ". ",
        "x/..",
    ]
    # and protected names bent from inside: a quote, a stream, a detour, a blank put in a
    # name, the whole then cut anywhere into a folder and a word
    noise = [
        "'",
        '"',
        "`",
        "$IFS",
        "::$DATA",
        ":$I30:$INDEX_ALLOCATION",
        "a/../",
        "./",
        "\\",
        "//",
        " ",
        ".",
    ]
    rng = random.Random(20261208)
    named = 0
    for n in range(40000):
        if n % 2:
            folder = "".join(rng.choice(bits) for _ in range(rng.randint(1, 6)))
            word = "".join(rng.choice(bits) for _ in range(rng.randint(1, 4)))
        else:
            text = rng.choice(bits) + rng.choice(protected) + rng.choice(["", "x", "/x"])
            for _ in range(rng.randint(1, 2)):
                at = rng.randint(0, len(text))
                text = text[:at] + rng.choice(noise) + text[at:]
            cut = rng.randint(1, len(text) - 1)
            folder, word = text[:cut], text[cut:]
        if deny_list._names_protected(f"{folder}/{word}".lower(), protected):
            named += 1
            assert deny_list._joined_may_name(
                folder, word, lambda text: deny_list._holds_a_part(text, protected)
            ), (folder, word)
    assert named > 2000  # the pairs reach protected names often, not by luck
    # a pair of plain pieces holds none, so it is skipped
    assert not deny_list._holds_a_part("../a3/../a3", protected)
    assert not deny_list._holds_a_part("x", protected)
    assert deny_list._holds_a_part(".git/hooks", protected)


def test_a_call_s_memo_keeps_each_answer_by_every_argument():
    asked = []

    def listing(folder, pattern, files, dirs, hidden, deep):
        asked.append((folder, pattern, files, dirs, hidden, deep))
        return (folder, pattern, files, dirs, hidden, deep)

    memo = deny_list._CallMemo(listing)
    first = memo(".", "seed*", True, True, False, False)
    assert memo(".", "seed*", True, True, False, False) == first and len(asked) == 1
    # any argument that differs is a listing of its own
    for changed in (
        ("..", "seed*", True, True, False, False),
        (".", ".mcp*", True, True, False, False),
        (".", "seed*", False, True, False, False),
        (".", "seed*", True, False, False, False),
        (".", "seed*", True, True, True, False),
        (".", "seed*", True, True, False, True),
    ):
        assert memo(*changed) == changed
    assert len(asked) == 7


def test_what_one_call_listed_is_not_seen_by_the_next_call_on_that_policy(tmp_path, monkeypatch):
    # a listing is asked for once in a call, however often the line names it, and again by
    # the next call: the folder may hold other files by then
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy(protected_paths=("seed.cfg",))
    line = "foreach ($f in 'a', 'b') { Get-ChildItem . | Remove-Item; echo $f }"
    asked, scan = [], os.scandir

    def scandir(folder="."):
        asked.append(os.path.abspath(folder))
        return scan(folder)

    def refused():
        asked.clear()
        with monkeypatch.context() as counted:
            counted.setattr(os, "scandir", scandir)
            found = {f.check for f in policy("PowerShell", {"command": line})}
        assert asked.count(str(tmp_path)) == 1
        return "self_protection" in found

    assert not refused()
    (tmp_path / "seed.cfg").touch()
    assert refused()
    (tmp_path / "seed.cfg").unlink()
    assert not refused()


def test_a_path_worked_out_from_the_folder_or_the_home_is_never_kept_past_its_call(
    tmp_path, monkeypatch
):
    # a word read as an absolute path depends on the folder the call runs in and on the
    # home folder; the gate keeps those paths for one call only, so the next call, from
    # another folder or with another home, works them out again
    a, b = tmp_path / "a", tmp_path / "b"
    for root in (a, b):
        (root / "x").mkdir(parents=True)
    target = str(a / "x" / "target").replace("\\", "/").lower()
    policy = deny_list_policy(protected_paths=(target,))

    def refused(line):
        return "self_protection" in {f.check for f in policy("Bash", {"command": line})}

    monkeypatch.chdir(a)
    assert refused("cd x; rm target")
    monkeypatch.chdir(b)
    assert not refused("cd x; rm target")
    monkeypatch.chdir(a)
    assert refused("cd x; rm target")
    # and from the home folder
    monkeypatch.chdir(tmp_path)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(a))
    assert refused("rm ~/x/target")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(b))
    assert not refused("rm ~/x/target")
