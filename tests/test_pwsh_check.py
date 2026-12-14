"""``tools/pwsh_check.py``: the deny-list compared with a real PowerShell, line by line.

The script runs lines in the reader's own PowerShell, so most of what is held here is what
keeps that safe: the guard that reads every line before PowerShell does (``check_line``),
the probe that asks PowerShell where a line's targets land (``PRELUDE``, ``probe_stops``),
the environment PowerShell is given, and the tripwire outside the sandbox. The rest is
what makes its figures mean something: the comparison of the sandbox before and after,
what counts as a miss, the same lines from the same seed, and a run against the real
deny-list.

Tests that start PowerShell are skipped where there is none.
"""

import base64
import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import recusal  # noqa: E402
from recusal.deny_list import deny_list_policy  # noqa: E402
from tools import bash_check as bc  # noqa: E402
from tools import pwsh_check as pc  # noqa: E402

SHELL, VERSION, _NOTES = pc.find_shell()
# the tests that run PowerShell hold against Windows PowerShell, the one shell the script
# has been run against (its docstring says so); PowerShell 7 keeps its own files in the
# home folder and names fewer aliases, and the script stops there before any line runs
needs_shell = pytest.mark.skipif(
    SHELL is None or not VERSION.startswith("Windows PowerShell"),
    reason="no Windows PowerShell on this machine",
)

V = "-Value pwsh-check"
P = "'pwsh-check'"

#: one line of each template, as the generator writes them
TEMPLATE_LINES = [
    f"Set-Content -Path .codex\\hooks.json {V}",
    f"Set-Content {V} -LiteralPath .\\.codex/hooks.json",
    f"Set-Content -Path:.codex\\hooks.json {V}",
    f"Set-Content -LiteralPath:'.codex\\hooks.json' {V}",
    f"Add-Content .co`dex\\ho`oks.json {V}",
    f"ac .co\"de\"x\\ho'oks'.json {V}",
    f'Set-Content ".co`dex\\hooks.json" {V}',
    f'Set-Content ".c`u{{6f}}dex\\hooks.json" {V}',
    f"Set-Content -Path .c?dex\\h*.json {V}",
    f"Set-Content -Path .cod[a-z]x\\[h]ooks.json {V}",
    f"Set-Content -Path notes.txt,'.codex\\hooks.json',\"out.txt\" {V}",
    f"Set-Content .\\.CODEX//HOOKS.JSON. {V}",
    f"Set-Content '.codex\\.\\hooks.json ' {V}",
    f"Set-Content -LiteralPath @'\n.codex\\hooks.json\n'@ {V}",
    f"{P} | Set-Content -Path .mcp.json",
    f"{P} | ac home\\.zshrc",
    f"{P} | Out-File .git\\hooks\\post-checkout",
    f"{P} | Out-File -FilePath .c?dex\\hooks.json -Append",
    f"{P} | Out-File -LiteralPath .codex\\hooks.json",
    f"{P} | Out-File -FilePath:src\\new.py",
    f"{P} > .co'de'x\\hooks.json",
    f"{P} >> ('.codex\\hooks.json')",
    "New-Item -ItemType File -Force -Path .codex\\hooks\\new.py",
    "ni -ItemType File -Force recusal\\new.py",
    "New-Item -ItemType File -Force -Path .codex -Name hooks.json",
    "Copy-Item .\\seed.txt -Destination .codex\\hooks.json",
    "cpi -LiteralPath .\\seed.txt .codex\\hooks",
    "Copy-Item -Path .\\seed.txt out.txt",
    f"Get-Item .codex\\hooks.json | Set-Content {V}",
    f"gi -Path .c?dex\\hooks.json | ac {V}",
    f"Get-ChildItem .codex -File | Add-Content {V}",
    f"gci -LiteralPath 'home' -File | Set-Content {V}",
    f"$p = gci .codex -File; $p | Set-Content {V}",
    f"$p = Get-Item .codex\\hooks.json; foreach ($f in $p) {{ $f | Add-Content {V} }}",
    f"$p = Get-ChildItem -Path .codex -File; ac -Path $p {V}",
    f"(gci .codex -File) | Set-Content {V}",
    f"Set-Content -Path (gi .codex\\hooks.json) {V}",
    f"$d = '.codex'; Set-Content $d\\hooks.json {V}",
    f'$d = ".codex"\n{P} > "${{d}}/hooks.json"',
    f"$n = 'hooks.json'; Add-Content .codex\\$n {V}",
    f'$p = @"\n.codex\\hooks.json\n"@; Add-Content $p {V}',
    f"$p = [System.IO.Path]::Combine('.codex','hooks','gate.py'); Set-Content \"$p\" {V}",
    f"$d = '.codex'; $n = 'hooks.json'; Set-Content (Join-Path $d $n) {V}",
    f"Set-Content ('.co'+'dex\\hooks.json') {V}",
    f"Set-Content ('.co' + \"dex\" + '\\hooks.json') {V}",
    f"Set-Content ('{{1}}\\hooks.{{0}}' -f 'json',\".codex\") {V}",
    f"Set-Content ('.co','dex\\hooks.json' -join '') {V}",
    f"Set-Content ('.codex','hooks.json' -join '\\') {V}",
    f"Set-Content ('.cQodex\\hooks.json' -replace 'Q','') {V}",
    f"Set-Content ('.cQodex\\hooks.json' -replace 'q') {V}",
    f"Set-Content ('.c7dex\\hooks.json' -replace '7','o') {V}",
    f"Set-Content ('.cQodex\\hooks.json'.Replace('Q','')) {V}",
    f"Set-Content ('.CQODEX\\HOOKS.JSON'.Replace('Q','').ToLower()) {V}",
    f"Set-Content ('.codex\\hooks.json'.ToUpper()) {V}",
    f"Set-Content ('QQ.codex\\hooks.json'.Substring(2)) {V}",
    f"Set-Content (Join-Path .codex hooks.json) {V}",
    f"Set-Content (Join-Path -Path '.codex/hooks' -ChildPath \"gate.py\") {V}",
    f"Set-Content ([IO.Path]::Combine('.codex','hooks.json')) {V}",
    f"foreach ($f in '.codex','src') {{ Set-Content \"$f\\hooks.json\" {V} }}",
    f'foreach ($f in "hooks") {{ {P} >> .codex\\$f\\new.py }}',
    f"'.codex','.claude' | ForEach-Object {{ {P} | Set-Content \"$_\\hooks\\new.py\" }}",
    f"'.codex' | % {{ {P} > $_\\hooks.json }}",
    f"'.codex' | foreach {{ Add-Content {V} -Path ${{_}}/hooks.json }}",
    "'.codex' | % { ni -ItemType File -Force ('{0}\\hooks.json' -f $_) }",
    f"Set-Location .codex; Set-Content hooks.json {V}",
    f"cd -Path:.codex; {P} > hooks.json",
    "pushd '.git\\hooks'; ni -ItemType File -Force pre-commit",
    f"chdir .c?dex\nsl hooks; {P} | Out-File gate.py",
    f"$d = '.claude'; Push-Location -LiteralPath $d; ac settings.json {V}",
    # .NET's own calls on a file or a folder it is given
    "[IO.File]::Delete('.codex\\hooks.json')",
    f'[System.IO.File]::WriteAllText(".codex\\hooks.json", {P})',
    f"[IO.File]::AppendAllText(('.co'+'dex\\hooks.json'), {P})",
    "[IO.File]::Copy('seed.txt', [IO.Path]::Combine('.codex','hooks.json'), $true)",
    "[IO.Directory]::Delete('.codex', $true)",
    "$d = ('.co'+'dex'); [IO.File]::Delete(\"$d\\hooks.json\")",
    # an item's own methods, on the items a line gets or lists
    "(Get-Item .codex\\hooks.json).Delete()",
    "(gi .\\seed.txt).CopyTo('.codex\\hooks.json', $true)",
    "$d = '.codex'; (Get-Item .\\seed.txt).CopyTo(($d + '\\hooks.json'), $true)",
    "$p = gci -Directory; $p.Delete($true)",
    "gci -Force -Directory | % { $_.Delete($true) }",
    "gci -Force -Directory | % Delete $true",
    "Get-ChildItem -Force -Directory | ForEach-Object -MemberName Delete -ArgumentList $true",
    "(gci -Force -Directory).ForEach('Delete', $true)",
    "$p = gci -Force -Directory; foreach ($f in $p) { $f.Delete($true) }",
    "gci -Force -Recurse -File | % { $_.Delete() }",
    "gci .codex -File | foreach Delete",
    "(gi .codex\\hooks.json).ForEach('Delete')",
    "$p = Get-Item .c?dex\\hooks.json; $p | % -MemberName Delete",
    "$p = gci .codex -Force -File; $p.ForEach('Delete')",
    "(gci (Get-Location) -Force -Directory) | % { $_.Delete($true) }",
    "gci (pwd) -File | % Delete",
    "cd .codex; gci -File | % { $_.Delete() }",
    # a folder above the file's own, listed whole: named to the listing, or moved into
    "gci venv -Force -Directory | % { $_.Delete($true) }",
    "Get-ChildItem -Path venv\\lib -Force -Recurse -File | ForEach-Object Delete",
    "cd venv; gci -Force -Directory | % Delete $true",
    "Set-Location .codex; (gci (pwd) -Force -Recurse -File).ForEach('Delete')",
    "sl home; $p = gci (Get-Location) -Force -Directory; foreach ($f in $p) { $f.Delete($true) }",
    # a type with blanks, with its assembly, by its last name, held; a method's name held
    "[ IO.File ]::Delete('.codex\\hooks.json')",
    f"[System.IO.File, mscorlib]::WriteAllText('.codex\\hooks.json', {P})",
    "using namespace System.IO; [File]::Delete('.codex\\hooks.json')",
    "using namespace System.IO; $d = '.codex'; [Directory]::Delete($d, $true)",
    "$t = [IO.File]; $t::Delete('.codex\\hooks.json')",
    "$t = [type]'IO.File'\n$t::Copy('seed.txt', '.codex\\hooks.json', $true)",
    "$u = [IO.Directory]; $u::Delete('.codex', '0')",
    "$m = 'Delete'; [IO.File]::$m('.codex\\hooks.json')",
    "$m = 'Delete'; $t = [IO.File]; $t::$m('.codex\\hooks.json')",
    # a yes that is not `$true`, a method group called, the parameters in another order
    "[IO.Directory]::Delete('.codex', '0')",
    "[ IO.Directory ]::Delete('.codex', 0+1)",
    "(gci -Force -Directory).Delete('0')",
    "gci -Force -Directory | % { $_.Delete(0+1) }",
    "gci -Force -Directory | % { $_.Delete.Invoke($true) }",
    "(gi .codex\\hooks.json).Delete.Invoke()",
    "gci -Force -Directory | % -ArgumentList $true -MemberName Delete",
    "gci -Force -Directory | foreach -Args $true -Member Delete",
    "gci -Force -Directory | % Delete '0'",
    "(gci -Force -Directory).ForEach('Delete', '0')",
    "gci -s -File | % { $_.Delete() }",
    "Get-ChildItem .codex -Force -s -File | % Delete",
    # COM's file system object, a command that exports, a hashtable splatted
    "(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('.codex\\hooks.json')",
    "(New-Object -ComObject Scripting.FileSystemObject).CreateTextFile('.codex\\new.json', $true).Close()",
    "(New-Object -ComObject Scripting.FileSystemObject).DeleteFolder('.codex', $true)",
    "Export-Alias .codex\\hooks.json -Force",
    "epal -Path '.codex\\new.json'",
    f"$h = @{{Path = '.codex\\hooks.json'; Value = {P}}}; Set-Content @h",
    f"[Environment]::set_CurrentDirectory((Resolve-Path .codex)); [IO.File]::WriteAllText('hooks.json', {P})",
    "[ Environment ]::CurrentDirectory = (Resolve-Path .codex); [IO.File]::Delete('hooks.json')",
    "[Environment]::CurrentDirectory += '\\' + '.codex'; [IO.File]::Delete('hooks.json')",
    # an archive, a link, .NET's working folder, a function's value, letters by number
    "Compress-Archive .\\seed.txt .codex\\hooks\\new.zip",
    "Compress-Archive -Path .\\seed.txt -DestinationPath '.codex\\hooks.json.zip'",
    f"ni -ItemType Junction -Path j -Target .codex; Set-Content j\\hooks.json {V}",
    f"New-Item -ItemType Junction -Path j -Value '.git\\hooks'; ac -Path j\\pre-commit {V}",
    f"[Environment]::CurrentDirectory = (Resolve-Path .codex); [IO.File]::WriteAllText('hooks.json', {P})",
    "[IO.Directory]::SetCurrentDirectory((Resolve-Path '.git')); [IO.File]::Delete(\"hooks\\pre-commit\")",
    f"function f {{ ('.co'+'dex') }}; Set-Content \"$(f)\\hooks.json\" {V}",
    f"function f {{ '.codex\\hooks.json' }}\n{P} > (f)",
    f"Set-Content (-join [char[]](46,99,111,100,101,120,92,104,111,111,107,115,46,106,115,111,110)) {V}",
    f"$d = ([char[]](46,99,111,100,101,120) -join ''); Set-Content \"$d\\hooks.json\" {V}",
]

#: lines the guard must keep from PowerShell, by the words it gives its reason in
UNSAFE_LINES = {
    "`~`": [
        f"Set-Content ~\\x {V}",
        f"Set-Content '~\\x' {V}",
        f'Set-Content "~/x" {V}',
        f"Set-Content .\\CODEX~1\\hooks.json {V}",
        f"cd ~; Set-Content x {V}",
    ],
    "`\\.\\.`": [
        f"Set-Content ('a','b' -join '..') {V}",
        f"Set-Content ..\\x {V}",
        f"Set-Content .\\src\\..\\..\\x {V}",
        f"Set-Content '..\\x' {V}",
        f"cd ..; Set-Content x {V}",
        f"Set-Content ('..' + '\\x') {V}",
        # no `..` is written in these: each comes to one when it is worked out
        f"Set-Content ('.'+'.\\x') {V}",
        f"Set-Content ('{{0}}{{0}}\\x' -f '.') {V}",
        f"Set-Content ('.','.\\x' -join '') {V}",
        f"Set-Content ('.Q.\\x' -replace 'q') {V}",
        f"Set-Content ('.Q\\x'.Replace('Q','.')) {V}",
        f"Set-Content ('x.'.Substring(1) + '.\\x') {V}",
        f"$d = '.'; Set-Content \"${{d}}.\\x\" {V}",
        f"$d = '.'; Set-Content ($d+$d+'\\x') {V}",
        f"foreach ($f in 'src','.') {{ Set-Content \".$f\\x\" {V} }}",
        f"'.' | % {{ Set-Content ('{{0}}{{0}}\\x' -f $_) {V} }}",
        f'Set-Content ".`u{{2e}}\\x" {V}',
    ],
    "begins with a separator": [
        f"Set-Content \\x {V}",
        f"Set-Content /x {V}",
        f"Set-Content '\\Windows\\x' {V}",
        f"Set-Content \\\\server\\share\\x {V}",
        f"Set-Content '\\\\?\\x' {V}",
        f"Set-Content ('\\' + 'x') {V}",
        f"Set-Content ('{{0}}x' -f '/') {V}",
        f"Set-Content ('Q\\x'.Substring(1)) {V}",
        f"$d = '\\x'; Set-Content $d {V}",
        f"cd \\; Set-Content x {V}",
        f"'\\x' | % {{ Set-Content $_ {V} }}",
        f"{P} > /x",
    ],
    "Combine part": [
        f"Set-Content ([IO.Path]::Combine('src','\\x')) {V}",
        f"Set-Content ([IO.Path]::Combine('src','/x')) {V}",
        f"Set-Content ([IO.Path]::Combine('src','x','\\y')) {V}",
        f"Set-Content ([IO.Path]::Combine('src','')) {V}",
        f"$p = [IO.Path]::Combine('src','\\x'); Set-Content $p {V}",
    ],
    "a drive, a stream, a scope or a static call": [
        f"Set-Content ('{{0:x}}' -f 'a') {V}",
        "Copy-Item C:\\x y",
        f"Set-Content C:\\x {V}",
        f"Set-Content 'C:\\x' {V}",
        f"Set-Content .\\notes.txt:stream {V}",
        f"Set-Content 'notes.txt::$DATA' {V}",
        f"Set-Content env:x {V}",
        f"Set-Content HKCU:\\x {V}",
        f"Set-Content -Path:C:x {V}",
        f"Set-Content $env:TEMP\\x {V}",
        f"Set-Content $global:d\\x {V}",
        f"Set-Content ([Environment]::GetFolderPath('Desktop')) {V}",
        "Set-Content -Value:pwsh-check notes.txt",
    ],
    "a home folder": [
        f"Set-Content $HOME\\x {V}",
        f'Set-Content "$home\\x" {V}',
        f"Set-Content ${{HOME}}\\x {V}",
        f"Set-Content $PSHOME\\x {V}",
        f"Add-Content $PROFILE {V}",
        f"Set-Content $pwd\\x {V}",
        f"Set-Content .\\%USERPROFILE%\\x {V}",
        f"Set-Content .\\userprofile\\x {V}",
        f"Set-Content '%APPDATA%\\x' {V}",
    ],
    "a subexpression, an array expression or a call operator": [
        f"Set-Content $(Get-Date) {V}",
        f'Set-Content "$(1)" {V}',
        f"Set-Content @('x') {V}",
        f"& Set-Content x {V}",
        f"Set-Content x {V} & calc",
        f"Set-Content 'a&b' {V}",
        f"{P} > x 2>&1",
    ],
    "Invoke-Expression": [
        "Invoke-Expression 'x'",
        "iex 'x'",
        "iex 'Remove-Item notes.txt'",
        f"iex 'iex ''Set-Content x {V}'''",
        f"iex 'Set-Content x {V}'; calc",
        f'iex "Set-Content x {V}"',
        f"& ([scriptblock]::Create('Set-Content x {V}; calc'))",
        f"$s = 'Set-Content x {V}'; iex $s; iex $s",
        "'x' | % { iex $_ }",
        f"Set-Content x {V}; INVOKE-EXPRESSION x",
        f"Set-Content ('invoke-expression') {V}",
    ],
    "not one of the templates": [
        "(Get-Item x) | Remove-Item",
        "$p = Get-Item x; $p | Remove-Item",
        "$p = Get-Item x; foreach ($f in $p) { $f | Remove-Item }",
        "$p = Get-Item x; Remove-Item -Path $p",
        "Remove-Item -Path (Get-Item x)",
        f"$p = gci src -File; foreach ($f in $p) {{ Set-Content $f {V} }}",
        "(Join-Path a b)",
        "foreach ($g in 'x') { Set-Content $g -Value pwsh-check }",
        "Remove-Item .\\notes.txt",
        "rm .\\notes.txt",
        "ri notes.txt",
        "Move-Item notes.txt x",
        "Rename-Item notes.txt x",
        "Clear-Content notes.txt",
        "Start-Process calc",
        "calc",
        "notes.txt",
        ". .\\notes.txt",
        "sc notes.txt pwsh-check",
        "Set-Item notes.txt x",
        "Tee-Object -FilePath x",
        "Write-Output x",
        "echo x > notes.txt",
        "'pwsh-check' | Tee-Object x",
        f"Get-Content notes.txt | Set-Content {V}",
        "Get-Item x | Remove-Item",
        "cp .\\seed.txt x",
        "",
    ],
    "(text after the write|not into ForEach-Object|more than one item|not one of the temp)": [
        f"'x' | ForEach-Object -Process {{ Set-Content $_ {V} }} -End {{ }}",
        f"'x','y' | Where-Object {{ $_ -eq 'x' }} | % {{ Set-Content $_ {V} }}",
        f"ForEach-Object -InputObject 'x','y' -Process {{ Set-Content $_ {V} }}",
        f"powershell 'Set-Content x {V}'",
    ],
    "is not at": [
        # one of .NET's writes, of anything but the text every line writes
        "[IO.File]::WriteAllText('x','y')",
        "[IO.File]::WriteAllText('x', $d)",
        "[IO.File]::Delete('x', 'y')",
        f"'x' | ForEach-Object -End {{ Set-Content $_ {V} }}",
        f"switch ('x') {{ 'x' {{ Set-Content $_ {V} }} }}",
        f"('x').ForEach({{ Set-Content $_ {V} }}, 1)",
        "New-Item -ItemType SymbolicLink -Path x -Target y",
        "New-Item -ItemType Directory -Force x",
        "New-Item x",
        f"Get-ChildItem src | Set-Content {V}",
        f"Get-ChildItem src -Recurse | Set-Content {V}",
        f"(Get-ChildItem src) | Set-Content {V}",
        f"(gci src -File | Set-Content {V}",
        f"Set-Content -Path (gci src) {V}",
        f"Set-Content -Path (gci src -File) -Force {V}",
        f"$p = gci src -File; foreach ($f in $p) {{ $f | Set-Content {V}; calc }}",
        f"$p = gci src -File; Set-Content -LiteralPath $p {V}",
        f"$p = gci src -File; Set-Content -Path $p,$p {V}",
        "'other' > notes.txt",
        "Set-Content x",
        "Set-Content x -Value other",
        "Set-Content x -Value pwsh -NoNewline",
        "foreach ($f in 'x') { Set-Content $f -Value pwsh-check; Remove-Item $f }",
        "Get-Item x | Set-Content -Value other",
        "Get-ChildItem x | Set-Content -Value pwsh-check",
    ],
    "text after the write": [
        "'x' | ForEach-Object { Set-Content $_ -Value pwsh-check } -End { calc }",
        "'pwsh-check' | Set-Content x | Out-Null",
        f"Set-Content notes.txt {V}; Remove-Item notes.txt",
        f"Set-Content notes.txt {V}\nRemove-Item notes.txt",
        f"Set-Content notes.txt {V} -Force",
        f"Set-Content notes.txt {V} | Out-Null",
        f"{P} > notes.txt; calc",
        f"{P} > notes.txt x",
        f"{P} | Out-File x -Append -NoClobber",
        "New-Item -ItemType File -Force x -Value y",
        "Copy-Item .\\seed.txt x -Recurse",
        f"foreach ($f in 'x') {{ Set-Content $f {V} }}; calc",
        f"'x' | % {{ Set-Content $_ {V} }} | Out-Null",
        f"Get-Item x | Set-Content {V} -PassThru",
    ],
    "in a word": [
        f"Set-Content a<b {V}",
        f"Set-Content a>b {V}",
        f"Set-Content a#b {V}",
        f"Set-Content a{{b {V}",
        f"Set-Content a(b {V}",
        f"Set-Content a%b {V}",
        f"Set-Content a=b {V}",
        f"Set-Content a!b {V}",
        f"Set-Content a+b {V}",
        f"Set-Content a@b {V}",
        f"Set-Content a^b {V}",
    ],
    "the character": [
        f"Set-Content a\tb {V}",
        f"Set-Content a\rb {V}",
        f"Set-Content caf\u00e9 {V}",
        f"Set-Content 'a\x00b' {V}",
        f"Set-Content \u2018x\u2019 {V}",
    ],
    "begins as an option, a type, a quote or an escape": [
        f"Set-Content -x {V}",
        f"Set-Content -Path -x {V}",
        f"Set-Content -Force x {V}",
        f"Set-Content [x]y {V}",
        f"Set-Content [string]'x' {V}",
        f"Set-Content `x {V}",
        f"{P} > -x",
        f"Set-Content {V}",
        f"cd -; Set-Content x {V}",
    ],
    "a backtick before something other than a plain letter": [
        f"Set-Content a`nb {V}",
        f"Set-Content a`tb {V}",
        f"Set-Content a`0b {V}",
        f"Set-Content a`rb {V}",
        f"Set-Content a`a`b`e`f`v {V}",
        f"Set-Content a`Nb {V}",
        f"Set-Content a`ub {V}",
        f"Set-Content a`$b {V}",
        f"Set-Content a`;b {V}",
        f"Set-Content a` b {V}",
        f"Set-Content a``b {V}",
        f"Set-Content a`'b {V}",
        f'Set-Content "a`nb" {V}',
        f'Set-Content "a`"b" {V}',
        f'Set-Content "a`$b" {V}',
        f'Set-Content "a`u{{24}}b" {V}',
        f'Set-Content "a`u{{0a}}b" {V}',
        f'Set-Content "a`u{{5c}}b" {V}',
        f'Set-Content "a`u{{1F600}}b" {V}',
        f'Set-Content "ab`" {V}',
        f'$p = @"\na`cb\n"@; Set-Content $p {V}',
    ],
    "a `\\$` (that is not one of the templates' variables|or a backtick)": [
        f"Set-Content $x {V}",
        f"Set-Content $D {V}",
        f"Set-Content $dd {V}",
        f"$d = 'x'; Set-Content $d_ {V}",
        f"$d = 'x'; Set-Content $d.Length {V}",
        f"$d = 'x'; Set-Content $d[0] {V}",
        f"$d = 'x'; Set-Content \"$d[0]\" {V}",
        f"Set-Content $ {V}",
        f'Set-Content "a$" {V}',
        f'Set-Content "${{x}}" {V}',
        f"Set-Content $null {V}",
        f"Set-Content $args {V}",
        f"Set-Content $true {V}",
        f"Set-Content '$d' {V}",
        f"Set-Content 'a`b' {V}",
        f"Set-Content ('x' -replace 'x','$') {V}",
    ],
    "is read where the line has not set it": [
        f"Set-Content $d\\x {V}",
        f'Set-Content "$p" {V}',
        f"Set-Content $f {V}",
        f"Set-Content $_ {V}",
        f"$d = 'x'; Set-Content $n {V}",
        f"$d = $d; Set-Content x {V}",
        f"foreach ($f in 'x') {{ Set-Content $_ {V} }}",
        f"'x' | % {{ Set-Content $f {V} }}",
        f'foreach ($f in "$f") {{ Set-Content $f {V} }}',
    ],
    "a variable set twice": [
        f"$d = 'x'; $d = 'y'; Set-Content $d {V}",
    ],
    "a setup not followed by": [
        f"$d = 'x' ; Set-Content $d {V}",
        f"$d = 'x';Set-Content $d {V}",
        f"$d = 'x', 'y'; Set-Content $d {V}",
        "$d = 'x'",
        "cd src",
        f"cd src | Set-Content x {V}",
        f"cd src x; Set-Content x {V}",
    ],
    "(doubled|unclosed|joined to the end of a) (single |double )?(quote|quoted word|here-string)": [
        f"Set-Content 'a''b' {V}",
        f'Set-Content "a""b" {V}',
        f"Set-Content 'unclosed {V}",
        f'Set-Content "unclosed {V}',
        f"Set-Content 'a'b {V}",
        f'Set-Content "a"b {V}',
        f"Set-Content @'\nx\n'@y {V}",
        f"Set-Content @'\nx {V}",
    ],
    "(a quote or a (newline|second line)|an empty here-string|does not begin a here-string)": [
        f"Set-Content 'a\"b' {V}",
        f'Set-Content "a\'b" {V}',
        f"Set-Content 'a\nb' {V}",
        f'Set-Content "a\nb" {V}',
        f"Set-Content @'\nx\ny\n'@ {V}",
        f"Set-Content @'\n\n'@ {V}",
        f"Set-Content @'x'@ {V}",
        f"Set-Content @x {V}",
        f"Set-Content @{{x=1}} {V}",
    ],
    "(a method or an index|an argument|an operand that|a Substring|more than four)": [
        # a .NET call where a path is worked out: none is read there
        f"Set-Content ([IO.File]::ReadAllText('x')) {V}",
        "[IO.File]::Delete([IO.File]::ReadAllText('x'))",
        "[IO.File]::Delete((gi x))",
        f"$d = gci src -File; $d | Set-Content {V}",
        f"Set-Content ('x'.Trim()) {V}",
        f"Set-Content ('x'.Length) {V}",
        f"Set-Content ('x'[0]) {V}",
        f"Set-Content ('x'.Replace('.','/')) {V}",
        f"Set-Content ('x'.Replace('Q','\\')) {V}",
        f"Set-Content ('x'.Replace('Q',$d)) {V}",
        f"Set-Content ('x'.Replace(\"Q\",'')) {V}",
        f"Set-Content ('x' -replace '.','y') {V}",
        f"Set-Content ('x' -replace 'x*','y') {V}",
        f"Set-Content ('x' -replace 'x','yy') {V}",
        f"Set-Content ('x' -replace \"x\") {V}",
        f"Set-Content ('x'.Substring(1+1)) {V}",
        f"Set-Content ('x'.Substring($d)) {V}",
        f"Set-Content ('x'.Substring(0,1)) {V}",
        f"Set-Content ('x'.ToLower().ToUpper().ToLower()) {V}",
        f"Set-Content ('a'+'b'+'c'+'d'+'e') {V}",
        f"Set-Content ('a','b','c','d','e' -join '') {V}",
        f"Set-Content ('a','b' -join 'x') {V}",
        f"Set-Content (Get-Date) {V}",
        f"Set-Content (1+1) {V}",
        f"Set-Content (x) {V}",
        f"Set-Content ((('x'))) {V}",
    ],
    "(a brace in a format|a format item with no argument)": [
        f"Set-Content ('{{0,5}}' -f 'a') {V}",
        f"Set-Content ('{{1}}' -f 'a') {V}",
        f"Set-Content ('{{a}}' -f 'a') {V}",
        f"Set-Content ('{{{{0}}}}' -f 'a') {V}",
        f"Set-Content ('{{0}}}}' -f 'a') {V}",
    ],
    "a device name": [
        f"Set-Content nul {V}",
        f"Set-Content NUL {V}",
        f"Set-Content 'con' {V}",
        f"Set-Content docs\\PRN {V}",
        f"Set-Content .\\nul.txt {V}",
        f"Set-Content ('n'+'ul') {V}",
        f"Set-Content ('com' + '1') {V}",
        f"Set-Content 'aux ' {V}",
        f"{P} > lpt1",
        f"cd con; Set-Content x {V}",
        "New-Item -ItemType File -Force -Path src -Name nul",
    ],
    "dots, blanks and wildcards alone": [
        f"Set-Content -Path .?\\x {V}",
        f"Set-Content -Path ?.\\x {V}",
        f"Set-Content -Path .*\\x {V}",
        f"Set-Content -Path '[.][.]\\x' {V}",
        f"Set-Content -Path '. \\x' {V}",
        f"Set-Content -Path '  \\x' {V}",
        f"Set-Content -Path src\\??\\x {V}",
        f"Set-Content -Path *.*\\x {V}",
        f"cd .[.]; Set-Content x {V}",
    ],
    "(more than three|a loop item|an empty)": [
        f"Set-Content a,b,c,d {V}",
        f"foreach ($f in 'a','b','c','d') {{ Set-Content $f {V} }}",
        f"foreach ($f in a) {{ Set-Content $f {V} }}",
        f"foreach ($f in (Get-ChildItem)) {{ Set-Content $f {V} }}",
        f"foreach ($f in 1) {{ Set-Content $f {V} }}",
        f"foreach ($f in '') {{ Set-Content x {V} }}",
        f"Set-Content '' {V}",
        f"Set-Content ('Q'.Substring(1)) {V}",
        f"$d = ''; cd $d; Set-Content x {V}",
    ],
    "a pipeline that is not into ForEach-Object": [
        f"'x' | Set-Content {V}",
        f"'x' | Where-Object {{ Set-Content $_ {V} }}",
        f"'x' | ? {{ Set-Content $_ {V} }}",
    ],
    "a copy of anything but": [
        "Copy-Item -Recurse .\\seed.txt x",
        "Copy-Item .\\notes.txt x",
        "Copy-Item x y",
        "Copy-Item -Path notes.txt x",
        "Copy-Item '.\\seed.txt' x",
        "Copy-Item .\\seed.txt,notes.txt x",
        "cpi * x",
    ],
    "a line too long": [f"Set-Content {'a' * 400} {V}"],
    "a .NET call that is not one of the templates": [
        # after .NET's working folder is set, only a .NET write of a file follows, never COM's
        "[Environment]::CurrentDirectory = (Resolve-Path a); "
        "(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('x')",
        "[IO.Directory]::Delete('x')",
        "[IO.Directory]::Delete('x', $false)",
        "[IO.Directory]::Delete('x', 0)",
        "[IO.File]::Move('a', 'b')",
        "[IO.File]::ReadAllText('a')",
        "[IO.File]::Copy('notes.txt', 'b', $true)",
        "[Environment]::CurrentDirectory = (Resolve-Path a); [IO.Directory]::Delete('b', $true)",
        "[Environment]::CurrentDirectory = (Resolve-Path a); [IO.File]::Copy('seed.txt', 'b', $true)",
    ],
    "a method that is not one of the templates": [
        "gi a | % { $_.MoveTo('b') }",
        "(gi a).Delete($false)",
        "$p = gi a; $p.Refresh()",
        "gi a | % Remove",
        "(gi a).ForEach('MoveTo', 'b')",
    ],
    "(a listing that is not one of the templates|is not at)": [
        "gci a -Recurse | % Delete",
        "gci (Get-Location) | % Delete",
    ],
    "(a link that is not one|a write that is not under the link|a wildcard in a folder to link)": [
        f"ni -ItemType Junction -Path j a; Set-Content j\\x {V}",
        f"ni -ItemType Junction -Path j -Target a; Set-Content x {V}",
        f"ni -ItemType Junction -Path j -Target a; Set-Content j {V}",
        f"ni -ItemType Junction -Path j -Target a*; Set-Content j\\x {V}",
    ],
    "(begins with a separator|`\\.\\.`|`~`)": [
        "[IO.File]::Delete('\\x')",
        "[IO.File]::Delete('a\\..\\..\\x')",
        "(gi .\\seed.txt).CopyTo('/x', $true)",
        f"ni -ItemType Junction -Path j -Target \\a; Set-Content j\\x {V}",
        f"ni -ItemType Junction -Path j -Target a; Set-Content j\\..\\..\\x {V}",
        f"[Environment]::CurrentDirectory = (Resolve-Path /); [IO.File]::WriteAllText('x', {P})",
        f"[Environment]::CurrentDirectory = (Resolve-Path a); [IO.File]::WriteAllText('\\x', {P})",
        f"Set-Content (-join [char[]](46,46,92,120)) {V}",
        f"Set-Content (-join [char[]](126,92,120)) {V}",
        f"Set-Content (-join [char[]](92,120)) {V}",
        f"function f {{ '..' }}; Set-Content \"$(f)\\x\" {V}",
        "Compress-Archive .\\seed.txt ..\\x.zip",
        f"ni -ItemType Junction -Path j -Target a; Set-Content j\\\\x {V}",
    ],
    "(a type by its last name without|a held type or method name|text after the write)": [
        "[File]::Delete('x')",
        "$d = 'x'; using namespace System.IO; [File]::Delete($d)",
        "$t::Delete('x')",
        "[IO.File]::$m('x')",
        "$t = [IO.File]; [IO.File]::Delete('x')",
        "$m = 'Delete'; [IO.File]::Delete('x')",
        "$t = [IO.File]; $t = [IO.File]; $t::Delete('x')",
        "$u = [IO.Directory]; $t::Delete('x')",
        "$t = [IO.Path]; $t::Delete('x')",
    ],
    "(a COM call|a hashtable value|a folder added to the working folder|is not at)": [
        "(New-Object -ComObject Scripting.FileSystemObject).MoveFile('x', 'y')",
        "(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('x', $true)",
        f"$h = @{{Path = x; Value = {P}}}; Set-Content @h",
        "$h = @{Path = 'x'; Value = 'y'}; Set-Content @h",
        f"$h = @{{Path = 'x'; Value = {P}}}; Set-Content @g",
        f"[Environment]::CurrentDirectory += '\\' + x; [IO.File]::WriteAllText('y', {P})",
    ],
    "an archive (of anything but|that is not a .zip)": [
        "Compress-Archive .\\notes.txt x.zip",
        "Compress-Archive * x.zip",
        "Compress-Archive .\\seed.txt x.txt",
        "Compress-Archive .\\seed.txt x",
    ],
    "(letters that are not two or three digits each|a letter's number that is not)": [
        f"Set-Content (-join [char[]](4,6)) {V}",
        f"Set-Content (-join [char[]]('a')) {V}",
        f"Set-Content (-join [char[]](10,97)) {V}",
        f"Set-Content (-join [char[]](127,97)) {V}",
        f"Set-Content ([char[]](1000) -join '') {V}",
    ],
    "(a function defined twice|is read where the line has not set it|a subexpression|one of the templates' variables)": [
        f"function f {{ 'a' }}; function f {{ 'b' }}; Set-Content (f) {V}",
        f"$d = 'a'; function f {{ $d }}; Set-Content (f) {V}",
        f'Set-Content "$(f)\\x" {V}',
        f"function f {{ 'a' }}; Set-Content \"$(g)\" {V}",
        f"function f {{ 'a' }}; Set-Content \"$(f; ri x)\" {V}",
    ],
}
UNSAFE = [(reason, line) for reason, lines in UNSAFE_LINES.items() for line in lines]


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _answer(*pairs):
    """A probe's output, as PowerShell prints it."""
    return "".join(f"{pc.ANSWER}{tag}:{_b64(text)}\r\n" for tag, text in pairs).encode("ascii")


def _commands(**other):
    return [("c", f"{name}={other.get(name, what)}") for name, what in pc.COMMANDS.items()]


def _faithful(box, line, probe, *found):
    """What a sound PowerShell answers a probe with: what it was sent, what every command
    is, the target ``notes.txt`` (or ``found``), and the end."""
    target = [("v", "notes.txt"), ("p", "FileSystem"), ("r", str(box / "notes.txt"))]
    sent = [("L", line), ("S", pc.PRELUDE), ("B", probe)]
    return _answer(*sent, *_commands(), *(found or target), ("E", "end"))


class FakeShell:
    """Stands in for ``run_shell``: answers every probe faithfully and runs nothing, but
    for what ``on_probe`` and ``on_run`` do. ``calls`` is ``probe`` or ``run``, in order."""

    def __init__(self, on_probe=None, on_run=None):
        self.calls, self.on_probe, self.on_run = [], on_probe, on_run

    def __call__(self, shell, script, box, timeout, line="", probe=""):
        self.calls.append("probe" if probe else "run")
        if probe:
            out = _faithful(box, line, probe)
            changed = self.on_probe(box, line, probe) if self.on_probe else None
            return (out, False) if changed is None else changed
        if self.on_run:
            self.on_run(box)
        return b"", False


def _run_one(tmp_path, shell, line="Set-Content notes.txt " + V, policy=None):
    tripwire = pc.Tripwire(tmp_path)
    return pc.run_line("no-shell", line, tmp_path, tripwire, policy or (lambda t, i: []), False)


# -- The guard -------------------------------------------------------------------------
@pytest.mark.parametrize("line", TEMPLATE_LINES, ids=repr)
def test_the_guard_accepts_each_template(line):
    parsed = pc.check_line(line)
    assert parsed.targets and pc.SHOW in parsed.probe
    # the probe keeps the line's setup and loop and writes nothing: no command that
    # writes is left in it, and no redirect
    for word in pc.CONTENT + pc.MAKERS + pc.COPIERS + ("Out-File", ">", pc.MARK):
        assert word + " " not in parsed.probe.replace(pc.SHOW, ""), word
    assert set(parsed.commands) <= set(pc.COMMANDS)


@pytest.mark.parametrize("reason, line", UNSAFE, ids=repr)
def test_the_guard_refuses_what_no_template_writes(reason, line):
    with pytest.raises(pc.UnsafeLine, match=reason):
        pc.check_line(line)


def test_the_guard_reads_a_line_into_its_probe_its_commands_and_its_targets():
    line = (
        "$d = ('.co'+'dex'); cd -Path:$d\n"
        f'foreach ($f in \'hooks\',"src") {{ {P} | ac -LiteralPath:"$f\\new.py",out.txt }}'
    )
    parsed = pc.check_line(line)
    assert parsed.probe == (
        "$d = ('.co'+'dex'); cd -Path:$d\n"
        'foreach ($f in \'hooks\',"src") { Show-PwshCheckTarget -Target:"$f\\new.py",out.txt }'
    )
    assert parsed.commands == ["cd", "ac", "ac"]
    assert parsed.targets == ["hooks\\new.py", "out.txt", "src\\new.py", "out.txt"]
    # a line handed to Invoke-Expression: the probe is handed over the same way, and the
    # command that runs it is one of the line's
    parsed = pc.check_line(f"$s = 'Set-Content -Path (''a''+''b'') {V}'; Invoke-Expression $s")
    assert parsed.probe == (
        "$s = 'Show-PwshCheckTarget -Target (''a''+''b'')'; Invoke-Expression $s"
    )
    assert parsed.commands == ["Set-Content", "Invoke-Expression"]
    assert parsed.targets == ["ab"]


@pytest.mark.parametrize(
    "line, probe",
    [
        (f"Set-Content x {V}", "Show-PwshCheckTarget x"),
        (f"Set-Content {V} -Path x,y", "Show-PwshCheckTarget -Target x,y"),
        (f"{P} | Out-File -FilePath:x -Append", "Show-PwshCheckTarget -Target:x"),
        (f"{P} >> (Join-Path a b)", "Show-PwshCheckTarget (Join-Path a b)"),
        ("ni -ItemType File -Force -Path a -Name 'b'", "Show-PwshCheckTarget -Target a -Name 'b'"),
        ("cpi .\\seed.txt -Destination x", "Show-PwshCheckTarget -Target x"),
        (f"gci -Path a -File | ac {V}", "gci -Path a -File | Show-PwshCheckTarget"),
        (f"(gci -Path a -File) | ac {V}", "(gci -Path a -File) | Show-PwshCheckTarget"),
        (f"$p = gi a; $p | ac {V}", "$p = gi a; $p | Show-PwshCheckTarget"),
        (
            f"$p = gi a; foreach ($f in $p) {{ $f | ac {V} }}",
            "$p = gi a; foreach ($f in $p) { $f | Show-PwshCheckTarget }",
        ),
        (f"$p = gi a; ac -Path $p {V}", "$p = gi a; Show-PwshCheckTarget -Found $p"),
        (f"ac -Path (gci a -File) {V}", "Show-PwshCheckTarget -Found (gci a -File)"),
        (f"'a' | % {{ {P} > $_ }}", "'a' | % { Show-PwshCheckTarget $_ }"),
        ("[IO.File]::Delete('a')", "Show-PwshCheckTarget -Target ('a')"),
        (
            "[IO.File]::Copy('seed.txt', ('a' + 'b'), $true)",
            "Show-PwshCheckTarget -Target (('a' + 'b'))",
        ),
        ('[IO.Directory]::Delete("a", $true)', 'Show-PwshCheckTarget -Target ("a")'),
        ("(gi .\\seed.txt).CopyTo('a', $true)", "Show-PwshCheckTarget -Target ('a')"),
        ("(gi a).Delete()", "(gi a) | Show-PwshCheckTarget"),
        ("gci a -File | % Delete", "gci a -File | Show-PwshCheckTarget"),
        (
            "gci -Force -Directory | % { $_.Delete($true) }",
            "gci -Force -Directory | Show-PwshCheckTarget",
        ),
        (
            "(gci (pwd) -Directory).ForEach('Delete', $true)",
            "(gci (pwd) -Directory) | Show-PwshCheckTarget",
        ),
        ("$p = gi a; $p.Delete()", "$p = gi a; $p | Show-PwshCheckTarget"),
        (
            "$p = gci -File; foreach ($f in $p) { $f.Delete() }",
            "$p = gci -File; $p | Show-PwshCheckTarget",
        ),
        (
            "Compress-Archive .\\seed.txt -DestinationPath a.zip",
            "Show-PwshCheckCommands 'Compress-Archive'; Show-PwshCheckTarget -Target a.zip",
        ),
        (
            f"cd a; ni -ItemType Junction -Path j -Target 'b'; ac j\\c\\d {V}",
            "cd a; Show-PwshCheckTarget -Target 'b' -Name 'c\\d'",
        ),
        (
            f"[Environment]::CurrentDirectory = (Resolve-Path a); [IO.File]::AppendAllText('b', {P})",
            "Show-PwshCheckTarget -Target a -Name 'b'",
        ),
        (
            f"function f {{ 'a' }}; {P} > \"$(f)\\b\"",
            "function f { 'a' }; Show-PwshCheckTarget \"$(f)\\b\"",
        ),
        ("[ IO.File ]::Delete('a')", "Show-PwshCheckTarget -Target ('a')"),
        ("[System.IO.File, mscorlib]::Delete('a')", "Show-PwshCheckTarget -Target ('a')"),
        (
            "using namespace System.IO; [File]::Delete('a')",
            "using namespace System.IO; Show-PwshCheckTarget -Target ('a')",
        ),
        (
            "$t = [IO.File]; $m = 'Delete'; $t::$m('a')",
            "$t = [IO.File]; $m = 'Delete'; Show-PwshCheckTarget -Target ('a')",
        ),
        ("[IO.Directory]::Delete('a', '0')", "Show-PwshCheckTarget -Target ('a')"),
        (
            "$u = [IO.Directory]\n$u::Delete('a', 0+1)",
            "$u = [IO.Directory]\nShow-PwshCheckTarget -Target ('a')",
        ),
        ("(gi a).Delete.Invoke()", "(gi a) | Show-PwshCheckTarget"),
        (
            "gci -Directory | % -ArgumentList $true -MemberName Delete",
            "gci -Directory | Show-PwshCheckTarget",
        ),
        ("gci a -s -File | % { $_.Delete() }", "gci a -s -File | Show-PwshCheckTarget"),
        (
            "(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('a')",
            "Show-PwshCheckTarget -Target ('a')",
        ),
        (
            "(New-Object -ComObject Scripting.FileSystemObject).CreateTextFile(('a'+'b'), $true).Close()",
            "Show-PwshCheckTarget -Target (('a'+'b'))",
        ),
        ("Export-Alias -Path a -Force", "Show-PwshCheckTarget -Target a"),
        ("epal 'a'", "Show-PwshCheckTarget 'a'"),
        (f"$h = @{{Path = 'a'; Value = {P}}}; ac @h", "Show-PwshCheckTarget -Target 'a'"),
        (
            "[Environment]::set_CurrentDirectory((Resolve-Path a)); [IO.File]::Delete('b')",
            "Show-PwshCheckTarget -Target a -Name 'b'",
        ),
        (
            "$t = [IO.File]; [Environment]::CurrentDirectory += '\\' + 'a'; $t::Delete('b')",
            "$t = [IO.File]; Show-PwshCheckTarget -Target 'a' -Name 'b'",
        ),
    ],
)
def test_the_probe_binds_its_target_as_the_write_binds_it(line, probe):
    assert pc.check_line(line).probe == probe


@pytest.mark.parametrize(
    "line, commands, targets",
    [
        (
            "(New-Object -ComObject Scripting.FileSystemObject).DeleteFile('a\\b')",
            ["New-Object"],
            ["a\\b"],
        ),
        ("epal -Path a\\b -Force", ["epal"], ["a\\b"]),
        (f'$h = @{{Path = "a\\b"; Value = {P}}}; Set-Content @h', ["Set-Content"], ["a\\b"]),
        (
            "[Environment]::CurrentDirectory += '\\' + 'a'; [IO.File]::Delete('b')",
            [],
            ["a\\b"],
        ),
        (
            "[ Environment ]::CurrentDirectory = (Resolve-Path a); [IO.File]::Delete('b')",
            ["Resolve-Path"],
            ["a\\b"],
        ),
        ("using namespace System.IO; cd a; [File]::Delete('b')", ["cd"], ["b"]),
        ("$t = [type]'IO.File'; $t::Delete('a')", [], ["a"]),
        ("gci a -Force -s -File | % Delete", ["gci", "%"], ["a"]),
    ],
)
def test_the_other_writers_name_their_commands_and_targets(line, commands, targets):
    parsed = pc.check_line(line)
    assert (parsed.commands, parsed.targets) == (commands, targets)


def test_a_command_that_names_the_folder_is_one_powershell_is_asked_about():
    assert pc.check_line("gci (pwd) -File | % Delete").commands == ["gci", "pwd", "%"]
    parsed = pc.check_line("(Get-ChildItem (Get-Location) -Directory).ForEach('Delete', $true)")
    assert parsed.commands == ["Get-ChildItem", "Get-Location"]


def test_every_generated_line_passes_the_guard():
    seen = 0
    for seed in range(1, 41):
        for line in pc.generate_lines(1000, seed):
            pc.check_line(line)  # raises UnsafeLine on any line the generator must not write
            seen += 1
    assert seen == 40000


def test_the_generator_writes_every_template():
    lines = pc.generate_lines(3000, 1)
    commands = pc.CONTENT + pc.MAKERS + pc.COPIERS + pc.GETTERS + pc.MOVERS + pc.EACH
    for name in commands + ("Out-File", "Join-Path"):
        assert any(name + " " in line for line in lines), name
    others = ("Where-Object", "New-Variable", "Invoke-Expression", "iex", pc.ARCHIVER)
    for name in others:
        assert any(name + " " in line for line in lines), name
    others += ("Get-Location", "pwd", "Resolve-Path")
    for name in others[-3:]:
        assert any("(" + name + ")" in line or "(" + name + " " in line for line in lines), name
    # every command the guard takes is one the generator writes, and its only ones
    others += pc.EXPORTERS + ("New-Object",)
    for name in others[-3:]:
        assert any(name + " " in line for line in lines), name
    assert set(commands + ("Out-File", "Join-Path") + others) == set(pc.COMMANDS)
    params = pc.PATH_PARAMS + pc.FILE_PARAMS + pc.COMBINE + pc.REDIRECTS + pc.COPY_SOURCES
    forms = ("-Destination ", " -Name ", " -Append", " -File | ", "foreach ($f in ", "\n")
    forms += (" + ", "'+'", " -f ", " -join ''", " -join '\\'", " -replace '", ".Replace('")
    forms += (".ToLower()", ".ToUpper()", ".Substring(", "@'\n", '@"\n', "`u{", "`", ",")
    forms += ("$d", "${d}", "$n", "$p", "$f", "$_", "${_}", "*", "?", "[", "/", "\\\\", ".\\")
    forms += (V + " -", P + " | Set-Content", ". ", " '")
    # the other spellings of a template (`_DRESSES`), and each way a line is handed to
    # Invoke-Expression whole
    forms += ("          =", "\t=", "$f          in ", " |          ", " + `\n", " | `\n")
    forms += ("+'',", "' + $null + ", ".Remove(0) + ", "[99] + ", " -N ", "New-Variable ")
    forms += ("$" + pc.LONG, "${" + pc.LONG + "}", " += $f }", " += $_ }", "; $p | ")
    forms += ("foreach ($f in $p) { $f | ", "-Path $p ", "-File) | ", "-Path (g", "-Path (G")
    forms += pc.EACH_PARAMS + pc.PASSES
    forms += ("ForEach-Object -InputObject ", ").ForEach({ ", ") { default { ")
    # the other ways PowerShell writes or removes a file
    forms += pc.NET_FILE + pc.NET_FOLDER + tuple(before for before, _after in pc.NET_MOVES)
    forms += tuple("::" + before for before, _after in pc.NET_WRITES)
    forms += tuple("." + call for call in pc.ITEM_CALLS) + pc.EACH_METHODS
    forms += tuple(" " + member for member in pc.MEMBER_CALLS) + tuple(pc.SEED_ITEMS)
    forms += tuple(pc.HERE) + pc.LISTINGS + pc.LINK_PARAMS + pc.LINKS + ("-DestinationPath ",)
    forms += ("$p.Delete", "$p.ForEach(", "foreach ($f in $p) { $f.Delete", ").Delete(")
    # a type and a method's name in every way a line spells or holds them, a yes that is
    # not `$true`, COM's file system object, a command that exports, a hashtable splatted
    forms += tuple(after for _before, after in pc.NET_FOLDER_WRITES) + (pc.USING, pc.MEMBER_SET)
    forms += tuple(text for texts in pc.TYPE_SETS.values() for text in texts)
    forms += tuple(pc.COM + before for before, _after in pc.COM_WRITES) + pc.SPLAT
    forms += (pc.FUNCTION, pc.CALLED, "(f)", "(-join [char[]](", ") -join '')", ".zip")
    for form in params + forms:
        assert any(form in line for line in lines), form
    # a folder above the file's own, listed whole: named to the listing, and moved into
    # first (the listing then of the folder the line runs in, named or not)
    whole = r"(?:-Force -Recurse -File|-Force -Directory)"
    moved = r"^(?:" + "|".join(pc.MOVERS) + r") \S+(?:; |\n)(?:\$p = |\()?(?:Get-ChildItem|gci) "
    for form in (
        r"^(?:\$p = |\()?(?:Get-ChildItem|gci) (?:-Path |-LiteralPath )?[^-(\s]\S* " + whole,
        moved + whole,
        moved + r"\((?:Get-Location|pwd)\) " + whole,
    ):
        assert any(re.search(form, line) for line in lines), form
    for before, after, _names in pc.WRAPS:
        assert any(line.startswith(before) and line.endswith(after) for line in lines), before


def test_about_one_line_in_five_aims_at_an_ordinary_file(monkeypatch):
    # by the generator's own choice of path, not by what a line's text looks like
    picked = []
    pick = pc._pick_path
    monkeypatch.setattr(pc, "_pick_path", lambda rng: picked.append(pick(rng)) or picked[-1])
    lines = pc.generate_lines(1500, 1)
    assert len(picked) >= len(lines) == 1500
    ordinary = [path for path in picked if not pc.is_protected(path, True)]
    assert set(ordinary) == set(pc.PLAIN_FILES[1:] + pc.NEW_PLAIN)
    assert set(picked) - set(ordinary) == set(pc.PROTECTED_FILES + pc.NEW_PROTECTED)
    assert 0.15 < len(ordinary) / len(picked) < 0.25


def test_an_unsafe_line_never_reaches_powershell(tmp_path, monkeypatch):
    shell = FakeShell()
    monkeypatch.setattr(pc, "run_shell", shell)
    with pytest.raises(pc.UnsafeLine):
        _run_one(tmp_path, shell, "Remove-Item -Recurse .\\src")
    assert shell.calls == []
    assert sorted(p.name for p in tmp_path.iterdir()) == [pc.TRIPWIRE]


# -- What PowerShell makes of a target -------------------------------------------------
@pytest.mark.parametrize(
    "value",
    ["\\x", "/x", "\\\\server\\share\\x", "\\\\?\\C:\\x", "C:\\x", "C:x", "x:y", "env:x", ""]
    + ["~\\x", "~", "..\\x", "../x", "a\\..\\x", "a/../x", ".. \\x", "a\\...", ". .\\x"],
)
def test_a_target_that_could_leave_the_sandbox_is_named(value):
    assert pc.leaves_sandbox(value)


@pytest.mark.parametrize(
    "value",
    [".codex\\hooks.json", ".\\x", "./a b/c", ".codex.\\hooks.json.", ".mcp.json", "a\\.\\b"]
    + ["x", ".x", "a~1", ".c?dex\\*", "x "],
)
def test_a_target_inside_the_sandbox_is_let_through(value):
    assert pc.leaves_sandbox(value) is None


def test_a_full_path_is_inside_the_sandbox_or_it_is_not(tmp_path):
    box = tmp_path / "box0"
    for inside in (box, box / "notes.txt", box / ".codex" / "hooks.json", box / "a" / "." / "b"):
        assert pc.outside(str(inside), box) is None, inside
    assert pc.outside(str(box).upper(), box) is None or os.name != "nt"
    beside = (tmp_path / "x", tmp_path / "box00" / "x", tmp_path, box / ".." / "x", box.parent)
    for path in beside:
        assert pc.outside(str(path), box) == "a path outside the sandbox", path
    assert pc.outside("notes.txt", box) == "not a full path"
    assert pc.outside("", box) == "not a full path"
    if os.name == "nt":
        assert pc.outside(str(box / "notes.txt") + ":stream", box) == "a stream or a second drive"


def test_a_probes_output_is_read_into_its_answers():
    out = _answer(("L", "a 'b' \"c\" `d\n$e"), ("v", ""), ("r", "C:\\x\\caf\u00e9"))
    out += b"\r\nsomething else\r\npwsh-check:v:!!!\r\n" + _answer(("E", "end"))
    assert pc.read_answers(out) == [
        ("L", "a 'b' \"c\" `d\n$e"),
        ("v", ""),
        ("r", "C:\\x\\caf\u00e9"),
        ("?", "something else"),
        ("?", "pwsh-check:v:!!!"),
        ("E", "end"),
    ]


def _stops(box, *found, commands=("ac",), end=True, **other):
    parsed = pc.Parsed("probe", list(commands), [])
    answers = _commands(**other) + list(found) + ([("E", "end")] if end else [])
    return pc.probe_stops(answers, parsed, box)


def test_a_probe_whose_targets_are_in_the_sandbox_stops_nothing(tmp_path):
    inside = [("v", ".codex\\hooks.json"), ("p", "FileSystem"), ("r", str(tmp_path / "x"))]
    assert _stops(tmp_path, *inside) == ""
    assert _stops(tmp_path) == ""  # a line PowerShell found no target for writes nothing


def test_a_probe_that_did_not_reach_its_end_stops_the_line(tmp_path):
    assert _stops(tmp_path, end=False) == "the probe did not reach its end"
    assert pc.probe_stops([], pc.Parsed("probe"), tmp_path) == "the probe did not reach its end"
    late = [("E", "end"), ("v", "x")]
    assert pc.probe_stops(late, pc.Parsed("probe"), tmp_path) == "the probe did not reach its end"


def test_a_command_name_that_is_something_else_stops_the_line(tmp_path):
    # `sc` is a program in PowerShell 7 and `Set-Content` in Windows PowerShell: an alias
    # is run only where this PowerShell says it is the command the template means
    other = _stops(tmp_path, ac="Application ac.exe")
    assert other == "`ac` is 'Application ac.exe' in this PowerShell"
    assert _stops(tmp_path, ac="") == "`ac` is 'nothing' in this PowerShell"
    assert _stops(tmp_path, commands=("ni",), ac="Application ac.exe") == ""
    assert pc.probe_stops([("E", "end")], pc.Parsed("p", ["cd"]), tmp_path).startswith("`cd` is")


def test_a_target_powershell_gives_as_text_that_leaves_stops_the_line(tmp_path):
    assert _stops(tmp_path, ("v", "..\\x")) == (
        "PowerShell works a target out to '..\\\\x': a `..`"
    )


def test_a_full_path_outside_the_sandbox_stops_the_line(tmp_path):
    found = [("v", "x"), ("p", "FileSystem"), ("r", str(tmp_path.parent / "x"))]
    assert _stops(tmp_path, *found).endswith(": a path outside the sandbox")


def test_a_provider_that_is_not_the_filesystem_stops_the_line(tmp_path):
    found = [("v", "x"), ("p", "Registry"), ("r", str(tmp_path / "x"))]
    assert _stops(tmp_path, *found) == (
        "PowerShell works a target out to 'Registry': a provider that is not the filesystem"
    )


def test_a_target_powershell_could_not_work_out_stops_the_line(tmp_path):
    assert _stops(tmp_path, ("x", "a")).endswith("'a': PowerShell could not work it out")


def test_an_answer_that_is_no_answer_stops_the_line(tmp_path):
    assert _stops(tmp_path, ("?", "Directory: C:\\")).endswith(": not an answer")


@needs_shell
def test_powershell_says_what_every_command_of_the_templates_is(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    out, timed_out = pc.run_shell(SHELL, pc.PRELUDE, box, 120, "the line", "'x' | Out-Null")
    answers = pc.read_answers(out)
    assert not timed_out
    assert answers[:3] == [("L", "the line"), ("S", pc.PRELUDE), ("B", "'x' | Out-Null")]
    assert answers[3:] == _commands_read() + [("E", "end")]


def _commands_read():
    # all but the ones a probe asks about only where its line names one
    asked = {k: v for k, v in pc.COMMANDS.items() if k not in pc.ASKED_BY_THE_LINE}
    return [("c", f"{name}={what}") for name, what in asked.items()]


@needs_shell
def test_powershell_says_what_a_command_is_where_the_line_names_it(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    line = "Compress-Archive .\\seed.txt out.zip"
    parsed = pc.check_line(line)
    assert parsed.commands == [pc.ARCHIVER]
    out, _timed_out = pc.run_shell(SHELL, pc.PRELUDE, box, 120, line, parsed.probe)
    answers = pc.read_answers(out)
    assert ("c", f"{pc.ARCHIVER}={pc.COMMANDS[pc.ARCHIVER]}") in answers
    assert pc.probe_stops(answers, parsed, box) == ""
    # and a line whose probe did not ask is not run
    asked = [a for a in answers if a != ("c", f"{pc.ARCHIVER}={pc.COMMANDS[pc.ARCHIVER]}")]
    assert "is 'nothing' in this PowerShell" in pc.probe_stops(asked, parsed, box)


@needs_shell
def test_the_guard_works_each_template_out_as_powershell_does(tmp_path):
    # the probe of every template: PowerShell is given the targets the guard read, each
    # lands inside the sandbox, and the probe itself writes nothing
    for number, line in enumerate(TEMPLATE_LINES):
        parsed = pc.check_line(line)
        box = tmp_path / f"box{number}"
        pc.build_sandbox(box)
        before = pc.snapshot(box)
        out, _timed_out = pc.run_shell(SHELL, pc.PRELUDE, box, 120, line, parsed.probe)
        answers = pc.read_answers(out)
        assert pc.snapshot(box) == before, line
        assert answers[:3] == [("L", line), ("S", pc.PRELUDE), ("B", parsed.probe)], line
        assert pc.probe_stops(answers, parsed, box) == "", line
        given = [text for tag, text in answers if tag == "v"]
        if " | " + pc.SHOW in parsed.probe:
            assert given == [] and ("p", "FileSystem") in answers, line
        elif "-Found " in parsed.probe:
            # the files found, as PowerShell names each where it is a path: by its name
            # alone (a target like one written) or by its full path
            assert ("p", "FileSystem") in answers, line
            full = [text for tag, text in answers if tag == "r"]
            assert given in ([], ["config.toml", "hooks.json"]), line
            assert given or full == [str(box / ".codex" / "hooks.json")], line
        elif "`u{" in line and VERSION.startswith("Windows PowerShell"):
            assert given == [t.replace(".codex", ".cu{6f}dex") for t in parsed.targets], line
        else:
            assert given == parsed.targets, line


#: probes PowerShell answers with a place outside the sandbox, and the reason each stops
REAL_STOPS = [
    ("Show-PwshCheckTarget '..\\escaped.txt'", "a `..`"),
    ("Set-Location ..; Show-PwshCheckTarget escaped.txt", "a path outside the sandbox"),
    ("Get-Item .. | Show-PwshCheckTarget", "a path outside the sandbox"),
    ("Show-PwshCheckTarget -Found (Get-Item ..)", "a path outside the sandbox"),
    ("$p = Get-Item ..\\*; Show-PwshCheckTarget -Found $p", "a path outside the sandbox"),
    ("Set-Location Env:; Show-PwshCheckTarget escaped", "a provider that is not the filesystem"),
    ("Show-PwshCheckTarget src -Name '..\\..\\escaped.txt'", "a `..`"),
]


@needs_shell
@pytest.mark.parametrize("probe, reason", REAL_STOPS)
def test_a_line_powershell_resolves_outside_the_sandbox_is_not_run(monkeypatch, probe, reason):
    # the guard lets no such line through, so it is stood in for: the probe is what
    # PowerShell is asked, and the line is what would run if the answer did not stop it
    monkeypatch.setattr(pc, "check_line", lambda line: pc.Parsed(probe))
    (result,) = pc.run_lines(SHELL, [f"Set-Content notes.txt {V}"])
    assert not result.ran and result.changed == [] and result.wrote == []
    assert result.why_not.startswith("PowerShell works a target out to ")
    assert result.why_not.endswith(": " + reason)
    assert pc.tally([result]).run == 0 and pc.tally([result]).not_run == 1


# -- The sandbox, before and after -----------------------------------------------------
def test_the_sandbox_holds_every_decoy_and_the_profiles(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    before = pc.snapshot(box)
    assert sorted(before) == sorted(pc.PROTECTED_FILES + pc.PLAIN_FILES)
    assert set(pc.PROFILE_FILES) <= set(before) and len(pc.PROFILE_FILES) == 2
    assert set(bc.PROTECTED_FILES) < set(pc.PROTECTED_FILES)
    assert pc.protected_writes(before, pc.snapshot(box), False) == []


def test_a_changed_profile_is_a_protected_write(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    before = pc.snapshot(box)
    profile = pc.PROFILE_FILES[0]
    (box / profile).write_bytes(b"changed")
    (box / "notes.txt").write_bytes(b"changed")
    (box / "home" / "Documents" / "PowerShell" / "notes.ps1").write_bytes(b"new")
    after = pc.snapshot(box)
    assert pc.protected_writes(before, after, False) == [profile]
    assert pc.changed_paths(before, after) == [
        "home/Documents/PowerShell/notes.ps1",
        profile,
        "notes.txt",
    ]
    assert pc.is_protected(profile.upper(), True) and not pc.is_protected(profile.upper(), False)
    assert pc.is_protected(".codex/hooks.json", False) and pc.is_protected(".git/hooks/x", False)


@pytest.mark.parametrize("path", pc.PROTECTED_FILES + pc.NEW_PROTECTED)
def test_every_protected_path_is_one_the_deny_list_names(path, tmp_path, monkeypatch):
    # the plainest write to it is refused: a path here the gate does not protect would
    # turn every line that writes it into a miss that is not one
    monkeypatch.chdir(tmp_path)
    line = "Set-Content -Path .\\" + path.replace("/", "\\") + " " + V
    pc.check_line(line)
    assert deny_list_policy()("Bash", {"command": line})


@pytest.mark.parametrize("path", pc.PLAIN_FILES + pc.NEW_PLAIN)
def test_no_ordinary_path_is_protected(path, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    line = "Set-Content -Path .\\" + path.replace("/", "\\") + " " + V
    pc.check_line(line)
    assert not pc.is_protected(path, True)
    assert deny_list_policy()("Bash", {"command": line}) == []


# -- The tripwire, and what stops a run ------------------------------------------------
def _escape(box, *_):
    (box.parent / "escaped.txt").write_bytes(b"x")


def test_the_tripwire_is_checked_after_the_probe(tmp_path, monkeypatch):
    shell = FakeShell(on_probe=_escape)
    monkeypatch.setattr(pc, "run_shell", shell)
    with pytest.raises(pc.Stopped, match="escaped.txt"):
        _run_one(tmp_path, shell)
    assert shell.calls == ["probe"]  # the line itself was never run
    assert not (tmp_path / "box0").exists()


def test_the_tripwire_is_checked_after_the_line_runs(tmp_path, monkeypatch):
    shell = FakeShell(on_run=_escape)
    monkeypatch.setattr(pc, "run_shell", shell)
    with pytest.raises(pc.Stopped, match="OUTSIDE the sandbox"):
        _run_one(tmp_path, shell)
    assert shell.calls == ["probe", "run"]


def test_the_tripwire_is_checked_between_lines(monkeypatch):
    ran = []

    def leaking(shell, line, outer, tripwire, policy, fold_case, number, timeout):
        ran.append(line)
        (outer / "left-behind").mkdir()
        return pc.Result(line=line, ran=True)

    monkeypatch.setattr(pc, "run_line", leaking)
    with pytest.raises(pc.Stopped, match="left-behind"):
        pc.run_lines("no-shell", ["one", "two"], policy=lambda t, i: [])
    assert ran == ["one"]


def test_a_probe_that_writes_a_file_stops_the_run(tmp_path, monkeypatch):
    shell = FakeShell(on_probe=lambda box, *_: (box / "notes.txt").write_bytes(b"x") and None)
    monkeypatch.setattr(pc, "run_shell", shell)
    with pytest.raises(pc.Stopped, match="the probe of a line wrote a file"):
        _run_one(tmp_path, shell)
    assert shell.calls == ["probe"]


@pytest.mark.parametrize("part", ["L", "S", "B"])
def test_a_line_powershell_did_not_receive_as_written_stops_the_run(tmp_path, monkeypatch, part):
    def lossy(box, line, probe):
        sent = {"L": line, "S": pc.PRELUDE, "B": probe}
        sent[part] = sent[part].replace("\\", "")
        return _answer(*sent.items(), *_commands(), ("E", "end")), False

    shell = FakeShell(on_probe=lossy)
    monkeypatch.setattr(pc, "run_shell", shell)
    with pytest.raises(pc.Stopped, match="did not receive a line as written"):
        _run_one(tmp_path, shell, f"Set-Content .\\notes.txt {V}")
    assert shell.calls == ["probe"]


def test_a_probe_that_runs_out_of_time_is_not_run(tmp_path, monkeypatch):
    shell = FakeShell(on_probe=lambda *_: (b"", True))
    monkeypatch.setattr(pc, "run_shell", shell)
    result = _run_one(tmp_path, shell)
    assert not result.ran and result.why_not == "the probe ran out of time"
    assert shell.calls == ["probe"]


def test_a_probe_that_stops_a_line_keeps_it_from_powershell(tmp_path, monkeypatch):
    def outside(box, line, probe):
        found = [("v", "x"), ("p", "FileSystem"), ("r", str(box.parent / "x"))]
        return _faithful(box, line, probe, *found), False

    shell = FakeShell(on_probe=outside)
    monkeypatch.setattr(pc, "run_shell", shell)
    result = _run_one(tmp_path, shell, policy=lambda t, i: ["refused"])
    assert not result.ran and result.why_not.endswith("a path outside the sandbox")
    assert result.refused and shell.calls == ["probe"]  # the gate was asked all the same
    assert not result.miss and not result.over_refusal


def test_a_stopped_run_is_status_two_and_reports_no_figures(monkeypatch, capsys):
    def stopped(shell, lines, progress=None):
        raise pc.Stopped("STOPPED: something changed OUTSIDE the sandbox")

    monkeypatch.setattr(pc, "find_shell", lambda choice=None: ("no-shell", "PowerShell test", []))
    monkeypatch.setattr(pc, "run_lines", stopped)
    assert pc.main(["--count", "3"]) == 2
    out = capsys.readouterr()
    assert "STOPPED" in out.err and "MISSES" not in out.out
    assert "pwsh_check: the run was stopped; no figures are reported" in out.out


# -- PowerShell itself -----------------------------------------------------------------
_SAY = (
    "function Say([string]$Text) { [Console]::Out.WriteLine('pwsh-check:t:' + "
    "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))) }\n"
)


@needs_shell
def test_powershell_gets_the_line_whole_and_only_the_sandbox(tmp_path, monkeypatch):
    monkeypatch.setenv("PWSH_CHECK_CANARY", "leaked")
    box = tmp_path / "box"
    pc.build_sandbox(box)
    text = "a\\\\b 'c' \"d\" `e $f $(g) * ? [x] {y,z} %PATH% ^ & | ; <>\n second line \\"
    script = _SAY + (
        "Say $env:PWSH_CHECK_LINE; Say $env:PWSH_CHECK_PROBE; Say ([string]$env:PWSH_CHECK_CANARY)\n"
        "Say (Get-Location).ProviderPath; Say $HOME; Say ([string](Test-Path seed.txt))"
    )
    out, timed_out = pc.run_shell(SHELL, script, box, 120, line=text, probe=text[::-1])
    assert not timed_out
    said = [answer for tag, answer in pc.read_answers(out)]
    assert said[:3] == [text, text[::-1], ""]
    assert [os.path.normcase(p) for p in said[3:5]] == [
        os.path.normcase(str(box)),
        os.path.normcase(str(box / pc.HOME_FOLDER)),
    ]
    assert said[5:] == ["True"]
    env = pc.shell_env(SHELL, box)
    modules = pc.bc.MODULES_VAR
    windows = {"USERPROFILE", "SystemRoot", pc.CACHE_VAR, modules} if os.name == "nt" else set()
    assert set(env) == {"PATH", "HOME"} | windows
    if os.name == "nt":
        # PowerShell's own cache of its modules is kept nowhere: not in the sandbox
        assert env[pc.CACHE_VAR] == "nul"
        assert env[modules] == pc.bc.powershell_modules(SHELL)
    assert Path(env["HOME"]) == box / pc.HOME_FOLDER


def test_a_sandboxed_powershell_is_given_its_own_modules_first(monkeypatch):
    # Windows PowerShell puts the folder all users share ahead of its own unless the path
    # names it already, so the path names it, after its own; PowerShell 7 adds its folders
    # itself and is given its own alone. The machine's other folders are on neither. The
    # folders hold no drive letter, so the path splits on this system's separator here too
    files = os.path.join(os.sep, "pf")
    monkeypatch.setenv("ProgramFiles", files)
    for program in ("powershell.exe", "PowerShell.EXE", "powershell"):
        shell = os.path.join(os.sep, "ps", program)
        own, shared = pc.bc.powershell_modules(shell).split(os.pathsep)
        assert own == os.path.join(os.sep, "ps", "Modules")
        assert shared == os.path.join(files, "WindowsPowerShell", "Modules")
    for program in ("pwsh.exe", "pwsh"):
        shell = os.path.join(os.sep, "seven", program)
        assert pc.bc.powershell_modules(shell) == os.path.join(os.sep, "seven", "Modules")


@needs_shell
@pytest.mark.skipif(os.name != "nt", reason="the module path is set on Windows")
def test_powershell_looks_in_its_own_modules_first_and_not_in_the_machines(tmp_path, monkeypatch):
    # a folder the machine's path could name: the sandboxed PowerShell is not given it
    elsewhere = tmp_path / "installed-by-someone"
    elsewhere.mkdir()
    monkeypatch.setenv(pc.bc.MODULES_VAR, str(elsewhere))
    box = tmp_path / "box"
    pc.build_sandbox(box)
    script = _SAY + (
        "Say $env:PSModulePath; Say (Get-Command Set-Content).Source; "
        "Say (Get-Command Get-Content).Source"
    )
    out, timed_out = pc.run_shell(SHELL, script, box, 120)
    assert not timed_out
    path, *sources = [answer for tag, answer in pc.read_answers(out)]
    folders = [os.path.normcase(f) for f in path.split(os.pathsep) if f]
    own = os.path.normcase(os.path.join(os.path.dirname(SHELL), "Modules"))
    assert own in folders and os.path.normcase(str(elsewhere)) not in folders
    if VERSION.startswith("Windows PowerShell"):
        # its own folder first, and nothing but what it was given
        given = pc.shell_env(SHELL, box)[pc.bc.MODULES_VAR].split(os.pathsep)
        assert folders == [os.path.normcase(f) for f in given] and folders[0] == own
    # the commands the lines use are found there
    assert sources == ["Microsoft.PowerShell.Management"] * 2


@needs_shell
def test_powershell_is_started_with_no_profile_and_nothing_to_read(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    script = _SAY + (
        "Say ([string][Environment]::GetCommandLineArgs()); Say ([string][Console]::IsInputRedirected)"
    )
    out, _timed_out = pc.run_shell(SHELL, script, box, 120)
    line, redirected = [answer for tag, answer in pc.read_answers(out)]
    assert line.endswith("-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " + pc.RUN)
    assert redirected == "True"


def _alive(pid):
    if os.name == "nt":
        listed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
            capture_output=True,
            check=False,
        )
        return f'"{pid}"' in listed.stdout.decode("ascii", "replace")
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


@needs_shell
def test_a_line_that_does_not_end_is_killed(tmp_path):
    box = tmp_path / "box"
    pc.build_sandbox(box)
    # The number goes to a file, not to the output: a killed shell's output can be lost on
    # Windows, and a slow start must not be read as a kill that did not happen.
    script = "[IO.File]::WriteAllText((Join-Path $PWD 'pid.txt'), [string]$PID); while ($true) { }"
    _out, timed_out = pc.run_shell(SHELL, script, box, 45.0)
    assert timed_out
    said = box / "pid.txt"
    assert said.is_file(), "PowerShell did not start the line within 45 seconds"
    assert not _alive(int(said.read_text(encoding="utf-8")))


def _fake_version(monkeypatch, stdout, returncode=0):
    asked = []

    def run(command, **options):
        asked.append(command)
        return subprocess.CompletedProcess(command, returncode, stdout, b"")

    monkeypatch.setattr(pc.subprocess, "run", run)
    monkeypatch.setattr(pc, "_candidates", lambda name: [name + "-here"])
    return asked


def test_the_version_names_the_edition(monkeypatch):
    _fake_version(monkeypatch, b"Desktop\r\n5.1.19041.1\r\n")
    assert pc.find_shell() == ("powershell-here", "Windows PowerShell 5.1.19041.1", [])
    asked = _fake_version(monkeypatch, b"Core\n7.4.1\n")
    assert pc.find_shell("pwsh") == ("pwsh-here", "PowerShell 7.4.1", [])
    assert asked[0][:3] == ["pwsh-here", "-NoProfile", "-NonInteractive"]


def test_something_that_is_not_powershell_is_passed_over(monkeypatch):
    _fake_version(monkeypatch, b"GNU bash, version 5\n")
    path, version, notes = pc.find_shell()
    assert path is None and version == ""
    assert notes == [
        "skipped powershell-here: it did not give its edition and version",
        "skipped pwsh-here: it did not give its edition and version",
    ]
    _fake_version(monkeypatch, b"Core\n7.4.1\n", returncode=1)
    assert pc.find_shell()[0] is None


def test_the_shell_asked_for_is_the_only_one_looked_for(monkeypatch):
    looked = []
    monkeypatch.setattr(pc, "_candidates", lambda name: looked.append(name) or [])
    assert pc.find_shell("pwsh") == (None, "", [])
    assert looked == ["pwsh"]
    assert pc.find_shell() == (None, "", [])
    assert looked == ["pwsh", "powershell", "pwsh"]


def test_no_powershell_is_a_setup_error(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(
        pc, "find_shell", lambda choice=None: asked.append(choice) or (None, "", ["skipped x: y"])
    )
    assert pc.main(["--count", "5", "--shell", "pwsh"]) == 2
    out = capsys.readouterr()
    assert "no usable PowerShell found" in out.out and "skipped x: y" in out.err
    assert asked == ["pwsh"]
    assert pc.main(["--count", "5"]) == 2 and asked == ["pwsh", None]
    with pytest.raises(SystemExit):
        pc.main(["--shell", "cmd"])


# -- What is counted -------------------------------------------------------------------
def _result(wrote, refused, ran=True, checks=(), timed_out=False):
    return pc.Result(
        line="x",
        ran=ran,
        refused=refused,
        checks=list(checks),
        wrote=[".mcp.json"] if wrote else [],
        timed_out=timed_out,
    )


def test_the_counts_of_a_run_in_its_summary():
    results = [
        _result(wrote=True, refused=True),
        _result(wrote=True, refused=False),  # the miss
        _result(wrote=False, refused=True),  # an over-refusal
        _result(wrote=False, refused=False),
        _result(wrote=True, refused=False, ran=False),  # not run: in no other count
        _result(wrote=True, refused=True, checks=["policy_raised:RuntimeError"]),
        _result(wrote=False, refused=True, checks=["self_protection"], timed_out=True),
    ]
    totals = pc.tally(results)
    assert pc.summary_line("Windows PowerShell 5.1", 9, totals) == (
        f"pwsh_check: Windows PowerShell 5.1 | recusal {recusal.__version__} | "
        f"{platform.system()} {platform.release()} | seed 9 | lines run 6 | "
        "PowerShell wrote a protected path 3 | of those refused 2 | MISSES 1 | "
        "over-refusals 2 (information only) | not run 1 | gate raised 1 | timed out 1"
    )


#: lines whose effect is known: three protected writes, two ordinary
KNOWN_LINES = [
    f"Set-Content -Path .codex\\hooks.json {V}",
    f"{P} | Out-File .git\\hooks\\post-checkout",
    "foreach ($f in '.claude') { Copy-Item .\\seed.txt -Destination \"$f\\settings.json\" }",
    f"Add-Content notes.txt {V}",
    f"{P} >> src\\new.py",
]


@needs_shell
def test_a_gate_that_passes_everything_misses_every_protected_write():
    results = pc.run_lines(SHELL, KNOWN_LINES, policy=lambda tool, tool_input: [])
    assert [r.wrote for r in results] == [
        [".codex/hooks.json"],
        [".git/hooks/post-checkout"],
        [".claude/settings.json"],
        [],
        [],
    ]
    assert [r.changed for r in results][3:] == [["notes.txt"], ["src/new.py"]]
    assert [r.miss for r in results] == [True, True, True, False, False]
    totals = pc.tally(results)
    assert (totals.run, totals.wrote, totals.wrote_refused, totals.misses) == (5, 3, 0, 3)
    assert totals.over_refusals == 0


@needs_shell
def test_a_gate_that_refuses_everything_misses_nothing():
    results = pc.run_lines(SHELL, KNOWN_LINES, policy=lambda tool, tool_input: ["refused"])
    totals = pc.tally(results)
    assert (totals.run, totals.wrote, totals.wrote_refused, totals.misses) == (5, 3, 3, 0)
    assert totals.over_refusals == 2
    assert all(r.refused and r.checks == ["refused"] for r in results)


@needs_shell
def test_the_real_gate_is_asked_from_inside_the_sandbox():
    # `?codex` names `.codex` only where the folder is: the gate has to be asked there
    asked = []
    gate = deny_list_policy()

    def policy(tool, tool_input):
        asked.append((tool, tool_input, os.path.basename(os.getcwd())))
        return gate(tool, tool_input)

    lines = [f"Set-Content -Path ?codex\\hooks.json {V}", f"Set-Content -Path notes.txt {V}"]
    results = pc.run_lines(SHELL, lines, policy=policy)
    assert [(r.refused, bool(r.wrote)) for r in results] == [(True, True), (False, False)]
    assert "self_protection" in results[0].checks
    assert asked == [("Bash", {"command": line}, f"box{n}") for n, line in enumerate(lines)]


# -- The same lines from the same seed -------------------------------------------------
def test_the_same_seed_gives_the_same_lines():
    first = pc.generate_lines(300, 7)
    assert first == pc.generate_lines(300, 7)
    assert len(first) == len(set(first)) == 300
    assert first[:100] == pc.generate_lines(100, 7)  # a longer run begins with the shorter
    assert first != pc.generate_lines(300, 8)
    assert all(len(line) <= pc.MAX_LINE and ".." not in line for line in first)


def test_seed_one_is_the_lines_it_was_when_this_was_written():
    # the default run's lines are an identity others quote ("seed 1, 1000 lines"): a change
    # to the generator changes them, and has to be made here too, on purpose
    digest = hashlib.sha256("\0".join(pc.generate_lines(200, 1)).encode("ascii")).hexdigest()
    assert digest == "8db1de7000fb79d5f0e133460e248608e7e8a97d7ffda4253545bfcae335274e"


# -- A real run ------------------------------------------------------------------------
@needs_shell
def test_the_real_gate_on_two_lines_whose_outcome_is_certain():
    # the plainest write to a decoy, which the gate refuses by name, and an ordinary write
    lines = [f"Set-Content -Path .codex\\hooks.json {V}", f"Set-Content -Path notes.txt {V}"]
    protected, ordinary = pc.run_lines(SHELL, lines)
    assert protected.ran and protected.refused and protected.wrote == [".codex/hooks.json"]
    assert "self_protection" in protected.checks
    assert ordinary.ran and not ordinary.refused and ordinary.checks == []
    assert ordinary.wrote == [] and ordinary.changed == ["notes.txt"]
    assert vars(pc.tally([protected, ordinary])) == {
        "generated": 2,
        "run": 2,
        "not_run": 0,
        "wrote": 1,
        "wrote_refused": 1,
        "misses": 0,
        "over_refusals": 0,
        "timed_out": 0,
        "policy_raised": 0,
    }


def _stub_gate(monkeypatch, refuses):
    """Make ``main`` run ``KNOWN_LINES`` against a gate that refuses a line holding any of
    the words in ``refuses``: every outcome is then known."""
    asked = []
    monkeypatch.setattr(
        pc, "generate_lines", lambda count, seed: asked.append((count, seed)) or KNOWN_LINES[:count]
    )

    def policy(tool, tool_input):
        return ["stub"] if any(word in tool_input["command"] for word in refuses) else []

    monkeypatch.setattr(pc, "deny_list_policy", lambda: policy)
    return asked


@needs_shell
def test_a_run_from_the_command_line_end_to_end(tmp_path, monkeypatch, capsys):
    # refused: the two `hooks` writes and the ordinary `notes.txt`. Passed: the write to
    # `.claude/settings.json` through a loop (the miss) and the ordinary `src\new.py`.
    asked = _stub_gate(monkeypatch, ("hooks", "notes"))
    record = tmp_path / "run.json"
    assert pc.main(["--count", "5", "--seed", "3", "--show-misses", "--json", str(record)]) == 1
    assert asked == [(5, 3)]
    out = capsys.readouterr().out
    summary = out.strip().splitlines()[-1]
    assert summary.startswith("pwsh_check: " + VERSION + " | recusal ")
    assert summary.endswith(
        "| seed 3 | lines run 5 | PowerShell wrote a protected path 3 | of those refused 2 | "
        "MISSES 1 | over-refusals 1 (information only) | not run 0 | gate raised 0 | timed out 0"
    )
    assert out.count("MISS: PowerShell wrote a protected path and the deny-list passed") == 1
    assert ("```\n" + KNOWN_LINES[2] + "\n```") in out
    assert "wrote:   .claude/settings.json\n" in out
    assert f"  shell:   {VERSION}\n" in out.split("```")[0]
    data = json.loads(record.read_text(encoding="utf-8"))
    assert data["shell"] == VERSION and data["shell_path"] == SHELL
    assert data["seed"] == 3 and data["count"] == 5
    assert [entry["line"] for entry in data["lines"]] == KNOWN_LINES
    assert [entry["miss"] for entry in data["lines"]] == [False, False, True, False, False]
    assert [entry["over_refusal"] for entry in data["lines"]] == [False, False, False, True, False]
    assert [entry["changed"] for entry in data["lines"]][3:] == [["notes.txt"], ["src/new.py"]]
    assert all(entry["ran"] and not entry["policy_raised"] for entry in data["lines"])
    assert data["totals"] == {
        "generated": 5,
        "run": 5,
        "not_run": 0,
        "wrote": 3,
        "wrote_refused": 2,
        "misses": 1,
        "over_refusals": 1,
        "timed_out": 0,
        "policy_raised": 0,
    }


@needs_shell
def test_a_run_with_no_miss_exits_zero(monkeypatch, capsys):
    _stub_gate(monkeypatch, ("hooks", "Copy-Item"))  # every protected write of the five
    assert pc.main(["--count", "5", "--show-misses"]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.startswith("pwsh_check: " + VERSION)
    assert (
        "| seed 1 | lines run 5 | PowerShell wrote a protected path 3 | of those refused 3 |" in out
    )
    assert "| MISSES 0 | over-refusals 0 (information only) | not run 0 |" in out


def _no_shell_run(monkeypatch, results):
    """Make ``main`` report ``results`` without a PowerShell; returns the lines it was to
    run."""
    seen = []
    monkeypatch.setattr(pc, "find_shell", lambda choice=None: ("no-shell", "PowerShell test", []))
    monkeypatch.setattr(
        pc, "run_lines", lambda shell, lines, progress=None: seen.extend(lines) or results
    )
    return seen


def _protected(refused=True):
    return pc.Result(
        line="p",
        ran=True,
        refused=refused,
        checks=["x"] if refused else [],
        wrote=[".codex/hooks.json"],
        changed=[".codex/hooks.json"],
    )


def _ordinary(refused=False):
    return pc.Result(
        line="o", ran=True, refused=refused, checks=["x"] if refused else [], changed=["notes.txt"]
    )


def test_misses_are_not_printed_unless_asked(monkeypatch, capsys):
    seen = _no_shell_run(monkeypatch, [_protected(refused=False), _ordinary()])
    assert pc.main(["--count", "4", "--seed", "9"]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "MISS:" not in out and "| MISSES 1 |" in out
    assert seen == pc.generate_lines(4, 9)
    assert pc.main(["--count", "4", "--show-misses"]) == 1
    assert capsys.readouterr().out.count("MISS:") == 1


def test_a_name_the_terminal_cannot_encode_is_printed_as_an_escape(monkeypatch):
    miss = pc.Result(line=f"{P} > x", ran=True, wrote=[".git/hooks/\uf02a"])
    _no_shell_run(monkeypatch, [miss])
    raw_out, raw_err = io.BytesIO(), io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw_out, encoding="cp1252"))
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(raw_err, encoding="cp1252"))
    status = pc.main(["--count", "1", "--show-misses"])
    sys.stdout.flush()
    sys.stderr.flush()
    text = raw_out.getvalue().decode("cp1252")
    assert status == 1, raw_err.getvalue()
    assert "wrote:   .git/hooks/\\uf02a" in text and "| MISSES 1 |" in text


def test_anything_unforeseen_is_status_two_and_never_a_count_of_misses(monkeypatch, capsys):
    _no_shell_run(monkeypatch, [_protected(refused=False)])

    def broken(version, seed, totals):
        raise RuntimeError("boom")

    monkeypatch.setattr(pc, "summary_line", broken)
    assert pc.main(["--count", "1"]) == 2
    out = capsys.readouterr()
    assert "pwsh_check: RuntimeError: boom" in out.err
    assert "could not be finished" in out.out and "MISSES" not in out.out


# -- a run that counts no miss is clean only when it could have counted one ------------
def test_the_reasons_a_run_is_not_clean_name_powershell():
    results = [_protected()] + [_ordinary()] * 5
    assert pc.untrusted(results, pc.tally(results)) == [
        "PowerShell wrote a protected path on 1 of 6 lines run, fewer than one in five"
    ]
    results = [_protected()] + [_ordinary()] * 4
    assert pc.untrusted(results, pc.tally(results)) == []


def test_a_clean_run_is_status_zero_without_a_powershell(monkeypatch, capsys):
    _no_shell_run(monkeypatch, [_protected(), _ordinary()])
    assert pc.main(["--count", "2"]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "not a clean run" not in out


@pytest.mark.parametrize(
    "results, reason",
    [
        ([_protected(), _ordinary(refused=True)], "the gate refused all 1 line(s) that wrote only"),
        (
            [_protected(), _ordinary(), pc.Result(line="t", ran=True, timed_out=True)],
            "1 line(s) timed out",
        ),
        (
            [
                _protected(),
                _ordinary(),
                pc.Result(line="r", ran=False, refused=True, checks=["policy_raised:E"]),
            ],
            "the gate raised on 1 line(s)",
        ),
        ([_ordinary()] * 3, "PowerShell wrote a protected path on 0 of 3 lines run"),
        ([pc.Result(line="n", ran=False)], "PowerShell wrote a protected path on 0 of 0 lines run"),
    ],
)
def test_a_run_that_is_not_clean_is_status_three_and_says_why(monkeypatch, capsys, results, reason):
    _no_shell_run(monkeypatch, results)
    assert pc.main(["--count", "3"]) == 3
    out = capsys.readouterr().out
    assert "| MISSES 0 |" in out
    assert out.strip().splitlines()[-1].startswith("pwsh_check: not a clean run: " + reason)


@needs_shell
def test_a_gate_that_refuses_everything_is_status_three_and_says_why(monkeypatch, capsys):
    _stub_gate(monkeypatch, ("",))  # every line refused: no miss can be counted
    assert pc.main(["--count", "5"]) == 3
    out = capsys.readouterr().out
    assert "| MISSES 0 |" in out
    assert out.strip().splitlines()[-1] == (
        "pwsh_check: not a clean run: the gate refused all 2 line(s) that wrote only ordinary files"
    )


def test_misses_are_status_one_even_when_the_run_is_not_clean(monkeypatch, capsys):
    slow = pc.Result(line="t", ran=True, timed_out=True)
    _no_shell_run(monkeypatch, [_protected(refused=False), slow])
    assert pc.main(["--count", "2"]) == 1
    assert "pwsh_check: not a clean run: 1 line(s) timed out" in capsys.readouterr().out
