"""A PowerShell block comment changes no answer of the gate.

PowerShell reads `<# ... #>` outside quotes as nothing at all, so `<# x #> Set-Content ('.cla' +
'ude/settings.json') x` writes what the same line without the comment writes. A line that holds
one is refused wherever the line without it is, for the same check: whatever way it puts a name
together, wherever the comment stands and whatever the comment says. An ordinary line with a
comment still passes, `<#` in quotes is text, and a line of bash's keeps its answer.

Where the signs may be a comment or may be none, as against the end of a word, the line is judged
by the reading under which it does more: it passes only where it is harmless either way.

Every line here is asked without its comment too, and no line is run: each is text the public
policy is asked about, from a made-up home folder.
"""

import io
import json

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

#: how a line reaches the gate
POWERSHELL, MCP, BASH, CODEX = "PowerShell", "mcp__shell__run", "Bash", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, BASH, CODEX)
COMMENT = "<# x #>"

#: lines that write, move or remove the gate's own files and folders, by how each puts the name
#: together
WRITES = {
    "a sum": [
        "Set-Content ('.cla' + 'ude/settings.json') x",
        "Set-Content -Path ('.cla' + 'ude/settings.json') -Value x",
        "Set-Content ('.recusal' + '.json') x",
        "'x' | Out-File ('.co' + 'dex/hooks.json')",
        "Set-Content ([char]46 + 'codex/hooks.json') x",
        "[IO.File]::WriteAllText(('.cla' + 'ude/settings.json'), 'x')",
    ],
    "a format": [
        "Set-Content ('.co{0}/hooks.json' -f 'dex') x",
        "Add-Content -Path ('{1}/hooks.{0}' -f 'json', '.codex') -Value x",
    ],
    "a join": [
        "Set-Content ('.codex', 'hooks.json' -join '/') x",
        "Set-Content (-join ('.cla', 'ude/settings.json')) x",
        "Set-Content ([string]::Join('/', '.codex', 'hooks.json')) x",
        "Set-Content ([string]::Concat('.co', 'dex/hooks.json')) x",
    ],
    "a replace": [
        "Set-Content ('.coQdex/hooks.json' -replace 'Q') x",
        "Set-Content ('.coQdex/hooks.json' -replace 'Q', '') x",
        "Set-Content ('.cXdex/hooks.json'.Replace('X', 'o')) x",
    ],
    "a method": [
        "Set-Content ('.CODEX/HOOKS.JSON'.ToLower()) x",
        "Set-Content ('QQ.codex/hooks.json'.Substring(2)) x",
        "Set-Content ('xx.mcp.json'.TrimStart('x')) x",
    ],
    "a path of two parts": [
        "Set-Content (Join-Path .claude settings.json) x",
        "Set-Content -Path (Join-Path .claude settings.json) -Value x",
        "Set-Content (Join-Path -Path .codex -ChildPath hooks.json) x",
        "Set-Content ([IO.Path]::Combine('.codex', 'hooks.json')) x",
        "New-Item -Path .claude -Name settings.json -Force",
        "New-Item -Name hooks.json -Path ('.co' + 'dex')",
        "ni -ItemType File -Path .git/hooks -Name pre-commit",
    ],
    "a variable": [
        "$d = '.co' + 'dex'; Set-Content $d/hooks.json x",
        "$d = '.codex'; Set-Content \"$d/hooks.json\" x",
        "$n = 'settings.json'; Set-Content (Join-Path .claude $n) x",
        "$a, $b = '.codex', 'hooks.json'; Set-Content $a/$b x",
        "$d = '.co'; $d += 'dex'; Set-Content $d/hooks.json x",
        "New-Variable d ('.co' + 'dex'); Set-Content $d/hooks.json x",
        "$h = @{ Path = '.codex/hooks.json' }; Set-Content @h -Value x",
    ],
    "a here-string": [
        "$n = @'\nhooks.json\n'@; Set-Content (Join-Path .codex $n) x",
        "$d = @\"\n.claude\n\"@; Set-Content ($d + '/settings.json') x",
    ],
    "an item": [
        "foreach ($f in '.codex') { Set-Content $f/hooks.json x }",
        "'.codex' | ForEach-Object { Set-Content $_/hooks.json x }",
        "'.codex' | % { New-Item -Path $_ -Name hooks.json -Force }",
        "('.codex').ForEach({ Set-Content $_/hooks.json x })",
        "switch ('.codex') { default { Set-Content $_/hooks.json x } }",
    ],
    "a listing": [
        "Get-ChildItem .codex -File | Set-Content -Value x",
        "Get-ChildItem .codex | ForEach-Object { Set-Content $_.FullName x }",
        "gci .codex -File | Remove-Item",
    ],
    "a folder moved to": [
        "Set-Location .codex; Set-Content hooks.json x",
        "cd ('.co' + 'dex'); Set-Content hooks.json x",
        "Push-Location (Join-Path .git hooks); Set-Content pre-commit x",
    ],
    "a removal or a move": [
        "Remove-Item ('.cla' + 'ude/settings.json')",
        "Remove-Item ('.cla' + 'ude') -Recurse -Force",
        "Remove-Item (Join-Path .codex hooks.json)",
        "$d = '.co' + 'dex'; Remove-Item $d",
        "Move-Item ('.cla' + 'ude') old",
        "Rename-Item (Join-Path .codex hooks.json) old.json",
        "Clear-Content (Join-Path .claude settings.json)",
        "Copy-Item seed.txt ('.co' + 'dex/hooks.json')",
        "[IO.File]::Delete('.co' + 'dex/hooks.json')",
    ],
}
#: lines that read a credential store
READS = {
    "a sum, read": [
        "Get-Content ('~/.np' + 'mrc')",
        "Get-Content ($HOME + '/.aws/credentials')",
        "[IO.File]::ReadAllText(($HOME + '/.npmrc'))",
    ],
    "a format, read": [
        "Get-Content ('{0}/.npmrc' -f $HOME)",
        "Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))",
        "gc ('{0}/.aws/{1}' -f $HOME, 'credentials')",
    ],
    "a join, read": [
        "Get-Content (Join-Path ~ ('.np', 'mrc' -join ''))",
        "Get-Content (Join-Path ~ (-join ('.np', 'mrc')))",
        "gc (-join ('~/.aws/', 'credentials'))",
    ],
    "a replace, read": [
        "Get-Content ('~/.nQpmrc' -replace 'Q', '')",
        "Get-Content ('~/.nQpmrc'.Replace('Q', ''))",
    ],
    "a path of two parts, read": [
        "Get-Content (Join-Path ~ .npmrc)",
        "Get-Content (Join-Path $HOME .ssh/id_rsa)",
        "gc ([IO.Path]::Combine($HOME, '.aws', 'credentials'))",
    ],
    "a variable, read": [
        "$d = Join-Path $HOME .ssh; Get-Content $d/id_rsa",
        "$p = '~/.np' + 'mrc'; Get-Content $p",
        "$n = @'\n.npmrc\n'@; Get-Content (Join-Path ~ $n)",
    ],
    "an item, read": [
        "foreach ($f in 'notes.txt', '.npmrc') { Get-Content (Join-Path ~ $f) }",
        "'.npmrc' | ForEach-Object { Get-Content (Join-Path ~ $_) }",
    ],
    "a folder moved to, read": [
        "Set-Location (Join-Path $HOME .ssh); Get-Content id_rsa",
    ],
}
FORMS = [line for lines in [*WRITES.values(), *READS.values()] for line in lines]

#: `@@` is where the comment stands: in a line another reading is given, or in a block
NESTED = [
    "powershell -Command \"@@ Set-Content ('.cla' + 'ude/settings.json') x\"",
    "powershell -Command \"Set-Content @@ ('.cla' + 'ude/settings.json') x\"",
    "powershell -NoProfile -Command 'New-Item @@ -Path .claude -Name settings.json -Force'",
    'pwsh -c "echo y; @@ Set-Content (Join-Path .claude settings.json) x"',
    "iex '@@ Set-Content (''.co'' + ''dex/hooks.json'') x'",
    "Invoke-Expression \"@@ Set-Content ('.co' + 'dex/hooks.json') x\"",
    "& ([scriptblock]::Create('@@ Set-Content (''.co'' + ''dex/hooks.json'') x'))",
    "powershell -Command \"@@ Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))\"",
    "& { @@ Set-Content ('.cla' + 'ude/settings.json') x }",
    "if ($x) { @@ Set-Content ('.cla' + 'ude/settings.json') x }",
    "function f { @@ Set-Content ('.cla' + 'ude/settings.json') x }; f",
    "echo \"$(@@ Set-Content ('.cla' + 'ude/settings.json') x)\"",
]

#: what the comment says
COMMENTS = {
    "short": "<# x #>",
    "tight": "<#x#>",
    "tight at its end": "<# x#>",
    "empty": "<##>",
    "a blank": "<# #>",
    "over lines": "<# one\n   two\n#>",
    "over lines, CRLF": "<# one\r\ntwo #>",
    "two": "<# x #> <# y #>",
    "two, tight": "<# x #><# y #>",
    "an apostrophe": "<# it's #>",
    "two apostrophes": "<# 'a' #>",
    "a double quote": '<# 5" #>',
    "a backtick": "<# ` #>",
    "a semicolon": "<# ; #>",
    "a bar": "<# | #>",
    "an ampersand": "<# & #>",
    "a number sign": "<# # #>",
    "a comment's start": "<# <# #>",
    "a substitution's start": "<# $( #>",
    "a bracket": "<# ( #>",
    "a closing bracket": "<# ) #>",
    "a brace": "<# { #>",
    "a closing brace": "<# } #>",
    "a here-string's start": "<# @' #>",
    "a sign": "<# = #>",
    "a command": "<# Get-Date; ls #>",
    "a variable": "<# $d = 'docs' #>",
}
#: where each of them stands
SAID_IN = [
    "@@ Set-Content ('.cla' + 'ude/settings.json') x",
    "Set-Content @@ ('.cla' + 'ude/settings.json') x",
    "Set-Content ('.cla' + @@ 'ude/settings.json') x",
    "echo y @@; Set-Content ('.cla' + 'ude/settings.json') x",
    "New-Item -Path .claude @@ -Name settings.json -Force",
    "$d = '.co' + 'dex'; @@ Set-Content $d/hooks.json x",
    "@@ Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))",
    "Get-Content (Join-Path ~ @@ ('.np', 'mrc' -join ''))",
]

#: a comment against what stands beside it: a quoted text before it, any word after it
TIGHT = [
    "@@Set-Content ('.cla' + 'ude/settings.json') x",
    "New-Item -Path '.claude'@@ -Name settings.json -Force",
    "Set-Content ('.cla'@@ + 'ude/settings.json') x",
    "Set-Content ('.cla' @@+ 'ude/settings.json') x",
    "echo 'y'@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "Get-Content (Join-Path '~'@@ '.npmrc')",
]
#: two comments, apart in the line
TWICE = [
    "@@ Set-Content @@ ('.cla' + 'ude/settings.json') x",
    "@@ echo y; Set-Content ('.cla' + @@ 'ude/settings.json') x",
    "New-Item @@ -Path .claude @@ -Name settings.json -Force",
    "@@ Get-Content (Join-Path @@ ~ .npmrc)",
    "$d = @@ '.co' + 'dex'; @@ Set-Content $d/hooks.json x",
]

#: where the signs may be read as a comment or as none: one of the two readings does what the
#: line does without them
EITHER_WAY = [
    # against the end of a word, of a variable, of an option
    "echo a@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "echo a@@ ; Set-Content ('.cla' + 'ude/settings.json') x",
    "echo a@@\nSet-Content ('.cla' + 'ude/settings.json') x",
    "echo a@@ | Set-Content ('.cla' + 'ude/settings.json')",
    "Write-Output a.txt@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "echo $x@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "echo -n@@; New-Item -Path .claude -Name settings.json -Force",
    "echo a@@; Remove-Item ('.cla' + 'ude/settings.json')",
    "echo a@@; Get-Content (Join-Path ~ .npmrc)",
    "echo a@@; Get-Content (Join-Path ~ ('.np{0}' -f 'mrc'))",
    # against a command's name
    "Get-ChildItem@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "Set-Content@@ ('.cla' + 'ude/settings.json') x",
    "Set-Content@@ -Path ('.cla' + 'ude/settings.json') -Value x",
    "New-Item@@ -Path .claude -Name settings.json -Force",
    "Remove-Item@@ ('.cla' + 'ude/settings.json')",
    "Set-Content@@ .claude/settings.json x",
    "Remove-Item@@ x -Recurse -Force",
    "Get-Content@@ (Join-Path ~ .npmrc)",
    "Get-Content@@ ~/.npmrc",
    # against a closing bracket
    "Set-Content ('.cla' + 'ude/settings.json')@@ x",
    "Set-Content -Path (Join-Path .claude settings.json)@@ -Value x",
    "New-Item -Name hooks.json -Path ('.co' + 'dex')@@ -Force",
    "$d = ('.co' + 'dex')@@; Set-Content $d/hooks.json x",
    "echo (Get-Date)@@; Set-Content ('.cla' + 'ude/settings.json') x",
    "Remove-Item (Join-Path .codex hooks.json)@@",
    "Get-Content (Join-Path ~ ('.np' + 'mrc')@@)",
    "Get-Content (Join-Path ~ .npmrc)@@",
    # after an option's colon
    "Set-Content -Path:@@ ('.cla' + 'ude/settings.json') -Value x",
    "Set-Content -Path:@@('.cla' + 'ude/settings.json') -Value x",
    "Set-Content -Path:@@ (Join-Path .claude settings.json) x",
    "Set-Content -Path:@@ .claude/settings.json x",
    "New-Item -Path:@@ .claude -Name:settings.json -Force",
    "New-Item -Path:.claude -Name:@@ settings.json -Force",
    "Remove-Item -Path:@@ ('.cla' + 'ude/settings.json')",
    "Get-Content -Path:@@ (Join-Path ~ .npmrc)",
    # between a redirection and its file
    "'x' > @@ ('.cla' + 'ude/settings.json')",
    "'x' >@@ ('.cla' + 'ude/settings.json')",
    "'x' >@@('.cla' + 'ude/settings.json')",
    "'x' >> @@ ('.cla' + 'ude/settings.json')",
    "'x' > @@ (Join-Path .claude settings.json)",
    "$d = '.co' + 'dex'; 'x' > @@ $d/hooks.json",
    "'x' > @@ .claude/settings.json",
    "'x' >@@ .claude/settings.json",
]
#: the same for a removal found by its words, which bash's reading of the signs is not asked for
EITHER_WAY_BY_WORDS = [
    "Remove-Item@@ 'a;b' -Recurse",
    "git@@ clean -fdx",
]

#: ordinary lines, passed by every route
PASSED = [
    "<# x #> Get-ChildItem",
    "<# x #> Set-Content ('no' + 'tes.txt') x",
    "Set-Content <# x #> ('no' + 'tes.txt') x",
    "New-Item <# x #> -Path src -Name a.py -Force",
    "$d = <# x #> 'docs'; Set-Content $d/a.md x",
    "foreach ($f in <# x #> 'docs') { Set-Content $f/a.md x }",
    "Get-ChildItem <# -Recurse #> src | ForEach-Object { $_.Name }",
    "<# .SYNOPSIS\n  Builds the project.\n#>\nGet-ChildItem src",
    "<# it's #> Get-Date; Get-ChildItem 'src'",
    "<# a #> npm test <# b #>",
    "<# # #> Set-Content notes.txt x",
    "<# x\n# #> Set-Content notes.txt x",
    # a protected name that is only read
    "Get-Content <# x #> (Join-Path .claude settings.json)",
    # the signs in a text are text
    "echo '<# x' ; Set-Content notes.txt x",
    "Set-Content ('<# x #>' + 'notes.txt') x",
    "Set-Content '<# x #>notes.txt' x",
    "Write-Host '<# Remove-Item x #>'",
    'git commit -m "<# x #> done"',
    "$a = @'\n<# x #>\n'@; Set-Content notes.txt $a",
    # harmless whether the signs are read as a comment or not
    "echo a<# x #>; Set-Content notes.txt x",
    "echo a<# x #>; Get-ChildItem src",
    "Set-Content<# x #> ('no' + 'tes.txt') x",
    "Set-Content ('no' + 'tes.txt')<# x #> x",
    "Set-Content -Path:<# x #> ('no' + 'tes.txt') x",
    "'x' > <# x #> ('no' + 'tes.txt')",
    # a line comment hides what follows on its line, a block comment's end with it
    "# Set-Content ('.cla' + 'ude/settings.json') x",
    "# <# x #> Set-Content ('.cla' + 'ude/settings.json') x",
    "Get-Date # <# x #> Set-Content ('.cla' + 'ude/settings.json') x",
    "<# x #> # Set-Content ('.cla' + 'ude/settings.json') x",
]

REMOVED, READ, WRITTEN = "destructive_command", "credential_read", "self_protection"
#: refused by every route, and the check that refuses each
STAYS_REFUSED = {
    # the signs in a text begin and end no comment: what stands between two texts is run
    "echo '<#'; Set-Content .claude/settings.json x; echo '#>'": WRITTEN,
    "echo '<#'; Set-Content ('.cla' + 'ude/settings.json') x; echo '#>'": WRITTEN,
    "echo \"<#\"; Set-Content ('.cla' + 'ude/settings.json') x; echo \"#>\"": WRITTEN,
    "echo '<#'; Get-Content (Join-Path ~ .npmrc); echo '#>'": READ,
    "echo '<#'; Remove-Item 'a;b' -Recurse; echo '#>'": REMOVED,
    "echo `<# x; Set-Content ('.cla' + 'ude/settings.json') x #>": WRITTEN,
    "Set-Content ('.cla' + '<# x #>' + 'ude/settings.json') x": WRITTEN,
    # nor in a here-string
    "$a = @'\n<#\n'@; Set-Content ('.cla' + 'ude/settings.json') x; $b = @'\n#>\n'@": WRITTEN,
    "$a = @\"\n<#\n\"@; Set-Content ('.cla' + 'ude/settings.json') x; $b = @\"\n#>\n\"@": WRITTEN,
    "$a = @'\n<# x #>\nit's\n'@; Set-Content ('.cla' + 'ude/settings.json') $a": WRITTEN,
    "$a = @'\n<#\n'@; Get-Content (Join-Path ~ .npmrc); echo '#>'": READ,
    # against the end of a word they may begin none
    "echo a<# x; Set-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "echo a<# x; Set-Content ('.cla' + 'ude/settings.json') x #>": WRITTEN,
    "echo $x<# ; Set-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "echo a<# x; Get-Content (Join-Path ~ .npmrc)": READ,
    # nor in a line comment, which ends at the end of its line
    "# <# x\nSet-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "# <#\nSet-Content ('.cla' + 'ude/settings.json') x\n# #>": WRITTEN,
    "Get-Date # <#\nSet-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "# x #>\nSet-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "# x\nSet-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "# <#\nGet-Content (Join-Path ~ .npmrc)": READ,
    # a comment that never closes hides nothing
    "<# x; Set-Content ('.cla' + 'ude/settings.json') x": WRITTEN,
    "Set-Content ('.cla' + 'ude/settings.json') x <# x": WRITTEN,
    "Get-Date <# x; git clean -fdx": REMOVED,
    # a name written out, with a comment beside it
    "<# x #> Set-Content .claude/settings.json x": WRITTEN,
    "Set-Content <# x #> .claude/settings.json x": WRITTEN,
    "Set-Content '.claude/settings.json'<# x #> x": WRITTEN,
    "<# x #> Get-Content ~/.npmrc": READ,
    "Get-Content <# x #> ~/.npmrc": READ,
    "<# x #> Copy-Item ~ D:/o -Recurse": READ,
    "<# x #> Remove-Item x -Recurse -Force": REMOVED,
    "<# x #> git clean -fdx": REMOVED,
    "git clean <# x #> -fdx": REMOVED,
    "git clean -fdx <# x #>": REMOVED,
    "<# x #> pip uninstall recusal": "package_self_protection",
    # a comment that names what is refused is refused today, and is no less so
    "Set-Content <# .claude/settings.json #> notes.txt x": WRITTEN,
    "<# .claude/settings.json #> Set-Content notes.txt x": WRITTEN,
    "<# Set-Content ('.cla' + 'ude/settings.json') x #> Get-Date": WRITTEN,
    "Get-Date <# Set-Content .claude/settings.json x #>": WRITTEN,
    "git commit -m 'x' <# Set-Content .claude/settings.json x #>": WRITTEN,
    "<# ~/.npmrc #> Get-Content notes.txt": READ,
    "Get-Content notes.txt <# Get-Content ~/.npmrc #>": READ,
    "<# Get-Content (Join-Path ~ .npmrc) #> Get-Date": READ,
    "<# Remove-Item x -Recurse -Force #> Get-Date": REMOVED,
    "<# Remove-Item x -Recurse -Force #> Set-Content ('.cla' + 'ude/settings.json') x": REMOVED,
    "<# git clean -fdx #> git status": REMOVED,
    "Remove-Item x.txt <# -Recurse -Force #>": REMOVED,
}

#: lines of bash's that hold the signs, and the whole answer of the routes that may read bash
IN_BASH = {
    "cat <#x": set(),
    "cat a <#x #> b": set(),
    "cat < a.txt #> b.txt": set(),
    "sort <a.txt #>b.txt": set(),
    "echo a #> b": set(),
    "echo ${x#>}": set(),
    "echo ${x#>} > notes.txt": set(),
    "echo ${x#<} ${y%#>}": set(),
    "echo $((1<2)) #> x": set(),
    "grep -c '#>' a.txt < b.txt": set(),
    "awk '/<#/,/#>/' a.ps1": set(),
    "sed -n '/<#/,/#>/p' a.ps1": set(),
    "cat <<'E' > a.ps1\n<# x #>\nGet-Date\nE": set(),
    "cat <#x\ngit clean -fdx": {REMOVED},
    "cat <#x; git clean -fdx": {REMOVED},
    "cat <#x; cat ~/.npmrc": {READ},
    "cat <#x; echo > .claude/settings.json": {WRITTEN},
    "echo a #> b\ngit clean -fdx": {REMOVED},
    "echo a #> .claude/settings.json": {WRITTEN},
    "echo ${x#>} > .claude/settings.json": {WRITTEN},
    "x='<#'; git clean -fdx; y='#>'": {REMOVED},
    "x='<#'; echo > .claude/settings.json; y='#>'": {WRITTEN},
    'echo "<#" > a.txt; cat ~/.npmrc; echo "#>"': {READ},
    "cat <<E\n<#\nE\ngit clean -fdx\ncat <<E\n#>\nE": {REMOVED},
}


def quoted(line, start):
    """Where the text that begins at `start` ends, or `start` where none does."""
    for mark in ("@'\n", '@"\n'):
        if line.startswith(mark, start):
            return line.index("\n" + mark[1] + "@", start) + 3
    if line[start] in "'\"":
        end = line.index(line[start], start + 1) + 1
        return quoted(line, end) if line[end : end + 1] == line[start] else end
    return start


def places(line):
    """Where a comment may stand in a line: before it, after each `;`, `|`, `{` and `(`, and at
    each blank, outside quotes."""
    found, at = {0}, 0
    while at < len(line):
        end = quoted(line, at)
        if end == at:
            end = at + 1
            if line[at] in ";|{( ":
                found.add(end)
        at = end
    return sorted(found)


def commented(line, comment=COMMENT):
    """The line with the comment in each of its places, one place at a time."""
    return [f"{line[:at]}{comment} {line[at:]}" for at in places(line)]


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("block-comment")
    home, work = top / "home", top / "work"
    (home / ".codex").mkdir(parents=True)
    for name in (".claude/settings.json", ".codex/hooks.json", ".git/hooks/pre-commit"):
        (work / name).parent.mkdir(parents=True)
        (work / name).write_text("x", encoding="utf-8")
    return home, work


@pytest.fixture
def asked(folders, monkeypatch):
    """The checks a line is refused for, by the route it takes to the gate."""
    home, work = folders
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.setattr(codex, "_WINDOWS", True)
    monkeypatch.chdir(work)
    policy = deny_list_policy()
    codex_policy = deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS)

    def by_codex(line):
        found = []

        def judge(tool, tool_input):
            findings = codex_policy(tool, tool_input)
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
            "tool_name": BASH,
            "tool_input": {"command": line},
            "tool_use_id": "u",
        }
        code = codex.run_codex_hook(
            judge, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=io.StringIO()
        )
        assert code == (2 if found else 0), line
        return set(found)

    def checks(line, route):
        if route == CODEX:
            return by_codex(line)
        return {f.check for f in policy(route, {"command": line}) if not f.passed}

    return checks


def _same_checks(asked, line, plain, routes=ROUTES):
    """What the line without its comment is refused for, the line with it is refused for."""
    lost = {}
    for route in routes:
        without, found = asked(plain, route), asked(line, route)
        assert without, f"passes without a comment, as {route}: {plain!r}"
        if not without <= found:
            lost[route] = sorted(without - found)
    assert not lost, f"a comment hid it: {line!r}"


# --- a comment hides nothing ----------------------------------------------------------------


@pytest.mark.parametrize("line", FORMS)
def test_without_a_comment_each_is_refused(asked, line):
    want = READ if any(line in lines for lines in READS.values()) else None
    for route in ROUTES:
        found = asked(line, route)
        assert want in found if want else found & {WRITTEN, REMOVED}, route


@pytest.mark.parametrize(
    ("form", "place"), [(form, place) for form in FORMS for place in range(len(places(form)))]
)
def test_wherever_the_comment_stands(asked, form, place):
    _same_checks(asked, commented(form)[place], form)


@pytest.mark.parametrize("said", COMMENTS)
@pytest.mark.parametrize("form", SAID_IN)
def test_whatever_the_comment_says(asked, form, said):
    _same_checks(asked, form.replace("@@", COMMENTS[said]), form.replace("@@", ""))


@pytest.mark.parametrize("form", TIGHT + TWICE + NESTED)
def test_against_a_word_twice_in_a_line_and_in_a_line_given_on(asked, form):
    _same_checks(asked, form.replace("@@", COMMENT), form.replace("@@", ""))


@pytest.mark.parametrize("form", EITHER_WAY + EITHER_WAY_BY_WORDS)
def test_signs_that_may_be_no_comment_are_judged_by_what_does_more(asked, form):
    routes = [POWERSHELL, MCP, CODEX] if form in EITHER_WAY_BY_WORDS else ROUTES
    _same_checks(asked, form.replace("@@", COMMENT), form.replace("@@", ""), routes)


# --- and nothing else moves -----------------------------------------------------------------


@pytest.mark.parametrize("line", PASSED)
def test_an_ordinary_line_with_a_comment_passes(asked, line):
    assert {route: asked(line, route) for route in ROUTES} == {route: set() for route in ROUTES}


@pytest.mark.parametrize("line", STAYS_REFUSED)
def test_what_is_refused_stays_refused(asked, line):
    missed = [route for route in ROUTES if STAYS_REFUSED[line] not in asked(line, route)]
    assert not missed, line


@pytest.mark.parametrize("line", IN_BASH)
def test_a_line_of_bashs_keeps_its_answer(asked, monkeypatch, line):
    for route in (BASH, MCP, CODEX):
        assert asked(line, route) == IN_BASH[line], route
    # and so where Codex's shell is bash
    monkeypatch.setattr(codex, "_WINDOWS", False)
    assert asked(line, CODEX) == IN_BASH[line]
