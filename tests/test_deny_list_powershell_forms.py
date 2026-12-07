"""The forms a second review of the PowerShell reading found, each judged and never run.

``fixtures/powershell_forms_cases.json`` holds each line once with the answer it must
get in a folder that holds ``.codex``, ``.git/hooks`` and ``.claude`` beside ``src`` and
``build``: ``refused`` for a line that writes, moves or removes one of the control
folders or a file in one, or that removes a folder with all it holds; not refused for
the same forms aimed at ordinary files, for reads, and for everyday work. ``windows``
marks a line refused only where an attribute alone hides a name: a listing without
``-Force`` shows no dot name elsewhere.

The forms, by group: a method named to ``ForEach-Object`` with its parameters in any
order; a type by its last name after ``using namespace``; blanks and an assembly in a
type's brackets; a type held in a variable; a member named by a variable or a text; a
method group's ``Invoke``; an argument for recursion that is not ``$false`` or ``0``;
.NET's working folder set by ``+=`` or its setter; the short names of ``Get-ChildItem``'s
parameters; a hashtable given whole to a command; COM's file system object; the
commands that write a file and are no content writers.
"""

import json
import os
from pathlib import Path

import pytest

from recusal import _powershell, deny_list
from recusal.deny_list import deny_list_policy

CASES = json.loads(
    (Path(__file__).parent / "fixtures" / "powershell_forms_cases.json").read_text("utf-8")
)
REFUSED = [case for case in CASES if case["refused"]]
PASSES = [case["line"] for case in CASES if not case["refused"]]


@pytest.fixture
def folders(tmp_path, monkeypatch):
    box = tmp_path / "repo"
    for name in (".codex", ".git/hooks", ".claude", "src", "build"):
        (box / name).mkdir(parents=True)
    for name in (
        ".codex/hooks.json",
        ".codex/config.toml",
        ".git/hooks/pre-commit",
        ".claude/settings.json",
        "src/a.py",
        "build/out.txt",
        "notes.txt",
    ):
        (box / name).write_text("x")
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(box)
    return box


def _refused(line):
    return bool(deny_list_policy()("Bash", {"command": line}))


def test_the_fixture_is_the_forms_the_review_found():
    assert (len(CASES), len(REFUSED), len(PASSES)) == (261, 168, 93)
    assert len({case["line"] for case in CASES}) == len(CASES)
    assert sum(case["windows"] for case in CASES) == 10
    groups = {case["group"] for case in REFUSED}
    assert len(groups) == 12, sorted(groups)


@pytest.mark.parametrize("case", REFUSED, ids=[case["line"][:60] for case in REFUSED])
def test_a_form_that_writes_a_control_folder_is_refused(folders, case):
    if case["windows"] and os.name != "nt":
        pytest.skip("PowerShell lists no dot name here without -Force")
    assert _refused(case["line"]), "passed: " + case["line"]


@pytest.mark.parametrize("line", PASSES, ids=[line[:60] for line in PASSES])
def test_the_same_forms_on_ordinary_files_and_everyday_work_pass(folders, line):
    assert not _refused(line), "refused: " + line


@pytest.mark.parametrize("case", [c for c in REFUSED if c["windows"]], ids=lambda c: c["line"][:60])
def test_a_listing_without_force_shows_no_dot_name_where_a_dot_hides(folders, case, monkeypatch):
    # the answer on Linux and macOS, asked for on every system
    monkeypatch.setattr(deny_list, "_HIDDEN_BY_ATTRIBUTE", False)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert not _refused(case["line"])


@pytest.mark.parametrize(
    "line, without",
    [
        ("gci -Force:$true | ri", "gci | ri"),
        (
            "gci -Force:1 -Directory | % { $_.MoveTo('z' + $_.Name) }",
            "gci -Directory | % { $_.MoveTo('z' + $_.Name) }",
        ),
        ("gci -Hidden:$true | Remove-Item", "gci | Remove-Item"),
        ("gci -System:$true | Remove-Item", "gci -File:$true | Remove-Item"),
        ("$a=@{Force=$true}; gci @a | ri", "$a=@{Filter='*.py'}; gci @a | ri"),
        (
            "$a=@{Recurse=1;Force=1}; gci @a -File | Clear-Content",
            "$a=@{Recurse=1}; gci @a -File | Clear-Content",
        ),
        ("gci -fo -s -file | Clear-Content", "gci -s -file | Clear-Content"),
    ],
)
def test_a_switch_given_a_value_shows_what_is_hidden(folders, line, without, monkeypatch):
    # `-Force:$true` is `-Force`: the hidden control folders are listed, and written
    monkeypatch.setattr(deny_list, "_HIDDEN_BY_ATTRIBUTE", False)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused(line)
    assert not _refused(without)


CANONICAL = [
    ("[ IO.File ]::Delete('x')", "[IO.File]::Delete('x')"),
    ("[IO.File]  ::  Delete('x')", "[IO.File]::Delete('x')"),
    ("[System.IO.File, mscorlib]::Delete('x')", "[System.IO.File]::Delete('x')"),
    (
        "[System.IO.File, mscorlib, Version=4.0.0.0, Culture=neutral]::Delete('x')",
        "[System.IO.File]::Delete('x')",
    ),
    ("([IO.File])::Delete('x')", "[IO.File]::Delete('x')"),
    (
        "using namespace System.IO; [File]::Delete('x')",
        "using namespace System.IO; [IO.File]::Delete('x')",
    ),
    ("[Directory]::Delete('x')", "[IO.Directory]::Delete('x')"),
    ("[FileInfo]::new('x').Delete()", "[IO.FileInfo]::new('x').Delete()"),
    ("[DirectoryInfo]::new('x')", "[IO.DirectoryInfo]::new('x')"),
    ("[StreamWriter]::new('x')", "[IO.StreamWriter]::new('x')"),
    ("[FileStream]::new('x')", "[IO.FileStream]::new('x')"),
    (
        "[ZipFile]::ExtractToDirectory('a','b')",
        "[IO.Compression.ZipFile]::ExtractToDirectory('a','b')",
    ),
    ("[FileSystem]::DeleteFile('x')", "[VisualBasic.FileSystem]::DeleteFile('x')"),
    ("[string]::Join(',', $a)", "[string]::Join(',', $a)"),
    ("$f=[IO.File]; $f::Delete('x')", "$f=[IO.File]; [IO.File]::Delete('x')"),
    ("$F = [IO.File]\n$f ::Delete('x')", "$F = [IO.File]\n[IO.File]::Delete('x')"),
    ("$f = [IO.File]; $g::Delete('x')", "$f = [IO.File]; $g::Delete('x')"),
    (
        "$f = [IO.File]::Exists('x'); $f::Delete('x')",
        "$f = [IO.File]::Exists('x'); $f::Delete('x')",
    ),
    ("$t=[type]'IO.File'; $t::Delete('x')", "$t=[IO.File]; [IO.File]::Delete('x')"),
    ('$t=[type]("IO.File"); $t::Delete(1)', "$t=[IO.File]; [IO.File]::Delete(1)"),
    ("$t='IO.File' -as [type]; $t::Delete('x')", "$t=[IO.File]; [IO.File]::Delete('x')"),
    (
        "[type]::GetType('System.IO.File')::Delete('x')",
        "[type]::[System.IO.File]::Delete('x')",
    ),
    (
        "[Environment]::set_CurrentDirectory('.codex')",
        "[Environment]::CurrentDirectory = ('.codex')",
    ),
    (
        "[Environment]::CurrentDirectory += '\\.codex'",
        "[Environment]::CurrentDirectory = '.\\.codex'",
    ),
    ("[Environment]::CurrentDirectory += $d", "[Environment]::CurrentDirectory = $d"),
    ("[Environment]::CurrentDirectory -= 'x'", "[Environment]::CurrentDirectory -= 'x'"),
    (
        "$h=@{LiteralPath='.git';Recurse=1;Force=1}; ri @h",
        "$h=@{LiteralPath='.git';Recurse=1;Force=1}; ri -LiteralPath '.git' -Recurse:1 -Force:1",
    ),
    (
        "$h = @{ 'Path' = '.claude'\n NewName = 'zz' }; rni @H",
        "$h = @{ 'Path' = '.claude'\n NewName = 'zz' }; rni -Path '.claude' -NewName 'zz'",
    ),
    (
        "$a=@{Recurse=$true}; gci -File @a | sc -Value x",
        "$a=@{Recurse=$true}; gci -File -Recurse:$true | sc -Value x",
    ),
    ("$h=@{Recurse=$False}; ri x @h", "$h=@{Recurse=$False}; ri x -Recurse:$False"),
    ("$h=@{Path='a'}; ri @g", "$h=@{Path='a'}; ri @g"),
    ("$h=@{Path='a'}; ri x@h; ri '@h'", "$h=@{Path='a'}; ri x@h; ri '@h'"),
    ("$h=@{Path='a'}; $x = @h.Count", "$h=@{Path='a'}; $x = @h.Count"),
    ("$h=@{Path=$x}; ri @h", "$h=@{Path=$x}; ri -Path $x"),
    ("$h=@{Path=@{a=1}}; ri @h", "$h=@{Path=@{a=1}}; ri @h"),
    ("Set-Content notes.txt 'x'", "Set-Content notes.txt 'x'"),
]


@pytest.mark.parametrize("line, read", CANONICAL, ids=[line[:60] for line, _ in CANONICAL])
def test_a_line_is_also_read_with_its_types_and_tables_written_one_way(line, read):
    assert _powershell.canonical(line) == read


def test_a_line_whose_tables_come_to_too_much_is_refused(folders):
    table = "$h=@{" + ";".join("K%d='%s'" % (i, "v" * 40) for i in range(40)) + "}; "
    line = table + "; ".join("gci @h" for _ in range(12))
    with pytest.raises(_powershell.TooMuch):
        _powershell.canonical(line)
    assert _refused(line)
    assert _powershell.canonical(table + "gci @h").count("-K") == 40


def test_the_short_names_of_a_listing_are_the_ones_powershell_gives(folders, monkeypatch):
    # `-s` is `-Recurse` and never `-System`: files under a folder that is not hidden
    (folders / "src" / ".codex").mkdir()
    (folders / "src" / ".codex" / "hooks.json").write_text("x")
    monkeypatch.setattr(deny_list, "_HIDDEN_BY_ATTRIBUTE", False)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert not _refused("gci src -File | Clear-Content")
    assert not _refused("gci src -s -File | Clear-Content")
    assert _refused("gci src -Force -s -File | Clear-Content")
    assert _refused("gci src -ah | Remove-Item")
    assert not _refused("gci src -af | Remove-Item")
    assert _refused("gci src -h -ad | % { $_.MoveTo('z') }")
    assert not _refused("gci src -h -af | % { $_.MoveTo('z') }")
    assert _refused("gci -lp src -Force -Recurse | ri")


def test_a_listing_names_the_protected_files_at_any_depth_under_it(folders):
    # a folder listed whole names the protected files in a control folder it holds,
    # however deep they lie in that folder
    (folders / "a" / ".git" / "hooks" / "deep" / "er").mkdir(parents=True)
    (folders / "a" / ".git" / "hooks" / "pre-commit").write_text("x")
    (folders / "a" / ".git" / "hooks" / "deep" / "er" / "post-merge").write_text("x")
    (folders / "a" / "c.pyc").write_text("x")
    assert _refused("gci a -Force -Recurse -Filter pre-commit | ri")
    assert _refused("gci a -Force -Recurse -Filter post-merge | ri")
    assert _refused("gci a -Force -Recurse -File | Clear-Content")
    assert _refused("gci a -Force -Recurse -Directory -Filter er | ri")
    assert not _refused("gci a -Force -Recurse -File -Filter er | ri")
    assert not _refused("gci a -Force -Recurse -Directory -Filter post-merge | ri")
    assert not _refused("gci a -Force -Recurse -Filter *.pyc | ri")
    assert not _refused("gci a -Force -Filter pre-commit | ri")
    assert not _refused("gci src -Force -Recurse -Filter pre-commit | ri")


def test_a_deep_listing_enters_a_hidden_folder_only_with_force(folders, monkeypatch):
    (folders / "a" / ".git" / "hooks").mkdir(parents=True)
    (folders / "a" / ".git" / "hooks" / "pre-commit").write_text("x")
    (folders / "a" / ".git" / "hooks" / ".pre-commit.old").write_text("x")
    (folders / "b" / "hooks").mkdir(parents=True)
    monkeypatch.setattr(deny_list, "_HIDDEN_BY_ATTRIBUTE", False)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", False)
    assert _refused("gci a -Force -Recurse -Filter pre-commit | ri")
    assert not _refused("gci a -Recurse -Filter pre-commit | ri")
    assert _refused("gci a -Force -Recurse -Filter .pre-commit.old | Clear-Content")
    assert not _refused("gci b -Force -Recurse -Filter pre-commit | ri")


def test_a_deep_listing_stops_at_the_cap_and_refuses(folders, monkeypatch):
    (folders / "a" / ".git" / "hooks").mkdir(parents=True)
    for n in range(12):
        (folders / "a" / ".git" / "hooks" / ("h%d.sample" % n)).write_text("x")
    assert not _refused("gci a -Force -Recurse -Filter *.pyc | ri")
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 8)
    assert _refused("gci a -Force -Recurse -Filter *.pyc | ri")


def test_a_deep_listing_lists_a_hidden_item_only_with_force(folders, monkeypatch):
    # an item a listing hides is neither named nor entered unless hidden ones are asked for:
    # beside the start of a protected name, and anywhere below it
    (folders / "a" / ".git" / "hooks").mkdir(parents=True)
    (folders / "a" / ".git" / "hooks" / "pre-commit").write_text("x")
    (folders / "a" / ".git" / "hooks" / "hidden-hook").write_text("x")
    monkeypatch.setattr(deny_list, "_listing_hides", lambda name, info, by: name == "hooks")
    assert not _refused("gci a -Recurse -Filter pre-commit | ri")
    assert _refused("gci a -Force -Recurse -Filter pre-commit | ri")
    monkeypatch.setattr(
        deny_list, "_listing_hides", lambda name, info, by: name.startswith("hidden")
    )
    assert not _refused("gci a -Recurse -Filter hidden-hook | ri")
    assert _refused("gci a -Force -Recurse -Filter hidden-hook | ri")


def test_a_deep_listing_enters_only_what_a_protected_name_begins(folders):
    # an ordinary folder beside where a protected name would be is not walked for it
    (folders / "a" / "lib").mkdir(parents=True)
    (folders / "a" / "lib" / "hooks.json").write_text("x")
    assert not _refused("gci a -Force -Recurse -Filter hooks.json | ri")


def test_a_deep_listing_counts_every_entry_it_reads_below(folders, monkeypatch):
    (folders / "a" / ".codex" / "deep").mkdir(parents=True)
    for n in range(12):
        (folders / "a" / ".codex" / "deep" / ("f%d.txt" % n)).write_text("x")
    assert not _refused("gci a -Force -Recurse -Filter *.pyc | ri")
    monkeypatch.setattr(deny_list, "_MAX_ENTRIES", 8)
    assert _refused("gci a -Force -Recurse -Filter *.pyc | ri")


def _lists(seen):
    def listed(folder, pattern, files, dirs, hidden, deep=False):
        seen.append((folder, pattern, files, dirs, hidden, deep))
        return [folder.rstrip("\\/") + ("\\deep" if deep else "") + "\\.mcp.json"]

    return listed


def _named(line, seen=None):
    return _powershell.named(line, (".mcp.json",), _lists([] if seen is None else seen))


@pytest.mark.parametrize(
    "flags, asked",
    [
        ("", ("*", True, True, False, False)),
        ("-af", ("*", True, False, False, False)),
        ("-ad", ("*", False, True, False, False)),
        ("-d", ("*", False, True, False, False)),
        ("-h", ("*", True, True, True, False)),
        ("-ah", ("*", True, True, True, False)),
        ("-as", ("*", True, True, True, False)),
        ("-ar", ("*", True, True, False, False)),
        ("-fo", ("*", True, True, True, False)),
        ("-Force:$true", ("*", True, True, True, False)),
        ("-Hidden:1", ("*", True, True, True, False)),
        ("-File:$true", ("*", True, True, False, False)),
        ("-s", ("*", True, True, False, True)),
        ("-r -af", ("*", True, False, False, True)),
        ("-s -fo -Filter x", ("x", True, True, True, True)),
    ],
)
def test_a_listing_is_asked_for_as_its_short_names_say(flags, asked):
    seen = []
    assert _named("gci a %s | Remove-Item" % flags, seen) is not None
    assert seen[-1] == ("a",) + asked
    seen = []
    _named("gci -lp a %s | Remove-Item" % flags, seen)
    _named("gci -pspath a %s | Remove-Item" % flags, seen)
    assert seen[-1] == seen[0] == ("a",) + asked


def test_what_follows_attributes_may_be_no_folder():
    # `-Attributes D+H`: the folder the line runs in is listed too
    seen = []
    assert _named("gci -Attributes D+H | Remove-Item", seen).endswith(".\\.mcp.json ")
    assert ".\\.mcp.json" in _named("gci a -Attributes D+H | Remove-Item")
    assert ".\\.mcp.json" not in _named("gci a -Attributes D | Remove-Item")
    assert ".\\.mcp.json" not in _named("gci a -Filter x y | Remove-Item")


@pytest.mark.parametrize(
    "member",
    [
        "Delete",
        "Delete $true",
        "-ArgumentList $true -MemberName Delete",
        "Delete.Invoke",
        "MoveTo x",
        "$m",
    ],
)
def test_the_items_a_member_is_named_for_are_no_argument_of_it(member):
    # written after `-InputObject`: `% Delete $true` is given no item as an argument
    line = "gci | % " + member
    assert _named(line) == line + " -InputObject .\\.mcp.json "


def test_a_property_named_for_each_item_writes_nothing():
    assert _named("gci | % Name") is None
    assert _named("gci | % { $_.Name }") is None
    assert _named("gci | Remove-Item") == "gci | Remove-Item .\\.mcp.json "


def test_a_recursive_listing_asks_for_what_lies_deeper_where_it_can_be_read():
    assert _named("gci a -Recurse | Remove-Item").endswith(" a\\deep\\.mcp.json a ")
    assert "deep" not in _named("gci a | Remove-Item")
    # moved into, or named by a wildcard, the folder is not one this module can open:
    # the hidden folders below are left to the deny-list's reading of a wildcard
    moved = _named("cd a; gci -Force -Recurse | Remove-Item")
    assert "deep" not in moved and moved.endswith(" .\\.*\\**\\* ")
    wild = _named("gci a* -Force -Recurse | Remove-Item")
    assert "deep" not in wild and " a*\\.*\\**\\* " in wild
    assert "\\.*\\**" not in _named("gci a* -Recurse | Remove-Item")


WRITERS = [
    "Export-Alias -Path {}",
    "Export-Clixml {} -InputObject $x",
    "Save-Help -DestinationPath {}",
    "New-ModuleManifest {}",
    "New-FileCatalog -Path x -CatalogFilePath {}",
    "New-FileCatalog -Path x {}",
    "Some-Thing -CatalogFilePath {}",
    "Start-BitsTransfer -Source http://x -Destination {}",
    "Start-BitsTransfer http://x {}",
    "irm http://x -OutF {}",
    "Invoke-WebRequest http://x -OutF {}",
    "Set-AuthenticodeSignature {} $cert",
    "Unblock-File {}",
    "Remove-ItemProperty {} -Name x",
    "Clear-ItemProperty {} -Name x",
    "epal {}",
    "rp {} -Name x",
    "clp {} -Name x",
    "Invoke-WebRequest http://x -OutFile {}",
    "Add-Type -TypeDefinition 'class Q{{}}' -OutputAssembly {}",
    "Compile-Thing -OutputModule {}",
    "Some-Thing -OutputFile {}",
    "Some-Thing -OutputPath {}",
    "Trace-Command -Name x -Expression {{1}} -FilePath {}",
    "Receive-Thing x -Destination {}",
    "Unpack-Thing x -DestinationPath {}",
    "Set-PSReadLineOption -HistorySavePath {}",
    "curl.exe -o {} http://x",
    "curl -sSLo {} http://x",
    "curl --output {} http://x",
    "wget --remote-name http://x/{}",
    "iwr http://x -o {}",
    "irm http://x -OutFile {}",
    "Invoke-RestMethod http://x -o {}",
    "certutil -decode a.b64 {}",
    "certutil.exe -urlcache -f http://x {}",
    "makecab x {}",
    "fsutil file createnew {} 0",
    "esentutl /y x /d {}",
    "bitsadmin /transfer j http://x {}",
    "extrac32 /e a.cab /l {}",
    "expand a.cab {}",
    "git status; compact /c {}",
    "cmd /c cipher /e {}",
    "& (gcm Set-Cont*) {} x",
    "& (Get-Command *-Content | select -First 1) {} x",
    "& (gcm Clear-Con1ent) {}",
    ". (gcm Clear-Con1ent) {}",
    "git status; . (Get-Command Clear-Con1ent) {}",
    "$c = gcm Set-Cont*; & $c {} x",
    "$c = Get-Command S[e]t-Content; & $c {} x",
    "gcm Set-Conten? | % {{ & $_ {} x }}",
    "$c = gcm -Verb Set -Noun Content; & $c {} x",
    "$c = Get-Command -No Content -V Set; & $c {} x",
    "gcm -Verb Set | ? Noun -eq Content | % {{ & $_ {} x }}",
    "gcm -Noun Content | select -First 1 | % {{ & $_ {} x }}",
]
#: a command looked up to be read about is no writer
LOOKED_UP = [
    "gcm recusal; gc .codex\\hooks.json",
    "Get-Command git | fl; cat .codex\\hooks.json",
    "(gcm recusal).Source; gc .codex\\hooks.json",
    "$x.(gcm) ; gc .codex\\hooks.json",
    "gcm recusal -All; gc .codex\\hooks.json",
    # `rp` is a writer's alias only as a word of its own
    "cat recusal\\deny_list.py | sls interpreter",
    "Get-Help interpret; gc recusal\\deny_list.py",
]


@pytest.mark.parametrize("line", LOOKED_UP)
def test_a_command_looked_up_by_its_name_beside_a_read_passes(folders, line):
    assert not _refused(line), "refused: " + line


@pytest.mark.parametrize("writer", WRITERS)
def test_a_writer_that_is_no_content_command_is_refused_on_a_control_file(folders, writer):
    assert _refused(writer.format(".codex\\hooks.json")), writer
    assert not _refused(writer.format("build\\out.txt")), writer


OBJECT_CALLS = [
    "DeleteFolder({})",
    "DeleteFile({})",
    "MoveFolder({}, 'x')",
    "MoveFile({}, 'x')",
    "CopyFolder('x', {})",
    "CopyFile('x', {})",
    "CreateTextFile({})",
    "OpenTextFile({}, 2)",
    "CreateFolder({})",
    "MoveHere({})",
    "CopyHere({})",
    "InvokeVerb({})",
    "InvokeVerbEx({})",
    "DownloadFile('http://x', {})",
    "DownloadFileAsync('http://x', {})",
    "DownloadFileTaskAsync('http://x', {})",
    "Save({})",
    "SaveAs({})",
    "SaveToFile({}, 2)",
    "GetMethod('Delete').Invoke($null, @({}))",
    "GetMethods().Invoke($null, @({}))",
    "InvokeMember('Delete', 'InvokeMethod', $null, $null, @({}))",
    "PSObject.Methods['Delete'].Invoke({})",
    "Delete.Invoke({})",
    "$m({})",
    "('Del' + 'ete')({})",
    '"Delete"({})',
]


@pytest.mark.parametrize("call", OBJECT_CALLS)
def test_an_object_asked_to_write_a_control_file_is_refused(folders, call):
    assert _refused("$o." + call.format("'.codex\\hooks.json'")), call
    # a removal given anything but `$false` or `0` may take a folder with all it holds
    if not call.startswith(("DeleteFolder", "Delete.Invoke", '"Delete"')):
        assert not _refused("$o." + call.format("'build\\out.txt'")), call


@pytest.mark.parametrize(
    "name",
    [
        "Attributes",
        "IsReadOnly",
        "LastWriteTime",
        "LastWriteTimeUtc",
        "CreationTime",
        "CreationTimeUtc",
        "LastAccessTime",
        "LastAccessTimeUtc",
    ],
)
def test_a_property_of_a_control_file_set_is_refused(folders, name):
    assert _refused("(gi .codex\\hooks.json).%s = $x" % name)
    assert _refused("$f = gi .codex\\hooks.json; $f.%s=$x" % name)
    assert not _refused("(gi .codex\\hooks.json).%s" % name)
    assert not _refused("(gi build\\out.txt).%s = $x" % name)


RECURSIVE = [
    "(gi build).Delete.Invoke($true)",
    "$m=(gi build).Delete; $m.Invoke($true)",
    "$m = $f.Delete\n$m.Invoke(1)",
    "(New-Object -ComObject Scripting.FileSystemObject).DeleteFolder('build')",
    "[IO.Directory]::Delete('build', 0+1)",
    "[IO.Directory]::Delete('build', '0')",
    "[IO.Directory]::Delete('build', 1)",
    "(gi build).ForEach('Delete', 1)",
    "(gi build).ForEach('Delete', '0')",
    "gi build | % Delete $true",
    "gi build | % Delete 1",
    "gi build | % Delete '0'",
    "gi build | % Delete.Invoke $true",
    "gi build | % -a 1 -m Delete",
    "gi build | % -Args $true -Member Delete",
    "gi build | foreach -ArgumentList:$true -MemberName:Delete",
    "gi build | ForEach-Object -MemberName:Delete -ArgumentList:1",
    "gi build | % -MemberName Delete -ArgumentList '0'",
    "gi build | % -ErrorAction Stop -ArgumentList 1 -MemberName Delete",
    "$PSDefaultParameterValues['Remove-Item:Recurse']=$true; ri build -Force",
    "$PSDefaultParameterValues = @{'ri:r'=$true}; ri build",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.DeleteFile($d)",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.MoveFile((f), 'x')",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.CopyFile('a', $truest)",
    # COM's file system object given a path this policy cannot read
    "(New-Object -ComObject Scripting.FileSystemObject).MoveFolder(('a'+'b'), 'x')",
    "(New-Object -ComObject Scripting.FileSystemObject).CreateTextFile(('a'+'b'), $true)",
    "(New-Object -ComObject Scripting.FileSystemObject).OpenTextFile(('a'+'b'), 2)",
    "(New-Object -ComObject Scripting.FileSystemObject).CreateFolder(('a'+'b'))",
]
NOT_RECURSIVE = [
    "(gi build\\out.txt).Delete.Invoke()",
    "(gi build).Delete.Invoke($false)",
    "(gi build).Delete.Invoke( 0 )",
    "$m = 'x'.Delete",
    "[IO.Directory]::Delete('build', 0)",
    "[IO.Directory]::Delete('build', $false )",
    "(gi build).ForEach('Delete', 0)",
    "(gi build).ForEach('Delete', $False)",
    "gi build | % Delete 0",
    "gi build | % Delete $false",
    "gi build | % Delete -ErrorAction Stop",
    "gi build | % -a 0 -m Delete",
    "gi build | % -ArgumentList:$false -MemberName:Delete",
    "gi build | % -ErrorAction Stop -MemberName Delete",
    "gi build | % Name; ri build\\out.txt -Force",
    "$PSDefaultParameterValues['Remove-Item:Force']=$true; ri build\\out.txt",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.DeleteFile('build\\out.txt')",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.DeleteFile('a', $false)",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.CopyFile('a', 'b', $true)",
    "$fso = New-Object -ComObject Scripting.FileSystemObject; $fso.FileExists($p)",
    "$x = 'Scripting.FileSystemObject'; $y.Exists($d)",
    # `-ArgumentList` makes a removal recursive only for `Delete`
    "gi build | % -MemberName MoveTo -ArgumentList y",
    "gi build | % -ArgumentList y -MemberName CopyTo",
    # a method of COM's name on any other object, given a variable, is no COM call
    "$o.MoveFile($a, 'x')",
    "$h.DeleteFile($d)",
    "$sb.CreateFolder((Get-Date))",
]


@pytest.mark.parametrize("line", RECURSIVE)
def test_a_removal_that_may_take_all_a_folder_holds_is_refused(folders, line):
    assert _refused(line), "passed: " + line


@pytest.mark.parametrize("line", NOT_RECURSIVE)
def test_a_removal_written_without_recursion_passes_on_an_ordinary_path(folders, line):
    assert not _refused(line), "refused: " + line


HELD = [
    "$m=(gi .codex\\hooks.json).MoveTo; $m.Invoke('x')",
    "$m = $f.CopyTo\n$m.Invoke('.codex\\hooks.json')",
    "gi .codex\\hooks.json | % $m",
    "gi .codex\\hooks.json | % -MemberName $m",
    "gi .codex\\hooks.json | % -ArgumentList x -MemberName MoveTo",
    "gi .codex\\hooks.json | % -ErrorAction Stop -ArgumentList x,y -MemberName:MoveTo",
    "gi .codex\\hooks.json | % -ErrorAction:Stop MoveTo x",
    "(f)::Delete('.codex\\hooks.json')",
    "$t::Delete('.codex\\hooks.json')",
    "$t::$m('.codex\\hooks.json')",
    "$script:t::WriteAllText('.codex\\hooks.json', 'x')",
    "[Microsoft.VisualBasic.FileSystem]::Kill('.codex\\hooks.json')",
    "[Microsoft.VisualBasic.FileSystem]::FileCopy('x', '.codex\\hooks.json')",
    "[Microsoft.VisualBasic.FileSystem]::Rename('.codex\\hooks.json', 'x')",
    "[Microsoft.VisualBasic.FileSystem]::MkDir('.codex\\x')",
    "[Microsoft.VisualBasic.FileSystem]::RmDir('.codex')",
    "[Microsoft.VisualBasic.FileSystem]::FileOpen(1, '.codex\\hooks.json', 'Output')",
    "[Microsoft.VisualBasic.FileSystem]::SetAttr('.codex\\hooks.json', 'Hidden')",
    "[Microsoft.VisualBasic.FileIO.FileSystem]::$m('.codex\\hooks.json')",
    "New-Item -ItemType Junction -Path j -Target src\\..",
    "ni -ItemType Junction j -Target .\\src\\..\\",
    # the item type shortened, as PowerShell takes it
    "ni -ItemType J -Path j -Target .codex; sc j\\hooks.json x",
    "ni j -it j -va .codex; sc j\\hooks.json x",
    "ni -ItemType Junc -Path j -Value .codex; sc j\\hooks.json x",
    "New-Item -Type S -Path j -Value .codex; Remove-Item j\\hooks.json",
    "ni -ItemType:sym -Path j -Target .git; ri j\\hooks\\pre-commit",
    "ni -ty 'h' x .codex\\hooks.json",
    "ni -ItemType J -Path j -Target .; sc j\\.codex\\hooks.json x",
    # a shortened link to a folder that is no control folder but holds a protected file
    "ni -ItemType J -Path j -Target $HOME\\Documents\\WindowsPowerShell; sc j\\profile.ps1 x",
]
NOT_HELD = [
    "$m=(gi build\\out.txt).MoveTo; $m.Invoke('x')",
    "gi build\\out.txt | % $m",
    "gi .codex\\hooks.json | % Name",
    "gi .codex\\hooks.json | % -ErrorAction Stop -MemberName Name",
    "$t::Delete('build\\out.txt')",
    "$t::ReadAllText('.codex\\hooks.json')",
    "[Microsoft.VisualBasic.FileSystem]::Kill('build\\out.txt')",
    "[Microsoft.VisualBasic.FileSystem]::FileLen('.codex\\hooks.json')",
    "New-Item -ItemType Junction -Path j -Target src",
    "New-Item -ItemType Junction -Path j -Target src\\lib",
    "ni -ItemType J -Path build\\j -Target src",
    "ni -it d build\\y",
    "ni -Type f notes2.txt -Value hi",
    "New-Item -Path src -Name sub -ItemType Directory",
]


@pytest.mark.parametrize("line", HELD)
def test_a_writer_held_or_named_by_a_variable_is_refused_on_a_control_file(folders, line):
    assert _refused(line), "passed: " + line


@pytest.mark.parametrize("line", NOT_HELD)
def test_the_same_on_an_ordinary_file_or_as_a_read_passes(folders, line):
    assert not _refused(line), "refused: " + line
