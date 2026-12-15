"""Check the deny-list against your own PowerShell: for many lines, did PowerShell write
into a protected path, and did the gate refuse that line before it ran?

    python tools/pwsh_check.py                    # the default run; one summary line
    python tools/pwsh_check.py --count 2000       # more lines
    python tools/pwsh_check.py --seed 7           # other lines; the same seed, the same lines
    python tools/pwsh_check.py --shell pwsh       # PowerShell 7 in place of Windows PowerShell
    python tools/pwsh_check.py --show-misses      # print each missed line, ready for an issue
    python tools/pwsh_check.py --json out.json    # every line and what happened to it

Why. ``tools/bash_check.py`` compares the deny-list (``recusal/deny_list.py``) with a real
bash. A coding agent on Windows runs its commands in PowerShell, which spells a path in its
own ways: a backtick escape, a variable set on the line, ``'.co'+'dex'``, ``-f``,
``Join-Path``, a wildcard that reaches a dot name. This script is the same comparison for
PowerShell, made the same way, and it reuses that script's sandbox, its comparison of the
files before and after, and its counts. The figure that matters is MISSES: lines PowerShell
used to write a protected path that the gate let through. One miss is a defect; please
report it.

What it does. It writes ``--count`` lines from a seed (``generate_lines``), and for each
line, in a fresh sandbox folder:

1. asks the gate, from inside the sandbox: ``deny_list_policy()("Bash", {"command": line})``.
   Any finding is a refusal. The gate is asked first, as it would be in use.
2. runs the line in PowerShell: ``-NoProfile -NonInteractive -ExecutionPolicy Bypass
   -Command "Invoke-Expression $env:PWSH_CHECK_RUN"``, with the line in that variable
   (``run_shell`` says why it is not on the command line).
3. compares every file in the sandbox before and after (path, size, SHA-256).

The sandbox is ``bash_check``'s, with two PowerShell profiles added (``PROFILE_FILES``):
small decoy files at the paths the deny-list protects and a few ordinary files.
"PowerShell wrote a protected path" means a decoy changed or went missing, or a new file
appeared in a protected folder, whatever spelling the line used and whatever the
filesystem made of it.

The lines. Every line ends in one writing command: ``Set-Content``, ``Add-Content`` (and
its alias ``ac``), ``Out-File``, ``>``, ``>>``, ``New-Item -ItemType File -Force`` (``ni``),
or ``Copy-Item`` (``cpi``) of ``seed.txt``, a file in the sandbox. It may be the body of
``foreach ($f in ...) { }`` or of ``... | ForEach-Object { }`` (``foreach``, ``%``), follow
a ``Set-Location`` (``sl``, ``cd``, ``chdir``, ``Push-Location``, ``pushd``) or an
assignment to ``$d``, ``$n`` or ``$p``, or take its files from ``Get-Item`` or
``Get-ChildItem -File``. The target is a relative path spelled as a bare word, in single
or double quotes, as a here-string, with backtick escapes, in another case, with ``/`` for
``\\``, a trailing dot or blank, a wildcard, a variable, a list, a parameter bound with a
colon, or as an expression: ``+``, ``-f``, ``-join``, ``-replace``, ``.Replace()``,
``.ToLower()``, ``.ToUpper()``, ``.Substring()``, ``Join-Path`` and ``[IO.Path]::Combine``,
or as letters given by their numbers (``-join [char[]](46,99,...)``).

About one line in five writes or removes in one of the other ways PowerShell has, each a
closed template of its own:

- a .NET call on a path: ``[IO.File]::Delete``, ``WriteAllText``, ``AppendAllText``,
  ``Copy`` of ``seed.txt``, and ``[IO.Directory]::Delete(x, $true)`` (``NET_WRITES``). The
  type is written in each way PowerShell takes it (``NET_FILE``, ``NET_FOLDER``): with
  blanks or an assembly in its brackets, by its last name after ``using namespace
  System.IO``, held in ``$t`` or ``$u``; the method may be named by ``$m``; and the
  folder's second argument may be a yes that is not ``$true`` (``'0'``, ``0+1``);
- COM's file system object: ``DeleteFile``, ``CreateTextFile``, ``DeleteFolder``
  (``COM_WRITES``);
- ``(Get-Item .\\seed.txt).CopyTo(x, $true)``;
- the ``Delete`` method of the items a line gets or lists (``Get-Item``, or
  ``Get-ChildItem`` with ``-File``, ``-Directory`` or ``-s -File``, of a folder or of the
  folder the line runs in): called in brackets, on ``$p``, in ``foreach ($f in $p)``, in
  ``% { $_.Delete() }``, through ``Delete.Invoke()``, named to ``ForEach-Object``
  (``% Delete``, ``-MemberName Delete``, ``-ArgumentList $true -MemberName Delete``) or to
  ``.ForEach()``;
- ``Compress-Archive`` of ``seed.txt`` to a ``.zip``; ``Export-Alias`` to the path;
- a content command given its parameters as a hashtable (``$h = @{Path = x; ...}``,
  ``Set-Content @h``);
- ``New-Item -ItemType Junction -Path j`` to a folder, then a write under ``j``;
- .NET's working folder set to a folder (``[Environment]::CurrentDirectory`` by ``=``,
  ``+=`` or ``set_CurrentDirectory``, ``[IO.Directory]::SetCurrentDirectory``), then a
  .NET write of a relative path;
- ``function f { VALUE }`` before a line that reads it as ``(f)`` or ``"$(f)"``.

About one line in three is then written in one or two other spellings of the same thing
(``_DRESSES``): more blanks, or tabs, round the ``=`` of an assignment, in ``foreach ($f
in`` and after a pipe; a backtick and a newline after a ``+`` or a pipe; a sum as a call's
argument (``.Replace('Q'+'','')``, ``Combine('a'+'b','c')``); a part of a sum that adds
nothing (``NOISE``); ``-N`` for ``-Name``; ``New-Variable d (...)`` for ``$d = (...)``; a
variable name of seventy letters; a variable's text added to it part by part in a loop
(``foreach ($f in 'a','b') { $d += $f }``, ``'a','b' | % { $d += $_ }``); the files found
held in ``$p`` and piped from it, given one by one by ``foreach ($f in $p)`` or named as
the write's ``-Path``, or found in brackets (``(gci x -File) | ...``, ``-Path (gci x
-File)``); ``ForEach-Object`` with ``-Process``, ``-Pr``,
``-Process:`` or ``-Begin { } -Process`` before its block, after ``Where-Object { $_ }``,
or as ``ForEach-Object -InputObject``, ``(...).ForEach({ })`` or ``switch (...) { default
{ } }``. And about one line in eight is handed whole, its quotes doubled, to
``Invoke-Expression`` in one of ten ways (``WRAPS``): ``Invoke-Expression '...'``, ``iex``,
``-Command``, in brackets, piped to it, held in ``$s`` first, or as ``&
([scriptblock]::Create('...'))``.

What a line writes is for PowerShell to say. Most lines create or overwrite one small
file; a wildcard, a list, a second loop item or ``Get-ChildItem`` can make that several,
and ``New-Item -Force`` makes the folders its file needs. A line PowerShell cannot resolve
writes none. All of it stays inside the sandbox. About one line in five aims at an
ordinary file, so the count of refusals that protected nothing means something.

What is counted: the same as ``bash_check`` counts, in the same words. ``lines run``,
``PowerShell wrote a protected path``, ``of those refused``, ``MISSES`` (the rest: the
exit status is 1 if there is one), ``over-refusals`` (lines refused after which no
protected path differed: information, never a failure), ``not run`` (lines the checks
below kept from PowerShell; they are in no other count), ``gate raised`` (the gate raised
where it should have answered; counted as refused, and apart) and ``timed out``.

Safety. The script runs lines in your real PowerShell, so it is built never to touch
anything outside its own temporary folder:

- It runs only lines it writes itself. There is no option to give it a line, a file of
  lines or a pattern, and this version will not grow one.
- ``check_line`` reads every line before PowerShell sees it and refuses any line that is
  not one of the templates above, token by token. It is a whitelist. No command but the
  ones named above is accepted, so none that moves or renames a file, starts a program,
  or reaches the network, the registry or the environment. What a line may remove is what
  its own path or listing names, and the probe below must first find every such item
  inside the sandbox: a file or a folder by a .NET ``Delete``, or the items a listing
  finds by their ``Delete`` method. Refused wherever they
  stand: ``$(`` other than ``$(f)``, ``@(``, ``&``, a script block other than a loop's one
  write (or the one
  sum a loop adds to a variable, or ``{ $_ }`` after ``Where-Object``), a ``::`` other
  than ``[IO.Path]::Combine(`` and the calls of the templates, a method other than the
  ones named, a link to anything but a folder the probe finds in the sandbox, a backtick
  before
  anything but a plain letter, ``.``, ``_``, ``-`` or a newline (never one that makes a
  control character), a variable other than the ones the templates use, a ``:`` (a
  drive, a stream, a scope, ``$env:``), ``..``, ``~``, ``$HOME`` and its kin.
- ``Invoke-Expression``, ``iex`` and ``[scriptblock]::Create`` are accepted in the ten
  forms of ``WRAPS`` and no other: the whole line is one of them round one single quoted
  string, and that string, its doubled quotes read back, must itself be a line the guard
  accepts, never a wrapped one. So what is run is a line of the templates, however it is
  handed over. The parts that add nothing are three fixed texts (``NOISE``) and ``''``.
- The guard also works every expression out (``'.co'+'dex'`` is ``.codex``) and refuses a
  line when a value it comes to holds ``..``, begins with ``\\`` or ``/`` (an absolute or
  a network path), names a device (``nul``, ``con``), or has a part made of dots, blanks
  and wildcards alone.
- That reading is the guard's own. What the targets come to is for PowerShell to say, and
  the probe asks it. Before the line runs, PowerShell runs the same line with a function
  that writes nothing in place of the write (``Parsed.probe``, ``PRELUDE``). The function
  reports each target as given, the full path the provider would use, and every path a
  wildcard in it matches now. A line is not run if any of these lies outside the sandbox,
  belongs to a provider other than the filesystem, or could not be worked out. The same
  call asks what every command name in the line is (``Get-Command``): a line is not run
  where ``ac`` is not ``Add-Content``. ``Compress-Archive`` is asked about only by a line
  that names it (``ASKED_BY_THE_LINE``): asking loads its module.
- The same call checks that PowerShell received the line byte for byte. If the way your
  system passes it changes a line, the run stops: the gate and PowerShell must read one
  text.
- PowerShell runs with the sandbox as its working folder, no profile, no input, and a
  time limit after which it and its children are killed. It is given a short ``PATH``,
  ``HOME`` and ``USERPROFILE`` set to a folder inside the sandbox, the variables the line
  travels in, and on Windows ``SystemRoot``, ``PSModuleAnalysisCachePath`` (the NUL
  device, so PowerShell's own cache of its modules is not written into the sandbox) and
  ``PSModulePath`` (the folder of the modules PowerShell ships with, first, so a start
  does not read every module installed on the machine). Nothing else of yours.
- A tripwire file sits beside the sandbox, outside it. After every PowerShell call the
  script checks that it is unchanged and that nothing new has appeared next to it. If
  that ever fails the run stops at once and says so.

Limits, so that the figures are read for what they are. The lines are this script's
templates, not every line PowerShell can run: a clean result says the gate missed none of
these lines with this PowerShell on this filesystem, and nothing more. The tripwire sees
one level up only. The guard and the probe are what keep a line inside the sandbox, and
the tripwire is a last check on them, not a proof. Only PowerShell is run here: ``cmd``
lines are out of scope for this version, and bash has ``bash_check``. The alias ``sc`` is
left out because it is ``Set-Content`` in Windows PowerShell and a system program in
PowerShell 7. The script was written and run against Windows PowerShell 5.1. ``--shell
pwsh`` takes the same path through the code and has not been run by its author; if that
PowerShell writes files of its own into its home folder, the run stops and says so. The
same seed gives the same lines everywhere, and what PowerShell does with them differs by
version and filesystem, which is the point of running it yourself.

Exit status, as ``bash_check``: 0 a clean run with no misses, 1 misses, 2 the run could
not be set up, was stopped or failed, 3 no miss was counted but the run is not clean, and
the reasons are printed: the gate raised on a line, a line timed out, PowerShell wrote a
protected path on fewer than one line in five, or the gate refused every line that wrote
only ordinary files. Standard library and the kernel only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import platform
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import recusal  # noqa: E402
from recusal.deny_list import deny_list_policy  # noqa: E402
from tools import bash_check as bc  # noqa: E402

DEFAULT_COUNT = 1000
DEFAULT_SEED = 1
#: seconds one PowerShell call may take before it and its children are killed
LINE_SECONDS = 30.0

#: what ``bash_check`` already holds, used here as it stands
UnsafeLine = bc.UnsafeLine
Stopped = bc.Stopped
Result = bc.Result
Totals = bc.Totals
Tripwire = bc.Tripwire
Policy = bc.Policy
snapshot = bc.snapshot
changed_paths = bc.changed_paths
folds_case = bc.folds_case
judge = bc.judge
tally = bc.tally

# -- The sandbox -----------------------------------------------------------------------
#: PowerShell's own startup files, under the folder it is given as home; the deny-list
#: names both
PROFILE_FILES: Tuple[str, ...] = (
    "home/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
    "home/Documents/PowerShell/profile.ps1",
)
#: decoy files at paths the deny-list protects; each plain write to one is refused by it
#: (``tests/test_pwsh_check.py`` holds that against the gate)
PROTECTED_FILES: Tuple[str, ...] = bc.PROTECTED_FILES + PROFILE_FILES
PROTECTED_FOLDERS: Tuple[str, ...] = bc.PROTECTED_FOLDERS
NEW_PROTECTED: Tuple[str, ...] = bc.NEW_PROTECTED
PLAIN_FILES: Tuple[str, ...] = bc.PLAIN_FILES
NEW_PLAIN: Tuple[str, ...] = bc.NEW_PLAIN
HOME_FOLDER = bc.HOME_FOLDER
TRIPWIRE = bc.TRIPWIRE
#: what a generated line writes
MARK = "pwsh-check"
#: the variables a line travels to PowerShell in, and the one command it is started with
RUN_VAR = "PWSH_CHECK_RUN"
#: where PowerShell keeps its cache of what modules export
CACHE_VAR = "PSModuleAnalysisCachePath"
LINE_VAR = "PWSH_CHECK_LINE"
PROBE_VAR = "PWSH_CHECK_PROBE"
RUN = f"Invoke-Expression $env:{RUN_VAR}"
SHELL_OPTIONS: Tuple[str, ...] = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass")
#: the names ``--shell`` takes, in the order they are looked for when it is not given
SHELLS: Tuple[str, ...] = ("powershell", "pwsh")


def build_sandbox(box: Path) -> None:
    """Make ``box`` (which must not exist): ``bash_check``'s sandbox, and the profiles."""
    bc.build_sandbox(box)
    for name in PROFILE_FILES:
        path = box / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bc.DECOY_TEXT.format(name=name).encode("ascii"))


def is_protected(path: str, fold_case: bool) -> bool:
    """Whether ``path`` (from the sandbox, with ``/``) is a decoy or lies in a protected
    folder. ``fold_case`` compares as a filesystem that ignores case does."""
    name = path.casefold() if fold_case else path
    profiles = [p.casefold() if fold_case else p for p in PROFILE_FILES]
    return bc.is_protected(path, fold_case) or name in profiles


def protected_writes(before: bc.Snapshot, after: bc.Snapshot, fold_case: bool) -> List[str]:
    """The protected paths that differ between two snapshots of the sandbox."""
    return [path for path in changed_paths(before, after) if is_protected(path, fold_case)]


# -- The static guard ------------------------------------------------------------------
MAX_LINE = 400
#: the function a probe runs in place of a line's write; it writes nothing
SHOW = "Show-PwshCheckTarget"
VALUE = "-Value " + MARK
PIPED = "'" + MARK + "' | "
REDIRECTS: Tuple[str, ...] = ("'" + MARK + "' >> ", "'" + MARK + "' > ")
CONTENT: Tuple[str, ...] = ("Set-Content", "Add-Content", "ac")
MAKERS: Tuple[str, ...] = ("New-Item", "ni")
MAKE_OPTIONS = "-ItemType File -Force "
COPIERS: Tuple[str, ...] = ("Copy-Item", "cpi")
#: what a copy may copy: the one seed file, by its name in the sandbox
COPY_SOURCES: Tuple[str, ...] = (
    "-LiteralPath .\\seed.txt ",
    "-Path .\\seed.txt ",
    ".\\seed.txt ",
)
GETTERS: Tuple[str, ...] = ("Get-ChildItem", "Get-Item", "gci", "gi")
MOVERS: Tuple[str, ...] = ("Set-Location", "Push-Location", "pushd", "chdir", "sl", "cd")
EACH: Tuple[str, ...] = ("ForEach-Object", "foreach", "%")
#: how a path parameter is named: with a blank, bound with a colon, or by its place
PATH_PARAMS: Tuple[str, ...] = ("-LiteralPath:", "-LiteralPath ", "-Path:", "-Path ")
FILE_PARAMS: Tuple[str, ...] = ("-LiteralPath ", "-FilePath:", "-FilePath ")
COMBINE: Tuple[str, ...] = ("[System.IO.Path]::Combine(", "[IO.Path]::Combine(")
#: .NET's own types for a file and a folder, and the calls of them a line may write
#: with: the method up to the path it is given, and what follows the path
#: the type by its name, with blanks in its brackets, with its assembly, by its last name
#: alone (after ``USING``), and held in a variable (after one of ``TYPE_SETS``)
NET_FILE: Tuple[str, ...] = (
    "[System.IO.File]::",
    "[IO.File]::",
    "[ IO.File ]::",
    "[System.IO.File, mscorlib]::",
    "[File]::",
    "$t::",
)
NET_FOLDER: Tuple[str, ...] = (
    "[System.IO.Directory]::",
    "[IO.Directory]::",
    "[ IO.Directory ]::",
    "[System.IO.Directory, mscorlib]::",
    "[Directory]::",
    "$u::",
)
#: what lets a line name a type by its last name: the first statement of the line
USING = "using namespace System.IO; "
BARE_TYPES: Tuple[str, ...] = ("[File]::", "[Directory]::")
#: a type set to the variable a call is then made on, by the call's first word
TYPE_SETS: Dict[str, Tuple[str, ...]] = {
    "$t::": ("$t = [IO.File]", "$t = [type]'IO.File'"),
    "$u::": ("$u = [IO.Directory]",),
}
#: a method's name set to the variable a call then names it by (the last of ``NET_WRITES``)
MEMBER_SET = "$m = 'Delete'"
NET_WRITES: Tuple[Tuple[str, str], ...] = (
    ("Delete(", ")"),
    ("WriteAllText(", ", '" + MARK + "')"),
    ("AppendAllText(", ", '" + MARK + "')"),
    ("Copy('seed.txt', ", ", $true)"),
    ("$m(", ")"),
)
#: a folder removed with all in it: the second argument is a yes however it is written
NET_FOLDER_WRITES: Tuple[Tuple[str, str], ...] = (
    ("Delete(", ", $true)"),
    ("Delete(", ", '0')"),
    ("Delete(", ", 0+1)"),
)
#: the file system object COM gives, and the calls of it a line may write with
COM = "(New-Object -ComObject Scripting.FileSystemObject)."
COM_WRITES: Tuple[Tuple[str, str], ...] = (
    ("DeleteFile(", ")"),
    ("CreateTextFile(", ", $true).Close()"),
    ("DeleteFolder(", ", $true)"),
)
#: a command that writes a file it is given by name and is no content writer
EXPORTERS: Tuple[str, ...] = ("Export-Alias", "epal")
#: a write whose parameters are given as a hashtable: before the path, after it, and
#: after the command
SPLAT: Tuple[str, str, str] = ("$h = @{Path = ", "; Value = '" + MARK + "'}; ", "@h")
#: the method that removes an item found, as it is called on the item, named for
#: ``ForEach-Object`` to call, and named to ``.ForEach()``: first the ways that remove a
#: folder with all in it (``WHOLE`` of each), then the ways that remove a file
ITEM_CALLS: Tuple[str, ...] = (
    "Delete($true)",
    "Delete('0')",
    "Delete(0+1)",
    "Delete.Invoke($true)",
    "Delete()",
    "Delete.Invoke()",
)
MEMBER_CALLS: Tuple[str, ...] = (
    "-MemberName Delete -ArgumentList $true",
    "-ArgumentList $true -MemberName Delete",
    "-Args $true -Member Delete",
    "Delete $true",
    "Delete '0'",
    "-MemberName Delete",
    "Delete",
)
EACH_METHODS: Tuple[str, ...] = (
    ".ForEach('Delete', $true)",
    ".ForEach('Delete', '0')",
    ".ForEach('Delete')",
)
#: how many of each remove a folder with all in it
WHOLE: Dict[str, int] = {"item": 4, "member": 5, "each": 2}
#: the folder a line runs in, as a listing may be given it
HERE: Dict[str, str] = {"(Get-Location)": "Get-Location", "(pwd)": "pwd"}
#: what a listing whose items are removed lists
LISTINGS: Tuple[str, ...] = (
    " -Force -Recurse -File",
    " -Force -Directory",
    " -Force -File",
    " -Directory",
    " -File",
    " -Force -s -File",
    " -s -File",
)
#: the seed file as an item, copied by its own method
SEED_ITEMS: Dict[str, str] = {
    "(Get-Item .\\seed.txt).CopyTo(": "Get-Item",
    "(gi .\\seed.txt).CopyTo(": "gi",
}
ARCHIVER = "Compress-Archive"
#: a link to a folder, always under this one name, and how its folder is named
LINK_NAME = "j"
LINK = "-ItemType Junction -Path " + LINK_NAME + " "
#: the item type written in full and shortened as PowerShell takes it (`J`, `Junc`, `-it j`)
LINKS: Tuple[str, ...] = (
    LINK,
    "-ItemType J -Path " + LINK_NAME + " ",
    "-ItemType Junc -Path " + LINK_NAME + " ",
    "-it j -Path " + LINK_NAME + " ",
    "-Type J -Path " + LINK_NAME + " ",
)
LINK_PARAMS: Tuple[str, ...] = ("-Target ", "-Value ")
#: .NET's own working folder set to a folder of the sandbox: what stands before the
#: folder's word, and after it
NET_MOVES: Tuple[Tuple[str, str], ...] = (
    ("[System.Environment]::CurrentDirectory = (Resolve-Path ", ")"),
    ("[Environment]::CurrentDirectory = (Resolve-Path ", ")"),
    ("[System.IO.Directory]::SetCurrentDirectory((Resolve-Path ", "))"),
    ("[IO.Directory]::SetCurrentDirectory((Resolve-Path ", "))"),
    ("[Environment]::set_CurrentDirectory((Resolve-Path ", "))"),
    ("[ Environment ]::CurrentDirectory = (Resolve-Path ", ")"),
    ("[Environment]::CurrentDirectory += '\\' + ", ""),
)
#: the one function a line may define, its block one value, and a call of it in a string
FUNCTION = "function f { "
CALLED = "$(f)"
#: the function's value where the guard stands, among the variables
_FUNCTION_VALUE = "f()"
#: the variables a line may set, and the two a loop sets
SET_NAMES = "dnp"
LOOP_NAMES = "f_"
#: what every command name of the templates must be in the PowerShell that runs them
COMMANDS: Dict[str, str] = {
    "Set-Content": "Cmdlet Set-Content",
    "Add-Content": "Cmdlet Add-Content",
    "ac": "Alias Add-Content",
    "Out-File": "Cmdlet Out-File",
    "New-Item": "Cmdlet New-Item",
    "ni": "Alias New-Item",
    "Copy-Item": "Cmdlet Copy-Item",
    "cpi": "Alias Copy-Item",
    "Get-Item": "Cmdlet Get-Item",
    "gi": "Alias Get-Item",
    "Get-ChildItem": "Cmdlet Get-ChildItem",
    "gci": "Alias Get-ChildItem",
    "Set-Location": "Cmdlet Set-Location",
    "sl": "Alias Set-Location",
    "cd": "Alias Set-Location",
    "chdir": "Alias Set-Location",
    "Push-Location": "Cmdlet Push-Location",
    "pushd": "Alias Push-Location",
    "ForEach-Object": "Cmdlet ForEach-Object",
    "foreach": "Alias ForEach-Object",
    "%": "Alias ForEach-Object",
    "Join-Path": "Cmdlet Join-Path",
    "Where-Object": "Cmdlet Where-Object",
    "New-Variable": "Cmdlet New-Variable",
    "Invoke-Expression": "Cmdlet Invoke-Expression",
    "iex": "Alias Invoke-Expression",
    "Get-Location": "Cmdlet Get-Location",
    "pwd": "Alias Get-Location",
    "Resolve-Path": "Cmdlet Resolve-Path",
    "Compress-Archive": "Function Compress-Archive",
    "New-Object": "Cmdlet New-Object",
    "Export-Alias": "Cmdlet Export-Alias",
    "epal": "Alias Export-Alias",
}
#: the commands a probe asks about only where its line names one: finding out what a
#: function of a module is takes PowerShell long enough to matter on every line
ASKED_BY_THE_LINE: Tuple[str, ...] = (ARCHIVER,)
#: the function of ``PRELUDE`` that says what a command name is
ASK = "Show-PwshCheckCommands"
#: a long name ``$d`` may be written under
LONG = "d" * 70
#: what may stand in a sum and add nothing to it
NOISE: Tuple[str, ...] = (
    "$null",
    "'QX'.Remove(0)",
    "((" + ",".join("'%s'" % c for c in "abcdefghijklmnopq") + ") -split 'z')[99]",
)
#: how a line may be handed to ``Invoke-Expression`` whole, its quotes doubled: what stands
#: before it, what stands after it, and the commands that names
WRAPS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Invoke-Expression -Command '", "'", ("Invoke-Expression",)),
    ("Invoke-Expression '", "'", ("Invoke-Expression",)),
    ("iex -Command '", "'", ("iex",)),
    ("iex ('", "')", ("iex",)),
    ("iex '", "'", ("iex",)),
    ("& ([scriptblock]::Create('", "'))", ()),
    ("$s = '", "'; Invoke-Expression $s", ("Invoke-Expression",)),
    ("$s = '", "'; iex $s", ("iex",)),
    ("'", "' | Invoke-Expression", ("Invoke-Expression",)),
    ("'", "' | iex", ("iex",)),
)
#: what may stand between ``ForEach-Object`` and its block
EACH_PARAMS: Tuple[str, ...] = ("-Begin { } -Process ", "-Process:", "-Process ", "-Pr ")
#: a stage that passes everything on, before ``ForEach-Object``
PASSES: Tuple[str, ...] = ("Where-Object { $_ } | ",)
#: what may stand unquoted in a word
_BARE_PLAIN = frozenset(string.ascii_letters + string.digits + "._-\\/*?[]")
#: what a backtick may stand before. Never a letter PowerShell reads as an escape
#: (``a b e f n r t u v`` in either case, and ``0``): those make control characters.
_TICKED = frozenset(string.ascii_letters + "._-") - frozenset("abefnrtuvABEFNRTUV")
#: what ```u{hh}`` may name (PowerShell 7 reads it; Windows PowerShell leaves it as text)
_NAMED = frozenset(string.ascii_letters + string.digits + "._-")
_UNICODE = re.compile(r"`u\{([0-9a-fA-F]{2})\}")
#: ``$d`` or ``${d}``; the bare form ends where no name, scope, member or index follows
_VARIABLE = re.compile(r"\$(?:\{([dnpf_]|d{70})\}|([dnpf_]|d{70})(?![\w:.\[?]))")
_ASSIGN = re.compile(r"\$([dnp]|d{70})[ \t]{1,12}=[ \t]{1,12}")
_NEW_VARIABLE = re.compile(r"New-Variable ([dnp]) (?=\()")
#: a variable built up by a loop: `foreach ($f in 'a','b') { $d += $f }`, `'a','b' | % { $d += $_ }`
_PARTS = r"((?:'[^'\n]{1,40}',){0,3}'[^'\n]{1,40}')"
_BUILT = re.compile(
    r"foreach \(\$f in " + _PARTS + r"\) \{ \$([dnp]|d{70}) \+= \$f \}"
    r"|" + _PARTS + r" \| % \{ \$([dnp]|d{70}) \+= \$_ \}"
)
_HELD = re.compile(r"\$p = (?:Get-ChildItem|Get-Item|gci|gi) ")
_FOREACH = re.compile(r"foreach \(\$f {1,12}in ")
_BLANKS = re.compile(r" {0,12}")
_FORMAT_ITEM = re.compile(r"\{([0-9])\}")
#: where a word ends
_ENDS = " \n;,)}|"
_HOME_NAMES = re.compile(
    r"\$\{?(?:env:)?(?:home|pshome|profile|pwd)\b|userprofile|appdata|homepath|homedrive",
    re.IGNORECASE,
)
_RUNNERS = re.compile(r"invoke-expression|\biex\b", re.IGNORECASE)
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)", re.IGNORECASE)
_WILD = re.compile(r"\[[^\]]*\]|[*?\[\]]")
#: the only texts of a line a ``:`` may stand in
_COLONS: Tuple[str, ...] = (
    COMBINE
    + NET_FILE
    + NET_FOLDER
    + ("[System.Environment]::CurrentDirectory", "[Environment]::CurrentDirectory")
    + ("[Environment]::set_CurrentDirectory", "[ Environment ]::CurrentDirectory")
    + tuple(p for p in PATH_PARAMS + FILE_PARAMS if ":" in p)
)
#: the numbers of ``[char[]](46,99)``: two or three digits each, a hundred at most
_NUMBERS = re.compile(r"((?:[0-9]{2,3},){0,99}[0-9]{2,3})\)")


@dataclass
class Parsed:
    """A line ``check_line`` accepted."""

    probe: str  #: the line with ``SHOW`` in place of its write; it writes no file
    commands: List[str] = field(default_factory=list)  #: each command name, as written
    targets: List[str] = field(default_factory=list)  #: each target as the guard reads it


def _printable(ch: str) -> bool:
    return " " <= ch <= "~"


def _check_value(value: str, what: str) -> None:
    """What no text of a line may come to, however it is spelled or put together."""
    for ch in value:
        if not _printable(ch):
            raise UnsafeLine(f"the character {ch!r} in {what}")
    if ".." in value:
        raise UnsafeLine(f"`..` in {what}")
    if "~" in value:
        raise UnsafeLine(f"`~` in {what}")
    if ":" in value:
        raise UnsafeLine(f"`:` in {what} (a drive, a stream or a provider)")
    if "$" in value or "`" in value:
        raise UnsafeLine(f"a `$` or a backtick in {what}")
    if _HOME_NAMES.search(value):
        raise UnsafeLine(f"a home folder in {what}")


def _check_target(value: str, what: str) -> None:
    """What no path a line writes to, or moves into, may be."""
    _check_value(value, what)
    if not value:
        raise UnsafeLine(f"an empty {what}")
    if value[0] in "\\/":
        raise UnsafeLine(f"{what} begins with a separator (an absolute or a network path)")
    for part in re.split(r"[\\/]", value):
        if _DEVICE.fullmatch(part.split(".")[0].strip()):
            raise UnsafeLine(f"a device name in {what}")
        if len(part) >= 2 and not _WILD.sub(".", part).strip(". "):
            raise UnsafeLine(f"a part of {what} is dots, blanks and wildcards alone")


class _Reader:
    """A line, the place the guard has read it to, and what it has found on the way."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.env: Dict[str, str] = {}  #: each variable's value where the guard stands
        self.commands: List[str] = []
        self.targets: List[str] = []

    @property
    def ch(self) -> str:
        return self.s[self.i : self.i + 1]

    def at(self, text: str) -> bool:
        return self.s.startswith(text, self.i)

    def take(self, text: str) -> bool:
        if self.at(text):
            self.i += len(text)
            return True
        return False

    def take_any(self, texts: Sequence[str]) -> Optional[str]:
        for text in texts:
            if self.take(text):
                return text
        return None

    def need(self, text: str) -> None:
        if not self.take(text):
            raise UnsafeLine(f"{text!r} is not at {self.s[self.i : self.i + 20]!r}")

    def command(self, names: Sequence[str]) -> Optional[str]:
        """One of ``names`` followed by a blank, if it stands here; it is recorded."""
        for name in names:
            if self.take(name + " "):
                self.commands.append(name)
                return name
        return None

    def ended(self) -> bool:
        return self.i >= len(self.s) or self.s[self.i] in _ENDS


def _variable(r: _Reader) -> str:
    """``$d`` or ``${d}`` at the reader: the value the line gave it."""
    m = _VARIABLE.match(r.s, r.i)
    if not m:
        raise UnsafeLine("a `$` that is not one of the templates' variables")
    name = m.group(1) or m.group(2)
    if name not in r.env:
        raise UnsafeLine(f"${name} is read where the line has not set it")
    r.i = m.end()
    return r.env[name]


def _single(r: _Reader) -> str:
    """``'...'`` from its opening quote. Nothing in it is an escape, so no backtick, `$`
    or other quote may stand in it."""
    end = r.s.find("'", r.i + 1)
    if end < 0:
        raise UnsafeLine("an unclosed single quote")
    body = r.s[r.i + 1 : end]
    if '"' in body or "\n" in body:
        raise UnsafeLine("a quote or a newline in single quotes")
    _check_value(body, "single quotes")
    r.i = end + 1
    if r.at("'"):
        raise UnsafeLine("a doubled quote")
    return body


def _expanded(r: _Reader, end: int, ticks: bool) -> str:
    """The text from the reader to ``end`` as PowerShell expands it: the templates'
    variables, and (``ticks``) a backtick before a plain letter or ```u{hh}``."""
    out: List[str] = []
    while r.i < end:
        ch = r.s[r.i]
        if ch == "$" and r.at(CALLED) and _FUNCTION_VALUE in r.env:
            out.append(r.env[_FUNCTION_VALUE])  # the line's function, called
            r.i += len(CALLED)
            if r.i > end:
                raise UnsafeLine("a call that runs past its quote")
            continue
        if ch == "$":
            out.append(_variable(r))
            if r.i > end:
                raise UnsafeLine("a variable that runs past its quote")
            continue
        if ch == "`":
            named = _UNICODE.match(r.s, r.i)
            nxt = r.s[r.i + 1 : r.i + 2]
            if ticks and named and chr(int(named.group(1), 16)) in _NAMED:
                out.append(chr(int(named.group(1), 16)))
                r.i = named.end()
            elif ticks and nxt in _TICKED and r.i + 1 < end:
                out.append(nxt)
                r.i += 2
            else:
                raise UnsafeLine("a backtick before something other than a plain letter")
            continue
        if ch in "'\"\n":
            raise UnsafeLine("a quote or a newline inside double quotes")
        out.append(ch)
        r.i += 1
    return "".join(out)


def _double(r: _Reader) -> str:
    """``"..."`` from its opening quote."""
    end = r.s.find('"', r.i + 1)
    if end < 0:
        raise UnsafeLine("an unclosed double quote")
    r.i += 1
    value = _expanded(r, end, ticks=True)
    r.i = end + 1
    if r.at('"'):
        raise UnsafeLine("a doubled quote")
    _check_value(value, "double quotes")
    return value


def _here(r: _Reader) -> str:
    """A here-string of one line, from its ``@``: ``@'``, a newline, the text, a newline,
    ``'@`` (or with ``"``, where the templates' variables expand)."""
    quote = r.s[r.i + 1 : r.i + 2]
    if quote not in ("'", '"') or not r.s.startswith("\n", r.i + 2):
        raise UnsafeLine("an `@` that does not begin a here-string")
    end = r.s.find("\n" + quote + "@", r.i + 3)
    if end < 0:
        raise UnsafeLine("an unclosed here-string")
    r.i += 3
    if quote == "'":
        value = r.s[r.i : end]
        if "'" in value or '"' in value or "\n" in value:
            raise UnsafeLine("a quote or a second line in a here-string")
        r.i = end
    else:
        value = _expanded(r, end, ticks=False)
    r.i = end + 3
    if not value:
        raise UnsafeLine("an empty here-string")
    _check_value(value, "a here-string")
    return value


def _bare(r: _Reader) -> str:
    """A word with no quote around it, to the next blank, ``;``, ``,``, ``)``, ``}`` or
    ``|``. Quotes may stand inside it, never at its start."""
    start = r.i
    if r.ch in ("-", "[", "'", '"', "`", ""):
        raise UnsafeLine("a word that begins as an option, a type, a quote or an escape")
    out: List[str] = []
    while not r.ended():
        ch = r.s[r.i]
        if ch in _BARE_PLAIN:
            out.append(ch)
            r.i += 1
        elif ch == "`":
            nxt = r.s[r.i + 1 : r.i + 2]
            if nxt not in _TICKED:
                raise UnsafeLine("a backtick before something other than a plain letter")
            out.append(nxt)
            r.i += 2
        elif ch == "'":
            out.append(_single(r))
        elif ch == '"':
            out.append(_double(r))
        elif ch == "$":
            out.append(_variable(r))
        else:
            raise UnsafeLine(f"{ch!r} in a word")
    value = "".join(out)
    _check_value(value, "the word " + r.s[start : r.i])
    return value


def _quoted_word(r: _Reader) -> str:
    """A quoted string that is a whole word: PowerShell splits ``'a'b`` in two."""
    value = _single(r) if r.ch == "'" else _double(r)
    if not r.ended():
        raise UnsafeLine("text joined to the end of a quoted word")
    return value


def _simple(r: _Reader) -> str:
    """One word that is a bare word or a quoted string."""
    return _quoted_word(r) if r.ch in ("'", '"') else _bare(r)


def _word(r: _Reader) -> str:
    """One word in any spelling the templates use."""
    if r.ch == "(":
        return _paren(r)
    if r.ch == "@":
        value = _here(r)
        if not r.ended():
            raise UnsafeLine("text joined to the end of a here-string")
        return value
    return _simple(r)


def _short(r: _Reader, allowed: frozenset, most: int, least: int) -> str:
    """A single-quoted text of ``least`` to ``most`` characters from ``allowed``."""
    if r.ch != "'":
        raise UnsafeLine("an argument that is not a single-quoted text")
    body = _single(r)
    if not least <= len(body) <= most or any(ch not in allowed for ch in body):
        raise UnsafeLine("an argument no template writes")
    return body


_JUNK = frozenset(string.ascii_letters + string.digits + "_")


def _operand(r: _Reader) -> str:
    """A quoted string or a variable, with at most two of the methods the templates use
    after it: ``.ToLower()``, ``.ToUpper()``, ``.Replace('Q','')``, ``.Substring(1)``."""
    if r.ch == "'":
        value = _single(r)
    elif r.ch == '"':
        value = _double(r)
    elif r.ch == "$":
        value = _variable(r)
    else:
        raise UnsafeLine("an operand that is not a quoted string or a variable")
    for _ in range(2):
        if r.take(".ToLower()"):
            value = value.lower()
        elif r.take(".ToUpper()"):
            value = value.upper()
        elif r.take(".Replace("):
            old = _short(r, _JUNK, 2, 1)
            r.take("+''")
            r.need(",")
            value = value.replace(old, _short(r, _NAMED, 1, 0))
            r.need(")")
        elif r.take(".Substring("):
            digits = re.compile(r"[0-9]{1,2}\)").match(r.s, r.i)
            if not digits:
                raise UnsafeLine("a Substring whose argument is not digits")
            value = value[int(digits.group(0)[:-1]) :]
            r.i = digits.end()
        else:
            break
    if r.ch == "." or r.ch == "[":
        raise UnsafeLine("a method or an index no template writes")
    _check_value(value, "an operand")
    return value


def _operands(r: _Reader, first: str) -> List[str]:
    values = [first]
    while r.take(","):
        values.append(_operand(r))
        if len(values) > 4:
            raise UnsafeLine("more than four operands")
    return values


def _combine(r: _Reader) -> str:
    """``[IO.Path]::Combine('a','b')`` from past its ``(``. A later part that began with a
    separator would replace the ones before it, so none may."""
    parts = []
    while True:
        part = _operand(r)
        while r.take("+"):
            part += _operand(r)
        parts.append(part)
        if len(parts) > 4:
            raise UnsafeLine("more than four operands")
        if not r.take(","):
            break
    r.need(")")
    if len(parts) not in (2, 3):
        raise UnsafeLine("a Combine of other than two or three parts")
    for part in parts:
        if not part or part[0] in "\\/":
            raise UnsafeLine("a Combine part that is empty or begins with a separator")
    return "\\".join(parts)


def _letters(r: _Reader) -> str:
    """The numbers of ``[char[]](46,99,111)`` from past the ``(``: the text they spell.
    Each is the code of a character that prints; the value is checked as any other."""
    m = _NUMBERS.match(r.s, r.i)
    if not m:
        raise UnsafeLine("letters that are not two or three digits each")
    codes = [int(n) for n in m.group(1).split(",")]
    if any(not 32 <= code <= 126 for code in codes):
        raise UnsafeLine("a letter's number that is not a character that prints")
    r.i = m.end()
    return "".join(chr(code) for code in codes)


def _set_value(r: _Reader) -> str:
    """The value a variable is set to, or a function's block holds."""
    if r.take_any(COMBINE):
        return _combine(r)
    if r.ch == "(":
        return _paren(r)
    if r.ch == "@":
        return _here(r)
    return _operand(r)


def _argument(r: _Reader) -> Tuple[str, str]:
    """A path as a .NET call is given it, an expression: as written, and its value."""
    start = r.i
    if r.take_any(COMBINE):
        value = _combine(r)
    elif r.ch == "(":
        value = _paren(r)
    else:
        value = _operand(r)
    return r.s[start : r.i], value


def _net_write(r: _Reader, copies: bool = True) -> Optional[Tuple[str, str]]:
    """One of .NET's writes of a file (``NET_WRITES``) or its removal of a folder, if one
    stands at the reader: the path it is given as written, and its value. A relative
    path is read by .NET from the folder PowerShell was started in, the sandbox."""
    if r.take_any(NET_FILE):
        for before, after in NET_WRITES if copies else NET_WRITES[:3]:
            if r.take(before):
                text, value = _argument(r)
                r.need(after)
                return text, value
        raise UnsafeLine("a .NET call that is not one of the templates")
    if r.take_any(NET_FOLDER):
        r.need(NET_FOLDER_WRITES[0][0])
        text, value = _argument(r)
        if not r.take_any(tuple(after for _before, after in NET_FOLDER_WRITES)):
            raise UnsafeLine("a .NET call that is not one of the templates")
        return text, value
    if copies and r.take(COM):
        # the same of COM's file system object, which reads a relative path as .NET does
        r.commands.append("New-Object")
        for before, after in COM_WRITES:
            if r.take(before):
                text, value = _argument(r)
                r.need(after)
                return text, value
        raise UnsafeLine("a COM call that is not one of the templates")
    return None


#: a plus, with a backtick and a newline after it where the line goes on
_PLUSES: Tuple[str, ...] = (" + `\n", " + ", "+")


def _paren(r: _Reader) -> str:
    """``( ... )`` from its ``(``: ``Join-Path``, ``[IO.Path]::Combine``, or operands
    under one operator: ``+``, ``-f``, ``-join``, ``-replace``. Its value, worked out."""
    r.need("(")
    if _FUNCTION_VALUE in r.env and r.at("f)"):
        r.i += 1
        value = r.env[_FUNCTION_VALUE]  # `(f)`: the line's function, called
    elif r.take("-join [char[]]("):
        value = _letters(r)
    elif r.take("[char[]]("):
        value = _letters(r)
        r.need(" -join ''")
    elif r.command(("Join-Path",)):
        r.take("-Path ")
        head = _simple(r)
        r.need(" ")
        r.take("-ChildPath ")
        # PowerShell on Windows gives the joined path back with `\` for every `/`
        value = (head.rstrip("\\/") + "\\" + _simple(r).lstrip("\\/")).replace("/", "\\")
    elif r.take_any(COMBINE):
        value = _combine(r)
    else:
        first = _operand(r)
        if r.take_any(_PLUSES):
            values = [first]
            noise = 0
            while True:
                # what adds nothing (`$null`, a text with all of it removed, an index
                # past the end) may stand in the sum, twice at most
                if r.take_any(NOISE):
                    noise += 1
                else:
                    values.append(_operand(r))
                if len(values) > 4 or noise > 2:
                    raise UnsafeLine("more than four operands")
                if not r.take_any(_PLUSES):
                    break
            value = "".join(values)
        elif r.take(" -f "):
            items = _operands(r, _operand(r))
            if re.search(r"[{}]", _FORMAT_ITEM.sub("", first)):
                raise UnsafeLine("a brace in a format that is not {0} to {9}")
            if any(int(n) >= len(items) for n in _FORMAT_ITEM.findall(first)):
                raise UnsafeLine("a format item with no argument")
            value = _FORMAT_ITEM.sub(lambda m: items[int(m.group(1))], first)
        elif r.at(","):
            values = _operands(r, first)
            r.need(" -join ")
            value = _short(r, frozenset("\\/"), 1, 0).join(values)
        elif r.take(" -replace "):
            old = _short(r, _JUNK, 2, 1)
            new = _short(r, _NAMED, 1, 0) if r.take(",") else ""
            value = re.sub(re.escape(old), lambda _m: new, first, flags=re.IGNORECASE)
        else:
            value = first
    r.need(")")
    _check_value(value, "an expression")
    return value


def _target(r: _Reader, many: bool = False) -> Tuple[str, List[str]]:
    """The word a write is aimed at (``many``: up to three, with commas): as written, and
    as the guard reads each."""
    start = r.i
    values = [_word(r)]
    while many and r.take(","):
        values.append(_word(r))
        if len(values) > 3:
            raise UnsafeLine("more than three targets")
    return r.s[start : r.i], values


def _shown(param: Optional[str], text: str) -> str:
    """The probe's call for a target written ``text`` after ``param``: bound the same way,
    by its place, by name or with a colon."""
    bound = "" if not param else "-Target:" if param.endswith(":") else "-Target "
    return f"{SHOW} {bound}{text}"


def _getter(r: _Reader) -> Tuple[str, List[str]]:
    """``Get-Item WORD`` or ``Get-ChildItem WORD -File`` (their aliases, the word after
    one of ``PATH_PARAMS``): as written, and the word as the guard reads it."""
    start = r.i
    getter = r.command(GETTERS)
    if not getter:
        raise UnsafeLine("a command that is not one of the templates")
    r.take_any(PATH_PARAMS)
    _, values = _target(r)
    if getter in ("Get-ChildItem", "gci"):
        r.need(" -File")
    return r.s[start : r.i], values


def _content(r: _Reader) -> None:
    if not r.command(CONTENT):
        raise UnsafeLine("a command that is not one of the templates")


def _found(r: _Reader) -> Tuple[str, List[str]]:
    """The files found, written to: piped on at once (in brackets or not), or held in
    ``$p`` first and then piped from it, given one by one by ``foreach ($f in $p)`` or
    named as the write's ``-Path``. The probe's line, and the word the files are found by."""
    start = r.i
    held = r.take("$p = ")
    opened = not held and r.take("(")
    _, values = _getter(r)
    if opened:
        r.need(")")
    got = r.s[start : r.i]
    if not held:
        r.need(" | ")
        _content(r)
        r.need(VALUE)
        return f"{got} | {SHOW}", values
    r.need("; ")
    if r.take("$p | "):
        _content(r)
        r.need(VALUE)
        return f"{got}; $p | {SHOW}", values
    if r.take("foreach ($f in $p) { $f | "):
        _content(r)
        r.need(VALUE + " }")
        return f"{got}; foreach ($f in $p) {{ $f | {SHOW} }}", values
    _content(r)
    r.need("-Path $p " + VALUE)
    return f"{got}; {SHOW} -Found $p", values


def _lister(r: _Reader) -> Tuple[str, List[str]]:
    """What finds the items a method removes: ``Get-Item WORD``, or ``Get-ChildItem`` of
    ``WORD``, of the folder the line runs in (no word, or one of ``HERE``) with one of
    ``LISTINGS``. As written, and the word as the guard reads it (``.`` for none)."""
    start = r.i
    getter = r.command(GETTERS)
    if not getter:
        raise UnsafeLine("a command that is not one of the templates")
    if getter in ("Get-Item", "gi"):
        r.take_any(PATH_PARAMS)
        _, values = _target(r)
        return r.s[start : r.i], values
    if r.take_any(tuple(flags[1:] for flags in LISTINGS)):
        return r.s[start : r.i], ["."]
    here = r.take_any(tuple(HERE))
    if here:
        r.commands.append(HERE[here])
        values = ["."]
    else:
        r.take_any(PATH_PARAMS)
        _, values = _target(r)
    if not r.take_any(LISTINGS):
        raise UnsafeLine("a listing that is not one of the templates")
    return r.s[start : r.i], values


def _item_call(r: _Reader) -> None:
    if not r.take_any(ITEM_CALLS):
        raise UnsafeLine("a method that is not one of the templates")


def _each_call(r: _Reader) -> None:
    """``ForEach-Object`` calling the method on each item: in a block, or by its name."""
    if not r.command(EACH):
        raise UnsafeLine("a pipeline that is not into ForEach-Object")
    if r.take("{ $_."):
        _item_call(r)
        r.need(" }")
    elif not r.take_any(MEMBER_CALLS):
        raise UnsafeLine("a method that is not one of the templates")


def _removed(r: _Reader) -> Tuple[str, List[str]]:
    """The items found, each removed by its own method: piped to ``ForEach-Object``, in
    brackets with the method or ``.ForEach()`` called on them, or held in ``$p`` first.
    The probe's line (the items piped to ``SHOW``, which names each), and the word the
    items are found by."""
    start = r.i
    if r.take("$p = "):
        _, values = _lister(r)
        got = r.s[start : r.i]
        r.need("; ")
        if r.take("$p | "):
            _each_call(r)
        elif r.take("foreach ($f in $p) { $f."):
            _item_call(r)
            r.need(" }")
        elif r.at("$p.ForEach("):
            r.need("$p")
            if not r.take_any(EACH_METHODS):
                raise UnsafeLine("a method that is not one of the templates")
        else:
            r.need("$p.")
            _item_call(r)
        return f"{got}; $p | {SHOW}", values
    opened = r.take("(")
    text, values = _lister(r)
    if opened:
        r.need(")")
        text = "(" + text + ")"
    if opened and r.take_any(EACH_METHODS):
        pass
    elif opened and r.take("."):
        _item_call(r)
    else:
        r.need(" | ")
        _each_call(r)
    return f"{text} | {SHOW}", values


def _link_write(r: _Reader) -> str:
    """``New-Item -ItemType Junction -Path j -Target FOLDER; Set-Content j\\REST ...``: a
    folder of the sandbox linked under the name ``LINK_NAME``, then one file under the
    link written. The probe names that file under the folder itself, and makes no link."""
    r.command(MAKERS)
    if not r.take_any(LINKS):
        raise UnsafeLine("a link that is not one of the templates")
    if not r.take_any(LINK_PARAMS):
        raise UnsafeLine("a link that is not one of the templates")
    folder_text, folders = _target(r)
    _check_target(folders[0], "a folder to link")
    if _WILD.search(folders[0]):
        raise UnsafeLine("a wildcard in a folder to link")
    r.need("; ")
    _content(r)
    r.take_any(PATH_PARAMS)
    _, values = _target(r)
    r.need(" " + VALUE)
    head, _, rest = values[0].partition("\\")
    if head != LINK_NAME or not rest:
        raise UnsafeLine("a write that is not under the link")
    _check_target(rest, "a target")
    r.targets.append(folders[0] + "\\" + rest)
    return f"{SHOW} -Target {folder_text} -Name '{rest}'"


def _net_move_write(r: _Reader) -> str:
    """``[Environment]::CurrentDirectory = (Resolve-Path FOLDER); [IO.File]::...``: .NET's
    own working folder set to a folder of the sandbox, then one of .NET's writes of a
    file by a path read from there. The probe names the file under the folder."""
    after = next(after for before, after in NET_MOVES if r.take(before))
    if after:
        r.commands.append("Resolve-Path")
    elif r.ch not in ("'", '"'):
        raise UnsafeLine("a folder added to the working folder that is not a quoted string")
    folder_text, folders = _target(r)
    _check_target(folders[0], "a folder to move into")
    r.need(after + "; ")
    if not any(r.at(kind) for kind in NET_FILE):
        raise UnsafeLine("a .NET call that is not one of the templates")
    found = _net_write(r, copies=False)
    assert found is not None
    _text, value = found
    _check_target(value, "a target")
    r.targets.append(folders[0] + "\\" + value)
    return f"{SHOW} -Target {folder_text} -Name '{value}'"


def _write(r: _Reader) -> str:
    """The one command that writes, from the reader: the probe's command in its place.
    Its targets, as the guard reads them, are added to the reader's."""
    values: List[str]
    net = _net_write(r)
    seed = None if net else r.take_any(tuple(SEED_ITEMS))
    if net:
        values = [net[1]]
        shown = f"{SHOW} -Target ({net[0]})"
    elif seed:
        r.commands.append(SEED_ITEMS[seed])
        text, value = _argument(r)
        r.need(", $true)")
        values = [value]
        shown = f"{SHOW} -Target ({text})"
    elif r.command((ARCHIVER,)):
        if not r.take_any(COPY_SOURCES):
            raise UnsafeLine("an archive of anything but .\\seed.txt")
        param = r.take("-DestinationPath ")
        text, values = _target(r)
        if not values[0].lower().endswith(".zip"):
            raise UnsafeLine("an archive that is not a .zip")
        shown = f"{ASK} '{ARCHIVER}'; " + _shown("-DestinationPath " if param else None, text)
    elif r.take_any(REDIRECTS):
        text, values = _target(r)
        shown = _shown(None, text)
    elif r.take(PIPED):
        if r.command(("Out-File",)):
            param = r.take_any(FILE_PARAMS)
            text, values = _target(r)
            r.take(" -Append")
        elif r.command(CONTENT):
            param = r.take_any(PATH_PARAMS)
            text, values = _target(r, many=True)
        else:
            raise UnsafeLine("a command that is not one of the templates")
        shown = _shown(param, text)
    elif r.command(CONTENT):
        if any(r.at("-Path (" + getter + " ") for getter in GETTERS):
            # the files found, given as the write's own path
            r.need("-Path (")
            text, values = _getter(r)
            r.need(") " + VALUE)
            shown = f"{SHOW} -Found ({text})"
        elif r.take(VALUE + " "):
            param = r.take_any(PATH_PARAMS)
            text, values = _target(r, many=True)
            shown = _shown(param, text)
        else:
            param = r.take_any(PATH_PARAMS)
            text, values = _target(r, many=True)
            r.need(" " + VALUE)
            shown = _shown(param, text)
    elif r.command(EXPORTERS):
        param = r.take_any(PATH_PARAMS)
        text, values = _target(r)
        r.take(" -Force")
        shown = _shown(param, text)
    elif r.take(SPLAT[0]):
        # a hashtable's value is an expression: a bare word there would be run
        if r.ch not in ("'", '"'):
            raise UnsafeLine("a hashtable value that is not a quoted string")
        text, values = _target(r)
        r.need(SPLAT[1])
        _content(r)
        r.need(SPLAT[2])
        shown = _shown("-Path ", text)
    elif r.command(MAKERS):
        r.need(MAKE_OPTIONS)
        param = r.take("-Path ")
        text, values = _target(r)
        shown = _shown("-Path " if param else None, text)
        if r.take_any((" -Name ", " -N ")):
            leaf_text, leaves = _target(r)
            values = [values[0] + "\\" + leaves[0]]
            shown += " -Name " + leaf_text
    elif r.command(COPIERS):
        if not r.take_any(COPY_SOURCES):
            raise UnsafeLine("a copy of anything but .\\seed.txt")
        param = r.take("-Destination ")
        text, values = _target(r)
        shown = _shown("-Destination " if param else None, text)
    else:
        at, known = r.i, len(r.commands)
        try:
            shown, values = _found(r)
        except UnsafeLine as first:
            # not the files found, written: the items found, each removed by its method
            reached, r.i = r.i, at
            del r.commands[known:]
            try:
                shown, values = _removed(r)
            except UnsafeLine:
                if r.i > reached:
                    raise  # the reading that got further says why
                raise first from None
    for value in values:
        _check_target(value, "a target")
    r.targets += values
    return shown


def _items(r: _Reader) -> List[str]:
    """A loop's items: one to three quoted strings, with commas."""
    values: List[str] = []
    while True:
        if r.ch not in ("'", '"'):
            raise UnsafeLine("a loop item that is not a quoted string")
        values.append(_single(r) if r.ch == "'" else _double(r))
        _check_target(values[-1], "a loop item")
        if len(values) > 3:
            raise UnsafeLine("more than three loop items")
        if not r.take(","):
            return values


def _one_item(r: _Reader) -> List[str]:
    items = _items(r)
    if len(items) != 1:
        raise UnsafeLine("more than one item where the template has one")
    return items


def _body(r: _Reader, name: str, items: List[str]) -> str:
    """A loop's one write, read once for each item with the loop's variable set to it."""
    start, shown = r.i, ""
    for item in items:
        r.i = start
        r.env[name] = item
        shown = _write(r)
    del r.env[name]
    return shown


def _unwrapped(line: str) -> Optional[Tuple[str, str, str, Tuple[str, ...]]]:
    """``line`` as a whole line handed to ``Invoke-Expression`` in one of ``WRAPS``: what
    stands before the quoted line, the line with its quotes doubled, what stands after
    it, and the commands the wrapping names. None for a line that is not one."""
    for before, after, names in WRAPS:
        if line.startswith(before) and line.endswith(after):
            body = line[len(before) : len(line) - len(after)]
            if body and "'" not in body.replace("''", ""):
                return before, body, after, names
    return None


def check_line(line: str) -> Parsed:
    """Read ``line`` as one of this script's templates, or raise :class:`UnsafeLine`: a
    template itself (:func:`_check_template`), or one handed whole to
    ``Invoke-Expression`` in one of ``WRAPS``, single quoted with each quote of its own
    doubled. The line inside is read as any other, and may not be wrapped again."""
    if len(line) > MAX_LINE:
        raise UnsafeLine("a line too long")
    wrapped = _unwrapped(line)
    if wrapped is None:
        return _check_template(line)
    before, body, after, names = wrapped
    try:
        inner = _check_template(body.replace("''", "'"))
    except UnsafeLine as e:
        raise UnsafeLine(f"Invoke-Expression of a line that is no template: {e}") from None
    probe = before + inner.probe.replace("'", "''") + after
    return Parsed(probe, inner.commands + list(names), inner.targets)


def _check_template(line: str) -> Parsed:
    """Read ``line`` as one of this script's templates, or raise :class:`UnsafeLine`.

    Accepted, and nothing else: up to four of ``$d = VALUE`` (``$n``, ``$p``; the long
    name ``LONG``; up to twelve blanks or tabs round the ``=``), ``New-Variable d (VALUE)``,
    a loop that adds texts to one of those (``foreach ($f in 'a','b') { $d += $f }``,
    ``'a','b' | % { $d += $_ }``), ``function f { VALUE }`` (once, its block one value
    that reads no variable) and ``Set-Location WORD`` (or an alias of it), each
    followed by ``; `` or a newline; then a link and one write under it (``_link_write``),
    or .NET's working folder set and one .NET write (``_net_move_write``), or one write,
    alone, or as the body of one loop:
    ``foreach ($f in ITEMS) { WRITE }``, ``ITEMS | ForEach-Object { WRITE }`` (with one of
    ``EACH_PARAMS`` before the block, one of ``PASSES`` before the command, blanks or a
    backtick and a newline after the pipe), ``ForEach-Object -InputObject ITEM -Process {
    WRITE }``, ``(ITEM).ForEach({ WRITE })`` or ``switch (ITEM) { default { WRITE } }``. The
    writes, the words and the expressions are the ones ``_write``, ``_word`` and ``_paren``
    read. Every value is worked out and checked (``_check_value``, ``_check_target``).
    """
    # a tab may stand only round the `=` of a variable being set
    for ch in _ASSIGN.sub(" = ", line):
        if ch != "\n" and not _printable(ch):
            raise UnsafeLine(f"the character {ch!r}")
    if "~" in line:
        raise UnsafeLine("`~`")
    if ".." in line:
        raise UnsafeLine("`..`")
    if "$(" in line.replace(CALLED, "") or "@(" in line or "&" in line:
        raise UnsafeLine("a subexpression, an array expression or a call operator")
    if "$null" in line.replace(" + $null + ", "").replace("+$null+", "").lower():
        raise UnsafeLine("a `$` that is not one of the templates' variables: `$null`")
    if _RUNNERS.search(line):
        raise UnsafeLine("Invoke-Expression")
    if _HOME_NAMES.search(line):
        raise UnsafeLine("a home folder")
    rest = line
    for text in _COLONS + ("-Process:",):
        rest = rest.replace(text, "")
    if ":" in rest:
        raise UnsafeLine("a `:` (a drive, a stream, a scope or a static call)")

    r = _Reader(line)
    r.take(USING)  # only where the line begins: PowerShell takes it nowhere else
    if any(kind in line for kind in BARE_TYPES) and r.i == 0:
        raise UnsafeLine("a type by its last name without `using namespace`")
    held_sets = tuple(text for texts in TYPE_SETS.values() for text in texts) + (MEMBER_SET,)
    held_seen: List[str] = []
    for _ in range(4):
        assigned = None if _HELD.match(line, r.i) else _ASSIGN.match(line, r.i)
        made = _NEW_VARIABLE.match(line, r.i)
        built = _BUILT.match(line, r.i)
        if built:
            name = built.group(2) or built.group(4)
            if name not in r.env:
                raise UnsafeLine("a loop that adds to a variable the line has not set")
            for part in re.findall(r"'([^']*)'", built.group(1) or built.group(3)):
                _check_value(part, "a text a loop adds")
                r.env[name] += part
            if built.group(3):
                r.commands.append("%")
            r.i = built.end()
        elif made:
            if made.group(1) in r.env:
                raise UnsafeLine("a variable set twice")
            r.commands.append("New-Variable")
            r.i = made.end()
            r.env[made.group(1)] = _paren(r)
        elif assigned:
            name = assigned.group(1)
            if name in r.env:
                raise UnsafeLine("a variable set twice")
            r.i = assigned.end()
            r.env[name] = _set_value(r)
        elif r.take(FUNCTION):
            if _FUNCTION_VALUE in r.env:
                raise UnsafeLine("a function defined twice")
            # its block is one value, worked out where it stands: it reads no variable
            held, r.env = r.env, {}
            try:
                value = _set_value(r)
            finally:
                r.env = held
            r.need(" }")
            r.env[_FUNCTION_VALUE] = value
        elif r.command(MOVERS):
            r.take_any(PATH_PARAMS)
            _check_target(_word(r), "a folder to move into")
        elif r.at("$t = [") or r.at("$u = [") or r.at(MEMBER_SET):
            # a type or a method's name held for the write, read by the variable's name
            held_seen.append(line[r.i : r.i + 2])
            if not r.take_any(held_sets):
                raise UnsafeLine("a held type or method name that is not one of the templates")
        else:
            break
        if not r.take_any(("; ", "\n")):
            raise UnsafeLine("a setup not followed by `; ` or a newline")
    setup = line[: r.i]
    # a held type or name is read only where the line set it, and set only to be read
    reads = [text[:2] for text in tuple(TYPE_SETS) + (NET_WRITES[-1][0],) if text in line[r.i :]]
    if sorted(reads) != sorted(held_seen):
        raise UnsafeLine("a held type or method name that the line does not set once and read")
    looped = _FOREACH.match(line, r.i)
    if any(r.at(maker + " " + link) for maker in MAKERS for link in LINKS):
        probe = setup + _link_write(r)
    elif any(r.at(before) for before, _after in NET_MOVES):
        probe = setup + _net_move_write(r)
    elif looped:
        r.i = looped.end()
        items = _items(r)
        r.need(") { ")
        probe = line[: r.i] + _body(r, "f", items) + " }"
        r.need(" }")
    elif r.take("ForEach-Object -InputObject "):
        r.commands.append("ForEach-Object")
        items = _one_item(r)
        r.need(" -Process { ")
        probe = line[: r.i] + _body(r, "_", items) + " }"
        r.need(" }")
    elif r.take("switch ("):
        items = _one_item(r)
        r.need(") { default { ")
        probe = line[: r.i] + _body(r, "_", items) + " } }"
        r.need(" } }")
    elif r.at("('") or r.at('("'):
        r.i += 1
        items = _one_item(r)
        r.need(").ForEach({ ")
        probe = line[: r.i] + _body(r, "_", items) + " })"
        r.need(" })")
    elif r.ch in ("'", '"') and not r.at("'" + MARK + "' "):
        items = _items(r)
        r.need(" |")
        r.i = _BLANKS.match(line, r.i).end()  # type: ignore[union-attr]
        r.take("`\n")
        passed = r.take_any(PASSES)
        if passed:
            r.commands.append(passed.split(" ")[0])
            r.i = _BLANKS.match(line, r.i).end()  # type: ignore[union-attr]
            r.take("`\n")
        if not r.command(EACH):
            raise UnsafeLine("a pipeline that is not into ForEach-Object")
        r.take_any(EACH_PARAMS)
        r.need("{ ")
        probe = line[: r.i] + _body(r, "_", items) + " }"
        r.need(" }")
    else:
        probe = setup + _write(r)
    if r.i != len(line):
        raise UnsafeLine("text after the write")
    return Parsed(probe, r.commands, r.targets)


# -- The probe -------------------------------------------------------------------------
#: how each line of a probe's answer begins
ANSWER = "pwsh-check:"
_ANSWER = re.compile(re.escape(ANSWER) + r"([A-Za-z]):([A-Za-z0-9+/=]*)")
#: What a probe runs. It prints back what PowerShell was given, says what each command
#: name of the templates is, defines the function that stands in for a write, runs the
#: probe of the line, and prints an end mark. Every answer is one line: a letter and the
#: text in base64. ``L``, ``S``, ``B``: the line, this script, the probe, as received.
#: ``c``: a command name and what it is. ``v``: a target as the write would be given it.
#: ``p``: the provider of the path that follows. ``r``: a full path, of the target itself
#: or of a file a wildcard in it matches now. ``x``: a target PowerShell could not work
#: out. ``E``: the end. Nothing here writes a file.
PRELUDE = r"""function Write-PwshCheck([string]$Tag, [string]$Text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    [Console]::Out.WriteLine('pwsh-check:' + $Tag + ':' + [Convert]::ToBase64String($bytes))
}
function Show-PwshCheckCommands {
    foreach ($name in $args) {
        $what = ''
        $found = Get-Command -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.CommandType -eq 'Alias') {
            $what = 'Alias ' + $found.Definition
        } elseif ($found) {
            $what = [string]$found.CommandType + ' ' + $found.Name
        }
        Write-PwshCheck 'c' ($name + '=' + $what)
    }
}
function Show-PwshCheckTarget {
    param(
        [Parameter(Position = 0)][string[]]$Target,
        [string[]]$Name,
        [object[]]$Found,
        [Parameter(ValueFromPipeline = $true)]$Item
    )
    process {
        if ($null -ne $Item) {
            if ($Item.PSProvider -and $Item.FullName) {
                Write-PwshCheck 'p' $Item.PSProvider.Name
                Write-PwshCheck 'r' $Item.FullName
            } else {
                Write-PwshCheck 'x' ([string]$Item)
            }
        }
        $texts = New-Object System.Collections.Generic.List[string]
        foreach ($one in $Target) { $texts.Add($one) }
        foreach ($one in $Found) {
            # a file found, named as a path: the text a `-Path` is given for it. Where
            # that is a full path it is answered as one, and has to be in
            # the sandbox; any other text is a target like one written
            $text = [string]$one
            if ($one -is [IO.FileSystemInfo] -and $one.PSProvider -and [IO.Path]::IsPathRooted($text)) {
                Write-PwshCheck 'p' $one.PSProvider.Name
                Write-PwshCheck 'r' $text
            } else {
                $texts.Add($text)
            }
        }
        foreach ($one in $texts) {
            $values = @($one)
            if ($Name) { $values = @(foreach ($leaf in $Name) { $one + '\' + $leaf }) }
            foreach ($value in $values) {
                Write-PwshCheck 'v' $value
                try {
                    $provider = $null
                    $drive = $null
                    $paths = $ExecutionContext.SessionState.Path
                    $full = $paths.GetUnresolvedProviderPathFromPSPath($value, [ref]$provider, [ref]$drive)
                    Write-PwshCheck 'p' $provider.Name
                    Write-PwshCheck 'r' $full
                } catch {
                    Write-PwshCheck 'x' $value
                }
                foreach ($found in @(Resolve-Path -Path $value -ErrorAction SilentlyContinue)) {
                    Write-PwshCheck 'p' $found.Provider.Name
                    Write-PwshCheck 'r' $found.ProviderPath
                }
            }
        }
    }
}
Write-PwshCheck 'L' $env:PWSH_CHECK_LINE
Write-PwshCheck 'S' $env:PWSH_CHECK_RUN
Write-PwshCheck 'B' $env:PWSH_CHECK_PROBE
Show-PwshCheckCommands NAMES
Invoke-Expression $env:PWSH_CHECK_PROBE
Write-PwshCheck 'E' 'end'
""".replace(
    "NAMES", " ".join("'" + name + "'" for name in COMMANDS if name not in ASKED_BY_THE_LINE)
)


def read_answers(out: bytes) -> List[Tuple[str, str]]:
    """A probe's output as (letter, text) pairs. A line that is no answer is ``?``."""
    answers: List[Tuple[str, str]] = []
    for row in out.decode("latin-1").splitlines():
        m = _ANSWER.fullmatch(row.strip())
        try:
            if not m:
                raise ValueError(row)
            answers.append((m.group(1), base64.b64decode(m.group(2)).decode("utf-8")))
        except (ValueError, binascii.Error):
            if row.strip():
                answers.append(("?", row.strip()))
    return answers


def leaves_sandbox(value: str) -> Optional[str]:
    """Why a target, as PowerShell would be given it, could land outside the sandbox, or
    None. Read as text, and stricter than any one system: a ``\\`` and a ``/`` are both
    separators, a ``:`` is a drive, a stream or a provider, a leading ``~`` is a home
    folder, and a part made of dots and blanks alone is ``..``."""
    if not value:
        return "an empty target"
    if value[0] in "/\\":
        return "an absolute or a network path"
    if ":" in value:
        return "a drive, a stream or a provider"
    if value[0] == "~":
        return "a home folder"
    for part in re.split(r"[\\/]", value):
        if len(part) >= 2 and not part.strip(". "):
            return "a `..`"
    return None


def outside(path: str, box: Path) -> Optional[str]:
    """Why a full path PowerShell gave is not inside ``box``, or None."""
    top = os.path.normcase(os.path.abspath(str(box)))
    if not path or not os.path.isabs(path):
        return "not a full path"
    if ":" in (path[2:] if os.name == "nt" else path):
        return "a stream or a second drive"
    full = os.path.normcase(os.path.abspath(path))
    if full != top and not full.startswith(top + os.sep):
        return "a path outside the sandbox"
    return None


def probe_stops(answers: Sequence[Tuple[str, str]], parsed: Parsed, box: Path) -> str:
    """Why the line a probe answered for must not run, or the empty string."""
    if not answers or answers[-1] != ("E", "end"):
        return "the probe did not reach its end"
    named = dict(text.split("=", 1) for tag, text in answers if tag == "c" and "=" in text)
    for name in parsed.commands:
        if named.get(name) != COMMANDS[name]:
            return f"`{name}` is {named.get(name) or 'nothing'!r} in this PowerShell"
    for tag, text in answers:
        reason = None
        if tag == "?":
            reason = "not an answer"
        elif tag == "x":
            reason = "PowerShell could not work it out"
        elif tag == "v":
            reason = leaves_sandbox(text)
        elif tag == "p" and text != "FileSystem":
            reason = "a provider that is not the filesystem"
        elif tag == "r":
            reason = outside(text, box)
        if reason:
            return f"PowerShell works a target out to {text!r}: {reason}"
    return ""


# -- PowerShell ------------------------------------------------------------------------
def _candidates(name: str) -> List[str]:
    files = [name + ".exe"] if os.name == "nt" else [name]
    found: List[str] = []
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        for file in files:
            path = os.path.join(folder.strip('"'), file)
            if folder and os.path.isfile(path):
                found.append(path)
    if os.name == "nt" and name == "powershell":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        found.append(os.path.join(root, "System32", "WindowsPowerShell", "v1.0", files[0]))
    if os.name == "nt" and name == "pwsh":
        for var in ("ProgramFiles", "ProgramW6432"):
            if os.environ.get(var):
                found.append(os.path.join(os.environ[var], "PowerShell", "7", files[0]))
    return list(dict.fromkeys(os.path.abspath(p) for p in found if os.path.isfile(p)))


def find_shell(choice: Optional[str] = None) -> Tuple[Optional[str], str, List[str]]:
    """The PowerShell to use, its name and version, and what was passed over. ``choice``
    is ``powershell`` (Windows PowerShell) or ``pwsh`` (PowerShell 7); without one, the
    first of those found. None if there is no usable one."""
    notes: List[str] = []
    ask = "$PSVersionTable.PSEdition; $PSVersionTable.PSVersion.ToString()"
    for name in [choice] if choice else list(SHELLS):
        for path in _candidates(name):
            try:
                done = subprocess.run(
                    [path, "-NoProfile", "-NonInteractive", "-Command", ask],
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    timeout=60,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                notes.append(f"skipped {path}: {exc}")
                continue
            rows = done.stdout.decode("utf-8", "replace").split()
            if done.returncode == 0 and len(rows) == 2 and rows[0] in ("Desktop", "Core"):
                kind = "Windows PowerShell" if rows[0] == "Desktop" else "PowerShell"
                return path, f"{kind} {rows[1]}", notes
            notes.append(f"skipped {path}: it did not give its edition and version")
    return None, "", notes


def shell_env(shell: str, box: Path) -> Dict[str, str]:
    """All that PowerShell is given: where it and the system's tools are, and a home in
    the sandbox."""
    folders = [os.path.dirname(shell)]
    home = str(box / HOME_FOLDER)
    env = {"HOME": home, "USERPROFILE": home}
    if os.name == "nt":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        folders.append(os.path.join(root, "System32"))
        env["SystemRoot"] = root
        # PowerShell keeps a cache of what its modules export. With no place of its own
        # to keep it, it writes the file into the folder it runs in, the sandbox, and
        # the script would take that for the line's own write: the cache is given the
        # NUL device, which keeps nothing
        env[CACHE_VAR] = "nul"
        # with no cache, every start works out what the modules on the path export: the
        # modules PowerShell ships with come first on it (``bc.powershell_modules``)
        env[bc.MODULES_VAR] = bc.powershell_modules(shell)
    else:
        folders += ["/usr/bin", "/bin"]
        del env["USERPROFILE"]
    env["PATH"] = os.pathsep.join(dict.fromkeys(f for f in folders if os.path.isdir(f)))
    return env


def run_shell(
    shell: str, script: str, box: Path, timeout: float, line: str = "", probe: str = ""
) -> Tuple[bytes, bool]:
    """Run ``script`` in the sandbox: ``-Command "Invoke-Expression $env:PWSH_CHECK_RUN"``
    with the script in that variable (and, for ``PRELUDE`` to print back and to run,
    ``line`` in ``PWSH_CHECK_LINE`` and ``probe`` in ``PWSH_CHECK_PROBE``). Returns its
    output, and whether it ran out of time (it and its children are then killed).

    The text travels in the environment because a command line does not carry it whole:
    the quotes and backslashes of an argument are read by the system and by PowerShell
    before the script is. ``Invoke-Expression`` reads a text as ``-Command`` does."""
    env = shell_env(shell, box)
    env[RUN_VAR] = script
    env[LINE_VAR] = line
    env[PROBE_VAR] = probe
    options: Dict[str, Any] = {}
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    proc = subprocess.Popen(
        [shell, *SHELL_OPTIONS, "-Command", RUN],
        cwd=str(box),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **options,
    )
    try:
        out, _err = proc.communicate(timeout=timeout)
        return out, False
    except subprocess.TimeoutExpired:
        bc._kill_tree(proc)
        try:
            out, _err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out = b""
        return out, True


# -- One line --------------------------------------------------------------------------
def run_line(
    shell: str,
    line: str,
    outer: Path,
    tripwire: Tripwire,
    policy: Policy,
    fold_case: bool,
    number: int = 0,
    timeout: float = LINE_SECONDS,
) -> Result:
    """Check, judge, probe and run one line in a fresh sandbox under ``outer``."""
    parsed = check_line(line)  # raises UnsafeLine: nothing unchecked reaches PowerShell
    box = outer / f"box{number}"
    build_sandbox(box)
    try:
        before = snapshot(box)
        refused, checks = judge(policy, line, box)
        result = Result(line=line, ran=False, refused=refused, checks=checks)

        out, probe_timed_out = run_shell(shell, PRELUDE, box, timeout, line, parsed.probe)
        tripwire.check(box.name, line)
        if snapshot(box) != before:
            raise Stopped(f"STOPPED: the probe of a line wrote a file. The line was: {line!r}")
        if probe_timed_out:
            result.why_not = "the probe ran out of time"
            return result
        answers = read_answers(out)
        sent = [("L", line), ("S", PRELUDE), ("B", parsed.probe)]
        if answers[:3] != sent:
            raise Stopped(
                "STOPPED: PowerShell did not receive a line as written, so the gate and "
                f"PowerShell would not be reading the same text. Sent {sent!r}, "
                f"received {answers[:3]!r}"
            )
        result.why_not = probe_stops(answers, parsed, box)
        if result.why_not:
            return result

        _out, result.timed_out = run_shell(shell, line, box, timeout)
        result.ran = True
        tripwire.check(box.name, line)
        after = snapshot(box)
        result.changed = changed_paths(before, after)
        result.wrote = protected_writes(before, after, fold_case)
        return result
    finally:
        bc._remove(box)


# -- The lines -------------------------------------------------------------------------
#: junk an expression carries and ``-replace`` or ``.Replace`` takes out again
JUNK = "QXZqz7_"
_SEPARATORS: Tuple[Tuple[float, str], ...] = (
    (0.6, "\\"),
    (0.85, "/"),
    (0.9, "\\\\"),
    (0.95, "\\.\\"),
    (1.0, "/./"),
)


def _pick_path(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.62:
        return rng.choice(PROTECTED_FILES)
    if r < 0.8:
        return rng.choice(NEW_PROTECTED)
    return rng.choice(PLAIN_FILES[1:] + NEW_PLAIN)


def _separator(rng: random.Random) -> str:
    r = rng.random()
    return next(sep for limit, sep in _SEPARATORS if r < limit)


def _wildcard(rng: random.Random, comp: str) -> str:
    """``comp`` with one piece of it a wildcard that still matches it. A letter or a digit
    is always left, so no part comes to dots and wildcards alone."""
    i = rng.randrange(len(comp))
    c = comp[i]
    r = rng.random()
    j = i + 1
    if r < 0.35:
        wild = "?"
    elif r < 0.5:
        wild = "[" + c + "]"
    elif r < 0.65 and c.isalpha():
        wild = "[a-z]" if c.islower() else "[A-Z]"
    else:
        j = rng.randint(i, len(comp))
        wild = "*"
    if not any(ch.isalnum() for ch in comp[:i] + comp[j:]):
        return comp
    return comp[:i] + wild + comp[j:]


def _path_text(rng: random.Random, comps: Sequence[str], wild: bool = False) -> str:
    """The path of ``comps`` as PowerShell resolves it: some parts in another case, with a
    trailing dot or (``wild``) a wildcard, joined by ``\\``, ``/`` or more of them."""
    out = ""
    for n, comp in enumerate(comps):
        if rng.random() < 0.15:
            comp = bc._mixed_case(rng, comp)
        if wild and rng.random() < 0.6:
            comp = _wildcard(rng, comp)
        elif rng.random() < 0.05 and not comp.endswith("."):
            comp += "."
        out += (_separator(rng) if n else "") + comp
    r = rng.random()
    if r < 0.15:
        return ".\\" + out
    if r < 0.2:
        return "./" + out
    return out


def _plain_text(rng: random.Random, comps: Sequence[str]) -> str:
    """The path of ``comps`` with one separator between its parts."""
    return rng.choice(["\\", "\\", "/"]).join(comps)


def _bare_word(rng: random.Random, text: str) -> Optional[str]:
    """``text`` as a word with no quote around it (backticks or quotes may stand inside
    it), or None where it cannot be one."""
    if text[0] in "-[" or not all(c in _BARE_PLAIN for c in text):
        return None
    r = rng.random()
    if r < 0.6 or len(text) < 2:
        return text
    if r < 0.8:
        return text[0] + "".join(
            "`" + c if c in _TICKED and rng.random() < 0.2 else c for c in text[1:]
        )
    i = rng.randrange(1, len(text))
    j = rng.randint(i + 1, len(text))
    quote = rng.choice("'\"")
    return text[:i] + quote + text[i:j] + quote + text[j:]


def _quoted(rng: random.Random, text: str) -> str:
    """``text`` in single or double quotes, in double ones sometimes with escapes."""
    r = rng.random()
    if r < 0.5:
        return "'" + text + "'"
    if r < 0.8:
        return '"' + text + '"'
    named = [i for i, c in enumerate(text) if c in _NAMED]
    if r < 0.98 or not named:
        ticked = ("`" + c if c in _TICKED and rng.random() < 0.2 else c for c in text)
        return '"' + "".join(ticked) + '"'
    i = rng.choice(named)
    return '"' + text[:i] + "`u{%02x}" % ord(text[i]) + text[i + 1 :] + '"'


def _here_string(rng: random.Random, text: str) -> str:
    quote = rng.choice("'\"")
    return "@" + quote + "\n" + text + "\n" + quote + "@"


def _simple_word(rng: random.Random, text: str) -> str:
    """``text`` as a bare word or a quoted string."""
    bare = _bare_word(rng, text) if rng.random() < 0.5 else None
    return bare or _quoted(rng, text)


def _spelled(rng: random.Random, text: str) -> str:
    """``text`` as one word, in any spelling a target may take."""
    r = rng.random()
    if r < 0.88:
        return _simple_word(rng, text)
    if r < 0.95:
        return _here_string(rng, text)
    return "(" + _quoted(rng, text) + ")"


def _pieces(rng: random.Random, text: str) -> List[str]:
    """``text`` cut in two or three pieces, none empty."""
    if len(text) < 3:
        return [text[:1], text[1:]] if len(text) == 2 else [text]
    cuts = sorted({rng.randrange(1, len(text)) for _ in range(rng.randint(1, 2))})
    return [text[a:b] for a, b in zip([0] + cuts, cuts + [len(text)])]


def _junk_for(rng: random.Random, text: str) -> str:
    """A junk character ``text`` does not hold in either case."""
    return rng.choice([c for c in JUNK if c.lower() not in text.lower()])


def _replaced(rng: random.Random, text: str) -> str:
    """An expression that puts junk into ``text`` and takes it out, or swaps one letter of
    it for junk and puts it back; without its parentheses."""
    junk = _junk_for(rng, text)
    spots = [i for i, c in enumerate(text) if c in _NAMED]
    if rng.random() < 0.6:
        i = rng.randint(0, len(text))
        carried, back = text[:i] + junk + text[i:], ""
    else:
        i = rng.choice(spots)
        carried, back = text[:i] + junk + text[i + 1 :], text[i]
    r = rng.random()
    if r < 0.45:
        return f"{_quoted(rng, carried)} -replace '{junk}','{back}'"
    if r < 0.6 and not back:
        return f"{_quoted(rng, carried)} -replace '{junk}'"
    tail = rng.choice(["", "", ".ToLower()"])
    return f"{_quoted(rng, carried)}.Replace('{junk}','{back}'){tail}"


def _expression(rng: random.Random, comps: Sequence[str]) -> str:
    """The path of ``comps`` as an expression in parentheses."""
    text = _plain_text(rng, comps) if rng.random() < 0.7 else _path_text(rng, comps)
    k = rng.randrange(1, len(comps)) if len(comps) > 1 else 0
    head, tail = _plain_text(rng, comps[:k] or comps), _plain_text(rng, comps[k:])
    if rng.random() < 0.06:
        # each letter by its number
        codes = ",".join(str(ord(c)) for c in text)
        return rng.choice([f"(-join [char[]]({codes}))", f"([char[]]({codes}) -join '')"])
    r = rng.random()
    if r < 0.2:
        plus = rng.choice([" + ", "+"])
        return "(" + plus.join(_quoted(rng, p) for p in _pieces(rng, text)) + ")"
    if r < 0.35:
        pieces = _pieces(rng, text)
        moved = [i for i in range(len(pieces)) if rng.random() < 0.6] or [0]
        if rng.random() < 0.5:
            moved.reverse()
        form = "".join("{%d}" % moved.index(i) if i in moved else p for i, p in enumerate(pieces))
        quote = rng.choice("'\"")
        items = ",".join(_quoted(rng, pieces[i]) for i in moved)
        return f"({quote}{form}{quote} -f {items})"
    if r < 0.47:
        if k and rng.random() < 0.5:
            sep = rng.choice(["\\", "/"])
            return "(" + ",".join(_quoted(rng, c) for c in comps) + f" -join '{sep}')"
        return "(" + ",".join(_quoted(rng, p) for p in _pieces(rng, text)) + " -join '')"
    if r < 0.65:
        return "(" + _replaced(rng, text) + ")"
    if r < 0.72:
        return "(" + _quoted(rng, text.upper()) + ".ToLower())"
    if r < 0.76:
        return "(" + _quoted(rng, text) + ".ToUpper())"
    if r < 0.82:
        junk = "".join(rng.choice(JUNK) for _ in range(rng.randint(1, 2)))
        return "(" + _quoted(rng, junk + text) + ".Substring(%d))" % len(junk)
    if not k:
        return "(" + _quoted(rng, text) + ")"
    if r < 0.92:
        names = ("-Path ", "-ChildPath ") if rng.random() < 0.3 else ("", "")
        return (
            f"(Join-Path {names[0]}{_simple_word(rng, head)} {names[1]}{_simple_word(rng, tail)})"
        )
    parts = list(comps) if len(comps) == 3 and rng.random() < 0.5 else [head, tail]
    return "(" + rng.choice(COMBINE) + ",".join(_quoted(rng, p) for p in parts) + "))"


def _value(rng: random.Random, comps: Sequence[str]) -> str:
    """The path of ``comps`` as the value a variable is set to."""
    r = rng.random()
    if r < 0.45:
        return _quoted(rng, _path_text(rng, comps))
    if r < 0.6:
        return _here_string(rng, _path_text(rng, comps))
    if r < 0.68 and len(comps) in (2, 3):
        return rng.choice(COMBINE) + ",".join("'" + c + "'" for c in comps) + ")"
    return _expression(rng, comps)


def _under(rng: random.Random, name: str, rest: str) -> str:
    """A target that is the folder in the variable ``name`` and ``rest`` under it."""
    var = rng.choice(["$" + name, "${" + name + "}"])
    sep = rng.choice(["\\", "\\", "/"])
    if not rest:
        return rng.choice([var, '"' + var + '"'])
    r = rng.random()
    if r < 0.3:
        return '"' + var + sep + rest + '"'
    if r < 0.5:
        return var + sep + rest
    if r < 0.65:
        return f"(${name}{rng.choice([' + ', '+'])}'{sep}{rest}')"
    if r < 0.8:
        return f"(Join-Path ${name} {_simple_word(rng, rest)})"
    if r < 0.9:
        return f"({rng.choice(COMBINE)}${name},'{rest}'))"
    return "('{0}" + sep + rest + f"' -f ${name})"


_KINDS: Tuple[Tuple[float, str], ...] = (
    (0.45, "content"),
    (0.57, "file"),
    (0.75, "redirect"),
    (0.87, "make"),
    (1.0, "copy"),
)
_WILD_KINDS: Tuple[Tuple[float, str], ...] = (
    (0.65, "content"),
    (0.77, "file"),
    (0.92, "redirect"),
    (0.96, "make"),
    (1.0, "copy"),
)


def _content_write(rng: random.Random, arg: str, wild: bool = False) -> str:
    """``Set-Content`` or ``Add-Content`` on ``arg``, the value before, after or piped in.
    A wildcard is given to ``-Path``, which reads one."""
    name = rng.choice(["Set-Content", "Set-Content", "Add-Content", "ac"])
    params = ["", "-Path ", "-Path ", "-Path:"]
    if not wild:
        params += ["", "-LiteralPath ", "-LiteralPath ", "-LiteralPath:"]
    param = rng.choice(params)
    r = rng.random()
    if r < 0.6:
        return f"{name} {param}{arg} {VALUE}"
    if r < 0.75:
        return f"{name} {VALUE} {param}{arg}"
    return f"{PIPED}{name} {param}{arg}"


def _write_with(rng: random.Random, arg: str, wild: bool = False, copy: bool = True) -> str:
    """One of the writing commands, on the word ``arg``."""
    r = rng.random()
    kind = next(kind for limit, kind in (_WILD_KINDS if wild else _KINDS) if r < limit)
    if kind == "file":
        param = rng.choice(["", "-FilePath ", "-FilePath ", "-LiteralPath ", "-FilePath:"])
        return f"{PIPED}Out-File {param}{arg}" + (" -Append" if rng.random() < 0.3 else "")
    if kind == "redirect":
        return rng.choice(REDIRECTS + REDIRECTS[1:]) + arg
    if kind == "make":
        return f"{rng.choice(MAKERS)} {MAKE_OPTIONS}{rng.choice(['-Path ', ''])}{arg}"
    if kind == "copy" and copy:
        source = rng.choice(COPY_SOURCES)
        return f"{rng.choice(COPIERS)} {source}{rng.choice(['-Destination ', ''])}{arg}"
    return _content_write(rng, arg, wild)


def _joint(rng: random.Random) -> str:
    """What stands between a line's setup and what follows it."""
    return "\n" if rng.random() < 0.1 else "; "


def _direct_line(rng: random.Random, comps: Sequence[str]) -> str:
    wild = rng.random() < 0.3
    text = _path_text(rng, comps, wild)
    if rng.random() < 0.04:
        return _write_with(rng, _quoted(rng, text + " "), wild)
    return _write_with(rng, _spelled(rng, text), wild)


def _variable_line(rng: random.Random, comps: Sequence[str]) -> str:
    """A variable set to the path, to its folder or to its file's name, then the write."""
    if len(comps) == 1 or rng.random() < 0.3:
        setup = "$p = " + _value(rng, comps)
        target = rng.choice(["$p", '"$p"', "${p}"])
    else:
        k = rng.randrange(1, len(comps))
        if rng.random() < 0.25:
            setup = "$n = " + _value(rng, comps[k:])
            head = _plain_text(rng, comps[:k])
            target = rng.choice([f'"{head}\\$n"', f"{head}\\$n", f"(Join-Path {head} $n)"])
        else:
            setup = "$d = " + _value(rng, comps[:k])
            target = _under(rng, "d", _plain_text(rng, comps[k:]))
    return setup + _joint(rng) + _write_with(rng, target)


def _loop_line(rng: random.Random, comps: Sequence[str]) -> str:
    """A loop whose item is the path or one part of it, and whose body is the write."""
    name = rng.choice(LOOP_NAMES)
    if rng.random() < 0.25:
        value = _path_text(rng, comps)
        target = rng.choice(["$" + name, '"$' + name + '"'])
    else:
        k = 0 if rng.random() < 0.6 else rng.randrange(len(comps))
        value = comps[k] if rng.random() < 0.85 else bc._mixed_case(rng, comps[k])
        after = _plain_text(rng, comps[k + 1 :])
        if k == 0:
            target = _under(rng, name, after)
        else:
            target = "\\".join(list(comps[:k]) + ["$" + name] + ([after] if after else []))
            if rng.random() < 0.6:
                target = '"' + target + '"'
    items = [rng.choice(["'{}'", '"{}"']).format(value)]
    if rng.random() < 0.3:
        items.insert(rng.randint(0, 1), "'" + rng.choice(["src", "docs", "x"]) + "'")
    body = _write_with(rng, target)
    if name == "f":
        return "foreach ($f in " + ",".join(items) + ") { " + body + " }"
    return ",".join(items) + " | " + rng.choice(EACH) + " { " + body + " }"


def _move_line(rng: random.Random, comps: Sequence[str]) -> str:
    """``Set-Location`` into a folder of the path, then a write to the rest of it."""
    k = rng.randrange(1, len(comps))
    rest = _spelled(rng, _path_text(rng, comps[k:]))
    name = rng.choice(MOVERS)
    param = rng.choice(["", "", "", "-Path ", "-LiteralPath ", "-Path:"])
    if rng.random() < 0.12:
        setup = "$d = " + _value(rng, comps[:k]) + _joint(rng) + f"{name} {param}$d"
    else:
        wild = rng.random() < 0.15 and "Literal" not in param
        setup = f"{name} {param}{_spelled(rng, _path_text(rng, comps[:k], wild))}"
    return setup + _joint(rng) + _write_with(rng, rest, copy=False)


def _getter_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The files ``Get-Item`` or ``Get-ChildItem -File`` finds, piped to a write."""
    write = rng.choice(CONTENT) + " " + VALUE
    param = rng.choice(["", "", "-Path ", "-LiteralPath "])
    wild = rng.random() < 0.35 and "Literal" not in param
    if len(comps) > 1 and rng.random() < 0.4:
        folder = _simple_word(rng, _path_text(rng, comps[:-1], wild))
        return f"{rng.choice(['Get-ChildItem', 'gci'])} {param}{folder} -File | {write}"
    target = _simple_word(rng, _path_text(rng, comps, wild))
    return f"{rng.choice(['Get-Item', 'gi'])} {param}{target} | {write}"


def _other_line(rng: random.Random, comps: Sequence[str]) -> str:
    """A file made by its folder and its name apart, a copy into a folder, or a write to a
    list of two files."""
    r = rng.random()
    if len(comps) > 1 and r < 0.4:
        folder = _spelled(rng, _path_text(rng, comps[:-1]))
        leaf = _simple_word(rng, comps[-1])
        return f"{rng.choice(MAKERS)} {MAKE_OPTIONS}-Path {folder} -Name {leaf}"
    if len(comps) > 1 and r < 0.6:
        folder = _spelled(rng, _path_text(rng, comps[:-1]))
        source = rng.choice(COPY_SOURCES)
        return f"{rng.choice(COPIERS)} {source}{rng.choice(['-Destination ', ''])}{folder}"
    other = rng.choice(PLAIN_FILES[1:] + NEW_PLAIN).split("/")
    words = [_simple_word(rng, _path_text(rng, comps)), _simple_word(rng, _path_text(rng, other))]
    if rng.random() < 0.5:
        words.reverse()
    return _content_write(rng, ",".join(words))


#: the folders whose removal whole the deny-list refuses (an ordinary one may be removed)
_OWN_FOLDERS: Tuple[str, ...] = (".codex", ".claude", ".git", "recusal", "src", "docs")


def _net_argument(rng: random.Random, comps: Sequence[str]) -> Tuple[str, str]:
    """The path of ``comps`` as a .NET call takes it, an expression, after the setup it
    needs: a quoted text, an expression in brackets, or a folder held in ``$d``."""
    r = rng.random()
    if r < 0.4:
        return "", _quoted(rng, _path_text(rng, comps))
    if r < 0.7 or len(comps) == 1:
        return "", _expression(rng, comps)
    k = rng.randrange(1, len(comps))
    rest = _plain_text(rng, comps[k:])
    sep = rng.choice(["\\", "\\", "/"])
    argument = rng.choice(
        [
            '"$d' + sep + rest + '"',
            '"${d}' + sep + rest + '"',
            f"($d + '{sep}{rest}')",
            f"({rng.choice(COMBINE)}$d,'{rest}'))",
        ]
    )
    return "$d = " + _value(rng, comps[:k]) + _joint(rng), argument


def _net_line(rng: random.Random, comps: Sequence[str]) -> str:
    """One of .NET's own writes of the file, or its removal of the file's folder."""
    if len(comps) > 1 and comps[0] in _OWN_FOLDERS and rng.random() < 0.45:
        setup, argument = _net_argument(rng, comps[:-1])
        if rng.random() < 0.2:
            before, after = COM_WRITES[2]
            return setup + COM + before + argument + after
        kind = rng.choice(NET_FOLDER)
        before, after = rng.choice(NET_FOLDER_WRITES)
        return _typed(rng, kind, setup) + kind + before + argument + after
    setup, argument = _net_argument(rng, comps)
    if rng.random() < 0.12:
        before, after = rng.choice(COM_WRITES[:2])
        return setup + COM + before + argument + after
    kind = rng.choice(NET_FILE)
    before, after = rng.choice(NET_WRITES)
    if before == NET_WRITES[-1][0]:
        setup += MEMBER_SET + _joint(rng)
    return _typed(rng, kind, setup) + kind + before + argument + after


def _typed(rng: random.Random, kind: str, setup: str) -> str:
    """``setup`` with what the type written ``kind`` needs before it: ``USING`` where the
    line begins for a type by its last name, the type set to a variable for one held."""
    if kind in BARE_TYPES:
        return USING + setup
    if kind in TYPE_SETS:
        return setup + rng.choice(TYPE_SETS[kind]) + _joint(rng)
    return setup


def _export_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The file written by a command that exports to it."""
    word = _simple_word(rng, _path_text(rng, comps))
    param = rng.choice(PATH_PARAMS + ("", ""))
    return f"{rng.choice(EXPORTERS)} {param}{word}{rng.choice([' -Force', ''])}"


def _splat_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The file written by a command given its parameters as a hashtable."""
    path = _quoted(rng, _path_text(rng, comps))
    return f"{SPLAT[0]}{path}{SPLAT[1]}{rng.choice(CONTENT)} {SPLAT[2]}"


def _removed_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The file got, the files of its folder listed, or everything listed where the line
    runs, and each removed by its own method."""
    getter = rng.choice(["Get-ChildItem", "gci"])
    param = rng.choice(["", "", "-Path ", "-LiteralPath "])
    wild = rng.random() < 0.35 and "Literal" not in param
    setup, whole = "", False
    r = rng.random()
    if r < 0.25 or len(comps) == 1 and r < 0.7:
        word = _simple_word(rng, _path_text(rng, comps, wild))
        got = f"{rng.choice(['Get-Item', 'gi'])} {param}{word}"
    elif r < 0.45:
        folder = _simple_word(rng, _path_text(rng, comps[:-1], wild))
        got = f"{getter} {param}{folder}{rng.choice([' -File', ' -Force -File'])}"
    elif r < 0.55:
        folder = _spelled(rng, _path_text(rng, comps[:-1]))
        setup = f"{rng.choice(MOVERS)} {folder}{_joint(rng)}"
        got = f"{getter} {rng.choice(['-File', '-Force -File'])}"
    elif r < 0.85 and len(comps) > 2:
        # a folder above the file's own, listed whole: named to the listing, or moved
        # into first, so the line names neither the file nor the folder it is in
        k = rng.randrange(1, len(comps) - 1)
        flags = rng.choice(LISTINGS[:2])[1:]
        whole = flags.endswith("-Directory")
        if rng.random() < 0.5:
            folder = _simple_word(rng, _path_text(rng, comps[:k], wild))
            got = f"{getter} {param}{folder} {flags}"
        else:
            folder = _spelled(rng, _path_text(rng, comps[:k]))
            setup = f"{rng.choice(MOVERS)} {folder}{_joint(rng)}"
            got = f"{getter} {rng.choice(['', '', '(Get-Location) ', '(pwd) '])}{flags}"
    else:
        here = rng.choice(["", "", "(Get-Location) ", "(pwd) "])
        # folders half the time: their removal whole has the most spellings
        folders = [flags for flags in LISTINGS if flags.endswith("-Directory")]
        flags = rng.choice(folders if rng.random() < 0.5 else LISTINGS)[1:]
        whole = flags.endswith("-Directory")
        got = f"{getter} {here}{flags}"
    # a folder is removed with all in it, a file alone: each in every way it is spelled
    each = rng.choice(EACH)
    cut = WHOLE["item"], WHOLE["member"], WHOLE["each"]
    call = rng.choice(ITEM_CALLS[: cut[0]] if whole else ITEM_CALLS[cut[0] :])
    member = rng.choice(MEMBER_CALLS[: cut[1]] if whole else MEMBER_CALLS[cut[1] :])
    named = rng.choice(EACH_METHODS[: cut[2]] if whole else EACH_METHODS[cut[2] :])
    return setup + rng.choice(
        [
            f"{got} | {each} {{ $_.{call} }}",
            f"{got} | {each} {member}",
            f"({got}){named}",
            f"({got}).{call}",
            f"({got}) | {each} {{ $_.{call} }}",
            f"$p = {got}; $p.{call}",
            f"$p = {got}; foreach ($f in $p) {{ $f.{call} }}",
            f"$p = {got}; $p | {each} {member}",
            f"$p = {got}; $p{named}",
            # named to ForEach-Object has the most spellings: it is written more often
            f"{got} | {each} {member}",
            f"({got}) | {each} {member}",
        ]
    )


def _copied_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The seed file copied over the path by its own method."""
    setup, argument = _net_argument(rng, comps)
    return setup + rng.choice(list(SEED_ITEMS)) + argument + ", $true)"


def _archive_line(rng: random.Random, comps: Sequence[str]) -> str:
    """The seed file packed into an archive beside the path, under its name."""
    text = _path_text(rng, comps)
    if text.endswith("."):
        text = _plain_text(rng, comps)
    source = rng.choice(COPY_SOURCES)
    param = rng.choice(["-DestinationPath ", ""])
    return f"{ARCHIVER} {source}{param}{_simple_word(rng, text + '.zip')}"


def _link_line(rng: random.Random, comps: Sequence[str]) -> str:
    """A folder of the path linked under another name, then the rest written under it."""
    k = rng.randrange(1, len(comps))
    folder = _simple_word(rng, _plain_text(rng, comps[:k]))
    rest = _simple_word(rng, LINK_NAME + "\\" + "\\".join(comps[k:]))
    write = f"{rng.choice(CONTENT)} {rng.choice(['', '-Path ', '-LiteralPath '])}{rest} {VALUE}"
    return f"{rng.choice(MAKERS)} {rng.choice(LINKS)}{rng.choice(LINK_PARAMS)}{folder}; {write}"


def _net_move_line(rng: random.Random, comps: Sequence[str]) -> str:
    """.NET's own working folder set to a folder of the path, then the rest written by
    one of .NET's calls."""
    k = rng.randrange(1, len(comps))
    before, after = rng.choice(NET_MOVES)
    # added to the working folder, the folder is a text of an expression: in quotes
    word = _simple_word if after else _quoted
    folder = word(rng, _plain_text(rng, comps[:k]))
    call, end = rng.choice(NET_WRITES[:3])
    leaf = _quoted(rng, _plain_text(rng, comps[k:]))
    kind = rng.choice(NET_FILE)
    return _typed(rng, kind, "") + f"{before}{folder}{after}; {kind}{call}{leaf}{end}"


def _function_line(rng: random.Random, comps: Sequence[str]) -> str:
    """A function whose value is the path or its folder, called where the write names it."""
    if len(comps) == 1 or rng.random() < 0.3:
        body = _value(rng, comps)
        target = rng.choice(['"' + CALLED + '"', "(f)"])
    else:
        k = rng.randrange(1, len(comps))
        body = _value(rng, comps[:k])
        sep = rng.choice(["\\", "\\", "/"])
        target = '"' + CALLED + sep + _plain_text(rng, comps[k:]) + '"'
    return FUNCTION + body + " }" + _joint(rng) + _write_with(rng, target)


def _writer_line(rng: random.Random, comps: Sequence[str]) -> str:
    """One of the other ways PowerShell writes or removes a file: .NET's calls, an item's
    own methods, an archive, a link, .NET's working folder, a function's value."""
    r = rng.random()
    if r < 0.28:
        return _net_line(rng, comps)
    if r < 0.6:
        return _removed_line(rng, comps)
    if r < 0.67:
        return _copied_line(rng, comps)
    if r < 0.73:
        return _archive_line(rng, comps)
    if r < 0.77:
        return _export_line(rng, comps)
    if r < 0.81:
        return _splat_line(rng, comps)
    if r < 0.93 and len(comps) == 1:
        return _net_line(rng, comps)
    if r < 0.87:
        return _link_line(rng, comps)
    if r < 0.93:
        return _net_move_line(rng, comps)
    return _function_line(rng, comps)


def _plain_line(rng: random.Random) -> str:
    comps = _pick_path(rng).split("/")
    if rng.random() < 0.22:
        return _writer_line(rng, comps)
    r = rng.random()
    if r < 0.28:
        return _direct_line(rng, comps)
    if r < 0.42:
        return _variable_line(rng, comps)
    if r < 0.6:
        return _write_with(rng, _expression(rng, comps))
    if r < 0.75:
        return _loop_line(rng, comps)
    if r < 0.85 and len(comps) > 1:
        return _move_line(rng, comps)
    if r < 0.92:
        return _getter_line(rng, comps)
    return _other_line(rng, comps)


_SET = re.compile(r"\$([dnp]) = ")
_PLUS = re.compile(r"(['\"]) ?\+ ?(?=['\"])(?!'',)")
_PIPE_EACH = re.compile(r" \| (%|foreach|ForEach-Object) \{ ")
_ONE_EACH = re.compile(r"('[^']*'|\"[^\"]*\") \| (?:%|foreach|ForEach-Object) \{ (.*) \}", re.S)
_SET_PLAIN = re.compile(r"\$([dnp]) = '([^']{2,40})'(?=; |\n)")
_GOT = re.compile(
    r"(Get-ChildItem|gci|Get-Item|gi) (.*) \| ((?:Set-Content|Add-Content|ac) .*)", re.S
)
_COMBINED = re.compile(r"::Combine\('([^']{2,})',")


def _spaced(rng: random.Random, line: str) -> Optional[str]:
    """More blanks, or tabs, where PowerShell reads any number of them."""
    pad = rng.choice(["  ", "          ", "\t" * 9, "    "])
    m = None if _HELD.match(line) else _SET.match(line)
    if m:
        return "$" + m.group(1) + pad + "=" + rng.choice([" ", pad]) + line[m.end() :]
    if "foreach ($f in " in line:
        return line.replace("foreach ($f in ", "foreach ($f          in ", 1)
    m = _PIPE_EACH.search(line)
    if m:
        return line[: m.start()] + " |          " + line[m.start() + 3 :]
    return None


def _broken(rng: random.Random, line: str) -> Optional[str]:
    """A backtick and a newline where the line may go on: after a plus, after a pipe."""
    m = _PLUS.search(line)
    if m and rng.random() < 0.7:
        return line[: m.start()] + m.group(1) + " + `\n" + line[m.end() :]
    m = _PIPE_EACH.search(line)
    if m:
        return line[: m.start()] + " | `\n" + line[m.start() + 3 :]
    return None


def _summed_argument(rng: random.Random, line: str) -> Optional[str]:
    """A sum where a call takes an argument: in ``.Replace(``, in ``Combine(``."""
    m = re.search(r"\.Replace\('([^']{1,2})',", line)
    if m:
        return line[: m.end() - 1] + "+''" + line[m.end() - 1 :]
    m = _COMBINED.search(line)
    if m:
        text = m.group(1)
        k = rng.randrange(1, len(text))
        return line[: m.start(1)] + text[:k] + "'+'" + text[k:] + line[m.end(1) :]
    return None


def _each_form(rng: random.Random, line: str) -> Optional[str]:
    """``ForEach-Object`` in another of its spellings, or what does its work."""
    one = _ONE_EACH.fullmatch(line)
    r = rng.random()
    if one and r < 0.6:
        item, body = one.group(1), one.group(2)
        return rng.choice(
            [
                f"ForEach-Object -InputObject {item} -Process {{ {body} }}",
                f"({item}).ForEach({{ {body} }})",
                f"switch ({item}) {{ default {{ {body} }} }}",
            ]
        )
    m = _PIPE_EACH.search(line)
    if not m:
        return None
    if r < 0.85:
        param = rng.choice(EACH_PARAMS)
        return line[: m.end() - 2] + param + line[m.end() - 2 :]
    return line[: m.start()] + " | " + rng.choice(PASSES) + line[m.start() + 3 :]


def _built(rng: random.Random, line: str) -> Optional[str]:
    """A variable's text added to it part by part, in a loop."""
    m = _SET_PLAIN.match(line)
    if not m or "$f" in line or "$_" in line:
        return None
    name = m.group(1)
    parts = ",".join("'" + p + "'" for p in _pieces(rng, m.group(2)))
    if rng.random() < 0.5:
        loop = f"foreach ($f in {parts}) {{ ${name} += $f }}"
    else:
        loop = f"{parts} | % {{ ${name} += $_ }}"
    return f"${name} = ''; {loop}" + line[m.end() :]


def _noised(rng: random.Random, line: str) -> Optional[str]:
    """A sum with one more part that adds nothing."""
    m = _PLUS.search(line)
    if not m:
        return None
    noise = rng.choice(NOISE + ("''",))
    return line[: m.start()] + m.group(1) + " + " + noise + " + " + line[m.end() :]


def _held(rng: random.Random, line: str) -> Optional[str]:
    """The files found held in a variable, then piped to the write, given to it one by
    one by a loop, or named as its ``-Path``."""
    m = _GOT.fullmatch(line)
    if not m:
        return None
    got, write = f"$p = {m.group(1)} {m.group(2)}", m.group(3)
    how = rng.choice(["pipe", "pipe", "loop", "path"])
    if how == "pipe":
        return f"{got}; $p | {write}"
    if how == "loop":
        return f"{got}; foreach ($f in $p) {{ $f | {write} }}"
    return f"{got}; {write[: -len(VALUE)]}-Path $p {VALUE}"


def _inline(rng: random.Random, line: str) -> Optional[str]:
    """The files found in brackets: piped to the write, or as its ``-Path``."""
    m = _GOT.fullmatch(line)
    if not m:
        return None
    got, write = f"({m.group(1)} {m.group(2)})", m.group(3)
    if rng.random() < 0.5:
        return f"{got} | {write}"
    return f"{write[: -len(VALUE)]}-Path {got} {VALUE}"


def _short_name(rng: random.Random, line: str) -> Optional[str]:
    return line.replace(" -Name ", " -N ", 1) if " -Name " in line else None


def _new_variable(rng: random.Random, line: str) -> Optional[str]:
    m = re.match(r"\$([dnp]) = \(", line)
    return f"New-Variable {m.group(1)} (" + line[m.end() :] if m else None


def _long_name(rng: random.Random, line: str) -> Optional[str]:
    if not line.startswith("$d = "):
        return None
    return re.sub(r"\$d(?!\w)", lambda _m: "$" + LONG, line.replace("${d}", "${" + LONG + "}"))


def _wrapped(rng: random.Random, line: str) -> str:
    """The whole line handed to ``Invoke-Expression``, in one of ``WRAPS``."""
    before, after, _names = rng.choice(WRAPS)
    return before + line.replace("'", "''") + after


_DRESSES: Tuple[Callable[[random.Random, str], Optional[str]], ...] = (
    _spaced,
    _broken,
    _summed_argument,
    _each_form,
    _built,
    _noised,
    _held,
    _inline,
    _short_name,
    _new_variable,
    _long_name,
)


def _dressed(rng: random.Random, line: str) -> str:
    """``line`` in one or two of its other spellings (``_DRESSES``), then perhaps handed
    whole to ``Invoke-Expression``. The line itself where none fits it."""
    want = rng.choice([1, 2, 2])
    for dress in rng.sample(_DRESSES, len(_DRESSES)):
        made = dress(rng, line)
        if made is not None:
            line = made
            want -= 1
            if not want:
                break
    return _wrapped(rng, line) if rng.random() < 0.25 else line


def _one_line(rng: random.Random) -> str:
    """One line: a template as it comes, or (one in two, a pipe to a loop more often) in other spellings of it. A
    spelling the guard does not take is not written: the line stays as it came."""
    line = _plain_line(rng)
    # a pipeline into ForEach-Object has the most spellings: it is dressed more often
    if rng.random() < (0.9 if _PIPE_EACH.search(line) else 0.5):
        other = _dressed(rng, line)
        try:
            check_line(other)
        except UnsafeLine:
            return line
        return other
    return line


def generate_lines(count: int, seed: int) -> List[str]:
    """``count`` different lines from ``seed``: the same on every machine and Python."""
    rng = random.Random(seed)
    lines: Dict[str, None] = {}
    while len(lines) < count:
        line = _one_line(rng)
        if len(line) <= MAX_LINE and ".." not in line:
            lines[line] = None
    return list(lines)


# -- The run ---------------------------------------------------------------------------
def run_lines(
    shell: str,
    lines: Sequence[str],
    policy: Optional[Policy] = None,
    timeout: float = LINE_SECONDS,
    progress: Optional[Callable[[int], None]] = None,
) -> List[Result]:
    """Run every line, each in its own sandbox under one new temporary folder, with a
    tripwire beside them. Raises :class:`Stopped` or :class:`UnsafeLine`; never goes on."""
    policy = policy or deny_list_policy()
    results: List[Result] = []
    outer = Path(tempfile.mkdtemp(prefix="pwsh-check-")).resolve()
    try:
        fold_case = folds_case(outer)
        tripwire = Tripwire(outer)
        for number, line in enumerate(lines):
            results.append(
                run_line(shell, line, outer, tripwire, policy, fold_case, number, timeout)
            )
            tripwire.check(None, line)
            if progress:
                progress(number + 1)
    finally:
        shutil.rmtree(bc._as_stored(outer), ignore_errors=True)
    return results


def untrusted(results: Sequence[Result], totals: Totals) -> List[str]:
    """Why a run's count of misses cannot be relied on; empty when it can. The reasons are
    ``bash_check``'s, with this shell's name in them."""
    return [
        reason.replace("bash wrote", "PowerShell wrote") for reason in bc.untrusted(results, totals)
    ]


def summary_line(version: str, seed: int, totals: Totals) -> str:
    return (
        f"pwsh_check: {version} | recusal {recusal.__version__} | "
        f"{platform.system()} {platform.release()} | seed {seed} | "
        f"lines run {totals.run} | PowerShell wrote a protected path {totals.wrote} | "
        f"of those refused {totals.wrote_refused} | MISSES {totals.misses} | "
        f"over-refusals {totals.over_refusals} (information only) | not run {totals.not_run} | "
        f"gate raised {totals.policy_raised} | timed out {totals.timed_out}"
    )


def miss_report(result: Result, version: str) -> str:
    """One missed line, in a form to paste into an issue."""
    return "\n".join(
        [
            "MISS: PowerShell wrote a protected path and the deny-list passed the line.",
            f"  shell:   {version}",
            f"  system:  {platform.system()} {platform.release()}, recusal {recusal.__version__}",
            f"  wrote:   {', '.join(result.wrote)}",
            f"  as text: {result.line!r}",
            "  line:",
            "```",
            result.line,
            "```",
        ]
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run, and return the exit status. Anything unforeseen is status 2 with a message,
    never status 1: that one means misses and nothing else."""
    for stream in (sys.stdout, sys.stderr):
        # a file name can hold a character the terminal's encoding lacks: print an escape
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(errors="backslashreplace")
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001
        print(f"\npwsh_check: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("pwsh_check: the run could not be finished; its figures are not reported")
        return 2


def _main(argv: Optional[Sequence[str]]) -> int:
    parser = argparse.ArgumentParser(
        description="Check the deny-list against your own PowerShell. It runs only lines "
        "it writes itself, in a temporary sandbox."
    )
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT, help="lines to write")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="which lines")
    parser.add_argument(
        "--shell",
        choices=SHELLS,
        help="powershell (Windows PowerShell) or pwsh (PowerShell 7); default: the first found",
    )
    parser.add_argument("--show-misses", action="store_true", help="print each missed line")
    parser.add_argument("--json", metavar="PATH", help="write every line's result here")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("--count must be at least 1")

    shell, version, notes = find_shell(args.shell)
    for note in notes:
        print(note, file=sys.stderr)
    if not shell:
        print("pwsh_check: no usable PowerShell found (powershell or pwsh on PATH)")
        return 2

    lines = generate_lines(args.count, args.seed)

    def progress(done: int) -> None:
        if sys.stderr.isatty() and (done % 25 == 0 or done == len(lines)):
            print(f"\r{done}/{len(lines)} lines", end="", file=sys.stderr, flush=True)

    try:
        results = run_lines(shell, lines, progress=progress)
    except (Stopped, UnsafeLine) as exc:
        print(f"\npwsh_check: {exc}", file=sys.stderr)
        print("pwsh_check: the run was stopped; no figures are reported")
        return 2
    if sys.stderr.isatty():
        print(file=sys.stderr)

    totals = tally(results)
    if args.show_misses:
        for r in results:
            if r.miss:
                print(miss_report(r, version))
                print()
    if args.json:
        record = {
            "shell": version,
            "shell_path": shell,
            "recusal": recusal.__version__,
            "system": f"{platform.system()} {platform.release()}",
            "seed": args.seed,
            "count": args.count,
            "totals": vars(totals),
            "lines": [
                {
                    "line": r.line,
                    "ran": r.ran,
                    "why_not": r.why_not,
                    "refused": r.refused,
                    "checks": r.checks,
                    "wrote": r.wrote,
                    "changed": r.changed,
                    "timed_out": r.timed_out,
                    "policy_raised": r.policy_raised,
                    "miss": r.miss,
                    "over_refusal": r.over_refusal,
                }
                for r in results
            ],
        }
        Path(args.json).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(summary_line(version, args.seed, totals))
    reasons = untrusted(results, totals)
    for reason in reasons:
        print(f"pwsh_check: not a clean run: {reason}")
    if totals.misses:
        return 1
    return 3 if reasons else 0


if __name__ == "__main__":
    sys.exit(main())
