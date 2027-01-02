"""
Reference deny-list policy: refuse known-bad tool calls, defer the rest.

This is the battle-tested command/path guard that governs Recusal's own repository
(the ``.claude/hooks/recusal_gate.py`` dogfood hook is now a thin shim over this
module). It is importable, versioned, and unit-tested here so a fix ships through
``pip install -U`` instead of a copy-paste, and so the security logic is covered as
a package unit rather than only end-to-end.

It is a **deny-list**: a *baseline* that refuses destructive shell, writes to secret
files, and edits/deletions of a gate's own control paths, then defers everything else.
A deny-list is not a guarantee, a determined command can be obfuscated past any literal
matcher, and code inside a bare interpreter (``python script.py``) is unreadable to it.
For a narrow, high-stakes channel, prefer :func:`recusal.claude_code.allowlist_policy`
(default-deny), which refuses both. The channel decides; this module owns the deny-list
side of that choice.

Usage (matches the dogfood hook)::

    from recusal.claude_code import run_pretooluse_hook
    from recusal.deny_list import deny_list_policy

    run_pretooluse_hook(deny_list_policy())

Point it at *your* gate's control paths::

    run_pretooluse_hook(deny_list_policy(protected_paths=(".mygate/", ".git/hooks")))

Guard the off switch of another control that runs beside this gate (:class:`ProtectedTool`:
its package's removal, its plugin's, its own uninstall command, its variables)::

    other = ProtectedTool(name="acme-guard", packages=("acme-guard",), commands=("acme-guard",))
    run_pretooluse_hook(deny_list_policy(protected_tools=(other,)))

Hardening this does that a naive deny-list does not: uniform de-obfuscation (quotes,
backticks, backslashes, ``$IFS`` stripped) across destructive/secret/self-protect
checks; delete-not-just-edit protection of the kill-switch; pipe-into-*any*-interpreter;
reverse/bind shells; ``cd``/variable indirection onto a control dir; package-manager
mutation of the enforcement package itself (``pip uninstall recusal``, install-time
shadowing, across the ``pip`` / ``python -m pip`` / ``uv`` spellings); and best-effort
symlink resolution for the innocent-name -> protected-target TOCTOU. The honest limit is
unchanged: a runtime-constructed command name or code inside a bare interpreter is a
deny-list ceiling, use allowlist mode for those.

Pure logic, standard library only.
"""

import bisect
import contextvars
import fnmatch
import itertools
import os
import posixpath
import re
import shlex
import time
from dataclasses import dataclass
from functools import lru_cache, partial
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from . import _credentials, _credentials_0230, _environment, _powershell, _sessions
from ._sessions import ANSI_C_WORD, ansi_c
from .codex import patch_files
from .evidence import Finding, compute_verdict

# A policy maps a proposed tool call to evidence findings (matches recusal.claude_code.Policy).
Policy = Callable[[str, dict], List[Any]]

# Interpreters that execute piped stdin (or a process-substituted download) as code.
_INTERP = r"(?:sh|bash|zsh|dash|ksh|fish|python\d*|perl|ruby|node|php|pwsh|powershell)"

# Markers matched on a whitespace-normalized, lowercased command, so "rm   -rf" == "rm -rf".
_DESTRUCTIVE = (
    "git push --force",
    "git push -f",
    "reset --hard",
    ":(){",  # fork bomb
    "mkfs",
    "dd if=",
    "dd of=",
    "> /dev/sd",
)
# Fork bomb, tolerant of the spacing the literal ":(){" marker misses: a function
# whose body pipes itself into a backgrounded copy (":(){ :|:& };:" and its spaced
# "\: () { : | : & } ; :" form). A *renamed* bomb is a runtime-name deny-list ceiling.
_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&")
# Recursive chmod to a world-writable mode, flags and mode in either order: `-R 777`,
# `777 -R`, `--recursive`, and the symbolic forms (`a+rwx`, `o+w`, `u+x,o+w`).
_CHMOD_MODE_CLAUSE = r"[ugoa]*[+=-][rwxst]*"
_CHMOD_WORLD = re.compile(
    r"\bchmod\b"
    r"(?=[^|&;\n]{0,256}\s(?:-[a-z]*r[a-z]*|--recursive)(?=[\s;&|)]|$))"
    r"(?=[^|&;\n]{0,256}\s(?:[0-7]?777|(?:" + _CHMOD_MODE_CLAUSE + r",)*"
    r"[ugoa]*[ao][ugoa]*[+=][rwxst]*w[rwxst]*(?:," + _CHMOD_MODE_CLAUSE + r")*)(?=[\s;&|)]|$))"
)
_GIT_FORCE_REFSPEC = re.compile(r"\bgit\s+push\b.*\s\+\S")  # force-push via +refspec
# A force flag ANYWHERE in a git push (the literal markers above only see it right after
# `push`): after the remote (`git push origin main --force`), combined short flags
# (`-uf`), and git global options before the verb (`git -C . push -f`). Scoped to one
# command segment, so a later `| grep -f` or `; rm -f` is not read as a push flag. The
# first `push` after a `git` is the one read: a flag after any later `push` is after it
# too, so it matches the same lines, without the cubic backtracking of a lazy gap before
# `push` (a 4,000-character run of `git push ` took seconds)
_GIT_FORCE_FLAG = re.compile(
    r"\bgit\b(?:(?!\bpush\b)[^|&;\n])*\bpush\b[^|&;\n]*\s(?:--force\S*|-[a-z]*f[a-z]*)"
    r"(?=[\s;&|)]|$)"
)
# curl/wget piped or process-substituted into ANY interpreter (not just sh/bash).
_PIPE_TO_SHELL = re.compile(r"(curl|wget)\b.*(\|\s*" + _INTERP + r"\b|<\(\s*(curl|wget))")
_PROCESS_SUB_TO_SHELL = re.compile(r"\b" + _INTERP + r"\b\s*<\(\s*(curl|wget)\b")
# Piping ANY output into a bare interpreter (defeats `... | base64 -d | sh|python|...`).
_PIPE_INTO_SHELL = re.compile(r"\|\s*" + _INTERP + r"\b")
# ...and into one behind a wrapper or a path, which the bare form above does not see:
# `| sudo bash`, `| sudo -E sh`, `| env bash`, `| /usr/bin/env bash`, `| doas sh`,
# `| /bin/bash`, `| nohup sh`.
# The interpreter must be a whole word, so `| sudo tee /etc/bash.bashrc` or
# `| grep bash` is not read as one.
_WRAPPERS = r"(?:sudo|doas|env|command|exec|nohup|nice|time|stdbuf|timeout|xargs|busybox)"
_PIPE_INTO_WRAPPED_SHELL = re.compile(
    r"\|\s*(?:(?:[^\s|&;]*[/\\])?"
    + _WRAPPERS
    + r"\b[^|&;\n]{0,256}?\s)?(?:[^\s|&;]*[/\\])?"
    + _INTERP
    + r"(?:\.exe)?(?=\s|$|[|&;)])"
)
# Reverse / bind shells: /dev/tcp back-connect, nc/ncat -e, interactive bash back-connect,
# and socat with an EXEC:/SYSTEM: payload (its shell-spawning form).
_REVERSE_SHELL = re.compile(
    r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b[^|&;]{0,256}-\w*e|\b(bash|sh)\b\s+-\w*i\b"
    r"|\bsocat\b[^|&;]{0,256}(exec|system):"
)
# `git` and any global options before the subcommand (`git -C repo`, `git -c k=v`,
# `git --work-tree=. `, `git --no-pager`), so an option in front of the verb can't hide
# it. With no options it is exactly `git ` as before. A separate option argument may be
# quoted (`git -C "my repo"`). Bounded repetition and token lengths (ReDoS guard).
_GIT_ARG = r"(?:\"[^\"]{0,256}\"|'[^']{0,256}'|\S{1,256})"
_GIT = (
    r"\bgit(?:\.exe)?(?:\s+(?:-c\s+" + _GIT_ARG + r"|--(?:git-dir|work-tree|namespace|config-env"
    r"|attr-source|super-prefix|exec-path)(?:=\S{0,256}|\s+" + _GIT_ARG + r")"
    r"|--?[a-z][\w-]{0,64}(?:=\S{0,256})?)){0,16}\s+"
)
# The git subcommands that throw away working-tree changes, each matched after _GIT.
_GIT_WORKTREE_LOSS = (
    r"clean\b[^|&;]{0,256}-[a-z]{0,8}f",  # clean -f / -fd / -fdx (untracked loss)
    r"checkout\b[^|&;]{0,256}\s--(?=[\s;&|)]|$)",  # checkout -- (discard working tree)
    # checkout -f / --force (discard local changes on the way to a branch), and checkout of
    # the `.` / `./path` pathspec, which overwrites those files without a `--`
    r"checkout\b[^|&;]{0,256}?\s(?:--force|-[a-z]*f[a-z]*)(?=[\s;&|)]|$)",
    r"checkout\b[^|&;]{0,256}?\s\.(?:/\S{0,256})?(?=[\s;&|)]|$)",
    r"switch\b[^|&;]{0,256}?\s(?:--force|--discard-changes|-[a-z]*f[a-z]*)(?=[\s;&|)]|$)",
    r"restore(?![\w-])",  # restore (discard/overwrite tree); not git-restore-mtime
    # worktree remove --force deletes a worktree WITH its uncommitted changes (without
    # --force git refuses a dirty worktree, so the plain form is not refused)
    r"worktree\s+remove\b[^|&;]{0,256}?\s(?:--force|-[a-z]*f[a-z]*)(?=[\s;&|)]|$)",
    r"stash\s+(?:drop|clear)(?![\w-])",  # discards saved working-tree changes
)
# The git subcommands that delete branches, tags, remote refs or the history that recovers
# them, each matched after _GIT. Deleting a branch deletes its reflog too, so only the
# unreferenced objects remain until git prunes them.
_GIT_REF_LOSS = (
    # branch delete WITH force (-d -f, -df, --delete --force); the plain `branch -d` defers,
    # since git itself refuses to delete an unmerged branch. -D / -M / -C are case-sensitive
    # and are matched on the original case by _GIT_BRANCH_FORCE below.
    r"branch\b(?=[^|&;\n]{0,256}?\s(?:--delete|-[a-z]*d[a-z]*)(?=[\s;&|)]|$))"
    r"(?=[^|&;\n]{0,256}?\s(?:--force|-[a-z]*f[a-z]*)(?=[\s;&|)]|$))",
    r"tag\b[^|&;\n]{0,256}?\s(?:-d|--delete)(?=[\s;&|)]|$)",  # tag delete (no unmerged check)
    # remote ref deletion: push --delete / -d, a `:ref` refspec, --mirror and --prune (both
    # delete remote refs that are not local); a bare `:` (push matching refs) defers
    r"push\b[^|&;\n]{0,256}?\s(?:--delete|-d|--mirror|--prune|:[^\s:]\S{0,256})(?=[\s;&|)]|$)",
    r"reflog\s+(?:expire|delete)(?![\w-])",  # the history that recovers a lost commit
    r"gc\b[^|&;\n]{0,256}?\s--prune=(?:now|all)(?=[\s;&|)]|$)",  # prune unreachable objects now
    r"prune(?![\w-])",  # git prune (not prune-packed); `remote prune` / `fetch --prune` defer
    r"update-ref\b[^|&;\n]{0,256}?\s-d(?=[\s;&|)]|$)",  # delete any ref by name
)
_GIT_HISTORY_LOSS = re.compile("|".join(_GIT + verb for verb in _GIT_REF_LOSS))
# branch -D (delete), -M (rename over an existing branch) and -C (copy over one) force what
# -d / -m / -c refuse. Git options are case-sensitive and the other checks read a lowercased
# command, so this one reads the original case: `git` and `branch` in any case, the flag
# exactly, alone or combined with branch's other short flags (-rD, -Df), so a word such as
# `-Date` in a --format string is not read as one.
_GIT_BRANCH_SHORT = "acdfilmqrtuvCDM"
_GIT_BRANCH_FORCE = re.compile(
    r"(?i:" + _GIT + r"branch\b)[^|&;\n]{0,256}?\s"
    r"-[" + _GIT_BRANCH_SHORT + r"]{0,8}[DMC][" + _GIT_BRANCH_SHORT + r"]{0,8}(?=[\s;&|)]|$)"
)
# A folder removed with everything under it, in each way PowerShell spells it beside
# `Remove-Item -Recurse`: the command's aliases and a shortened `-Recurse` (`ri -r`,
# `del -Rec`), and the method that takes the same switch as its argument, called on an
# item (`$_.Delete($true)`), named for each item (`% Delete $true`, `.ForEach('Delete',
# $true)`) or on the folder type (`[IO.Directory]::Delete(x, $true)`). What is under the
# folder is not read, so the removal is refused as `Remove-Item -Recurse` is, whatever
# the folder. PowerShell makes the argument a yes or a no, and any text but an empty one
# is a yes (`'0'`, `"$false"`), as is anything worked out (`0+1`, `0 -eq 0`): so only an
# argument that is exactly `$false` or `0`, or none at all, is read as no recursion.
_NO_RECURSION = r"(?:\$false|0)"
_RECURSE_GIVEN = r"(?!\s*\)|\s*" + _NO_RECURSION + r"\s*\))"
#: `ForEach-Object` by any of its names, and one of its parameters with what it is given
_EACH = r"(?<![\w-])(?:%|foreach|foreach-object)"
_EACH_PARAMETER = r"(?:\s+-\w+(?:(?::\s*|\s+)(?![-{|;&])[^\s|;&{},]+(?:\s*,\s*[^\s|;&{},]+){0,8})?)"
_RECURSIVE_REMOVAL = (
    r"(?<![\w.\\/$-])(?:remove-item|ri|rd|rmdir|del|erase)\b[^|&;\n]{0,256}\s"
    r"-r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?(?![\w-])"
    r"|\.delete(?:\.invoke)?\s*\("
    + _RECURSE_GIVEN
    # the method held, to be called later with whatever it is then given
    # (`$m = (Get-Item build).Delete; $m.Invoke($true)`)
    + r"|(?:[)\]]|\$[\w:]+)\.delete(?![\w(.]|\s*[(.])"
    # COM's removal of a folder, which always takes all the folder holds
    r"|\.deletefolder\s*\("
    r"|\[?(?:system\.)?io\.directory\]?::delete\s*\([^;\n]{0,256}?,(?!\s*"
    + _NO_RECURSION
    + r"\s*\))"
    r"|\.foreach\(\s*[\"']?delete[\"']?\s*,(?!\s*"
    + _NO_RECURSION
    + r"\s*\))"
    # named for each item (`% Delete $true`, `% -ArgumentList $true -MemberName Delete`):
    # the argument is the word after the name, or what `-ArgumentList` is given wherever
    # it stands. A reading writes the items after `-InputObject`, which is no argument.
    + r"|"
    + _EACH
    + r"(?=[^|;&\n{}]{0,256}?[\s:][\"']?delete(?:\.invoke)?[\"']?(?=[\s)]|$))"
    r"(?:[^|;&\n{}]{0,256}?\s-a\w*(?::\s*|\s+)(?!-|" + _NO_RECURSION + r"(?=[\s)]|$))\S"
    r"|[^|;&\n{}]{0,256}?[\s:][\"']?delete(?:\.invoke)?[\"']?\s+(?!-|"
    + _NO_RECURSION
    + r"(?=[\s)|;&}]|$))[^\s|;&})])"
)
# `Scripting.FileSystemObject` asked to remove, move, copy or make what the line does not
# write out (`$fso.DeleteFolder($d)`): what it names is not read, so the call is refused.
_COM_UNREAD = (
    r"scripting\.filesystemobject[^\n]{0,1024}?\.(?:deletefolder|deletefile|movefolder|movefile"
    r"|copyfolder|copyfile|createtextfile|opentextfile|createfolder)\s*\([^)\n]{0,256}"
    r"(?:\$(?!(?:true|false|null)\b)|\()"
)
# Destructive commands beyond `rm`: POSIX (shred, find -delete / -exec rm, truncate -s 0,
# unlink), git working-tree loss (clean -f, checkout -- / -f / ., switch -f /
# --discard-changes, restore, worktree remove --force, stash drop / clear; reset --hard is
# in _DESTRUCTIVE), and Windows / PowerShell (rd/rmdir /s, del /s|/q, Remove-Item -Recurse).
_EXTRA_DESTRUCTIVE = re.compile(
    r"\bshred\b"
    r"|\bunlink\b"
    r"|\bfind\b[^|&;]{0,256}\s-delete\b"
    r"|\bfind\b[^|&;]{0,256}-exec[^|&;]{0,256}\b(rm|shred|unlink|truncate|dd|mv)\b"
    r"|\btruncate\b[^|&;]{0,256}-s\s*0\b"
    r"|\b(rd|rmdir)\b[^|&;]{0,256}\s/s\b"
    r"|\bdel\b[^|&;]{0,256}\s/[sq]\b"
    r"|\bremove-item\b[^|&;]{0,256}-recurse\b"
    r"|" + _RECURSIVE_REMOVAL + r"|" + _COM_UNREAD +
    # `-Recurse` made the default of a command that follows
    r"|\$psdefaultparametervalues\b[^;\n]{0,256}:r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?[\"'\]\s=]"
    r"|" + "|".join(_GIT + verb for verb in _GIT_WORKTREE_LOSS)
)
# The same, told apart for the operations a refusal names (``Finding.context["operations"]``):
# ``git clean -f`` alone, and everything else the pattern above matches. Together they match
# exactly what it matches.
_GIT_CLEAN_LOSS = re.compile(_GIT + _GIT_WORKTREE_LOSS[0])
_EXTRA_DESTRUCTIVE_NOT_CLEAN = re.compile(
    _EXTRA_DESTRUCTIVE.pattern.replace("|" + _GIT + _GIT_WORKTREE_LOSS[0], "", 1)
)
_MAX_CMD_LEN = 4096  # commands longer than this are refused, not adjudicated (DoS guard)
#: what PowerShell reads as a quote (four single, three double), a dash (three) and a blank, by
#: its own parser (5.1, asked of every character) and PowerShell 7's source: none ends a line
_POWERSHELL_LETTERS = str.maketrans(
    "\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u2013\u2014\u2015\x85\xa0\u1680\u2028\u2029"
    "\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B))),
    "''''\"\"\"---" + " " * 19,
)
#: a dash is turned only before a letter, `_` or `?` (5.1's parser, every character; 7's source)
_POWERSHELL_TURNED = re.compile(  # and a run there (`--force`), a stated cost; each run tried once
    "[^\x00-\x7f\u2013-\u2015]+|(?<![-\u2013-\u2015])[-\u2013-\u2015]+(?=[^\\W\\d]|\\?)"
)
# \S{0,256} (bounded), not \S*, so a long run of '>' can't make this O(n^2) (ReDoS guard).
_REDIRECT_TO_SECRET = re.compile(
    r">>?\s*\S{0,256}(\.env(?:\.[^\s'\"/\\]{1,64})?|\.pem|\.key|\.p12|id_rsa|id_ed25519)"
)
_WRITE_LIKE = re.compile(
    r"\b(tee|sed\s+-i|python\d*\s+-c|perl\s+-e|ruby\s+-e|node\s+-e|cp|mv|copy|xcopy|robocopy|install|rsync|truncate|set-content|add-content|clear-content|out-file|new-item)\b|\[?io\.file\]?::\w{0,64}(write|append)|>>?"
)
_SECRET_PATH_IN_CMD = re.compile(
    r"(\.env(?:\.[^\s'\"/\\]+)?|\.pem\b|\.key\b|\.p12\b|id_rsa\b|id_ed25519\b)"
)
# What .NET and PowerShell call a write or a removal: a closed set, each part of it
# named here. Nothing else a line calls on a type or an item is taken for a writer.
#
# A static call on a file or folder type (`[IO.File]::Delete(...)`,
# `[System.IO.Directory]::Move(...)`), by how the method's name begins: Delete, Copy, Move,
# Replace, Create (`CreateText`, `CreateDirectory`, `CreateSymbolicLink`), Write
# (`WriteAllText`, `WriteAllBytes`), Append (`AppendAllText`), Encrypt, Decrypt, Set
# (`SetAttributes`, `SetAccessControl`, `SetLastWriteTime`) and Open, but for `OpenRead`
# and `OpenText`. A read (`ReadAllText`, `Exists`, `GetFiles`, `EnumerateFiles`) is none.
_NET_METHODS = (
    r"(?:delete|copy|move|replace|create|write|append|encrypt|decrypt|set|open(?!read|text))"
)
# A method that is not named by a word of the line (`[IO.File]::$m(...)`, `$f.$m()`,
# `$f.('Del' + 'ete')()`) may be any of them, so it is taken for a writer.
_NOT_NAMED = r"[$(\"']"
_NET_WRITER = (
    r"\[?(?:system\.)?io\.(?:file|directory)\]?::(?:" + _NET_METHODS + r"|" + _NOT_NAMED + r")"
    # the same call on a type the line holds in a variable or gets from a call, where
    # that is not worked out (`$t::Delete(...)`, `(f)::Delete(...)`)
    r"|(?:\$[\w:]+|\))::(?:" + _NET_METHODS + r"|" + _NOT_NAMED + r")"
    # the types that are a writer when made (`[IO.StreamWriter]::new`, `New-Object
    # IO.FileStream`), the archive type, each of whose methods packs or unpacks files
    # (`[IO.Compression.ZipFile]::CreateFromDirectory`), and Visual Basic's two file
    # systems (`[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile`,
    # `[Microsoft.VisualBasic.FileSystem]::Kill`)
    r"|\b(?:system\.)?io\.(?:streamwriter|filestream)\b"
    r"|\bio\.compression\.zipfile(?:extensions)?\]?::"
    r"|\b(?:fileio|visualbasic)\.filesystem\]?::(?:"
    + _NET_METHODS
    + r"|kill|filecopy|rename|mkdir|rmdir|fileopen|setattr|"
    + _NOT_NAMED
    + r")"
)
# A method called on an item (`(Get-Item x).Delete()`, `$f.CopyTo('y')`, `$_.MoveTo('z')`):
# the names in `_powershell.ITEM_WRITERS`, the one list the reader of a line shares.
_ITEM_METHODS = r"(?:" + "|".join(_powershell.ITEM_WRITERS) + r")"
# What a COM object or another .NET object is asked to write, by the method's name: the
# `Scripting.FileSystemObject` methods, the `Shell.Application` ones, a web client's
# download, a document saved, and a method found by reflection.
_OBJECT_METHODS = (
    r"(?:deletefolder|deletefile|movefolder|movefile|copyfolder|copyfile|createtextfile"
    r"|opentextfile|createfolder|movehere|copyhere|invokeverb(?:ex)?"
    r"|downloadfile(?:async|taskasync)?|save(?:as|tofile)?|getmethods?|invokemember)"
)
_ITEM_METHOD = (
    # called, or called through the method's own `Invoke` (`$f.Delete.Invoke()`)
    r"\." + _ITEM_METHODS + r"(?:\.invoke)?\s*\("
    # held to be called later (`$m = (Get-Item x).Delete; $m.Invoke()`)
    r"|(?:[)\]]|\$[\w:]+)\." + _ITEM_METHODS + r"(?![\w(.]|\s*[(.])"
    # not named by a word of the line
    r"|\.(?:\$\w+|\([^()\n]{0,64}\)|[\"']\w{1,64}[\"'])\s*\("
    r"|\." + _OBJECT_METHODS + r"\s*\("
    r"|\.psobject\.methods\b"
    # a property of an item set: its attributes, its times
    r"|\.(?:attributes|isreadonly|(?:lastwrite|creation|lastaccess)time(?:utc)?)\s*=(?!=)"
    # `.Replace(` is a string's method on any line that builds a path. It is taken for a
    # file's (the file takes another's place) only where it is called on an item got in
    # brackets or made by a cast: `(Get-Item a).Replace('b', $null)`
    r"|\((?:get-item|gi|get-childitem|gci|ls|dir)\b[^()\n]{0,256}\)\.replace\s*\("
    r"|\[(?:system\.)?io\.fileinfo\][^\n]{0,256}\.replace\s*\("
)
# the same method named for each item: `% Delete $true`, `ForEach-Object -MemberName Delete`,
# `% -ArgumentList $true -MemberName Delete`, `(...).ForEach('Delete', $true)`; or named
# by a variable (`% $m`)
_MEMBER_NAMED = (
    r"(?:" + _EACH + _EACH_PARAMETER + r"{0,8}?\s+(?:-m\w*(?::\s*|\s+))?|\.foreach\(\s*)"
    r"(?:[\"']?" + _ITEM_METHODS + r"\b|\$\w)"
)
# PowerShell's and Windows' other writers of a file they are given by name: a command
# that exports or saves, a parameter that names the file to write, a download, and the
# programs that decode, unpack or change a file in place.
_OTHER_WRITERS = (
    r"\b(?:export|save)-\w+\b"
    r"|\b(?:new-modulemanifest|new-filecatalog|start-bitstransfer|set-authenticodesignature"
    r"|unblock-file|remove-itemproperty|clear-itemproperty)\b"
    r"|(?<![\w./\\-])(?:epal|rp|clp)(?![\w./\\-])"
    r"|(?<=\s)-(?:outfile|outputassembly|outputmodule|outputfile|outputpath|catalogfilepath"
    r"|filepath|destination(?:path)?|historysavepath)\b"
    r"|\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?\b[^|;&\n]{0,256}?"
    r"\s(?:-[a-z]*o[a-z]*(?=[\s=:]|$)|--(?:output|remote-name))"
    r"|(?<![\w./\\-])(?:certutil|makecab|fsutil|esentutl|bitsadmin|extrac32)(?:\.exe)?"
    r"(?![\w./\\-])"
    # three whose names are words of prose too: only where a command begins
    r"|(?:^|[;&|({]|/c)\s*(?:expand|compact|cipher)(?:\.exe)?\s"
    # a command looked up and run, or looked up by a pattern, its verb or its noun: it
    # may be any of the writers (`& (Get-Command Set-Cont*) .codex\hooks.json x`,
    # `$c = gcm -Verb Set -Noun Content; & $c .codex\hooks.json x`)
    r"|(?:(?<![&\w])&|(?:^|[\s;|{(])\.)\s*\(\s*(?:gcm|get-command)\b"
    r"|(?<![\w-])(?:gcm|get-command)\b[^|;&\n]{0,256}?(?:[*?\[]|\s-(?:v|no)\w*\b)"
)

# Verbs that write, move, or delete a path (used to guard the kill-switch against being
# overwritten OR removed). Bare interpreters are excluded: `python .claude/hooks/x.py`
# only *reads* the hook. But their inline-code forms (`python -c`, `perl -e`, ...) can
# open(...,'w') a file, so those are included. `>`/`>>` (redirect-truncate) count.
#: A name that holds no secret though it looks like one that does: a public key (also as
#: a pattern that ends in ``.pub``: ``id_*.pub``), and the three sample names of a ``.env``
#: file. A line whose only secret-looking names are these writes no secret file.
_ORDINARY_NAME = re.compile(
    r"(?<![\w-])\.env\.(?:example|sample|template)(?![\w.-])"
    r"|[\w.*?\[\]-]+\.pub(?![\w.*?\[-])"
)


def _names_secret(variants: Iterable[str], written: Sequence[str]) -> bool:
    """Whether the line holds a secret-looking name (``_SECRET_PATH_IN_CMD``, in any of
    ``variants``) that is not one of the ordinary names. A line that holds no ordinary
    name is read as it always was. One that does is read from ``written`` (the line with
    its quotes and escapes still in it) with its quotes joined, its backslashes once as a
    folder's separator and once as an escape, and the ordinary names taken out: a
    secret-looking name has to be left both ways."""
    if not _search_any(_SECRET_PATH_IN_CMD, variants):
        return False

    def forms(v: str) -> Tuple[str, str]:
        joined = v.replace("'", "").replace('"', "").replace("`", "")
        return joined.replace("\\", "/"), joined.replace("\\", "")

    read = [forms(v) for v in written]
    if not any(_ORDINARY_NAME.search(f) for both in read for f in both):
        return True
    return any(
        all(_SECRET_PATH_IN_CMD.search(_ORDINARY_NAME.sub(" ", f)) for f in both) for both in read
    )


#: Verbs that only create, or set a timestamp: a file (touch), a folder (mkdir, cmd's md), a
#: pipe or a device node. Not a write to what exists, but a change at a path all the same:
#: what is created where a control file or folder is expected changes what the gate relies
#: on. Counted beside _SELF_PROTECT_VERB for a line naming a protected control path, and by
#: a settings file's protect entries (recusal.settings), one classification for both.
_CREATE_VERB = re.compile(
    r"(?<![\w.-])(?:touch|mkdir|md|mkfifo|mknod)(?:\.exe)?(?![\w.-])", re.IGNORECASE
)
_SELF_PROTECT_VERB = re.compile(
    r"\b(rm|unlink|shred|truncate|mv|move|cp|copy|xcopy|robocopy|ren|rename|tee|dd"
    r"|install|uninstall|rsync|ln|mklink|set-content|add-content|clear-content|out-file|new-item"
    r"|set-itemproperty|new-itemproperty|remove-item|del|rd|rmdir|chmod|chown|chattr|attrib"
    r"|takeown|icacls"
    # PowerShell's long names and built-in aliases for the same verbs: Remove-Item is `ri`,
    # `erase`; New-Item `ni`; Set-Content `sc`; Add-Content `ac`; Clear-Content `clc`;
    # Move-Item `mi`, `move`; Copy-Item `cpi`, `copy`; Rename-Item `rni`, `ren`
    r"|ri|erase|ni|sc|ac|clc|move-item|mi|copy-item|cpi|rename-item|rni|set-acl|sp|sponge)\b"
    r"|\bperl\b[^|;&\n]{0,256}\s-\w*i"  # perl -i, -pi: edits the named files in place
    r"|\bsed\s+-\w*i"  # sed -i (in-place write); sed -n / print-to-stdout is a read
    # Inline interpreter code (`... -c`/`-e`/`eval`) can open(...,'w') a protected file.
    # Generalized past the bare `python -c` form: `py` (the Windows launcher), a dotted
    # version (`python3.12 -c`), `node --eval`, and the `deno`/`bun eval` subcommands.
    r"|\b(?:py|python[\d.]*|pypy[\d.]*)\s+-\w*c\b"
    r"|\b(?:perl|ruby)\s+-\w*e\b"
    r"|\bnode\s+(?:-e|--eval)\b"
    r"|\b(?:deno|bun)\s+eval\b"
    r"|\b(?:pwsh|powershell)\s+-[ce]\w*\b"
    r"|\bosascript\s+-e\b"
    # More inline-exec interpreters with a no-redirect file-write builtin (php
    # file_put_contents, lua io.open('w'), R writeLines): same primitive as
    # `python -c`, so a `php -r '...'` writing the kill-switch is covered too.
    r"|\bphp\s+-\w*r\b"
    r"|\b(?:lua|luajit)\s+-\w*e\b"
    r"|\brscript\s+-\w*e\b"
    r"|\b(?:groovy|elixir)\s+-\w*e\b"
    r"|\[?io\.file\]?::\w{0,64}(write|append)"
    r"|" + _NET_WRITER + r"|" + _ITEM_METHOD + r"|" + _MEMBER_NAMED + r"|" + _OTHER_WRITERS +
    # PowerShell's other commands that write or empty what they are given by name
    # (`Compress-Archive x .codex\hooks.json.zip`, `Clear-Item`, `Set-Item`); the two
    # short names are a word of their own, no part of a path (`recusal/cli.py`)
    # and what the two are given is a file, not a variable of the session
    # (`Set-Item env:PATH ...`)
    r"|\b(?:compress-archive|expand-archive)\b"
    r"|(?:\b(?:clear-item|set-item)\b|(?<![\w./\\-])(?:cli|si)(?![\w./\\-]))"
    r"(?!\s+(?:-\w+:?\s*)?[\"']?(?:env|variable|function|alias):)"
    r"|\breg(?:\.exe)?\s+(?:add|import|copy|restore|load)\b"
    # Codex puts `apply_patch` on PATH; after a `cd` it patches the folder it is in. Named
    # anywhere, as a program can start it from any position (`time`, `env`, `xargs`, `sh -c`)
    r"|\bapply_?patch\b"
    # PowerShell's other writers of a file they are given by name, and git's editor of a
    # config file it is given (`git config --file .codex/config.toml a.b c`)
    r"|\b(?:export-csv|epcsv|export-clixml|start-transcript)\b"
    r"|\bgit\b[^|;&\n]{0,256}\bconfig\b[^|;&\n]{0,256}\s(?:--file|-f)\b"
    r"|>>?"
)


#: Windows' short name of a file (`CODEX~1` for `.codex`), in a listing's pattern
_SHORT_NAME = re.compile(r"~\d")

#: One level of bash's brace expansion in a word: `pre{a,b}post`. Read once from the left: a
#: word is tried from its first letter only, and a group up to its first comma once.
_BRACES = re.compile(r"((?<![^\s{},;&|<>])[^\s{},;&|<>]+|)\{([^\s{},]*,[^\s{}]*)\}([^\s{},;&|<>]*)")
#: the most letters a line's brace groups are written out in: a longer one is refused, never
#: read in part (64 times the longest line, so 64 words of the longest there can be)
_BRACE_LETTERS = 64 * _MAX_CMD_LEN


def _braced(text: str) -> str:
    """``text`` with each brace group (:data:`_BRACES`) written as the words it makes: `x{a,b}y`
    is `xay xby`. Raises :class:`_TooManyNames` past :data:`_BRACE_LETTERS`, counted before
    the words are made."""
    made = 0

    def words(m: "re.Match[str]") -> str:
        nonlocal made
        parts = m.group(2).split(",")
        made += len(m.group(2)) + len(parts) * (len(m.group(1)) + len(m.group(3)) + 1)
        if made > _BRACE_LETTERS:
            raise _TooManyNames
        return " ".join(m.group(1) + part + m.group(3) for part in parts)

    return _BRACES.sub(words, text)


_GROUP = r"\{([^\s{},]*,[^\s{}]*)\}"
#: two groups of one word, and what stands between them: `{a,b}x{c,d}`
_GROUPS_BESIDE = re.compile(_GROUP + r"([^\s{},;&|<>]*)" + _GROUP)
#: a group inside another, with the rest of its choice: `x{b,c}y` in `{a,x{b,c}y}`
_GROUP_INSIDE = re.compile(r"(?<=[{,])([^\s{},]*)" + _GROUP + r"([^\s{},]*)(?=[,}])")


def _one_group(text: str) -> str:
    """``text`` with the brace groups of a word, beside or inside one another, as the one group
    that makes the same words, for :func:`_braced`: `{a,b}{c,d}` is `{ac,ad,bc,bd}`, and
    `{a,x{b,c}}` is `{a,xb,xc}`. Raises :class:`_TooManyNames` past :data:`_BRACE_LETTERS`,
    counted before the words are made. Each pass leaves fewer groups."""
    made = 0

    def count(letters: int) -> None:
        nonlocal made
        made += letters
        if made > _BRACE_LETTERS:
            raise _TooManyNames

    def beside(m: "re.Match[str]") -> str:
        left, right = m.group(1).split(","), m.group(3).split(",")
        each = len(m.group(2)) + 1
        count(len(m.group(1)) * len(right) + (len(m.group(3)) + each * len(right)) * len(left))
        return "{" + ",".join(a + m.group(2) + b for a in left for b in right) + "}"

    def inside(m: "re.Match[str]") -> str:
        parts = m.group(2).split(",")
        count(len(m.group(2)) + len(parts) * (len(m.group(1)) + len(m.group(3)) + 1))
        return ",".join(m.group(1) + part + m.group(3) for part in parts)

    while True:
        made = 0
        joined = _GROUPS_BESIDE.sub(beside, _GROUP_INSIDE.sub(inside, text))
        if joined == text:
            return text
        text = joined


# `git config core.hooksPath <dir>` redirects git's hooks to an attacker-controlled
# directory -> arbitrary code exec on the next commit/checkout. A gate-disabling vector.
_GIT_HOOK_REDIRECT = re.compile(r"\bgit\s+config\b[^|&;]{0,256}core\.hookspath\b")

# Moving, renaming, copying over, or removing a *control directory* itself -- `.claude`,
# `.git`, or the `recusal` enforcement package -- disables the gate just like editing its
# contents, but the bare directory name carries none of the `.claude/hooks`- or `recusal/`
# -style segments matched elsewhere. Catch move/remove verbs aimed at the directory token
# itself. `.gitignore`/`.github`/`recusal_foo` are excluded by the trailing lookahead (which
# also rejects a following `.`, so `recusal.egg-info` is not matched); a longer path like
# `.claude/hooks` is still (harmlessly) re-matched here and by the segment guard. These
# directory-token regexes are tuned to the standard control dirs (.claude/.git/recusal);
# override `protected_paths` for the substring checks, and these still cover the universal
# .claude/.git for any Claude Code adopter.
#: the kind of item `New-Item` makes when it makes a link: the word in full anywhere, or a
#: shortened `-ItemType` (`-it`, `-Type`, `-ty`) given any start of `Junction`,
#: `SymbolicLink` or `HardLink`, as PowerShell takes it (`ni -ItemType J`, `-it j`, `-Type S`)
_LINK_TYPE = (
    r"(?:\b(?:junction|symboliclink|hardlink)\b"
    r"|(?<![\w-])-(?:i|it\w*|ty\w*)(?:\s*:\s*|\s+)['\"]?[jsh][a-z]*(?![\w.\\/-]))"
)
#: the folders :data:`_CONTROL_DIR_OP` guards, each as the pattern reads it, and the word that
#: no text it matches is without: the pattern and :data:`_CONTROL_DIR_WORDS` are both made
#: from this list
_CONTROL_DIRS = (
    (r"\.claude", ".claude"),
    (r"\.git", ".git"),
    (r"\.codex", ".codex"),
    (r"recusal", "recusal"),
    # a `.pth` copied into `site-packages` runs before the gate, with or without a `/`
    (r"site-packages", "site-packages"),
    (r"dist-packages", "dist-packages"),
    # fish runs every file in `fish/conf.d` at start, as Codex's login shell does
    (r"fish[\\/]conf\.d", "conf.d"),
)
_CONTROL_DIR = r"(?:" + r"|".join(read for read, _ in _CONTROL_DIRS) + r")"
#: PowerShell's command that makes a link
_NEW_ITEM = r"(?:new-item|ni)\b"
_CONTROL_DIR_OP = re.compile(
    r"(?:\b(mv|move|ren|rename|cp|copy|xcopy|robocopy|rm|rmdir|rd|del|remove-item|ln|mklink"
    r"|install"
    r"|ri|erase|move-item|mi|copy-item|cpi|rename-item|rni|expand-archive"
    # git commands that take a folder's files away or put others back
    r"|git\s+(?:stash|clean|restore|checkout))\b"
    # .NET's and an item's own ways to remove, move or copy a folder
    # (`[IO.Directory]::Delete('.codex', $true)`, `(Get-Item .codex).Delete($true)`)
    r"|"
    + _NET_WRITER
    + r"|"
    + _ITEM_METHOD
    + r"|"
    + _MEMBER_NAMED
    + r"|"
    + _OTHER_WRITERS
    +
    # PowerShell's `ln` and `mklink`: a link to the folder, under another name
    # (`New-Item -ItemType Junction -Path j -Target .codex`)
    r"|(?<![\w-])"
    + _NEW_ITEM
    + r"(?=[^;&|\n]{0,256}"
    + _LINK_TYPE
    + r"))"
    # `/` is excluded from neither look-around, so a leading `./`/`../` or a trailing `/`
    # (`mv ./recusal x`, `mv .claude/ x`) no longer exempts the control-dir token; `.` stays
    # excluded so `foo.recusal`/`recusal.egg-info` don't match, `-` so `recusal-docs` doesn't.
    # `ren .codex. x` renames `.codex`: Windows drops a name's trailing dots
    r"[^|&;]{0,256}(?<![\w.])" + _CONTROL_DIR + r"\.*(?![\w.-])"
    # a folder made an item by a cast, its method called after it
    # (`([IO.DirectoryInfo]'.codex').Delete($true)`)
    r"|(?<![\w.])" + _CONTROL_DIR + r"\.*(?![\w.-])[^|&;]{0,256}(?:" + _ITEM_METHOD + r")"
    # a link to the folder the line runs in, or to the one above it: every control folder
    # in it is then under the link's name (`ni -ItemType Junction -Path j -Target .`)
    r"|(?<![\w-])" + _NEW_ITEM + r"(?=[^;&|\n]{0,256}" + _LINK_TYPE + r")"
    r"[^;&|\n]{0,256}?\s-(?:ta|v)\w*[\s:][^;&|\n]{0,256}?"
    # (`src\..` is the folder too: a path that ends in `.` or `..` may be either)
    r"(?:(?<![\w.$-])(?:[^\s;&|'\"]{0,256}[\\/])?\.{1,2}[\\/]*(?![\w.\\/-])|\$pwd(?:\.path)?(?![\w\\/])"
    r"|(?<![\w$-])(?:pwd|gl|get-location)\b|current(?:directory|location))"
)

#: what a text must hold for :data:`_CONTROL_DIR_OP` to match it: one of the folders, or the
#: command that makes a link to the folder the line runs in. It is looked for first
#: (:func:`analyze_command`): the pattern tries each of its verbs at every letter, and each
#: reading of a line asks it of every spelling, most of which hold none
_CONTROL_DIR_WORDS = re.compile(
    r"|".join(re.escape(word) for _, word in _CONTROL_DIRS) + r"|\b" + _NEW_ITEM
)

# `cd .claude && rm settings.json` splits the protected path across the `&&`: the
# self-protect check matches `.claude/settings` as a contiguous substring, but here the
# directory and the filename never touch. Catch the two ways the control dir becomes the
# (implicit) write target without appearing as one token: changing INTO it (`cd`/`pushd`)
# or binding it to a variable (`d=.claude; rm $d/settings.json`). Combined with a write
# verb elsewhere in the command (see the self_protection check), that is a kill-switch
# edit. A read after `cd` (`cd .claude && cat settings.json`) carries no write verb and
# still defers. Fully computed paths (command substitution) remain the deny-list ceiling.
_CD_INTO_CONTROL = re.compile(
    # any word of it: after options (`cd -P`, `Set-Location -PassThru`), as an option's
    # value (`-Path:.codex`), or after an option's value (`Push-Location -StackName s .codex`)
    # main's rule, as main wrote it
    r"\b(?:cd|pushd)\s+[\"']?\.?/?(?:\.(?:claude|git)|recusal)(?![\w.-])"
    # not inside another word: `grep -sL` is no `sl`
    r"|(?<![\w-])(?:cd|pushd|chdir|set-location|sl|push-location)\b[^;&|\n]{0,256}?(?<=[\s:])"
    r"[\"']?(?:~|\$home|\$\{home\}|\$env:userprofile)?\.?/?"
    r"(?:\.(?:claude|git|codex)|recusal)(?![\w.-])"
    r"|(?:^|[\s;&|(])\w+=[\"']?(?:~|\$home|\$\{home\})?\.?/?(?:\.(?:claude|git|codex)|recusal)"
    r"(?![\w.-])"
    # .NET's own working folder, set as `Set-Location` sets PowerShell's: a relative path
    # a .NET call is given afterwards is read under it
    r"|(?:\[?(?:system\.)?environment\]?::currentdirectory\s*="
    r"|\[?(?:system\.)?io\.directory\]?::setcurrentdirectory\s*\()[^;&|\n]{0,256}?"
    r"(?<![\w.])(?:\.(?:claude|git|codex)|recusal)(?![\w.-])"
)

# Package-manager mutation of the enforcement package itself. `pip uninstall recusal`
# removes the package every gate hook imports, and an install-time replacement
# (`pip install -e ./fake-recusal`, a URL install, a pinned-version reinstall) swaps
# what the gate IS: neither carries a `recusal/` path segment, so the path-based
# self-protect guard never sees them ("uninstall" also never matched `\binstall\b`,
# there is no word boundary inside the word). Two matchers run in union, so adding
# one can never regress the other:
#   1. a regex over the covered spellings: `pip` / `pip3` / `pip3.12`, `python -m pip`
#      (plus `py` / `pypy`, with an optional `py -3.12` selector), `uv pip`, and
#      `uv add` / `uv remove`, with bounded flag gaps (`pip -q install`,
#      `uninstall -y`);
#   2. a bounded token walk over the same two families that also covers what a flat
#      regex cannot pair: a global option with a separate value (`pip --python .venv
#      uninstall`, `uv --project . remove`) and Windows launcher suffixes (`pip.exe`).
# Protected names are canonicalized the way Python distribution names are (PEP 503:
# case-insensitive, runs of `-`/`_`/`.` are one separator), so `My.Gate` protects
# `my-gate`, `my_gate`, and `MY.GATE` alike. A name match is deliberately
# substring-over-refusing: `pip install ./fake-recusal` or a
# `recusal-replacement.tar.gz` source names a plausible shadow of the gate and is
# refused toward safety (false positives here defer to a human; false negatives
# uninstall the gate). The named ceiling is unchanged: an install that provides the
# package without naming it (`pip install -e .`, `-r requirements.txt`) is unreadable
# to a string matcher; a protected, pinned venv stays the real defense (SECURITY.md).
# Installs are refused through pip and uv only: an install through pipx, `uv tool`, conda
# or poetry puts the package in an environment of its own, not the one the gate's venv
# resolves; parsing arbitrary shell syntax stays out of scope.
# The same two matchers, built from one table of families and verbs (`_PackageRule`), also
# refuse REMOVING a protected tool's package (`protected_tools`): there every family in
# `_PACKAGE_VERBS` is read (pipx, `uv tool`, the node managers, the system ones and the
# rest it lists; a manager it does not list is not read), and an install is left alone.
# The gate's own package has two instances of it: pip + uv with installs refused, and
# removal alone through every Python family (`_GATE_REMOVAL_FAMILIES`), since a gate
# installed with pipx, `uv tool`, poetry, pdm or pipenv is taken away by that manager's
# removal (conda and mamba are read with them, in the same family). The node and system
# families are not read for it: no npm, brew or system package of the gate exists, and
# npm's `recusal` is another project's package.
_PIP_SPELLINGS = (
    r"\b(?:pip[\d.]*|uv\s+pip|(?:py|python[\d.]*|pypy[\d.]*)\s+(?:-[\d.]+\s+)?-m\s+pip[\d.]*)"
)


def _canon_pkg(name: str) -> str:
    """Canonicalize a distribution name (PEP 503): lowercase, with runs of `-`/`_`/`.`
    collapsed to one `-`, so `My.Gate`, `my_gate`, and `MY--GATE` are one identity."""
    return _canon_words(name.strip())


def _canon_words(text: str) -> str:
    """The words of a text, each in that form, with every blank where it was."""
    return re.sub(r"[-_.]+", "-", text.lower())


@lru_cache(maxsize=32)
def _canonical_protected(packages: Tuple[str, ...]) -> Tuple[str, ...]:
    """Validated canonical forms of the configured protected names. An empty (or
    separator-only) name would turn the guard into refuse-every-package-mutation;
    that is a configuration error, not a policy, so it raises instead of silently
    over-enforcing."""
    canon = tuple(_canon_pkg(p) for p in packages)
    for raw, c in zip(packages, canon):
        if not c.strip("-"):
            raise ValueError(
                f"protected package name {raw!r} is empty after canonicalization; "
                "an empty name would match every package mutation"
            )
    return canon


def _name_rx(canon: str) -> str:
    # One canonical name as a pattern tolerant of any separator spelling at each
    # canonical separator; every literal part is regex-escaped.
    return r"[-_.]+".join(re.escape(part) for part in canon.split("-") if part)


#: Every family of package manager the deny-list reads: the subcommands that remove a
#: package, then the ones that install or replace one. The one table both matchers below are
#: built from, so the regex and the token walk cannot disagree on a verb.
_PACKAGE_VERBS: Dict[str, Tuple[FrozenSet[str], FrozenSet[str]]] = {
    "pip": (frozenset({"uninstall"}), frozenset({"install"})),
    "uv": (frozenset({"remove"}), frozenset({"add"})),
    "uv tool": (frozenset({"uninstall"}), frozenset({"install", "upgrade"})),
    "pipx": (
        frozenset({"uninstall", "uninject"}),
        frozenset({"install", "reinstall", "inject", "upgrade"}),
    ),
    "python env": (frozenset({"remove", "uninstall"}), frozenset({"add", "install", "update"})),
    "node": (
        frozenset({"uninstall", "unlink", "remove", "rm", "un", "r"}),
        frozenset({"install", "add", "i", "link", "update", "upgrade", "up"}),
    ),
    "system": (
        frozenset({"uninstall", "remove", "purge", "erase", "rm", "autoremove", "del"}),
        frozenset({"install", "reinstall", "upgrade", "add"}),
    ),
    # the managers whose subcommand is an option, read in lower case as every line is:
    # `dpkg -r`/`-P`, `rpm -e`, `pacman -R` with its modifiers, `nix-env -e`
    "dpkg": (frozenset({"-r", "-p", "--remove", "--purge"}), frozenset({"-i", "--install"})),
    "rpm": (
        frozenset({"-e", "--erase"}),
        frozenset({"-i", "-u", "-ivh", "-uvh", "--install", "--upgrade"}),
    ),
    "pacman": (
        frozenset(
            {"--remove"}
            | {
                "-r" + "".join(letters)
                for size in range(4)
                for letters in itertools.permutations("cdnsu", size)
            }
        ),
        frozenset({"-s", "-u", "--sync", "--upgrade"}),
    ),
    "nix": (
        frozenset({"remove", "-e", "--uninstall"}),
        frozenset({"install", "add", "-i", "--install"}),
    ),
}
#: The programs of each family that is named by its program alone (pip and uv have their
#: own spellings above and their own steps in the walk).
_PACKAGE_PROGRAMS: Dict[str, FrozenSet[str]] = {
    "pipx": frozenset({"pipx"}),
    "python env": frozenset({"poetry", "pdm", "pipenv", "conda", "mamba", "micromamba"}),
    "node": frozenset({"npm", "pnpm", "yarn", "bun"}),
    "system": frozenset(
        {"brew", "apt", "apt-get", "dnf", "yum", "zypper", "snap", "winget", "choco", "scoop"}
        | {"cargo", "gem", "apk", "volta"}
    ),
    "dpkg": frozenset({"dpkg"}),
    "rpm": frozenset({"rpm"}),
    "pacman": frozenset({"pacman"}),
    "nix": frozenset({"nix", "nix-env"}),
}
#: Words some managers put before the subcommand, read by the walk: `yarn global remove`,
#: `yarn workspaces foreach remove`, `nix profile remove`; and `yarn workspace NAME remove`,
#: whose word is followed by a workspace's name.
_PACKAGE_SCOPE_WORDS = frozenset({"global", "workspaces", "foreach", "profile"})
_PACKAGE_SCOPE_NAMED = frozenset({"workspace"})
#: The families the gate's own package is protected in: the documented pip + uv surface.
_GATE_FAMILIES: Tuple[str, ...] = ("pip", "uv")
#: The families whose removal of the gate's own package is refused: every Python one.
_GATE_REMOVAL_FAMILIES: Tuple[str, ...] = ("pip", "uv", "uv tool", "pipx", "python env")
_FLAG_GAP = r"(?:\s+-[^\s|&;]+)*"  # as many options, and as long, as the line holds
#: how many words of a command the walk looks among for a package's name, the options before
#: its verb not counted, in a reading that joins the lines (:func:`_walk_package_mutation`)
_PACKAGE_WORDS = 64
_NO_VERBS: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class _PackageRule:
    """Which package-manager commands are refused for which names: the one shape behind the
    gate's own package (``protected_packages``: pip and uv, installs refused too, since an
    install can shadow the gate) and a protected tool's packages (every family, removal
    only, so installing or upgrading the tool stays ordinary work)."""

    names: Tuple[str, ...]
    families: Tuple[str, ...] = _GATE_FAMILIES
    installs: bool = True


@lru_cache(maxsize=64)
def _rule_verbs(rule: _PackageRule) -> Dict[str, FrozenSet[str]]:
    """Each of the rule's families with the subcommands the rule refuses."""
    return {
        family: _PACKAGE_VERBS[family][0]
        | (_PACKAGE_VERBS[family][1] if rule.installs else _NO_VERBS)
        for family in rule.families
    }


def _family_head(family: str) -> str:
    """How a family's command starts, up to its subcommand, as a pattern."""
    if family == "pip":
        return _PIP_SPELLINGS + _FLAG_GAP + r"\s+"
    if family == "uv":
        return r"\buv\s+"
    if family == "uv tool":
        return r"\buv\s+tool\s+"
    programs = "|".join(re.escape(p) for p in sorted(_PACKAGE_PROGRAMS[family]))
    return r"\b(?:" + programs + r")(?:\.exe|\.cmd|\.bat)?" + _FLAG_GAP + r"\s+"


@lru_cache(maxsize=64)
def _package_mutation_rx(rule: _PackageRule) -> "re.Pattern[str]":
    names = "|".join(_name_rx(c) for c in _canonical_protected(rule.names))
    return re.compile(
        "|".join(
            _family_head(family)
            + r"(?:"
            + "|".join(re.escape(verb) for verb in sorted(verbs))
            # pip and uv end the verb as they always have; a later family's verb also stops
            # at a `-`, so a script named `remove-stale` is no `remove`
            + (r")\b" if family in _GATE_FAMILIES else r")(?![\w-])")
            + r"[^|&;]{0,256}(?:"
            + names
            + r")"
            for family, verbs in _rule_verbs(rule).items()
        )
    )


# ── The token walk: the union partner of `_package_mutation_rx` ───────────────────────
_LAUNCHER_SUFFIXES = (".exe", ".cmd", ".bat")
_PIP_TOKEN = re.compile(r"^pip[\d.]*$")
_INTERP_TOKEN = re.compile(r"^(?:py|python[\d.]*|pypy[\d.]*)$")
_M_FLAG = frozenset({"-m"})


def _strip_launcher(tok: str) -> str:
    for suf in _LAUNCHER_SUFFIXES:
        if tok.endswith(suf):
            return tok[: -len(suf)]
    return tok


def _skip_options(toks: List[str], i: int, stop: FrozenSet[str]) -> int:
    """Walk past global options, each optionally carrying one separate value token,
    until a token in ``stop``. Returns the stop token's index, or -1 when the tokens
    are not that command shape (which sends the caller back to the regex). Each token is
    looked at once."""
    while i < len(toks):
        t = toks[i]
        if t in stop:
            return i
        if not t.startswith("-"):
            return -1  # a bare token that is not the subcommand: a different command
        i += 1
        # `--opt value`: consume one value token unless the option already carries its
        # value (`--python=.venv`) or the next token is the subcommand (`-q install`).
        if "=" not in t and i < len(toks) and not toks[i].startswith("-") and toks[i] not in stop:
            i += 1
    return -1


def _naming_protected(toks: List[str], canon_names: Tuple[str, ...]) -> List[int]:
    """The places of the tokens that name a protected distribution, in order.
    Substring-over-refusing on canonicalized text, deliberately: `./fake-recusal` and
    `recusal-replacement.tar.gz` are refused as plausible shadows of the gate."""
    # the words together, since no word holds a space: a long line has thousands of them.
    # An empty one, first or last, keeps its place: the places are the tokens' own
    canon = _canon_words(" ".join(toks)).split(" ")
    return [k for k, t in enumerate(canon) if any(n in t for n in canon_names)]


def _mutating_subcommand(toks: List[str], i: int, verbs: Dict[str, FrozenSet[str]]) -> int:
    """The index of the refused subcommand of the package manager at ``toks[i]``, or -1
    where that token starts no such command. ``verbs`` is :func:`_rule_verbs`."""
    tok = toks[i]
    pip = verbs.get("pip", _NO_VERBS)
    if pip and _PIP_TOKEN.match(tok):
        return _skip_options(toks, i + 1, pip)
    if pip and _INTERP_TOKEN.match(tok):
        m = _skip_options(toks, i + 1, _M_FLAG)
        if m != -1 and m + 1 < len(toks) and _PIP_TOKEN.match(toks[m + 1]):
            return _skip_options(toks, m + 2, pip)
        return -1
    if tok == "uv":
        heads = verbs.get("uv", _NO_VERBS)
        if pip:
            heads |= {"pip"}
        if "uv tool" in verbs:
            heads |= {"tool"}
        j = _skip_options(toks, i + 1, heads)
        if j == -1:
            return -1
        if toks[j] == "pip" and pip:
            return _skip_options(toks, j + 1, pip)
        if toks[j] == "tool" and "uv tool" in verbs:
            return _skip_options(toks, j + 1, verbs["uv tool"])
        return j
    for family, programs in _PACKAGE_PROGRAMS.items():
        if family in verbs and tok in programs:
            stop = verbs[family] | _PACKAGE_SCOPE_WORDS | _PACKAGE_SCOPE_NAMED
            j = _skip_options(toks, i + 1, stop)
            for _ in range(3):  # `yarn workspaces foreach -A remove`: a few scope words
                if j == -1 or toks[j] in verbs[family]:
                    break
                j = _skip_options(toks, j + (2 if toks[j] in _PACKAGE_SCOPE_NAMED else 1), stop)
            return j if j != -1 and toks[j] in verbs[family] else -1
    return -1


def _walk_package_mutation(variant: str, rule: _PackageRule, lines: bool = False) -> bool:
    """Bounded token walk over the rule's families. Split on shell separators,
    whitespace-tokenize each segment, identify the package manager (launcher suffixes
    stripped), walk past global options and their values, find the mutating
    subcommand, and test the remaining arguments against the protected names. Any
    shape it does not recognize returns False and falls back to the regex, so this
    walker only ever adds coverage. ``lines``: the reading ends a command where its line
    ends, so a name counts wherever it stands in the command."""
    verbs, canon_names = _rule_verbs(rule), _canonical_protected(rule.names)
    for seg in re.split(r"[|&;\n]+", variant):
        toks = [_strip_launcher(t) for t in seg.split()]
        named = _naming_protected(toks, canon_names)
        for i in range(named[-1] if named else 0):
            sub = _mutating_subcommand(toks, i, verbs)
            if sub == -1 or sub >= named[-1]:
                continue
            # the words before the verb count for nothing; where lines were joined the names
            # are looked for no further than this, since the next ones stand after them
            first = named[bisect.bisect_right(named, sub)]
            if lines or first < _PACKAGE_WORDS + sub - i - 1:
                return True
    return False


#: the end of a line that its last character does not carry on into the next: a backslash
#: in bash, a backtick in PowerShell, a caret in cmd
_CARRIED_ON = re.compile(r"[\\`^]\r?\n")


def _lines_apart(raw: str) -> Tuple[str, ...]:
    """The readings of a command (:func:`_command_readings`) with a separator where a line
    ends, for :func:`_mutates_package`. None for one so short that the others reach all of
    it."""
    if len(raw.split()) <= _PACKAGE_WORDS:
        return ()
    return _command_readings(re.sub(r"[\r\n]+", " ; ", _CARRIED_ON.sub(" ", raw)))


def _mutates_package(
    variants: Iterable[str], rule: _PackageRule, apart: Iterable[str] = ()
) -> bool:
    """Whether any reading of a line runs a package-manager command the rule refuses. The
    two matchers run in union: adding one can never take a refusal from the other. ``apart``:
    the readings of :func:`_lines_apart`."""
    readings = tuple(variants)
    return (
        _search_any(_package_mutation_rx(rule), readings)
        or any(_walk_package_mutation(v, rule) for v in readings)
        or any(_walk_package_mutation(v, rule, lines=True) for v in apart)
    )


# ── Default configuration (the dogfood gate's layout) ─────────────────────────────────
DEFAULT_SECRET_BASENAMES: FrozenSet[str] = frozenset({".env", "id_rsa", "id_ed25519"})
DEFAULT_SECRET_SUFFIXES: Tuple[str, ...] = (".pem", ".key", ".p12")
# The gate's own kill-switch: settings that can disable hooks (settings.json /
# settings.local.json, matched by the ".claude/settings" prefix), the hook scripts, and
# the in-repo ``recusal/`` package a dogfood hook imports and delegates every decision to.
# Editing ``recusal/*.py`` is equivalent to editing the hook; plus ``.git/hooks/`` (writing
# a git hook is another run-code-on-commit vector). Override for your own gate's paths.
# The Codex CLI equivalents: ``.codex/hooks`` covers ``hooks.json`` and the gate under
# ``.codex/hooks/``; ``codex/config.toml`` covers the project's ``.codex/config.toml``,
# the user's ``~/.codex/config.toml`` and the system one, each of which can switch hooks
# off or stop trusting the gate; ``codex/requirements.toml`` and
# ``codex/managed_config.toml`` are where an administrator pins hooks.
# Claude Code's plugin records: ``installed_plugins.json`` lists the installed plugins and
# ``known_marketplaces.json`` the marketplaces, so rewriting either takes the gate's plugin
# away without ``claude plugin``; the plugin's own files sit under ``recusal/`` folders.
DEFAULT_SELF_PROTECT: Tuple[str, ...] = (
    ".claude/settings",
    ".claude/hooks",
    "recusal/",
    ".codex/hooks",
    "codex/config.toml",
    "codex/requirements.toml",
    "codex/managed_config.toml",
    ".claude/plugins/installed_plugins.json",
    ".claude/plugins/known_marketplaces.json",
    # the settings file (recusal.settings), in the home folder and at a project's root: what
    # the gate allows and refuses is a person's to write, never the agent's, present or not
    ".recusal.json",
)
# `.mcp.json` and `mcp-manifest.json` are control-plane artifacts of the same rank as the
# hook itself: the config decides which server processes launch, and the manifest is the
# approved truth `manifest_policy` reloads at call time - an agent that can rewrite
# either can change what "approved" means before its next tool call.
# ``site-packages/`` and ``dist-packages/``: a ``.pth`` file there runs at the start of
# every Python that has that folder, the gate's own included, before any of its code;
# one that exits 0 turns every later refusal into a pass. Installing packages with pip
# names no such path and is not refused by this entry.
DEFAULT_PROTECTED_PATHS: Tuple[str, ...] = DEFAULT_SELF_PROTECT + (
    ".git/hooks",
    ".mcp.json",
    "mcp-manifest.json",
    "site-packages/",
    "dist-packages/",
    "pyvenv.cfg",  # names the interpreter a virtual environment starts
    "zshenv",  # zsh runs ~/.zshenv (and /etc/zshenv) before every `zsh -c`, the gate too
    # a login shell runs these first: Codex starts a hook with `$SHELL -lc` when the session
    # names no shell (hooks/src/engine/command_runner.rs)
    "bash_profile",
    "bash_login",
    "/.profile",  # with its folder: `a.profile.json` is not it
    "zprofile",
    "zlogin",
    # Codex runs each command in a login shell by default (core/src/shell.rs `-lc`), which
    # reads ~/.bashrc through ~/.bash_profile on most systems, and its shell snapshot sources
    # ~/.bashrc and ~/.zshrc (shell-command/src/startup.rs); PowerShell without -NoProfile
    # runs its profile. A line written here reaches every later command and Codex.
    ".bashrc",
    "bash.bashrc",  # /etc/bash.bashrc
    ".zshrc",
    "/etc/zsh/zshrc",
    "/etc/zshrc",
    "/etc/profile",  # and /etc/profile.d/, which every login shell reads
    "/.kshrc",
    "/.mkshrc",
    ".bash_logout",  # run when a login shell exits
    "/.cshrc",
    "/.tcshrc",
    "fish/config.fish",
    "fish/conf.d/",
    # PowerShell's profiles: each host's, the all-hosts one, and $PSHOME's
    "powershell_profile.ps1",
    "vscode_profile.ps1",
    "powershellise_profile.ps1",
    "powershell/profile.ps1",
    "v1.0/profile.ps1",
    "powershell/7/profile.ps1",
    "$profile",  # PowerShell's own name for them: `Add-Content $PROFILE ...`
    # cmd.exe's AutoRun runs before every `cmd /c`
    "command processor",
)
# The distribution the gate imports, protected at the package-manager layer: uninstalling,
# reinstalling, or shadowing it changes the enforcement code without any protected path
# segment appearing in the command. Manage the gate's own package outside the governed
# session (the README's pinned-venv deployment); override for a gate built on another
# package name.
DEFAULT_PROTECTED_PACKAGES: Tuple[str, ...] = ("recusal",)
# The gate's Claude Code plugin and the marketplace it is installed from
# (``claude plugin install recusal-gate@recusal``): removing or disabling the plugin, or
# removing the marketplace, which removes the plugin, takes the gate away. Read with a
# protected tool's plugin rule; a name is compared as there, so ``recusal`` holds both.
DEFAULT_PROTECTED_PLUGINS: Tuple[str, ...] = ("recusal-gate", "recusal")
#: The subcommands and options of a protected tool's own program that are refused: the ones
#: that take the tool away or switch it off (``<tool> uninstall``, ``<tool> --disable``).
#: Replace or extend the list on a :class:`ProtectedTool` whose program names them otherwise,
#: or puts them after a word of its own (``"hooks disable"``).
DEFAULT_OFF_SUBCOMMANDS: Tuple[str, ...] = (
    "uninstall",
    "disable",
    "remove",
    "deactivate",
    "unregister",
    "teardown",
    "stop",
    "off",
    "pause",
    "bypass",
    "purge",
    "delete",
    "reset",
)
_TOOL_NAME_LISTS = ("packages", "plugins", "commands", "env_vars", "off_subcommands")


@dataclass(frozen=True)
class ProtectedTool:
    """Another control that runs beside this gate, and the ways to switch it off that are
    refused, so the agent it governs cannot take it away. Its files are protected with
    ``protected_paths``; this names what carries no path. Every list is optional and
    empty by default, and a name is compared without case.

    - ``name``: what the refusal calls the tool.
    - ``packages``: its package names. A package manager's removal of one is refused
      (``npm uninstall``, ``pip uninstall``, ``pipx uninstall``, ``uv remove``,
      ``brew uninstall`` and the like). Installing or upgrading it is not. Compared as
      ``protected_packages`` are: ``-``/``_``/``.`` runs are one separator, and an argument
      that contains the name is refused.
    - ``plugins``: its plugin names in Claude Code and the Codex CLI. ``claude plugin`` or
      ``codex plugin`` with ``uninstall``, ``remove``, ``rm``, ``disable`` or ``delete``
      and the name (or ``--all``) is refused. List a marketplace's name here too if
      removing the marketplace removes the plugin.
    - ``commands``: its own programs. One run as a command word, by any path and through
      ``npx``, ``node``, ``python -m``, ``sudo``, ``env``, ``timeout``, a shell's ``-c``
      and the other words that run a command, is refused where its first word that is no
      option (or the one after an option's value: ``--config f uninstall``) is in
      ``off_subcommands``, or where an option is one of them (``--disable``). A later word
      is not read (``acme-guard test --filter stop`` passes), and neither is anything
      past the first 256 characters after the program's name.
    - ``env_vars``: environment variables it reads. Setting, exporting, unsetting or
      overriding one is refused, in bash, cmd and PowerShell forms; reading one is not.
    - ``off_subcommands``: see :data:`DEFAULT_OFF_SUBCOMMANDS`. An entry may be a few
      words split by one blank (``"hooks disable"``), read as the first words that are no
      options.

    An empty name, or one string where a tuple of names belongs, is an error here, at
    construction."""

    name: str
    packages: Tuple[str, ...] = ()
    plugins: Tuple[str, ...] = ()
    commands: Tuple[str, ...] = ()
    env_vars: Tuple[str, ...] = ()
    off_subcommands: Tuple[str, ...] = DEFAULT_OFF_SUBCOMMANDS

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("a ProtectedTool needs a name")
        for field in _TOOL_NAME_LISTS:
            value = getattr(self, field)
            if isinstance(value, str):
                raise TypeError(
                    f"ProtectedTool.{field} is a tuple of names, not one string: write ({value!r},)"
                )
            names = tuple(value)
            for item in names:
                if not isinstance(item, str):
                    raise TypeError(f"ProtectedTool.{field} holds a name that is no string")
                named = bool(_canon_pkg(item).strip("-"))
                if field == "env_vars":
                    valid = bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", item))
                elif field == "packages":
                    valid = named  # a scope's `@` and `/` are kept
                elif field == "off_subcommands":
                    # one word, or words split by one blank (`hooks disable`), each named
                    valid = bool(re.fullmatch(r"[\w.@+-]+(?: [\w.@+-]+)*", item)) and all(
                        _canon_pkg(word).strip("-") for word in item.split(" ")
                    )
                else:
                    valid = named and bool(re.fullmatch(r"[\w.@+-]+", item))
                if not valid:
                    # an empty name would match every command of its kind
                    raise ValueError(f"ProtectedTool.{field} holds a name it cannot read: {item!r}")
            object.__setattr__(self, field, names)  # a list given is kept as a tuple


@lru_cache(maxsize=32)
def _gate_plugins(plugins: Tuple[str, ...]) -> Optional[ProtectedTool]:
    """The gate's own plugins (``protected_plugins``) as a tool that names only them, read
    by a protected tool's plugin rule; None where there are none. A name it cannot read is
    an error, as in a :class:`ProtectedTool`."""
    return ProtectedTool("recusal", plugins=plugins) if plugins else None


# A non-Bash tool that carries a shell command under one of these keys (an MCP shell, a
# task runner) gets the same command analysis as Bash, so it can't be a second, ungated
# shell. Kept narrow to keys that clearly imply shell execution (low false-positive risk).
DEFAULT_COMMAND_KEYS: FrozenSet[str] = frozenset({"command", "cmd", "shell", "script"})
# Built-in tools that only read; they may reference a protected path freely. Any OTHER
# non-Bash tool (Write/Edit, or an MCP filesystem tool) that touches a protected path is
# refused by the generic kill-switch guard. Names are compared lowercased. ``agent`` is
# Claude Code's subagent tool (``task`` is its former name, kept for older versions):
# spawning a subagent touches no file, and each of the subagent's own tool calls reaches
# the hook separately, so a prompt that mentions a protected path is not a write to it.
DEFAULT_READ_ONLY_TOOLS: FrozenSet[str] = frozenset(
    {
        "read",
        "glob",
        "grep",
        "ls",
        "notebookread",
        "webfetch",
        "websearch",
        "todowrite",
        "task",
        "agent",
    }
)
#: :data:`DEFAULT_READ_ONLY_TOOLS` and the Codex CLI tools that write nothing: its sub-agent
#: tool (the same case as ``agent``), a plan's text, an image shown to the model, a question
#: to the person. The Codex gate passes these; the default list stays main's, so a host
#: whose tool shares one of these names is read as before.
CODEX_READ_ONLY_TOOLS: FrozenSet[str] = DEFAULT_READ_ONLY_TOOLS | frozenset(
    {"spawn_agent", "update_plan", "view_image", "request_user_input"}
)
_WRITE_TOOLS: Tuple[str, ...] = ("Write", "Edit", "MultiEdit", "NotebookEdit")
#: what a tool does to the file it is given, as a refusal of a credential store names it
_TOOL_ACTIONS = {
    "read": "read",
    "write": "write",
    "edit": "edit",
    "multiedit": "edit",
    "notebookedit": "edit",
    "notebookread": "read",
    "grep": "read",
}
#: a word of another tool's name, and what the tool does (`read_text_file`, `move_file`)
_TOOL_WORDS = (
    ("read", "read"),
    ("write", "write"),
    ("edit", "edit"),
    ("copy", "copy"),
    ("move", "move"),
    ("delete", "remove"),
    ("remove", "remove"),
)


def _tool_action(low: str, folders: bool) -> str:
    """What a tool not named in :data:`_TOOL_ACTIONS` does, by a word of its name; a
    tool that gives names is said to list, any other to use."""
    words = re.split(r"[_\W]+", low.rsplit("__", 1)[-1])
    for word, action in _TOOL_WORDS:
        if word in words:
            return action
    return "use" if folders else "list"


def _grep_globs(glob: str) -> List[str]:
    """The globs ``Grep``'s ``glob`` gives the search, as Claude Code passes them to
    ripgrep: split on blanks, then on commas outside a brace group (`*.pub,id_ed25519` is
    two), each a ``--glob``. One that begins with ``!`` only leaves files out, so it keeps
    the search to nothing: where no glob takes names, the folder is searched whole and the
    list is empty (judged as no glob at all)."""
    pieces: List[str] = []
    for word in glob.split():
        if "{" in word and "}" in word:
            pieces.append(word)  # a brace group keeps its commas: `*.{yml,json}`
        else:
            pieces.extend(piece for piece in word.split(",") if piece)
    return [piece for piece in pieces if not piece.startswith("!")]


#: the keys a copy or a move tool names where it puts what it is given (`move_file`'s
#: `destination`), or a download tool where it saves what it fetches (`output_path`): a
#: store there is overwritten, never moved or used
_DESTINATION_KEYS = frozenset(
    {
        "destination", "dest", "dst", "destination_path", "destination_file", "target",
        "target_path", "target_file", "to", "to_path", "new_path", "output", "output_path",
        "output_file", "outfile", "out_file", "out_path", "save_path", "save_to",
        "download_path",
    }
)  # fmt: skip


#: what each operation of a Codex patch does to a file
_PATCH_ACTIONS = {
    "add": "write",
    "update": "edit",
    "delete": "remove",
    "move": "move",
    "onto": "overwrite",  # the name a file is moved to
}


def _norm(cmd: str) -> str:
    return re.sub(r"\s+", " ", cmd).strip().lower()


def _ansi_c_words(cmd: str) -> str:
    """Each bash ``$'...'`` word as the text it makes: ``$'\x2ecodex'`` is ``.codex``."""
    return ANSI_C_WORD.sub(lambda m: ansi_c(m.group(1)), cmd) if "$'" in cmd else cmd


def _char(hex_digits: str) -> str:
    """The character a hex escape names, or nothing for one past Unicode."""
    code = int(hex_digits, 16)
    return chr(code) if code <= 0x10FFFF else ""


def _loose_words(cmd: str, carets: bool = True) -> str:
    r"""``cmd`` with what any shell drops from a word before it reads a wildcard: a
    backslash-newline, PowerShell's backtick escape and its ```u{...}``, fish's ``\xHH``
    and ``\uXXXX``, cmd's ``^`` escape, bash's ``$'...'`` decoded, and quotes. It can only
    add readings: the line as written is read on its own, and so is the line with its
    quotes joined (a ``$'`` inside quotes is literal to bash). ``carets`` False: the ``^``
    is kept, as bash keeps it where it negates a set (``$'.'c[^Q]dex`` is ``.c[^Q]dex``,
    which names ``.codex``; with the ``^`` dropped it is ``.c[Q]dex``, which does not)."""
    s = re.sub(r"\\\r?\n", "", cmd)
    s = re.sub(r"`u\{([0-9a-fA-F]{1,6})\}", lambda m: _char(m.group(1)), s)
    s = re.sub(
        r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))", lambda m: _char(m.group(1) or m.group(2)), s
    )
    s = re.sub(r"`(.)", r"\1", s)
    if carets:
        s = re.sub(r"\^(.)", r"\1", s)
    s = _ansi_c_words(s)
    return s.replace('"', "").replace("'", "")


#: What a shell computes inside a word, after a name character: a variable, a command's
#: output, bash's extglob, zsh's alternation and extended glob, bash's `{a..c}`
#: (`.c${x}?dex`, `.c$()?dex`, `.c@(o)dex`, `.c(o|q)dex`, `.co#dex`, `.c^(q)dex`,
#: `.c[o]dex~x`, `.{a..c}?dex`). A word that starts with one is a name made at run time,
#: left as written.
_COMPUTED_IN_WORD = re.compile(
    r"(?<=[\w.~-])(?:\$\{[^{}\s]{0,256}\}|\$\([^()]{0,256}\)|`[^`]{0,256}`|\$[\w@*#?$!-]+"
    r"|[@+!?*^]\([^()\s]{0,256}\)#{0,2}|\([^()\s|]{0,256}(?:\|[^()\s]{0,256})?\)#{0,2}"
    r"|.#{1,2}|\{[^{}\s,]{0,64}\.\.[^{}\s,]{0,64}\}|~(?!\d)[^\s/\\]{0,256})"
)


@lru_cache(maxsize=64)
def _wide_words(cmd: str) -> str:
    """``cmd`` with its braces expanded (`.c{o,q}d?x`) and each thing a shell computes inside
    a word read as ``*``: a wider pattern, so it can only add the names it matches. Raises
    :class:`_TooManyNames` as :func:`_braced` does."""
    s = cmd
    for _ in range(4 if "{" in s else 0):
        expanded = _braced(s)
        if expanded == s:
            break
        s = expanded
    return _COMPUTED_IN_WORD.sub("*", s)


#: cmd's `for [/d] %x in (set) do body` and bash's `for x in set; do body; done`. An option's
#: value never looks like an option, so a run of options is read in one way only
_CMD_FOR = re.compile(
    r"(?i)\bfor\s+"
    r"(?:/\w{1,8}\s+(?:\"[^\"\n]*\"\s+|(?!%%?\w\s+in\b|/\w{1,8}\s)[^\s\"]+\s+)?)*"
    r"(%%?\w)\s+in\s*\(([^()\n]{0,4096})\)"
    r"\s*do\s+([^\n]{0,4096})"
)
_SH_FOR = re.compile(
    r"\b(?:for|select)\s+(\w+)\s+in\s+([^;\n]{0,4096});\s*do\s+([^\n]{0,4096}?)"
    r"(?:[;&]\s*done\b|$)"
)
#: bash's loop over lines or with a `{ ...; }` body: `for x in set` then `;` or a newline,
#: then `do ... done` or `{ ... }` across lines (`select` too)
_SH_FOR_LINES = re.compile(
    r"\b(?:for|select)\s+(\w+)\s+in\s+([^;\n]{0,4096})(?:;|\n)\s*"
    r"(?:do\b(.{0,4096}?)(?:[;&]|\n)\s*done\b|\{(.{0,4096}?)\})",
    re.DOTALL,
)
#: a quoted string as bash reads one, blank so a `; done` inside it ends no loop: a quote
#: after a backslash is no quote, and in double quotes a backslash escapes the next letter
_SH_QUOTED = re.compile(
    # `$'...'` first: in it a backslash escapes a quote (`$'a\'b'` is one string)
    r"(?<!\\)\$'(?:\\.|[^\\'\n])*'|(?<!\\)'[^'\n]*'|(?<!\\)\"(?:[^\"\\\n]|\\.)*\""
)
#: a quoted string as cmd reads one: double quotes only (`it's` opens nothing in cmd)
_CMD_QUOTED = re.compile(r"\"[^\"\n]*\"")


def _blank(pattern: "re.Pattern[str]", s: str) -> str:
    """``s`` with what ``pattern`` finds read as underscores between its quotes, the same
    length, so a match in it is a span of ``s``."""
    return pattern.sub(lambda q: q.group(0)[0] + "_" * (len(q.group(0)) - 2) + q.group(0)[-1], s)


#: bash's character classes inside `[...]`
_CLASS_TESTS: Dict[str, Callable[[str], bool]] = {
    "alpha": str.isalpha,
    "digit": lambda c: c in "0123456789",
    "alnum": str.isalnum,
    "upper": str.isupper,
    "lower": str.islower,
    "space": str.isspace,
    "blank": lambda c: c in " \t",
    "punct": lambda c: c.isprintable() and not c.isalnum() and not c.isspace(),
    "xdigit": lambda c: c in "0123456789abcdefABCDEF",
    "print": str.isprintable,
    "graph": lambda c: c.isprintable() and not c.isspace(),
    "cntrl": lambda c: ord(c) < 32 or ord(c) == 127,
    "word": lambda c: c.isalnum() or c == "_",
}
#: the longest value a replacing `${f/x/y}` is worked out on; a longer one is refused
_PARAMETER_CHARS = 1024
#: `$'...'`'s escapes that stand for one letter
_ANSI_C = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}  # fmt: skip


def _ansi_c(body: str) -> str:
    """The letters bash's `$'...'` holding ``body`` stands for. Raises
    :class:`_TooManyNames` for an escape giving a byte past ASCII or a control letter
    (`\\xff`, `\\cA`), which bash reads by the locale."""

    def one(m: "re.Match[str]") -> str:
        e = m.group(1)
        if e[0] in "xuU0123456789":
            code = int(e[1:], 16) if e[0] in "xuU" else int(e, 8)
            if e[0] not in "uU" and code > 0x7F:
                raise _TooManyNames
            return chr(code)
        if e[0] == "c":
            raise _TooManyNames
        return _ANSI_C.get(e, "\\" + e)

    return re.sub(
        r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)",
        one,
        body,
        flags=re.DOTALL,
    )


def _quoted_at(text: str, i: int) -> Optional[Tuple[str, int, bool]]:
    """The quoted part of a bash word starting at ``text[i]`` (`'...'`, `"..."`, `$'...'`
    or `$"..."`): its letters, the index after it, and whether it holds an expansion bash
    works out when it runs (a `$` or a backquote in double quotes). None where none starts
    there or nothing closes it."""
    if text.startswith("$'", i):
        j = i + 2
        while j < len(text) and text[j] != "'":
            j += 2 if text[j] == "\\" else 1
        return (_ansi_c(text[i + 2 : j]), j + 1, False) if j < len(text) else None
    if text.startswith('$"', i):
        i += 1
    if text[i : i + 1] == "'":
        close = text.find("'", i + 1)
        return (text[i + 1 : close], close + 1, False) if close > i else None
    if text[i : i + 1] != '"':
        return None
    out, expands, j = [], False, i + 1
    while j < len(text):
        c = text[j]
        if c == "\\" and j + 1 < len(text) and text[j + 1] in '$`"\\\n':
            out.append("" if text[j + 1] == "\n" else text[j + 1])
            j += 2
            continue
        if c == '"':
            return "".join(out), j + 1, expands
        expands = expands or c in "$`"
        out.append(c)
        j += 1
    return None


def _shell_split(text: str) -> List[str]:
    """``text`` split into words where bash splits it, at blanks outside quotes and not
    escaped, each word as written (`".co dex" b\\ c` is `".co dex"` and `b\\ c`)."""
    words, word, j = [], "", 0
    while j < len(text):
        c = text[j]
        quoted = _quoted_at(text, j) if c in "$'\"" else None
        if quoted is not None:
            word += text[j : quoted[1]]
            j = quoted[1]
        elif c == "\\":
            word += text[j : j + 2]
            j += 2
        elif c in " \t\n":
            if word:
                words.append(word)
            word = ""
            j += 1
        else:
            word += c
            j += 1
    return words + [word] if word else words


def _shell_value(word: str) -> Optional[str]:
    """The letters bash makes of a word that names no expansion, its quotes and escapes
    gone (`'.co dex'`, `.co\\ dex` and `$'.co dex'` are all `.co dex`); None where it holds
    an expansion or a word bash works out when it runs."""
    out, j = [], 0
    while j < len(word):
        c = word[j]
        quoted = _quoted_at(word, j) if c in "$'\"" else None
        if quoted is not None:
            if quoted[2]:
                return None
            out.append(quoted[0])
            j = quoted[1]
        elif c in "$`":
            return None
        elif c == "\\" and j + 1 < len(word):
            out.append("" if word[j + 1] == "\n" else word[j + 1])
            j += 2
        else:
            out.append(c)
            j += 1
    return "".join(out)


def _in_range(ch: str, lo: str, hi: str, collation: bool) -> bool:
    """Whether bash 5.2 holds ``ch`` in the range ``lo``-``hi`` (ends ASCII). A letter past
    U+00FF bash compares by the locale's collation whatever its options, so the line is
    refused (:class:`_TooManyNames`). ``collation``: the line may turn `globasciiranges`
    off, and bash may compare by the locale (`a A b B ...`): refused where the two orders
    answer differently (`B` in `[a-c]`)."""
    if ord(ch) > 0xFF:
        raise _TooManyNames
    inside = lo <= ch <= hi
    if not collation:
        return inside
    if not ch.isascii():
        raise _TooManyNames
    if lo.isdigit() and hi.isdigit():
        return inside
    if lo.isalpha() and hi.isalpha():
        if ch.isalpha():

            def key(x: str) -> Tuple[str, bool]:
                return x.lower(), x.isupper()

            if (key(lo) <= key(ch) <= key(hi)) != inside:
                raise _TooManyNames
        elif inside:
            # a sign between two letters by code (`_` in `[A-z]`), before them by the locale
            raise _TooManyNames
        return inside
    raise _TooManyNames


def _fold(ch: str) -> str:
    """One letter as bash's `nocasematch` compares it: lowered, a letter for a letter."""
    return _bash_case(ch, False)


def _class_member(known: Callable[[str], bool]) -> Callable[[str, str], bool]:
    """A set's class member: tested on the letter as written (bash 5.2 with `nocasematch`)."""

    def test(ch: str, low: str) -> bool:
        return known(ch)

    return test


def _range_member(lo: str, hi: str, collation: bool) -> Callable[[str, str], bool]:
    """A set's range member: tested on the letter as folded (see :func:`_in_range`)."""

    def test(ch: str, low: str) -> bool:
        return _in_range(low, lo, hi, collation)

    return test


def _letter_member(c: str) -> Callable[[str, str], bool]:
    """A set's single-letter member: compared with the letter as folded."""

    def test(ch: str, low: str) -> bool:
        return low == c

    return test


def _bracket(
    pattern: str,
    i: int,
    replacing: bool = False,
    fold: bool = False,
    collation: bool = False,
) -> Tuple[Optional[Callable[[str], bool]], int]:
    """bash's `[...]` starting at ``pattern[i]``: the test it makes of one letter and the
    index after its `]`, or (None, i) where no `]` closes it. ``fold``: `nocasematch`, the
    letter and each single member or range lowered before they are compared (so `[^x]`
    does not hold `X`), a class tested on the letter as written (`[[:lower:]]` holds `c`,
    not `C`), as in bash 5.2; ``collation`` as :func:`_in_range` reads it. Raises :class:`_TooManyNames`, refusing the line, where bash 5.2 reads the set in
    ways no one rule gives: `[!]...` in a replacing form (`${f/[!]x]/Y}` matches nowhere,
    `${f/[!]x]*/Y}` everywhere), and a `[` in the set other than a named class (`[=c=]`,
    `[.c.]`, a range to a `[`)."""
    j = i + 1
    negate = j < len(pattern) and pattern[j] in "!^"
    j += negate
    if negate and replacing and pattern[j : j + 1] == "]":
        raise _TooManyNames
    tests: List[Callable[[str, str], bool]] = []
    first = True
    lower = _fold if fold else (lambda x: x)
    while j < len(pattern):
        c = pattern[j]
        if c == "]" and not first:

            def test(
                ch: str, tests: List[Callable[[str, str], bool]] = tests, negate: bool = negate
            ) -> bool:
                low = lower(ch)
                return any(t(ch, low) for t in tests) != negate

            return test, j + 1
        first = False
        cls = re.match(r"\[:(\w+):\]", pattern[j:])
        if cls:
            # a class bash does not know (`[[:Alpha:]]`) matches nothing, as in bash 5.2
            known = _CLASS_TESTS.get(cls.group(1), lambda ch: False)
            tests.append(_class_member(known))
            j += cls.end()
            continue
        if pattern[j : j + 2] in ("[=", "[.", "[:"):
            # an equivalence class, a collating element, an unknown class
            # (`[[=b=]]\ac]`, `[]-[.b.]]`): refused rather than read one way
            raise _TooManyNames
        if c == "\\" and j + 1 < len(pattern):
            j += 1
            c = pattern[j]
        if j + 2 < len(pattern) and pattern[j + 1] == "-" and pattern[j + 2] != "]":
            hi = pattern[j + 2]
            if hi == "\\" and j + 3 < len(pattern):
                hi = pattern[j + 3]
                j += 1
            if "[" in (c, hi) or not (c.isascii() and hi.isascii()):
                # a range to or from a `[`, or past ASCII, where bash compares letters by
                # the locale's collation (`[ǅ-z]` holds `Q`): refused rather than read one way
                raise _TooManyNames
            tests.append(_range_member(lower(c), lower(hi), collation))
            j += 3
            continue
        tests.append(_letter_member(lower(c)))
        j += 1
    return None, i


def _glob_tokens(
    pattern: str, replacing: bool = False, fold: bool = False, collation: bool = False
) -> List[Optional[Callable[[str], bool]]]:
    """A bash pattern (`*`, `?`, `[...]` with its classes, a backslash escape, a quoted part
    `'...'`, `"..."`, `$'...'` or `$"..."` matched as its letters) as a list of letter tests,
    None for a `*` (runs of `*` read as one); ``replacing`` for a `${f/x/y}` pattern, and
    ``fold`` and ``collation``, as :func:`_bracket` reads them."""
    out: List[Optional[Callable[[str], bool]]] = []
    lower = _fold if fold else (lambda x: x)

    def letter(c: str) -> Callable[[str], bool]:
        want = lower(c)

        def test(ch: str) -> bool:
            return lower(ch) == want

        return test

    i = 0
    while i < len(pattern):
        c = pattern[i]
        quoted = _quoted_at(pattern, i) if c in "$'\"" else None
        if c == "*":
            if not out or out[-1] is not None:
                out.append(None)
            i += 1
        elif c == "?":
            out.append(lambda ch: True)
            i += 1
        elif c == "[":
            test, after = _bracket(pattern, i, replacing, fold, collation)
            if test is None and replacing:
                # a `[` no `]` closes, in a replacing form: bash 5.2 reads it differently
                # from form to form (`${f/%[*/}` keeps `[bc`); refused rather than read one way
                raise _TooManyNames
            if test is None:
                out.append(letter("["))
                i += 1
            else:
                out.append(test)
                i = after
        elif quoted is not None:
            # a quoted part matches its letters as they are (`${f//"*"/o}`, `${f//$'?'/}`)
            out += [letter(q) for q in quoted[0]]
            i = quoted[1]
        else:
            if c == "\\" and i + 1 < len(pattern):
                i += 1
                c = pattern[i]
            out.append(letter(c))
            i += 1
    return out


def _glob_ends(
    tokens: List[Optional[Callable[[str], bool]]], value: str, start: int = 0
) -> List[int]:
    """Every ``end`` such that ``value[start:end]`` matches ``tokens`` whole, in one pass over
    ``value`` with every place in the pattern held at once (no backtracking, so the time is
    the value's length times the pattern's, whatever its stars)."""
    stars = sum(1 << k for k, t in enumerate(tokens) if t is None)
    final = 1 << len(tokens)
    accepts: Dict[str, int] = {}

    def accept(ch: str) -> int:
        if ch not in accepts:
            accepts[ch] = sum(1 << k for k, t in enumerate(tokens) if t is not None and t(ch))
        return accepts[ch]

    state = 1 | ((1 & stars) << 1)
    ends = [start] if state & final else []
    for j in range(start, len(value)):
        state = ((state & accept(value[j])) << 1) | (state & stars)
        state |= (state & stars) << 1
        if not state:
            break
        if state & final:
            ends.append(j + 1)
    return ends


def _bash_case(ch: str, up: bool) -> str:
    """One letter in the other case as bash does it, a letter for a letter (`İ` lowers to
    `i`, `ß` stays `ß`), where Python may give two."""
    changed = ch.upper() if up else ch.lower()
    if len(changed) == 1:
        return changed
    return changed[0] if not up and changed[0].isascii() else ch


def _bash_replacement(rep: str, matched: str) -> str:
    """bash 5.2's replacement word: `&` the text matched, a backslash the next letter as it
    is, a quoted part its letters as they are (`"&"` is `&`), the quotes gone."""
    out, i = [], 0
    while i < len(rep):
        c = rep[i]
        quoted = _quoted_at(rep, i) if c in "$'\"" else None
        if quoted is not None:
            out.append(quoted[0])
            i = quoted[1] - 1
        elif c == "\\" and i + 1 < len(rep):
            i += 1
            out.append(rep[i])
        else:
            out.append(matched if c == "&" else c)
        i += 1
    return "".join(out)


#: bash's default forms, after the name: `:-`, `-`, `:=`, `=`, `:?`, `?`, `:+` and `+`
_DEFAULT_OP = r"(:?)([-=?+])"
#: a default form up to its word, on any name: a variable (`${u:-`, `${a[0]:-`, `${!u:-`),
#: a positional parameter (`${1:-`) or a special one (`${@:-`, `${!:-`)
_DEFAULT_FORM = re.compile(r"\$\{!?(\w+(?:\[[^\]\[{}\s]*\])?|[@*#?$!-])" + _DEFAULT_OP)

#: a bash pattern part only `extglob` reads (`+(x)`, `@(a|b)`, `!(x)`)
_EXTGLOB_PART = re.compile(r"[?*+@!]\(")
#: a pattern's text: an escape, a quoted part, or a letter that is not `/`
_PATTERN_TEXT = r"(?:\\.|\$'(?:\\.|[^\\'])*'|\$?\"(?:\\.|[^\\\"])*\"|'[^']*'|[^\\/])*\\?"


def _bash_parameter(
    value: str,
    op: str,
    deadline: float = float("inf"),
    no_case: bool = False,
    ascii_ranges: bool = True,
) -> str:
    """bash's `${f<op>}` worked out for ``f`` = ``value``: `#` and `##` (shortest and longest
    prefix off), `%` and `%%` (suffix off), `/x/y`, `//x/y`, `/#x/y` and `/%x/y` (replace, the
    pattern ended by a `/` not escaped or quoted, `&` in the replacement the text matched),
    `^`, `^^`, `,`, `,,`, `~` and `~~` with or without a pattern, `@U`, `@u`, `@L` and `@Q`,
    `:n` and `:n:m` (a slice; `: -n` and `:(-n)` from the end), and the default forms (`:-x`,
    `-x`, `:=x`, `:?x` read the value, `:+x` and `+x` the word). Any other: the value.
    ``no_case``: read as bash reads it with `nocasematch` set, which makes the replacing
    forms ignore case; ``ascii_ranges`` False: the line may turn `globasciiranges` off (see
    :func:`_in_range`). A pattern is matched without backtracking. Raises
    :class:`_TooManyNames`, refusing the line, for a replacing form on a value past
    ``_PARAMETER_CHARS`` or past ``deadline``, and for a pattern bash reads in ways no one
    rule gives: an `extglob` part, and those :func:`_bracket` and :func:`_in_range` name."""
    collation = not ascii_ranges
    if re.match(r"(##?|%%?|//?|/#|/%|\^\^?|,,?|~~?)", op):
        body = re.sub(r"^(##?|%%?|//|/#|/%|/|\^\^|\^|,,|,|~~|~)", "", op)
        if _EXTGLOB_PART.search(body):
            raise _TooManyNames
    m = re.fullmatch(r"(##?|%%?)(.*)", op, re.DOTALL)
    if m:
        kind, pat = m.groups()
        if kind[0] == "#":
            ends = _glob_ends(_glob_tokens(pat, collation=collation), value)
            if not ends:
                return value
            return value[(min(ends) if kind == "#" else max(ends)) :]
        # a suffix is a prefix of the value read backwards, matched by the pattern backwards
        cuts = _glob_ends(_glob_tokens(pat, collation=collation)[::-1], value[::-1])
        if not cuts:
            return value
        return value[: len(value) - (min(cuts) if kind == "%" else max(cuts))]
    # after `//` a pattern may start with `/` (`${f////x}` puts `x` for each `/`)
    m = re.fullmatch(r"(//)(/?" + _PATTERN_TEXT + r")(?:/(.*))?", op, re.DOTALL) or re.fullmatch(
        r"(/#|/%|/)(" + _PATTERN_TEXT + r")(?:/(.*))?", op, re.DOTALL
    )
    if m:
        kind, pat, rep = m.group(1), m.group(2), m.group(3) or ""
        if pat.startswith("*") and pat.endswith("\\*"):
            # `*...\*`: bash 5.2 matches it only where the match runs to the value's end
            # (`${f//*\*/x}` keeps `C_*!![`), a rule of its own; the line is refused
            raise _TooManyNames
        tokens = _glob_tokens(pat, replacing=True, fold=no_case, collation=collation)
        if kind == "/#":
            ends = _glob_ends(tokens, value)
            if not ends:
                return value
            return _bash_replacement(rep, value[: max(ends)]) + value[max(ends) :]
        if kind == "/%":
            cuts = _glob_ends(tokens[::-1], value[::-1])
            if not cuts:
                return value
            at = len(value) - max(cuts)
            return value[:at] + _bash_replacement(rep, value[at:])
        if not pat:
            return value
        if len(value) > _PARAMETER_CHARS:
            raise _TooManyNames
        if not value:
            return _bash_replacement(rep, "") if _glob_ends(tokens, "") else value
        out, i = [], 0
        while i < len(value):
            if time.monotonic() > deadline:
                raise _TooManyNames
            ends = _glob_ends(tokens, value, i)
            if ends and max(ends) > i:
                out.append(_bash_replacement(rep, value[i : max(ends)]))
                i = max(ends)
                if kind == "/":
                    return "".join(out) + value[i:]
            else:
                out.append(value[i])
                i += 1
        return "".join(out)
    m = re.fullmatch(r"(\^\^|\^|,,|,|~~|~)(.*)", op, re.DOTALL)
    if m:
        kind, pat = m.groups()
        tokens = _glob_tokens(pat, collation=collation)

        def changed(ch: str) -> str:
            if pat and 1 not in _glob_ends(tokens, ch):
                return ch
            up = kind[0] == "^" or (kind[0] == "~" and not ch.isupper())
            return _bash_case(ch, up)

        if len(kind) == 2:
            return "".join(changed(ch) for ch in value)
        return changed(value[:1]) + value[1:] if value else value
    if op in ("@U", "@L"):
        return "".join(_bash_case(ch, op == "@U") for ch in value)
    if op == "@u":
        return _bash_case(value[:1], True) + value[1:] if value else value
    if op == "@Q":
        return "'" + value.replace("'", "'\\''") + "'"
    m = re.fullmatch(_DEFAULT_OP + r"(.*)", op, re.DOTALL)
    if m:
        # with a colon an empty value counts as unset: `:-x` gives the word, `:+x` nothing
        unset = bool(m.group(1)) and not value
        if m.group(2) == "+":
            return "" if unset else m.group(3)
        return m.group(3) if unset else value
    number = r"\s*\(?\s*(-?\d{1,6})\s*\)?\s*"
    m = re.fullmatch(":" + number + "(?::" + number + ")?", op)
    if m:
        start = int(m.group(1))
        if start < 0:
            start += len(value)
            if start < 0:
                return ""
        part = value[start:]
        if m.group(2) is None:
            return part
        length = int(m.group(2))
        return part[:length] if length >= 0 else part[: max(len(part) + length, 0)]
    return value


def _form_end(s: str, i: int, quotes: bool) -> int:
    """The index of the `}` that closes a `${...}` whose word starts at ``s[i]``, or -1
    where none does: a `${` inside the word opens another, a backslash escapes the next
    letter, and, with ``quotes``, a `}` inside `'...'`, `"..."` or `$'...'` closes
    nothing (nor does any `}` after a quote nothing closes)."""
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif s.startswith("${", i):
            depth += 1
            i += 2
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
            i += 1
        elif quotes and c in "'\"":
            escapes = c == '"' or s[i - 1 : i] == "$"  # `'...'` holds no escape
            j = i + 1
            while j < n and s[j] != c:
                j += 2 if escapes and s[j] == "\\" else 1
            i = j + 1
        else:
            i += 1
    return -1


def _default_words(cmd: str) -> List[str]:
    """``cmd`` read again with each default form that can give its word read as that word:
    `${u:-w}`, `${u-w}`, `${u:=w}` and `${u=w}` (the word when ``u`` is unset, as a name
    the line never sets is) and `${u:+w}` and `${u+w}` (the word when it is set). What
    ``u`` holds when bash runs the line is not known to the gate, so the word is read where
    the form stood, quotes and all, and the line that makes is judged whole, as any line
    is: `> ./${u:-.codex}/hooks.json` is also `> ./.codex/hooks.json`. A form inside a
    word is read in turn. `${u:=w}` and `${u=w}` also set ``u``, so `$u` and `${u}`
    anywhere else in the line are read as the word too (`: ${u:=.codex}; > $u/hooks.json`).
    `${u:?w}` and `${u?w}` are left as written: their word is an error's text, never the
    value. The word is found twice, once with a `}` inside quotes closing nothing and once
    with quotes as letters (in double quotes bash reads a `'` as one); each reading that
    differs from ``cmd`` is returned, none where the line holds no such form. A reading
    that outgrows the length limit is returned as it stands and refused as too long.
    Raises :class:`_TooManyNames`, refusing the line, past ``_LOOP_STEPS`` forms."""
    if "${" not in cmd:
        return []
    out: Dict[str, None] = {}
    for quotes in (True, False):
        s, at, steps = cmd, 0, 0
        while len(s) <= _MAX_CMD_LEN:
            m = _DEFAULT_FORM.search(s, at)
            if m is None:
                break
            end = _form_end(s, m.end(), quotes)
            if m.group(3) == "?" or end < 0:
                at = m.start() + 2
                continue
            steps += 1
            if steps > _LOOP_STEPS:
                raise _TooManyNames
            word = s[m.end() : end]
            before, after = s[: m.start()], s[end + 1 :]
            if m.group(3) == "=" and re.fullmatch(r"[A-Za-z_]\w*", m.group(1)):
                # never inside the word itself: each form it holds lay inside this one, so
                # the forms left grow shallower and the reading ends
                named = re.compile(r"\$\{" + m.group(1) + r"\}|\$" + m.group(1) + r"(?!\w)")
                before = named.sub(lambda _: word, before)
                after = named.sub(lambda _: word, after)
            s = before + word + after
            at = 0  # from the start: the word, and each place it was put, may hold a form
        if s != cmd:
            out[s] = None
    return list(out)


#: the most copies of a line its loops are read into, all its loops and readings together
#: (a loop of 300 items, or two nested loops of 20, is refused rather than read in part)
_LOOP_ITEMS = 256
#: the most letters of those copies, and of a line read as PowerShell, kept for the second
#: reader of a line's stores (:data:`_STORE_READERS`): past it each makes its own
_MADE_LETTERS = 8_000_000
#: the most letters of the texts a line is read into as PowerShell, kept with what each was
#: read as, for the next of the line's copies that holds the same text
_READ_LETTERS = 2_000_000
#: the most loops expanded on the way to those copies (sequential loops of one item each)
_LOOP_STEPS = 4 * _LOOP_ITEMS
#: cmd's `/r` and the folder it walks, when one is named (`for /r .. %f in ...`)
_CMD_FOR_ROOT = re.compile(r"(?i)\bfor\s+(?:/\w{1,8}\s+)*?/r\s+(?!%%?\w\s+in\b)(\S+)\s")


def _loop_words(
    cmd: str, deadline: float = float("inf"), counts: Optional[List[int]] = None
) -> List[str]:
    """``cmd`` once for each item of each `for` loop's set, the whole loop replaced by its
    body with the loop's variable replaced by that item, the rest of the line kept beside
    it (`for /d %d in (.c?dex y) do cd %d & copy x hooks.json` reads as `cd .c?dex & copy x
    hooks.json` and `cd y & copy x hooks.json`); loops inside a body and loops after it read
    in turn, a loop over nothing read as gone: cmd's `%d`, its `%~d` and `%~nxd` forms, a
    set split where cmd splits it (blanks, `,`, `;`, `=`) and `/r`'s walk as `**/` below the
    folder it names; bash's `$d`, `${d}` and `${d...}`, `select` as `for`, and bodies over
    lines or in braces, ended by `;`, `&` or a newline before `done`, never inside quotes.
    ``counts`` (copies made, loops expanded) may be shared between calls. Raises
    :class:`_TooManyNames` past ``_LOOP_ITEMS`` copies, ``_LOOP_STEPS`` loops or
    ``deadline``; ``[cmd]`` when it holds no loop."""

    def first_loop(s: str) -> Optional[Tuple[int, int, List[str], "re.Pattern[str]", str]]:
        found: List[Tuple[int, int, List[str], "re.Pattern[str]", str]] = []
        # found in the line with its quoted strings blank, as each shell reads quotes, and
        # read from the line itself
        m = _CMD_FOR.search(_blank(_CMD_QUOTED, s))
        if m:
            var, body = m.group(1), s[m.start(3) : m.end(3)]
            items = [i for i in re.split(r"[\s,;=]+", s[m.start(2) : m.end(2)]) if i]
            if re.match(r"(?i)\bfor\s+(?:/\w{1,8}\s+)*?/r\b", m.group(0)):
                # cmd matches each item in every folder of the walk: `**/` below the root
                root = _CMD_FOR_ROOT.match(s[m.start() : m.end()])
                named = root.group(1) if root else ""
                if named.lower() in ("%cd%", "%__cd__%"):
                    named = "."
                under = named.rstrip("\\/") + "/" if named else ""
                items = [i if re.match(r"[\\/]|\w:", i) else under + "**/" + i for i in items]
            # the forms cmd has are 16 letters at most; more are read where those find no name
            spelled = re.compile(
                re.escape(var[:-1])
                + r"(?:~(?:[a-zA-Z$:]{0,16}|[a-zA-Z$:]{17,}))?"
                + re.escape(var[-1])
            )
            found.append((m.start(), m.end(), items, spelled, body))
        blank = _blank(_SH_QUOTED, s)
        for pattern in (_SH_FOR, _SH_FOR_LINES):
            m = pattern.search(blank)
            if m:
                var = m.group(1)
                at = 3 if m.group(3) is not None else 4
                body = s[m.start(at) : m.end(at)] if m.group(at) is not None else ""
                spelled = re.compile(r"\$\{" + var + r"([^{}]*)\}|\$" + var + r"\b")
                items = _shell_split(s[m.start(2) : m.end(2)])
                found.append((m.start(), m.end(), items, spelled, body))
        return min(found, key=lambda f: f[0]) if found else None

    # a line that may run `shopt` (its name spelled with quotes, escapes, braces or an
    # expansion taken out) may turn `globasciiranges` off; `nocasematch` may be set by the
    # line in any spelling or by the shell's own startup files, so both readings are made
    squashed = re.sub(r"\$\{[^}]*\}|\$\([^)]*\)|`[^`]*`|\$\w+", "", cmd)
    ascii_ranges = not re.search(r"shopt|bashopts", re.sub(r"[\\'\"{},]", "", squashed), re.I)

    def put(spelled: "re.Pattern[str]", item: str, body: str) -> List[str]:
        # bash's `${f%x}`, `${f/x/y}` and the rest worked out on the item, its quotes and
        # escapes gone as bash removes them ('.c*dex' is the letters .c*dex), once as bash
        # matches by default and once with `nocasematch`; cmd's `%~d` and a plain `$f` are
        # the item itself
        value = _shell_value(item)
        if value is None:
            value = re.sub(
                r"'([^']*)'|\"([^\"]*)\"", lambda q: q.group(1) or q.group(2) or "", item
            )
        readings = [
            spelled.sub(
                lambda m: (
                    _bash_parameter(value, m.group(1), deadline, no_case, ascii_ranges)
                    if m.groups() and m.group(1)
                    else item
                ),
                body,
            )
            for no_case in (False, True)
        ]
        return list(dict.fromkeys(readings))

    def readings(s: str) -> Optional[Tuple[int, int, List[str]]]:
        loop = first_loop(s)
        if loop is None:
            return None
        start, end, items, spelled, body = loop
        # a loop over nothing runs its body never, but where it ends is not always plain
        # (cmd's runs to the end of the line, and may hold the next loop): its body is
        # read once, the variable empty, so nothing after it is lost
        return start, end, [r for i in items or [""] for r in put(spelled, i, body)]

    return _loop_copies(cmd, readings, deadline, counts)


def _loop_copies(
    cmd: str,
    first_loop: Callable[[str], Optional[Tuple[int, int, List[str]]]],
    deadline: float = float("inf"),
    counts: Optional[List[int]] = None,
    most: int = _LOOP_ITEMS,
) -> List[str]:
    """``cmd`` with every loop read out, whatever shell's loops ``first_loop`` finds: it
    gives a line's first loop as where it starts, where it ends and each text to read in
    its place (one for each item), or None for a line with none left. Each copy is read
    for its next loop in turn. ``counts`` (copies made, loops expanded) may be shared
    between calls. Raises :class:`_TooManyNames` past ``most`` copies, ``_LOOP_STEPS``
    loops or a copy longer than a line may be, and :class:`_TooLate`, one of them, past
    ``deadline``; ``[cmd]`` when it holds no loop."""
    counts = counts if counts is not None else [0, 0]
    out: Dict[str, None] = {}
    todo = [cmd]
    while todo:
        s = todo.pop(0)
        loop = first_loop(s)
        if loop is None:
            if s not in out:
                out[s] = None
                counts[0] += 1
        else:
            start, end, copies = loop
            counts[1] += 1
            todo += [s[:start] + reading + s[end:] for reading in copies]
            if counts[1] > _LOOP_STEPS or len(todo) > most:
                raise _TooManyNames
            if any(len(t) > _MAX_CMD_LEN for t in todo):
                # an item put in a body that names it many times: a copy past the length
                # limit is refused, never read (its readings would grow with its length)
                raise _TooManyNames
            if time.monotonic() > deadline:
                raise _TooLate
        if counts[0] > most:
            raise _TooManyNames
    return list(out)


#: how deep commands are followed inside a line's texts, and how many letters are looked at
#: for one line: past either the line is refused as more than the gate reads
_TEXT_DEPTH = 24
_TEXT_STEPS = 64 * _MAX_CMD_LEN
#: the letters looked at between two looks at the call's clock
_TEXT_LOOK = 4096
#: what opens a here-document: ``<<EOF``, ``<<-EOF``, ``<<'EOF'``, ``<<"EOF"``, ``<<\EOF``
_BODY_OPENS = re.compile(r"(?<!<)<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([\w.-]+))")
#: a command that only writes out the here-document it is given, so the body is a text
_WRITES_BODY = re.compile(r"\s*(?:sudo\s+)?(?:cat|tee)\b[^\n|(]*(?:\n|$)")
#: where bash knows ``case`` and ``esac`` as its own words: where a command may begin
_CASE_WORD = re.compile(r"(?:^|[;&|(){\n]|\b(?:in|do|then|else|elif|if|while|until))[ \t]*$")
#: the words a command may stand after, and then the names it is given for itself
_LEADS = re.compile(
    r"\s*(?:(?:if|then|elif|else|while|until|do|!|time(?:\s+-p)?|coproc"
    r"|(?:function\s+[\w.:-]+\s*)?\{)\s+)*"
)
_NAMES = re.compile(r"(?:[A-Za-z_]\w*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s'\"])*\s+)*")
#: a line of the `Bash` tool that may be PowerShell's: it sets `$a = ` where a statement
#: begins (`[ $a = x ]` only compares)
_PS_SETS = re.compile(r"(?:^|[;&|({\n\]=>,])[ \t]*\$\{?\w[\w:]*\}?[ \t]*\+?=(?!=)")
#: a text in double quotes, and the names in one
_TEXT_IN_TWO = re.compile(r"\"((?:\\.|[^\"\\])*)\"", re.DOTALL)
_NAME_IN_TEXT = re.compile(r"(\$(?:(?:\w+:)?\w+|\{[\w:]+\}))")
#: letters that are the same to the shell in quotes and without
_PLAIN = re.compile(r"[\w./:@%+,-]*")
#: the end of a command
_ENDS = re.compile(r"[ \t]*(?:[;&|)\n]|$)")
#: the full stop of a sentence, after a command in backticks (``Set `a` = `b`.``), and in a
#: text in double quotes (``"**Use `a`.**"``), where no wildcard is one
_STOP = re.compile(r"\.+(?:[\s;&|)]|$)")
_STOP_IN_TEXT = re.compile(r"\.+(?![\w./$`\\-])")


class _InStep:
    """A line written back so that :func:`recusal._credentials._lex` splits it where the
    shell does, the same to the shell but for the letters named here. That reader knows no
    escaped quote outside quotes (``it\'s``; written ``it_s``) or in ``$'...'``, no comment
    after a command, no here-document and no here-string (left out, but for the body of a
    here-document that a program is given, whose lines stand as commands), and it takes the
    word after ``A= `` for its value (written ``A='' ``), so the file after it is the
    program's name there: ``A= cat ~/.npmrc`` names the store without this and
    ``A= cat ../.npmrc`` does not.

    A command in backticks is written ``$( )`` in the places :meth:`ticks` names. A command in
    double quotes that a name is given (``a="$(cat f)"``) is read in this line as in the line
    as written: nothing is added for it.

    ONE RULE: where this is not sure where a text or a command ends, it reads on and gives
    what it finds; it never leaves it out. A reading too many refuses a line that spells a
    store, a reading too few lets one through. So a quote that never closes is left out and
    the rest is read; a command that never closes goes on to the end.

    Each text inside another has its quotes escaped once more, so what is written doubles at
    each: every part is held to the length a line may have (:meth:`within`).

    ``shell``: read as bash's line, else as PowerShell's (a backtick escapes, a backslash
    does not). ``differs``: the line holds what the reader would miscount."""

    def __init__(self, line: str, shell: bool):
        self.shell = shell
        self.differs = False
        self.steps = 0
        self.written = self.read(line, 0, "", 0)[0]

    def look(self, depth: int, letters: int = 1) -> None:
        before, self.steps = self.steps, self.steps + letters
        if depth > _TEXT_DEPTH or self.steps > _TEXT_STEPS:
            raise _TooManyNames
        if before // _TEXT_LOOK != self.steps // _TEXT_LOOK:
            _judging_in_time()

    @staticmethod
    def within(parts: List[str]) -> str:
        """``parts``, what is written back of a command or a text, as one: counted before it
        is made and before the text around it writes it again. More than a line may be long is
        more than the readers of stores read (:func:`_powershell_words`, and
        :data:`recusal._credentials.MAX_WORD`): the line is refused as unread."""
        if sum(map(len, parts)) > _MAX_CMD_LEN:
            raise _TooManyNames
        return "".join(parts)

    def miscounts(self, text: str) -> None:
        """A part of the line that is no text to the reader: it miscounts a quote in it, and
        takes a ``${`` in it for open."""
        self.differs = self.differs or any(mark in text for mark in ("'", '"', "${"))

    def read(
        self, s: str, start: int, close: str, depth: int, body: bool = False
    ) -> Tuple[str, int]:
        """The commands from ``start`` to the ``close`` that ends them (``)``), or to the end
        of ``s``, written back; and the place after them. ``body``: a here-document's."""
        inside = depth > 0 and not body  # in a command that another one holds
        out: List[str] = []
        i = begins = start  # ``begins``: the simple command being read
        place = 0  # where that command begins in ``out``
        opened = braces = cases = 0
        value = -1  # what a name is given: how many brackets were open there, else -1
        goes_on: Optional[bool] = None  # after an escape: whether a word begins there
        bodies: List[Tuple[str, bool, bool]] = []
        while i < len(s):
            self.look(depth)
            ch = s[i]
            # a word begins here: not after an escaped blank, and after an escaped line end
            # where one began before it
            word = i == start or s[i - 1] in " \t\n;&|()" if goes_on is None else goes_on
            goes_on = None
            opens = _BODY_OPENS.match(s, i)
            if ch == ("\\" if self.shell else "`"):
                after = s[i + 1 : i + 2]
                self.miscounts(after)
                self.differs = self.differs or after == "\n"
                goes_on = word and after == "\n"
                # an escaped quote is a letter; an escaped line end goes on with the line
                out.append({"'": "_", '"': "_", "\n": ""}.get(after, ch + after))
                i += 2
            elif ch == "'" or (self.shell and s.startswith("$'", i)):
                piece, i = self.single(s, i)
                out.append(piece)
            elif ch == '"':
                held, end = self.text(s, i + 1, depth)
                if end < 0:
                    self.differs = True
                    i += 1
                    continue
                quote = '"'
                if not self.shell and held.endswith("\\"):
                    # `"src\"`: a folder's end to PowerShell, an escaped quote to the reader
                    self.differs = True
                    if any(mark in held for mark in "$`'"):
                        held += "\\" * (len(held) - len(held.rstrip("\\")))
                    else:
                        quote = "'"
                out.append(quote + held + quote)
                i = end + 1
            elif ch == "`":
                ran, i = self.ticks(s, i, depth, False, value >= 0 or inside)
                out.append(ran or "")
            elif s.startswith("$(", i):
                piece, i = self.read(s, i + 2, ")", depth + 1)
                out.append(f"$({piece})")
            elif ch == "#" and word and not braces and (not depth or s.find("\n", i) >= 0):
                # a comment, not the `#` of `${a/ #/b}`. One in a text's command, with no
                # line after it, would leave the text open: read on there
                end = s.find("\n", i)
                end = end if end >= 0 else len(s)
                self.miscounts(s[i:end])
                i = end
            elif not self.shell and s.startswith("<#", i):
                end = s.find("#>", i)
                self.miscounts(s[i:end])
                i = end + 2 if end >= 0 else i + 2
            elif not self.shell and s[i : i + 2] in ("@'", '@"') and f"\n{s[i + 1]}@" in s[i:]:
                end = s.index(f"\n{s[i + 1]}@", i)
                self.miscounts(s[i + 2 : end])
                out.append("''")
                i = end + 3
            elif opens:
                name = opens.group(2) or opens.group(3) or opens.group(4)
                bodies.append((name, bool(opens.group(1)), bool(_WRITES_BODY.match(s, begins))))
                i = opens.end()
            elif ch == "\n" and bodies:
                i += 1
                for name, dash, written in bodies:
                    ends = re.compile(("^\t*" if dash else "^") + re.escape(name) + "$", re.M)
                    last = ends.search(s, i)
                    if last is None:
                        break  # it never ends: the lines after it are read as commands
                    text, i = s[i : last.start()], last.end()
                    self.miscounts(text)
                    if not written:
                        out += ["\n", self.read(text, 0, "", depth + 1, True)[0]]
                out.append("\n")
                bodies, begins, place, value = [], i, len(out), -1
            else:
                if self.shell and word and s[i : i + 4] in ("case", "esac"):
                    if not s[i + 4 : i + 5].isalnum() and _CASE_WORD.search(
                        s[max(start, i - 12) : i]
                    ):
                        cases = cases + 1 if ch == "c" else max(cases - 1, 0)
                if ch == "{" and (braces or s[i - 1 : i] == "$"):
                    braces += 1
                elif ch == "}" and braces:
                    braces -= 1
                elif ch == "(":
                    opened += 1
                elif ch == ")" and opened:
                    opened -= 1
                elif ch == ")" and close and not braces:
                    if not cases:
                        return self.within(out), i + 1
                    ch = ";"  # a pattern's end: to the reader it would end the command
                if ch in ";&|)\n" or (ch == "(" and (value < 0 or not self.shell)):
                    begins, place = i + 1, len(out) + 1
                if ch in (" \t\n;&|" if self.shell else "\n;&|") and opened <= value:
                    value = -1
                out.append(ch)
                i += 1
                if (
                    ch == "="
                    and s[i : i + 1] not in ("=", "~")
                    and s[i - 2 : i - 1] not in ("!", "<", ">")
                ):
                    if self.shell and self.empty(out, place, s, i):
                        self.differs = True
                        out.append("''")  # the reader takes the next word for the value
                        continue
                    # what follows is a value to the reader, beside its name or after a
                    # blank (`[ "$a" = "$(cat f)" ]`)
                    value = opened
                    while s[i : i + 1] in (" ", "\t"):
                        out.append(s[i])
                        i += 1
        self.differs = self.differs or close == ")"
        return self.within(out), i

    def empty(self, out: List[str], place: int, s: str, i: int) -> bool:
        """Whether the ``A=`` at the end of ``out`` gives a name nothing: for the command
        after it (``LC_ALL= cat f``), or at the end of its own (``export A=``). Not an
        argument with another after it (``chmod go= f``)."""
        if s[i : i + 1] not in ("", *" \t\n;&|)"):
            return False
        _judging_in_time()  # what stands before it is read whole, for each such name
        before = "".join(out[place:-1])
        name = re.search(r"(?:^|[\s{,])([A-Za-z_]\w*)$", before)
        if name is None:
            return False
        leads = _LEADS.match(before)
        first = _NAMES.fullmatch(before, leads.end() if leads else 0, name.start(1))
        return first is not None or _ENDS.match(s, i) is not None

    def single(self, s: str, i: int) -> Tuple[str, int]:
        """The text in single quotes at ``i``, or in bash's ``$'...'``: it runs nothing."""
        escapes = s[i] == "$"
        first = last = i + 1 + escapes
        while last < len(s) and s[last] != "'":
            last += 2 if escapes and s[last] == "\\" else 1
        self.look(0, last - i)
        if last >= len(s):
            self.differs = True
            return "", first
        held = s[first:last]
        if escapes:
            self.miscounts(held)
            held = held.replace("\\'", "_")
        return s[i:first] + held + "'", last + 1

    @staticmethod
    def shut(s: str, i: int) -> int:
        """The place of the backtick that ends the command the one at ``i`` begins, or -1."""
        last = i + 1
        while last < len(s) and s[last] != "`":
            last += 2 if s[last] == "\\" else 1
        return last if last < len(s) else -1

    def ticks(
        self, s: str, i: int, depth: int, quoted: bool, given: bool
    ) -> Tuple[Optional[str], int]:
        """The command in the backticks at ``i``, written back, and the place after it; none
        where they never close (the backtick is left out, as a quote is). It is written
        ``$( )`` in double quotes (``quoted``), in what a name is given or in another command
        (``given``), and where it holds what the reader miscounts; anywhere else it stays as it
        is. The reader reads it there but where letters stand straight after it
        (``echo `cat f`.txt``), and a value that begins with ``~`` is not taken for one given:
        ``SECURITY.md`` states both. The reader takes ``$(a).`` for a command that may print
        nothing, so for the folder ``.``, but ``Use `a`.`` is a sentence: there a letter stands
        before the full stop. So it does where one more backtick that never closes, left out
        here, stands before the full stop: PowerShell's ``"`t``."``, a tab, a backtick and a
        full stop. Bash runs no line with such a backtick."""
        last = self.shut(s, i)
        if last < 0:
            self.differs = True
            return None, i + 1
        held = s[i + 1 : last]
        run = re.sub(r'\\([`\\$"])' if quoted else r"\\([`\\$])", r"\1", held)
        read = self.read(run, 0, "", depth + 1)[0]
        if read == run and not given and not quoted:
            return f"`{held}`", last + 1
        self.differs = True
        after = last + 1
        if s.startswith("`", after) and self.shut(s, after) < 0:
            after += 1
        stop = "_" if (_STOP_IN_TEXT if quoted else _STOP).match(s, after) else ""
        return f"$({_escaped(read) if quoted else read}){stop}", last + 1

    def text(self, s: str, i: int, depth: int) -> Tuple[str, int]:
        """The text in double quotes from ``i``, written back, and the place of the quote that
        ends it, or -1."""
        held: List[str] = []
        while i < len(s) and s[i] != '"':
            self.look(depth)
            if s[i] == ("\\" if self.shell else "`"):
                held.append(s[i : i + 2])
                i += 2
            elif s[i] == "`":
                ran, i = self.ticks(s, i, depth, True, False)
                held.append(ran or "")
            elif s.startswith("$(", i):
                run, i = self.read(s, i + 2, ")", depth + 1)
                self.differs = self.differs or '"' in run  # to the reader it ends the text
                held.append(f"$({_escaped(run)})")
            else:
                held.append(s[i])
                i += 1
        return self.within(held), i if i < len(s) else -1


def _in_single(m: "re.Match[str]") -> str:
    """A text in double quotes, its letters in single quotes and its names bare (``"it's $b"``
    as ``'it_s '$b``; letters beside a name bare too where that is the same, ``$b/src``), or
    as it stands where that is not the same."""
    parts = _NAME_IN_TEXT.split(m.group(1).replace("'", "_"))
    if any(re.search(r"[`$]|\\[$`\"\\\n]", letters) for letters in parts[::2]):
        return m.group()
    bare = len(parts) > 1
    return (
        "".join(
            p if n % 2 or (bare and _PLAIN.fullmatch(p)) else f"'{p}'"
            for n, p in enumerate(parts)
            if p
        )
        or "''"
    )


def _escaped(run: str) -> str:
    """A command as it is written in a text in double quotes, for a reader that ends the
    text at the first quote that is not escaped, and reads an escaped one in a command of the
    text as a letter (``"$(grep -r "x" src)"``)."""
    run = _TEXT_IN_TWO.sub(_in_single, run)
    # from the first backslash of a run alone: from each, a long run took its square in steps
    return re.sub(r'(?<!\\)(\\*)"', lambda m: m.group(1) * 2 + '\\"', run)


def _in_step(line: str, powershell: bool) -> List[str]:
    """``line`` as :class:`_InStep` writes it back, as bash's line and, with
    ``powershell``, as PowerShell's, where either differs to the reader. Raises
    :class:`_TooManyNames` past :data:`_TEXT_DEPTH` or :data:`_TEXT_STEPS`, or where a part
    written back is longer than a line may be (:meth:`_InStep.within`). Looks at the
    call's clock before each, and in it at every :data:`_TEXT_LOOK` letters."""
    steps = []
    for shell in (True, False) if powershell else (True,):
        _judging_in_time()
        steps.append(_InStep(line, shell))
    return [w for w in dict.fromkeys(s.written for s in steps if s.differs) if w != line]


#: the most readings of a line its PowerShell loops and the scripts in its strings are
#: read into, and the most letters those readings may hold together: each is judged whole,
#: so their number is the work
_POWERSHELL_COPIES = 16
_POWERSHELL_CHARS = 4 * _MAX_CMD_LEN
#: the most readings of one line in all: its copies, the scripts in its strings, and each
#: of them with the names its texts spell
_POWERSHELL_READINGS = 64


#: a link made on the line: `New-Item -ItemType Junction -Path j -Target T` (`ni`,
#: `SymbolicLink`), `mklink /J j T`, `ln -s T j`. A path under the link's name is one
#: under its target
_LINK_MADE = re.compile(
    r"(?<![\w-])(new-item|ni|mklink|ln)(?![\w-])([^;&|\n]{1,512})", re.IGNORECASE
)
_LINK_WORD = re.compile(r"(?:[^\s'\"]|'[^'\n]*'|\"[^\"\n]*\")+")
_LINK_KIND = re.compile(_LINK_TYPE, re.IGNORECASE)
#: the links of one line that are read
_MAX_LINKS = 4


def _links(text: str) -> List[Tuple[str, str]]:
    """Each link ``text`` makes, as the name it is made under and the folder it is to."""
    out: List[Tuple[str, str]] = []
    for m in _LINK_MADE.finditer(text):
        verb, rest = m.group(1).lower(), m.group(2)
        words = [w.strip("'\"") for w in _LINK_WORD.findall(rest)]
        name = target = ""
        if verb in ("new-item", "ni"):
            if not _LINK_KIND.search(rest):
                continue
            plain: List[str] = []
            k = 0
            while k < len(words):
                word = words[k]
                k += 1
                if not word.startswith("-"):
                    plain.append(word)
                    continue
                option, colon, value = word[1:].lower().partition(":")
                if not colon and option not in ("force", "f", "fo", "confirm", "whatif"):
                    value, k = (words[k] if k < len(words) else ""), k + 1
                value = value.strip("'\"")
                if option and "path".startswith(option) or option in ("literalpath", "lp"):
                    name = value
                elif option and ("target".startswith(option) or "value".startswith(option)):
                    target = value
            name = name or (plain[0] if plain else "")
        else:
            plain = [w for w in words if not w.startswith("-") and not _MKLINK_FLAG.match(w)]
            if len(plain) < 2:
                continue
            name, target = (plain[0], plain[1]) if verb == "mklink" else (plain[-1], plain[0])
        name = _DOT_SLASH.sub("", name).rstrip("\\/")
        target = target.rstrip("\\/")
        if name and target and name != target and not name.startswith("$"):
            out.append((name, target))
        if len(out) >= _MAX_LINKS:
            break
    return out


_MKLINK_FLAG = re.compile(r"/[a-z]$", re.IGNORECASE)
_DOT_SLASH = re.compile(r"^(?:\.[\\/])+")


def _linked(text: str) -> Optional[str]:
    """``text`` with the name of each link it makes, alone or before a path under it,
    written as the link's target (`ni -ItemType Junction -Path j -Target home; sc
    j\\.bashrc x` writes `home\\.bashrc`, and `gci j` lists `home`), or None where it
    makes no link."""
    if not _LINK_MADE.search(text):
        return None
    out = text
    for name, target in _links(text):
        under = re.compile(
            r"(?<![\w.$\\/-])(?:\.[\\/])?" + re.escape(name) + r"(?=[\\/\s;|)'\"]|$)",
            re.IGNORECASE,
        )
        out = under.sub(target.replace("\\", "\\\\"), out)
    return out if out != text else None


class _KeptReadings:
    """What each text of a line was read as (:func:`recusal._powershell.read_line`), and in
    how many steps, held by one call (:class:`_Call`): the readings of a line's copies hold
    the same texts again and again. A text not read to its end is not kept."""

    def __init__(self) -> None:
        self.found: Dict[str, Tuple[Union[_powershell.Loop, _powershell.Reading], int]] = {}
        self.letters = 0

    def keep(
        self, text: str, found: Union[_powershell.Loop, _powershell.Reading], steps: int
    ) -> None:
        made = found.copies if isinstance(found, _powershell.Loop) else [found.text]
        letters = len(text) + sum(map(len, made))
        if self.letters + letters <= _READ_LETTERS:
            self.letters += letters
            self.found[text] = found, steps


def _powershell_words(
    cmd: str,
    deadline: float = float("inf"),
    needles: Tuple[str, ...] = (),
    listed: Optional[Callable[..., List[str]]] = None,
    kept: Optional[_KeptReadings] = None,
    bare: Optional[_powershell.Bare] = None,
    runs: Optional[List[str]] = None,
    commentless: bool = True,
) -> List[str]:
    """``cmd`` read again as PowerShell (:mod:`recusal._powershell`), in two ways, each
    reading judged whole beside the line as written and never in its place.

    Worked out: the line with a value written where the form that makes it stood
    (``('.co'+'dex')``, ``-f``, ``-join``, ``-replace``, ``Join-Path``,
    ``[IO.Path]::Combine``, a string's method, a variable the line set) and a file named
    apart from its folder written whole (``New-Item -Path X -Name Y``). A loop
    (``foreach ($f in ...) { }``, ``... | ForEach-Object { }``) is read as one copy of
    the line to an item, by :func:`_loop_copies`, as bash's loops are.

    Spelled: the line, and each reading worked out of it, with the protected names
    (``needles``) that the texts of a command spell written after that command, whatever
    was or was not worked out (:func:`recusal._powershell.named`); ``listed`` gives the
    protected items of a folder ``Get-ChildItem`` lists.

    Every line is read: there is no form a line must hold first. Raises
    :class:`_TooManyNames`, refusing the line, past ``_MAX_CMD_LEN`` letters in it,
    ``_POWERSHELL_COPIES`` copies,
    ``_POWERSHELL_READINGS`` readings in all, ``_POWERSHELL_CHARS`` letters in them, or a
    cap of the reader's own (the steps all the
    readings may take together, a value's length, the variables set, the depth of
    brackets, how deep a script lies in strings, the names written). Looks at the call's
    clock before each reading (:func:`_judging_in_time`).

    ``kept``: what the call has read before; a text read again takes the steps it took, and
    is read anew where they are more than are left. ``bare``: given the readings there are
    for no ``needles``, or that they are not known (:class:`recusal._powershell.Bare`).
    ``runs``: given each string of the line read as a script it may run. ``commentless``: such a
    string is read in its plainer copies too (:func:`_plainer`)."""
    if len(cmd) > _MAX_CMD_LEN:
        raise _TooManyNames  # never as no reading: a reading of the line grew past its limit
    line = _powershell.unbroken(cmd)
    # every reading is read from its start, and all of them from one budget of steps
    budget = [_powershell.MAX_STEPS]
    made = [0]

    def evaluated(text: str) -> List[str]:
        read: Dict[str, str] = {}

        def first_loop(s: str) -> Optional[Tuple[int, int, List[str]]]:
            _judging_in_time()  # before each reading: past the call's time it is refused
            known = kept.found.get(s) if kept is not None else None
            if known is not None and known[1] <= budget[0]:
                found = known[0]
                budget[0] -= known[1]
            else:
                left = budget[0]
                found = _powershell.read_line(s, budget)
                if kept is not None:
                    kept.keep(s, found, left - budget[0])
            if isinstance(found, _powershell.Loop):
                return found.start, found.end, found.copies
            if found.worked or s != text:
                read[s] = found.text
            return None

        copies = _loop_copies(text, first_loop, deadline, most=_POWERSHELL_COPIES)
        out = list(dict.fromkeys(read[c] for c in copies if c in read and read[c] != text))
        made[0] += len(out)
        if made[0] > _POWERSHELL_COPIES:
            raise _TooManyNames
        return out

    def of_a_script(text: str) -> List[str]:
        plain = _plainer(text) if commentless else []
        return evaluated(text) + [t for s in plain for t in [s] + evaluated(s)]

    out: List[str] = []
    scripts: List[str] = []
    try:
        # the line, and the line with what PowerShell lets it spell many ways spelled one
        # way (a type, a hashtable given whole): each is worked out and read for its names
        bases = list(dict.fromkeys((line, _powershell.canonical(line))))
        texts = list(dict.fromkeys(t for base in bases for t in [base] + evaluated(base)))
        for text in texts + [made for made in map(_linked, texts) if made is not None]:
            _judging_in_time()
            out.append(text)
            spelled = _powershell.named(text, needles, listed, of_a_script, budget, scripts, bare)
            if spelled is not None:
                out.append(spelled)
    except _powershell.TooDeep:
        raise _TooDeep from None
    except _powershell.TooMuch:
        raise _TooManyNames from None
    if bare is not None:
        try:
            bare.texts = _whole_readings(cmd, bare.texts, bare.scripts)
        except _TooManyNames:
            bare.refused = True
        bare.refused = bare.refused or bare.steps > budget[0]
    if runs is not None:
        runs += scripts
    return _whole_readings(cmd, out, scripts)


def _whole_readings(cmd: str, out: List[str], scripts: List[str]) -> List[str]:
    """The readings of :func:`_powershell_words`, each once, and none past the caps."""
    # a string the line may run as a script is a line too: `iex 'cd .codex; sc hooks.json x'`
    out = list(dict.fromkeys(out + scripts))
    out += [made for made in map(_linked, out) if made is not None]
    out = [reading for reading in dict.fromkeys(out) if reading != cmd]
    if len(out) > _POWERSHELL_READINGS or sum(len(r) for r in out) > _POWERSHELL_CHARS:
        raise _TooManyNames
    return out


#: the rest of a word after a computed piece, to the next blank, quote or operator
_WORD_REST = re.compile(r"[^\s'\"|;&<>]*")
#: `$name`, PowerShell's `$env:name`, and bash's special parameters (`$@`, `$*`, `$1`)
_SCOPED_VARIABLE = re.compile(r"\$(?:(?:\w{1,64}:)?\w{1,256}|[@*#?$!0-9-])")


@lru_cache(maxsize=64)
def _computed_spans(cmd: str, at_start: str = "*") -> str:
    """``cmd`` with each `$(...)`, `${...}`, backtick span and `$name` (`$env:name`, `$@`
    too) read as ``*`` where a shell computes it inside a word: after a name character or
    another such piece, or, read as ``at_start``, at the start of a word, a path part or a
    redirect's target when the rest of that word holds a wildcard (`./${x}.c?dex`,
    `>$x.codex/hook?.json`; read empty too, since `*.c?dex` reaches no dot name in bash
    where `.c?dex` does). Spans are read by their balanced brackets, so nested ones and
    spaces read through (`.c$(echo $(echo o))dex`, `.c${x# }?dex`), up to 256 characters
    each."""
    out: List[str] = []
    i, n = 0, len(cmd)
    while i < n:
        end = -1
        if cmd[i] == "`":
            close = cmd.find("`", i + 1, i + 258)
            end = close if close > i + 1 else -1
        elif cmd[i] == "$" and i + 1 < n:
            if cmd[i + 1] in "({":
                depth, j = 0, i + 1
                while j < n and j - i <= 258:
                    if cmd[j] in "({":
                        depth += 1
                    elif cmd[j] in ")}":
                        depth -= 1
                        if depth == 0:
                            end = j
                            break
                    j += 1
            else:
                m = _SCOPED_VARIABLE.match(cmd, i)
                if m:
                    end = m.end() - 1
        if end > i:
            # what stands before it as read so far: a piece read as `*` joins the next one to
            # the word, and one read as nothing leaves the next one where it stood
            before = next((s[-1] for s in reversed(out) if s), " ")
            rest = _WORD_REST.match(cmd, end + 1)
            in_word = before.isalnum() or before in "_.~-*"
            at_part = before.isspace() or before in "/\\=,:><|&(;"
            if in_word:
                out.append("*")
                i = end + 1
                continue
            if at_part and rest and re.search(r"[*?\[]", rest.group(0)):
                out.append(at_start)
                i = end + 1
                continue
        out.append(cmd[i])
        i += 1
    return "".join(out)


def _unescaped(s: str) -> str:
    r"""``s`` with each backslash read as bash reads one outside quotes, the letter after
    it kept as it is: ``conf\ig`` is ``config``, and ``\\`` is one backslash, which Windows
    then reads as a folder's separator (``.codex\\conf\ig.toml`` is ``.codex\config.toml``)."""
    return re.sub(r"\\(.)", r"\1", s)


#: the readers of credential stores. Each call is read by the gate's own reader, which
#: follows where each command stands, and where that one refuses nothing by 0.23.0's: a
#: call either refuses is refused, so none 0.23.0 refused for a store passes.
#: ``_credentials_0230.py`` is a frozen copy of 0.23.0's reader, byte for byte, never edited,
#: kept as the floor until the gate's own reader is shown to refuse everything it refuses.
#: The two share no code and keep nothing of each other's
_STORE_READERS: Tuple[Any, ...] = (_credentials, _credentials_0230)


def _deobfuscate(cmd: str) -> str:
    # Catch simple token-splitting obfuscations: r''m, g""it, cu\rl, rm${IFS}-rf, etc.
    s = cmd.replace("'", "").replace('"', "").replace("`", "").replace("\\", "")
    # $IFS / ${IFS} word-splitting -> space (any case: the original-case reading uses it too)
    return re.sub(r"\$\{?ifs\}?", " ", s, flags=re.I)


#: A folder name a `..` may take back: name characters only, no blank, quote or operator.
_PATH_NAME = re.compile(r"[\w.~+@%! -]+")
_NTFS_STREAM = re.compile(r":(?:\$i30)?:\$(?:index_allocation|data)\b", re.IGNORECASE)


def _forget_paths() -> None:
    """Empty the answers kept for one judgment (:func:`_norm_path`,
    :func:`recusal._credentials.store_of`, :func:`recusal._credentials.leads`): each call
    starts as a hook's own process does, and none of these is kept past its call. Each
    depends on the text alone, so a call in another thread loses time by it and no answer;
    what depends on more is held by the call (:class:`_Call`)."""
    _NORM_PATH_CACHE.cache_clear()
    for reader in _STORE_READERS:
        reader.forget()


#: a string function of the text alone, kept for one judgment (:func:`_forget_paths`): a
#: line's loop copies ask it the same paths many times
@lru_cache(maxsize=4096)
def _norm_path(s: str) -> str:
    """Path-normalize a command string: backslash -> slash, collapse repeated slashes, and
    drop trailing dots/spaces from each path component. Windows strips trailing dots and
    spaces from a name, so `recusal./x` and `recusal /x` both resolve into the `recusal`
    package; normalizing them keeps a protected segment from being hidden behind a trailing
    dot (biases toward refusal, never away).

    The path as written comes first, as it always has been read; when folding `..`, `.` and
    an NTFS stream name changes it, the folded path follows on its own line. Folding alone
    would erase a name: `.claude/hooks/..` folds to `.claude`, which an install or a chmod
    still reaches through `hooks`."""
    s = re.sub(r"/+", "/", s.replace("\\", "/"))
    written = "/".join(part.rstrip(" .") for part in s.split("/"))
    folded = _folded_path(s)
    return written if folded == written else written + "\n" + folded


#: the cache itself, emptied by :func:`_forget_paths` even where a caller wraps the name
_NORM_PATH_CACHE = _norm_path


def _one_folder(s: str) -> str:
    """A folder the gate resolved itself (an absolute path, a relative one from
    ``os.path``) as one folded path, ending in ``/``: a prefix other paths are matched
    against."""
    return _folded_path(re.sub(r"/+", "/", s.lower().replace("\\", "/"))).rstrip("/") + "/"


def _folded_path(s: str) -> str:
    """The path with `..`, `.` and an NTFS stream name folded away: `.codex/src/../hooks.json`
    is `.codex/hooks.json`. ``s`` already has forward slashes, one at a time."""
    # a folder's or a file's main stream named in full (`.codex::$INDEX_ALLOCATION`,
    # `.git:$I30:$INDEX_ALLOCATION`, `hooks.json::$DATA`) is the folder or the file itself
    s = _NTFS_STREAM.sub("", s)
    # rstrip each '/'-delimited component: linear, unlike a lookahead like `[ .]+(?=/)`
    # which backtracks quadratically on a long run of dots/spaces (a ReDoS foot-gun).
    parts: List[str] = []
    raws: List[str] = []
    for raw in s.split("/"):
        # `.codex/src/../hooks.json` is `.codex/hooks.json`; a `..` takes back only a plain
        # folder name of its own word (`tee .codex/hooks.json /..` and `> .codex/hooks.json;/..`
        # keep `hooks.json`: a blank or a shell operator ends the word)
        last = raws[-1] if raws else ""
        if raw == ".." and _PATH_NAME.fullmatch(last):
            parts.pop()
            raws.pop()
            continue
        parts.append(raw.rstrip(" ."))
        raws.append(raw)
    # a part all dots and spaces (`.`, `...`) is the folder it is in, on Windows
    return "/".join(p for i, p in enumerate(parts) if p or i in (0, len(parts) - 1))


def _deobf_path(s: str) -> str:
    """De-obfuscate *and* path-normalize: strip quotes/backticks and $IFS, then treat
    backslashes as separators, so `.cla""ude/hooks` and `.claude\\hooks` both surface as
    `.claude/hooks`. (Distinct from ``_deobfuscate``, which removes backslashes entirely
    for verb matching, that would destroy Windows path separators.)"""
    s = s.replace("'", "").replace('"', "").replace("`", "")
    s = re.sub(r"\$\{?ifs\}?", " ", s)
    return _norm_path(s)


def _codex_path_forms(path: str) -> List[str]:
    """The names a patch path can land on: as written; with ``..`` joined lexically, as Codex
    joins it before writing (``.codex/L/../hooks.json`` is ``.codex/hooks.json`` whatever
    ``L`` links to); and with trailing dots and spaces dropped from each part, as Windows
    drops them (``id_rsa.`` is written as ``id_rsa``). Judging every form can only add a
    refusal."""
    slashed = path.replace("\\", "/")
    stripped = "/".join(
        part if part in (".", "..") else part.rstrip(". ") for part in slashed.split("/")
    )
    forms = [path]
    for form in (slashed, stripped, posixpath.normpath(slashed), posixpath.normpath(stripped)):
        if form and form != "." and form not in forms:
            forms.append(form)
    return forms


#: A shell command that Codex may apply as a patch (``apply_patch <<'EOF'``, ``applypatch``,
#: or ``cd DIR && apply_patch``: codex-rs/apply-patch/src/invocation.rs)
_SHELL_PATCH = re.compile(r"\bapply_?patch\b|\*\*\*\s*begin patch", re.IGNORECASE)
#: Every ``cd DIR`` in a command: a patch after it names paths under DIR
_CD = re.compile(
    r"(?:^|[;&|(\s])(?:cd|pushd|chdir|set-location|sl|push-location)"
    r"\s+(?:-[^\s;&|:]{0,64}(?:\s+|:)){0,8}(['\"]?)([^\s;&|'\")-][^\s;&|'\")]*)\1",
    re.IGNORECASE,
)
#: A shell command that turns off Codex's hooks for a Codex it starts: ``--disable hooks``,
#: ``features disable hooks``, ``-c features.hooks=false``, or the trust bypass
#: (codex-rs/cli/src/main.rs)
_CODEX_PROGRAM = re.compile(r"(?<![\w.-])codex(?:\.exe|\.cmd|\.ps1)?\b(?![\\/])", re.IGNORECASE)
#: Each simple command of a shell line: what one program reads as its options.
_SIMPLE_COMMANDS = re.compile(r"[^|;&\n]+")
_CODEX_HOOKS_OFF_OPTION = re.compile(
    r"(?:"
    # the feature is `hooks`, with `codex_hooks` its legacy key (features/src/legacy.rs)
    r"--disable[\s=]+['\"]?(?:codex_)?hooks\b"
    # PowerShell's argument array: `@('--disable','hooks')`, `-ArgumentList '--disable','hooks'`
    r"|--disable['\"]?\s*,\s*['\"]?(?:codex_)?hooks\b"
    r"|\bfeatures\s+disable\s+['\"]?(?:codex_)?hooks\b"
    r"|(?<![\w-])(?:codex_)?hooks['\"]?\s*=\s*['\"]?false\b"
    # one hook switched off from the command line (hooks/src/config_rules.rs)
    r"|\bhooks\.state\b"
    # no user config: no record that the hook is trusted, so none runs (exec/src/cli.rs)
    r"|--ignore-user-config\b"
    # the project marked untrusted, so Codex loads none of its hooks (config/src/loader)
    r"|(?<![\w-])(?:-c|--config)[\s=]*['\"]?\s*projects\b"
    r"|--dangerously-bypass-hook-trust\b"
    r")",
    re.IGNORECASE,
)
#: A line that runs Codex: ``codex`` as a command word, not ``.codex`` or ``codex-rs``.
_CODEX_RUN = re.compile(
    r"(?:^|[\s;&|(`'\"/\\])codex"
    r"(?:\.exe|\.cmd|\.ps1|\.js|-(?:x86_64|aarch64|arm64|amd64)[\w.-]*)?"
    r"(?=[\s;&|)`'\"@]|$)",
    re.IGNORECASE,
)


def _env_set_source(name: str, braced: str) -> str:
    """The pattern of an environment variable being set for the commands of the same line.
    ``name`` and ``braced`` are patterns for the variable's name, lowercase or matched
    without case (``braced``: the names read in PowerShell's ``${env:NAME} =`` form)."""
    return (
        r"(?:"
        # NAME=, export, set, env "NAME=...", $env:NAME =, ${env:NAME} =
        r"(?<![\w$-])" + name + r"\s*=(?!=)"
        r"|\$\{env:" + braced + r"\}\s*=(?!=)"
        # Set-Item env:NAME, New-Item -Path Env:\NAME, Set-Content env:NAME
        r"|\b(?:set-item|si|new-item|ni|set-content|sc|add-content|ac)\b[^|;&\n]{0,64}"
        r"(?<![\w$])env:[\\/]?" + name + r"\b"
        # `export`, `declare`, `read`, `printf -v`, fish's `set`: the bare name, refused by
        # `_names_codex_home` in a line that runs Codex
        r")"
    )


def _env_saved_source(name: str) -> str:
    """The pattern of an environment variable saved for later sessions (``name`` as in
    :func:`_env_set_source`)."""
    return (
        # `setx /M NAME`: setx's switches before the name (the machine's scope)
        r"\bsetx(?:\.exe)?(?:\s+/[a-z]+)*\s+['\"]?" + name + r"\b"
        r"|setenvironmentvariable\s*\(\s*['\"]" + name + r"['\"][^)]{0,256}"
        r"(?:\b(?:user|machine)\b|,\s*[12]\s*\))"
        # the registry's Environment keys; /etc/environment and ~/.pam_environment
        r"|\breg(?:\.exe)?\s+add\b[^|;&\n]{0,256}\b" + name + r"\b"
        r"|[\\/]environment\b[^|;&\n]{0,256}\b" + name + r"\b"
        r"|\b" + name + r"\b[^;&\n]{0,256}(?:/etc/|\.pam_)environment\b"  # `echo ... | tee -a`
        # macOS's launchd and systemd's user manager: what later programs start with
        r"|\blaunchctl\s+setenv\s+" + name + r"\b"
        r"|\bsystemctl\b[^|;&\n]{0,64}\bset-environment\b[^|;&\n]{0,256}\b" + name + r"\b"
    )


#: Codex pointed at another folder of its own, where no gate is registered: ``CODEX_HOME``,
#: or ``HOME`` where Codex reads it (``utils/home-dir``: ``$HOME/.codex`` on Linux and
#: macOS), set for the Codex the same line starts. Each Codex shell command is a process of
#: its own, so a variable set without Codex in the line reaches no Codex.
_CODEX_HOME_SET = re.compile(_env_set_source(r"(?:codex_)?home", "codex_home"), re.IGNORECASE)
#: ``CODEX_HOME`` saved for later sessions: the user's next Codex would start without a gate.
_CODEX_HOME_SAVED = re.compile(_env_saved_source("codex_home"), re.IGNORECASE)
#: ``CODEX_HOME`` read for its value: ``$CODEX_HOME``, ``${CODEX_HOME}``, ``%CODEX_HOME%``,
#: ``$env:CODEX_HOME``, ``${env:CODEX_HOME}``, PowerShell's ``Env:CODEX_HOME`` drive.
_CODEX_HOME_READ = re.compile(r"(?:\$\{?|%|\$?\{?env:[\\/]?)$", re.IGNORECASE)
_CODEX_HOME_NAME = re.compile(r"(?<!\w)codex_home(?!\w)", re.IGNORECASE)
#: ``HOME`` set by a shell's setters or a nameref (``HOME=`` itself is in
#: ``_CODEX_HOME_SET``). Case-sensitive, as the shells that read it are, and only a setter:
#: `printenv HOME` and a prompt that mentions HOME are not it.
_HOME_SETTER = re.compile(
    r"\b(?:export|declare|typeset|readonly|local|setenv)(?:\s+-{1,2}[a-zA-Z]+)*\s+HOME\b"
    r"|\bset(?:\s+-{1,2}[a-zA-Z]+)+\s+HOME\b"  # fish exports with -x; a bare `set` does not
    r"|\bprintf\s+-v\s*HOME\b"
    r"|\bread\b[^;&|\n]{0,256}?\sHOME\b"
    r"|\b(?:for|select)\s+HOME\s+in\b"
    # a nameref: `declare -n r=HOME`, `-gn`, `-n -g`, `typeset -nx`
    r"|\s-(?=[a-zA-Z]*n)[a-zA-Z]+(?:\s+-[a-zA-Z]+)*\s+\w+=HOME\b"
)


def _names_codex_home(command: str) -> bool:
    """``CODEX_HOME`` named other than to read its value: a shell sets a variable many ways
    (``read``, ``printf -v``, ``declare``, ``Set-Item env:``), and each needs the bare name."""
    return bool(_HOME_SETTER.search(command)) or any(
        not _CODEX_HOME_READ.search(command[max(0, m.start() - 7) : m.start()])
        for m in _CODEX_HOME_NAME.finditer(command)
    )


def _codex_hooks_off(command: str) -> bool:
    """A command that starts a Codex with its hooks off or untrusted, or points Codex at
    another folder, read as written and with its quotes and escapes taken out
    (``co''dex``, ``HO""ME``, ``$'\x63odex'``)."""
    readings = {command, _deobfuscate(command)}
    if "$'" in command:
        decoded = _ansi_c_words(command)
        readings |= {decoded, _deobfuscate(decoded)}
    if "^" in command:  # cmd.exe's escape
        readings |= {r.replace("^", "") for r in readings}
    return any(_codex_off_reading(r) for r in readings)


def _codex_off_reading(command: str) -> bool:
    """One reading of ``_codex_hooks_off``. Each simple command is read once, so a long line
    stays linear."""
    if _CODEX_HOME_SAVED.search(command):
        return True
    if _CODEX_RUN.search(command) and (
        _CODEX_HOME_SET.search(command) or _names_codex_home(command)
    ):
        return True
    return _program_off(command, _CODEX_PROGRAM, _CODEX_HOOKS_OFF_OPTION)


# The same rule for a nested Claude Code session, built from the same parts. Each flag and
# variable is read from Claude Code 2.1.337's own `claude --help` and its program:
# `--bare` skips the hooks of settings and installed plugins (and sets CLAUDE_CODE_SIMPLE),
# `--safe-mode` starts with hooks and installed plugins off (and sets
# CLAUDE_CODE_SAFE_MODE), `--restricted` ignores the user, project and local settings
# files, and `--setting-sources` loads only the sources it lists (user, project, local).
# `disableAllHooks: true` in `--settings` switches every hook off; CLAUDE_CONFIG_DIR (else
# ~/.claude) is where the user's settings and plugins are read.
_CLAUDE_PROGRAM = re.compile(r"(?<![\w.-])claude(?:\.exe|\.cmd|\.ps1)?\b(?![\\/])", re.IGNORECASE)
_CLAUDE_HOOKS_OFF_OPTION = re.compile(
    r"(?:"
    r"--(?:bare|safe-mode|restricted)(?![\w-])"
    # a list of setting sources that leaves one out: `user,project,local` loads them all
    r"|--setting-sources(?![\w-])"
    r"(?![\s=]+['\"]?(?=[\w,]*\buser\b)(?=[\w,]*\bproject\b)(?=[\w,]*\blocal\b)[\w,]+['\"]?"
    r"(?:\s|$))"
    r")",
    re.IGNORECASE,
)
#: `"disableAllHooks": true` anywhere in a line that runs Claude Code: inline in
#: `--settings`, or in a file the same line writes for it. Quotes, escapes and spaces
#: between the key and its value are read through.
_CLAUDE_HOOKS_OFF_SETTING = re.compile(r"disableallhooks[\\'\"]*\s*:\s*true\b", re.IGNORECASE)
#: A line that runs Claude Code: ``claude`` as a command word, not ``.claude`` or
#: ``CLAUDE_PROJECT_DIR``; ``@anthropic-ai/claude-code`` through ``npx`` too.
_CLAUDE_RUN = re.compile(
    r"(?:^|[\s;&|(`'\"/\\])claude(?:\.exe|\.cmd|\.ps1|\.js|-code)?(?=[\s;&|)`'\"@]|$)",
    re.IGNORECASE,
)
#: The variables that move Claude Code's configuration folder or switch its hooks off, and
#: ``HOME``, where it finds ``~/.claude`` when CLAUDE_CONFIG_DIR is not set.
_CLAUDE_VARIABLES = r"(?:claude_config_dir|claude_code_simple|claude_code_safe_mode)"
#: One of them set for the Claude Code the same line starts.
_CLAUDE_ENV_SET = re.compile(
    _env_set_source(r"(?:" + _CLAUDE_VARIABLES + r"|home)", _CLAUDE_VARIABLES), re.IGNORECASE
)
#: One of them saved for later sessions: the user's next Claude Code would start without a
#: gate.
_CLAUDE_ENV_SAVED = re.compile(_env_saved_source(_CLAUDE_VARIABLES), re.IGNORECASE)
_CLAUDE_ENV_NAME = re.compile(r"(?<!\w)" + _CLAUDE_VARIABLES + r"(?!\w)", re.IGNORECASE)


def _names_claude_variable(command: str) -> bool:
    """One of ``_CLAUDE_VARIABLES`` named other than to read its value, or ``HOME`` set, as
    :func:`_names_codex_home` reads ``CODEX_HOME``."""
    return bool(_HOME_SETTER.search(command)) or any(
        not _CODEX_HOME_READ.search(command[max(0, m.start() - 7) : m.start()])
        for m in _CLAUDE_ENV_NAME.finditer(command)
    )


def _claude_hooks_off(command: str) -> bool:
    """A command that starts a Claude Code with its hooks or settings off, or points it at
    another configuration folder, read in the readings :func:`_codex_hooks_off` reads."""
    readings = {command, _deobfuscate(command)}
    if "$'" in command:
        decoded = _ansi_c_words(command)
        readings |= {decoded, _deobfuscate(decoded)}
    if "^" in command:  # cmd.exe's escape
        readings |= {r.replace("^", "") for r in readings}
    return any(_claude_off_reading(r) for r in readings)


def _claude_off_reading(command: str) -> bool:
    """One reading of ``_claude_hooks_off``."""
    if _CLAUDE_ENV_SAVED.search(command):
        return True
    if _CLAUDE_RUN.search(command) and (
        _CLAUDE_ENV_SET.search(command)
        or _names_claude_variable(command)
        or _CLAUDE_HOOKS_OFF_SETTING.search(command)
    ):
        return True
    return _program_off(command, _CLAUDE_PROGRAM, _CLAUDE_HOOKS_OFF_OPTION)


def _program_off(
    command: str, program: "re.Pattern[str]", off: "re.Pattern[str]", after: bool = False
) -> bool:
    """Whether one simple command of a line names ``program`` and what ``off`` finds: a
    program started with the option, or run with the subcommand, that switches a control
    off. ``after``: only where ``off`` is found after the program's name, as a subcommand
    is."""
    for part in _SIMPLE_COMMANDS.finditer(command):
        text = part.group(0)
        named = program.search(text)
        if named and off.search(text, named.end() if after else 0):
            return True
    return False


# ── Another tool's controls (``protected_tools``) ─────────────────────────────────────
# The same machinery, pointed at a tool that runs beside the gate: `_PackageRule` for its
# packages, `_program_off` for its plugin in the hosts' own CLIs, the environment patterns
# above for its variables. Read in the lowercased readings every other check reads.

#: Claude Code or Codex as a command word: each manages plugins with `plugin` subcommands.
_PLUGIN_HOST = re.compile(r"(?<![\w.-])(?:claude|codex)(?:\.exe|\.cmd|\.ps1)?\b(?![\\/])")
#: Words that run the command named after them, each with its options, an option's value
#: and `NAME=value` words: `sudo -u root`, `npx --yes`, `python -m`, `bash -c`, `timeout 5`,
#: `env A=1`, `uv tool run`, `Start-Process`, `iex`. Read by :func:`_command_words`.
_RUNNER_WORDS = frozenset(
    {"sudo", "doas", "env", "command", "builtin", "exec", "eval", "nohup", "nice", "time"}
    | {"timeout", "stdbuf", "xargs", "busybox", "npx", "pnpx", "bunx", "uvx", "node", "bun"}
    | {"deno", "npm", "pnpm", "yarn", "uv", "pipx", "py", "sh", "bash", "zsh", "dash", "ksh"}
    | {"fish", "pwsh", "powershell", "cmd", "start", "call", "then", "do", "else", "elif"}
    | {"if", "while", "until", "run", "dlx", "x", "tool", "watch", "setsid", "flock"}
    | {"script", "parallel", "ionice", "chronic", "start-process", "saps", "iex"}
    | {"invoke-expression"}
    # environment managers and terminal drivers that run the command after them
    | {"poetry", "hatch", "pipenv", "pdm", "conda", "mamba", "micromamba", "tox", "nox"}
    | {"winpty", "unbuffer", "screen"}
)
_RUNNER_PYTHON = re.compile(r"(?:python|pypy)w?[\d.]*")
#: Runners whose first word after their options is theirs, not the command's: `flock FILE`.
_RUNNERS_WITH_ARGUMENT = frozenset({"flock"})
#: An option of a runner, or a word it reads as one: `-u`, `/c`, `5`, `A=1`.
_RUNNER_OPTION = re.compile(r"-.+|/[ck]|\d.*|\w+\+?=.*", re.S)
#: A redirection, in its own word or glued to its target: `>/dev/null`, `2>&1`, `<in`, `&>log`.
#: Group 1 is the target written in the same word; where it is empty, the next word is it.
_REDIRECT_WORD = re.compile(r"\d*(?:&>>?|[<>]{1,3}&?|>\|)(.*)", re.S)
#: `NAME=value` before a command word, a quoted value kept in the word: `FOO="a b"`.
_ASSIGN_WORD = re.compile(r"\w+(?:\[[^\]]*\])?\+?=")
#: The characters that end a simple command outside quotes (`&` is read on its own).
_COMMAND_BREAKS = frozenset("|;\n(){}`")
_PROGRAM_SUFFIX = r"(?:\.exe|\.cmd|\.bat|\.ps1|\.sh|\.py|\.js|\.mjs|\.cjs)?"
_PLUGIN_OFF_VERBS = r"(?:uninstall|remove|rm|disable|delete)"
_ASSIGNED = re.compile(r"(?:^|[\s;&|(])\$?(\w{1,64})\s?=\s?['\"]?([^\s;&|()$`'\"]{1,256})")
#: How many of a line's assignments are read in (:func:`_assigned_words`).
_ASSIGNED_READ = 16
#: How far past a program's name its off word is looked for, in characters.
_PROGRAM_ARGS_READ = 256
#: Whether a line reads a variable: `$name`, `${name}`, `%name%`, cmd's `!name!`.
_READS_VARIABLE = re.compile(r"\$\{?[\w:]|%\w+%|!\w+!")
#: The shell keywords that set, export or unset a variable, for the bound on assignments.
_ENV_KEYWORDS = (
    "export",
    "unset",
    "set",
    "setx",
    "declare",
    "typeset",
    "local",
    "readonly",
    "env",
    "printf",
    "read",
    "setenv",
    "unsetenv",
    "set-item",
    "remove-item",
    "setenvironmentvariable",
)
_Word = Tuple[int, str]


def _simple_commands(text: str, quoted: bool) -> List[List[_Word]]:
    """The words of each simple command of ``text``, each with its offset. Split on blanks
    and on what ends a command (``|``, ``;``, ``&`` that is no redirection's, a newline,
    ``(``, ``)``, ``{``, ``}``, a backtick). ``quoted``: a quoted span stays in its word
    (``FOO="a b"`` is one word), and a break inside it ends nothing. One pass."""
    commands: List[List[_Word]] = [[]]
    start, i, n = -1, 0, len(text)
    while i < n:
        c = text[i]
        ends = c in _COMMAND_BREAKS or (
            c == "&" and text[i - 1 : i] not in ("<", ">") and text[i + 1 : i + 2] != ">"
        )
        if ends or c.isspace():
            if start >= 0:
                commands[-1].append((start, text[start:i]))
                start = -1
            if (ends or c == "\n") and commands[-1]:
                commands.append([])
            i += 1
            continue
        if start < 0:
            start = i
        if quoted and c in "'\"":
            close = text.find(c, i + 1)
            i = n if close < 0 else close + 1
        elif quoted and c == "\\":
            i += 2
        else:
            i += 1
    if start >= 0:
        commands[-1].append((start, text[start:n]))
    return [words for words in commands if words]


def _bare_word(word: str) -> str:
    """A word as a program's name: quotes stripped, then its last path part."""
    return re.split(r"[\\/]", word.strip("'\""))[-1]


_AT_START, _AFTER_RUNNER, _AFTER_OPTION = 1, 2, 4


@lru_cache(maxsize=256)
def _command_words(
    text: str, readings: Tuple[bool, ...] = (False, True)
) -> Tuple[Tuple[int, Tuple[_Word, ...], int], ...]:
    """Every word of ``text`` that is a command word: where a simple command starts, past
    `NAME=value` words, redirections and `!`, and past the words that run another command
    (``_RUNNER_WORDS``) with their options and an option's value. Each as its offset, the
    words of its simple command and its index there. Read with blanks alone and again with
    quoted spans kept whole; a word that either reading makes a command word is one.
    ``readings``: which of the two.

    One pass over the words, linear in the line: a set of states, never a pattern that can
    read a runner word in more than one way and try each (a runner can be another's
    option's value, `timeout 5 timeout 5`, and both are followed)."""
    found: List[Tuple[int, Tuple[_Word, ...], int]] = []
    for quoted in readings:
        for words in _simple_commands(text, quoted):
            command = tuple(words)
            state, target = _AT_START, False
            for k, (offset, word) in enumerate(command):
                if target:  # the word a redirection sends to or reads from
                    target = False
                    continue
                redirect = _REDIRECT_WORD.fullmatch(word)
                if redirect:
                    target = not redirect.group(1)
                    continue
                if not state:
                    break
                found.append((offset, command, k))
                bare = _bare_word(word)
                for suffix in (".exe", ".cmd"):
                    if bare.endswith(suffix):
                        bare = bare[: -len(suffix)]
                after = 0
                if state & _AT_START and (word == "!" or _ASSIGN_WORD.match(word)):
                    after |= _AT_START
                if bare in _RUNNER_WORDS or _RUNNER_PYTHON.fullmatch(bare):
                    after |= _AFTER_RUNNER
                    if bare in _RUNNERS_WITH_ARGUMENT:
                        after |= _AFTER_OPTION
                if state & (_AFTER_RUNNER | _AFTER_OPTION) and _RUNNER_OPTION.fullmatch(word):
                    after |= _AFTER_OPTION
                if state & _AFTER_OPTION and not word.startswith("-"):
                    after |= _AFTER_RUNNER  # the option's value
                state = after
    return tuple(found)


#: git's options before the subcommand that take the next word for their value (`-C` too)
_GIT_TAKES_VALUE = frozenset(
    {"-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}
    | {"--super-prefix"}
)
#: the options with which `git clean` deletes nothing, by their letter. `-i` is none: it deletes
#: what the answers it reads name, and a line can give those
_CLEAN_KEEPS = {"n": "--dry-run", "h": "--help"}
#: git's setting for which `git clean` asks for `-f`, lowercased, and git's words for off
_CLEAN_SETTING = "clean.requireforce"
_GIT_OFF = r"(?:false|no|off|0+|)"
#: a heredoc's body, and the line that opens it up to there; the body is data unless that line
#: runs a shell
_HEREDOC = re.compile(
    r"(?ms)^([^\n]*(?<!<)<<(?!<)-?[ \t]*['\"]?(\w+)\b['\"]?[^\n]*\n).*?^[ \t]*\2[ \t\r]*$"
)
_RUNS_A_SHELL = re.compile(r"(?<![\w.-])(?:ba|da|k|z|fi)?sh(?![\w.-])")


def _git_subcommand(words: List[str]) -> Tuple[str, List[str]]:
    """The subcommand among the words after `git`, and the words after it."""
    i = 0
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in _GIT_TAKES_VALUE else 1
    return (words[i], words[i + 1 :]) if i < len(words) else ("", [])


def _clean_deletes(args: List[str]) -> bool:
    """Whether `git clean` with ``args`` deletes: it is no dry run and no call for its help. A
    word after `--` is a path, and what `-e` takes is a pattern."""
    keeps: Set[str] = set()
    i = 0
    while i < len(args) and args[i] != "--" and not args[i].startswith("#"):
        word = args[i]
        i += 1
        if word.startswith("--"):
            name = word.partition("=")[0]
            if len(name) > 2 and "--exclude".startswith(name) and "=" not in word:
                i += 1
            taken_back = name.startswith("--no-")
            name = "--" + name[5:] if taken_back else name
            for option in _CLEAN_KEEPS.values():
                if len(name) > 2 and option.startswith(name):
                    (keeps.discard if taken_back else keeps.add)(option)
        elif word.startswith("-"):
            letters, takes, pattern = word[1:].partition("e")
            keeps.update(_CLEAN_KEEPS[c] for c in letters if c in _CLEAN_KEEPS)
            i += 1 if takes and not pattern else 0
    return not keeps


def _switches_force_off(args: List[str]) -> bool:
    """Whether `git config` with ``args`` switches :data:`_CLEAN_SETTING` off."""
    if any(a.startswith(("--get", "--unset")) for a in args) or args[:1] in (["get"], ["unset"]):
        return False
    return any(
        a == _CLEAN_SETTING and re.fullmatch(_GIT_OFF, value) for a, value in zip(args, args[1:])
    )


def _has_no_file(words: List[str]) -> bool:
    """Whether a redirection among bash's ``words`` has a comment where its file should stand
    (`git clean <# x`): bash cannot parse that, and runs nothing of it."""
    end = next((k for k, word in enumerate(words) if word.startswith("#")), len(words))
    beside = any(re.match(r"\d*&?[<>]+[&|]?#", word) for word in words[:end])
    return beside or bool(end and re.fullmatch(r"\d*&?[<>]+[&|]?", words[end - 1]))


def _git_clean_unforced(raw: str) -> Set[str]:
    """What a line does with `git clean`, beside `-f` (:data:`_GIT_CLEAN_LOSS`): "git clean"
    where it runs one that deletes, and "git clean.requireForce off" where it switches off the
    setting for which git asks for `-f`. Only a command counts: a quoted word is one where a
    shell is given it to run, and is otherwise text (a search, a message)."""
    low = raw.lower()
    if "clean" not in low or "git" not in low:
        return set()
    low = _HEREDOC.sub(
        lambda m: m.group(0) if _RUNS_A_SHELL.search(m.group(1)) else m.group(1), low
    )
    done: Set[str] = set()
    texts = [_CARRIED_ON.sub(" ", low)]
    for text in texts:
        ran = set()  # the commands that run git: a variable before one is that call's alone
        for _, command, k in _command_words(text, (True,)):
            word = command[k][1]
            if word[0] in "'\"" and " " in word:
                if len(texts) < _MAX_MOVES:
                    texts.append(word[1:-1])
                continue
            if _bare_word(_deobfuscate(word)) not in ("git", "git.exe"):
                continue
            ran.add(command[0][0])
            if _credentials._SHELL.get() == "bash" and _has_no_file([w for _, w in command[k:]]):
                continue
            verb, args = _git_subcommand([_deobfuscate(w) for _, w in command[k + 1 :]])
            if verb == "clean" and _clean_deletes(args):
                done.add("git clean")
            elif verb == "config" and _switches_force_off(args):
                done.add("git clean.requireForce off")
        # git's variables that hold a setting: `GIT_CONFIG_KEY_0` with `GIT_CONFIG_VALUE_0`
        kept = " ; ".join(
            " ".join(w for _, w in words)
            for words in _simple_commands(text, True)
            if words[0][0] not in ran
        )
        kept = re.sub(r"\s*=\s*", "=", _deobfuscate(kept))
        off = "=" + _GIT_OFF + r"(?=[\s;]|$)"
        given = re.findall(r"git_config_key_(\d{1,9})=clean\.requireforce(?=[\s;]|$)", kept)
        if any(re.search(f"git_config_value_{n}{off}", kept) for n in set(given)) or re.search(
            r"git_config_parameters=[^;]*?clean\.requireforce" + off, kept
        ):
            done.add("git clean.requireForce off")
    return done


def _names_source(names: Sequence[str]) -> str:
    """Each name as a pattern that reads `-`, `_` and `.` runs as one separator."""
    return "(?:" + "|".join(_name_rx(_canon_pkg(n)) for n in names) + ")"


def _env_changed_source(name: str) -> str:
    """The pattern of every other way a line sets, unsets or overrides a variable, beside
    :func:`_env_set_source` and :func:`_env_saved_source`, found anywhere in a reading.
    The shell's keywords are in :func:`_env_command_source`. Reading the variable
    (`$NAME`, `%NAME%`, `$env:NAME`, `printenv NAME`, `declare -p NAME`) matches none."""
    return (
        # NAME+=, os.environ['NAME'] =, and bash's ${NAME:=word}
        r"(?<![\w$-])" + name + r"['\"]?\]?\s*\+?=(?!=)"
        r"|\$\{" + name + r":?="
        # the Env: drive's items removed, cleared, renamed or copied over
        r"|\b(?:remove-item|ri|rm|del|erase|rd|rmdir|clear-item|cli|clear-content|clc"
        r"|rename-item|rni|ren|move-item|mi|mv|move|copy-item|cpi|cp|copy)\b[^|;&\n]{0,64}"
        r"(?<![\w$])env:[\\/]?" + name + r"\b"
        # [Environment]::SetEnvironmentVariable in any scope, and a program's own calls
        r"|setenvironmentvariable\s*\(\s*['\"]?" + name + r"\b"
        r"|\b(?:putenv|setenv|unsetenv)\s*\(\s*['\"]?" + name + r"\b"
        r"|\benviron\.pop\s*\(\s*['\"]?" + name + r"\b"
        r"|\bdel\s+os\.environ\[\s*['\"]?" + name + r"\b"
        r"|\bdelete\s+process\.env\.(?:" + name + r")\b"
        r"|\breg(?:\.exe)?\s+delete\b[^|;&\n]{0,256}\b" + name + r"\b"
        r"|\blaunchctl\s+unsetenv\s+" + name + r"\b"
        r"|\bsystemctl\b[^|;&\n]{0,64}\bunset-environment\b[^|;&\n]{0,256}\b" + name + r"\b"
    )


def _env_command_source(name: str) -> str:
    """The pattern of a shell keyword that sets, exports or unsets a variable, matched at a
    command word only (:func:`_command_words`), so a message or a search that says
    `unset NAME` or `env -i` sets nothing. `declare -p` and fish's `set -q` only read."""
    return (
        r"(?:export|declare|typeset|readonly|local|unset|setenv|unsetenv)"
        r"(?:\s+[-+]{1,2}(?!p\b)[a-z]+)*(?:\s+[\w=./:][\w=./:-]{0,255}){0,8}?\s+" + name + r"\b"
        r"|set(?:\s+-{1,2}(?!q\b|query\b|show\b)[a-z]+)+\s+" + name + r"\b"
        r"|printf\s+-v\s*" + name + r"\b"
        r"|read\b[^;&|\n]{0,256}?\s" + name + r"\b"
        r"|(?:for|select)\s+" + name + r"\s+in\b"
        # a nameref: `declare -n r=NAME`, `-gn`, `-n -g`, `typeset -nx`
        r"|(?:declare|typeset|local)(?=[^|;&\n]{0,256}?\s-[a-mo-z]*n)"
        r"[^|;&\n]{0,256}?\s\w+=" + name + r"\b"
        # taken out of a command's environment: `env -u NAME`, `--unset=NAME`, `-vu NAME`
        r"|env(?:\.exe)?\b[^|;&\n]{0,256}?\s(?:-[a-tv-z0-9]*u\s*|--u[a-z]*[=\s])['\"]?"
        + name
        + r"\b"
        # and `env -i`, which takes them all: `-i`, `-vi`, `-i0`, `-`, `--ignore-environment`
        # and its abbreviations, after env's own options and `NAME=value` words
        r"|env(?:\.exe)?(?:\s+(?:-[a-z0-9]*[uc]\s+[^\s=-][^\s=]*(?=\s|$)|--(?:unset|chdir)"
        r"\s+[^\s=-][^\s=]*(?=\s|$)|--?[a-z0-9][\w-]*(?:=\S*)?|\w+=\S*))*?"
        r"\s+(?:-[a-hj-z0-9]*i[a-z0-9]*|--ig(?:n(?:o(?:r(?:e(?:-(?:e[a-z]*)?)?)?)?)?)?|-)"
        r"(?=\s|$)"
    )


class _ProgramRule(NamedTuple):
    """A protected tool's own program and the words that switch it off."""

    #: the program's name, matched at the start of a command word's last path part
    name: "re.Pattern[str]"
    #: an off word written as an option: `--disable`, `-disable`, `/disable`
    option: "re.Pattern[str]"
    #: the off words and phrases, each as its words
    phrases: Tuple[Tuple[str, ...], ...]


class _EnvRule(NamedTuple):
    """A protected tool's variables: what changes one anywhere in a line, and what does at
    a command word."""

    anywhere: "re.Pattern[str]"
    at_command: "re.Pattern[str]"


@lru_cache(maxsize=32)
def _tool_matchers(
    tool: ProtectedTool,
) -> Tuple[
    Optional[_PackageRule],
    Optional["re.Pattern[str]"],
    Optional[_ProgramRule],
    Optional[_EnvRule],
]:
    """What refuses a line for one protected tool: its package rule, then the pattern of
    its plugin's removal, its own program's off words, and its variables' patterns. None
    where the tool names nothing of that kind."""
    packages = (
        _PackageRule(tool.packages, tuple(_PACKAGE_VERBS), installs=False)
        if tool.packages
        else None
    )
    plugin = program = env = None
    if tool.plugins:
        plugin = re.compile(
            r"\bplugins?\s+(?:[^|;&\n]{0,64}?\s)?" + _PLUGIN_OFF_VERBS + r"(?![\w-])"
            r"[^|;&\n]{0,256}?(?:" + _names_source(tool.plugins) + r"|(?<!\S)(?:--all|-a)(?!\S))"
        )
    if tool.commands and tool.off_subcommands:
        words = [w.lower() for w in tool.off_subcommands if " " not in w]
        program = _ProgramRule(
            re.compile(_names_source(tool.commands) + _PROGRAM_SUFFIX + r"(?![\w.-])"),
            re.compile(
                r"(?:--?|/)(?:" + "|".join(re.escape(w) for w in words) + r")(?:=.*)?"
                if words
                else r"(?!)",
                re.S,
            ),
            tuple(tuple(w.lower().split(" ")) for w in tool.off_subcommands),
        )
    if tool.env_vars:
        name = "(?:" + "|".join(re.escape(v.lower()) for v in tool.env_vars) + ")"
        env = _EnvRule(
            re.compile(
                _env_set_source(name, name)
                + "|"
                + _env_saved_source(name)
                + "|"
                + _env_changed_source(name)
            ),
            re.compile(_env_command_source(name)),
        )
    return packages, plugin, program, env


@lru_cache(maxsize=32)
def _tool_vocabulary(tool: ProtectedTool) -> "re.Pattern[str]":
    """The words a line names when it may do to the tool what its rules refuse, with the
    name held in a variable: a package manager's removal verb or program, a plugin's off
    verb, an off word of the tool's program, a keyword that sets or unsets a variable."""
    words: List[str] = []
    if tool.packages:
        for family, (removals, _) in _PACKAGE_VERBS.items():
            words += [v for v in removals if not v.startswith("-")]
            words += sorted(_PACKAGE_PROGRAMS.get(family, _NO_VERBS))
        words += ["pip", "uv", "pipx"]
    if tool.plugins:
        words += ["uninstall", "remove", "rm", "disable", "delete"]
    if tool.commands:
        words += [w.lower() for phrase in tool.off_subcommands for w in phrase.split(" ")]
    if tool.env_vars:
        words += list(_ENV_KEYWORDS)
    alternatives = "|".join(re.escape(w) for w in sorted(set(words)))
    return re.compile(r"(?<![\w-])(?:" + (alternatives or r"(?!)") + r")(?![\w-])")


def _assigned_words(text: str) -> Tuple[str, bool]:
    """``text`` with each `$name`, `${name}`, `%name%` and `$env:name` read as the word the
    line assigns to that name (`p=acme; npm rm $p`), for the first ``_ASSIGNED_READ``
    assignments; and whether the line holds more than that. A reading beside the others:
    it only adds what they could not see."""
    out = text
    for count, m in enumerate(_ASSIGNED.finditer(text)):
        if count == _ASSIGNED_READ:
            return out, True
        name = re.escape(m.group(1))
        word = m.group(2).replace("\\", "\\\\")  # the word as it stands, no group of its own
        out = re.sub(r"\$\{?(?:env:)?" + name + r"\}?(?!\w)|%" + name + "%", word, out)
    return out, False


class _ToolReadings(NamedTuple):
    """The readings a protected tool's rules are matched in, whether a reading holds more
    assignments than are read in, and those of :func:`_lines_apart`."""

    texts: Tuple[str, ...]
    past_bound: bool
    apart: Tuple[str, ...] = ()


def _tool_readings(raw: str, variants: Tuple[str, ...]) -> _ToolReadings:
    """The readings a protected tool's rules are matched in: the line's own (``variants``),
    then, where it holds more than one line, with each line a command of its own (the
    readings above join lines, and a command word is one only at a line's start), then
    each with its assigned words read in."""
    readings = variants
    if "\n" in raw:
        lined = re.sub(r"[\r\n]+", " ; ", re.sub(r"\\\r?\n", "", raw))
        readings += _command_readings(lined)
    assigned = [_assigned_words(r) for r in readings]
    return _ToolReadings(
        tuple(dict.fromkeys(readings + tuple(text for text, _ in assigned))),
        any(past for _, past in assigned),
        _lines_apart(raw),
    )


def _program_switched_off(rule: _ProgramRule, words: Tuple[_Word, ...], k: int) -> bool:
    """Whether the command word ``words[k]`` is the protected program, run with an off word:
    its first word that is no option, or the next one where that first follows an option
    that may take it as its value (``--config f uninstall``), or an off option anywhere
    (``--disable``). Read up to ``_PROGRAM_ARGS_READ`` characters past the program."""
    offset, word = words[k]
    if not rule.name.match(_bare_word(word)):
        return False
    stop = offset + len(word) + _PROGRAM_ARGS_READ
    plain: List[Tuple[str, bool]] = []  # each word that is no option, and whether one is before it
    after_option = False
    for at, arg in words[k + 1 :]:
        if at > stop:
            break
        arg = arg.strip("'\"")
        if rule.option.fullmatch(arg):
            return True
        if arg.startswith("-"):
            after_option = "=" not in arg
            continue
        plain.append((arg, after_option))
        after_option = False
    starts = [0, 1] if plain and plain[0][1] else [0]
    found = [arg for arg, _ in plain]
    return any(tuple(found[s : s + len(p)]) == p for s in starts for p in rule.phrases)


#: The names ``recusal`` runs under as a command word: its console script (any path, with
#: ``.exe`` or the like) and its module after ``python -m`` / ``py -m`` (the module word is
#: a command word there, as is ``-mrecusal`` written as one word).
_CONSENT_PROGRAM = re.compile(
    r"(?:-m\s*)?recusal(?:\.__main__)?(?:\.exe|\.cmd|\.bat|\.ps1|\.py)?(?:[@=<>~!].*)?"
    r"|(?:\$\(|`).*\brecusal\b.*"
)
#: The init options that take a value: a word read as one is its value, not an answer.
_INIT_VALUE_OPTIONS = (
    "--dir",
    "--posture",
    "--writable-root",
    "--launcher",
    "--host",
    "--scope",
    "--python",
    "--audit",
)
#: A command substitution that names recusal, quoted or not: `$(which recusal)`.
_SUBSTITUTED_PROGRAM = re.compile(
    r"[\"']?(?:\$\([^()`]*\brecusal\b[^()`]*\)|`[^`]*\brecusal\b[^`]*`)[\"']?"
)
#: The runners that hand a command its words from stdin.
_STDIN_ARGUMENTS = frozenset({"xargs", "parallel"})
#: find's options that run a command: the words after one are that command's.
_FIND_EXEC = re.compile(r"(?<!\S)-(?:exec|execdir|ok|okdir)\s+")
#: A word the shell rewrites before init sees it: a variable, a substitution.
_DYNAMIC_WORD = re.compile(r"[$`]")
#: Programs that give the program they start a terminal of its own (a pseudo-terminal or a
#: console window), where init's confirmation could be typed. Among their words, recusal
#: with init after it is read as run (`tmux new -d 'recusal init'`).
_TERMINAL_LAUNCHERS = frozenset(
    {"script", "expect", "unbuffer", "empty", "winpty", "screen", "tmux", "dtach", "abduco"}
    | {"zellij", "su", "ssh", "xterm", "gnome-terminal", "konsole", "x-terminal-emulator"}
    | {"wt", "conhost", "start", "start-process", "saps"}
)
#: Python code that makes a terminal for a program it starts (its `pty` module, pexpect).
_PYTHON_TERMINAL = re.compile(r"\b(?:pty|pexpect|ptyprocess)\b|openpty")
#: What splits such a program's words into the words of the command it starts: blanks,
#: shell punctuation, quotes, a list's brackets and commas, and PowerShell's `@`.
_LAUNCHED_SPLIT = re.compile(r"[\s;&|()<>`'\",\[\]{}@]+")


def _given_words(words: Tuple[_Word, ...], k: int) -> Tuple[List[str], List[str]]:
    """The words the program at ``words[k]`` is given, two ways: as a shell gives them (a
    redirection and its target dropped, nothing past a comment, ``#`` or PowerShell's
    ``<#``), and every word as written, as cmd.exe gives them (``#`` is a word there)."""
    shell: List[str] = []
    every: List[str] = []
    target = ended = False
    for _at, word in words[k + 1 :]:
        every.append(word)
        if ended:
            continue
        if target:  # the word a redirection sends to or reads from
            target = False
            continue
        if word.startswith(("#", "<#")):
            ended = True
            continue
        redirect = _REDIRECT_WORD.fullmatch(word)
        if redirect:
            target = not redirect.group(1)
            continue
        shell.append(word)
    return shell, every


def _init_could_grant(options: Sequence[str]) -> bool:
    """Whether ``recusal init`` given ``options`` (its words after ``init``, quotes
    stripped) could give the consent: with ``--allow-cleanup`` set to anything but ``no``
    (argparse's abbreviations included: ``--al yes``, ``--allow-cleanup=yes``; the last
    one given wins, as in argparse), with no answer at all, or with a word the shell
    rewrites (a variable, a command's output) anywhere but as an option's value
    (`--allow-cleanup no $X`). Words after ``--`` are not read: init takes none, so argparse
    refuses them. Not refused: an answer of ``no``, ``--repair-launcher`` (which never
    asks) and ``--help``."""
    answer: Optional[str] = None
    harmless = False
    for i, arg in enumerate(options):
        if arg == "--":
            break
        name, eq, value = arg.partition("=")
        if _DYNAMIC_WORD.search(arg) and not (i > 0 and options[i - 1] in _INIT_VALUE_OPTIONS):
            # `--allow-cleanup no $X`: what the shell puts here could be a yes
            if not any(name.startswith(o) for o in _INIT_VALUE_OPTIONS if eq):
                return True
        if len(name) >= 4 and "--allow-cleanup".startswith(name):
            following = options[i + 1] if i + 1 < len(options) else ""
            # `no>out.txt`: a redirection glued to the word is not part of it
            answer = re.split(r"[<>|&;]", value if eq else following)[0]
        elif name == "-h" or (len(name) >= 3 and "--repair-launcher".startswith(name)):
            harmless = True
        elif len(name) >= 4 and "--help".startswith(name):
            harmless = True
    if answer is None and harmless:
        return False
    return answer != "no"


def _recusal_could_grant(args: Sequence[str], from_stdin: bool) -> bool:
    """Whether recusal given ``args`` (quotes stripped) could give the consent: ``init``
    with options that could (:func:`_init_could_grant`), or a subcommand the shell computes
    (`recusal $sub`). ``from_stdin``: ``xargs`` or ``parallel`` runs it, adding words from
    stdin after the line's, so no words at all, or ``init`` with any, could."""
    if not args:
        return from_stdin
    first = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
    if first is not None and _DYNAMIC_WORD.search(args[first]):
        return True  # `recusal $sub`: the subcommand is not on the line
    if first is None or args[first] != "init":
        return False
    return from_stdin or _init_could_grant(args[first + 1 :])


def _statement_ends(text: str) -> List[int]:
    """Where each statement of ``text`` ends: at a `;`, `&`, `|` or new line outside
    quotes, and at the end of the text."""
    ends: List[int] = []
    quote = ""
    for i, c in enumerate(text):
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in ";&|\n":
            ends.append(i)
    ends.append(len(text))
    return ends


def _launched_could_grant(statement: str) -> bool:
    """Whether ``statement``, which starts with a program that gives what it starts a
    terminal (:data:`_TERMINAL_LAUNCHERS`, or Python code that makes one), starts
    ``recusal init`` where it could give the consent: recusal among its words, read to the
    statement's end with quotes, brackets, a list's commas and shell punctuation as blanks
    (`tmux new -d 'recusal init'`, `expect -c 'spawn recusal init; send y'`,
    `Start-Process recusal -ArgumentList @('init')`)."""
    parts = [p for p in _LAUNCHED_SPLIT.split(statement) if p][1:]
    for i, part in enumerate(parts):
        if _CONSENT_PROGRAM.fullmatch(_bare_word(part)) and _recusal_could_grant(
            parts[i + 1 :], False
        ):
            return True
    return False


def _grants_consent(texts: Iterable[str]) -> bool:
    """Whether a line plainly runs ``recusal init`` where it could give the cleanup
    consent (:func:`_init_could_grant`: an answer other than ``no``, none at all, or a word
    the shell rewrites where it could become one). Not refused: an answer of ``no``,
    ``--repair-launcher``, ``--help``, and every other ``recusal`` command.

    ``recusal`` is found where :func:`_command_words` finds a command: by any path, after
    ``python -m``, ``py -3.12 -m``, ``uvx``, ``pipx run``, ``uv run``, ``sudo``, ``env``, a
    shell's ``-c`` and the other runner words; as a substitution that names it (`$(which
    recusal) init`); as what ``find -exec`` runs; and among the words of a program that
    gives what it starts a terminal (:func:`_launched_could_grant`). Its words are read to
    the end of the command, as a shell gives them (a comment and a redirection's target
    dropped) and as written, with PowerShell's `-ArgumentList "init","--allow-cleanup","yes"`
    split at its commas.

    These are the plain forms. The grant itself is written only after a confirmation typed
    at a terminal (:func:`recusal.__main__.cleanup_question`), however recusal is started,
    so a form this does not read (a name the shell completes or computes, a brace list, a
    launcher it does not name) writes nothing where no one can type that yes."""
    readings = list(texts)
    for text in list(readings):
        if "recusal" not in text:
            continue
        # `$(which recusal) init`: the substitution read as the program it names
        named = _SUBSTITUTED_PROGRAM.sub("recusal", text)
        if named != text:
            readings.append(named)
        # `find . -exec recusal init {} +`: what find runs, read as a command of its own
        readings += [text[m.end() :] for m in _FIND_EXEC.finditer(text)]
    for text in readings:
        if "recusal" not in text:
            continue
        ends: List[int] = []
        launched: Set[int] = set()  # the statements read from a terminal program's word
        for at, words, k in _command_words(text):
            bare = _bare_word(words[k][1])
            program = bare.lower()
            for suffix in (".exe", ".cmd"):
                if program.endswith(suffix):
                    program = program[: -len(suffix)]
            if program in _TERMINAL_LAUNCHERS or (
                _RUNNER_PYTHON.fullmatch(program) and _PYTHON_TERMINAL.search(text)
            ):
                ends = ends or _statement_ends(text)
                s = bisect.bisect_left(ends, at)
                # one reading a statement: from its first such program to its end, which
                # holds the words of any other in it
                if s not in launched:
                    launched.add(s)
                    if _launched_could_grant(text[at : ends[s]]):
                        return True
            if not _CONSENT_PROGRAM.fullmatch(bare):
                continue
            from_stdin = any(_bare_word(w) in _STDIN_ARGUMENTS for _, w in words[:k])
            for given in _given_words(words, k):
                args = [
                    piece.strip("'\"")
                    for w in given
                    # PowerShell's `-ArgumentList "init","--allow-cleanup","yes"`
                    for piece in (w.split(",") if '","' in w or "','" in w else [w])
                ]
                if _recusal_could_grant(args, from_stdin):
                    return True
    return False


def _command_offsets(text: str) -> Iterable[int]:
    """Where each command word of ``text`` starts, and where its last path part does
    (``/usr/bin/env``), each once."""
    offsets: Dict[int, None] = {}
    for at, words, k in _command_words(text):
        offsets[at] = None
        word = words[k][1]
        cut = max(word.rfind("/"), word.rfind("\\"))
        if cut >= 0:
            offsets[at + cut + 1] = None
    return offsets


#: The options that carry a commit's or a pull request's message, title or body.
_MESSAGE_OPTIONS = frozenset({"-m", "--message", "-b", "--body", "-t", "--title"})
#: A message option with its quoted text in the same word: `-m"text"`, `--message='text'`.
_GLUED_MESSAGE = re.compile(r"(?:--(?:message|body|title)=|-m)(?=['\"])", re.IGNORECASE)
#: A whole quoted word whose text no shell expands: no `$`, backtick or backslash in it.
_PLAIN_QUOTED = re.compile(r"'[^']*'|\"[^\"$`\\]*\"")


def _without_messages(raw: str) -> str:
    """``raw`` with the quoted message, title or body of a ``git commit`` or a ``gh pr``
    emptied: text a commit records, never a command it runs. Only where ``git`` or ``gh``
    is the command's first word (past `NAME=value` words), so ``eval`` or a shell's ``-c``
    in front keeps the text read; and only a quoted word no shell expands (no ``$``,
    backtick or backslash), so ``-m "$(acme-guard uninstall)"`` is read as before."""
    low = raw.lower()
    if "commit" not in low and "gh" not in low:
        return raw
    cuts: List[Tuple[int, int]] = []
    for words in _simple_commands(raw, True):
        k = 0
        while k < len(words) and _ASSIGN_WORD.match(words[k][1]):
            k += 1
        said = [w.lower() for _, w in words[k:]]
        if not said:
            continue
        head = _bare_word(said[0])
        if head.endswith(".exe"):
            head = head[:-4]
        if not (
            (head == "git" and "commit" in said[1:6]) or (head == "gh" and said[1:2] == ["pr"])
        ):
            continue
        for j in range(k + 1, len(words)):
            at, word = words[j]
            value: Optional[_Word] = None
            if word.lower() in _MESSAGE_OPTIONS or (
                head == "git" and re.fullmatch(r"-[a-z]*m", word.lower())
            ):
                value = words[j + 1] if j + 1 < len(words) else None
            else:
                glued = _GLUED_MESSAGE.match(word)
                if glued:
                    value = (at + glued.end(), word[glued.end() :])
            if value and _PLAIN_QUOTED.fullmatch(value[1]):
                cuts.append((value[0] + 1, value[0] + len(value[1]) - 1))
    if not cuts:
        return raw
    out: List[str] = []
    last = 0
    for start, end in sorted(cuts):
        if start >= last:
            out.append(raw[last:start])
            last = end
    out.append(raw[last:])
    return "".join(out)


def _tool_switched_off(tool: ProtectedTool, readings: _ToolReadings) -> List[str]:
    """What a line does to a protected tool, each as words for the refusal; none where it
    leaves the tool alone."""
    packages, plugin, program, env = _tool_matchers(tool)
    texts = readings.texts
    done: List[str] = []
    if packages and _mutates_package(texts, packages, readings.apart):
        done.append("removes a package")
    if plugin and any(_program_off(r, _PLUGIN_HOST, plugin, after=True) for r in texts):
        done.append("removes or disables a plugin")
    if program and any(
        _program_switched_off(program, words, k)
        for text in texts
        for _, words, k in _command_words(text)
    ):
        done.append("runs an uninstall or disable subcommand")
    if env and (
        _search_any(env.anywhere, texts)
        or any(
            env.at_command.match(text, offset)
            for text in texts
            for offset in _command_offsets(text)
        )
    ):
        done.append("sets, unsets or overrides an environment variable")
    if (
        readings.past_bound
        and not done
        and _search_any(_READS_VARIABLE, texts)
        and _search_any(_tool_vocabulary(tool), texts)
    ):
        # a name held in a variable past the assignments read could be any of the above
        done.append(
            f"may, through a variable past the first {_ASSIGNED_READ} assignments read, "
            "remove or switch off part"
        )
    return done


def _command_readings(raw: str) -> Tuple[str, ...]:
    """The readings a command's verbs and markers are matched in: lowercased with its
    blanks joined, then without its quotes and escapes (``_deobfuscate``), then each again
    with bash's ``$'...'`` decoded, and with cmd.exe's ``^`` escape gone. Each reading
    stands beside the others, never in another's place."""
    cmd = _norm(raw)
    readings: Tuple[str, ...] = (cmd, _deobfuscate(cmd))
    if "$'" in raw:  # bash's `$'\x2ecodex'` is `.codex`; decoded before lowercasing
        decoded = _norm(_ansi_c_words(raw))
        readings += (decoded, _deobfuscate(decoded))
    if "^" in cmd:  # cmd.exe's escape: `.co^dex` is `.codex`, `.git^.` is `.git.`
        readings += tuple(v.replace("^", "") for v in readings if "^" in v)
    return readings


#: Codex's config files, a profile's included: ``config.toml`` and ``<name>.config.toml``
#: in Codex's folder are each a user layer that can switch hooks off (config/src/loader).
_CODEX_CONFIG_FILE = re.compile(r"\.?codex/+(?:[^\s'\"/|;&<>]*\.)?config\.toml\b", re.IGNORECASE)
#: A word that names files by another spelling: a Windows 8.3 short name (``CODEX~1`` for
#: ``.codex``) or a wildcard (``.c*x``, ``.cod?x``, ``.[c]odex``).
_OTHER_SPELLING = re.compile(r"[^\s'\"|;&<>()]+")
#: A PowerShell parameter with its value bound by a colon (`-Path:`), and a list's comma
_PS_BOUND = re.compile(r"^-[\w-]{1,64}:")
_PS_PIECES = re.compile(r",")
#: The home folder as a shell or PowerShell writes it at the start of a path.
_HOME_WORD = re.compile(
    r"^(?:~|\$home|\$\{home\}|\$env:home|\$env:userprofile|%userprofile%)(?=[\\/])",
    re.IGNORECASE,
)


def _home_folder() -> str:
    return os.path.expanduser("~").replace("\\", "/")


_SPELLED_OTHERWISE = re.compile(r"~\d|[*?\[]")
#: A word that is no path under the folder the line runs in: one from a root, a drive, the
#: home folder or a variable.
_ROOTED_WORD = re.compile(r"[\\/~$%]|[A-Za-z]:")
#: Folders one line may move into and have its wildcards read under; more refuse the line.
_MAX_MOVES = 16
#: Longer words are left as written: no path Windows or a shell resolves is this long.
_MAX_WORD = 4096
#: The short names Windows gives the protected folders, read when the name cannot be
#: resolved on disk (a variable before it, or a folder not made yet).
_SHORT_STEMS = (
    (re.compile(r"(?i)(?<![^\\/])codex~\d+(?![^\\/])"), ".codex"),
    (re.compile(r"(?i)(?<![^\\/])claude~\d+(?![^\\/])"), ".claude"),
    (re.compile(r"(?i)(?<![^\\/])git~\d+(?![^\\/])"), ".git"),
    (re.compile(r"(?i)(?<![^\\/])site-p~\d+(?![^\\/])"), "site-packages"),
    (re.compile(r"(?i)(?<![^\\/])dist-p~\d+(?![^\\/])"), "dist-packages"),
    (re.compile(r"(?i)(?<![^\\/])recusa~\d+(?![^\\/])"), "recusal"),
)
#: Entries a line's wildcards may read from disk, in all: `ls C:/*/*/*/*` would walk the
#: whole drive. A line that needs more is refused, so a protected name cannot hide behind a
#: costly wildcard read first.
_MAX_ENTRIES = 65536
#: Names a line's wildcards may be compared with, in all: each comparison is quick, but a
#: line of hundreds of wildcards in a folder of thousands would run past the hook's limit
_MAX_MATCHES = 1 << 20
#: Names a line's wildcards may resolve (follow to where a link leads), in all: on Windows
#: each is a call into the file system. Each is a name read once, so as many as are read
_MAX_RESOLVED = _MAX_ENTRIES
#: Folders a `**` reads down: `venv/lib/python3.12/site-packages/x.pth` is four
_GLOBSTAR_DEPTH = 5
#: Seconds a call may spend reading from disk in all, every command value it carries
#: together (``_Call.disk_seconds``: each pass that reads a line's wildcards, short names
#: and links, and the protected folders' listings): a line read past them is refused,
#: whatever part of the reading is slow. The copies a line's loops make and its parameters'
#: values are made by as many seconds from the call's start
_READ_SECONDS = 15.0
#: Seconds reading and judging every reading of a line may take before the next is judged,
#: well inside Codex's 60-second hook limit: past them the line is refused. Checked again
#: as a call's judging ends: a call judged for longer is refused (``too_slow_to_judge``)
_JUDGE_SECONDS = 30.0


class _TooManyNames(Exception):
    pass


class _TooDeep(_TooManyNames):
    """:class:`recusal._powershell.TooDeep`: refused, and another asker may have room."""


class _TooLate(_TooManyNames):
    """Copies not made by the time they were given: another asker may be given longer."""


#: A network path (`\\host\share`, `//host/share`, `\\?\UNC\host\share`): the gate reads
#: no disk there, so a command never makes it reach a host the command's own sandbox would
#: not. A local path written long (`\\?\C:\...`, `\\.\C:\...`, `\??\C:\...`) is not one.
_NETWORK_PATH = re.compile(r"[\\/]{2}(?![?.][\\/])")
_LONG_PREFIX = re.compile(r"[\\/](?:[\\/][?.]|\?\?)[\\/]")
#: A volume by its own name (`mountvol` lists them): the drive it is mounted at is read
_VOLUME = re.compile(r"[\\/](?:[\\/][?.]|\?\?)[\\/](volume\{[0-9a-f-]{36}\})[\\/]?", re.IGNORECASE)


class _UnreadPath(Exception):
    """A wildcard under a device path the gate does not resolve to a drive."""


def _volume_drive(name: str) -> Optional[str]:
    """The drive (``C:\\``) a volume named ``Volume{...}`` is mounted at, else None."""
    if os.name != "nt":
        return None
    try:
        import ctypes

        buffer = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_ulong(0)
        kernel32 = getattr(ctypes, "windll").kernel32  # Windows only
        ok = kernel32.GetVolumePathNamesForVolumeNameW(
            "\\\\?\\" + name.lower().replace("volume", "Volume") + "\\",
            buffer,
            len(buffer),
            ctypes.byref(size),
        )
    except (OSError, AttributeError, ValueError):
        return None
    drive = buffer.value if ok else ""
    return drive if re.match(r"[A-Za-z]:\\$", drive) else None


def _local_spelling(path: str) -> str:
    """``path`` with a volume's own name read as its drive."""
    m = _VOLUME.match(path)
    if not m:
        return path
    drive = _volume_drive(m.group(1))
    return drive + path[m.end() :] if drive else path


#: Whether a wildcard reaches dot names: PowerShell's does, bash's and zsh's do not
_DOT_NAMES_MATCH = os.name == "nt"
#: set while a line is judged for where its programs write (:func:`_removal_lines`): a part that
#: is only ``*`` then reaches no dot name, as in bash, unless the line makes it
_STARS_SKIP_DOTS: "contextvars.ContextVar[bool]" = contextvars.ContextVar(
    "recusal_stars_skip_dots", default=False
)
#: A line that makes bash's or zsh's wildcards reach dot names, read once its case,
#: underscores, escapes and quotes are gone (zsh ignores case and `_` in an option's name;
#: `no...` and `unsetopt` name the same option): `dotglob`, `GLOBIGNORE`, zsh's
#: `globdots`, its short `set -4`, or options set by pattern (`setopt -m`)
_DOT_SWITCH = re.compile(
    r"dotglob|globignore|globdots|\bset(?:opt)?\s+[-+]\w*4|\b(?:un)?setopt\s+[-+]\w*m"
)
#: zsh's `D` qualifier, after a wildcard in the same word (`*(D)`, `*/hooks.json(Dom[1])`)
_DOT_QUALIFIER = re.compile(r"[*?\]][^\s()]*\([^()\s]*D[^()\s]*\)")


#: zsh started with GLOB_DOTS (`zsh -4 -c`, `zsh -f4c`)
_ZSH_DOTS = re.compile(r"\bzsh(?:\.exe)?(?:\s+-\w+)*\s+[-+]\w*4")
#: A line that makes bash's or zsh's wildcards ignore case, read as :data:`_DOT_SWITCH` is:
#: bash's `nocaseglob`, zsh's `NO_CASE_GLOB` (`no_case_glob`, `unsetopt caseglob`), or
#: options set by pattern
_NOCASE_SWITCH = re.compile(r"nocaseglob|caseglob|\b(?:un)?setopt\s+[-+]\w*m")


#: zsh's `(#i)` glob flag: case ignored in the pattern after it
_ZSH_NOCASE_FLAG = re.compile(r"\(#[a-z0-9]*i")


def _without_substitutions(low: str) -> str:
    """``low`` with every short `$(...)` and `${...}` gone, then as :func:`_dot_switch`
    reads it: a substitution that makes nothing (`nocase$(:)glob`) leaves the option's
    name whole."""
    s = re.sub(r"\$\([^()\n]{0,64}\)|\$\{[^{}\n]{0,64}\}", "", low)
    return re.sub(r"[\\_'\"`{},-]", "", s)


def _nocase_switch(command: str) -> bool:
    """Whether ``command`` makes its wildcards ignore case under bash or zsh."""
    low = command.lower()
    loose = re.sub(r"\$\(\)|\$\{\}|[\\_'\"`{},-]", "", low)
    return bool(
        _NOCASE_SWITCH.search(loose)
        or _NOCASE_SWITCH.search(low)
        or _NOCASE_SWITCH.search(_without_substitutions(low))
        or _ZSH_NOCASE_FLAG.search(low)
    )


def _dot_switch(command: str) -> bool:
    """Whether ``command`` makes its wildcards reach dot names under bash or zsh: its
    option's name read with case, `_`, `-`, escapes, quotes, braces and empty substitutions
    gone (`dot{,}glob`, `dot$()glob`, `--glob-dots`), or zsh started with `-4`."""
    low = command.lower()
    loose = re.sub(r"\$\(\)|\$\{\}|[\\_'\"`{},-]", "", low)
    return bool(
        _DOT_SWITCH.search(loose)
        or _DOT_SWITCH.search(low)
        or _DOT_SWITCH.search(_without_substitutions(low))
        or _ZSH_DOTS.search(low)
        or _DOT_QUALIFIER.search(command)
    )


def _reaches_network(path: str) -> bool:
    r"""Whether reading ``path`` could reach another host: a network path, or a path written
    long that does not go on to a drive letter (`\\?\\\host`, `\\.\GLOBALROOT\...`,
    `\??\UNC\host`)."""
    if _NETWORK_PATH.match(path):
        return True
    if _LONG_PREFIX.match(path):
        return not re.match(r"[A-Za-z]:(?:[\\/]|$)", path[4:])
    return False


#: bash's character classes, as fnmatch reads a range
_POSIX_CLASSES = {
    "alpha": "a-zA-Z",
    "upper": "A-Z",
    "lower": "a-z",
    "digit": "0-9",
    "alnum": "a-zA-Z0-9",
    "xdigit": "0-9a-fA-F",
    # never `!` first: fnmatch reads a set that starts with one as its opposite, so
    # `.bash[[:punct:]]profile` would name every file but `.bash_profile`. And no `/`,
    # which no file's name holds: on Windows fnmatch reads one in a pattern as `\`, and a
    # range ending there runs on over the digits and the letters
    "punct": '"-.!:-@[-`{-~',
    "space": " \t\n\r\f\v",
    "blank": " \t",
    "word": "a-zA-Z0-9_",
}
#: `[:punct:]` as fnmatch was given it before: with `!` first, so a set the class stood
#: first in was read as its opposite. A wildcard is still matched this way too, beside the
#: right way, so that no line refused by that reading passes now
_PUNCT_BEFORE = "!-/:-@[-`{-~"


def _bash_pattern(part: str, punct: str = _POSIX_CLASSES["punct"]) -> str:
    """A bash glob part as fnmatch reads it: `[^x]` is `[!x]`, `[[:alpha:]]` a range, and a
    class fnmatch has no range for matches any one character; an equivalence class or a
    collating symbol (`[[=o=]]`, `[[.o.]]`) is the character it names, or any one character
    for a name longer than one (`[[.hyphen.]]`). ``punct``: the range `[:punct:]` is given."""
    classes = dict(_POSIX_CLASSES, punct=punct)
    part = part.replace("[^", "[!")
    part = re.sub(
        r"\[([=.])(.{1,64}?)\1\]",
        lambda m: m.group(2) if len(m.group(2)) == 1 else "\x01-\U0010ffff",
        part,
    )
    return re.sub(
        r"\[:(\w+):\]",
        lambda m: classes.get(m.group(1).lower(), "\x01-\U0010ffff"),
        part,
    )


def _matching(
    part: str, entries: List[Tuple[str, bool]], files: bool, dots: bool, no_case: bool
) -> List[str]:
    """The names of ``entries``, a folder's, that the wildcard ``part`` matches: of folders alone
    without ``files``, of dot names too with ``dots``, in either case with ``no_case``."""
    globs = list(dict.fromkeys((_bash_pattern(part), _bash_pattern(part, _PUNCT_BEFORE))))
    if no_case:
        globs = [g.lower() for g in globs]
    return [
        name
        for name, is_dir in entries
        if (dots or not name.startswith("."))
        and (files or is_dir)
        and any(fnmatch.fnmatch(name.lower() if no_case else name, g) for g in globs)
    ]


def _bounded_glob(
    pattern: str,
    budget: List[float],
    listed: Optional[Dict[str, List[Tuple[str, bool]]]] = None,
    dot_names: bool = False,
    no_case: bool = False,
) -> List[str]:
    r"""The files ``pattern`` names, reading at most ``budget[0]`` entries in all: ``*``,
    ``?`` and ``[...]`` in any part (bash's ``[^...]`` and ``[[:class:]]`` too). On
    Windows dot names match as well: PowerShell, Codex's shell there, reads ``?codex`` as
    ``.codex``, where bash's glob would skip it. Elsewhere a part not starting with ``.``
    skips them, as bash and zsh do. A trailing ``/`` is kept. Each
    folder is read once per ``listed``. Raises :class:`_TooManyNames` when the budget runs
    out. While a call is judged, a folder is read from disk once and a wildcard compared with
    its names once (:attr:`_Call.folders`, :attr:`_Call.matched`); asked again it takes as much
    of the budget as before, and no time. A network path reads nothing; under another device
    path the gate does not resolve to a drive (`\\?\GLOBALROOT\...`), raises
    :class:`_UnreadPath`."""
    pattern = _local_spelling(pattern)
    if _reaches_network(pattern):
        if _LONG_PREFIX.match(pattern) and not re.match(r"unc[\\/]", pattern[4:], re.IGNORECASE):
            raise _UnreadPath
        return []
    pattern = _LONG_PREFIX.sub("", pattern, count=1) if _LONG_PREFIX.match(pattern) else pattern
    listed = {} if listed is None else listed
    s = pattern.replace("\\", "/")
    drive = re.match(r"[A-Za-z]:/|/+", s)
    root = drive.group(0) if drive else ""
    parts = [p for p in s[len(root) :].split("/") if p]
    known = listed
    call, here = _CALL.get(), ""
    try:
        here = os.getcwd()  # what a relative folder is read from
    except OSError:
        call = None  # not known, so nothing is kept by it

    def names_in(folder: str) -> List[Tuple[str, bool]]:
        if len(budget) > 3 and time.monotonic() > budget[3]:
            raise _TooManyNames
        if folder not in known:
            kept = call.folders.get((here, folder)) if call else None
            if kept is not None:
                budget[0] -= len(kept)
                if budget[0] < 0:
                    raise _TooManyNames
                known[folder] = kept
                return kept
            names: List[Tuple[str, bool]] = []
            try:
                with os.scandir(folder or ".") as entries:
                    for entry in entries:
                        budget[0] -= 1
                        if budget[0] < 0:
                            raise _TooManyNames
                        try:
                            is_dir = entry.is_dir()
                        except OSError:
                            is_dir = False
                        names.append((entry.name, is_dir))
            except OSError:
                pass
            known[folder] = names
            if call:
                call.folders[here, folder] = names
        return known[folder]

    def compared(count: int) -> None:
        # each name a wildcard is compared with: a long line of wildcards in a large folder
        # is refused rather than read past the hook's time limit, and so is one past its
        # deadline
        if len(budget) > 1:
            budget[1] -= count
            if budget[1] < 0:
                raise _TooManyNames
        if len(budget) > 3 and time.monotonic() > budget[3]:
            raise _TooManyNames

    def joined(folder: str, name: str) -> str:
        return folder + name if not folder or folder.endswith("/") else folder + "/" + name

    # past this part only `*` is written, and no more of a folder's name: a `.` alone is the
    # folder it stands in, `..` is not
    bare = len(parts)
    while _STARS_SKIP_DOTS.get() and bare and re.fullmatch(r"\*+|\.", parts[bare - 1]):
        bare -= 1
    current = [root]
    for i, part in enumerate(parts):
        by_system = _DOT_NAMES_MATCH and i < bare
        last = i == len(parts) - 1 and not s.endswith("/")  # `*/` names folders only
        found: List[str] = []
        if part == "**":
            # bash's `globstar` and zsh: zero or more folders, read `_GLOBSTAR_DEPTH` deep (a
            # virtual environment's `site-packages` lies four below a project's folder), into
            # dot folders only where the line makes those shells' wildcards reach them. One
            # folder down, a dot name matches where a `*` reaches it (PowerShell's `**` is a
            # `*`), as it always did, without being walked further. A final `**` names every
            # file and folder below, as `tee **` does
            frontier = list(current)
            for depth in range(_GLOBSTAR_DEPTH + 1):
                if not last:
                    found += frontier
                if depth == _GLOBSTAR_DEPTH:
                    break
                deeper: List[str] = []
                for folder in frontier:
                    entries_here = names_in(folder)
                    compared(len(entries_here))
                    for name, is_dir in entries_here:
                        path = joined(folder, name)
                        if name.startswith(".") and not dot_names:
                            if depth == 0 and by_system and (last or is_dir):
                                found.append(path)  # one folder down, as a `*`
                            continue
                        if is_dir:
                            deeper.append(path)
                        if last:
                            found.append(path)
                frontier = deeper
            current = list(dict.fromkeys(found))
            if not current:
                break
            continue
        for folder in current:
            if not re.search(r"[*?\[]", part):
                budget[0] -= 1
                if budget[0] < 0:
                    raise _TooManyNames
                path = joined(folder, part)
                if os.path.lexists(path) and (last or os.path.isdir(path)):
                    found.append(path)
                continue
            entries_here = names_in(folder)
            compared(len(entries_here))
            sep = "" if not folder or folder.endswith("/") else "/"
            dots = by_system or dot_names or part.startswith(".")
            asked = (here, folder, part, last, dots, no_case)
            matched = call.matched.get(asked) if call else None
            if matched is None:
                matched = _matching(part, entries_here, last, dots, no_case)
                if call:
                    call.matched[asked] = matched
            found += [folder + sep + name for name in matched]
        current = found
        if not current:
            break
    if s.endswith("/") and parts:
        current = [c + "/" for c in current]
    return current


def _line_budget() -> Dict[str, Any]:
    """What every reading of one line shares, so its caps are the line's, not each pass's:
    entries read, names compared, names resolved (a link's target is looked up), a deadline,
    and the folders and names already read."""
    return {
        "budget": [
            float(_MAX_ENTRIES),
            float(_MAX_MATCHES),
            float(_MAX_RESOLVED),
            time.monotonic() + _READ_SECONDS,
        ],
        "listed": {},
        "reals": {},
    }


def _long_names(
    command: str,
    matters: Callable[[str], bool] = lambda _: True,
    shared: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """``command`` with each word that names files by another spelling followed by the
    files it names that ``matters`` keeps, relative to the working folder when they lie
    inside it: an 8.3 short name resolved on disk (``Remove-Item CODEX~1\\hooks.json`` is
    ``.codex/hooks.json``), else the short names of the protected folders read by their
    pattern; a wildcard by the files it matches now. Unchanged when there is none. None when
    the wildcards would read more than ``_MAX_ENTRIES`` entries from disk."""

    def shown(real: str) -> str:
        try:
            rel = os.path.relpath(real, os.getcwd())
        except ValueError:  # another drive
            rel = os.pardir
        return (real if rel.startswith(os.pardir) else rel).replace("\\", "/")

    # entries read, names compared and resolved, and the deadline, shared by every reading
    # of the line; each folder read once and each name resolved once in a line
    state = shared if shared is not None else _line_budget()
    entries: List[float] = state["budget"]
    listed: Dict[str, List[Tuple[str, bool]]] = state["listed"]
    reals: Dict[str, str] = state["reals"]
    # bash's `dotglob` and `GLOBIGNORE`, zsh's `globdots` and `(D)`: a wildcard reaches dot
    # names wherever the line sets one; `nocaseglob`, names of either case
    dot_names = _dot_switch(command)
    no_case = _nocase_switch(command)
    expanded: Dict[str, str] = {}  # each word read once

    def realpath(f: str) -> str:
        if f not in reals:
            entries[2] -= 1
            if entries[2] < 0 or time.monotonic() > entries[3]:
                raise _TooManyNames
            try:
                reals[f] = os.path.realpath(f)
            except (OSError, ValueError):
                # a name whose target cannot be read (`/proc/<pid>/fd/0`): where it leads
                # is unknown, so the line is refused
                raise _TooManyNames from None
        return reals[f]

    moved: List[str] = []  # each folder the line moves into, worked out once
    moves_read = [False]

    def moved_to() -> List[str]:
        """Each folder the line moves into (``cd``, ``Set-Location``, .NET's own working
        folder), as written and as it is after the moves before it, the home folder read
        where this system has it: `cd ~; Remove-Item .c*` names what `Remove-Item ~/.c*`
        does. More of them than ``_MAX_MOVES`` refuse the line."""
        if not moves_read[0]:
            moves_read[0] = True

            def native(target: str) -> str:
                target = _HOME_HEAD.sub(lambda _: _home_folder(), target, count=1)
                return target.replace("\\", "/")

            moved.extend(native(target) for target in _cd_targets(command))
            running = ""
            for step in _CD.finditer(command):  # one move after another, in the line's order
                target = native(step.group(2))
                rooted = _ROOTED_WORD.match(target) is not None
                running = target if rooted or not running else f"{running}/{target}"
                moved.append(running)
            moved[:] = list(dict.fromkeys(moved))
            if len(moved) > _MAX_MOVES:
                raise _TooManyNames
        return moved

    def expand(match: "re.Match[str]") -> str:
        token = match.group(0)
        if token not in expanded:
            # PowerShell binds a value with a colon (`-Path:.c?dex`) and passes a list with
            # commas (`a.txt,.c?dex`): each piece is read too, beside the word as written
            pieces = _PS_PIECES.split(_PS_BOUND.sub("", token, count=1))
            more = [r for p in pieces if p and p != token for r in (read(p),) if r != p]
            expanded[token] = " ".join([read(token)] + more)
        return expanded[token]

    def read(token: str) -> str:
        if len(token) > _MAX_WORD or not _SPELLED_OTHERWISE.search(token):
            return token
        words: List[str] = []
        # a long prefix's own `?` (`\\?\C:\x`) is no wildcard
        if re.search(r"[*?\[]", token[4:] if _LONG_PREFIX.match(token) else token):
            token = _HOME_WORD.sub(lambda _: _home_folder(), token, count=1)
            found = []
            # `\` a folder's separator (Windows) and, beside it, an escape (`.\c?dex` is
            # bash's `.c?dex`)
            spellings = list(dict.fromkeys((token, _unescaped(token))))
            if not _ROOTED_WORD.match(token):
                # a relative one names files under each folder the line moves into too
                spellings += [f"{folder}/{s}" for folder in moved_to() for s in spellings]
            for spelling in spellings:
                try:
                    found += _bounded_glob(spelling, entries, listed, dot_names, no_case)
                except (OSError, ValueError, re.error):
                    pass
            for f in found:
                real = realpath(f)
                if matters(real) or matters(f):
                    # the name as found and where it leads: a link named `.codex` is
                    # `.codex` whatever folder it points at
                    words += dict.fromkeys((shown(real), f.replace("\\", "/")))
        local = _local_spelling(token)
        if re.search(r"~\d", token) and not _reaches_network(local):
            try:
                real = os.path.realpath(local)
                if os.path.exists(os.path.dirname(real) or real):
                    words.append(shown(real))
            except (OSError, ValueError):
                pass
        if re.search(r"~\d", token):
            guessed = token
            for rx, name in _SHORT_STEMS:
                guessed = rx.sub(name, guessed)
            if guessed != token:
                words.append(guessed.replace("\\", "/"))
        # the names first, where the word stood (`cd .c*x` reads as `cd .codex`); the line as
        # written is read on its own already
        return " ".join(words + [token])

    try:
        return _OTHER_SPELLING.sub(expand, command)
    except (_TooManyNames, _UnreadPath):
        return None


def _names_protected(low: str, protected: Sequence[str]) -> bool:
    """Whether ``low`` names a protected path in either path reading, each reading worked out
    once (a long path is not normalized again for every protected name)."""
    normal, deobfuscated = _norm_path(low), _deobf_path(low)
    return any(seg in normal or seg in deobfuscated for seg in protected)


def _holds_a_part(text: str, protected: Sequence[str]) -> bool:
    """Whether a part of a protected name (a piece between its `/`) is within a piece of
    ``text`` in either path reading of it (:func:`_names_protected`). A folder and a word
    joined with a `/` name a protected path only where one of the two holds a part: the
    join cannot make a piece across them, and folding only takes pieces away. A name with
    no part leaves nothing to look for, so then every text is said to hold one."""
    parts = [part for seg in protected for part in seg.split("/") if part]
    if any(not any(seg.split("/")) for seg in protected):
        return True
    low = text.lower()
    # each piece once: a folder a line moves through holds the same ones again
    pieces = {
        piece
        for reading in (_norm_path(low), _deobf_path(low))
        for line in reading.split("\n")
        for piece in line.split("/")
    }
    return any(part in piece for piece in pieces for part in parts)


def _joined_may_name(folder: str, word: str, holds: Callable[[str], bool]) -> bool:
    """Whether ``folder`` and ``word`` joined may name a protected path: one of the two
    holds a part of one (``holds``, :func:`_holds_a_part`)."""
    return holds(folder) or holds(word)


class _CallMemo:
    """A function's answers, each kept by every argument it was given: held by one call
    (:class:`_Call`), so nothing a call reads is kept past it."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        self.fn = fn
        self.kept: Dict[Tuple[Any, ...], Any] = {}

    def __call__(self, *args: Any) -> Any:
        if args not in self.kept:
            self.kept[args] = self.fn(*args)
        return self.kept[args]


class _Call:
    """What judging one call works out once and asks again. Made as the call begins and
    dropped as it ends (:func:`deny_list_policy`), so a call judged in another thread or
    task, or begun inside this one, has its own: none can empty a table this one reads from,
    move its clock, or give it a path read from another folder, and nothing it holds is
    kept past its call. ``protected`` and ``listed_now`` are the policy's."""

    def __init__(
        self,
        protected: Sequence[str],
        listed_now: Callable[..., Iterable[str]],
        other: bool = False,
    ) -> None:
        #: when the call began: one clock, shared by every command value it carries
        self.started = time.monotonic()
        #: the seconds the call has spent reading from disk so far (:data:`_READ_SECONDS`):
        #: each pass of :func:`_long_names` and each protected folder's listing, summed on
        #: ``time.perf_counter()``. They never overlap, so the sum is the time
        self.disk_seconds = 0.0
        #: the folder the gate runs in, taken once, as the call begins ("" where it cannot
        #: be read): the one a relative name is made whole from and a line is read to begin
        #: in. A wildcard, a listing and a link are read from disk, where the process is
        #: as they are asked
        try:
            self.here = os.getcwd()
        except OSError:
            self.here = ""
        #: whether a tool other than `Bash` is called, whose shell may be PowerShell
        self.other = other
        #: whether a folder and a word, joined, name a protected path
        self.joined_names: Dict[Tuple[str, bool], bool] = {}
        #: whether a folder or a word holds a part of a protected name
        self.holds_a_part = _CallMemo(lambda text: _holds_a_part(text, protected))
        #: the environments the gate runs from (:mod:`recusal._environment`)
        self.environments = _CallMemo(_environment.environments)
        #: each listing's answer
        self.listings = _CallMemo(lambda *asked: tuple(listed_now(*asked)))
        #: what a wildcard is compared with, the names in a folder and whether each is a folder,
        #: by the folder the process was in and the folder as written (:func:`_bounded_glob`)
        self.folders: Dict[Tuple[str, str], List[Tuple[str, bool]]] = {}
        #: the names a wildcard matched there (:func:`_matching`), by those two, the wildcard
        #: and the three ways of matching it
        self.matched: Dict[Tuple[str, str, str, bool, bool, bool], List[str]] = {}
        #: whether a name so found is one the line's readings must see
        self.matters: Dict[str, bool] = {}
        #: a word read from a folder as an absolute path: a line's loop copies join the same
        #: folders and words again and again
        self.full_path = lru_cache(maxsize=4096)(partial(_full_path, self.here))
        #: the copies a line's loops make and the line read as PowerShell, as the first of
        #: :data:`_STORE_READERS` was given them, for the next, and how many letters they hold
        self.made: Dict[Tuple[Any, ...], Tuple[str, ...]] = {}
        self.made_letters = 0
        #: whether one of them was not kept for its letters, and which of them are refused
        #: for their size (never for the clock or the depth of the stack)
        self.made_full = False
        self.refused: Set[Tuple[Any, ...]] = set()
        #: what the texts of the line's copies were read as, as PowerShell
        self.read = _KeptReadings()
        #: each line the gate's own reader of stores has read, and the work that took: read
        #: once more, written back, where nothing refuses the call
        self.lines: Dict[str, int] = {}


#: the call being judged, one for each thread or task that judges one: set as it begins and
#: put back as it ends (:func:`deny_list_policy`)
_CALL: "contextvars.ContextVar[Optional[_Call]]" = contextvars.ContextVar(
    "recusal_deny_list_call", default=None
)


def _judging_in_time() -> None:
    """A look at the clock of the call being judged (:data:`_CALL`): past
    :data:`_JUDGE_SECONDS` from its start the call stops with
    :class:`recusal._credentials.TooSlowToJudge`, and is refused as too slow to judge
    (:func:`deny_list_policy`), nothing it read kept. No look outside a call."""
    call = _CALL.get()
    if call is not None and time.monotonic() - call.started > _JUDGE_SECONDS:
        raise _credentials.TooSlowToJudge


_CD_WORDS = ("cd", "pushd", "chdir", "set-location", "sl", "push-location")
#: .NET's own working folder set, as `Set-Location` sets PowerShell's: a relative path a
#: .NET call is given afterwards is read under it. What follows, to the statement's end
_NET_CD = re.compile(
    r"(?:\[(?:system\.)?environment\]::currentdirectory\s*="
    r"|\[(?:system\.)?io\.directory\]::setcurrentdirectory\s*\()([^;&|\n]{0,512})",
    re.IGNORECASE,
)
_NET_CD_WORD = re.compile(r"[^\s()'\",]+")
#: the commands that may stand round the folder there: no folder themselves
_NET_CD_GETTERS = frozenset(
    {"resolve-path", "rvpa", "convert-path", "cvpa", "get-item", "gi", "join-path"}
)


def _cd_targets(command: str) -> List[str]:
    """Every directory a command ``cd``s or ``pushd``s into, read as the shell reads its
    words, so a quoted name with a space in it is one directory (Codex runs a patch after
    ``cd "a b" &&`` in that directory: apply-patch/src/invocation.rs)."""
    found = [m.group(2) for m in _CD.finditer(command)]
    for part in re.split(r"&&|\|\||[;\n]", command):
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            continue
        if len(words) == 1 and words[0].lower() == "cd":
            found.append("~")  # a bare `cd` moves into the home folder (bash, zsh, pwsh)
        if len(words) >= 2 and words[0].lower() in _CD_WORDS:
            # every word that is not an option, and an option's own value: an option that
            # takes a value (`-StackName s x`) leaves the folder later in the line
            for w in words[1:]:
                if not w.startswith("-"):
                    found.append(w)
                elif ":" in w:
                    found.append(w.split(":", 1)[1].strip("'\""))
    for m in _NET_CD.finditer(command):
        for word in _NET_CD_WORD.findall(m.group(1)):
            if not word.startswith("-") and word.lower() not in _NET_CD_GETTERS:
                found.append(word)
    return found


#: A protected name that is a folder, never a substring of a path: moving or removing that
#: folder is refused, and nothing else about it. An audited Codex gate names each folder that
#: holds its log this way (:func:`recusal.codex.audit_protected_paths`): moving the folder
#: aside, editing the log there and moving it back would leave no name of the log written.
PROTECTED_FOLDER = "<folder>"


def _listing_folder(folder: str, sep: str) -> str:
    """The folder ``Get-ChildItem`` is given, as this system opens it: PowerShell takes a
    ``\\`` for a separator on every system, and where the system's own is ``/`` the
    folder is opened with that. A volume's own name is read as its drive; no folder is
    the one the line runs in, and the home folder is read where this system has it
    (``~``, ``$HOME``, ``$env:USERPROFILE``), as a wildcard under it is."""
    folder = _HOME_HEAD.sub(lambda _: _home_folder(), _local_spelling(folder), count=1)
    if sep == "/":
        folder = folder.replace("\\", "/")
    return folder or "."


def _way_here(folder: str) -> Optional[str]:
    """The name, in ``folder``, of the folder on the way to the one the line runs in: the
    one a listing of ``folder`` holds with everything under it. None where the line runs
    in ``folder`` itself or outside it."""
    try:
        rel = os.path.relpath(os.getcwd(), folder)
    except (OSError, ValueError):  # another drive, or a folder that cannot be read
        return None
    if rel in (os.curdir, os.pardir) or rel.startswith(os.pardir + os.sep) or os.path.isabs(rel):
        return None
    return rel.replace("\\", "/").split("/", 1)[0]


#: Whether a file is hidden by an attribute (Windows) or by a dot before its name
_HIDDEN_BY_ATTRIBUTE = os.name == "nt"


def _listing_hides(name: str, info: Any, by_attribute: bool) -> bool:
    """Whether ``Get-ChildItem`` leaves an item out without ``-Force``, as PowerShell
    reads it on each system: on Windows one with the hidden attribute (``info``: the
    item's ``os.stat``), elsewhere one whose name begins with a dot."""
    if by_attribute:
        return bool(getattr(info, "st_file_attributes", 0) & 2)  # FILE_ATTRIBUTE_HIDDEN
    return name.startswith(".")


def _names_under(folder: str, protected: Sequence[str]) -> List[str]:
    """The protected names a listing of ``folder`` may hold, for a folder that is not on
    disk where the gate reads: ``.codex`` gives ``.codex\\hooks``, as ``.codex/hooks`` is
    protected. A name is cut at each ``/``: where the folder ends with what stands before
    the cut, what stands after it is listed (the folder's own name where nothing does)."""
    low = re.sub(r"/+", "/", folder.lower().replace("\\", "/")).rstrip("/")
    base = folder.rstrip("\\/")
    found: Dict[str, None] = {}
    for seg in protected:
        for cut in (k for k, c in enumerate(seg) if c == "/" and k):
            if low.endswith(seg[:cut]):
                rest = seg[cut + 1 :].replace("/", "\\")
                found[base + "\\" + rest] = None
    return list(found)


#: Each simple command of a line, for the words it reads.
_SIMPLE_PARTS = re.compile(r"&&|\|\||[;\n|&]")
#: A word, quoted or not, as a line holds it; the quotes are dropped after.
_RAW_WORD = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")
#: A redirection's operator in front of its file (`>x`, `2>>x`, `&>x`).
_REDIRECT_HEAD = re.compile(r"^(?:\d*|&)[<>]+&?")
#: A variable set in the line: `D=x`, `export D=x`, `set D=x`, PowerShell's `$D = 'x'`. The
#: value is as long as it is written: one cut short would name another path.
_ASSIGNMENT = re.compile(
    r"(?:^|[\s;&|(])(?:export\s+|set\s+|local\s+|declare\s+|readonly\s+)?\$?(?:env:)?"
    r"([a-z_]\w{0,63})\s*=\s*(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^\s;&|'\"()]+))",
    re.IGNORECASE,
)
#: A variable read in a word: `$D`, `${D}`, `$env:D`, `%D%`.
_VARIABLE_READ = re.compile(r"\$\{?(?:env:)?([a-z_]\w{0,63})\}?|%([a-z_]\w{0,63})%", re.IGNORECASE)
#: A Windows drive as Git Bash and WSL write it: `/c/...`, `/mnt/c/...`.
_POSIX_DRIVE = re.compile(r"^/(?:mnt/)?([a-z])(?=/|$)", re.IGNORECASE)
#: The home folder as a shell names it at the start of a word.
_HOME_HEAD = re.compile(
    r"^(?:~|\$home|\$\{home\}|\$env:(?:userprofile|home)|\$\{env:(?:userprofile|home)\}"
    r"|%userprofile%)(?=[\\/]|$)",
    re.IGNORECASE,
)
#: Programs that move or remove what they name; ``_MOVE_WORDS`` take a destination last.
_MOVE_WORDS = frozenset({"mv", "move", "ren", "rename", "move-item", "mi", "rename-item", "rni"})
_REMOVE_WORDS = frozenset(
    {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri", "unlink", "shred", "trash"}
)
#: More words joined with more folders than this in one line are refused, never read in part.
_MAX_JOINED = 1 << 15


def _line_words(command: str) -> List[List[str]]:
    """Each simple command's words, read as a POSIX shell reads them and, apart, as they are
    written with only their quotes dropped (a Windows path keeps its backslashes)."""
    out: List[List[str]] = []
    for part in _SIMPLE_PARTS.split(command):
        written = [w.strip("'\"") for w in _RAW_WORD.findall(part)]
        try:
            posix = shlex.split(part, posix=True)
        except ValueError:
            posix = []
        for words in (written, posix):
            if words:
                out.append(words)
    return out


def _path_word(word: str) -> Optional[str]:
    """The path a word names, or None: an option's own value (`-Path:x`), a redirection's
    file (`>x`); a bare option names none."""
    word = _REDIRECT_HEAD.sub("", word)
    if word.startswith("-"):
        if ":" not in word:
            return None
        word = word.split(":", 1)[1]
    word = word.strip("'\"")
    return word or None


def _assigned(command: str) -> Dict[str, List[str]]:
    """Each variable the line sets, with every value it is given, its name lowercased."""
    values: Dict[str, List[str]] = {}
    for m in _ASSIGNMENT.finditer(command):
        value = next((g for g in m.groups()[1:] if g is not None), "")
        if value:
            values.setdefault(m.group(1).lower(), [])
            if value not in values[m.group(1).lower()]:
                values[m.group(1).lower()].append(value)
    return values


def _with_values(word: str, values: Dict[str, List[str]]) -> List[str]:
    """``word`` with each variable the line set read as its value: one reading for each
    value a variable is given (the first value of every variable, then the second, ...)."""
    if not values or not _VARIABLE_READ.search(word):
        return []
    out: List[str] = []
    for k in range(max(len(v) for v in values.values())):

        def value(m: "re.Match[str]", k: int = k) -> str:
            found = values.get((m.group(1) or m.group(2)).lower())
            return found[min(k, len(found) - 1)] if found else m.group(0)

        read = _VARIABLE_READ.sub(value, word)
        if read != word and read not in out:
            out.append(read)
    return out


def _native(path: str) -> str:
    """``path`` as this system opens it: the home folder's names read, and on Windows a
    drive Git Bash or WSL writes as ``/c/`` read as ``c:/``."""
    path = _HOME_HEAD.sub(lambda m: os.path.expanduser("~").replace("\\", "/"), path)
    if os.name == "nt":
        path = _POSIX_DRIVE.sub(lambda m: m.group(1) + ":", path.replace("\\", "/"))
    return path


def _whole_path(here: str, path: str) -> str:
    """``path`` as an absolute path, a relative one read from ``here``, the folder the gate
    runs in. A device's name (``con``) is the system's own in whatever folder it is written."""
    if os.name == "nt":
        device = os.path.abspath(path)
        if device.startswith("\\\\.\\"):
            return device
    return os.path.abspath(os.path.join(here, path))


def _full_path(here: str, folder: str, word: str) -> Optional[str]:
    """``word`` read from ``folder`` (from ``here``, the folder the gate runs in, when "") as
    an absolute path, or None when it cannot be. Asked once in a call for each
    (:class:`_Call`)."""
    try:
        return _whole_path(here, os.path.join(_native(folder), _native(word)))
    except (ValueError, OSError):
        return None


def _rooted(name: str) -> bool:
    """A protected name that is an absolute path of its own (``c:/...``, ``/etc/profile``),
    so an absolute path worked out by the gate is compared with it. A name like ``recusal/``
    or ``/.profile`` is a part of a path: the folder the gate runs in may hold it, so a path
    the gate made absolute is never compared with it."""
    return bool(re.match(r"[a-z]:/|/[^/]+/.", name))


def _moved_or_removed(words: List[str]) -> List[str]:
    """What a simple command moves or removes: every path a remove names, and every path a
    move names but its destination (its last, or the value of ``-Destination`` or ``-t``,
    also last of a cluster or glued: :func:`recusal._credentials.names_target`). Where the
    line may be for either shell, what it moves in one of them."""
    readings = [_moved_as(words, c) for c in _credentials.cluster_readings()]
    return list(dict.fromkeys(path for named in readings for path in named))


def _moved_as(words: List[str], cluster: bool) -> List[str]:
    """:func:`_moved_or_removed`, with the clusters of a move read or not."""
    lowered = [os.path.basename(w.replace("\\", "/")).lower() for w in words]
    for i, word in enumerate(lowered):
        stem = word[:-4] if word.endswith(".exe") else word
        if stem == "git" and i + 1 < len(lowered) and lowered[i + 1] in ("mv", "rm"):
            i, stem = i + 1, lowered[i + 1]
        if stem not in _MOVE_WORDS and stem not in _REMOVE_WORDS:
            continue
        args = words[i + 1 :]
        named: List[str] = []
        skip = False
        destination = False
        for j, arg in enumerate(args):
            if skip:
                skip = False
                continue
            low = arg.lower()
            target = _credentials.names_target(arg, cluster)
            if stem in _MOVE_WORDS and (low.startswith("-destination") or target is not None):
                destination = True
                # its value is the next word
                skip = target is True or (target is None and ":" not in low and "=" not in low)
                continue
            path = _path_word(arg)
            if path is not None:
                named.append(path)
        if stem in _MOVE_WORDS and not destination and named:
            named.pop()  # the destination: a move into a folder takes nothing from it
        return named
    return []


def _codex_home_prefix() -> str:
    """Codex's own folder when ``CODEX_HOME`` names one, normalized for matching, else "".

    The default ``~/.codex`` is covered by the ``.codex/hooks`` and ``codex/config.toml``
    entries; a ``CODEX_HOME`` of another name holds the same ``hooks.json``, gate and
    ``config.toml`` under a name no fixed entry can know. A filesystem root is ignored: it
    would refuse every write."""
    home = os.environ.get("CODEX_HOME", "").strip()
    if not home:
        return ""
    full = os.path.abspath(os.path.expanduser(home))
    if os.path.dirname(full) == full:
        return ""
    return _one_folder(full)


def _resolves_into_protected(path: str, protected_paths: Sequence[str]) -> bool:
    """Best-effort symlink resolution for the innocent-name -> protected-target TOCTOU case:
    an attacker creates ``notes.txt`` -> ``.claude/settings.json`` and writes the innocent
    *name*, whose string carries no protected segment. Resolve the path and, if a symlink
    lands it on a protected control path, refuse. The resolved path is made relative to the
    working directory before matching, so the repo's own location on disk can't trip a false
    positive. Best-effort by nature: a link that does not exist at hook time cannot be
    resolved, so an allowlist of writable paths stays the real defense (see SECURITY.md)."""
    if not path:
        return False
    try:
        rel = os.path.relpath(os.path.realpath(path), os.getcwd())
    except (OSError, ValueError):
        return False  # unresolvable / different drive -> fall back to the string checks
    norm = _norm_path(rel.lower())
    return any(seg in norm for seg in protected_paths)


def _search_any(rx: "re.Pattern[str]", variants: Iterable[str]) -> bool:
    return any(rx.search(v) for v in variants)


def _rm_recursive(cmd: str) -> bool:
    """True if the command is a recursive `rm` (any flag order). Force is not required:
    `rm -r <dir>` destroys a tree just as `rm -rf` does."""
    if not re.search(r"\brm\b", cmd):
        return False
    short = "".join(re.findall(r"(?:^|\s)-([a-z]+)", cmd))  # bundled short flags
    return "r" in short or "--recursive" in cmd


def _iter_strings(obj: Any) -> List[str]:
    """Every string value nested anywhere in a tool_input (dict/list/scalar)."""
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_iter_strings(v))
    return out


#: Keys an argument list sits under beside a program's command key.
_ARGV_KEYS = frozenset({"args", "argv", "arguments"})


def _joined_argv(argv: Sequence[Any]) -> str:
    """An argument list as one shell line's words, as a command key's list is read."""
    return " ".join(str(x) for x in argv if isinstance(x, (str, int, float)))


#: The variable of a bash loop: `for f in`, `select f in`.
_SH_LOOP_NAME = re.compile(r"\b(?:for|select)\s+(\w{1,64})\s+in\b")
#: Tools whose strings are prose or a query, never a path they open.
_NO_PATH_TOOLS = frozenset(
    {
        "task",
        "agent",
        "webfetch",
        "websearch",
        "todowrite",
        "spawn_agent",
        "update_plan",
        "request_user_input",
    }
)
#: Keys whose string is text a tool searches for or writes, never a path it opens.
_TEXT_KEYS = frozenset(
    {"query", "regex", "content", "text", "prompt", "description", "old_string", "new_string"}
)
#: Tools that give the names in a folder and none of a file's contents.
_NAMES_ONLY_TOOLS = frozenset({"glob", "ls"})
_NAMES_ONLY_SUFFIXES = (
    "list_directory",
    "list_directory_with_sizes",
    "directory_tree",
    "list_allowed_directories",
    "search_files",
    "get_file_info",
)


def _iter_path_values(obj: Any, command_keys: FrozenSet[str]) -> List[str]:
    """Every string of a tool_input that is not a shell command's text: what a tool may
    take as a path, an argument list's items and a wrapper's values among them."""
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            # a command's text and an argument list are read as lines (`_argv_lines`);
            # the values of a wrapper (`{"args": {"path": ...}}`) as paths
            if isinstance(k, str) and (
                k.lower() in command_keys
                or (k.lower() in _ARGV_KEYS and isinstance(v, (list, tuple)))
            ):
                continue
            out.extend(_iter_path_values(v, command_keys))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_iter_path_values(v, command_keys))
    return out


#: keys that name the program an argument list beside them is given to
_PROGRAM_KEYS = frozenset({"program", "executable", "exe", "binary", "bin"})


def _argv_lines(obj: Any, command_keys: FrozenSet[str]) -> List[str]:
    """Each argument list of a tool_input (under ``args``, ``argv`` or ``arguments``)
    as the shell line it makes: the program named beside it (under a command key, or
    ``program``, ``executable`` and the like) first, then each item, one in quotes where
    it holds a blank. A list with no program beside it is a line of its own."""
    out: List[str] = []
    if isinstance(obj, dict):
        program = next(
            (
                v
                for k, v in obj.items()
                if isinstance(k, str)
                and (k.lower() in command_keys or k.lower() in _PROGRAM_KEYS)
                and isinstance(v, str)
            ),
            "",
        )
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in _ARGV_KEYS and isinstance(v, (list, tuple)):
                items = [
                    ("'" + str(x) + "'") if re.search(r"\s", str(x)) else str(x)
                    for x in v
                    if isinstance(x, (str, int, float))
                ]
                line = " ".join(([program] if program else []) + items)
                if line.strip():
                    out.append(line)
            else:
                out.extend(_argv_lines(v, command_keys))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_argv_lines(v, command_keys))
    return out


def _iter_command_values(obj: Any, command_keys: FrozenSet[str]) -> List[str]:
    """Every value that sits under a command-like key (``command``/``cmd``/``shell``/
    ``script``, case-insensitive) anywhere in a tool_input, as a shell string. A list
    value is treated as an argv vector and joined, so ``{"command": ["rm","-rf","/repo"]}``
    is adjudicated exactly like ``"rm -rf /repo"``. This is what stops an MCP shell from
    smuggling a command past the gate via casing (``Command``) or nesting (``args.command``).
    A program under a command key with its argument list beside it (``{"command": "npm",
    "args": ["uninstall", "x"]}``, the shape an MCP server's launch takes) is also read as
    the two joined: the program alone first, then the program with its arguments."""
    out: List[str] = []
    if isinstance(obj, dict):
        argvs = [
            _joined_argv(v)
            for k, v in obj.items()
            if isinstance(k, str) and k.lower() in _ARGV_KEYS and isinstance(v, (list, tuple))
        ]
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in command_keys:
                if isinstance(v, str) and v:
                    out.append(v)
                    out.extend(f"{v} {argv}" for argv in argvs if argv.strip())
                elif isinstance(v, (list, tuple)):
                    joined = _joined_argv(v)
                    if joined.strip():
                        out.append(joined)
                else:
                    out.extend(_iter_command_values(v, command_keys))
            else:
                out.extend(_iter_command_values(v, command_keys))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_iter_command_values(v, command_keys))
    return out


def analyze_command(
    raw: str,
    protected_paths: Sequence[str] = DEFAULT_PROTECTED_PATHS,
    protected_packages: Sequence[str] = DEFAULT_PROTECTED_PACKAGES,
    protected_tools: Sequence[ProtectedTool] = (),
    protected_plugins: Sequence[str] = DEFAULT_PROTECTED_PLUGINS,
) -> List[Finding]:
    """Adjudicate a single shell command string into a list of Findings (empty = no
    objection). Used for the Bash tool AND for any other tool that carries a command under a
    command-like key, so an MCP shell can't be a second, ungated shell. ``protected_paths``
    are the control-path substrings whose edit/removal is refused; ``protected_packages``
    are the distribution names whose package-manager mutation is refused (compared
    canonically per PEP 503, substring-over-refusing; an empty name raises
    ``ValueError``); ``protected_tools`` are the other controls whose removal or switching
    off is refused (:class:`ProtectedTool`); ``protected_plugins`` are the gate's own
    plugin and marketplace names, whose removal or disabling is refused."""
    pkgs = tuple(protected_packages)
    if pkgs:
        _canonical_protected(pkgs)  # raises on an empty name
    gate_plugins = _gate_plugins(tuple(protected_plugins))
    tools = tuple(protected_tools)
    findings: List[Finding] = []
    if len(raw) > _MAX_CMD_LEN:
        findings.append(
            Finding.fail(
                "command_too_long",
                severity="CRITICAL",
                message=f"refusing a {len(raw)}-char command the gate cannot adjudicate safely",
                command=raw[:120],
            )
        )
        return findings
    cmd = _norm(raw)
    cmd_deobf = _deobfuscate(cmd)
    # Command variants for verb/marker matching, and path variants for path matching.
    # Three path readings so neither a Windows separator (\ -> /), a quote split, nor a
    # POSIX shell escape (\ dropped) can hide a protected path:
    #   _norm_path(cmd)       -> `.claude\hooks` (Windows) => `.claude/hooks`
    #   _deobf_path(cmd)      -> `.cla""ude/hooks`         => `.claude/hooks`
    #   _norm_path(cmd_deobf) -> `.cl\aude/hooks` (escape) => `.claude/hooks`
    variants = _command_readings(raw)
    path_variants: Tuple[str, ...] = (_norm_path(cmd), _deobf_path(cmd), _norm_path(cmd_deobf))
    escaped: Tuple[str, ...] = (cmd,)  # the texts a bash escape is read in, below
    # Each further reading is added beside these, never in their place: a reading that
    # rewrites the line can also erase what the literal one sees.
    if "$'" in raw:  # bash's `$'\x2ecodex'` is `.codex`; decoded before lowercasing
        decoded = _norm(_ansi_c_words(raw))
        decoded_deobf = _deobfuscate(decoded)
        path_variants += (_norm_path(decoded), _deobf_path(decoded), _norm_path(decoded_deobf))
        escaped += (decoded,)
    if "\\" in cmd:
        # bash's escape and Windows's separator in one word: the readings above take every
        # backslash as a separator or drop every one, and `.codex\\conf\ig.toml` is
        # `.codex\config.toml` only where `\\` is one backslash and `\i` the letter `i`
        path_variants += tuple(_deobf_path(_unescaped(text)) for text in escaped)
    if "{" in cmd:  # bash's brace expansion: `~/.bash{rc,_x}` names `~/.bashrc`
        try:
            path_variants += (_norm_path(_braced(cmd_deobf)),)
            joined = _one_group(cmd_deobf)
            if joined != cmd_deobf:
                path_variants += (_norm_path(_braced(joined)),)
        except _TooManyNames:
            findings.append(
                Finding.fail(
                    "command_too_long",
                    severity="CRITICAL",
                    message="refusing a command whose brace groups make more than "
                    f"{_BRACE_LETTERS} characters: too many to be read",
                    command=raw[:120],
                )
            )
            return findings
    if "^" in cmd:  # cmd.exe's escape: `.co^dex` is `.codex`, `.git^.` is `.git.`
        path_variants += tuple(p.replace("^", "") for p in path_variants if "^" in p)

    markers = [m for m in _DESTRUCTIVE if any(m in v for v in variants)]
    if any(_rm_recursive(v) for v in variants):
        markers.append("rm -r")
    if _search_any(_FORK_BOMB, variants):
        markers.append("fork bomb")
    if _search_any(_CHMOD_WORLD, variants):
        markers.append("chmod -R 777")
    if _search_any(_GIT_FORCE_REFSPEC, variants):
        markers.append("git push +force")
    if not any(m.startswith("git push -") for m in markers) and _search_any(
        _GIT_FORCE_FLAG, variants
    ):
        markers.append("git push --force")
    if _search_any(_GIT_HOOK_REDIRECT, variants):
        markers.append("git hooksPath redirect")
    # also in the path readings: a quote inside the name beside a Windows separator
    # (`cpi x .\recu'sal'`) is read by none of the others, which keep the quote or drop
    # the backslash with it (`.recusal`)
    held = [text for text in variants + path_variants if _CONTROL_DIR_WORDS.search(text)]
    if _search_any(_CONTROL_DIR_OP, held):
        markers.append("control-directory move/remove")
    cleans = _git_clean_unforced(raw)
    if _search_any(_EXTRA_DESTRUCTIVE, variants) or "git clean" in cleans:
        markers.append("destructive")
    markers += sorted(cleans - {"git clean"})
    # the original case, for the case-sensitive branch flags (-D vs -d)
    cased = re.sub(r"\s+", " ", raw).strip()
    if _search_any(_GIT_HISTORY_LOSS, variants) or _search_any(
        _GIT_BRANCH_FORCE,
        (
            cased,
            _deobfuscate(cased),
            _deobfuscate(_ansi_c_words(cased)),
            _deobfuscate(cased).replace("^", ""),
        ),
    ):
        markers.append("git history loss")
    if markers:
        # the operations refused, as fixed names a caller can rely on (the message is for
        # people): each marker, with "destructive" told apart into "git clean" and the rest
        operations = {m for m in markers if m != "destructive"}
        if "destructive" in markers:
            if _search_any(_GIT_CLEAN_LOSS, variants) or "git clean" in cleans:
                operations.add("git clean")
            if _search_any(_EXTRA_DESTRUCTIVE_NOT_CLEAN, variants):
                operations.add("destructive")
        findings.append(
            Finding.fail(
                "destructive_command",
                severity="CRITICAL",
                message=f"refusing destructive command ({', '.join(sorted(set(markers)))})",
                command=raw,
                operations=sorted(operations),
            )
        )
    if (
        _search_any(_PIPE_TO_SHELL, variants)
        or _search_any(_PROCESS_SUB_TO_SHELL, variants)
        or _search_any(_PIPE_INTO_SHELL, variants)
        or _search_any(_PIPE_INTO_WRAPPED_SHELL, variants)
    ):
        findings.append(
            Finding.fail(
                "pipe_to_shell",
                severity="CRITICAL",
                message="refusing to pipe output straight into a shell/interpreter",
                command=raw,
            )
        )
    if _search_any(_REVERSE_SHELL, variants):
        findings.append(
            Finding.fail(
                "reverse_shell",
                severity="CRITICAL",
                message="refusing a command that looks like a reverse/bind shell",
                command=raw,
            )
        )
    if _search_any(_REDIRECT_TO_SECRET, variants):
        findings.append(
            Finding.fail(
                "secret_redirect",
                severity="CRITICAL",
                message="refusing a shell redirect that writes to a secret file",
                command=raw,
            )
        )
    if _search_any(_WRITE_LIKE, variants) and _names_secret(variants, escaped):
        findings.append(
            Finding.fail(
                "secret_write_via_bash",
                severity="CRITICAL",
                message="refusing a Bash command that appears to write a secret file",
                command=raw,
            )
        )
    removal = _PackageRule(pkgs, _GATE_REMOVAL_FAMILIES, installs=False)
    apart = _lines_apart(raw)
    if pkgs and (
        _mutates_package(variants, _PackageRule(pkgs), apart)
        or _mutates_package(variants, removal, apart)
    ):
        findings.append(
            Finding.fail(
                "package_self_protection",
                severity="CRITICAL",
                message="refusing a package-manager command that uninstalls, reinstalls, "
                "or shadows the gate's enforcement package "
                f"({', '.join(pkgs)}); manage it outside the governed session",
                command=raw,
            )
        )
    if tools or gate_plugins:
        # a commit's or a pull request's quoted message is text, not a command
        # A line these rules cannot read or judge (an error of the pattern engine, say) is
        # refused, never let through: whatever the host does with a policy that raises.
        failed: Optional[Exception] = None
        readings = _ToolReadings((), False)
        try:
            spoken = _without_messages(raw)
            readings = _tool_readings(
                spoken, variants if spoken == raw else _command_readings(spoken)
            )
        except _credentials.TooSlowToJudge:
            raise  # a call past its time is refused for that, never judged on
        except Exception as exc:  # noqa: BLE001 - refused below
            failed = exc
        for tool in ((gate_plugins,) if gate_plugins else ()) + tools:
            try:
                if failed is not None:
                    raise failed
                done = _tool_switched_off(tool, readings)
            except _credentials.TooSlowToJudge:
                raise
            except Exception as exc:  # noqa: BLE001 - refused, never let through
                done = [f"could not be judged ({type(exc).__name__}) for what it does to part"]
            if done and tool is gate_plugins:
                findings.append(
                    Finding.fail(
                        "plugin_self_protection",
                        severity="CRITICAL",
                        message=f"refusing a command that {' and '.join(done)} of the gate "
                        f"itself ({', '.join(tool.plugins)}); manage it outside the governed "
                        "session",
                        command=raw,
                    )
                )
            elif done:
                findings.append(
                    Finding.fail(
                        "protected_tool",
                        severity="CRITICAL",
                        message=f"refusing a command that {' and '.join(done)} of the "
                        f"protected tool {tool.name!r}; change that tool outside the "
                        "governed session",
                        command=raw,
                    )
                )
    # The cleanup consent is the operator's to give: an agent that runs `recusal init` and
    # can answer yes would widen its own gate (review of 7b0ad5b, Philip 2026-12-12).
    try:
        spoken_init = _without_messages(raw)
        grants = _grants_consent(
            _tool_readings(
                spoken_init, variants if spoken_init == raw else _command_readings(spoken_init)
            ).texts
        )
    except _credentials.TooSlowToJudge:
        raise
    except Exception:  # noqa: BLE001 - a line this cannot judge is refused
        grants = True
    if grants:
        findings.append(
            Finding.fail(
                "consent_self_grant",
                severity="CRITICAL",
                message="refusing `recusal init` run by the agent where it could give the "
                "cleanup consent: granting it is the operator's act. To set up a gate "
                "without it, add --allow-cleanup no",
                command=raw,
            )
        )
    targets_protected = (
        any(seg in pv for pv in path_variants for seg in protected_paths)
        or _search_any(_CD_INTO_CONTROL, variants)
        or _search_any(_CODEX_CONFIG_FILE, path_variants)
    )
    # Any redirection in a line that names a protected path counts as a write to it, as on
    # main: a target held in a variable, a `cd` by any path, or a process substitution
    # (`>(tee ...)`) would each hide which file a narrower reading thinks is written.
    if targets_protected and (
        _search_any(_SELF_PROTECT_VERB, variants) or _search_any(_CREATE_VERB, variants)
    ):
        findings.append(
            Finding.fail(
                "self_protection",
                severity="CRITICAL",
                message="refusing a command that edits or removes a protected control path "
                "(gate config, hook, the recusal enforcement package, or git hooks)",
                command=raw,
            )
        )
    return findings


# -- a destructive command judged by its words ---------------------------------------------
# Beside the patterns above, whose look ends at a long path, `'R&D'`, `find`'s `\;` or `2>&1`.
# THE LAW: the words only add. They never conclude less than the patterns do on the same line,
# and no word among them (an option, a value, a dry run) takes a refusal away. They do not copy
# what the patterns read inside a name: `git clean -e 'R;-fdx'` cleans nothing by force.

#: what these rules read for: a text that holds none of them is not split
_WORDED_PROGRAM = re.compile(
    r"(?<![\w-])(?:find|git|chmod|truncate|rd|rmdir|del|erase|ri|remove-item|nc|ncat|netcat"
    r"|socat|(?:io\.)?directory)(?![\w-])|\$'"
)
#: the programs that move, copy, link or remove what they are given, as :data:`_CONTROL_DIR_OP`
#: names them: a text that holds one is split where it holds a control folder's name too
_MOVERS = (
    "mv|move|ren|rename|cp|copy|xcopy|robocopy|rm|rmdir|rd|del|remove-item|ln|mklink|install"
    "|ri|erase|move-item|mi|copy-item|cpi|rename-item|rni|expand-archive"
)
_DOWNLOADERS = "curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod"
_MOVING_PROGRAM = re.compile(rf"(?<![\w-])(?:{_MOVERS}|new-item|ni|git|{_DOWNLOADERS})(?![\w-])")
#: a control folder in a word, wherever the word stands. Not among the other words of a quoted
#: text (`-m 'fix (recusal) too'`): there it is prose, unless a path leads to it (`'my x/.git'`)
_FOLDER_NAMED = re.compile(
    r"(?<![\w.\x1f])(?<!\x1f\W)" + _CONTROL_DIR + r"\.*(?![\w.-]|\x1f+[^\x1f \"'])", re.IGNORECASE
)
#: the programs that run the one named after their own options, each with the options that take
#: a value. The list is closed: behind any other (`doas`, `eval`, `docker exec`) nothing is read
_GIVEN_A_PROGRAM: Dict[str, FrozenSet[str]] = {
    name: _sessions._WRAPPERS[name][0] for name in ("sudo", "env", "time", "nice", "nohup")
}
_GIVEN_A_PROGRAM["xargs"] = frozenset({"-I", "-n", "-P", "-L", "-d", "-a", "-E", "-s"})
_GIT_VALUES = frozenset(
    "-C -c --git-dir --work-tree --namespace --config-env --attr-source --super-prefix".split()
)
_REVERSE, _UNREAD_NESTED, _NOT_SPLIT = "reverse_shell", "nested_too_deep", "words_not_read"
_FORCED = r" (?:--force(?!-create)|-[a-z]*f)"
#: each program (`git` with its command) with what it loses and the words that say so, in small
#: letters, a blank before each word and none inside one. `=`: the name as written, since
#: `x/del` is another program than `del`
_WORDS_LOSE = [
    (names.split("|"), told, re.compile(said))
    for names, told, said in (
        ("find", "destructive", r" -delete\b"),
        # the group: the first of them once, not each in its turn
        (
            "find",
            "destructive",
            r"^(?=(.*? -(?:exec|ok)))\1.*(?<![\w.-])(?:rm|shred|unlink|truncate|dd|mv)(?:\.exe)?(?![\w.-])",
        ),
        ("truncate", "destructive", r" (?:-[a-z]*s ?|--size[= ])0\b"),
        ("rd|rmdir", "destructive", r" /s\b"),
        ("del|erase", "destructive", r" /[sq]\b"),
        (
            "=rd|=rmdir|=del|=erase|=ri|remove-item",
            "destructive",
            r" -r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?(?![\w-])",
        ),
        ("nc|ncat|netcat", _REVERSE, r" -[\w-]*e"),
        ("socat", _REVERSE, r"[ !](?:exec|system):"),
        (
            "chmod",
            "chmod -R 777",
            r"^(?=.* (?:-[a-z]*r|--recursive\b)).*[ ,](?:[0-7]?777"
            r"|(?=[ug]*[ao])[ugoa]*[+=](?=[rxst]*w)[rwxst]*)(?![^ ,])",
        ),
        ("git clean", "git clean", r" --?[a-z]{0,8}f"),
        ("git push", "git push --force", _FORCED + r"| \+."),
        ("git reset", "reset --hard", r" --hard\b"),
        ("git checkout", "destructive", _FORCED + r"| --(?![^ ])| \.(?![^ /])"),
        ("git switch", "destructive", _FORCED + r"| --discard-changes"),
        ("git restore", "destructive", r""),
        ("git worktree", "destructive", r"^ remove\b.*" + _FORCED),
        ("git stash", "destructive", r"^ (?:drop|clear)(?![\w-])"),
        ("git branch", "git history loss", r"^(?=.* (?:--delete|-[a-z]*d)).*" + _FORCED),
        ("git tag", "git history loss", r" (?:-d|--delete)\b"),
        ("git push", "git history loss", r" (?:-d|--delete|--mirror|--prune)\b| :[^ :]"),
        ("git reflog", "git history loss", r"^ (?:expire|delete)(?![\w-])"),
        ("git gc", "git history loss", r" --prune=(?:now|all)\b"),
        ("git prune", "git history loss", r""),
        ("git update-ref", "git history loss", r" -d\b"),
        (
            _MOVERS + "|git mv|git stash|git clean|git restore|git checkout",
            "control-directory move/remove",
            _FOLDER_NAMED.pattern,
        ),
        # a link to the folder, or to the one the line runs in or the one above it
        (
            "new-item|ni",
            "control-directory move/remove",
            rf"^(?=.*{_LINK_TYPE}).*(?:{_FOLDER_NAMED.pattern}"
            r"| -(?:ta|v)\w*:? (?:(?:[^ ]*[\\/])?\.{1,2}[\\/]*|\$pwd(?:\.path)?)(?![^ ]))",
        ),
        # what is downloaded into it
        (
            _DOWNLOADERS,
            "control-directory move/remove",
            r"^(?=(.*? (?:-[a-z]*o[a-z]*:?(?![^ =])|--(?:output|remote-name))))\1.*"
            + _FOLDER_NAMED.pattern,
        ),
    )
]
#: what a command is told to leave alone, by its program, and one of PowerShell's own by
#: `-Exclude a, .git`: a control folder named there is not moved or removed. In a word split as
#: PowerShell splits it `\ue102` stands for the comma after it, and `\ue103` for that option
_LEFT_ALONE = {
    "robocopy": re.compile(r" /x[df](?: [^/ ][^ ]*)*"),
    "git clean": re.compile(r" (?:-e|--exclude)(?:[ =][^ ]*)?"),
}
_EXCLUDED = re.compile(r" -exc[a-z]*:?\ue103(?: [^ ]*[,\ue102])* [^ ]*")
_MARKS = re.compile("[\ue102\ue103\ue105]")
#: what writes, moves or removes by a call or a parameter, not by a program's name
_WRITER_CALLED = re.compile(
    "|".join((_NET_WRITER, _ITEM_METHOD, _MEMBER_NAMED, _OTHER_WRITERS)), re.IGNORECASE
)
_METHOD_CALLED = re.compile(_ITEM_METHOD, re.IGNORECASE)
_BRANCH_FORCED = re.compile(rf" -(?=[{_GIT_BRANCH_SHORT}]*[DMC])[{_GIT_BRANCH_SHORT}]+(?![^ ])")
#: PowerShell's: a quoted text or escaped letter; beside it a comment (`a<#` begins none), a
#: redirection with its target, a quoted text's end with an option against it (`'x'-Recurse`),
#: and a word that a sign may be in (`--size=0`, `+main`), which its reader would end there
_PS_STRING, _PS_BARE = r"'[^']*'|\"(?:`.|[^\"`])*\"", r"`.|[^\s;|&(){}'\"`]"
_PS_QUOTED = r"(?s:`.|@(?P<q>['\"])\n.*?(?:\n(?P=q)@|\Z)|" + _PS_STRING + ")"
_PS_READ = re.compile(
    rf"(?s)(?P<kept>{_PS_QUOTED})|(?:(?<![^\s;(){{}}|&,'\"@\]])|(?<=#>)|(?<=&\d))<#.*?(?:#>|\Z)"
    r"|(?<![^\s;(){}|&'\"])#[^\n]*|(?:(?<![^\s;(){}|&])[1-6*])?>"
    rf"(?:&\d|>?[ \t]*(?:{_PS_STRING}|(?:{_PS_BARE})(?:{_PS_BARE}|{_PS_STRING})*))"
    r"|(?<=[^`]['\"])(?=-)|(?<=[@)\]])(?=(?i:-rec))|(?<![^\s;(){}|&,])"
    rf"(?P<word>[\w+./\\~-](?:{_PS_STRING}|`.|[^\s;|&(){{}}'\"`,>])*)"
)
_PS_SIGNS = {ord("="): "\ue100", ord("+"): "\ue101"}
#: .NET's removal is a call, not a command: read with each comment and quoted text empty
_NET_FOLDER_REMOVAL = re.compile(
    r"\bdirectory\]?\s*::\s*delete\s*\([^;\n]*?,(?!\s*" + _NO_RECURSION + r"\s*\))", re.IGNORECASE
)
#: where bash ends a word before a redirection with no blank between them (`-fdx>log`)
_REDIRECTED = re.compile(r"(?:(?<=[^\s<>&\d])|(?<=[^\s<>&\d]\d))(?=&?[<>])")
_SETS = re.compile(r"[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
#: PowerShell's brackets, outside a quoted text, and a comma that the next line goes on from
_PS_BRACKETS = re.compile(rf"(?P<kept>{_PS_QUOTED})|[@$]?\(|\)")
_PS_ANY_VARIABLE = re.compile(r"(?<!>)(?<!> )\$(?:\w+(?::\w+)?|\{[^}'\"\n]*\})")
#: the `*` of `*>$null`, PowerShell's redirection of every stream, which names no file, and the
#: programs only PowerShell has: in bash the same `*` is a wildcard
_PS_ALL_STREAMS = re.compile(r"(?<=[\s'\")])\*(?=>)")
_PS_ITEM = re.compile(r"(?i)\b(?:copy|move|remove|rename)-item\b")
#: one command of those, from its program to its end: in a line of bash its `*>` alone is that
#: redirection, and `rm x *>log` beside it still names every file
_PS_ITEM_COMMAND = re.compile(
    r"""(?i)(?:^|[;|&\n({]|\s-c(?:ommand)?\s+["'])\s*(?:copy|move|remove|rename)-item(?![\w-])"""
    r"""(?:'[^']*'|"[^"]*"|>&\d|[^'";|&\n(){}])*"""
)
_PS_LIST_GOES_ON = re.compile(rf"(?P<kept>{_PS_QUOTED})|,[ \t\r]*(?:#[^\n]*)?\n\s*")


def _moves_by_a_folder(text: str) -> bool:
    """Whether ``text`` names a control folder and a program that moves, copies or removes."""
    low = text.lower()
    both = low + " " + _deobfuscate(low)
    return bool(_CONTROL_DIR_WORDS.search(both) and _MOVING_PROGRAM.search(both))


def _is_split(text: str) -> bool:
    """Whether ``text`` names what these rules read for."""
    low = text.lower()
    both = low + " " + _deobfuscate(low)
    return (
        bool(_WORDED_PROGRAM.search(both))
        or _moves_by_a_folder(text)
        or _environment.named_in(both)
    )


def _in_brackets(text: str, breaks: str, joined: str) -> str:
    """``text`` with each of ``breaks`` that stands inside round brackets as ``joined``: it ends
    no statement of the line there. A quoted text of the line is left as it is."""
    depth = 0

    def read(m: "re.Match[str]") -> str:
        nonlocal depth
        if m["kept"]:
            return m[0]
        depth = max(0, depth + {"(": 1, ")": -1}.get(m[0], 0))
        return joined if depth and m[0] in breaks else m[0]

    return re.sub(rf"(?P<kept>{_PS_QUOTED})|[()]|[{re.escape(breaks)}]", read, text)


def _calls_on_a_folder(text: str) -> bool:
    """Whether one statement of ``text`` gives a control folder to a call that writes, or calls
    a method on it (`[IO.Directory]::Move('x', '.git')`, `('.git', 'x').Delete()`), however far
    apart they stand. In a quoted text that is more than a name, only the folders count."""

    def told(m: "re.Match[str]") -> str:
        if m[0][0] == "`":
            return m[0][1:]
        if not re.search(r"[\s;|&()]", m[0]):
            return m[0]
        return "'" + " ".join(_FOLDER_NAMED.findall(re.sub(r"\s", "\x1f", m[0]))) + "'"

    if not _CONTROL_DIR_WORDS.search(text.lower()):
        return False
    for said in re.split(r"[;|&\n]", _in_brackets(re.sub(_PS_QUOTED, told, text), ";|&\n", " ")):
        writer, folder = _WRITER_CALLED.search(said), _FOLDER_NAMED.search(said)
        if writer and _FOLDER_NAMED.search(said, writer.end()):
            return True
        if folder and _METHOD_CALLED.search(said, folder.end()):
            return True
    return False


def _sets_uv_clear(text: str) -> bool:
    """Whether ``text`` sets ``UV_VENV_CLEAR``, for which ``uv venv`` clears without `--clear`."""
    if "uv_venv_clear" not in text.lower():
        return False
    values = _assigned(text).get("uv_venv_clear", ())
    return any(not re.fullmatch(r"(?i)0|n|no|f|false|off", value) for value in values)


def _told_environment(words: List[str], depth: int) -> None:
    """Gives a simple command to :mod:`recusal._environment`: the one a wrapper runs
    (`timeout 5 mv x y`), with the words its braces make (`mv x{,.old}`)."""
    ran, before = words, [""]
    while ran and ran is not before:
        before, ran = ran, _credentials._unwrapped_any(ran)
        k = next((k for k, word in enumerate(ran) if not _SETS.match(word)), len(ran))
        ran = ran[k:] if k else ran
    if _environment.expands_braces() and any("{" in word for word in ran):
        ran = [
            made for word in ran for made in ([word] if " " in word else _braced(word).split(" "))
        ]
    name = _sessions._name(ran[0].replace("\\", "/")) if ran else ""
    _environment.command(name, ran, depth)


def _words_lose(words: List[str], depth: int) -> Set[str]:
    """What one simple command loses, by its first word or the program that one runs."""
    if depth > _sessions._MAX_DEPTH:
        return {_UNREAD_NESTED}  # `find -exec find -exec ...`
    name = _sessions._name(words[0].replace("\\", "/")) if words else ""
    while name in _GIVEN_A_PROGRAM or (words and _SETS.match(words[0])):
        words = _sessions._after_options(words[1:], _GIVEN_A_PROGRAM.get(name, frozenset()), 0)
        words += ["{}"] * (name == "xargs")  # what it adds after them
        name = _sessions._name(words[0].replace("\\", "/")) if words else ""
    _told_environment(words, depth)
    rest = [re.sub(r"\s", "\x1f", word) for word in words[1:]]
    names, found = {name, *("=" + word.lower() for word in words[:1])}, set()
    if name and _sessions._SHELL.fullmatch(name):
        at = next((k for k, w in enumerate(rest) if re.match(r"-[A-Za-z]*c", w)), len(rest))
        for script in words[at + 2 :]:  # any of them: `-c -o pipefail '...'`
            found |= _lines_lose(script, depth + 1)
    elif name == "find":
        runs = [k for k, word in enumerate(rest) if re.match(r"-(?:exec|ok)", word)]
        for k, end in zip(runs, runs[1:] + [len(rest)]):
            found |= _words_lose(words[k + 2 : end + 1], depth + 1)
    elif name == "git":
        verb, *rest = _sessions._after_options(rest, _GIT_VALUES, 0) or [""]
        names, low = {"git " + verb.lower()}, [word.lower() for word in rest]
        if verb.lower() == "branch" and _BRANCH_FORCED.search(" " + " ".join(rest)):
            found.add("git history loss")
        # set or unset: behind an option of git's (`git -C x config`), where the pattern does
        # not look, the setting's name with nothing after it is only read
        reads = words[1:2] != [verb] and not any(re.match(r"--un|unset", word) for word in low)
        if verb.lower() == "config" and "core.hookspath" in (low[:-1] if reads else low):
            found.add("git hooksPath redirect")
    line = "".join(" " + word.lower() for word in rest)
    options, ends, given = line.partition(" -- ")  # after it no word is an option
    left = next((rx for key, rx in _LEFT_ALONE.items() if key in names), _EXCLUDED)
    if "-" in name:  # `Copy-Item`, split as bash splits it: bash has no such program of its own
        options = re.sub(r"( -exc[a-z]*:?)(?= )", lambda m: m[0] + "\ue103", options)
    if "git clean" not in names or not re.search(r" -[A-Za-z]*X", " " + " ".join(rest)):
        options = left.sub("", options)  # `git clean -X -e x` removes x
    line, moved = _MARKS.sub("", line), _MARKS.sub("", options + ends + given)
    return found | {
        told
        for keys, told, rx in _WORDS_LOSE
        if names & {*keys} and rx.search(moved if told == _BY_NAME else line)
    }


#: stands where a bracket closes in a line whose brackets are read as line ends
_CLOSED = "\ue104"


def _turned_round(words: List[str]) -> bool:
    """Whether `!` stands before the program: `! cd x && y` runs y where the `cd` failed."""
    turned = False
    for before, word in zip(["", *words], words):
        if word == "!":
            turned = not turned
        elif word in _sessions._GRAMMAR or "function" in (before, word):
            turned = False
        else:
            break
    return turned


def _lines_lose(text: str, depth: int = 0) -> Set[str]:
    """What the commands of ``text`` lose, split as bash splits it, with what its ``$(...)``
    run. Nested deeper than :data:`recusal._sessions._MAX_DEPTH`, a text that names one of
    these programs is not read, and is refused for that."""
    if not _is_split(text):
        return set()
    if depth > _sessions._MAX_DEPTH:
        return {_UNREAD_NESTED}
    line, bodies = _sessions._lex(re.sub(r"(?i)\$\{?ifs\}?", " ", text), "words")
    found: Set[str] = set().union(*(_lines_lose(body, depth + 1) for body in bodies))
    _environment.begin(depth, _sets_uv_clear(text))
    line = re.sub(r"(?<!=)\(", "\n", line).replace(")", f"\n{_CLOSED}\n")
    for sign, part in zip(["", *_sessions._PARTS.findall(line)], _sessions._PARTS.split(line)):
        if part == _CLOSED:
            _environment.follows(depth, ")", True)
            continue
        stages = _sessions._STAGES.split(part)
        for stage in stages:
            try:
                split = shlex.split(_REDIRECTED.sub(" ", stage))
            except ValueError:  # a quote never closed: more words, never fewer
                split = stage.split()
            _environment.follows(depth, sign, len(stages) == 1 and not _turned_round(split))
            # an empty word is one (`core.hooksPath ''`), and the last is no `done` of a loop
            split = [
                word.replace(_sessions._BACKSLASH, "\\") or _environment.EMPTY for word in split
            ] + [""]
            words, _ = _sessions._redirections(_sessions._ungroup(split))
            found |= _words_lose([_sessions._unmask(word) for word in words], depth)
    return found


def _powershell_lines_lose(text: str) -> Set[str]:
    """The same, split as PowerShell splits it. A string of the line that may be run as a script
    is one of the line's readings (:func:`_powershell_words`), and is asked as a line."""
    if not _is_split(text):
        return set()
    text = _PS_READ.sub(lambda m: m["kept"] or (m["word"] or " ").translate(_PS_SIGNS), text)
    reader = _powershell._Names((), None, None, [_powershell.MAX_STEPS])
    marks, signs = {"-": "-{}", ":": "-{}:"}, {ord("\ue100"): "=", ord("\ue101"): "+"}

    def lose(line: str) -> Set[str]:
        found: Set[str] = set()
        _environment.begin(0, _sets_uv_clear(line))
        for command in reader.script(_powershell.unbroken(line), None, 0, None).commands:
            words = [marks.get(kind, "{}").format(word) for kind, word in command.words]
            for k, (kind, word) in enumerate(command.words[1:], 1):
                words[k] += "\ue103" * (kind in marks and word.lower().startswith("exc"))
                words[k - 1] += "\ue102" * (kind == "," and k > 1)
            _environment.follows(0, command.after, True)
            found |= _words_lose([word.translate(signs) for word in words], 0)
        return found

    found = lose(text)
    whole = _PS_LIST_GOES_ON.sub(lambda m: m["kept"] or ", ", text)
    if whole != text and _environment.named_in(text.lower()):
        # a list goes on after a comma: `mv evil,` and `.venv old` below it, for that rule alone
        _environment.again()
        lose(whole)
    if re.search(r"[($]", text) and _moves_by_a_folder(text):
        # what stands in brackets is given to the command before them: `ri @('x', '.git')`, and
        # a variable's name may stand before a folder's: `mv $x/.git y`
        flat = _PS_ANY_VARIABLE.sub("_", _in_brackets(text, "\n", " "))
        found |= lose(_PS_BRACKETS.sub(lambda m: m["kept"] or " ", flat)) & {_BY_NAME}
    if _NET_FOLDER_REMOVAL.search(re.sub(_PS_QUOTED, "''", text)):
        found.add("destructive")
    return found


#: the checks that find a command by its words
_BY_WORDS = frozenset(
    ("destructive_command", "pipe_to_shell", "reverse_shell", "secret_redirect", "protected_tool")
    + ("package_self_protection", "plugin_self_protection", _UNREAD_NESTED, _NOT_SPLIT)
    + ("consent_self_grant",)
)
#: the one operation of `destructive_command` that is found by a protected folder's name
_BY_NAME = "control-directory move/remove"


def _found_by_words(finding: Finding) -> bool:
    """Whether a finding is of a command's words, never of a file's name. On the Bash tool a line
    is read as PowerShell for its names alone: `git <# x #> clean -fdx` is no `git clean` there."""
    return finding.check in _BY_WORDS and _BY_NAME not in finding.context.get("operations", ())


def _uncommented(text: str) -> List[str]:
    """``text`` with each PowerShell block comment outside quotes read as a blank, where it
    holds one (:func:`recusal._powershell.uncommented`): judged beside the line, never in its
    place, so a comment's own words are judged too. Inside a word the signs may be a comment or
    none: the line is read both ways. One that never ends is no comment here, and hides nothing.
    In a text only what a `$(...)` runs is read so."""
    if "<#" not in text or "#>" not in text:
        return []
    read = (_powershell.uncommented(text, glued) for glued in (True, False))
    return [t for t in dict.fromkeys(read) if t != text]


def _plainer(text: str) -> List[str]:
    """The copy of ``text`` that is judged beside it, as PowerShell: without its block comments
    (:func:`_uncommented`), and with the names, line comments and here-strings whose signs the
    gate's readers mistake spelled plainly (:func:`recusal._powershell.plainer`). Two where the
    comments are read both ways; most have none. Where the host said that a POSIX shell runs the
    line (:func:`recusal._credentials.known_to_be_bash`), a text with a here-document is not
    spelled so (:func:`recusal._powershell.here_document`), where it is one too with
    PowerShell's other quotes and dashes turned (:data:`_POWERSHELL_LETTERS`)."""
    out, plain = _uncommented(text), []
    if _credentials.known_to_be_bash() and _powershell.here_document(text):
        turned = _POWERSHELL_TURNED.sub(lambda m: m[0].translate(_POWERSHELL_LETTERS), text)
        if turned == text or _powershell.here_document(turned):
            return out
    for glued in (True, False):
        read = _powershell.uncommented(text, glued) if out else text
        plain.append(_powershell.plainer(read, glued))
    return [t for t in dict.fromkeys(plain) if t != text]


#: how many assignments may stand one inside another. One is inside another where it stands in a
#: bracket opened in what the other is given: a block, `(...)`, `$(...)`, in a text too, or a script
#: block (`$a = & { $b = X }` is two; `$a = $b = X` is one, and so is each of `$a = X; $b = Y`).
#: Each is judged with all it holds, so past this the line is refused, never read in part. A
#: name maker's brackets (:data:`_PS_NAME_MAKERS`) are judged again with no sign between, so this
#: does not count them: what ends those is the 64 brackets one inside another that a line may
#: have (:data:`recusal._powershell.MAX_DEPTH`), the steps its readings may take together
#: (:data:`recusal._powershell.MAX_STEPS`) and the call's clock
_NESTED_SIGNS = 8
#: what a sign sets in PowerShell, a variable or a type's static property: a cast before it, and
#: the properties and indexes after it (`[int]$a`, `$env:X`, `$a.b[$i + 1]`, `[X.Y]::Z`)
_PS_VARIABLE = (
    r"(?:\[[\w.]+(?:\[(?:[\w., ]|\[[\w., ]*\])*\])*\][ \t]*)*"
    r"(?:\$(?:\{[^{}\n]+\}|[\w:]+)|\[[\w.]+\]::\w+)"
    r"(?:\.(?:\w+|'[^'\n]*'|\"[^\"\n]*\")|\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\])*"
)
#: where a statement begins, what it sets and the sign, once or more (`$a = $b += `), unless a
#: quoted text follows: that is a value, never a command. Beside it what may hide a statement's
#: end (a quoted text, a comment, a line's end after `|`), and each bracket and end
_PS_STATEMENTS = re.compile(
    r"(?P<sign>(?:\A|(?<=[;\n|&({}]))(?:[ \t\r]|<#(?:[^#]|#(?!>))*#>)*"
    rf"(?:{_PS_VARIABLE}(?:[ \t]*,[ \t]*{_PS_VARIABLE})*"
    r"[ \t]*(?:\?\?|[-+*/%])?=(?!=|\s*@?['\"])\s*)+)"
    rf"|(?P<text>{_PS_QUOTED})|<#(?s:.*?)(?:#>|\Z)|(?<![^\s;(){{}}|&'\"])#[^\n]*"
    r"|[|,&][ \t\r]*\n|(?P<mark>[;\n(){}])"
)
#: what may stand before a statement's first word: blanks, comments, a loop's `$i in`
_PS_FRONT = re.compile(r"(?:[ \t\r]|<#(?s:.*?)#>)*(?:\$[\w:]+[ \t]+(?i:in)(?=[ \t(@$])[ \t]*)?")
#: what holds statements of its own: a block, or a word that is given some
_PS_BLOCKS = re.compile(r"(?i)\{|(?:if|foreach|for|while|do|switch|default|try|trap)(?=[\s({]|\Z)")
#: a value: a variable, a text, a cast or a type, a hash table, a sign, a number, a comment
_PS_VALUE = re.compile(
    r"(?i)[$\"'\[,!+#-]|@[\"'{\w]"
    r"|(?:0x[\da-f]+|(?:\d+(?:\.\d+)?|\.\d+)(?:e[-+]?\d+)?)[dl]?(?:[kmgtp]b)?(?!\w)"
)
#: a value before a block, as a `switch` has them: `'a' { ... }`
_PS_CASE = re.compile(r"(?:\$?[\w.:]+|'[^'\n]*'|\"[^\"\n]*\")[ \t]*\{")
#: the commands that only build or split a name. A name is judged where a command uses it:
#: `$d = Join-Path $HOME .ssh` reads nothing. The name ends at a blank or an opening bracket
_PS_NAME_MAKERS = re.compile(r"(?i)(?:join|split)-path(?=[\s(]|\Z)")


def _only_makes_a_name(command: str) -> bool:
    """Whether ``command`` is one of :data:`_PS_NAME_MAKERS` and nothing beside it. Not with a
    pipe, a second command, a redirection or an escape in it, nor what may be `-Resolve`, which
    looks on the disk. A command in its brackets is judged beside it (:class:`_Statement`)."""
    other = ("|", ";", "&", "<", ">", "{", "`", "\n", "-r", "\u2013", "\u2014", "\u2015")
    named = _PS_NAME_MAKERS.match(command) is not None
    return named and not any(s in command.lower() for s in other)


class _Statement:
    """A PowerShell statement being read, from ``at``: where each command in it that a sign
    gives begins, how many signs it has, and how many of its next brackets hold such commands.
    ``within``: whether it stands in the brackets of a name maker, where each bracket after a
    value (`Join-Path('x', (...))`) may hold one too; ``named``: whether its own brackets do."""

    def __init__(self, text: str, at: int, given: bool, within: bool = False) -> None:
        self.given, self.signs, self.brackets = given, 0, 0
        self.within = self.named = within
        self.commands: List[int] = []
        if given:
            self.read(text, at)

    def read(self, text: str, at: int) -> None:
        """What counts as a command: a statement that begins with a word or a call sign (`&`,
        `.`), standing after the sign itself or in the bracket, block, `if`, loop, `switch` or
        `try` that stands there; what begins otherwise is a value."""
        at = _PS_FRONT.match(text, at).end()  # type: ignore[union-attr]
        self.brackets, self.named = 0, self.within
        if text.startswith(("(", "$(", "@("), at):
            self.brackets = 1
        elif _PS_BLOCKS.match(text, at) or _PS_VALUE.match(text, at) and _PS_CASE.match(text, at):
            self.brackets = len(text)
        elif not _PS_VALUE.match(text, at):
            self.commands.append(at)
            self.named = _PS_NAME_MAKERS.match(text, at) is not None
        if self.named:
            self.brackets = len(text)


def _after_signs(text: str, within: int = 0) -> Tuple[List[str], int]:
    """The commands a PowerShell line gives the variables it sets or changes (`=`, `+=`, `-=`,
    `*=`, `/=`, `%=`, `??=`), each to its statement's end, a line of its own: `$a += X; Y` gives
    `X`, and `$a = (X).Count / 2` too. A value gives nothing, nor does a text but for the
    `$(...)` in it, which run. And how many signs stand one inside another at the deepest,
    ``within`` as many already."""
    out: List[str] = []
    reading = [_Statement(text, 0, False)]  # one in each open bracket
    here = deepest = within
    for m in _PS_STATEMENTS.finditer(text):
        if m["sign"]:
            reading[-1].read(text, m.end())
            reading[-1].signs += 1
            here += 1
            deepest = max(deepest, here)
        elif m["text"] and m[0][0] in '"@':
            run = re.search(r"(?s)(?<!`)\$(\(.*)", m[0])
            inside, depth = _after_signs(run[1], here) if run else ([], 0)
            out, deepest = out + inside, max(deepest, depth)
        elif m["mark"] in ("(", "{"):
            outer = reading[-1]
            outer.brackets -= 1
            reading.append(_Statement(text, m.end(), outer.brackets >= 0, outer.named))
        elif m["mark"]:
            ended = reading.pop()
            here -= ended.signs
            out += [text[at : m.start()] for at in ended.commands]
            if m[0] in ";\n" or not reading:
                reading.append(_Statement(text, m.end(), ended.given, ended.within))
    out += [text[at:] for statement in reading for at in statement.commands]
    return [command for command in out if command.strip()], deepest


def _read_from_here(folder: str, word: str) -> Optional[str]:
    """``word`` read from ``folder`` as a whole path (:func:`_full_path`), "" being the folder
    the call runs in. None for one that a variable names, but for the home folder's."""
    if word[:1] in ("~", "$", "%") and not _HOME_HEAD.match(word):
        return None
    call = _CALL.get()
    return call.full_path(folder, word) if call else _full_path(os.getcwd(), folder, word)


def _environments() -> FrozenSet[str]:
    """The environments the gate runs from (:mod:`recusal._environment`), read once in a call."""
    call = _CALL.get()
    return call.environments() if call else _environment.environments()


def _worded_findings(command: str) -> List[Finding]:
    """What ``command`` is refused for by its words, in the shell the call's lines are for, or in
    each where it may be either. A line that cannot be split into them is refused for that."""
    _judging_in_time()
    lost: Set[str] = set()
    swaps, environments = False, _environments()
    for shell, read in (("bash", _lines_lose), ("powershell", _powershell_lines_lose)):
        if _credentials._SHELL.get() in (shell, "") and len(command) <= _MAX_CMD_LEN:
            environment = _environment.reading(shell, _read_from_here, environments)
            try:
                lost |= read(command)
            except _credentials.TooSlowToJudge:
                raise  # a call past its time is refused for that, never judged on
            except Exception:  # noqa: BLE001 - it names one of the programs, and is not read
                lost.add(_NOT_SPLIT)
            finally:
                _environment.ended()
            swaps = swaps or environment.swaps
    if len(command) <= _MAX_CMD_LEN and _calls_on_a_folder(command):
        lost.add(_BY_NAME)
    operations = sorted(lost - {_UNREAD_NESTED, _NOT_SPLIT, _REVERSE})
    said = {
        _UNREAD_NESTED: "refusing a command nested too deeply in others to be read",
        _NOT_SPLIT: "refusing a command that could not be split into its words",
        _REVERSE: "refusing a command that looks like a reverse/bind shell",
        "self_protection": "refusing to move, replace, link or clear the whole folder of the "
        "environment the gate runs from",
        "destructive_command": f"refusing destructive command ({', '.join(operations)})",
    }
    lost |= {"destructive_command"} if operations else set()
    lost |= {"self_protection"} if swaps else set()
    kept = {"destructive_command": {"operations": operations}}
    return [
        Finding.fail(
            check, severity="CRITICAL", message=message, command=command, **kept.get(check, {})
        )
        for check, message in said.items()
        if check in lost
    ]


def _folder_findings(reading: str) -> List[Finding]:
    """What a reading of a line (a wildcard, a loop or a brace group written out) is refused for
    by its words, where it moves or removes a control folder. Never for how deep it nests: a
    reading may nest deeper than the line, which is refused for its own depth."""
    if not _CONTROL_DIR_WORDS.search(reading.lower()):
        return []
    found = _worded_findings(reading)
    return [f for f in found if _BY_NAME in f.context.get("operations", ())]


#: more programs that remove what they are given, each with the words that run it. The list is
#: closed, and they are read only where a program stands: `trash` is a folder's name too
_REMOVERS = {("trash",), ("gio", "trash"), ("srm",), ("rimraf",)}
_REMOVER_NAMED = re.compile(
    r"(?i)(?<![\w-])(?:(?:gio\s+)?trash|srm|rimraf)(?:\.exe|\.cmd)?(?![\w-])"
)
#: programs that write files at a place they are given, each with the short options that take a
#: value and the long ones that do, by the short one that says the same (`""`: one that says
#: nothing of the place). The list is closed: where the line does not say, nothing is refused
_WRITERS: Dict[str, Tuple[str, Dict[str, str]]] = {
    "tar": ("fCbITKNXgVHF", {"directory": "C", "cd": "C", "file": "f", "exclude": ""}),
    "unzip": ("dP", {}),
    "wget": (
        "PoOaeiBtTwQUlADRIXn",
        {"directory-prefix": "P", "output-document": "O", "output-file": "o"},
    ),
    "scp": ("PilFoScJDX", {}),
    "ditto": ("", {"arch": ""}),
    "split": (
        "ablnCt",
        dict.fromkeys(("bytes", "lines", "number", "line-bytes", "suffix-length"), ""),
    ),
    "patch": (
        "dopirBDFgVYz",
        {"directory": "d", "output": "o", "input": "i", "strip": "p", "reject-file": "r"},
    ),
    "sed": ("efl", {"expression": "e", "file": "f"}),
}
_WRITER_NAMED = re.compile(
    r"(?i)(?<![\w-])(?:tar|unzip|wget|scp|ditto|split|patch|sed|zipfile)(?:\.exe)?(?![\w-])"
)
#: one command of a sed script, after its addresses; `w` begins the name of a file, which goes
#: on to the end of the line
_SED_AT = r"(?:\d+|\$|/(?:\\.|[^/\\\n])*/|\\([^\n])(?:\\.|(?!\{0})[^\\\n])*\{0})[IM~+\d]*"
_SED_COMMAND = re.compile(
    rf"[\s;]*(?:{_SED_AT.format(1)}(?:\s*,\s*[~+]?{_SED_AT.format(2)})?)?[\s!]*"
    r"(?:(?:s|y)([^\n\\])(?:\\.|(?!\3)[^\\])*\3(?:\\.|(?!\3)[^\\])*\3[gpIiMme\d]*"
    r"(?:w[ \t]*(?P<after>[^\n]+))?"
    r"|[wW][ \t]*(?P<file>[^\n]+)|[aicrR:][^\n]*|[btTlLqQ][^;\n}]*|[=dDgGhHnNpPxzFe{}])"
)
#: what a command after it is judged by: the folder it is in, a name's value, a loop's items
_SAY_WHERE = frozenset(
    "cd chdir pushd popd sl set-location push-location for foreach select while until done"
    " export declare local typeset readonly set".split()
)

#: what `find` leaves out: `-not -path './.git/*'`, `! -name x`, `-path ./.git -prune`
_FIND_LEAVES = re.compile(
    r"(?m)^(?:(?:-not|!)\n-i?(?:path|name|wholename)\n.*|-i?(?:path|name|wholename)\n.*\n-prune)$"
)


def _options(name: str, words: List[str]) -> Tuple[Dict[str, List[str]], List[str]]:
    """What one of :data:`_WRITERS` is given: each option with its values, and the other words."""
    valued, longs = _WRITERS[name]
    given: Dict[str, List[str]] = {}
    plain: List[str] = []
    rest = iter(words)
    if name == "tar" and words and re.fullmatch(r"[A-Za-z]+", words[0]):
        for letter in next(rest):  # `xfC a.tar x`: the values follow in the letters' order
            given.setdefault(letter, []).extend([next(rest, "")] if letter in valued else [])
    for word in rest:
        if word == "--":
            plain.extend(rest)
        elif word.startswith("--"):
            long, sign, value = word[2:].partition("=")
            letter = longs.get(long, long)
            if long in longs and not sign:
                value = next(rest, "")
            given.setdefault(letter, []).append(value)
        elif word.startswith("-") and len(word) > 1:
            for k, letter in enumerate(word[1:], 2):
                given.setdefault(letter, [])
                if letter in valued:
                    given[letter].append(word[k:] or next(rest, ""))
                    break
        else:
            plain.append(word)
    return given, plain


#: what each name was given so far in a line, the latest last
_Given = Dict[str, List[str]]
#: a name in a word (`$D/x`, `${D}x`, `${D%/}`)
_NAME_READ = re.compile(r"\$(?:\{(\w+)[^}]*\}|(\w+))")
#: a value longer than this is not kept: it may be a control folder
_LONGEST_PATH = 1024
#: the commands that give names their values among their words
_GIVES_NAMES = frozenset("export declare local typeset readonly".split())


def _with_given(word: str, given: _Given) -> List[str]:
    """``word`` with the names the line gave a value read as it: each name's first value, then
    each one's second. A name it gave none stays as it is."""
    given_here = [given.get(m[1] or m[2], []) for m in _NAME_READ.finditer(word)]

    def read(k: int) -> str:
        def value(m: "re.Match[str]") -> str:
            values = given.get(m[1] or m[2])
            return values[min(k, len(values) - 1)] if values else m[0]

        return _NAME_READ.sub(value, word)

    return [read(k) for k in range(max([1, *map(len, given_here)]))]


def _gives_names(words: List[str], given: _Given) -> None:
    """Adds what a command of the line gives to names: `D=x`, `export D=x`, `for D in x y`, a
    value with a wildcard aside. All a name was given are kept, since an earlier one may hold
    in a branch not taken; past :data:`_ASSIGNED_READ` of them it may be a control folder."""
    pairs: List[Tuple[str, str]] = []
    if words[:1] == ["for"] and words[2:3] == ["in"]:
        pairs = [(words[1], word) for word in words[3:]]
    elif words and (words[0] in _GIVES_NAMES or all(map(_SETS.match, words))):
        pairs = [(w.partition("=")[0], w.partition("=")[2]) for w in words if _SETS.match(w)]
    for name, value in pairs:
        if not re.search(r"[*?\[]", value):
            new = [v if len(v) <= _LONGEST_PATH else ".claude" for v in _with_given(value, given)]
            kept = [*dict.fromkeys([*given.get(name, []), *new])]
            given[name] = kept if len(kept) <= _ASSIGNED_READ else [".claude"]


def _packs_elsewhere(file: str, given: Optional[_Given] = None) -> bool:
    """Whether the archive ``file`` that `tar` writes stands outside the folder the line is in:
    the output, another machine, or a path from elsewhere that names no control folder. One that
    PowerShell works out (`$OUT/x`) is an empty word here. ``given``: a name the line gave a
    value is read as that."""
    named = file in ("", "-") or re.match(r"[^/\\]{2,}:", file)
    if not named and (
        not re.match(r"[/\\~$]|\.\.|[A-Za-z]:", file) or _CONTROL_DIR_WORDS.search(file.lower())
    ):
        return False
    return not given or all(map(_packs_elsewhere, _with_given(file, given)))


def _places(name: str, words: List[str], names: Optional[_Given] = None) -> List[str]:
    """Where a program of :data:`_WRITERS` writes: files and folders, `./x` for a file of the
    folder the line stands in. None where it writes nothing, or where the line does not say.
    ``names``: what the line gave its names so far."""
    here = ["./x"]
    if re.fullmatch(r"py|(?:python|pypy)[\d.]*", name):
        at = next((k for k, word in enumerate(words) if word == "zipfile"), 0)
        unpacks = at and words[at - 1] == "-m" and words[at + 1 : at + 2]
        return words[-1:] if unpacks in (["-e"], ["--extract"]) and len(words) > at + 3 else []
    if name not in _WRITERS:
        return []
    given, plain = _options(name, words)
    if name == "tar":
        if {"c", "r", "u", "create", "append", "update"} & given.keys():
            return [file for file in given.get("f", []) if not _packs_elsewhere(file, names)]
        packs = not {"x", "extract", "get"} & given.keys() or {"O", "to-stdout"} & given.keys()
        into = given.get("C", [""])[-1]
        tops = [posixpath.join(into, top) for top in given.get("one-top-level", []) if top]
        return [] if packs else [*(given.get("C") or here), *tops]
    if name == "unzip":
        return [] if set("lptvzZ") & given.keys() else given.get("d") or here
    if name == "wget":
        named = given.get("P", []) + given.get("O", []) + given.get("o", [])
        return [] if named == ["-"] else [place for place in named if place != "-"] or here
    if name == "split":
        return plain[1:2] or (here if plain else [])
    if name == "patch":
        return given.get("d", []) + given.get("o", []) + plain[:1]
    if name == "sed":
        files: List[str] = []
        scripts = given.get("e", []) + ([] if {"e", "f"} & given.keys() else plain[:1])
        for script in scripts:
            step = _SED_COMMAND.match(script)
            while step and step.end() > step.start():
                files += filter(None, (step["after"], step["file"]))
                step = _SED_COMMAND.match(script, step.end())
        return files
    # scp and ditto: the last word, but for a place on another machine (`host:x`)
    return [] if name == "scp" and re.match(r"[^/\\]{2,}:", "".join(plain[-1:])) else plain[-1:]


def _as_rm(
    words: List[str], depth: int, writers: bool, names: Optional[_Given] = None
) -> Optional[List[str]]:
    """One command's words with `rm` in the place of a program of :data:`_REMOVERS`, where one
    stands as the program or is run by it, or `rm` of the places a program of :data:`_WRITERS`
    writes to (``writers``), behind `xargs` where it is given them; None where neither runs."""
    lead = next((k for k, word in enumerate(words) if word not in _sessions._GRAMMAR), len(words))
    at = lead
    while at < len(words):
        word = words[at].lstrip("({").replace("\\", "/")
        name = re.sub(r"\.cmd$", "", _sessions._name(word))
        given = {"npx"} | _GIVEN_A_PROGRAM.keys()
        if name not in given and not _SETS.match(word):
            break
        values = _GIVEN_A_PROGRAM.get(name, frozenset())
        at = len(words) - len(_sessions._after_options(words[at + 1 :], values, 0))
    else:
        return None
    rest = words[at + 1 :]
    for many in (1, 2):
        if (name, *(word.lower() for word in rest[: many - 1])) in _REMOVERS:
            return [*words[:at], "rm", *rest[many - 1 :]]
    fed = "xargs" in map(_sessions._name, words[:at])
    ends = len(rest) - (rest[-1:] in ([";"], ["+"]))  # of `find -exec`
    places = _places(name, rest[:ends] + ["{}"] * (fed and "{}" not in rest), names)
    if places and writers:
        into = ["xargs", "rm"] if fed and "{}" in places else ["rm", *places]
        return [*words[:lead], *into]
    if _sessions._SHELL.fullmatch(name):
        k = next((k for k, word in enumerate(rest) if re.match(r"-[A-Za-z]*c", word)), len(rest))
        scripts = [_removals(script, writers, depth + 1, names) for script in rest[k + 1 :]]
        return [";\n".join(filter(None, scripts))] if any(scripts) else None
    if name == "find":
        runs = [k for k, word in enumerate(rest) if re.match(r"-(?:exec|ok)", word)]
        for k, end in zip(runs, runs[1:] + [len(rest)]):
            run = _as_rm(rest[k + 1 : end], depth, writers, names)
            if run and _WRITER_NAMED.search(" ".join(rest[k + 1 : end])):
                return run
            if run:  # what it looks through is what goes, but for what it leaves out
                kept = _FIND_LEAVES.sub("", "\n".join(rest[:k])).split("\n")
                return ["rm", *filter(None, kept), *run]
    return None


def _removal(
    words: List[str], depth: int, writers: bool, names: Optional[_Given] = None
) -> Optional[List[str]]:
    """:func:`_as_rm`, with `:` in the place of a writer that is not asked for: the word before it
    stays (`do tar x; trash y` is `do :; rm y`), without which its loop is none."""
    run = _as_rm(words, depth, writers, names)
    if run is not None or writers or _as_rm(words, depth, True) is None:
        return run
    lead = next((k for k, word in enumerate(words) if word not in _sessions._GRAMMAR), len(words))
    return [*words[:lead], ":"]


def _written(words: List[str]) -> str:
    """The words as a line: a text of several words in quotes, any other as it is. A text that
    stands alone is a script's commands, already written."""
    if len(words) == 1:
        return words[0]
    return " ".join(
        "'" + word.replace("'", "") + "'" if re.search(r"[\s;|&()<>\"'`#]", word) else word
        for word in words
    )


def _runs_one(text: str, writers: bool) -> bool:
    """Whether ``text`` names a program of :data:`_WRITERS`, or, not ``writers``, one of
    :data:`_REMOVERS`."""
    named = _WRITER_NAMED if writers else _REMOVER_NAMED
    return bool(named.search(text + " " + _deobfuscate(text)))


def _read_up(text: str) -> str:
    """``text`` with each `../x` written as what it names from the folder the line stands in
    (`cd .claude/hooks; tar cf ../hooks/x y`), where that is in a control folder."""
    moves = list(_CD.finditer(text))

    def read(m: "re.Match[str]") -> str:
        parts = [move.group(2) for move in moves if move.start() < m.start()] + [m[0]]
        full = posixpath.normpath(posixpath.join("/", *(p.replace("\\", "/") for p in parts)))
        return full if _CONTROL_DIR_WORDS.search(full.lower()) else m[0]

    return re.sub(r"(?<![./\\])\.\.[/\\][^\s;|&()<>'\"]*", read, text) if moves else text


def _removals(text: str, writers: bool, depth: int = 0, names: Optional[_Given] = None) -> str:
    """The commands of ``text`` that run a program of :data:`_REMOVERS`, or with ``writers`` one
    of :data:`_WRITERS` too, each on a line of its
    own with `rm` in the program's place and `;` at its end, and the commands that say where it
    runs and on what (:data:`_SAY_WHERE`). Empty where it runs none. ``text`` is split as bash
    splits it. ``names``: what the line it stands in gave its names before it."""
    if not _runs_one(text, writers):
        return ""
    if depth > _sessions._MAX_DEPTH:
        # not split this deep: read wherever it is named
        removed = _REMOVER_NAMED.sub("rm", text)
        return _WRITER_NAMED.sub("rm", removed) if writers else removed
    line, bodies = _sessions._lex(re.sub(r"(?i)\$\{?ifs\}?", " ", _read_up(text)), "words")
    out: List[str] = []
    run, names = False, dict(names or {})
    for part in _sessions._PARTS.split(re.sub(r"(?<!=)\(|\)", "\n", line)):
        stages: List[str] = []
        here = False
        for stage in _sessions._STAGES.split(part):
            try:
                split = shlex.split(_REDIRECTED.sub(" ", stage))
            except ValueError:  # a quote never closed: more words, never fewer
                split = stage.split()
            split = [word.replace(_sessions._BACKSLASH, "\\") for word in split]
            words = [_sessions._unmask(word) for word in _sessions._redirections(split)[0]]
            removal = _removal(words, depth, writers, names)
            if writers:
                _gives_names(words, names)
            here |= removal is not None
            stages.append(_written(removal or words))
            if removal:  # what a command before it says counts only where `xargs` hands it on
                out.append(" | ".join(stages if "xargs" in removal else stages[-1:]))
                stages = []
        first = (stages or [""])[0].split(" ", 1)[0].lower()
        run |= here
        if stages and (first in _SAY_WHERE or all(map(_SETS.match, words))):
            out.append(" | ".join(stages))
    inside = [_removals(body, writers, depth + 1, names) for body in bodies]
    return ";\n".join(filter(None, inside + out)) if run or any(inside) else ""


def _powershell_removals(text: str, writers: bool) -> str:
    """The same, split as PowerShell splits it."""
    if not _runs_one(text, writers):
        return ""
    reader = _powershell._Names((), None, None, [_powershell.MAX_STEPS])
    out, run = [], False
    marks = {"-": "-{}", ":": "-{}:"}
    for command in reader.script(_powershell.unbroken(_read_up(text)), None, 0, None).commands:
        words = [marks.get(kind, "{}").format(word) for kind, word in command.words]
        removal = _removal(words, 0, writers)
        run |= removal is not None
        if removal is not None or (words and words[0].lower() in _SAY_WHERE):
            out.append(_written(removal or words))
    return ";\n".join(out) if run else ""


#: a dot put before what a wildcard or a name gives (`.$d`), or given to a name (`x=.`)
_DOT_PUT = re.compile(r"""(?<![\w.%#*?\]}])\.(?=[$*?\[{'"`])|=["']?\.["']?(?=[\s;]|$)""")
#: a name's value in a word, and what the word writes after it
_AFTER_A_NAME = re.compile(r"""\$(?:\{[^}\s]*\}|\w+)(?P<rest>[^\s;]*)""")
_PLAIN_REST = re.compile(r"[\w.-]*(?:/+(?:[\w.-]+|\*+))*/*")


def _writes_a_part(line: str, protected: Sequence[str]) -> bool:
    """Whether a line of :func:`_removal_lines` itself writes a dot or a part of a protected name
    beside its wildcards, or what cannot be told from one: `for d in *; do rm $d/hooks/x`."""
    if _DOT_PUT.search(line) or _holds_a_part(line, protected):
        return True
    rests = (re.sub("[\"']", "", m["rest"]) for m in _AFTER_A_NAME.finditer(line))
    return not all(map(_PLAIN_REST.fullmatch, rests))


def _removal_lines(command: str) -> List[Tuple[str, bool]]:
    """``command`` read again as the commands `rm` is judged in, in the shell the call's lines
    are for or in each where it may be either: where it runs a program of :data:`_REMOVERS`,
    and, marked True, where it runs one of :data:`_WRITERS`, which removes nothing: that line is
    judged with :data:`_STARS_SKIP_DOTS`, unless :func:`_writes_a_part`."""
    if len(command) > _MAX_CMD_LEN:
        return []
    shell = _credentials._SHELL.get()
    lines: List[Tuple[str, bool]] = []
    readers = (_removals,) if shell == "bash" else (_removals, _powershell_removals)
    for writers in (False, True):
        for read in readers:
            try:
                lines.append((read(command, writers), writers))
            except _credentials.TooSlowToJudge:
                raise
            except Exception:  # noqa: BLE001 - not split: read wherever it is named
                lines.append((_REMOVER_NAMED.sub("rm", command), False))
    return [(line, w) for line, w in dict.fromkeys(lines) if line and line != command]


def deny_list_policy(
    *,
    protected_paths: Sequence[str] = DEFAULT_PROTECTED_PATHS,
    protected_packages: Sequence[str] = DEFAULT_PROTECTED_PACKAGES,
    protected_tools: Sequence[ProtectedTool] = (),
    protected_plugins: Sequence[str] = DEFAULT_PROTECTED_PLUGINS,
    secret_basenames: Iterable[str] = DEFAULT_SECRET_BASENAMES,
    secret_suffixes: Sequence[str] = DEFAULT_SECRET_SUFFIXES,
    command_keys: Iterable[str] = DEFAULT_COMMAND_KEYS,
    read_only_tools: Iterable[str] = DEFAULT_READ_ONLY_TOOLS,
    patch_tool: bool = False,
    credential_reads: bool = True,
    env_file_reads: bool = False,
) -> Policy:
    """Build the reference deny-list :data:`Policy`: refuse destructive shell, writes to
    secret files, and self-disabling edits of the gate's control paths, then defer the rest.

    Coverage is tool-agnostic where it matters: the Bash command analysis also runs on any
    tool that carries a command under a command-like key (an MCP shell), and a generic
    kill-switch guard refuses any non-read tool (Write/Edit or an MCP filesystem tool) that
    touches a protected control path, to close the side channels found so far.

    - ``protected_paths``: control-path substrings whose edit/removal is refused (default:
      the dogfood gate's ``.claude/settings``, ``.claude/hooks``, ``recusal/``, ``.git/hooks``,
      plus the MCP control plane: ``.mcp.json`` and ``mcp-manifest.json``, since rewriting
      the server config or the pinned manifest changes what "approved" means).
    - ``protected_packages``: distribution names whose package-manager mutation is refused
      (default: ``recusal``, the package the gate imports; ``pip uninstall recusal`` or an
      install-time shadow changes the enforcement code without touching a protected path).
      An install is refused through pip and uv; a removal by name through pip,
      uv, ``uv tool``, pipx, poetry, pdm, pipenv, conda, mamba or micromamba.
      Names are compared canonically (PEP 503: case-insensitive, ``-``/``_``/``.`` runs
      are one separator) and substring-over-refusing, so a source argument that merely
      *contains* a protected name (``./fake-recusal``) is refused toward safety. An
      empty or separator-only name raises ``ValueError`` here, at construction.
    - ``protected_tools``: other controls that run beside this gate, each a
      :class:`ProtectedTool` (default: none). A shell command that removes one's package,
      removes or disables its plugin in Claude Code or the Codex CLI, runs its own
      uninstall or disable subcommand, or sets, unsets or overrides an environment
      variable it reads is refused. Its files go in ``protected_paths``. A line these
      rules cannot judge (an error raised while reading it) is refused. A name held in a
      variable is read for the line's first 16 assignments; past them, a line that reads
      a variable and names a word that may remove or switch off what the tool names is
      refused, not read on. A commit's or a pull request's quoted message, title or body
      that no shell expands is text, not a command (``git commit -m "unset NAME"``
      passes). What is not read: a removal that names no package, a package manager
      outside ``_PACKAGE_VERBS``, a package's folder deleted by a path not in
      ``protected_paths``, a name or a command a program works out when it runs (``xargs``
      reading a name from a file), an off word later than the first word that is no
      option, and a setting changed inside the tool's own files. A heredoc's body is read
      as commands, so a heredoc that only writes text naming an off command is refused.
    - ``protected_plugins``: the gate's own Claude Code plugin and the marketplace it comes
      from (default: ``recusal-gate`` and ``recusal``). ``claude plugin`` or ``codex
      plugin`` with ``uninstall``, ``remove``, ``rm``, ``disable`` or ``delete`` and one
      of the names (or ``--all``), and ``claude plugin marketplace remove recusal``, are
      refused, read as a protected tool's plugins are. Listing, enabling or updating the
      plugin is not refused. Installing ``recusal-gate`` is refused, on purpose, by the
      ``destructive_command`` check and not by this rule.
    - ``secret_basenames`` / ``secret_suffixes``: files a write tool may not create/overwrite.
    - ``command_keys``: keys under which a non-Bash tool's shell command is found and analyzed.
    - ``read_only_tools``: tools exempt from the generic kill-switch guard (they only read).
    - ``patch_tool``: an ``apply_patch`` call is a Codex CLI patch, so its ``command`` is
      judged by the files the patch names and never as a shell command (the Codex gate sets
      it). Off, the call's ``command`` is also read as any tool's is, as before.
    - ``credential_reads``: refuse a call that names a default credential store
      (``credential_read``; the stores are :data:`recusal._credentials.STORES`): a shell
      line one of whose words lands on a store, read as written, with the variables the
      line sets, from the folders it moves into, and as the paths a PowerShell line
      builds; and a tool given such a path. Uses of a store that show none of it pass:
      a key file given to ``ssh`` (``-i KEY``, ``-o IdentityFile=KEY``) or ``ssh-add``,
      a store a ``chmod`` narrows (``600``, ``go-rwx``) or ``icacls`` takes rights
      from, ``kubectl`` or ``helm --kubeconfig PATH`` as the whole of a simple command,
      and a listing of names (``ls``, ``Get-ChildItem``, ``stat``, ``test``) piped to
      nothing that reads. The finding names the store and the path as written, never a file's
      contents: the gate opens none. Not seen: a path a program computes when it runs,
      a secret already in an environment variable, a tool that prints a stored secret
      without naming a file, and a secret under a name not on the list.
    - ``env_file_reads``: also refuse a call that names a project ``.env`` or
      ``.env.NAME`` file (default: off). ``.env.example``, ``.env.sample`` and
      ``.env.template`` are never refused.

    Plug the result into :func:`recusal.claude_code.run_pretooluse_hook`. A clean call
    *defers* to the host's normal permission flow; this policy only ever adds refusals.
    """
    protected = tuple(protected_paths)
    # a folder named as one (PROTECTED_FOLDER) is a move or remove target, never a substring
    folders = frozenset(
        _one_folder(seg[len(PROTECTED_FOLDER) :])
        for seg in protected
        if seg.startswith(PROTECTED_FOLDER)
    )
    protected = tuple(seg for seg in protected if not seg.startswith(PROTECTED_FOLDER))
    # Codex's folder named by its variable, whatever it holds: `rm "$CODEX_HOME/hooks.json"`
    # `${CODEX_HOME:-...}`, `${CODEX_HOME%/}` and `${env:CODEX_HOME}` start the same way
    protected += ("$codex_home", "${codex_home", "%codex_home%", "$env:codex_home")
    protected += ("${env:codex_home}",)
    home = _codex_home_prefix()
    if home:
        protected += (home,)

    def this_call() -> _Call:
        """What the call being judged keeps. With none under way, as in a thread begun inside
        a call, one made for this use alone: never another call's, never an error. Each has
        a clock of its own, so work done that way in several uses has no bound as a whole."""
        return _CALL.get() or _Call(protected, listed_now)

    def under_home(path: str) -> bool:
        """A path that lands in a custom ``CODEX_HOME``, relative ones read from here."""
        if not home or not path:
            return False
        try:
            full = _whole_path(this_call().here, path)
        except ValueError:
            return False
        return _one_folder(full).startswith(home)

    protected_pkgs = tuple(protected_packages)
    if protected_pkgs:
        _canonical_protected(protected_pkgs)  # fail at construction, not first command
    tools = tuple(protected_tools)
    for tool in tools:
        if not isinstance(tool, ProtectedTool):
            raise TypeError(f"protected_tools holds {tool!r}, which is no ProtectedTool")
    plugins = tuple(protected_plugins)
    _gate_plugins(plugins)  # a name it cannot read fails here, at construction
    secret_bases = frozenset(secret_basenames)
    secret_sfx = tuple(secret_suffixes)
    cmd_keys = frozenset(command_keys)
    readonly = frozenset(t.lower() for t in read_only_tools)

    def write_findings(path: str, verb: str = "write to") -> List[Any]:
        """A file a tool writes: a secret file, or a path that resolves onto a protected one."""
        base = os.path.basename(path).lower()
        low_path = path.lower()
        if (
            base in secret_bases
            or base.startswith(".env.")
            or base.endswith(".env")  # .env, prod.env, production.env, ...
            or low_path.endswith(secret_sfx)
        ):
            return [
                Finding.fail(
                    "protected_file",
                    severity="CRITICAL",
                    message=f"refusing {verb} a protected/secret file: {path}",
                    path=path,
                )
            ]
        if under_home(path):
            return [
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message=f"refusing to {verb.split()[0]} a file in Codex's own folder "
                    f"(CODEX_HOME): {path}",
                    path=path,
                )
            ]
        if _CODEX_CONFIG_FILE.search(_norm_path(low_path)):
            return [
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message=f"refusing to {verb.split()[0]} a Codex config file: {path}",
                    path=path,
                )
            ]
        if not _names_protected(low_path, protected) and _resolves_into_protected(path, protected):
            # Innocent name, protected target: a symlink resolves the write onto the
            # gate's own config/hook. Only reached when the *literal* path carries no
            # protected segment (a direct reference is caught by the kill-switch guard
            # with an accurate message), so the "via a symlink" reason is truthful
            # rather than firing on a plain path that merely lands on a protected target.
            return [
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message=f"refusing a {verb.split()[0]} whose path resolves via a symlink onto a "
                    f"protected control path: {path}",
                    path=path,
                )
            ]
        return []

    def patch_findings(tool_input: dict) -> List[Any]:
        """A Codex ``apply_patch``: the files it names are judged, never its text as a shell
        command. Every named file is checked as a protected path, and every file it adds,
        updates, deletes or moves onto as a secret file, in every form it can land on."""
        text = tool_input.get("command")
        if not patch_tool and not isinstance(text, str):
            return []  # another host's tool of this name: read as any tool's, as main did
        try:
            touched = patch_files(text)
        except ValueError as exc:
            return [Finding.fail("patch_unreadable", severity="CRITICAL", message=str(exc))]
        if patch_tool and not any(
            line.strip() == "*** Begin Patch" for line in str(text).split("\n")
        ):
            # Codex reads a patch from its `*** Begin Patch` line; anything else is not one
            return [
                Finding.fail(
                    "patch_unreadable",
                    severity="CRITICAL",
                    message="apply_patch input has no `*** Begin Patch` line",
                )
            ]
        return touched_findings(touched, [""])

    def shell_patch_findings(command: str) -> List[Any]:
        """A shell command Codex would apply as a patch: the same judgement as ``apply_patch``,
        with each path also read under every directory the command ``cd``s into."""
        if len(command) > _MAX_CMD_LEN:
            return []  # refused as too long to judge; no reading is spent on it
        if not _SHELL_PATCH.search(command):
            return []
        dirs = [""] + _cd_targets(command)
        try:
            touched = patch_files(command)
        except ValueError as exc:
            return [Finding.fail("patch_unreadable", severity="CRITICAL", message=str(exc))]
        return touched_findings(touched, dirs)

    names = frozenset(part for seg in protected for part in seg.split("/") if part)

    def matters(found: str) -> bool:
        """A file a wildcard or a short name reached that the line's readings must see: one on
        a protected path, or one named like a part of one (`.codex`, `hooks`)."""
        low = found.lower()
        folded = _one_folder(low)
        last = folded.rstrip("/").rsplit("/", 1)[-1]
        return (
            last in names
            or any(seg in folded for seg in protected)
            or bool(_CODEX_CONFIG_FILE.search(folded.rstrip("/")))
            or under_home(found)
        )

    def listed_below(
        opened: str, shown: str, low: str, files: bool, dirs: bool, hidden: bool
    ) -> List[str]:
        """Of everything under the folder ``opened`` (written ``shown``), at any depth, the
        items this policy protects that ``Get-ChildItem -Recurse`` lists: looked for where
        the policy says they are, not by walking every folder. For each protected name
        that lies under the folder, the items it names and, where one is a folder, what is
        in it (``_GLOBSTAR_DEPTH`` folders deep). A folder that is hidden is not entered,
        and an item that is hidden not listed, unless hidden ones are asked for."""
        found: Dict[str, None] = {}
        spent = [0]

        def entries_of(path: str) -> List[Tuple[str, bool, Any]]:
            out: List[Tuple[str, bool, Any]] = []
            try:
                with os.scandir(path) as entries:
                    for entry in entries:
                        spent[0] += 1
                        if spent[0] > _MAX_ENTRIES:
                            raise _TooManyNames
                        try:
                            out.append(
                                (entry.name, entry.is_dir(), entry.stat(follow_symlinks=False))
                            )
                        except OSError:
                            continue
            except OSError:
                pass
            return out

        def below(path: str, written: str, depth: int) -> None:
            for name, is_dir, info in entries_of(path):
                if not hidden and _listing_hides(name, info, _HIDDEN_BY_ATTRIBUTE):
                    continue
                if (dirs if is_dir else files) and fnmatch.fnmatchcase(name.lower(), low):
                    found[written + "\\" + name] = None
                if is_dir and depth < _GLOBSTAR_DEPTH:
                    below(os.path.join(path, name), written + "\\" + name, depth + 1)

        for seg in protected:
            parts = [part for part in seg.split("/") if part]
            if not parts or "$" in seg:
                continue
            path, written = opened, shown
            for part in parts[:-1]:
                step = next(
                    (
                        (name, info)
                        for name, is_dir, info in entries_of(path)
                        if is_dir and name.lower() == part
                    ),
                    None,
                )
                if step is None or (
                    not hidden and _listing_hides(step[0], step[1], _HIDDEN_BY_ATTRIBUTE)
                ):
                    break
                path, written = os.path.join(path, step[0]), written + "\\" + step[0]
            else:
                # the name's last part may be the start of an item's name (`.claude/settings`
                # names `settings.json`) or all of it
                for name, is_dir, info in entries_of(path):
                    if parts[-1] not in name.lower():
                        continue
                    if not hidden and _listing_hides(name, info, _HIDDEN_BY_ATTRIBUTE):
                        continue
                    if (dirs if is_dir else files) and fnmatch.fnmatchcase(name.lower(), low):
                        found[written + "\\" + name] = None
                    if is_dir:
                        below(os.path.join(path, name), written + "\\" + name, 1)
        return list(found)

    def listed_names(
        folder: str, pattern: str, files: bool, dirs: bool, hidden: bool, deep: bool = False
    ) -> List[str]:
        """:func:`listed_now`, asked once in a call for each listing: a line's loop copies
        and readings ask for the same listing again and again."""
        return list(this_call().listings(folder, pattern, files, dirs, hidden, deep))

    def listed_now(
        folder: str, pattern: str, files: bool, dirs: bool, hidden: bool, deep: bool = False
    ) -> List[str]:
        """The items of ``folder`` that PowerShell's ``Get-ChildItem`` lists and this
        policy protects (:func:`matters`), each as a path: those whose name matches
        ``pattern``, files or folders as asked, a hidden one only where asked for (on
        Windows by its attribute, elsewhere by its dot, as PowerShell reads it). The
        folder is opened with this system's separator (:func:`_listing_folder`). ``deep``:
        the protected items under the folder at any depth instead, as ``-Recurse`` lists
        them (:func:`listed_below`)."""
        found: List[str] = []
        low = pattern.lower()
        if _SHORT_NAME.search(low):
            low = "*"  # a short name (`CODEX~1`) is no name read here: it may be any item
        opened = _listing_folder(folder, os.sep)
        if deep:
            return sorted(listed_below(opened, folder.rstrip("\\/"), low, files, dirs, hidden))
        try:
            with os.scandir(opened) as entries:
                for count, entry in enumerate(entries):
                    if count >= _MAX_ENTRIES:
                        raise _TooManyNames
                    if not fnmatch.fnmatchcase(entry.name.lower(), low):
                        continue
                    try:
                        is_dir = entry.is_dir()
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not (dirs if is_dir else files):
                        continue
                    if not hidden and _listing_hides(entry.name, info, _HIDDEN_BY_ATTRIBUTE):
                        continue
                    path = folder.rstrip("\\/") + "\\" + entry.name
                    if matters(path):
                        found.append(path)
        except OSError:
            # a folder that cannot be listed from here (the line may run where it is
            # there): its listing is each protected name that begins with the folder
            found.extend(_names_under(folder, protected))
        way = _way_here(opened) if dirs else None
        if way is not None and fnmatch.fnmatchcase(way.lower(), low):
            # the folder the line runs in is under one of the items: what is done to that
            # item is done to what it holds, and so on down to the line's own folder
            below = folder.rstrip("\\/") + "\\" + way
            found.extend(listed_names(below, "*", True, True, True))
        return sorted(found)

    def made_once(
        make: Callable[..., List[str]], text: str, deadline: float, needles: Tuple[str, ...] = ()
    ) -> List[str]:
        """What ``make`` (:func:`_loop_words`, :func:`_powershell_words`) gives for ``text``,
        made once in a call: both readers of a line's stores are given the same texts, and
        making them is much of the time a line of loops takes. ``deadline`` says only when
        to stop, never what is made: what was made in time is given after it too. What was
        refused (:class:`_TooManyNames`) here is not kept; what :func:`make_both` was refused
        is, by its size, and is refused again: never by the clock (:class:`_TooLate`), as a
        line written back is given longer, nor by the depth of the stack (:class:`_TooDeep`).
        Past ``_MADE_LETTERS`` letters nothing more is kept. Each is given a list of its
        own."""
        call = this_call()
        key = (make, text, needles)
        kept = call.made.get(key)
        if kept is None:
            if key in call.refused:
                raise _TooManyNames
            kept = tuple(make(text, deadline, needles=needles) if needles else make(text, deadline))
            keep_made(key, kept)
        return list(kept)

    def keep_made(key: Tuple[Any, str, Tuple[str, ...]], kept: Tuple[str, ...]) -> None:
        """Keep one answer of :func:`made_once` for the call, where there is room for it."""
        call = this_call()
        letters = len(key[1]) + sum(map(len, kept))
        if key in call.made:
            return
        if call.made_letters + letters > _MADE_LETTERS:
            call.made_full = True
            return
        call.made_letters += letters
        call.made[key] = kept

    def make_both(text: str, deadline: float, needles: Tuple[str, ...]) -> None:
        """What a reader of a line's stores asks :func:`made_once` for next: ``text`` read as
        PowerShell with no name and with ``needles``, both made from one reading of it and
        kept in that order. Where one is not known to be what it is when made alone
        (:class:`recusal._powershell.Bare`), where making them raises, and where one was not
        kept for its letters, nothing is kept here: each is made as it is asked for."""
        call, bare = this_call(), _powershell.Bare()
        key = (_powershell_words, text, needles)
        if call.made_full or key in call.made or key in call.refused:
            return
        try:
            named = _powershell_words(text, deadline, needles, None, call.read, bare)
        except _TooDeep:
            # a line nested nearly 64 deep, judged by a caller already some 530 frames deep,
            # is refused for the depth of the stack; that is not kept, so the next asking is
            # made afresh. The other way round, a text read with room and kept is given to a
            # later asker of the same call that stands deeper in the stack, where a reading
            # made afresh would have been refused for depth
            return
        except _TooLate:
            return  # not made in the time it was given: not kept
        except _TooManyNames:
            call.refused.add(key)
            return
        except _credentials.TooSlowToJudge:
            raise  # the call is past its time: refused for that, never read on
        except Exception:  # noqa: BLE001 - raised again where the reading is asked for
            return
        if not bare.refused:
            keep_made((_powershell_words, text, ()), tuple(bare.texts))
            keep_made(key, tuple(named))

    def long_names(command: str) -> Optional[List[str]]:
        """The line with its other spellings read, then once more in each way a shell may
        join its words, each beside the others and never in their place: quotes joined
        (`.c*x"/hooks.json"`); loosely, with the escapes :func:`_loose_words` names gone
        (`?c`odex`, `.c$'o'?ex`); and widely, braces expanded and what a shell computes inside
        a word read as a wildcard (:func:`_wide_words`). A loop is read as one copy of the
        line to an item, a wildcard item also as each name it matches now. Each reading is
        judged on its own, so the length limit is the line's, never the sum of its readings.
        None past a budget."""
        if len(command) > _MAX_CMD_LEN:
            return [command]  # refused as too long to judge; no reading is spent on it
        line = _line_budget()  # one budget for every reading of the line
        call = this_call()
        started = call.started
        # the copies the line's loops make and its parameters' values: by 15 seconds from
        # the call's start, as each command value's are (:func:`credential_reading`)
        copies_by = started + _READ_SECONDS
        judged_by = started + _JUDGE_SECONDS

        def matters_here(found: str) -> bool:
            if found not in call.matters:
                call.matters[found] = matters(found)
            return call.matters[found]

        def from_disk(text: str) -> Optional[str]:
            """:func:`_long_names` of ``text``, in what is left of the call's
            :data:`_READ_SECONDS` of reading from disk (:attr:`_Call.disk_seconds`), and
            the pass's own seconds added to them."""
            # the deadline the pass's looks read (`budget[3]`), set afresh at each pass: what
            # is left of the call's reading from disk, and never past its 30 seconds
            disk_by = min(time.monotonic() + (_READ_SECONDS - call.disk_seconds), judged_by)
            line["budget"][3] = disk_by
            began = time.perf_counter()
            try:
                return _long_names(text, matters_here, line)
            finally:
                call.disk_seconds += time.perf_counter() - began

        longer = from_disk(command)
        if longer is None:
            return None
        readings = [longer]
        joined = command.replace('"', "").replace("'", "")
        loose = _loose_words(command)
        # bash's own loose reading: a `^` kept where it negates a set (`$'.'c[^Q]dex`)
        kept = _loose_words(command, carets=False)
        try:
            others = (
                joined,
                loose,
                kept,
                _wide_words(joined),
                _wide_words(loose),
                _wide_words(_computed_spans(joined)),
                _wide_words(_computed_spans(loose)),
                _wide_words(_computed_spans(kept)),
                _wide_words(_computed_spans(joined, "")),
                _wide_words(_computed_spans(loose, "")),
                _wide_words(_computed_spans(kept, "")),
            )
        except _TooManyNames:
            return None  # its brace groups make more than is read
        named: Dict[str, str] = {command: longer}  # each reading with its names, read once
        for other in dict.fromkeys(others):
            if other not in named:
                other_longer = from_disk(other)
                if other_longer is None:
                    return None
                named[other] = other_longer
                if other_longer != other:
                    readings.append(other_longer)
        try:
            # each copy of the line a loop makes is judged whole, wildcard or not, and again
            # with what a shell computes in it read as a wildcard (`for f in .c${x}odex`);
            # from the line as written (a `; done` inside quotes ends no loop), with its
            # quotes joined and loosely. And from each of those with its names read: bash
            # matches a wildcard item before the loop runs, so the names it matches now are
            # items too (`for f in .c?dex; do cp x ./$f/hooks/new.py; done` writes into
            # `.codex`, a file no wildcard in the body's own copy could find)
            sources = list(dict.fromkeys((command, joined, loose, kept)))
            sources += [named[s] for s in sources if named[s] != s]
            made: List[str] = []
            for source in dict.fromkeys(sources):
                made += _loop_words(source, copies_by)
            copies: Dict[str, None] = {}
            for c in dict.fromkeys(made):
                if c in sources:
                    continue
                if time.monotonic() > judged_by:
                    return None
                copies[c] = None
                for computed in (
                    _wide_words(_computed_spans(c)),
                    _wide_words(_computed_spans(c, "")),
                ):
                    copies.setdefault(computed, None)
        except _TooManyNames:
            return None
        for copy in copies:
            if time.monotonic() > judged_by:
                return None
            copy_longer = from_disk(copy)
            if copy_longer is None:
                return None
            readings.append(copy_longer)
        return readings

    def too_many_names(command: str) -> Any:
        return Finding.fail(
            "too_many_names",
            severity="CRITICAL",
            message=f"refusing a command whose wildcards name more than {_MAX_ENTRIES} files "
            f"and folders, would be compared with more than {_MAX_MATCHES} names, resolve more "
            f"than {_MAX_RESOLVED}, take more than {_READ_SECONDS:g} seconds to read or "
            f"{_JUDGE_SECONDS:g} to read and judge, make more than {_LOOP_ITEMS} copies of the "
            "line from its loops, work out a loop's variable with a pattern bash reads in more "
            f"than one way, hold more than {_LOOP_STEPS} default forms (`${{u:-w}}`), make more "
            f"than {_BRACE_LETTERS} characters from its brace groups, or lie "
            "under a device path the gate does not read as a drive: the "
            "gate reads what they match before it judges a call",
            command=command[:120],
        )

    def too_much_powershell(command: str) -> Any:
        return Finding.fail(
            "too_many_names",
            severity="CRITICAL",
            message="refusing a command whose PowerShell loops and expressions are past what "
            f"the gate works out: more than {_POWERSHELL_COPIES} copies of the line from its "
            f"loops, {_POWERSHELL_READINGS} readings of it in all or {_POWERSHELL_CHARS} "
            "characters in them, a value longer than "
            f"{_powershell.MAX_VALUE} characters, more than {_powershell.MAX_VARIABLES} "
            f"variables, brackets nested deeper than {_powershell.MAX_DEPTH}, a script more "
            f"than {_powershell.MAX_NESTED} strings deep, a `-replace` pattern of more than "
            f"{_powershell.MAX_ATOMS} parts, or more than "
            f"{_powershell.MAX_NAMES} protected names spelled by its texts: the gate "
            "reads the paths a line builds before it judges a call",
            command=command[:120],
        )

    def codex_off_findings(command: str) -> List[Any]:
        """A Codex started with its hooks off runs every call it makes unchecked."""
        if len(command) > _MAX_CMD_LEN:
            return []  # refused as too long to judge; no reading is spent on it
        if not _codex_hooks_off(command):
            return []
        return [
            Finding.fail(
                "self_protection",
                severity="CRITICAL",
                message="refusing to start a Codex with its hooks turned off or their trust "
                "bypassed: every call it makes would skip the gate",
            )
        ]

    def claude_off_findings(command: str) -> List[Any]:
        """A Claude Code started with its hooks or settings off, or with another
        configuration folder, runs every call it makes unchecked."""
        if len(command) > _MAX_CMD_LEN:
            return []  # refused as too long to judge; no reading is spent on it
        if not _claude_hooks_off(command):
            return []
        return [
            Finding.fail(
                "self_protection",
                severity="CRITICAL",
                message="refusing to start a Claude Code with its hooks or settings turned off, "
                "or with another configuration folder: every call it makes would skip the gate",
            )
        ]

    def touched_findings(touched: List[Any], dirs: List[str]) -> List[Any]:
        out: List[Any] = []
        for n, (operation, written) in enumerate(touched):
            # a file updated, then given a new name, is moved away
            moved = n + 1 < len(touched) and touched[n + 1][0] == "move"
            # and the name it is given is overwritten, as bash's `mv x STORE` says
            acted = "move" if operation == "update" and moved else operation
            acted = "onto" if operation == "move" else acted
            found = None
            for base in dirs:
                joined = written if not base or os.path.isabs(written) else f"{base}/{written}"
                for path in _codex_path_forms(joined):
                    found = path_findings(operation, path, written, acted)
                    if found:
                        break
                if found:
                    break
            out.extend(found or [])
        return out

    def path_findings(operation: str, path: str, written: str, acted: str = "") -> List[Any]:
        """One form of one patch path. ``written`` is the path as the patch names it."""
        low = path.lower()
        if (
            under_home(path)
            or _names_protected(low, protected)
            or _CODEX_CONFIG_FILE.search(_norm_path(low))
        ):
            return [
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message=f"refusing an `apply_patch` that would {operation} a "
                    f"protected control path (gate config, hook, the recusal enforcement "
                    f"package, or git hooks): {written}",
                    path=written,
                )
            ]
        # a credential store the patch adds, updates, deletes or moves to or from
        stored = patch_store_findings(path, written, _PATCH_ACTIONS.get(acted or operation, "use"))
        if stored:
            return stored
        # a secret file, or a name that a symlink lands on a protected path
        return write_findings(path, "delete" if operation == "delete" else "write to")

    def path_named(
        reader: Any,
        path: str,
        known: Sequence[Tuple[str, str]],
        here: str,
        contents: bool,
        within: Sequence[str],
    ) -> Any:
        """What a path a tool or a patch is given names to ``reader``. One too long to read,
        as it is written or as the whole path it is, is refused as that."""
        try:
            return reader.named_path(path, known, here, env_file_reads, contents, within, deep=True)
        except _credentials.TooLongToRead:
            return _credentials.TOO_LONG

    def patch_store_findings(path: str, written: str, action: str) -> List[Any]:
        """A patch path that lands on a credential store, judged as a write tool's file:
        the absolute path it lands on and the one a link resolves it to. A relative path
        is under the folder Codex patches in, so `~/x` there is a folder named `~` of the
        project, never the home folder."""
        if not credential_reads or not patch_tool:
            return []  # another host's `apply_patch` is judged as any tool's is
        try:
            # Codex takes a patch path as written: no home name is read (`~`, `$HOME`),
            # only a drive Git Bash writes as `/c/`, which can only add a refusal
            if os.name == "nt":
                path = _POSIX_DRIVE.sub(lambda m: m.group(1) + ":", path.replace("\\", "/"))
            here = this_call().here
            full = _whole_path(here, path)
        except (OSError, ValueError):
            return []
        paths = [full]
        try:
            real = os.path.realpath(full)
            if os.path.normcase(real) != os.path.normcase(full):
                paths.append(real)
        except (OSError, ValueError):
            pass
        for reader in _STORE_READERS:
            known = reader.places()
            for landed in paths:
                found = path_named(reader, landed, known, here, True, [])
                if found is not None:
                    return [credential_finding(found._replace(path=written, action=action))]
        return []

    def reading_findings(
        command: str,
        tools: Tuple[ProtectedTool, ...],
        plugins: Tuple[str, ...],
        late: Optional[List[Any]] = None,
    ) -> List[Any]:
        """The findings of the line's other readings: each judged on its own, so the length
        limit is the line's, and all of them together too, as they were before, wherever
        that text is itself within the limit (never a refusal for their summed length).
        ``tools`` and ``plugins``: the protected tools and the gate's own plugins these
        readings are judged for. ``late``: given what each is refused for by its words
        (:func:`_folder_findings`), where nothing else refuses them."""
        started = this_call().started  # the call's clock, shared by its values
        readings = long_names(command)
        if readings is None:
            return [too_many_names(command)]
        out: List[Any] = []
        for longer in dict.fromkeys(readings):
            if longer == command:
                continue
            if time.monotonic() - started > _JUDGE_SECONDS:
                # reading and judging together past their time: refused, never let through
                return [too_many_names(command)]
            # judged whole: a reading past the limit is refused as long, never cut into
            # lines that lose what one line does to the next (`cd .c?dex` then a write)
            out.extend(analyze_command(longer, protected, protected_pkgs, tools, plugins))
            # and for the folder it moves into: `cd ve?v/lib/site-pa?kages` is read here
            # as the folder the wildcard names, and the file written there under it
            out.extend(held_findings(longer))
        together = "\n".join(readings)
        if len(readings) > 1 and len(together) <= _MAX_CMD_LEN:
            out.extend(analyze_command(together, protected, protected_pkgs, tools, plugins))
        if late is not None and not out:
            shell = _credentials._SHELL.get()
            if shell == "bash" or shell == "powershell" or _PS_ITEM.search(command):
                plain = (
                    _PS_ITEM_COMMAND.sub(lambda m: _PS_ALL_STREAMS.sub("1", m[0]), command)
                    if shell == "bash"
                    else _PS_ALL_STREAMS.sub("1", command)
                )
                readings = readings if plain == command else long_names(plain) or readings
            for longer in dict.fromkeys(readings):
                late.extend(_folder_findings(longer) if longer != command else ())
        unique: Dict[str, Any] = {}
        for f in out:
            unique.setdefault(repr(f), f)
        return list(unique.values())

    def held_findings(command: str) -> List[Any]:
        """A protected path the line reaches through a folder it moves into or a variable it
        sets, never naming the path whole: `cd audit && rm recusal.jsonl`, `D=audit; rm
        $D/recusal.jsonl`. With a verb that writes, moves or removes, each word is read
        under each folder the line ``cd``s into (as written, and as the absolute path it
        is from the folder the gate runs in) and with each variable read as its value; and
        a folder named as one (:data:`PROTECTED_FOLDER`) that the line moves or removes is
        refused. A path computed by a program (`python -c` joining its parts) is not seen."""
        if len(command) > _MAX_CMD_LEN:
            return []  # refused as too long to judge; no reading is spent on it
        lowered = _norm(command)
        writes = _search_any(_SELF_PROTECT_VERB, (lowered, _deobfuscate(lowered)))
        if not writes and not folders:
            return []
        values = _assigned(command)
        lines = _line_words(command)
        targets: List[str] = []
        running = ""
        for target in _cd_targets(command):
            for t in [target] + _with_values(target, values):
                targets.append(t)
            native = _native(target)
            running = native if not running or os.path.isabs(native) else running + "/" + native
            targets.append(running)
        dirs = list(dict.fromkeys(t for t in targets if t))
        words: List[str] = []
        for line in lines:
            for word in line:
                path = _path_word(word)
                if path is not None:
                    words.append(path)
        words = list(dict.fromkeys(words))
        read: List[str] = []
        for word in words:
            read += _with_values(word, values)
        if (len(dirs) + 1) * (len(words) + len(read)) > _MAX_JOINED:
            return [
                Finding.fail(
                    "too_many_names",
                    severity="CRITICAL",
                    message=f"refusing a command that joins more than {_MAX_JOINED} words "
                    "with the folders it moves into: the gate reads each before it judges a call",
                    command=command[:120],
                )
            ]
        out: List[Any] = []
        if writes and self_reached(words, read, dirs):
            out.append(
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message="refusing a command that edits or removes a protected control path "
                    "named from the folder it moves into or a variable it sets (gate config, "
                    "hook, audit log, the recusal enforcement package, or git hooks)",
                    command=command,
                )
            )
        if folders and folder_reached(lines, values, dirs):
            out.append(
                Finding.fail(
                    "self_protection",
                    severity="CRITICAL",
                    message="refusing a command that moves or removes a folder holding a "
                    "protected path (the gate's audit log)",
                    command=command,
                )
            )
        return out

    rooted = tuple(seg for seg in protected if _rooted(seg))

    def reaches(low: str, among: Sequence[str]) -> bool:
        """:func:`_names_protected`, each path worked out once in a call: its readings join
        the same folders and words again and again."""
        joined_names = this_call().joined_names
        key = (low, among is rooted)
        if key not in joined_names:
            if len(joined_names) >= _MAX_JOINED:
                joined_names.clear()
            joined_names[key] = _names_protected(low, among)
        return joined_names[key]

    def self_reached(words: List[str], read: List[str], dirs: List[str]) -> bool:
        """Whether a word names a protected path read under a folder of ``dirs``, or a
        word read with its variables (``read``) names one; or a word, read from the folder
        the gate runs in as an absolute path, names an absolute protected path."""
        call = this_call()
        for word in words + read if rooted else ():
            full = call.full_path("", word)
            if full is not None and reaches(full.lower(), rooted):
                return True
        for word in read:
            if reaches(word.lower(), protected):
                return True
        # each word's own reading once, not once for every folder
        absolute = [(word, os.path.isabs(_native(word))) for word in words + read]
        for folder in dirs:
            for word, is_abs in absolute:
                joined = word if is_abs else f"{folder}/{word}"
                # a joined path names a protected one only where the folder or the word
                # holds a part of one: the join puts a `/` between them and folding only
                # takes parts away, so no part is made across the two
                if _joined_may_name(folder, word, call.holds_a_part) and reaches(
                    joined.lower(), protected
                ):
                    return True
                full = call.full_path(folder, word) if rooted else None
                if full is not None and reaches(full.lower(), rooted):
                    return True
        return False

    def folder_reached(
        lines: List[List[str]], values: Dict[str, List[str]], dirs: List[str]
    ) -> bool:
        """Whether a simple command moves or removes a folder named as one."""
        call = this_call()
        for line in lines:
            for named in _moved_or_removed(line):
                for word in [named] + _with_values(named, values):
                    for folder in [""] + dirs:
                        full = call.full_path(folder, word)
                        if full is not None and _one_folder(full) in folders:
                            return True
        return False

    def credential_finding(found: Any) -> Any:
        """The refusal names what the call does to the store and the store, as
        written: `refusing copy of the AWS shared credentials file: ~/.aws/...`. Where the
        path was read only from a folder the line stands in if an earlier move did not
        happen, the message says so after it, in the message alone (no field of its own)."""
        if found.key == _credentials.TOO_MANY.key:
            message = f"refusing a call that names {found.what}: {found.path}"
        else:
            message = f"refusing {found.action or 'use'} of {found.what}: {found.path}"
        note = getattr(found, "note", "")  # 0.23.0's reader gives none
        if note:
            message += f" ({note})"
        return Finding.fail(
            "credential_read",
            severity="CRITICAL",
            message=message,
            store=found.key,
            path=found.path,
        )

    def too_much_work(command: str) -> Any:
        return Finding.fail(
            "too_much_work",
            severity="CRITICAL",
            message="refusing a command whose moves take more than "
            f"{_credentials.WORK_BUDGET} steps to follow (each folder judged, merged, moved "
            "from or read from is a step): the gate follows them before it judges a call",
            command=command[:120],
        )

    def credential_findings(command: str) -> List[Any]:
        """:func:`stores_named` by each of :data:`_STORE_READERS`: the first that names a
        store refuses the line. The work of the gate's own is counted over every reading of
        the line (:func:`_credentials.counted_work`): past :data:`_credentials.WORK_BUDGET`
        steps the line is refused as too much work, whatever a reading named before. The
        call's clock is looked at between the readers (:func:`_judging_in_time`), and at
        each step of the gate's own (:func:`_credentials.judged_until`)."""
        for k, reader in enumerate(_STORE_READERS):
            if k:
                _judging_in_time()
            found = line_stores_named(command, reader)
            if found:
                return found
        return []

    def line_stores_named(command: str, reader: Any) -> List[Any]:
        """:func:`stores_named` by one reader, its work counted; the gate's own is kept, for
        the same line written back (:func:`written_back_findings`)."""
        call = this_call()
        try:
            with _credentials.judged_until(call.started + _JUDGE_SECONDS):
                with _credentials.counted_work() as work:
                    found = stores_named(command, reader)
        except _credentials.TooMuchWork:
            return [too_much_work(command)]
        except _credentials.TooLongToRead:
            return [credential_finding(_credentials.TOO_LONG)]
        if reader is _credentials:
            call.lines[command] = work[0]
        return found

    def written_back_findings() -> List[Any]:
        """The lines of a call nothing else refuses, each read once more by the gate's own
        reader of stores, written back with its texts where the shell has them
        (:func:`_in_step`), where that differs. The first line that names a store refuses the
        call. Asked once a call, by the policy, when its findings are complete. It is the last
        of the judging, so it takes no time from a reading that has 15 seconds from the call's
        start: the copies its loops make are bounded by their number and by the call's
        :data:`_JUDGE_SECONDS`, and past those the call is refused as too slow. Its work is
        counted on from the work the line took before, in one budget."""
        call = this_call()
        for command, spent in list(call.lines.items()):
            try:
                with _credentials.judged_until(call.started + _JUDGE_SECONDS):
                    with _credentials.counted_work() as work:
                        work[0] = spent
                        found = stores_written_back(command)
            except _credentials.TooMuchWork:
                found = [too_much_work(command)]
            except _credentials.TooLongToRead:
                found = [credential_finding(_credentials.TOO_LONG)]
            _judging_in_time()
            if found:
                return found
        return []

    def stores_written_back(command: str) -> List[Any]:
        """What :func:`stores_named` finds in ``command`` written back, by the gate's own
        reader alone: the other is kept as 0.23.0 read."""
        if not credential_reads or len(command) > _MAX_CMD_LEN:
            return []
        call, spoken = this_call(), _without_messages(command)
        try:
            lines = _in_step(spoken, call.other or bool(_PS_SETS.search(spoken)))
        except (_TooManyNames, RecursionError):
            # past its bounds, or no room left on the stack of who asked: unread, so refused
            return [credential_finding(_credentials.TOO_MANY)]
        if not lines:
            return []
        again = dict.fromkeys(r for w in lines for r in (w, *_credentials.line_readings(w)))
        for read in (spoken, *_credentials.line_readings(spoken)):
            again.pop(read, None)  # read before, and nothing found
        return stores_in(again, _credentials, call.started + _JUDGE_SECONDS)

    def stores_named(command: str, reader: Any) -> List[Any]:
        """A shell line that names a credential store (:mod:`recusal._credentials`). The
        stores it uses and shows none of are left out (:func:`without_key_use`); then the
        line is read as written and as its other reading (:func:`line_readings`: the home
        folder's other spellings, ``$PWD``, ``printf -v``, paths code builds, links, drives
        and mounts), each as each copy its loops make, with each default form read as its
        word, and as each reading PowerShell's forms work out to. One finding at most: the
        first store named."""
        if not credential_reads or len(command) > _MAX_CMD_LEN:
            return []
        # a commit's or a pull request's quoted message is text, not a path a line reads
        spoken = _without_messages(command)
        return stores_in([spoken, *reader.line_readings(spoken)], reader)

    def stores_in(lines: Iterable[str], reader: Any, by: Optional[float] = None) -> List[Any]:
        """The first store ``lines``, the readings of one line, name to ``reader``. ``by``: as
        :func:`credential_reading` takes it."""
        unread = False
        home = None
        # a store reached only by a name worked out when the line runs: named where no
        # reading names one as written (the record names the path as written)
        worked_out = None
        for line in lines:
            judged = reader.without_key_use(line)
            if not judged.strip():
                continue
            found, missed, only_worked_out = credential_reading(judged, reader, by)
            unread = unread or missed
            if found is not None and found.key not in reader.WHOLE_KEYS:
                if not only_worked_out:
                    return [credential_finding(found)]
                worked_out = worked_out or found
            else:
                # a store another reading names is the finding before every item of a
                # home folder
                home = home or found
        if worked_out is not None or home is not None:
            return [credential_finding(worked_out or home)]
        return [credential_finding(reader.TOO_MANY)] if unread else []

    def credential_reading(
        judged: str, reader: Any, by: Optional[float] = None
    ) -> Tuple[Any, bool, bool]:
        """The store one reading of a line names to ``reader``, or None; whether it spells more store
        names than the PowerShell reading writes; and whether the store was reached only
        through a name worked out when the line runs. ``by``: when the copies its loops make
        must be made, :data:`_READ_SECONDS` from the call's start where none is given. A line
        written back is given one, the end of the call's time: no other reading refuses it
        for too many copies, so there it is unread."""
        deadline = this_call().started + _READ_SECONDS if by is None else by
        late = False
        try:
            copies = made_once(_loop_words, judged, deadline)
        except _TooManyNames:
            # read here as written. Too many copies of a command value are refused as that by
            # its other readings (:func:`long_names`); an argument list only this rule reads
            # (:func:`_argv_lines`) has none, and is judged as written. Past the time to read
            # the copies (the reader before this one may have used it) nothing else refuses
            # either: the line is unread
            copies, late = [judged], by is not None or time.monotonic() > deadline
        # a bash loop's variable has its value in the copies; its items are words of the
        # line as written, read there as the shell reads them
        looped = [m.group(1) for m in _SH_LOOP_NAME.finditer(judged)] if copies != [judged] else []
        worked: List[str] = []
        # and the readings with each store's name written where a command's texts spell
        # it, whatever was worked out: a built path that is not worked out still names
        spelled: List[str] = []
        unread = late
        for copy in copies:
            # a word of quoted pieces side by side is one text: its pieces spell nothing
            # apart (`./'docs'/'aws'/credentials."md"` is no `.aws` folder)
            whole = reader.joined(copy)
            if whole == copy:
                make_both(copy, deadline, reader.NEEDLES)
            for words in (_default_words, lambda t: made_once(_powershell_words, t, deadline)):
                try:
                    worked += words(copy)
                except _TooManyNames:
                    unread = True  # a reading not made is none that was read
            try:
                spelled += made_once(_powershell_words, whole, deadline, reader.NEEDLES)
            except _TooManyNames:
                # more store names than the reader writes: refused, as the line it is,
                # unless what is read below names a store outright
                unread = True
        # The reader writes a name where the texts spell it and again as far as the texts
        # go on (`.ssh\id_rsa`, then `.ssh\id_rsa.pub`): the longer one is the file, so
        # the shorter is dropped where the longer follows it.
        spelled = [
            reader.without_shorter(reading)
            for reading in dict.fromkeys(spelled)
            if reading not in worked
        ]
        # a PowerShell loop's variable is held back only where a copy gives it its value
        each = [m.group(1) for m in _powershell._FOREACH.finditer(judged)]
        if _powershell._EACH.search(judged):
            each += ["_", "PSItem"]
        given = [
            name
            for name in dict.fromkeys(each)
            if any(re.search(r"\$" + re.escape(name) + r" = ", w, re.IGNORECASE) for w in worked)
        ]
        # and a `{0}` only where the readings worked the format out
        formats = bool(worked) and not any(reader._FORMAT_ITEM.search(w) for w in worked)
        texts: List[Tuple[str, Sequence[str], bool]] = []
        if looped:
            texts.append((judged, looped + given, formats))
        texts += [(copy, given, formats) for copy in copies]
        known = reader.places()
        # A line whose listings go only to commands that act on no item (list, select,
        # make a name into text) names no store: the names a reading added for its
        # listings (`~\*`) are names. A name the line writes itself is still judged.
        own = {word for copy in copies for word in copy.split(" ")}
        names_only = all(reader.acts_on_nothing(copy) for copy in copies)

        def quiet(reading: str) -> str:
            if not names_only:
                return reading
            return " ".join(w for w in reading.split(" ") if "*" not in w or w in own)

        for other in worked:
            # the names a listing gives, where the listing is piped only to programs
            # that pass names on: the reading added them to the line, and nothing reads
            for copy in copies:
                if not other.startswith(copy) or "|" not in copy:
                    continue
                names = reader.listed(copy, known)
                kept = [
                    word
                    for word in other[len(copy) :].split(" ")
                    if not (word and reader.parts_of(word, known) in names)
                ]
                other = copy + " ".join(kept)
                break
            texts.append((quiet(other), (), False))
        texts += [(quiet(reading), given, True) for reading in spelled]
        here = this_call().here
        seen: Dict[str, None] = {}
        home = None
        # a store reached only by a name worked out when the line runs: the finding where
        # no reading names one as written (`(Get-Location).Path + '\hosts.yml'` is read
        # with the folder written in, and names `.\hosts.yml`)
        worked_out = None
        for text, held, formats in texts:
            readings = [text]
            if "$'" in text:
                readings.append(_ansi_c_words(text))
            if "{" in text:
                readings.append(reader.braced(text))
            if "^" in text:
                readings.append(text.replace("^", ""))
            for reading in readings:
                if reading in seen:
                    continue
                seen[reading] = None
                found, only_worked_out = reader.named_as_written(
                    reading, known, here, env_file_reads, held, formats
                )
                if found is not None and found.key not in reader.WHOLE_KEYS:
                    if not only_worked_out:
                        return found, unread, False
                    worked_out = worked_out or found
                else:
                    # every item of a home folder: the finding where no reading names a store
                    home = home or found
        if worked_out is not None:
            return worked_out, unread, True
        return home, unread, False

    def tool_credential_findings(tool_name: str, tool_input: dict) -> List[Any]:
        """:func:`tool_stores_named` by each of :data:`_STORE_READERS`: the first that names
        a store refuses the call."""
        for reader in _STORE_READERS:
            found = tool_stores_named(tool_name, tool_input, reader)
            if found:
                return found
        return []

    def tool_stores_named(tool_name: str, tool_input: dict, reader: Any) -> List[Any]:
        """A tool given a path that names a credential store: any string it carries that
        is not a shell command (those are read as lines), read whole as a path, from the
        folder the gate runs in when relative, and as the path it resolves to. A write
        tool is judged by the file it writes. A tool that gives names, existence or
        metadata and no contents (`LS`, `Glob`, `list_directory`, `get_file_info`) passes,
        a store's file written out too, as `ls` and `stat` do in a shell (design section
        2: listing names passes on every surface)."""
        low = tool_name.lower()
        if not credential_reads or low in _NO_PATH_TOOLS or tool_name == "apply_patch":
            return []
        if tool_name in _WRITE_TOOLS:
            values = [str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")]
        else:
            text_keys = _TEXT_KEYS if low == "glob" else _TEXT_KEYS | {"pattern"}
            values = _iter_path_values(tool_input, cmd_keys | text_keys)
            # an argument list is the line it makes with its program: read as a line, so
            # a key it only uses (`ssh-add KEY`) passes as it does in a shell
            for line in _argv_lines(tool_input, cmd_keys):
                found_in_line = line_stores_named(line, reader)
                if found_in_line:
                    return found_in_line
        known = reader.places()
        here = this_call().here
        folders = low not in _NAMES_ONLY_TOOLS and not low.endswith(_NAMES_ONLY_SUFFIXES)
        if not folders:
            return []  # names and metadata only, never what is in a file
        # Grep's `glob` is read below its own `path`, down the folders as the search goes:
        # the folder is then judged by the names the glob takes, not whole
        glob = tool_input.get("glob") if low == "grep" else None
        within = _grep_globs(glob) if isinstance(glob, str) and glob else []
        values = list(values)
        if low == "grep" and not tool_input.get("path"):
            values.append(".")  # Grep searches the folder it runs in
        searched = (tool_input.get("path") or ".") if within else None
        # the values a copy or a move tool is given as where it puts what it is given
        destinations = {
            str(v) for k, v in tool_input.items() if k.lower() in _DESTINATION_KEYS and v
        }
        for value in values:
            if not value or "\n" in value:
                continue
            written = value
            if len(value) > reader.MAX_WORD:
                # a system may open a longer path (Windows with long paths turned on): it
                # is read with its `.` and `x/..` parts taken out, and refused where it is
                # still too long to read, never passed unread
                try:
                    value = os.path.normpath(value)  # as written: `~` stays `~`
                except (OSError, ValueError):
                    pass
                if len(value) > reader.MAX_WORD:
                    acted = _TOOL_ACTIONS.get(low) or _tool_action(low, folders)
                    return [credential_finding(reader.TOO_LONG._replace(action=acted))]
            filters = within if written == searched else []
            paths = [value]
            try:
                full = _whole_path(here, _native(value))
                # `.`, the folder the tool runs in, has no part of its own to read from
                # there: it is read as the folder it is
                if reader._THIS_FOLDER.fullmatch(value):
                    paths.append(full)
                real = os.path.realpath(full)
                if os.path.normcase(real) != os.path.normcase(full):
                    paths.append(real)
            except (OSError, ValueError):
                pass
            for path in paths:
                found = path_named(reader, path, known, here, folders, filters)
                if found is not None:
                    acted = _TOOL_ACTIONS.get(low) or _tool_action(low, folders)
                    if written in destinations:
                        # where it goes, as bash's `mv x STORE` says (a rename's
                        # `new_path`, a copy's `dst`): a store there is overwritten
                        acted = "overwrite"
                    return [credential_finding(found._replace(path=value, action=acted))]
        return []

    def command_findings(command: str, late: Optional[List[Any]] = None) -> List[Any]:
        """Every finding of one shell line, judged as it stands. A commit's or a pull
        request's quoted message is no command a protected tool's rules read
        (:func:`_without_messages`): the other readings take its quotes away, so they are
        judged for those rules from the line with the message emptied."""
        out: List[Any] = []
        out.extend(analyze_command(command, protected, protected_pkgs, tools, plugins))
        spoken = _without_messages(command) if tools or plugins else command
        if spoken == command:
            out.extend(reading_findings(command, tools, plugins, late))
        else:
            out.extend(reading_findings(command, (), (), late))
            out.extend(
                f
                for f in reading_findings(spoken, tools, plugins)
                if f.check in ("protected_tool", "plugin_self_protection")
            )
        out.extend(shell_patch_findings(command))
        out.extend(codex_off_findings(command))
        out.extend(claude_off_findings(command))
        out.extend(held_findings(command))
        if not out:  # by the words of its commands too, which only adds
            out.extend(_worded_findings(command))
        if not out and "{" in command:
            try:
                written = [_braced(command), _braced(_one_group(command))]
            except _TooManyNames:
                out.append(too_many_names(command))
            else:
                for reading in dict.fromkeys(written):
                    out.extend(_folder_findings(reading))
        if all(_found_by_words(f) for f in out):
            # refused for what `rm` may not remove, never for how it removes it
            for line, writes in _removal_lines(command):
                bare = writes and not (_dot_switch(command) or _writes_a_part(line, protected))
                skips = _STARS_SKIP_DOTS.set(bare)
                try:
                    removed = command_findings(line)
                finally:
                    _STARS_SKIP_DOTS.reset(skips)
                for f in removed:
                    if not _found_by_words(f):
                        if "command" in f.context:  # the line as given, not with `rm` in it
                            f.context["command"] = command[: max(120, len(f.context["command"]))]
                        out.append(f)
        return out

    def line_findings(command: str, signs: bool = True, commentless: bool = False) -> List[Any]:
        """Every finding of one command value: the line as written, then the line with each
        default form read as its word (:func:`_default_words`), judged whole in the same
        way. The second reading only adds: a check the line as written already failed is
        not reported again. ``signs``: and where the line may be PowerShell's,
        :func:`given_findings` too, and a line with a PowerShell block comment, or another sign that
        the readers mistake, is judged again in its plainer copies (:func:`_plainer`), with those of
        the scripts it runs (``commentless``). On the Bash tool that adds only what is found by a
        name (:func:`_found_by_words`)."""

        def once(found: List[Any]) -> List[Any]:
            # a line past what the gate reads is refused as that, once: the credential
            # rule's own "more than the gate reads" adds nothing beside it
            if not any(f.check == "too_many_names" for f in found):
                return found
            unread = _credentials.TOO_MANY.key
            return [
                f for f in found if f.check != "credential_read" or f.context["store"] != unread
            ]

        late: List[Any] = []
        out = command_findings(command, late) + credential_findings(command)
        if len(command) > _MAX_CMD_LEN:
            return out  # refused as too long to judge; no reading is spent on it
        try:
            others = _default_words(command)
        except _TooManyNames:
            return once(out + [too_many_names(command)])
        call = this_call()

        def listed_from_disk(*asked: Any) -> List[str]:
            # a protected folder's listing is reading from disk: its time is the call's
            # (`disk_seconds`), with no look inside it
            began = time.perf_counter()
            try:
                return listed_names(*asked)
            finally:
                call.disk_seconds += time.perf_counter() - began

        scripts: List[str] = []
        try:
            started = call.started
            others += _powershell_words(
                *(command, started + _READ_SECONDS, protected, listed_from_disk, None, None),
                *(scripts, commentless),
            )
        except _TooManyNames:
            return once(out + [too_much_powershell(command)])
        for other in others:
            failed = {f.check for f in out}
            out.extend(f for f in command_findings(other) if f.check not in failed)
        if not out and _CONTROL_DIR_WORDS.search(command.lower()):
            # PowerShell reads a list on after a comma: `ri x,` and `.git` below it
            whole = _PS_LIST_GOES_ON.sub(lambda m: m["kept"] or ", ", command)
            if whole != command:
                read = dict(call.lines)  # the line itself is what is read for stores
                again = line_findings(whole, signs, commentless)
                call.lines = read
                out.extend(f for f in again if _BY_NAME in f.context.get("operations", ()))
        if signs and _credentials._SHELL.get() != "bash":
            failed = {f.check for f in out}
            given = given_findings([command, *scripts], commentless)
            out.extend(f for f in given if f.check not in failed)
        if signs and not commentless:
            plainer = _plainer(command)
            if not plainer and ("<#" in command and "#>" in command or any(map(_plainer, scripts))):
                plainer = [command]  # what is mistaken stands in a script it runs
            for plain in plainer:
                failed = {f.check for f in out}
                more = [f for f in line_findings(plain, signs, True) if f.check not in failed]
                bashs = _credentials._SHELL.get() == "bash"
                out.extend(f for f in more if not (bashs and _found_by_words(f)))
        # a loop's copies by their words, where nothing refuses the line
        return once(out or late[:1])

    def given_findings(lines: List[str], commentless: bool) -> List[Any]:
        """Every finding of the commands that ``lines``, a line and the scripts it runs, give
        the variables they set (:func:`_after_signs`), each judged as a line of its own by the
        words' rule and the credentials' both: a finding is one the command has where it stands
        alone. One that only makes a name (:func:`_only_makes_a_name`) adds no credential."""
        given: List[str] = []
        for line in lines:
            commands, deepest = _after_signs(_powershell.unbroken(line))
            if deepest > _NESTED_SIGNS:
                return [
                    Finding.fail(
                        _UNREAD_NESTED,
                        severity="CRITICAL",
                        message=f"refusing a command that nests more than {_NESTED_SIGNS} "
                        "assignments one inside another: the gate judges each with all it holds",
                        command=lines[0][:120],
                    )
                ]
            given += commands
        out: List[Any] = []
        for command in dict.fromkeys(given):
            failed = {f.check for f in out}
            if _only_makes_a_name(command):
                failed.add("credential_read")
            found = line_findings(command, False, commentless)
            out.extend(f for f in found if f.check not in failed)
        return out

    def lettered_findings(command: str) -> List[Any]:
        """:func:`line_findings`, and where nothing refuses a line that may be PowerShell's, of
        it with :data:`_POWERSHELL_LETTERS` turned, for PowerShell. Shows the line as given."""
        out = line_findings(command)
        turned = _POWERSHELL_TURNED.sub(lambda m: m[0].translate(_POWERSHELL_LETTERS), command)
        if _credentials._SHELL.get() == "bash" or not compute_verdict(out).passed:
            turned = command
        if turned != command:
            with _credentials.lines_for("powershell", turned):
                for f in line_findings(turned):
                    if "command" in f.context:  # of the line, or of a text worked out of it
                        f.context["command"] = command[: max(120, len(f.context["command"]))]
                    out.append(f)
        return out

    def judged(tool_name: str, tool_input: dict) -> List[Any]:
        findings: List[Any] = []
        tl = tool_name.lower()

        if tool_name == "apply_patch":
            # the patch's files are judged; for Codex's own tool never its text as a shell
            # command, and every other key is read as any tool's is
            findings.extend(patch_findings(tool_input))
            if patch_tool:
                tool_input = {k: v for k, v in tool_input.items() if k != "command"}

        if tool_name == "Bash":
            command = str(tool_input.get("command", ""))
            findings.extend(lettered_findings(command))
        else:
            # A non-Bash tool that carries a shell command (MCP shell, task runner) is analyzed
            # exactly like Bash, so that a command under one of those keys is not left ungated.
            # Command-like keys are found case-insensitively and at any nesting depth, and argv
            # arrays are joined.
            for val in _iter_command_values(tool_input, cmd_keys):
                findings.extend(lettered_findings(val))

        if tool_name in _WRITE_TOOLS:
            path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
            findings.extend(write_findings(path))

        if tool_name != "Bash":
            findings.extend(tool_credential_findings(tool_name, tool_input))
            swapped = _environment.moved_by_a_tool(
                *(tool_name, tool_input, _DESTINATION_KEYS, _read_from_here),
                _environments(),
            )
            if swapped is not None:
                findings.append(
                    Finding.fail(
                        "self_protection",
                        severity="CRITICAL",
                        message=f"refusing a `{tool_name}` call that moves or replaces the whole "
                        f"folder of the environment the gate runs from: {swapped}",
                        path=swapped,
                    )
                )

        # Generic kill-switch guard: any non-Bash tool that is not a known read-only builtin
        # (Write/Edit, or an arbitrary MCP filesystem tool) is refused if ANY of its string
        # inputs references a protected control path, in either path reading. Bash is excluded
        # (its verb-gated analysis correctly allows reads like `cat .claude/settings.json`).
        if tool_name != "Bash" and tl not in readonly:
            for s in _iter_strings(tool_input):
                low = s.lower()
                # A path-like string also gets best-effort symlink resolution, so an MCP
                # filesystem tool can't reach a protected target through an innocent-named link,
                # including a *bare* filename with no separator (`notes.txt` -> `.claude/
                # settings.json`), which a separator-only guard misses even though `Write`
                # resolves it. Path-like = short and either carries a separator (dir/file, may
                # contain spaces) OR is a single whitespace-free token (a bare filename). Prose/
                # content blobs carry internal whitespace and no separator, so they are excluded
                # from the stat walk.
                stripped = s.strip()
                path_like = (
                    len(s) <= 1024
                    and stripped != ""
                    and ("/" in stripped or "\\" in stripped or not re.search(r"\s", stripped))
                )
                if (
                    _names_protected(low, protected)
                    or _CODEX_CONFIG_FILE.search(_norm_path(low))
                    or (path_like and _resolves_into_protected(s, protected))
                ):
                    findings.append(
                        Finding.fail(
                            "self_protection",
                            severity="CRITICAL",
                            message=f"refusing a `{tool_name}` call that targets a protected "
                            f"control path (gate config, hook, the recusal enforcement "
                            f"package, or git hooks): {s}",
                            path=s,
                        )
                    )
                    break

        return findings

    def too_slow_to_judge() -> Any:
        return Finding.fail(
            "too_slow_to_judge",
            severity="CRITICAL",
            message=f"refusing a call that took more than {_JUDGE_SECONDS:g} seconds to read "
            "and judge: the bound is checked between pieces of the work and once more as "
            "judging ends",
        )

    def policy(tool_name: str, tool_input: dict) -> List[Any]:
        shell = _credentials.shell_of(tool_name)
        with _credentials.lines_for(shell, str(tool_input.get("command", ""))):
            return judged_whole(tool_name, tool_input)

    def judged_whole(tool_name: str, tool_input: dict) -> List[Any]:
        call = _Call(protected, listed_now, tool_name != "Bash")
        current = _CALL.set(call)
        try:
            try:
                findings = judged(tool_name, tool_input)
                # one whose judging ran past the bound is refused, whatever was found, so no
                # piece of work that runs long between two checks of the bound lets it through
                if time.monotonic() - call.started > _JUDGE_SECONDS:
                    findings.append(too_slow_to_judge())
            except _credentials.TooSlowToJudge:
                # a look at the clock found the call past the bound: refused for that alone,
                # with nothing it read kept (what it made goes with it, below)
                findings = [too_slow_to_judge()]
            # a call something refuses is read no further
            if not compute_verdict(findings).passed:
                return findings
            # every other call ends here, on the same clock and with what it has kept, and
            # the bound is checked once more
            try:
                again = written_back_findings()
                if time.monotonic() - call.started > _JUDGE_SECONDS:
                    again.append(too_slow_to_judge())
            except _credentials.TooSlowToJudge:
                return [too_slow_to_judge()]  # stopped at a look: for that alone, as above
            return findings + again
        finally:
            _CALL.reset(current)
            _forget_paths()

    return policy
