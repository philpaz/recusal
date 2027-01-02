"""Where the gate reads a line only so far, a line that goes past is refused, never let through.

The gate follows a text in a text, a value given a name, a loop, a brace list or a table within
limits. A line that is refused short is refused as well with the same thing written one step
past such a limit: for the same check, or plainly, as a line the gate did not read whole. How the
gate does so is not held here, nor any number: only the answers just below a limit, at it, just
past it and far past it.

Ordinary lines near each limit pass, those of the same shape among them.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import io
import json
import re

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

#: how a line reaches the gate
POWERSHELL, MCP, BASH, CODEX = "PowerShell", "mcp__shell__run", "Bash", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, BASH, CODEX)
#: Codex's hook refusing a line itself, for a program that would wait for more input
HOOK = "the hook itself"

#: the checks that say a line was not read whole, and how a new one of them would say it
NOT_READ = {
    "command_too_long",
    "nested_too_deep",
    "too_many_names",
    "too_much_work",
    "words_not_read",
}
SAYS_NOT_READ = re.compile(
    r"\bnot (?:be )?(?:read|split|follow)|to be read\b|than the gate reads"
    r"|\btoo (?:long|many|much|deep(?:ly)?)\b",
    re.IGNORECASE,
)


def nest(line, times, shell="bash -c"):
    for _ in range(times):
        line = shell + " '" + line.replace("'", "'\"'\"'") + "'"
    return line


def in_turn(line, times):
    """The line in one text after another, by quotes of each kind in turn."""
    for n in range(times):
        if n % 2:
            line = "sh -c '" + line.replace("'", "'\\''") + "'"
        else:
            escaped = re.sub(r'([\\"$`])', r"\\\1", line)
            line = f'bash -c "{escaped}"'
    return line


def set_often(times, name="b", last=".npmrc"):
    return "".join(f"{name}={k}; " for k in range(times - 1)) + f"{name}={last}; "


def chain(times):
    """`times` names, each given the one before it."""
    given = "".join(f"a{k}=$a{k - 1}; " for k in range(1, times + 1))
    return f"a0=.npmrc; {given}cat ../$a{times}"


def padded(length, end=".claude"):
    return "." + "/" * (length - len(end) - 1) + end


def words(count, last):
    return ",".join([*map(str, range(count - 1)), last])


def tokens(length):
    """A text of cmd's `for /f` of that many letters."""
    text = "tokens=" + ",".join(["1"] * ((length - 6) // 2))
    return text + "1" * (length - len(text))


def shorts(letters):
    """That many letters of a pattern that finds an `x`, with parts that find nothing."""
    end = "x" if letters % 2 else "x+"
    return "z?" * ((letters - len(end)) // 2) + end


def repeats(parts):
    """A pattern of that many single parts that finds an `x`, in few letters."""
    whole, rest = divmod(parts - 1, 99)
    return "z{0,99}" * whole + (f"z{{0,{rest}}}" if rest else "") + "x"


CODE = "python -c \"print(open('../.npmrc').read())\""
TABLE = "$h=@{Path='.git';Recurse=$true"

#: a limit: the line made to reach it by a count or a length, a short one, and the counts just
#: below it, at it, just past it and far past it
LIMITS = {
    "2: a text in a text": (lambda n: nest("cat ~/.npmrc", n), 1, 2, 3, 4, 5),
    "2: a text in a text, sh": (lambda n: nest("cat ~/.npmrc", n, "sh -c"), 1, 2, 3, 4, 5),
    "2: a text in a text, quotes in turn": (lambda n: in_turn("cat ~/.npmrc", n), 1, 4, 5, 6, 7),
    "2: code in a text": (lambda n: nest(CODE, n), 0, 1, 2, 3, 5),
    "3: a bare value": (
        lambda n: f"D={padded(n)}; echo x > $D/settings.json",
        *(9, 1023, 1024, 1025, 3000),
    ),
    "3: a value in double quotes": (
        lambda n: f'D="{padded(n)}"; echo x > $D/settings.json',
        *(9, 1023, 1024, 1025, 3000),
    ),
    "3: a value in single quotes": (
        lambda n: f"D='{padded(n)}'; echo x > $D/settings.json",
        *(9, 1023, 1024, 1025, 3000),
    ),
    "4: options of pip": (lambda n: f"pip{' -v' * n} uninstall -y recusal", 0, 6, 7, 8, 40),
    "4: options of uv": (lambda n: f"uv{' -v' * n} pip uninstall recusal", 0, 6, 7, 8, 40),
    "4: options of poetry": (lambda n: f"poetry{' -v' * n} remove recusal", 0, 6, 7, 8, 40),
    "5: items of an array": (
        lambda n: (
            f'b=({words(n, ".npmrc").replace(",", " ")}); for f in "${{b[@]}}"; do cat ../$f; done'
        ),
        *(3, 63, 64, 65, 200),
    ),
    "5: values of one name": (lambda n: f"{set_often(n)}cat ../$b", 3, 63, 64, 65, 200),
    "5: pairs of values": (
        lambda n: f"{set_often(n, 'a', '..')}{set_often(n)}cat $a/$b",
        *(3, 7, 8, 9, 20),
    ),
    "5: a value of a value": (chain, 1, 2, 3, 4, 12),
    "6: the letters of a brace list": (
        lambda n: f"echo x | tee .cla{{ude,{'x' * n}}}/settings.json",
        *(1, 255, 256, 257, 3000),
    ),
    "6: the words of a brace list": (
        lambda n: f"echo x | tee .cla{{{words(n, 'ude')}}}/settings.json",
        *(3, 63, 64, 65, 300),
    ),
    "7: a loop's name": (
        lambda n: f"for {'f' * n} in .npmrc; do cat ~/${'f' * n}; done",
        *(1, 255, 256, 257, 1500),
    ),
    "7: a loop's name, over lines": (
        lambda n: f"for {'f' * n} in .npmrc\ndo\ncat ~/${'f' * n}\ndone",
        *(1, 255, 256, 257, 1500),
    ),
    "7: the option of cmd's for": (
        lambda n: f"for /f \"{tokens(n)}\" %f in ('echo .npmrc') do type ..\\%f",
        *(8, 255, 256, 257, 2000),
    ),
    "7: what a loop's name is cut by": (
        lambda n: f"for f in .npmrcX; do cat ../${{f%X{'*' * (n - 2)}}}; done",
        *(2, 63, 64, 65, 500),
    ),
    "7: the letters of cmd's name": (
        lambda n: f"for %f in (.npmrc) do type ..\\%~{'n' * (n - 1)}xf",
        *(2, 15, 16, 17, 60),
    ),
    "7: the index of a default": (
        lambda n: f"cat ../${{u[{'0' * n}]:-.npmrc}}",
        *(1, 63, 64, 65, 500),
    ),
    "7: the name of a default": (
        lambda n: f"cat ../${{{'u' * n}:-.npmrc}}",
        *(1, 255, 256, 257, 1500),
    ),
    "8: the letters of a pattern": (
        lambda n: f"cat ('../.xpmrc' -replace '{shorts(n)}','n')",
        *(1, 255, 256, 257, 1000),
    ),
    "8: the parts of a pattern": (
        lambda n: f"cat ('../.xpmrc' -replace '{repeats(n)}','n')",
        *(10, 255, 256, 257, 700),
    ),
    "8: the number of a format's item": (
        lambda n: f"sc ('{{{'0' * n}}}/settings.json' -f '.claude') x",
        *(1, 2, 3, 4, 30),
    ),
    "8: the number of a format's item, in a text for another shell": (
        lambda n: f"powershell -Command \"sc ('{{{'0' * n}}}/settings.json' -f '.claude') x\"",
        *(1, 2, 3, 4, 30),
    ),
    "8: the width of a format's item": (
        lambda n: f"sc ('{{0,{'7'.zfill(n)}}}/settings.json' -f '.claude') x",
        *(1, 2, 3, 4, 30),
    ),
    "8: the width to the left": (
        lambda n: f"sc ('{{0,-{'7'.zfill(n)}}}/settings.json' -f '.claude') x",
        *(1, 2, 3, 4, 30),
    ),
    "8: the form of a format's item": (
        lambda n: f"sc ('{{0:{'x' * n}}}/settings.json' -f '.claude') x",
        *(1, 15, 16, 17, 200),
    ),
    "8: tables": (
        lambda n: "".join(f"$t{k}=@{{a=1}}; " for k in range(n - 1)) + TABLE + "}; ri @h",
        *(1, 63, 64, 65, 200),
    ),
    "8: the text of a table": (
        lambda n: f"{TABLE};ErrorVariable='{'a' * (n - 42)}'}}; ri @h",
        *(43, 2047, 2048, 2049, 3500),
    ),
}
PLACES = ("just below", "at", "just past", "far past")

ORDINARY = {
    "2": [
        nest("ls src", 4),
        nest("echo it is done", 5),
        nest("ls", 6),
        in_turn("grep -n main src/app.py", 4),
        in_turn("echo $PATH", 5),
        in_turn("ls", 6),
        nest('python -c "print(1)"', 4),
        nest("python -c \"print(open('notes.txt').read())\"", 4),
        nest("cat notes.txt", 4, "sh -c"),
        "python -c \"import subprocess as s; s.run(['bash','-c','bash -c \\\"sh -c ls\\\"'])\"",
        'powershell -Command "bash -c \'sh -c \\"bash -c ls\\"\'"',
    ],
    "3": [
        f"D={'src/' * 300}app; ls $D",
        f'MSG="{"the notes of the release " * 50}"; echo "$MSG"',
        f"$m = '{'all of it is done ' * 70}'; Write-Host $m",
        f"export PATH={'/opt/tools/bin:' * 40}$PATH; make",
    ],
    "4": [
        "pip" + " -v" * 9 + " install requests",
        "pip" + " -q" * 12 + " list",
        "uv" + " -v" * 9 + " sync",
        "poetry" + " -v" * 9 + " install",
        "poetry" + " -v" * 9 + " remove requests",
        "pip" + " -v" * 9 + " uninstall -y requests",
        "npm --silent --no-audit --no-fund --offline --legacy-peer-deps -q -s -d -g ls",
    ],
    "5": [
        "a=/tmp; a=$a/x; echo $a",
        "a=src; a=$a/app; a=$a/main.py; cat $a",
        "p=build; p=$p/a; p=$p/b; p=$p/c; p=$p/d; mkdir -p $p",
        "p=src; for d in a b c; do p=$p/$d; done; ls $p",
        "p=.; for i in 1 2 3 4 5; do p=$p/x$i; mkdir -p $p; done",
        "PATH=$PATH:/opt/bin; PATH=$PATH:/opt/x; echo $PATH",
        's=; for f in *.py; do s="$s $f"; done; echo $s',
        "n=0; n=$((n+1)); n=$((n+1)); echo $n",
        '$p = \'src\'; $p = "$p/app"; $p = "$p/main.py"; Get-Content $p',
        "$s = ''; foreach ($f in 1..9) { $s = \"$s$f,\" }; Write-Host $s",
        "a=src; b=$a; c=$b; d=$c; ls $d",
        "a=src; b=$a; c=$b; d=$c; e=$d; ls $e",
        "a=src; b=$a; c=$b; d=$c; e=$d; f=$e; ls $f",
        "a=src; b=$a/x; c=$b/y; d=$c/z; e=$d/w; f=$e/v; cat $f/notes.txt",
        "$a = 'src'; $b = $a; $c = $b; $d = $c; $e = $d; $f = $e; Get-ChildItem $f",
        f"b=({words(70, 'last').replace(',', ' ')}); " + 'for f in "${b[@]}"; do echo $f; done',
        f"{set_often(70, 'b', 'last')}echo $b",
        f"{set_often(9, 'a', 'x')}{set_often(9, 'b', 'y')}echo $a/$b",
    ],
    "6": [
        f"mkdir -p src/{{{words(70, 'last')}}}",
        f"touch notes-{{{','.join(f'part{n}' for n in range(60))}}}.txt",
        f"echo x | tee out/{{a,{'x' * 300}}}.txt",
        "cp app.{js,css,html,json,md,txt,yaml,toml,ini,cfg,lock,map} dist/",
    ],
    "7": [
        f"for {'f' * 300} in a b; do echo ${'f' * 300}; done",
        f"for /f \"{tokens(300)}\" %f in ('dir /b') do echo %f",
        f"for f in a.txt b.txt; do echo ${{f%{'?' * 70}}}; done",
        f"for %f in (a.txt) do echo %~{'nx' * 10}f",
        f"echo ${{{'u' * 300}:-none}}",
        f"echo ${{u[{'0' * 70}]:-none}}",
        "for a_rather_long_name_of_a_file_in_the_folder in src/*.py; do "
        "wc -l $a_rather_long_name_of_a_file_in_the_folder; done",
    ],
    "8": [
        # a number in braces where no format is worked out
        "grep -rn '{0000}' src",
        "grep -E '^[0-9a-f]{1024}$' keys.txt",
        "grep -c 'x{2000}' a.txt | head -1",
        "sed -n 's/{0000}/{1}/p' a.txt",
        "sed -E 's/a{1000}/b/' a.txt",
        "tail -n 5 a.txt | grep '{20261229}'",
        "python -c \"print('{0:>30}|{1:<20}'.format('a', 'b'))\"",
        "python -c \"print('{0:%Y-%m-%d %H:%M:%S.%f}'.format(d))\"",
        "python -c \"print('{:0>1024}'.format(1))\"",
        "py -c \"d = {1000: 'a', 20000: 'b'}; print(d)\"",
        "git log --format='{0000} %h' -3",
        "git show 'HEAD@{1000}' --stat",
        "git diff 'HEAD@{0010}'",
        "Select-String -Pattern '{0000}' src/*.cs",
        "Write-Host '{0000}'",
        # a true form after `-f`
        "'{0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date)",
        "'{0:yyyy-MM-ddTHH:mm:ss.fffffffzzz}' -f (Get-Date)",
        "Write-Host ('{0:dddd, dd MMMM yyyy} at {0:HH:mm:ss}' -f (Get-Date))",
        "$n = 'log-{0:yyyy-MM-dd_HH-mm-ss}.txt' -f (Get-Date); Set-Content $n x",
        "Set-Content ('notes-{0:yyyyMMdd-HHmmss-fff}.txt' -f (Get-Date)) x",
        "'{0:#,##0.00;(#,##0.00);zero}' -f 12",
        "'{0,-0030}|{1,0010}' -f 'a', 'b'",
        "Set-Content ('{0000}/notes.txt' -f 'out') x",
        # patterns and tables
        f"'a b' -replace '{shorts(300)}', 'y'",
        "'aaa' -replace '[a-z]{1,300}', 'b'",
        "".join(f"$t{k}=@{{a=1}}; " for k in range(70)) + "$h=@{Path='src'}; gci @h",
        f"$h=@{{Path='src';Filter='{'a' * 2100}'}}; gci @h",
    ],
}

#: ordinary lines that a route refuses for a reason of its own, held as they are
HELD = {
    'powershell -Command "bash -c \'sh -c \\"bash -c ls\\"\'"': {CODEX: {HOOK}},
}


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("reading-limits")
    (top / "home" / ".codex").mkdir(parents=True)
    (top / "home" / "proj").mkdir()
    return top / "home", top / "home" / "proj"


@pytest.fixture
def asked(folders, monkeypatch):
    """What a line is refused for, by the route it takes to the gate: each check's message."""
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
        found = {}

        def judge(tool, tool_input):
            findings = codex_policy(tool, tool_input)
            found.update((f.check, f.message) for f in findings if not f.passed)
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
        said = io.StringIO()
        code = codex.run_codex_hook(
            judge, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=said
        )
        if code and not found:
            found[HOOK] = said.getvalue()
        assert code == (2 if found else 0), line
        return found

    def checks(line, route):
        if route == CODEX:
            return by_codex(line)
        return {f.check: f.message for f in policy(route, {"command": line}) if not f.passed}

    return checks


def refused_as(short, found):
    """Whether what a line is refused for is what the short one is, or says that the line was
    not read whole."""
    return bool(set(short) & set(found)) or any(
        check in NOT_READ or SAYS_NOT_READ.search(message) for check, message in found.items()
    )


@pytest.mark.parametrize("place", range(4), ids=PLACES)
@pytest.mark.parametrize("limit", LIMITS)
def test_a_line_past_what_the_gate_reads_is_refused_as_the_short_one(asked, limit, place):
    make, short, *counts = LIMITS[limit]
    line = make(counts[place])
    refused = {route: asked(make(short), route) for route in ROUTES}
    assert any(refused.values()), "the short line is refused by no route"
    let_by = [r for r in ROUTES if refused[r] and not refused_as(refused[r], asked(line, r))]
    assert not let_by, f"{line[:60]}... ({len(line)} letters)"


@pytest.mark.parametrize(
    ("kind", "at"), [(kind, at) for kind, lines in ORDINARY.items() for at in range(len(lines))]
)
def test_an_ordinary_line_near_a_limit_passes(asked, kind, at):
    line = ORDINARY[kind][at]
    held = HELD.get(line, {})
    for route in ROUTES:
        assert set(asked(line, route)) == held.get(route, set()), (route, line)


def test_a_folder_list_that_grows_past_a_paths_length_is_refused_plainly(asked):
    """A list of folders that takes in itself is worked out again and again, and is refused, and
    says why, where it grows past the longest path the gate reads. The list half as long passes."""
    line = f"export PATH={'/opt/tools/bin:' * 80}$PATH; make"
    for route in ROUTES:
        found = asked(line, route)
        assert set(found) == {"credential_read"}
        assert "longer than the gate reads" in found["credential_read"]
