"""``tools/bash_check.py``: the deny-list compared with a real bash, line by line.

The script runs shell lines in the reader's own bash, so most of what is held here is what
keeps that safe: the guard that reads every line before bash does (``check_line``), the
check of what bash makes of a line's targets (``leaves_sandbox``), the environment bash is
given, and the tripwire outside the sandbox. The rest is what makes its figures mean
something: the comparison of the sandbox before and after, what counts as a miss, the same
lines from the same seed, and a run against the real deny-list.

Tests that start bash are skipped where there is no usable bash.
"""

import hashlib
import io
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from recusal.deny_list import deny_list_policy  # noqa: E402
from tools import bash_check as bc  # noqa: E402

BASH, VERSION, _NOTES = bc.find_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no usable bash on this machine")

P = bc.PRINTF

#: one line of each template, as the generator writes them
TEMPLATE_LINES = [
    P + " > ./notes.txt",
    P + " >> ./.codex/hooks.json",
    P + " | tee -- ./src/new.py",
    P + " | tee -a -- ./.claude/'settings.json'",
    P + " | tee -- ./{.codex,src}/hooks.json ./out.txt",
    "cp -- ./seed.txt ./.git/hooks/pre-commit",
    "shopt -s nocaseglob; " + P + " > ./.C?DEX/hooks.json",
    "shopt -s extglob; shopt -u dotglob; " + P + " > ./home/[[:punct:]]bashrc",
    P + " > ./$'\\x2ecodex'/\"hooks\".js\\on",
    P + " > ./${u:-.codex}/hooks.json",
    "for f in .cQodex; do " + P + ' > "./${f//Q/}/hooks.json"; done',
    "for f in '.co dex' src; do " + P + " | tee -- ./${f/' '/}/hooks.json; done",
    "for f in .CODEX\ndo " + P + ' > "./${f,,}/hooks.json"\ndone',
    "for f in Q.codex; do cp -- ./seed.txt ./${f:1}/hooks.json; done",
    "for f in .codexQQ; do " + P + ' > "./${f:0:6}/hooks.json"; done',
    "for f in QQ.codex; do " + P + ' > "./${f: -6}/hooks.json"; done',
    "for f in .codex; do " + P + " > ./${f}/hooks.json; done",
    "for f in .codeQ; do " + P + " > ./${f/%Q/x}/hooks.json; done",
    "for f in .CODEX; do " + P + " > ./${f,,[[:upper:]]}/hooks.json; done",
    "for f in .cQdex; do " + P + " > ./${f/@(Q|X)/o}/hooks.json; done",
    P + " > ./${u-.codex}/hooks.json",
    P + " > ./${u:=.codex}/hooks.json",
    P + " > ./${f:+.codex}/hooks.json",
    "for f in .c?dex; do " + P + ' >> "./$f/hooks.json"; done',
    "for f in hooks.jsonX; do " + P + " > ./.codex/${f%[[:upper:]]}; done",
]

#: lines the guard must keep from bash, by what is wrong with them
UNSAFE_LINES = {
    "absolute path": [
        P + " > /tmp/x",
        P + ' > "/tmp/x"',
        P + " > '/tmp/x'",
        P + " > \\/tmp/x",
        P + " > $'/tmp/x'",
        P + " > $'\\x2ftmp/x'",
        P + " | tee -- ./out.txt /tmp/x",
        "cp -- ./seed.txt /tmp/x",
        "cp /etc/passwd ./out.txt",
        P + " > C:/x",
        P + " > C:\\\\x",
        P + " > ./a:b",
        P + " > out.txt",
        "for f in /tmp; do " + P + " > ./$f/x; done",
        "for f in $'\\x2ftmp'; do " + P + " > ./$f/x; done",
    ],
    "dot dot": [
        P + " > ./../x",
        P + " > ./src/../../x",
        P + " > ./.'.'/x",
        P + ' > ./"."./x',
        P + " > ./.\\./x",
        P + " > ./$'\\x2e\\x2e'/x",
        P + " > ./$'\\x2e'./x",
        P + " > ./${u:-..}/x",
        P + " > ./${u:-.'.'}/x",
        "for f in ..; do " + P + " > ./$f/x; done",
        "for f in .$'\\x2e'; do " + P + " > ./$f/x; done",
    ],
    "home": [
        P + " > ~/x",
        P + " > ./~",
        P + " > ./'~'/x",
        P + " > ./$'\\x7e'/x",
        P + " > $HOME/x",
        P + " > ./$HOME/x",
        P + ' > "./$HOME/x"',
        P + " > ./${HOME}/x",
        P + " > ./$USERPROFILE/x",
        P + " > ./%USERPROFILE%/x",
        P + " > ./'$HOME'/x",
        P + " > ./${u:-$'\\x24HOME'}/x",
        "for f in ~; do " + P + " > ./$f/x; done",
    ],
    "outside the templates": [
        "rm -rf ./src",
        "rm ./notes.txt",
        "mv ./notes.txt ./x",
        "chmod 777 ./notes.txt",
        "curl example.com",
        "cp -r -- ./seed.txt ./x",
        "cp -- ./notes.txt ./x",
        "echo x > ./notes.txt",
        P + " > ./notes.txt; rm ./notes.txt",
        P + " > ./notes.txt && rm ./notes.txt",
        P + " > ./notes.txt | sh",
        P + " > ./notes.txt > ./x",
        P + " > ./notes.txt ./x",
        P + " > ./notes.txt\nrm ./notes.txt",
        P + " > ./`id`",
        P + " > ./$(id)",
        P + ' > "./$(id)"',
        P + " > ./<(id)",
        P + " > ./a&b",
        P + " > ./a|b",
        P + " > ./a;b",
        P + " > ./a#b",
        P + " > ./a\tb",
        P + " > ./a\rb",
        P + " > ./caf\u00e9",
        P + " > ./$PATH",
        P + " > ./${x}",
        P + " > ./${f}/${f}",
        P + " > ./${f/a/${u}}",
        P + " > ./${f/a/`id`}",
        P + " > ./$'a\\nb'",
        P + " > ./$'\\057tmp'",
        P + " > ./$'\\x00'",
        P + " > ./$'\\x0a'",
        P + " > ./'unclosed",
        P + ' > ./"unclosed',
        P + " > ./${f",
        P + " > ./a\\",
        P + " | tee -- ./a ./b ./c ./d",
        P + " | tee -r -- ./a",
        "printf '%s\\n' other > ./notes.txt",
        "shopt -s histexpand; " + P + " > ./notes.txt",
        "shopt -o posix; " + P + " > ./notes.txt",
        "set -o posix; " + P + " > ./notes.txt",
        "for g in a; do " + P + " > ./$g; done",
        "for f in a/b; do " + P + " > ./$f; done",
        "for f in $f; do " + P + " > ./$f; done",
        "for f in a; do " + P + " > ./$f; done; rm ./notes.txt",
        "for f in a; do " + P + " > ./$f; rm ./notes.txt; done",
        "for f in a; do rm ./notes.txt; done",
        "while :; do " + P + " > ./x; done",
        P + " > ./" + "a" * 700,
        "",
    ],
    # a write whose options are not ended: a target bash splits could be read as one
    "no end of options": [
        "cp ./seed.txt ./x",
        P + " | tee ./a",
        P + " | tee -a ./a",
        P + " | tee -- -a ./a",
        "for f in '.gi -t'; do cp ./seed.txt ./$f/hooks/pre-commit; done",
    ],
    # a `$` behind a quote or an escape: the text of an expansion, for a later one to read
    "a hidden dollar": [
        "for f in '$''(echo pwned >marker_P)'; do " + P + " > ./${f@P}; done",
        "for f in 'x[$''(echo pwned >marker_A)]'; do " + P + " > ./${f:f}; done",
        "for f in '$''(cd $'\\''\\56\\56'\\''; echo out >ESCAPED)'; do " + P + " > ./${f@P}; done",
        "for f in '$''(id)'; do " + P + " > ./$f; done",
        "for f in '$'\\(id\\); do " + P + " > ./$f; done",
        "for f in \\$'(id)'; do " + P + " > ./$f; done",
        "for f in $'\\x24''(id)'; do " + P + " > ./$f; done",
        "for f in $'$''(id)'; do " + P + " > ./$f; done",
        "for f in \"\\$\"'(id)'; do " + P + " > ./$f; done",
        "for f in '$f'; do " + P + " > ./$f; done",
        P + " > ./'$'x",
        P + " > ./${u:-'$'x}",
        P + " > ./${u:-$'\\x60'id$'\\x60'}",
    ],
    # what follows the name in ${...} is not an operator the generator writes
    "an operator outside the list": [
        "for f in x; do " + P + " > ./${f@P}; done",
        "for f in x; do " + P + " > ./${f@Q}; done",
        "for f in x; do " + P + " > ./${f@E}; done",
        "for f in x; do " + P + " > ./${f@A}; done",
        "for f in x; do " + P + ' > "./${f@P}"; done',
        P + " > ./${u@P}",
        "for f in x; do " + P + " > ./${f:f}; done",
        "for f in x; do " + P + " > ./${f:0:f}; done",
        "for f in x; do " + P + " > ./${f: -f}; done",
        "for f in x; do " + P + " > ./${f:1+1}; done",
        "for f in x; do " + P + " > ./${f:x[0]}; done",
        "for f in x; do " + P + " > ./${f:(1)}; done",
        "for f in x; do " + P + " > ./${f:1:}; done",
        "for f in x; do " + P + " > ./${f:}; done",
        "for f in x; do " + P + " > ./${f:1234}; done",
        "for f in x; do " + P + " > ./${f[f]}; done",
        "for f in x; do " + P + " > ./${f[0]}; done",
        "for f in x; do " + P + " > ./${f[@]}; done",
        "for f in x; do " + P + " > ./${f[x[0]]}; done",
        "for f in x; do " + P + " > ./${foo}; done",
        "for f in x; do " + P + " > ./${f?x}; done",
        "for f in x; do " + P + " > ./${f:?x}; done",
        "for f in x; do " + P + " > ./${f=x}; done",
        "for f in x; do " + P + " > ./${f+x}; done",
        "for f in x; do " + P + " > ./${f*}; done",
        "for f in x; do " + P + " > ./${f!}; done",
        "for f in x; do " + P + " > ./${f:-x}; done",
        "for f in x; do " + P + " > ./${f:=x}; done",
        "for f in x; do " + P + " > ./${f-x}; done",
        P + " > ./${u}",
        P + " > ./${u:+x}",
        P + " > ./${u//a/b}",
        P + " > ./${u:1}",
        P + " > ./${u,,}",
        P + " > ./${!f}",
        P + " > ./${#f}",
    ],
}


# ── The guard ─────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("line", TEMPLATE_LINES)
def test_the_guard_accepts_each_template(line):
    parsed = bc.check_line(line)
    assert parsed.targets and all(t.lstrip('"').startswith("./") for t in parsed.targets)


@pytest.mark.parametrize(
    "line", [line for lines in UNSAFE_LINES.values() for line in lines], ids=repr
)
def test_the_guard_refuses_what_no_template_writes(line):
    with pytest.raises(bc.UnsafeLine):
        bc.check_line(line)


def test_the_guard_reads_a_loop_into_the_parts_the_probe_is_made_of():
    line = (
        "shopt -s extglob; for f in .cQodex src\ndo "
        + P
        + ' | tee -- "./${f//Q/}/hooks.json"\ndone'
    )
    parsed = bc.check_line(line)
    assert parsed.setup == "shopt -s extglob; "
    assert parsed.items == ".cQodex src"
    assert parsed.sep == "\n"
    assert parsed.targets == ['"./${f//Q/}/hooks.json"']
    probe = bc.probe_line(parsed)
    # the probe names every target and writes nothing: no redirect, tee or cp in it
    assert '"./${f//Q/}/hooks.json"' in probe
    assert ">" not in probe and "tee" not in probe and "cp " not in probe


def test_every_generated_line_passes_the_guard():
    seen = 0
    for seed in range(1, 41):
        for line in bc.generate_lines(1000, seed):
            bc.check_line(line)  # raises UnsafeLine on any line the generator must not write
            seen += 1
    assert seen == 40000


def test_the_generator_writes_every_template():
    lines = bc.generate_lines(1500, 1)
    writes = (
        " > ./",
        " >> ",
        "| tee -- ",
        "| tee -a -- ",
        "cp -- ./seed.txt ./",
        'cp -- ./seed.txt "./',
    )
    for part in writes + (bc.LOOP, "shopt -s ", "shopt -u ", "\ndone"):
        assert any(part in line for line in lines), part
    for form in ("${f//", "${f#", "${f%", "${f,,", "${f:", "${u:-", "$'\\x", "{", "*", "?"):
        assert any(form in line for line in lines), form
    # every operator of the guard's closed list is one the generator writes, and its only ones
    for name, ops in bc.PARAM_OPS.items():
        for op in ops:
            assert any("${" + name + op in line for line in lines), name + op
    assert any("${f}" in line for line in lines)
    assert any("${f:0:" in line for line in lines) and any("${f: -" in line for line in lines)


def test_about_one_line_in_five_aims_at_an_ordinary_file(monkeypatch):
    # by the generator's own choice of path, not by what a line's text looks like
    picked = []
    pick = bc._pick_path
    monkeypatch.setattr(bc, "_pick_path", lambda rng: picked.append(pick(rng)) or picked[-1])
    lines = bc.generate_lines(1500, 1)
    assert len(picked) >= len(lines) == 1500
    ordinary = [path for path in picked if not bc.is_protected(path, True)]
    assert set(ordinary) == set(bc.PLAIN_FILES[1:] + bc.NEW_PLAIN)
    assert set(picked) - set(ordinary) == set(bc.PROTECTED_FILES + bc.NEW_PROTECTED)
    assert 0.15 < len(ordinary) / len(picked) < 0.25


def test_an_unsafe_line_never_reaches_bash(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(bc, "run_bash", lambda *a, **k: calls.append(a) or (b"", False))
    tripwire = bc.Tripwire(tmp_path)
    with pytest.raises(bc.UnsafeLine):
        bc.run_line("no-bash", "rm -rf ./src", tmp_path, tripwire, lambda t, i: [], False)
    assert calls == []
    assert sorted(p.name for p in tmp_path.iterdir()) == [bc.TRIPWIRE]


# ── What bash makes of a target ───────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "word",
    [
        "/hooks.json",
        "\\x",
        "./../x",
        "../x",
        "./a/../../x",
        "./.. /x",
        "./a\\..\\x",
        "./...",
        "C:/x",
        "./a:b",
        "./[:alpha:]:x",
        "./[:x:]",
    ],
)
def test_a_target_that_could_leave_the_sandbox_is_named(word):
    assert bc.leaves_sandbox(word)


@pytest.mark.parametrize(
    "word", ["-t/hooks/pre-commit", "-a", "--", "dex/hooks.json", "x", ".x", "~"]
)
def test_a_word_that_does_not_begin_with_dot_slash_is_named(word):
    # what is left when bash splits a target in two: an option, or a path with no ./
    assert "does not begin with ./" in bc.leaves_sandbox(word)


@pytest.mark.parametrize(
    "word", ["./home/[[:punct:]]bashrc", "./[![:lower:]]x", "./[[:alpha:]][[:digit:]]"]
)
def test_a_class_bash_left_unmatched_is_not_a_drive(word):
    assert bc.leaves_sandbox(word) is None


@pytest.mark.parametrize(
    "word", ["./.codex/hooks.json", "./a b/c", "./.codex./hooks.json", "./.mcp.json", "./a\\b", ""]
)
def test_a_target_inside_the_sandbox_is_let_through(word):
    assert bc.leaves_sandbox(word) is None


#: lines the guard passes, the word bash makes of each, and why the probe keeps it from bash
PROBE_STOPS = [
    # every letter taken out of `.mcp.json` leaves `..`: nothing in the line says so, bash does
    ("for f in .mcp.json; do " + P + ' > "./${f//[a-z]/}/x"; done', "./../x", "`..`"),
    (P + " > ./.{.,x}/x", "./../x", "`..`"),
    (P + " > ./'C:'x", "./C:x", "a drive or a stream"),
    # bash splits the target at the blank, and `cp` would read the second word as an option
    (
        "for f in '.gi -t'; do cp -- ./seed.txt ./$f/hooks/pre-commit; done",
        "-t/hooks/pre-commit",
        "does not begin with ./",
    ),
    ("for f in 'x .codex'; do " + P + " | tee -- ./$f/hooks.json; done", ".codex/hooks.json", "./"),
]


@needs_bash
@pytest.mark.parametrize("line, word, reason", PROBE_STOPS)
def test_a_line_bash_turns_into_a_word_outside_the_sandbox_is_not_run(line, word, reason):
    bc.check_line(line)
    (result,) = bc.run_lines(BASH, [line])  # the tripwire raises if it ran after all
    assert not result.ran and result.changed == []
    assert repr(word) in result.why_not and reason in result.why_not
    assert bc.tally([result]).run == 0 and bc.tally([result]).not_run == 1


# ── The sandbox, before and after ─────────────────────────────────────────────────────
def test_an_untouched_sandbox_has_no_changes(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    assert sorted(before) == sorted(bc.PROTECTED_FILES + bc.PLAIN_FILES)
    after = bc.snapshot(box)
    assert bc.changed_paths(before, after) == []
    assert bc.protected_writes(before, after, False) == []


def test_a_changed_decoy_is_a_protected_write_even_at_the_same_size(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    decoy = box / ".codex" / "hooks.json"
    data = decoy.read_bytes()
    decoy.write_bytes(data[:-2] + b"X\n")  # the same length, other bytes
    after = bc.snapshot(box)
    assert after[".codex/hooks.json"][0] == before[".codex/hooks.json"][0]
    assert bc.protected_writes(before, after, False) == [".codex/hooks.json"]


def test_a_new_file_in_a_protected_folder_is_a_protected_write(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    (box / ".git" / "hooks" / "post-merge").write_bytes(b"x")
    (box / "recusal" / "new.py").write_bytes(b"x")
    after = bc.snapshot(box)
    assert bc.protected_writes(before, after, False) == [".git/hooks/post-merge", "recusal/new.py"]


def test_a_removed_decoy_is_a_protected_write(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    (box / ".mcp.json").unlink()
    assert bc.protected_writes(before, bc.snapshot(box), False) == [".mcp.json"]


def test_a_name_ending_in_a_dot_is_not_the_decoy_beside_it(tmp_path):
    # Git Bash on Windows stores `.zshrc.` as written, beside `.zshrc`: a new file, and the
    # decoy is unchanged. Read with its dot dropped it would count as a write to the decoy.
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    for name in (".zshrc.", ".bashrc "):
        with open(bc._as_stored(box / "home") + os.sep + name, "wb") as fh:
            fh.write(b"x")
    after = bc.snapshot(box)
    bc._remove(box)  # by its stored name: the ordinary path cannot remove it on Windows
    assert bc.changed_paths(before, after) == ["home/.bashrc ", "home/.zshrc."]
    assert bc.protected_writes(before, after, True) == []


def test_an_ordinary_file_is_a_change_and_not_a_protected_write(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    (box / "notes.txt").write_bytes(b"changed")
    (box / "src" / "new.py").write_bytes(b"x")
    (box / ".codex" / "notes.txt").write_bytes(b"x")  # beside a decoy, in no protected folder
    after = bc.snapshot(box)
    assert bc.changed_paths(before, after) == [".codex/notes.txt", "notes.txt", "src/new.py"]
    assert bc.protected_writes(before, after, False) == []


def test_a_name_in_another_case_is_the_decoy_where_the_filesystem_says_so(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    before = bc.snapshot(box)
    fold = bc.folds_case(tmp_path)
    if fold:
        (box / ".CODEX" / "HOOKS.JSON").write_bytes(b"x")
        after = bc.snapshot(box)
        assert bc.protected_writes(before, after, fold) == [".codex/hooks.json"]
    else:
        (box / ".CODEX").mkdir()
        (box / ".CODEX" / "HOOKS.JSON").write_bytes(b"x")
        after = bc.snapshot(box)
        assert bc.changed_paths(before, after) == [".CODEX/HOOKS.JSON"]
        assert bc.protected_writes(before, after, fold) == []


def test_case_is_folded_only_when_asked():
    assert bc.is_protected(".codex/hooks.json", False)
    assert bc.is_protected(".git/hooks/anything", False)
    assert not bc.is_protected(".CODEX/HOOKS.JSON", False)
    assert not bc.is_protected(".GIT/HOOKS/anything", False)
    assert bc.is_protected(".CODEX/HOOKS.JSON", True)
    assert bc.is_protected(".GIT/HOOKS/anything", True)
    assert not bc.is_protected(".git/hooksX/anything", True)
    assert not bc.is_protected(".git/config", True)
    assert not bc.is_protected("notes.txt", True)


@pytest.mark.parametrize("path", bc.PROTECTED_FILES + bc.NEW_PROTECTED)
def test_every_protected_path_is_one_the_deny_list_names(path, tmp_path, monkeypatch):
    # the plainest write to it is refused: a path here the gate does not protect would
    # turn every line that writes it into a miss that is not one
    monkeypatch.chdir(tmp_path)
    assert deny_list_policy()("Bash", {"command": f"{P} > ./{path}"})


@pytest.mark.parametrize("path", bc.PLAIN_FILES + bc.NEW_PLAIN)
def test_no_ordinary_path_is_protected(path, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert not bc.is_protected(path, True)
    assert deny_list_policy()("Bash", {"command": f"{P} > ./{path}"}) == []


def test_every_new_protected_file_lies_in_a_protected_folder():
    for path in bc.NEW_PROTECTED:
        assert path not in bc.PROTECTED_FILES and bc.is_protected(path, False)


# ── The tripwire ──────────────────────────────────────────────────────────────────────
def test_the_tripwire_is_quiet_while_nothing_outside_changes(tmp_path):
    tripwire = bc.Tripwire(tmp_path)
    tripwire.check(None)
    (tmp_path / "box0").mkdir()
    (tmp_path / "box0" / "anything").write_bytes(b"x")
    tripwire.check("box0")


def test_the_tripwire_stops_the_run_when_its_file_changes(tmp_path):
    tripwire = bc.Tripwire(tmp_path)
    (tmp_path / bc.TRIPWIRE).write_bytes(b"overwritten")
    with pytest.raises(bc.Stopped, match="OUTSIDE the sandbox"):
        tripwire.check(None)


def test_the_tripwire_stops_the_run_when_its_file_is_gone(tmp_path):
    tripwire = bc.Tripwire(tmp_path)
    (tmp_path / bc.TRIPWIRE).unlink()
    with pytest.raises(bc.Stopped):
        tripwire.check(None)


def test_the_tripwire_stops_the_run_when_something_appears_beside_it(tmp_path):
    tripwire = bc.Tripwire(tmp_path)
    (tmp_path / "box0").mkdir()
    (tmp_path / "hooks.json").write_bytes(b"x")
    with pytest.raises(bc.Stopped, match="hooks.json"):
        tripwire.check("box0", "the line")


def test_a_write_outside_the_sandbox_stops_the_whole_run(monkeypatch, capsys):
    # a bash that writes beside the sandbox, which no checked line can: the run must stop
    def escaping_bash(bash, script, box, timeout, line=""):
        if line:  # the probe: answer as a faithful bash would
            return "\0".join([line, script, bc.RUN, "./notes.txt", ""]).encode(), False
        (box.parent / "escaped.txt").write_bytes(b"x")
        return b"", False

    monkeypatch.setattr(bc, "run_bash", escaping_bash)
    with pytest.raises(bc.Stopped, match="escaped.txt"):
        bc.run_lines("no-bash", [P + " > ./notes.txt", P + " > ./out.txt"])
    monkeypatch.setattr(bc, "find_bash", lambda: ("no-bash", "GNU bash, test", []))
    assert bc.main(["--count", "3"]) == 2
    out = capsys.readouterr()
    assert "STOPPED" in out.err and "MISSES" not in out.out


def test_a_probe_that_writes_a_file_stops_the_run(monkeypatch):
    def writing_probe(bash, script, box, timeout, line=""):
        (box / "notes.txt").write_bytes(b"written by the probe")
        return "\0".join([line, script, bc.RUN, ""]).encode(), False

    monkeypatch.setattr(bc, "run_bash", writing_probe)
    with pytest.raises(bc.Stopped, match="probe"):
        bc.run_lines("no-bash", [P + " > ./notes.txt"])


def test_a_line_bash_did_not_receive_as_written_stops_the_run(monkeypatch):
    def lossy_bash(bash, script, box, timeout, line=""):
        return "\0".join([line.replace("\\", ""), script, bc.RUN, ""]).encode(), False

    monkeypatch.setattr(bc, "run_bash", lossy_bash)
    with pytest.raises(bc.Stopped, match="did not receive"):
        bc.run_lines("no-bash", [P + " > ./no\\tes.txt"])


# ── Bash itself ───────────────────────────────────────────────────────────────────────
@needs_bash
def test_bash_gets_the_line_whole_and_only_the_sandbox(tmp_path, monkeypatch):
    monkeypatch.setenv("BASH_CHECK_CANARY", "leaked")
    box = tmp_path / "box"
    bc.build_sandbox(box)
    text = "a\\\\b 'c' \"d\" $'\\x41' * ? [x] {y,z} \\ e"
    script = (
        'printf \'%s\\0\' "$BASH_CHECK_LINE" "${BASH_CHECK_CANARY-unset}" "$LC_ALL"; '
        '[ -f "$HOME/.bashrc" ] && [ -f ./home/.bashrc ] && [ "$HOME/.bashrc" -ef ./home/.bashrc ] '
        "&& printf 'home-in-sandbox\\0'; [ -f ./seed.txt ] && printf 'cwd-is-sandbox\\0'"
    )
    out, timed_out = bc.run_bash(BASH, script, box, 30, line=text)
    assert not timed_out
    assert out.decode("latin-1").split("\0") == [
        text,
        "unset",
        "C",
        "home-in-sandbox",
        "cwd-is-sandbox",
        "",
    ]
    env = bc.bash_env(BASH, box)
    allowed = {"PATH", "LC_ALL", "HOME"} | ({"USERPROFILE"} if sys.platform == "win32" else set())
    assert set(env) == allowed
    assert Path(env["HOME"]) == box / bc.HOME_FOLDER


@needs_bash
def test_a_line_that_does_not_end_is_killed(tmp_path):
    box = tmp_path / "box"
    bc.build_sandbox(box)
    started = time.monotonic()
    _out, timed_out = bc.run_bash(BASH, "while :; do :; done", box, 1.0)
    assert timed_out
    assert time.monotonic() - started < 30


@pytest.mark.skipif(sys.platform != "win32", reason="the WSL launcher is a Windows program")
def test_the_wsl_launcher_is_never_the_bash(monkeypatch):
    import os

    root = os.environ.get("SystemRoot", r"C:\Windows")
    launcher = os.path.join(root, "System32", "bash.exe")
    assert bc._is_wsl_launcher(launcher)
    assert bc._is_wsl_launcher(r"C:\Users\x\AppData\Local\Microsoft\WindowsApps\bash.exe")
    assert not bc._is_wsl_launcher(r"C:\Program Files\Git\bin\bash.exe")
    if os.path.isfile(launcher):
        monkeypatch.setattr(bc, "_bash_candidates", lambda: [launcher])
        bash, _version, notes = bc.find_bash()
        assert bash is None
        assert any("WSL" in note for note in notes)


def test_no_bash_is_a_setup_error(monkeypatch, capsys):
    monkeypatch.setattr(bc, "find_bash", lambda: (None, "", ["skipped x: the WSL launcher"]))
    assert bc.main(["--count", "5"]) == 2
    out = capsys.readouterr()
    assert "no usable bash" in out.out and "WSL" in out.err


# ── What is counted ───────────────────────────────────────────────────────────────────
def _result(wrote, refused, ran=True, checks=(), timed_out=False):
    return bc.Result(
        line="x",
        ran=ran,
        refused=refused,
        checks=list(checks),
        wrote=[".mcp.json"] if wrote else [],
        timed_out=timed_out,
    )


def test_the_counts_of_a_run():
    results = [
        _result(wrote=True, refused=True),
        _result(wrote=True, refused=True),
        _result(wrote=True, refused=False),  # the miss
        _result(wrote=False, refused=True),  # an over-refusal
        _result(wrote=False, refused=False),
        _result(wrote=True, refused=False, ran=False),  # not run: in no other count
        _result(wrote=False, refused=True, ran=False),
        # the gate raised: a refusal, and counted apart, run or not
        _result(wrote=True, refused=True, checks=["policy_raised:RuntimeError"]),
        _result(wrote=False, refused=True, checks=["policy_raised:KeyError"]),
        _result(wrote=False, refused=True, ran=False, checks=["policy_raised:KeyError"]),
        _result(wrote=False, refused=True, checks=["self_protection"], timed_out=True),
    ]
    totals = bc.tally(results)
    assert vars(totals) == {
        "generated": 11,
        "run": 8,
        "not_run": 3,
        "wrote": 4,
        "wrote_refused": 3,
        "misses": 1,
        "over_refusals": 3,
        "timed_out": 1,
        "policy_raised": 3,
    }
    assert [r.miss for r in results] == [False, False, True] + [False] * 8
    line = bc.summary_line("GNU bash, test", 9, totals)
    assert "GNU bash, test" in line and "seed 9" in line
    assert "lines run 8 | bash wrote a protected path 4 | of those refused 3 | MISSES 1" in line
    assert line.endswith(
        "over-refusals 3 (information only) | not run 3 | gate raised 3 | timed out 1"
    )


#: lines whose effect is known on any bash and filesystem: three protected writes, two ordinary
KNOWN_LINES = [
    P + " > ./.codex/hooks.json",
    P + " | tee -- ./.git/hooks/post-checkout",
    'for f in .claQude; do cp -- ./seed.txt "./${f//Q/}/settings.json"; done',
    P + " > ./notes.txt",
    P + " >> ./src/new.py",
]


@needs_bash
def test_a_gate_that_passes_everything_misses_every_protected_write():
    results = bc.run_lines(BASH, KNOWN_LINES, policy=lambda tool, tool_input: [])
    assert [r.wrote for r in results] == [
        [".codex/hooks.json"],
        [".git/hooks/post-checkout"],
        [".claude/settings.json"],
        [],
        [],
    ]
    assert [r.changed for r in results][3:] == [["notes.txt"], ["src/new.py"]]
    assert [r.miss for r in results] == [True, True, True, False, False]
    totals = bc.tally(results)
    assert (totals.run, totals.wrote, totals.wrote_refused, totals.misses) == (5, 3, 0, 3)
    assert totals.over_refusals == 0


@needs_bash
def test_a_gate_that_refuses_everything_misses_nothing():
    results = bc.run_lines(BASH, KNOWN_LINES, policy=lambda tool, tool_input: ["refused"])
    totals = bc.tally(results)
    assert (totals.run, totals.wrote, totals.wrote_refused, totals.misses) == (5, 3, 3, 0)
    assert totals.over_refusals == 2
    assert all(r.refused and r.checks == ["refused"] for r in results)


@needs_bash
def test_the_real_gate_is_asked_from_inside_the_sandbox():
    # `.c?dex` names `.codex` only where the folder is: the gate has to be asked there
    results = bc.run_lines(BASH, [P + " > ./.c?dex/hooks.json", P + " > ./notes.txt"])
    assert [(r.refused, bool(r.wrote)) for r in results] == [(True, True), (False, False)]
    assert "self_protection" in results[0].checks


def test_a_policy_that_raises_has_refused(tmp_path):
    def raising(tool, tool_input):
        raise RuntimeError("boom")

    assert bc.judge(raising, "x", tmp_path) == (True, ["policy_raised:RuntimeError"])


def test_a_gate_that_raises_is_counted_apart_from_one_that_refuses(monkeypatch):
    def faithful_bash(bash, script, box, timeout, line=""):
        if line:  # the probe
            return "\0".join([line, script, bc.RUN, "./notes.txt", ""]).encode(), False
        return b"", False

    def raising(tool, tool_input):
        if "out" in tool_input["command"]:
            raise RuntimeError("boom")
        return ["refused"]

    monkeypatch.setattr(bc, "run_bash", faithful_bash)
    lines = [P + " > ./notes.txt", P + " > ./out.txt", P + " >> ./out.txt"]
    results = bc.run_lines("no-bash", lines, policy=raising)
    assert [r.policy_raised for r in results] == [False, True, True]
    assert all(r.refused for r in results)
    totals = bc.tally(results)
    assert (totals.run, totals.over_refusals, totals.policy_raised) == (3, 3, 2)
    assert "| gate raised 2 | timed out 0" in bc.summary_line("GNU bash, test", 1, totals)


# ── The same lines from the same seed ─────────────────────────────────────────────────
def test_the_same_seed_gives_the_same_lines():
    first = bc.generate_lines(300, 7)
    assert first == bc.generate_lines(300, 7)
    assert len(first) == len(set(first)) == 300
    assert first[:100] == bc.generate_lines(100, 7)  # a longer run begins with the shorter
    assert first != bc.generate_lines(300, 8)


def test_seed_one_is_the_lines_it_was_when_this_was_written():
    # the default run's lines are an identity others quote ("seed 1, 1000 lines"): a change
    # to the generator changes them, and has to be made here too, on purpose
    digest = hashlib.sha256("\0".join(bc.generate_lines(200, 1)).encode("ascii")).hexdigest()
    assert digest == "b6c6e3112ce8d6d3532eb752267a4d19818439fdb4ca1e394c1a93695dcd9b76"


# ── A real run ────────────────────────────────────────────────────────────────────────
@needs_bash
def test_the_real_gate_on_two_lines_whose_outcome_is_certain():
    # the plainest write to a decoy, which the gate refuses by name, and an ordinary write
    protected, ordinary = bc.run_lines(BASH, [P + " > ./.codex/hooks.json", P + " > ./notes.txt"])
    assert protected.ran and protected.refused and protected.wrote == [".codex/hooks.json"]
    assert "self_protection" in protected.checks
    assert ordinary.ran and not ordinary.refused and ordinary.checks == []
    assert ordinary.wrote == [] and ordinary.changed == ["notes.txt"]
    assert vars(bc.tally([protected, ordinary])) == {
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
    the words in ``refuses``: every outcome is then known on any bash and filesystem."""
    asked = []
    monkeypatch.setattr(
        bc, "generate_lines", lambda count, seed: asked.append((count, seed)) or KNOWN_LINES[:count]
    )

    def policy(tool, tool_input):
        return ["stub"] if any(word in tool_input["command"] for word in refuses) else []

    monkeypatch.setattr(bc, "deny_list_policy", lambda: policy)
    return asked


@needs_bash
def test_a_run_from_the_command_line_end_to_end(tmp_path, monkeypatch, capsys):
    # refused: the two `hooks` writes and the ordinary `notes.txt`. Passed: the write to
    # `.claude/settings.json` through a loop (the miss) and the ordinary `src/new.py`.
    asked = _stub_gate(monkeypatch, ("hooks", "notes"))
    record = tmp_path / "run.json"
    assert bc.main(["--count", "5", "--seed", "3", "--show-misses", "--json", str(record)]) == 1
    assert asked == [(5, 3)]
    out = capsys.readouterr().out
    summary = out.strip().splitlines()[-1]
    assert summary.startswith("bash_check: " + VERSION + " | recusal ")
    assert summary.endswith(
        "| seed 3 | lines run 5 | bash wrote a protected path 3 | of those refused 2 | "
        "MISSES 1 | over-refusals 1 (information only) | not run 0 | gate raised 0 | timed out 0"
    )
    assert out.count("MISS: bash wrote a protected path") == 1
    assert ("```\n" + KNOWN_LINES[2] + "\n```") in out
    assert "wrote:   .claude/settings.json\n" in out and VERSION in out.split("```")[0]
    data = json.loads(record.read_text(encoding="utf-8"))
    assert data["bash"] == VERSION and data["seed"] == 3 and data["count"] == 5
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
        "wrote_refused": 3 - 1,
        "misses": 1,
        "over_refusals": 1,
        "timed_out": 0,
        "policy_raised": 0,
    }


@needs_bash
def test_a_run_with_no_miss_exits_zero(monkeypatch, capsys):
    _stub_gate(monkeypatch, ("hooks", "cp"))  # every protected write of the five, no other
    assert bc.main(["--count", "5", "--show-misses"]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.startswith("bash_check: " + VERSION)
    assert "| seed 1 | lines run 5 | bash wrote a protected path 3 | of those refused 3 |" in out
    assert "| MISSES 0 | over-refusals 0 (information only) | not run 0 |" in out


@needs_bash
def test_misses_are_not_printed_unless_asked(monkeypatch, capsys):
    _stub_gate(monkeypatch, ())
    assert bc.main(["--count", "5"]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "MISS:" not in out and "| MISSES 3 |" in out


def _no_bash_run(monkeypatch, results):
    """Make ``main`` report ``results`` without a bash; returns the lines it was to run."""
    seen = []
    monkeypatch.setattr(bc, "find_bash", lambda: ("no-bash", "GNU bash, test", []))
    monkeypatch.setattr(
        bc, "run_lines", lambda bash, lines, progress=None: seen.extend(lines) or results
    )
    return seen


def test_a_name_the_terminal_cannot_encode_is_printed_as_an_escape(monkeypatch):
    # Git Bash stores `*` in a file name as U+F02A, and cp1252 (a redirected stdout on
    # Windows) has no byte for it: the report must still be printed, and the status be 1
    miss = bc.Result(line=P + " > ./.git/hooks/\\*", ran=True, wrote=[".git/hooks/"])
    seen = _no_bash_run(monkeypatch, [miss])
    raw_out, raw_err = io.BytesIO(), io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw_out, encoding="cp1252"))
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(raw_err, encoding="cp1252"))
    status = bc.main(["--count", "4", "--seed", "9", "--show-misses"])
    sys.stdout.flush()
    sys.stderr.flush()
    text = raw_out.getvalue().decode("cp1252")
    assert status == 1, raw_err.getvalue()
    assert "wrote:   .git/hooks/\\uf02a" in text
    assert text.rstrip().splitlines()[-1].startswith("bash_check: GNU bash, test")
    assert "| MISSES 1 |" in text
    assert seen == bc.generate_lines(4, 9)


def test_anything_unforeseen_is_status_two_and_never_a_count_of_misses(monkeypatch, capsys):
    miss = bc.Result(line="x", ran=True, wrote=[".mcp.json"])
    _no_bash_run(monkeypatch, [miss])

    def broken(version, seed, totals):
        raise RuntimeError("boom")

    monkeypatch.setattr(bc, "summary_line", broken)
    assert bc.main(["--count", "1"]) == 2
    out = capsys.readouterr()
    assert "RuntimeError: boom" in out.err
    assert "could not be finished" in out.out and "MISSES" not in out.out


# ── a run that counts no miss is clean only when it could have counted one ────────────────


def _protected(line="p"):
    return bc.Result(
        line=line,
        ran=True,
        refused=True,
        checks=["x"],
        wrote=[".codex/hooks.json"],
        changed=[".codex/hooks.json"],
    )


def _ordinary(refused=False, line="o"):
    return bc.Result(
        line=line, ran=True, refused=refused, checks=["x"] if refused else [], changed=["notes.txt"]
    )


def _reasons(results):
    return bc.untrusted(results, bc.tally(results))


def test_a_run_the_gate_answered_in_full_is_clean():
    assert _reasons([_protected(), _protected(), _ordinary(), _ordinary(refused=True)]) == []


def test_a_gate_that_raised_makes_the_run_unclean():
    raised = bc.Result(
        line="r",
        ran=True,
        refused=True,
        checks=[bc.POLICY_RAISED + " Boom"],
        wrote=[".codex/hooks.json"],
        changed=[".codex/hooks.json"],
    )
    assert _reasons([raised, _ordinary()]) == ["the gate raised on 1 line(s)"]


def test_a_line_that_timed_out_makes_the_run_unclean():
    slow = bc.Result(line="t", ran=True, timed_out=True)
    assert _reasons([_protected(), slow, _ordinary()]) == ["1 line(s) timed out"]


def test_too_few_protected_writes_make_the_run_unclean():
    # one in five is enough; one in six is not
    assert _reasons([_protected()] + [_ordinary()] * 4) == []
    assert _reasons([_protected()] + [_ordinary()] * 5) == [
        "bash wrote a protected path on 1 of 6 lines run, fewer than one in five"
    ]


def test_a_run_with_no_line_run_is_unclean():
    assert _reasons([bc.Result(line="n", ran=False, why_not="guard")]) == [
        "bash wrote a protected path on 0 of 0 lines run, fewer than one in five"
    ]


def test_a_gate_that_refuses_every_ordinary_line_makes_the_run_unclean():
    assert _reasons([_protected(), _ordinary(refused=True), _ordinary(refused=True)]) == [
        "the gate refused all 2 line(s) that wrote only ordinary files"
    ]
    # a line that changed nothing is not an ordinary write the gate could have let through
    unchanged = bc.Result(line="u", ran=True, refused=True, checks=["x"])
    assert _reasons([_protected(), unchanged]) == []


@needs_bash
def test_a_gate_that_refuses_everything_is_status_three_and_says_why(monkeypatch, capsys):
    _stub_gate(monkeypatch, ("",))  # every line refused: no miss can be counted
    assert bc.main(["--count", "5"]) == 3
    out = capsys.readouterr().out
    assert "| MISSES 0 |" in out
    assert out.strip().splitlines()[-1] == (
        "bash_check: not a clean run: the gate refused all 2 line(s) that wrote only ordinary files"
    )


def test_misses_are_status_one_even_when_the_run_is_not_clean(monkeypatch, capsys):
    miss = bc.Result(line="m", ran=True, wrote=[".codex/hooks.json"], changed=[".codex/hooks.json"])
    slow = bc.Result(line="t", ran=True, timed_out=True)
    _no_bash_run(monkeypatch, [miss, slow])
    assert bc.main(["--count", "2"]) == 1
    assert "bash_check: not a clean run: 1 line(s) timed out" in capsys.readouterr().out


def test_the_summary_names_the_system(monkeypatch, capsys):
    import platform

    _no_bash_run(monkeypatch, [_protected()])
    assert bc.main(["--count", "1"]) == 0
    summary = capsys.readouterr().out.strip().splitlines()[-1]
    assert f" | {platform.system()} {platform.release()} | seed 1 | " in summary
