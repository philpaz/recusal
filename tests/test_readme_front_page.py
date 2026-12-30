"""What the README says at the top about what is new, held to the repository.

A "what's new" note is the part of a home page most likely to be wrong a month later. This
one names a version, and these tests fail when that version stops being the released one,
when the count of adapters changes, when it claims the kernel package is unchanged and the
packaged version says otherwise, or when a page stops saying the adapters are on
PyPI. The links in it are followed by ``tests/test_markdown_links.py``.
"""

import hashlib
import io
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
WORDS = ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"]


def _version() -> str:
    init = (ROOT / "recusal" / "__init__.py").read_text(encoding="utf-8")
    return re.search(r'^__version__ = "([^"]+)"$', init, re.M).group(1)


def _callout() -> str:
    start = README.index("> **New with ")
    block = README[start:].split("\n\n", 1)[0]
    assert all(line.startswith(">") for line in block.splitlines()), "the note is one quote block"
    return block


def test_the_note_sits_above_the_first_section_and_below_the_badges():
    opening = README.split("\n## ", 1)[0]
    assert "> **New with " in opening
    assert opening.index("runtime%20deps") < opening.index("**Contents:**")
    assert opening.index("**Contents:**") < opening.index("> **New with ")


def test_the_note_names_the_released_version_of_the_kernel():
    """The note names one release and links that release's changelog section. At the
    next release it names a version that is no longer the packaged one, and this fails
    until the note is rewritten or removed."""
    version = _version()
    note = _callout()
    assert f"> **New with {version}**" in note
    assert f"Under `recusal/`, {version}\n> differs from " in note
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.search(r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$", changelog, re.M)
    assert heading.group(1) == version, "the newest released section is the packaged version"
    anchor = f"CHANGELOG.md#{version.replace('.', '')}---{heading.group(2)})"
    assert anchor in note, "the note links the section of the release it names"
    section = changelog.split(heading.group(0), 1)[1].split("\n## [", 1)[0]
    assert re.search(r"^### (Added|Changed|Fixed|Security)$", section, re.M), (
        "the section the note links has entries"
    )


def test_the_opening_counts_the_adapters_that_exist():
    adapters = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    opening = README.split("\n## ", 1)[0]
    assert f"[{WORDS[len(adapters)].lower()} adapter packages]" in opening


#: the sha256 of each file under ``recusal/`` that the note names as changed since 0.23.2,
#: as ``git show v0.23.2:recusal/<name>`` gives it
_NAMED_AS_IN_0_23_2 = {
    "__main__.py": "699eb0c46d09a315e46c3acefadcfb27f014dfb634edc91ecbfae6537ec2800b",
    "_control_cwd.py": "332675a532fafee239fae30962c958a57699f208028acef98a54c425a902d945",
    "_credentials.py": "efd25953b40686e81e32f6eeabe898afc14225d9cfb5fcd665b424d29e2900c6",
    "_powershell.py": "787e33afa9cead4abbd37cd827e7b83b17e92e264bd5b6ea9dd49bb9bc58d96d",
    "claude_code.py": "86173052e7e88ffe522f1f26adbb49af8d8d910b4485fc89812eaca42eedbffe",
    "codex.py": "7655a11a27a6dab4c37ea6d8b724e8f669aa3499fff582c3620cd3e0785c2607",
    "deny_list.py": "ed57be9ff060772b51c34ee2abef2e56b50fc2696cc6c7c9d209e47d470c8333",
    "settings.py": "dc6c5ffb8fd919b9e5c20775a9cc172274e7b388050d1ee56d1c9b338103789f",
}
#: the files under ``recusal/`` that the note names as new: 0.23.2 has none of them
_NEW_IN_0_23_3 = {"_environment.py", "_gate_recusal.py", "_gate_start.py"}
#: the sha256 of every other file under ``recusal/`` in v0.23.2, one line each of its name
#: and its sha256 in name order (:func:`_the_rest`)
_THE_REST_AS_IN_0_23_2 = "e690ccb967f99b2a9ffb253e369258148874b0a2216d85f70b97cbfaa620b7f9"


def _the_rest(package, named):
    """One sha256 over the files of ``package`` not in ``named``, ``__init__.py`` with its
    version left out: the version is the one line a release changes there."""
    lines = []
    for name in sorted(set(package) - set(named)):
        data = package[name]
        if name == "__init__.py":
            data = re.sub(rb'^__version__ = "[^"]+"$', b'__version__ = ""', data, flags=re.M)
        lines.append(f"{name} {hashlib.sha256(data).hexdigest()}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def test_each_thing_the_note_calls_new_is_in_the_repository(tmp_path, monkeypatch):
    flat = " ".join(line.lstrip("> ") for line in _callout().splitlines())
    for claim in (
        # what 0.23.3 refuses that 0.23.2 let through, and what the changelog and
        # SECURITY.md say of it
        "ones that remove its files or write over them (`trash .claude`, or an archive unpacked "
        "into `.claude/hooks`), and ones that move or clear the Python environment it runs from "
        "(`mv .venv old`)",
        "is refused with or without `-f`; `git clean -n`, which lists them, passes",
        "is read further than before, or refused as not read whole",
        "a new gate starts in a way that lets no start-up file of your project run before it",
        "says what this costs in ordinary commands newly refused",
        "what a command can still hide",
        "**Existing projects:** your gate keeps working. `recusal init --repair-launcher` gives "
        "it the new start and keeps your policy, and `recusal doctor` says whether it has it",
        # the packages
        "Each adapter is on PyPI under its own name and version",
        "Under `recusal/`, 0.23.3 differs from 0.23.2 in `deny_list`, `_credentials`, "
        "`_powershell`, `_control_cwd`, `claude_code`, `codex`, `settings` and `__main__`, in "
        "the new `_environment`, `_gate_start` and `_gate_recusal`, and in `__init__` for the "
        "version",
    ):
        assert claim in flat, claim

    import io
    import json
    import os

    from recusal.claude_code import run_pretooluse_hook
    from recusal.deny_list import deny_list_policy
    from recusal.settings import SETTINGS_NAME, settings_policy

    # 0.22.2's changelog section says what is not read and the guard's limits; 0.22.1's
    # says what is not read, and the consent's limit
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("\n## [0.22.2] - ", 1)[1].split("\n## [", 1)[0]
    assert "**Not read:**" in section and "**Limits:**" in section
    assert "lets through a read or a move alone inside a control folder" in section
    section = changelog.split("\n## [0.22.1] - ", 1)[1].split("\n## [", 1)[0]
    flat_section = " ".join(section.split())
    assert section.count("**Not read") >= 2 and "**Limit:**" in section
    assert "only on a `y` or `yes` typed at an interactive terminal" in flat_section
    assert "Ordinary lines now refused" not in section and "`$X init`" not in section

    # what the notes of 0.22.0 to 0.22.2 said, which their sections still say, through the
    # real policies, in a temporary home folder and project
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    (project / "build").mkdir(parents=True)
    (project / "src" / "build").mkdir(parents=True)
    (project / "infra").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(project)
    cleanup = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}
    rm = ("Bash", {"command": "rm -rf build"})

    def checks(*call):
        return [f.check for f in settings_policy(str(project), home=str(home))(*call)]

    assert checks(*rm) == ["destructive_command"]
    # the home file's allow lets the cleanup through, directly under the project root only,
    # and not where the gate has no project root (the plugin, a Codex user gate)
    (home / SETTINGS_NAME).write_text(json.dumps(cleanup), encoding="utf-8")
    assert checks(*rm) == []
    assert checks("Bash", {"command": "rm -rf src/build"}) == ["destructive_command"]
    no_root = settings_policy(None, home=str(home))(*rm)
    assert [f.check for f in no_root] == ["destructive_command"]
    # past the destructive_command check only: a project refuse entry still refuses it, and
    # the refusal the grant would have waived stays beside it
    rm_refused = {"version": 1, "refuse": [{"program": "rm", "words": ["build"]}]}
    (project / SETTINGS_NAME).write_text(json.dumps(rm_refused), encoding="utf-8")
    assert sorted(checks(*rm)) == ["destructive_command", "settings_refuse"]
    (project / SETTINGS_NAME).unlink()
    (home / SETTINGS_NAME).unlink()
    # the same allow in a project's file loosens nothing: the file is refused, every call
    (project / SETTINGS_NAME).write_text(json.dumps(cleanup), encoding="utf-8")
    assert checks(*rm) == ["settings_error"] and checks("Bash", {"command": "ls"})
    # a project's refuse entry is named, with its file, in the refusal
    refuse = {"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}
    (project / SETTINGS_NAME).write_text(json.dumps(refuse), encoding="utf-8")
    found = settings_policy(str(project), home=str(home))("Bash", {"command": "npm publish"})
    assert [f.check for f in found] == ["settings_refuse"]
    assert str(project / SETTINGS_NAME) in found[0].message
    # a file that cannot be read refuses every call and names the file
    (project / SETTINGS_NAME).write_text("{not json", encoding="utf-8")
    found = settings_policy(str(project), home=str(home))("Bash", {"command": "ls"})
    assert [f.check for f in found] == ["settings_error"]
    assert str(project / SETTINGS_NAME) in found[0].message
    # init writes the grant only after a yes typed at a terminal: here there is none
    from recusal import __main__ as cli

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
    assert cli.main(["init", "--dir", str(elsewhere), "--allow-cleanup", "yes"]) == 1
    assert not (home / SETTINGS_NAME).exists()
    # the agent cannot grant the cleanup through init; the operator's "no" sets up a gate
    policy = deny_list_policy()
    assert [f.check for f in policy("Bash", {"command": "recusal init"})] == ["consent_self_grant"]
    assert policy("Bash", {"command": "recusal init --allow-cleanup no"}) == []
    # a gate written before 0.22 builds the installed deny-list, which with no settings file
    # refuses the three things the note names
    old_gate = (ROOT / "tests" / "fixtures" / "gate_0_21_0_claude_deny_list.py.txt").read_text(
        encoding="utf-8"
    )
    assert "from recusal.deny_list import deny_list_policy" in old_gate
    assert "deny_list_policy()" in old_gate and "settings" not in old_gate
    for tool, args in (
        ("Bash", {"command": "touch .claude/settings.json"}),
        ("Bash", {"command": "echo x > .recusal.json"}),
        ("Write", {"file_path": SETTINGS_NAME, "content": "{}"}),
    ):
        assert "self_protection" in [f.check for f in policy(tool, args)], args
    # 0.22.1: the forms the note names are refused, by the check each names
    command = "recusal init --allow-cleanup yes # --allow-cleanup no"
    assert "consent_self_grant" in [f.check for f in policy("Bash", {"command": command})]
    # round two (2026-12-13): the grant is guarded where init writes it, and the check reads
    # plain forms only; `$X init`, refused by the first round, passes again
    assert policy("Bash", {"command": "$X init"}) == []
    protect = {"version": 1, "protect": ["infra/"]}
    (project / SETTINGS_NAME).write_text(json.dumps(protect), encoding="utf-8")
    assert checks("Bash", {"command": "echo x > $PWD/infra/a.tf"}) == ["settings_protect"]
    assert checks("Bash", {"command": "echo x > $PWD/src/a.tf"}) == []
    # the Claude Code gate reads a call's paths for the settings in the event's folder,
    # not the one it started in, and never moves there
    event = {"tool_name": "Bash", "tool_input": {"command": "echo x > a.tf"}}
    for cwd, decision in ((project / "infra", "deny"), (project, None)):
        out = run_pretooluse_hook(
            settings_policy(str(project), home=str(home)),
            stdin=io.StringIO(json.dumps(dict(event, cwd=str(cwd)))),
            stdout=io.StringIO(),
        )
        said = out and out["hookSpecificOutput"]["permissionDecision"]
        assert said == decision, (cwd, out)
        assert os.getcwd() == str(project)
    # 0.22.2: from inside `.claude` the bare write is refused by both hooks, a read alone
    # passes, and from the project root the guard refuses nothing
    from recusal import codex

    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    (project / ".claude").mkdir()
    write = {"command": "echo x > settings.json"}

    def claude(cwd, tool_input):
        event = {"tool_name": "Bash", "tool_input": tool_input, "cwd": str(cwd)}
        out = run_pretooluse_hook(
            policy, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO()
        )
        return out and out["hookSpecificOutput"]["permissionDecision"]

    def codex_code(cwd, tool_input):
        event = dict(hook_event_name="PreToolUse", tool_name="Bash", tool_input=tool_input)
        return codex.run_codex_hook(
            policy,
            stdin=io.StringIO(json.dumps(dict(event, cwd=str(cwd)))),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )

    for cwd, refused in ((project / ".claude", True), (project, False)):
        assert claude(cwd, write) == ("deny" if refused else None), cwd
        assert codex_code(cwd, write) == (2 if refused else 0), cwd
    for line in ("cd ..", "ls", "cat x"):
        assert claude(project / ".claude", {"command": line}) is None, line
        assert codex_code(project / ".claude", {"command": line}) == 0, line

    # 0.23.1's section says what it costs and what a line can still hide, and that there is
    # nothing to repair
    section = changelog.split("\n## [0.23.1] - ", 1)[1].split("\n## [", 1)[0]
    flat_section = " ".join(section.split())
    assert "**Cost: what is refused now that 0.23.0 let through**" in section
    assert "**Three ways a line can still hide a store, as it could in 0.23.0.**" in flat_section
    assert "**Existing projects:** nothing to repair." in flat_section

    # each adapter is its own package, with its own name and the version its own file gives
    for pyproject in sorted((ROOT / "adapters").glob("*/pyproject.toml")):
        text = pyproject.read_text(encoding="utf-8")
        name = re.search(r'^name = "([^"]+)"$', text, re.M).group(1)
        assert name.startswith("recusal-"), pyproject
        own = re.search(r'\[tool\.hatch\.version\]\npath = "([^"]+)"', text).group(1)
        assert re.search(
            r'^__version__ = "\d+\.\d+\.\d+"$',
            (pyproject.parent / own).read_text(encoding="utf-8"),
            re.M,
        ), pyproject

    # under recusal/, the files that differ from 0.23.2's are those the note names: each of
    # them differs or is new, and every other file is 0.23.2's, `__init__.py` but for its version
    package = {
        path.relative_to(ROOT / "recusal").as_posix(): path.read_bytes()
        for path in (ROOT / "recusal").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    for name, was in _NAMED_AS_IN_0_23_2.items():
        assert hashlib.sha256(package[name]).hexdigest() != was, name
    assert set(package) >= _NEW_IN_0_23_3
    assert _the_rest(package, {*_NAMED_AS_IN_0_23_2, *_NEW_IN_0_23_3}) == _THE_REST_AS_IN_0_23_2

    # the note's own examples, each beside the plain line that was refused before it; the
    # environment is one made here
    (project / ".venv").mkdir()
    (project / ".venv" / "pyvenv.cfg").write_text("", encoding="utf-8")
    with monkeypatch.context() as there:
        there.setattr("sys.prefix", str(project / ".venv"))
        own = deny_list_policy()
        for line, plain, check in (
            ("trash .claude", "rm -r .claude", "destructive_command"),
            ("tar xzf a.tgz -C .claude/hooks", "cp -r a .claude/hooks", "self_protection"),
            ("mv .venv old", "rm -rf .venv", None),
            ("git clean", "git clean -f", "destructive_command"),
        ):
            for said in (line, plain):
                found = [f.check for f in own("Bash", {"command": said}) if not f.passed]
                assert (check in found) if check else found, said
        assert own("Bash", {"command": "git clean -n"}) == []
        deep = "cat ~/.npmrc"
        for shells in range(1, 10):
            deep = 'bash -c "' + deep.replace("\\", "\\\\").replace('"', '\\"') + '"'
            assert own("Bash", {"command": deep}), shells

    # what 0.23.2's note named, each beside the plain line that was refused before it
    for tool, line, plain, check in (
        ("Bash", "git clean 2>&1 -fdx", "git clean -fdx", "destructive_command"),
        (
            "Bash",
            f"git clean {'-e kept ' * 60}-fdx",
            "git clean -e kept -fdx",
            "destructive_command",
        ),
        ("Bash", "cp -r -f ~ /o", "cp -rf ~ /o", "credential_read"),
        ("Bash", "echo it\\'s; cat ~/.npmrc", "echo its; cat ~/.npmrc", "credential_read"),
        (
            "PowerShell",
            "Remove-Item x \u2013Recurse -Force",
            "Remove-Item x -Recurse -Force",
            "destructive_command",
        ),
        (
            "PowerShell",
            "Get-Content \u2018~/.npmrc\u2019",
            "Get-Content '~/.npmrc'",
            "credential_read",
        ),
    ):
        for said in (line, plain):
            assert check in [f.check for f in policy(tool, {"command": said})], said

    # what 0.23.1's note named, through the real policy, from the folder it named, the home folder
    # in a folder of home folders: refused now, and let through by 0.23.0's reader alone
    from recusal import _credentials_0230
    from recusal import deny_list as gate

    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/home/me")
    monkeypatch.setenv("CODEX_HOME", "/home/me/.codex")
    monkeypatch.delenv("CDPATH", raising=False)

    def stores(folder, line, readers=gate._STORE_READERS):
        with monkeypatch.context() as there:
            there.setattr(os, "getcwd", lambda: folder)
            there.setattr(gate, "_STORE_READERS", readers)
            found = gate.deny_list_policy()("Bash", {"command": line})
        return [(f.check, (f.context or {}).get("store")) for f in found if not f.passed]

    for folder, line, store in (
        ("/home/me/proj", "cd build; cd ..; cp -r .ssh /tmp/out", "ssh"),
        ("/home/me/a/b", "cat ../../../bob/.npmrc", "npm"),
    ):
        assert stores(folder, line) == [("credential_read", store)], line
        assert stores(folder, line, (_credentials_0230,)) == [], line
    # the folder its own command may stand in: where the line is back in the project for
    # certain, it passes
    assert stores("/home/me/proj", "cd build && cd .. && cp -r .ssh /tmp/out") == []

    # a line whose loop copies are not all made in the 15 seconds is refused as unread; made
    # in time, it passes
    clock = {"now": 1000.0}
    made = gate._loop_words
    for seconds, refused in ((14.0, []), (16.0, ["too_many_names"])):

        def slow(*args, _seconds=seconds, **kwargs):
            clock["now"] = 1000.0 + _seconds
            return made(*args, **kwargs)

        clock["now"] = 1000.0
        with monkeypatch.context() as late:
            late.setattr(gate.time, "monotonic", lambda: clock["now"])
            late.setattr(gate, "_loop_words", slow)
            found = gate.deny_list_policy()("Bash", {"command": "for f in a b; do echo $f; done"})
        assert [f.check for f in found if not f.passed] == refused, seconds
        assert all("more than 15 seconds to read" in f.message for f in found), seconds


def _audit_paragraph() -> str:
    """The paragraph of "Tamper-evident audit" that says what 0.23.0 added, on one line."""
    section = README.split("\n## Tamper-evident audit\n", 1)[1].split("\n## ", 1)[0]
    start = section.index("Someone other than the operator can check a log:")
    return " ".join(section[start:].split("\n\n", 1)[0].split())


def test_what_the_readme_says_0_23_0_adds_is_what_the_command_does(tmp_path, capsys):
    """0.23.0's paragraph in "Tamper-evident audit", each claim held to the code: two results
    from one checkpoint, exit 0 with VERIFIED beside a checkpoint with no signature and the
    words after the semicolon saying so, `witnessed` only with a witness, the lines a witness
    that did not confirm leads with, the two commands, the extra, and the kernel's
    dependencies. That it reads the log once is tests/test_check_one_read.py's. The witness
    path itself is the operator boundary's (tests/test_operator_boundary.py), run through an
    installed wheel too."""
    flat = _audit_paragraph()
    for claim in (
        "Someone other than the operator can check a log: `recusal audit check LOG` (Beta) reads "
        "it once, against a checkpoint you supply, and gives two results, never one: how far the "
        "history is verified, and, for a call (`--call HASH`), what that verified part shows",
        "The checkpoint is a `COUNT:HASH`, or a C2SP checkpoint that the log signs with ML-DSA-44 "
        "and a witness you run cosigns; `recusal key generate` makes the keys",
        "Exit 0 with `VERIFIED` does not mean a witness of yours saw the history: only "
        "`witnessed`, with `--witness` and that witness's key, says so",
        'Signing, and checking a signature, need `pip install "recusal[witness]"`; the kernel '
        "still has no dependencies",
        "What the check cannot show is in the "
        "[changelog](https://github.com/philpaz/recusal/blob/main/CHANGELOG.md#0230---2026-12-14)"
        ", and every option is in "
        "[docs/CLI.md](https://github.com/philpaz/recusal/blob/main/docs/CLI.md#audit-check)",
    ):
        assert claim in flat, claim

    from recusal.__main__ import audit_check_command, main
    from recusal.audit import AuditLog, load
    from recusal.checkpoint import _ANCHOR_WORDS, _LEADS
    from recusal.evidence import Finding, compute_verdict

    # the changelog section the paragraph links, 0.23.0's, states the limit the paragraph
    # gives and what the check cannot show; it and docs/CLI.md hold what the README no
    # longer says: the lines a witness that did not confirm leads with, where no call is
    # allowed or refused, and the words after the semicolon beside a checkpoint no witness
    # of yours cosigned
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = changelog.split("\n## [0.23.0] - ", 1)[1].split("\n## [", 1)[0]
    flat_section = " ".join(section.split())
    assert "**Limits:**" in section and "### Tested" in section
    assert "**Exit 0 with `VERIFIED` does not mean a witness of yours saw the history.**" in (
        flat_section
    )
    assert "What the check cannot show:" in flat_section
    for said in (
        "Beside an `as_given` checkpoint (a `COUNT:HASH`, or a C2SP checkpoint with no "
        "signature) or an `authenticated` one (its log's signature verifies under a key you "
        "gave, and no witness was required), the history reads `VERIFIED` and the command "
        "exits 0. Only `witnessed`, with `--witness` and that witness's key, says a witness of "
        "yours cosigned it.",
        "Where a witness you required did not confirm the checkpoint, the first line leads with "
        "`NOT WITNESSED` or `SIGNATURE FAILED`, the history says `MATCHES CHECKPOINT`, never "
        "`VERIFIED`, and no call is allowed or refused.",
    ):
        assert said in flat_section, said
    cli = " ".join((ROOT / "docs" / "CLI.md").read_text(encoding="utf-8").split())
    for said in (
        "Read the qualifier after the semicolon:",
        "either way the first line leads with it (`NOT WITNESSED` or `SIGNATURE FAILED`), and no "
        "call is allowed or refused.",
    ):
        assert said in cli, said

    # two results from a COUNT:HASH: the history, and the call; exit 0, VERIFIED, and after
    # the semicolon the words that say nothing shows who made the checkpoint
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path)
    for i in range(3):
        log.append(compute_verdict([Finding.ok("ok")]), action={"call": i})
    entries = load(path)
    out = io.StringIO()
    code = audit_check_command(
        path, checkpoint=f"2:{entries[1]['hash']}", call=entries[0]["hash"], stdout=out
    )
    lines = out.getvalue().splitlines()
    assert code == 0, lines
    assert lines[0] == (
        "VERIFIED: the first 2 of 3 entries (seq 0 to 1); 1 later entry (seq 2) unwitnessed; "
        f"checkpoint as_given ({_ANCHOR_WORDS['as_given']})"
    ), lines[0]
    assert "nothing shows who made it" in _ANCHOR_WORDS["as_given"]
    assert "nothing shows a witness of yours saw it" in _ANCHOR_WORDS["authenticated"]
    assert any(line.startswith("call ") and "allowed" in line for line in lines[1:]), lines
    # VERIFIED without `--witness` never says `witnessed` (`unwitnessed` is another word), and
    # neither do the words beside a checkpoint no witness of yours cosigned
    assert not [line for line in lines if re.search(r"\bwitnessed\b", line)], lines
    for anchor in ("as_given", "authenticated"):
        assert not re.search(r"\bwitnessed\b", _ANCHOR_WORDS[anchor]), anchor
    assert sorted(_LEADS.values()) == ["NOT WITNESSED", "SIGNATURE FAILED"]

    # the commands, the extra, and no runtime dependency
    with pytest.raises(SystemExit) as done:
        main(["key", "generate", "--help"])
    assert done.value.code == 0 and "--out" in capsys.readouterr().out
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "\ndependencies = []" in pyproject
    assert '\nwitness = ["cryptography>=48.0.0"]\n' in pyproject


def test_every_place_says_the_adapters_are_on_pypi_and_installs_them_by_name():
    """All eight adapters are on PyPI. Each place that tells a reader how to get one says
    so, each adapter's README gives its own ``pip install``, and none of them has gone
    back to an install-from-repository line or to saying the package is unpublished."""
    pages = {
        "README.md": README,
        "adapters/README.md": (ROOT / "adapters" / "README.md").read_text(encoding="utf-8"),
        "docs/ARCHITECTURE.md": (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8"),
        "docs/COOKBOOK.md": (ROOT / "docs" / "COOKBOOK.md").read_text(encoding="utf-8"),
    }
    assert "> Each adapter is on PyPI under its own name and version." in _callout()
    assert "Each is on PyPI under its own name." in README
    assert "**Each is published to PyPI**" in pages["adapters/README.md"]
    assert "Each is published to PyPI." in pages["docs/ARCHITECTURE.md"]
    directories = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(directories) == 9
    for directory in directories:
        text = (ROOT / "adapters" / directory / "README.md").read_text(encoding="utf-8")
        pages[f"adapters/{directory}/README.md"] = text
        assert f"```bash\npip install recusal-{directory}\n```" in text, directory
    for name, text in pages.items():
        flat = " ".join(text.split())
        assert "git+https://github.com/philpaz/recusal" not in text, name
        for stale in (
            "not on PyPI",
            "not yet published",
            "published to PyPI yet",
            "None has been published",
        ):
            assert stale not in flat, (name, stale)


def test_the_contents_line_links_sections_that_exist_in_this_order():
    line = README.split("**Contents:**", 1)[1].split("\n\n", 1)[0]
    anchors = re.findall(r"\]\(#([a-z0-9-]+)\)", line)
    assert len(anchors) == 12 and len(set(anchors)) == 12
    headings = re.findall(r"^## (.+)$", README, re.M)
    slugs = [
        re.sub(r"[^\w\- ]", "", re.sub(r"[`*]", "", h).lower()).replace(" ", "-") for h in headings
    ]
    positions = [slugs.index(anchor) for anchor in anchors]
    assert positions == sorted(positions), "the contents line follows the page's own order"


def test_a_readme_that_pypi_renders_has_no_relative_link_or_image():
    """PyPI shows a package's README as its project page and resolves nothing against the
    repository, so a relative path there is a dead link or a missing picture. The kernel's
    README and each adapter's are those pages: every link and image in them is absolute."""
    pages = [ROOT / "README.md", *sorted((ROOT / "adapters").glob("*/README.md"))]
    assert len(pages) == 10
    for page in pages:
        text = page.read_text(encoding="utf-8")
        targets = re.findall(r'(?:src|srcset|href)="([^"]+)"', text)
        targets += re.findall(r"\]\(([^)\s]+)", text)
        assert targets, page
        relative = [t for t in targets if not t.startswith(("https://", "#", "mailto:"))]
        assert relative == [], (page.relative_to(ROOT).as_posix(), relative)


def test_each_adapter_readme_stands_on_its_own_as_a_pypi_page():
    """A reader can land on an adapter's PyPI page without having seen the kernel's. Each
    adapter README therefore says what Recusal is and what a policy is, says the package
    ships inline types (and the package does), and closes with where to go next."""
    directories = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(directories) == 9
    for directory in directories:
        text = (ROOT / "adapters" / directory / "README.md").read_text(encoding="utf-8")
        flat = " ".join(text.split())
        assert "**New to Recusal?**" in text, directory
        assert (
            "It checks tool calls routed through the gate against your policy; if the policy "
            "refuses a call, the tool does not run." in flat
        ), directory
        assert "A policy is a plain Python function" in flat, directory
        assert "#write-the-policy-two-postures-one-principle)" in text, directory
        assert "ships inline types (`py.typed`)" in flat, directory
        module = "recusal_" + directory.replace("-", "_")
        assert (ROOT / "adapters" / directory / "src" / module / "py.typed").is_file(), directory
        more = text.split("\n## More\n", 1)
        assert len(more) == 2, directory
        for target in ("docs/FRAMEWORKS.md#", "docs/VERIFY.md#adapter-packages", "CHANGELOG.md"):
            assert target in more[1], (directory, target)
        assert more[1].rstrip().endswith("Licensed under Apache-2.0."), directory
        project = (ROOT / "adapters" / directory / "pyproject.toml").read_text(encoding="utf-8")
        assert re.search(r'^license = "Apache-2\.0"$', project, re.M), directory
    assert "## Write the policy: two postures, one principle" in README


def _kernel_picture(asset):
    """The kernel README's centered <picture> block for one asset, byte for byte."""
    found = re.findall(
        r'<p align="center">\n(?:  <a href="[^"\n]*">\n)? *<picture>\n *<source [^\n]*/assets/'
        + re.escape(asset)
        + r'\.(?:png|svg)">\n *<img [^\n]*>\n *</picture>\n(?:  </a>\n)?</p>\n',
        README,
    )
    assert len(found) == 1, asset
    return found[0]


def test_the_banner_links_to_the_website_on_every_page():
    """The banner is the first thing on the GitHub page and on each PyPI page, and it is a
    link to recusal.io. The adapter pages carry the kernel's banner block byte for byte
    (the test below), so the link cannot be on one page and missing from another."""
    banner = _kernel_picture("banner-gate-strip")
    assert README.startswith(banner)
    assert banner.startswith('<p align="center">\n  <a href="https://recusal.io">\n')
    assert banner.endswith("  </a>\n</p>\n")


def test_each_adapter_readme_shows_the_kernels_pictures_where_its_reader_needs_them():
    """An adapter's PyPI page opens like the kernel's: the same banner, then the package's
    own badges, the gate diagram beside "New to Recusal?", and the adapter map in More.
    Each picture is the kernel's block byte for byte, alternative text included, so a
    changed diagram or its description cannot leave one page behind. The python badge is
    the package's own minimum, read from its pyproject."""
    banner = _kernel_picture("banner-gate-strip")
    gate = _kernel_picture("gate-position")
    adapter_map = _kernel_picture("adapter-map")
    for asset in ("banner-gate-strip", "banner-gate-strip-light"):
        assert (ROOT / "assets" / f"{asset}.png").is_file()
    for asset in ("gate-position", "gate-position-light", "adapter-map", "adapter-map-light"):
        assert (ROOT / "assets" / f"{asset}.svg").is_file()
    directories = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(directories) == 9
    for directory in directories:
        package = "recusal-" + directory
        text = (ROOT / "adapters" / directory / "README.md").read_text(encoding="utf-8")
        assert text.startswith(banner + "\n# " + package + "\n"), directory
        project = (ROOT / "adapters" / directory / "pyproject.toml").read_text(encoding="utf-8")
        minimum = re.search(r'^requires-python = ">=(3\.\d+)"$', project, re.M).group(1)
        head = text.split("\n## ", 1)[0]
        for badge in (
            f"(https://img.shields.io/pypi/v/{package})](https://pypi.org/project/{package}/)",
            "(https://github.com/philpaz/recusal/actions/workflows/ci.yml/badge.svg)",
            f"(https://img.shields.io/badge/python-{minimum}%2B-blue)",
            "(https://img.shields.io/badge/license-Apache--2.0-green)",
        ):
            assert badge in head, (directory, badge)
        assert text.count(gate) == 1, directory
        assert text.index("**New to Recusal?**") < text.index(gate) < text.index("pip install"), (
            directory
        )
        more = text.split("\n## More\n", 1)[1]
        assert more.startswith("\n" + adapter_map), directory
        assert 'An arrow means "depends on". No arrow leaves the kernel' in " ".join(
            more.split()
        ), directory


def test_every_adapter_page_carries_the_website_and_scorecard_badges():
    """The adapters live in this repository, so its OpenSSF Scorecard is theirs. Each
    adapter's README shows the same website and Scorecard badges as the kernel's, so a
    reader who lands on an adapter's page (on GitHub or on PyPI) sees both."""
    website = (
        "[![Website](https://img.shields.io/badge/website-recusal.io-2453c4)](https://recusal.io)"
    )
    scorecard = (
        "[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/philpaz/recusal/badge)]"
        "(https://scorecard.dev/viewer/?uri=github.com/philpaz/recusal)"
    )
    assert README.count(website) == 1 and README.count(scorecard) == 1
    pages = sorted((ROOT / "adapters").glob("*/README.md"))
    assert len(pages) == 9
    for page in pages:
        text = page.read_text(encoding="utf-8")
        assert text.count(website) == 1, page
        assert text.count(scorecard) == 1, page


def test_every_adapter_states_the_status_the_project_table_gives_it():
    """The kernel README's "Project status" table says where each adapter stands in security
    review, and each adapter's own page says the same in its "Status" section, with the
    invitation to help and the private route for a security gap. The table has one row per
    adapter package, so a new adapter cannot ship without a status; a status changed in one
    place and not the other fails here; and the counts in the sentence above the table are
    the table's own."""
    section = README.split("\n## Project status\n", 1)[1].split("\n## ", 1)[0]
    assert "not a finished or\ncertified security product" in section
    assert "not a third-party audit" in section
    assert "https://github.com/philpaz/recusal/security/advisories/new" in section
    row = (
        r"^\| \[`recusal-([a-z-]+)`\]\(https://github\.com/philpaz/recusal/tree/main/adapters/"
        r"([a-z-]+)\) \| (.+?) \| (.+?) \|$"
    )
    rows = re.findall(row, section, re.M)
    directories = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert [directory for _, directory, _, _ in rows] == directories
    statuses = [status for _, _, status, _ in rows]
    done, now, first = (
        statuses.count(label)
        for label in ("In-depth review complete", "In-depth review under way", "First review only")
    )
    assert done + now + first == len(rows) == 9
    sentence = section.split("Of the 9 adapters,", 1)[1].split(":", 1)[0]
    said = {
        "completed the in-depth review": done,
        "in it now": now,
        "had the first review only": first,
    }
    for phrase, expected in said.items():
        found = re.search(r"(\d+) (?:has|have|is|are) " + re.escape(phrase), sentence)
        assert (int(found.group(1)) if found else 0) == expected, phrase
    for name, directory, status, detail in rows:
        assert name == directory
        page = (ROOT / "adapters" / directory / "README.md").read_text(encoding="utf-8")
        own = page.split("\n## Status\n", 1)[1].split("\n## ", 1)[0]
        assert own.lstrip("\n").startswith(f"**{status}.** {detail} "), directory
        assert "**Help make it better.**" in own
        assert "https://github.com/philpaz/recusal/security/advisories/new" in own
        assert "https://github.com/philpaz/recusal/blob/main/CONTRIBUTING.md" in own


LIMITS = "https://github.com/philpaz/recusal/blob/main/SECURITY.md#things-worth-knowing"


def test_every_page_says_what_recusal_does_not_enforce():
    """Recusal judges only the tool calls that reach a gate. The kernel README says so near
    its top, and every adapter page says so just before its Status, each linking the limits
    in full; the section it links exists."""
    assert "\n## Things worth knowing\n" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    head = README.split("\n## ", 1)[0]
    assert "**What it does not enforce:**" in head
    paragraph = head.split("**What it does not enforce:**", 1)[1].split("\n\n", 1)[0]
    flat = " ".join(paragraph.split())
    assert "judges the tool calls that reach a gate you have installed" in flat
    assert "reach a resource another way" in flat and LIMITS in flat
    directories = sorted(p.parent.name for p in (ROOT / "adapters").glob("*/pyproject.toml"))
    assert len(directories) == 9
    for directory in directories:
        page = (ROOT / "adapters" / directory / "README.md").read_text(encoding="utf-8")
        before = page.split("\n## Status\n", 1)[0].rstrip()
        last = before.rsplit("\n\n", 1)[1]
        flat = " ".join(last.split())
        assert flat.startswith("**Beyond the gate.**"), directory
        assert "reach a resource another way" in flat and LIMITS in flat, directory
