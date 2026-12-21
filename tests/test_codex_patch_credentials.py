"""A Codex ``apply_patch`` on a credential store, end to end (0.21.0 item 5b).

The gate is scaffolded as a person scaffolds it (``recusal init --host codex --audit``) in a
throwaway project, and run as Codex runs it: the event on stdin, the answer on stdout. The
home folder is a disposable decoy, and paths are absolute under it. For each way a patch
reaches a store (added, updated, deleted, moved onto, moved away) the test reads the deny
Codex is given and the ``credential_read`` finding on the record. An ordinary patch defers:
the gate exits successfully and denies nothing, so Codex's own permissions decide.
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import codex
from recusal.audit import load

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"


@pytest.fixture(scope="module")
def gate(tmp_path_factory):
    """A gate ``recusal init --host codex --audit`` writes, an interpreter with this
    checkout's recusal, the decoy home and the log the gate records to."""
    top = tmp_path_factory.mktemp("codex patch credentials")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    python = str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))
    project, home = top / "project", top / "home"
    (project / "src").mkdir(parents=True)
    home.mkdir()
    log = top / "audit" / "recusal.jsonl"
    out = io.StringIO()
    assert codex.init(str(project), python=python, stdout=out, audit=str(log)) == 0, out.getvalue()
    return python, project / ".codex" / "hooks" / codex.GATE_FILENAME, project, home, log


def _patch(*body):
    return "*** Begin Patch\n" + "\n".join(body) + "\n*** End Patch\n"


def _run(gate, text, tool_use_id):
    python, gate_file, project, home, log = gate
    event = {
        "session_id": "s",
        "turn_id": "t",
        "cwd": str(project),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "tool_name": "apply_patch",
        "tool_input": {"command": text},
        "tool_use_id": tool_use_id,
    }
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    env.pop("CODEX_HOME", None)
    ran = subprocess.run(
        [python, *codex.interpreter_flags(), str(gate_file)],
        input=json.dumps(event).encode("utf-8"),
        capture_output=True,
        cwd=str(gate_file.parent),
        env=env,
        timeout=120,
    )
    records = [e for e in load(str(log)) if e["action"]["tool_use_id"] == tool_use_id]
    assert len(records) == 1, records
    return ran, records[0]


def _store(gate):
    return str(gate[3] / ".aws" / "credentials")


def _ordinary(gate, name="a.txt"):
    return str(gate[2] / "src" / name)


WAYS = {
    "add": lambda s, o: _patch("*** Add File: " + s, "+x"),
    "update": lambda s, o: _patch("*** Update File: " + s, "@@", "-a", "+b"),
    "delete": lambda s, o: _patch("*** Delete File: " + s),
    "moved onto": lambda s, o: _patch(
        "*** Update File: " + o, "*** Move to: " + s, "@@", "-a", "+b"
    ),
    "moved away": lambda s, o: _patch(
        "*** Update File: " + s, "*** Move to: " + o, "@@", "-a", "+b"
    ),
}
#: what the refusal says each way does to the store
ACTIONS = {
    "add": "write",
    "update": "edit",
    "delete": "remove",
    "moved onto": "overwrite",  # the store is overwritten, as bash's `mv x STORE` says
    "moved away": "move",
}


@pytest.mark.parametrize("way", list(WAYS))
def test_a_patch_that_reaches_a_store_by_absolute_path_is_denied_and_recorded(gate, way):
    store = _store(gate)
    ran, record = _run(gate, WAYS[way](store, _ordinary(gate)), "u-" + way.replace(" ", "-"))
    assert ran.returncode == 2, ran.stderr
    answer = json.loads(ran.stdout)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny"
    assert answer["permissionDecisionReason"].endswith(
        f"refusing {ACTIONS[way]} of the AWS shared credentials file: {store}"
    )
    assert record["action"]["decision"] == "deny"
    assert record["action"]["reason"] == answer["permissionDecisionReason"]
    assert [f["check"] for f in record["failures"]] == ["credential_read"]


@pytest.fixture
def policy(tmp_path, monkeypatch):
    """The Codex gate's configuration, from a project beside a decoy home."""
    from recusal.deny_list import CODEX_READ_ONLY_TOOLS, DEFAULT_PROTECTED_PATHS, deny_list_policy

    project, home = tmp_path / "project", tmp_path / "home"
    (project / "src").mkdir(parents=True)
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.chdir(project)

    def judged(text, **options):
        made = deny_list_policy(
            protected_paths=DEFAULT_PROTECTED_PATHS,
            read_only_tools=CODEX_READ_ONLY_TOOLS,
            patch_tool=True,
            **options,
        )
        return [f.check for f in made("apply_patch", {"command": text})]

    return judged, home


@pytest.mark.parametrize(
    "store",
    [
        (".aws", "credentials"),
        (".npmrc",),
        (".git-credentials",),
        (".docker", "config.json"),
        (".AWS", "Credentials"),
    ],
)
@pytest.mark.parametrize("way", list(WAYS))
def test_each_way_a_patch_reaches_each_store_is_refused(policy, store, way):
    judged, home = policy
    path = str(home.joinpath(*store))
    assert "credential_read" in judged(WAYS[way](path, "src/a.txt")), (way, path)


def test_a_store_path_written_another_way_is_refused(policy):
    judged, home = policy
    for path in (
        str(home / ".aws" / "credentials").replace("\\", "/"),
        str(home.parent / "project" / ".." / "home" / ".npmrc"),
        "../home/.npmrc",
    ):
        assert "credential_read" in judged(_patch("*** Add File: " + path, "+x")), path


def test_a_patch_path_is_taken_as_written_never_as_the_home_folder(policy):
    # Codex reads `~` in a patch as a folder of the project: a home-only store under it
    # passes; the AWS file's name is a store in any folder, as a Write of it is
    judged, _home = policy
    assert judged(_patch("*** Add File: ~/.npmrc", "+x")) == []
    assert judged(_patch("*** Add File: $HOME/.npmrc", "+x")) == []
    assert "credential_read" in judged(_patch("*** Add File: ~/.aws/credentials", "+x"))


@pytest.mark.parametrize(
    "header",
    [
        "***  Add File: {}",
        "*** add file: {}",
        "*** ADD FILE: {}",
        "***Add File: {}",
        "*** Add  File: {}",
        "*** Add File :{}",
        "*** Add File {}",
        "*** Delete\tFile: {}",
        "*** update file: {}",
    ],
)
def test_a_header_in_other_spacing_or_case_is_read_as_its_header(policy, header):
    # not a header Codex reads, so Codex should reject the patch; the gate names the file
    # anyway, which can only add a refusal
    judged, home = policy
    store = str(home / ".aws" / "credentials")
    assert "credential_read" in judged(_patch(header.format(store), "+x")), header
    assert "credential_read" not in judged(_patch(header.format("src/ok.txt"), "+x")), header


def test_a_move_to_in_other_case_is_read(policy):
    judged, home = policy
    text = _patch("*** Update File: src/a.txt", "*** move to: " + str(home / ".npmrc"), "@@")
    assert "credential_read" in judged(text)


@pytest.mark.parametrize("header", ["*** Add File", "*** add file:", "***  Move to :  "])
def test_a_header_whose_path_cannot_be_read_refuses_the_patch(header):
    # the gate never passes a file it could not name: the whole patch is refused
    from recusal.deny_list import (
        CODEX_READ_ONLY_TOOLS,
        DEFAULT_PROTECTED_PATHS,
        deny_list_policy,
    )

    codex_policy = deny_list_policy(
        protected_paths=DEFAULT_PROTECTED_PATHS,
        read_only_tools=CODEX_READ_ONLY_TOOLS,
        patch_tool=True,
    )
    checks = {f.check for f in codex_policy("apply_patch", {"command": _patch(header, "+x")})}
    assert "patch_unreadable" in checks, header


@pytest.mark.parametrize("line", ["*** Move fast and break things", "*** End of File"])
def test_a_line_that_only_begins_like_a_header_names_no_file(line):
    assert codex.patch_files(_patch("*** Update File: src/a.txt", "@@", " " + line)) == [
        ("update", "src/a.txt")
    ]


def test_the_rule_off_leaves_a_patch_to_the_other_checks(policy):
    judged, home = policy
    text = _patch("*** Add File: " + str(home / ".npmrc"), "+x")
    assert "credential_read" in judged(text)
    assert "credential_read" not in judged(text, credential_reads=False)


def test_another_hosts_apply_patch_is_judged_once_as_any_tool(policy):
    # outside the Codex configuration, a tool named `apply_patch` is any host's tool: the
    # store it names is one finding, not one more for each way a patch is read
    from recusal.deny_list import deny_list_policy

    _judged, home = policy
    text = _patch("*** Add File: " + str(home / ".aws" / "credentials"), "+x")
    found = [f.check for f in deny_list_policy()("apply_patch", {"command": text})]
    assert found == ["credential_read"]


def test_an_ordinary_patch_defers_to_codex(gate):
    text = _patch(
        "*** Add File: " + _ordinary(gate, "b.py"), "+x", "*** Update File: src/c.py", "@@"
    )
    ran, record = _run(gate, text, "u-ordinary")
    assert ran.returncode == 0 and ran.stdout == b"", ran.stderr
    assert record["action"]["decision"] == "defer"
    assert record["decision"] == "PASS"
