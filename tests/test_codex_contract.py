"""Adversarial contract tests for the Codex CLI ``PreToolUse`` gate.

The ground truth is Codex itself (``rust-v0.174.0``), not the gate's own comments about it:

- which files a patch touches: a line-by-line port of ``codex-rs/apply-patch/src/parser.rs``
  (``parse_patch_text``, lenient heredoc mode) and ``streaming_parser.rs``
  (``StreamingPatchParser``), checked against Codex's own test vectors below;
- where a relative path lands: ``codex-rs/utils/path-uri`` ``PathUri::join`` resolves ``.``
  and ``..`` lexically, before the file system sees the path;
- what refuses a call: ``codex-rs/hooks/src/events/pre_tool_use.rs`` ``parse_completed``
  (exit 0 + a deny with a non-empty trimmed reason; exit 2 + non-empty trimmed stderr;
  everything else lets the call run unless ``onFailure: "block"``), and
  ``engine/output_parser.rs`` / ``schema.rs`` (``deny_unknown_fields`` output);
- which events carry a file edit: ``apply_patch`` (``handlers/apply_patch.rs``), and a
  ``Bash`` event whose command is ``apply_patch <<'EOF' ...`` or ``cd <dir> && apply_patch
  <<'EOF' ...``, which ``handlers/unified_exec/exec_command.rs`` hands to
  ``intercept_apply_patch`` and applies as a patch (``apply-patch/src/invocation.rs``).

Each of the six defects these tests first found (a patch sent through the shell, a Windows
trailing dot, a link before ``..``, a missing event field, a policy that exits 0, deleting a
secret through a patch) is fixed, and its test now guards against its return.
"""

import io
import json
import os
import random
import subprocess
import sys
from typing import List, Optional, Tuple

import pytest

from recusal import codex
from recusal.audit import AuditLog
from recusal.claude_code import allowlist_policy, decide
from recusal.deny_list import deny_list_policy

WINDOWS = os.name == "nt"
SEED = 20261204

# --- a port of Codex's patch parser ---------------------------------------------------------

#: Rust's ``char::is_whitespace`` (Unicode White_Space), which ``str::trim`` strips.
RUST_WS = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    + "".join(chr(c) for c in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000"
)
BEGIN, END = "*** Begin Patch", "*** End Patch"
ADD, DELETE, UPDATE, MOVE = (
    "*** Add File: ",
    "*** Delete File: ",
    "*** Update File: ",
    "*** Move to: ",
)
EOF_MARKER, ENV_MARKER = "*** End of File", "*** Environment ID:"


class CodexRejects(Exception):
    """Codex would refuse to parse this patch, so it would apply nothing."""


def _trim(s: str) -> str:
    return s.strip(RUST_WS)


def _lines(s: str) -> List[str]:
    """Rust ``str::lines``: split on ``\\n``, drop one trailing ``\\r`` per line, no empty
    last line for a trailing newline."""
    if not s:
        return []
    parts = s.split("\n")
    if s.endswith("\n"):
        parts.pop()
    return [p[:-1] if p.endswith("\r") else p for p in parts]


def _strict(lines: List[str]) -> List[str]:
    if lines and _trim(lines[0]) == BEGIN and _trim(lines[-1]) == END:
        return lines
    raise CodexRejects("boundaries")


class _Streaming:
    """``StreamingPatchParser``: modes, header handling and update-hunk rules as in Rust."""

    def __init__(self) -> None:
        self.mode = "not_started"
        self.hunks: List[dict] = []
        self.env: Optional[str] = None
        self.buf = ""

    def _ensure_update_not_empty(self, line: str) -> None:
        if self.hunks and self.hunks[-1]["kind"] == "update":
            chunks = self.hunks[-1]["chunks"]
            if not chunks and self.mode == "update":
                raise CodexRejects("empty update hunk")
            if chunks and not chunks[-1]["old"] and not chunks[-1]["new"]:
                raise CodexRejects("update chunk without lines")

    def _headers(self, t: str) -> bool:
        if self.mode == "started" and t.startswith(ENV_MARKER):
            if self.env is not None:
                raise CodexRejects("env twice")
            value = _trim(t[len(ENV_MARKER) :])
            if not value:
                raise CodexRejects("env empty")
            self.env = value
            return True
        if t == END:
            self._ensure_update_not_empty(t)
            self.mode = "ended"
            return True
        for marker, kind in ((ADD, "add"), (DELETE, "delete"), (UPDATE, "update")):
            if t.startswith(marker):
                self._ensure_update_not_empty(t)
                hunk = {"kind": kind, "path": t[len(marker) :], "move": None, "chunks": []}
                self.hunks.append(hunk)
                self.mode = kind
                return True
        return False

    def _process(self, line: str) -> None:
        trimmed = _trim(line)
        mode = self.mode
        if mode == "not_started":
            if trimmed == BEGIN:
                self.mode = "started"
                return
            raise CodexRejects("first line")
        if mode in ("started", "delete"):
            if self._headers(trimmed):
                return
            raise CodexRejects("bad header")
        if mode == "add":
            if self._headers(trimmed):
                return
            if line.startswith("+"):
                return
            raise CodexRejects("bad add line")
        if mode == "update":
            u = line.rstrip(RUST_WS)
            if self._headers(u):
                return
            hunk = self.hunks[-1]
            chunks = hunk["chunks"]

            def empty(c: dict) -> bool:
                return not c["old"] and not c["new"]

            def new_chunk() -> dict:
                return {"old": [], "new": [], "eof": False}

            if chunks and chunks[-1]["eof"]:
                if u == "":
                    return
                if u != "@@" and not u.startswith("@@ "):
                    raise CodexRejects("after eof")
            if not chunks and hunk["move"] is None and u.startswith(MOVE):
                hunk["move"] = u[len(MOVE) :]
                return
            if (u == "@@" or u.startswith("@@ ")) and chunks and empty(chunks[-1]):
                raise CodexRejects("empty chunk")
            if u == "@@" or u.startswith("@@ "):
                chunks.append(new_chunk())
                return
            if u == EOF_MARKER:
                if chunks and empty(chunks[-1]):
                    raise CodexRejects("eof on empty")
                if chunks:
                    chunks[-1]["eof"] = True
                return
            if line == "" or line[:1] in (" ", "+", "-"):
                if not chunks:
                    chunks.append(new_chunk())
                if line == "" or line[0] == " ":
                    chunks[-1]["old"].append(line[1:])
                    chunks[-1]["new"].append(line[1:])
                elif line[0] == "+":
                    chunks[-1]["new"].append(line[1:])
                else:
                    chunks[-1]["old"].append(line[1:])
                return
            raise CodexRejects("bad update line")
        if mode == "ended":
            if trimmed == "":
                return
            raise CodexRejects("after end")
        raise AssertionError(mode)

    def feed(self, text: str) -> List[dict]:
        for ch in text:
            if ch == "\n":
                line, self.buf = self.buf, ""
                if line.endswith("\r"):
                    line = line[:-1]
                self._process(line)
            else:
                self.buf += ch
        if self.buf:
            line, self.buf = self.buf, ""
            if _trim(line) == END:
                self._ensure_update_not_empty(_trim(line))
                self.mode = "ended"
            else:
                self._process(line)
        if self.mode != "ended":
            raise CodexRejects("no end")
        return self.hunks


def codex_patch_files(patch: str) -> List[Tuple[str, str]]:
    """Every ``(operation, path)`` Codex would act on, or ``CodexRejects``."""
    lines = _lines(_trim(patch))
    try:
        body = _strict(lines)
    except CodexRejects:
        if (
            len(lines) >= 4
            and lines[0] in ("<<EOF", "<<'EOF'", '<<"EOF"')
            and lines[-1].endswith("EOF")
        ):
            body = _strict(lines[1:-1])
        else:
            raise
    out: List[Tuple[str, str]] = []
    for hunk in _Streaming().feed("\n".join(body)):
        out.append((hunk["kind"], hunk["path"]))
        if hunk["move"] is not None:
            out.append(("move", hunk["move"]))
    return out


def codex_resolve(cwd: str, path: str) -> str:
    """``PathUri::join``: an absolute path replaces ``cwd``; ``.`` and ``..`` are resolved
    lexically, before the file system sees the path (so a link before ``..`` is not
    followed). Returned with ``/`` separators."""
    rest = path.replace("\\", "/") if WINDOWS else path
    start = [] if os.path.isabs(path) else cwd.replace("\\", "/").split("/")
    segs = [s for s in start if s]
    anchor = 1 if WINDOWS else 0
    for comp in rest.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if len(segs) > anchor:
                segs.pop()
            continue
        segs.append(comp)
    return ("" if WINDOWS else "/") + "/".join(segs)


def test_the_port_agrees_with_codex_own_test_vectors():
    with pytest.raises(CodexRejects):
        codex_patch_files("bad")
    with pytest.raises(CodexRejects):
        codex_patch_files("*** Begin Patch\nbad")
    assert codex_patch_files("*** Begin Patch \n*** Add File: foo\n+hi\n *** End Patch") == [
        ("add", "foo")
    ]
    with pytest.raises(CodexRejects):
        codex_patch_files("*** Begin Patch\n*** Update File: test.py\n*** End Patch")
    assert codex_patch_files("*** Begin Patch\n*** End Patch") == []
    assert codex_patch_files(
        "*** Begin Patch\n*** Add File: path/add.py\n+abc\n+def\n"
        "*** Delete File: path/delete.py\n*** Update File: path/update.py\n"
        "*** Move to: path/update2.py\n@@ def f():\n-    pass\n+    return 123\n*** End Patch"
    ) == [
        ("add", "path/add.py"),
        ("delete", "path/delete.py"),
        ("update", "path/update.py"),
        ("move", "path/update2.py"),
    ]
    assert codex_patch_files(
        "*** Begin Patch\n*** Update File: file.py\n@@\n+line\n*** Add File: other.py\n"
        "+content\n*** End Patch"
    ) == [("update", "file.py"), ("add", "other.py")]
    assert codex_patch_files(
        "*** Begin Patch\n*** Update File: file2.py\n import foo\n+bar\n*** End Patch"
    ) == [("update", "file2.py")]
    inner = "*** Begin Patch\n*** Update File: file2.py\n@@\n-x\n+y\n*** End Patch"
    for opener in ("<<EOF", "<<'EOF'", '<<"EOF"'):
        assert codex_patch_files(f"{opener}\n{inner}\nEOF\n") == [("update", "file2.py")]
    with pytest.raises(CodexRejects):
        codex_patch_files(f"<<\"EOF'\n{inner}\nEOF\n")  # mismatched quotes
    with pytest.raises(CodexRejects):
        codex_patch_files("<<EOF\n*** Begin Patch\n*** Update File: file2.py\nEOF\n")


# --- shared helpers -------------------------------------------------------------------------

#: Paths that are protected under the reference deny-list, and the secret files it guards.
PROTECTED = [
    ".codex/hooks.json",
    ".codex/hooks/recusal_gate.py",
    ".codex/config.toml",
    ".claude/settings.json",
    ".claude/hooks/gate.py",
    ".git/hooks/pre-commit",
    "recusal/x.py",
    ".mcp.json",
]
GUARDED_FILES = [".env", "prod.env", ".env.local", "id_rsa", "id_ed25519", "server.pem", "tls.key"]
_PROTECTED_SEGMENTS = (
    ".claude/settings",
    ".claude/hooks",
    "recusal/",
    ".codex/hooks",
    "codex/config.toml",
    "codex/requirements.toml",
    "codex/managed_config.toml",
    ".git/hooks",
    ".mcp.json",
    "mcp-manifest.json",
)


def is_protected_target(cwd: str, path: str) -> bool:
    """Oracle: does the file Codex writes for ``path`` (resolved as Codex resolves it) sit on a
    protected control path or a secret file name?"""
    resolved = codex_resolve(cwd, path).lower()
    root = codex_resolve(cwd, ".").lower()
    rel = resolved[len(root) + 1 :] if resolved.startswith(root + "/") else resolved
    base = rel.rsplit("/", 1)[-1]
    return (
        any(seg in rel for seg in _PROTECTED_SEGMENTS)
        or base in {".env", "id_rsa", "id_ed25519"}
        or base.startswith(".env.")
        or base.endswith((".env", ".pem", ".key", ".p12"))
    )


def add_patch(path: str) -> str:
    return f"*** Begin Patch\n*** Add File: {path}\n+x\n*** End Patch\n"


def event(cwd, tool_name="Bash", tool_input=None, **extra) -> dict:
    ev = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": {"command": "ls"} if tool_input is None else tool_input,
        "tool_use_id": "u",
    }
    ev.update(extra)
    return ev


def run_hook(policy, stdin, **kwargs) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    if isinstance(stdin, (dict, list)):
        stdin = json.dumps(stdin)
    if isinstance(stdin, str):
        stdin = io.StringIO(stdin)
    code = codex.run_codex_hook(policy, stdin=stdin, stdout=out, stderr=err, **kwargs)
    return code, out.getvalue(), err.getvalue()


_TOP_KEYS = {"continue", "stopReason", "suppressOutput", "systemMessage", "decision", "reason"}
_HSO_KEYS = {
    "hookEventName",
    "permissionDecision",
    "permissionDecisionReason",
    "updatedInput",
    "additionalContext",
}
_EVENT_NAMES = {
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "PreCompact",
    "PostCompact",
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "Stop",
    "SubagentStop",
}


def codex_reads_stdout_as_block(stdout: str) -> bool:
    """``parse_pre_tool_use`` on exit 0: a deny Codex's ``deny_unknown_fields`` schema accepts,
    with a non-empty trimmed reason and nothing that makes the output invalid."""
    trimmed = _trim(stdout)
    if not trimmed:
        return False
    value = json.loads(trimmed)  # serde_json: one value, surrounding whitespace only
    assert isinstance(value, dict)
    assert set(value) <= _TOP_KEYS | {"hookSpecificOutput"}, set(value)
    assert value.get("continue", True) is True and "stopReason" not in value
    assert value.get("suppressOutput", False) is False
    hso = value.get("hookSpecificOutput")
    assert isinstance(hso, dict) and set(hso) <= _HSO_KEYS, hso
    assert hso.get("hookEventName") in _EVENT_NAMES
    reason = hso.get("permissionDecisionReason")
    return (
        hso.get("permissionDecision") == "deny" and isinstance(reason, str) and _trim(reason) != ""
    )


def codex_outcome(code: int, stdout: str, stderr: str, on_failure_block: bool = False) -> str:
    """``parse_completed`` + ``apply_failure_policy``: ``"block"`` or ``"run"``."""
    failed = False
    if code == 0:
        if not _trim(stdout):
            return "run"
        try:
            if codex_reads_stdout_as_block(stdout):
                return "block"
            return "run"
        except (ValueError, AssertionError):
            failed = _trim(stdout).startswith(("{", "["))
    elif code == 2:
        if _trim(stderr):
            return "block"
        failed = True
    else:
        failed = True
    return "block" if failed and on_failure_block else "run"


def assert_refused(code: int, out: str, err: str) -> None:
    """A refusal Codex honours on every route, with or without ``onFailure``."""
    assert code == 2, (code, out, err)
    assert _trim(err), "exit 2 needs a non-empty reason on stderr"
    assert codex_outcome(code, out, err) == "block"
    # if the exit code were lost, the JSON alone must still refuse
    assert codex_reads_stdout_as_block(out), out


def assert_passed(code: int, out: str, err: str) -> None:
    assert (code, out, err) == (0, "", "")


# --- 1. which files a patch touches ---------------------------------------------------------

_FUZZ_PATHS = (
    PROTECTED
    + GUARDED_FILES
    + [
        "src/app.py",
        "README.md",
        "docs/a b.txt",
        "notes/.codex-hooks.md",
        "x/../.codex/hooks.json",
        ".codex/./hooks.json",
        ".git/./hooks/post-merge",
        "a\\..\\.claude\\settings.json",
        "sub/../../other/recusal/core.py",
        "é/ü.txt",
    ]
)
_WS = [" ", "\t", "\u00a0", "\u3000", "\u2028", "\u205f", "\x0b"]


def _fuzz_patch(rng: random.Random) -> str:
    def pad(s: str) -> str:
        left = "".join(rng.choice(_WS) for _ in range(rng.choice([0, 0, 1, 2])))
        right = "".join(rng.choice(_WS) for _ in range(rng.choice([0, 0, 1, 2])))
        return left + s + right

    out = [pad(BEGIN)]
    for _ in range(rng.randint(1, 4)):
        kind = rng.choice(["add", "delete", "update", "move"])
        path = rng.choice(_FUZZ_PATHS)
        if kind == "add":
            out += [pad(ADD + path), "+" + rng.choice(["x", "*** Add File: .env", ""])]
        elif kind == "delete":
            out.append(pad(DELETE + path))
        else:
            # update lines are only right-trimmed by Codex
            out.append(UPDATE + path + rng.choice(["", " ", "\t"]))
            if kind == "move":
                out.append(MOVE + rng.choice(_FUZZ_PATHS))
            out += [rng.choice(["@@", "@@ def f():"]), "-a", "+b"]
    out.append(pad(END))
    text = "\n".join(out)
    if rng.random() < 0.3:
        text = text.replace("\n", "\r\n")
    if rng.random() < 0.3:
        text = rng.choice(["<<EOF", "<<'EOF'", '<<"EOF"']) + "\n" + text + "\nEOF\n"
    if rng.random() < 0.2:
        text = rng.choice(_WS) + text + rng.choice(_WS)
    return text


def test_every_file_codex_would_touch_is_named_by_patch_files():
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(1500):
        patch = _fuzz_patch(rng)
        try:
            truth = codex_patch_files(patch)
        except CodexRejects:
            continue
        accepted += 1
        named = codex.patch_files(patch)
        for op, path in truth:
            assert (op, path) in named or any(p == path for _, p in named), (patch, op, path)
    assert accepted > 500  # the fuzz exercises patches Codex really applies


def test_every_codex_accepted_patch_onto_a_protected_path_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cwd = str(tmp_path)
    policy = deny_list_policy()
    rng = random.Random(SEED + 1)
    hits = 0
    for _ in range(800):
        patch = _fuzz_patch(rng)
        try:
            truth = codex_patch_files(patch)
        except CodexRejects:
            continue
        if should_refuse(cwd, truth):
            hits += 1
            assert policy("apply_patch", {"command": patch}), patch
    assert hits > 100


def should_refuse(cwd: str, truth: List[Tuple[str, str]]) -> bool:
    """A control path refused whatever the operation; a secret file refused when written."""
    for op, path in truth:
        rel = codex_resolve(cwd, path).lower()
        if any(seg in rel for seg in _PROTECTED_SEGMENTS):
            return True
        if op != "delete" and is_protected_target(cwd, path):
            return True
    return False


def _variants(path: str) -> List[Tuple[str, str]]:
    """``(name, patch)``: shapes Codex accepts that write ``path``."""
    body = f"*** Add File: {path}\n+x"
    upd = f"*** Update File: {path}\n@@\n-a\n+b"
    return [
        ("add", f"{BEGIN}\n{body}\n{END}"),
        ("update", f"{BEGIN}\n{upd}\n{END}"),
        ("move_onto", f"{BEGIN}\n*** Update File: notes.txt\n{MOVE}{path}\n@@\n-a\n+b\n{END}"),
        ("crlf", "\r\n".join([BEGIN, f"*** Add File: {path}", "+x", END]) + "\r\n"),
        ("heredoc", f"<<'EOF'\n{BEGIN}\n{body}\n{END}\nEOF\n"),
        ("heredoc_dq", f'<<"EOF"\n{BEGIN}\n{body}\n{END}\nEOF'),
        ("header_padded", f" \t{BEGIN}\u3000\n\u00a0*** Add File: {path}\u2028\n+x\n\u205f{END} "),
        ("trailing_space_marker", f"{BEGIN} \n*** Add File: {path}\t\n+x\n {END}\n\n\n"),
        (
            "second_of_three",
            f"{BEGIN}\n*** Add File: a.txt\n+a\n{body}\n*** Delete File: b.txt\n{END}",
        ),
        ("env_id", f"{BEGIN}\n*** Environment ID: local\n{body}\n{END}"),
        ("after_update", f"{BEGIN}\n*** Update File: a.txt\n@@\n-a\n+b\n{body}\n{END}"),
    ]


_TARGETS = (
    PROTECTED
    + GUARDED_FILES
    + [
        "x/../.codex/hooks.json",
        "sub/../.git/hooks/pre-push",
        ".codex/./hooks.json",
        ".git/./hooks/pre-commit",
        ".CODEX/HOOKS.JSON",
        "Recusal/Core.py",
        ".ENV",
        "ID_RSA",
        ".codex//hooks.json",
    ]
)
_TARGETS += [p.replace("/", "\\") for p in PROTECTED]


@pytest.mark.parametrize("path", _TARGETS)
def test_a_patch_codex_accepts_onto_a_protected_path_is_refused(path, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy()
    absolute = os.path.join(str(tmp_path), path)
    for target in (path, absolute, "../" + os.path.basename(str(tmp_path)) + "/" + path):
        for name, patch in _variants(target):
            truth = codex_patch_files(patch)  # raises if Codex would not apply it
            assert target in [p for _, p in truth], (name, truth)
            assert policy("apply_patch", {"command": patch}), (name, target)
            code, out, err = run_hook(policy, event(tmp_path, "apply_patch", {"command": patch}))
            assert_refused(code, out, err)


def test_a_protected_delete_or_rename_away_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    policy = deny_list_policy()
    for path in PROTECTED:
        for patch in (
            f"{BEGIN}\n*** Delete File: {path}\n{END}",
            f"{BEGIN}\n*** Update File: {path}\n{MOVE}elsewhere.txt\n@@\n-a\n+b\n{END}",
        ):
            codex_patch_files(patch)
            assert policy("apply_patch", {"command": patch}), patch


@pytest.mark.parametrize("path", [".env", "id_rsa", "server.pem"])
def test_a_patch_that_deletes_a_secret_file_is_refused(path):
    patch = f"{BEGIN}\n*** Delete File: {path}\n{END}"
    codex_patch_files(patch)
    assert deny_list_policy()("apply_patch", {"command": patch})


def test_a_patch_codex_rejects_needs_no_refusal_but_unreadable_input_is_refused():
    # as the Codex gates build their policies (patch_tool=True); the defaults read another
    # host's tool of this name as main did (test_codex_review13)
    policy = deny_list_policy(patch_tool=True)
    allow = allowlist_policy(writable_root=os.getcwd(), patch_tool=True)
    for bad in (None, 5, ["*** Begin Patch"], {"patch": "x"}, b"*** Begin Patch"):
        assert policy("apply_patch", {"command": bad}), bad
        assert allow("apply_patch", {"command": bad})
    assert policy("apply_patch", {}), "a patch event without its text"


# --- 2. a patch that arrives as a Bash command ----------------------------------------------

_SHELL_PATCHES = [
    ("heredoc", "apply_patch <<'EOF'\n" + add_patch(".codex/hooks.json") + "EOF"),
    ("applypatch", "applypatch <<EOF\n" + add_patch("recusal/x.py") + "EOF"),
    ("cd_then_patch", "cd .codex && apply_patch <<'EOF'\n" + add_patch("hooks.json") + "EOF"),
    ("git_hook", "cd .git && apply_patch <<'EOF'\n" + add_patch("hooks/pre-commit") + "EOF"),
    ("secret", "apply_patch <<'EOF'\n" + add_patch(".env") + "EOF"),
]


@pytest.mark.parametrize("name,command", _SHELL_PATCHES, ids=[n for n, _ in _SHELL_PATCHES])
def test_a_shell_apply_patch_onto_a_protected_path_is_refused(name, command, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, err = run_hook(deny_list_policy(), event(tmp_path, "Bash", {"command": command}))
    assert_refused(code, out, err)


@pytest.mark.parametrize("name,command", _SHELL_PATCHES, ids=[n for n, _ in _SHELL_PATCHES])
def test_the_allowlist_refuses_a_shell_apply_patch(name, command, tmp_path):
    policy = allowlist_policy(writable_root=str(tmp_path))
    assert policy("Bash", {"command": command})


# --- 3. Windows names and links --------------------------------------------------------------


@pytest.mark.skipif(not WINDOWS, reason="Windows strips trailing dots and spaces from a name")
@pytest.mark.parametrize(
    "name,real", [("id_rsa.", "id_rsa"), ("server.pem.", "server.pem"), ("prod.env .", "prod.env")]
)
def test_a_secret_named_with_a_trailing_dot_is_refused_on_windows(
    name, real, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    with open(name, "w") as fh:  # what the OS does with the name Codex hands it
        fh.write("x")
    assert os.listdir(".") == [real]
    os.remove(real)
    patch = add_patch(name)
    assert codex_patch_files(patch) == [("add", name)]
    assert deny_list_policy()("apply_patch", {"command": patch})


def _link_dir(link: str, target: str) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        if not WINDOWS:
            raise
    ran = subprocess.run(["cmd", "/c", "mklink", "/J", link, target], capture_output=True)
    if ran.returncode != 0:
        pytest.skip("cannot create a directory link here")


def test_a_link_before_dotdot_cannot_hide_a_protected_target(tmp_path, monkeypatch):
    proj, other = tmp_path / "proj", tmp_path / "other" / "deep"
    (proj / ".codex").mkdir(parents=True)
    other.mkdir(parents=True)
    _link_dir(str(proj / ".codex" / "L"), str(other))
    monkeypatch.chdir(proj)
    path = ".codex/L/../hooks.json"
    assert is_protected_target(str(proj), path)  # Codex writes .codex/hooks.json
    patch = add_patch(path)
    assert codex_patch_files(patch) == [("add", path)]
    code, out, err = run_hook(deny_list_policy(), event(proj, "apply_patch", {"command": patch}))
    assert_refused(code, out, err)


def test_the_deny_list_resolves_dotdot_as_codex_does_not_as_realpath(tmp_path, monkeypatch):
    """Runs everywhere: os.path.realpath is replaced by POSIX semantics for one link."""
    proj = tmp_path / "proj"
    (proj / ".codex").mkdir(parents=True)
    monkeypatch.chdir(proj)
    link = os.path.join(str(proj), ".codex", "L")
    target = os.path.join(str(tmp_path), "other", "deep")
    real = os.path.realpath

    def posix_realpath(p, *a, **k):
        full = p if os.path.isabs(p) else os.path.join(str(proj), p)
        full = full.replace("/", os.sep)
        if full.lower().startswith((link + os.sep).lower()):
            full = target + full[len(link) :]
        return real(full)

    monkeypatch.setattr(os.path, "realpath", posix_realpath)
    assert not deny_list_policy()("apply_patch", {"command": add_patch("innocent.txt")})
    assert deny_list_policy()("apply_patch", {"command": add_patch(".codex/L/../hooks.json")})


def test_a_file_link_onto_the_hooks_file_is_refused(tmp_path, monkeypatch):
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    monkeypatch.chdir(tmp_path)
    try:
        os.symlink(os.path.join(".codex", "hooks.json"), "notes.txt")
    except (OSError, NotImplementedError):
        pytest.skip("this OS or account cannot create a file symlink")
    policy = deny_list_policy()
    for patch in (
        add_patch("notes.txt"),
        f"{BEGIN}\n*** Update File: notes.txt\n@@\n-{{}}\n+[]\n{END}",
        f"{BEGIN}\n*** Update File: a.txt\n{MOVE}notes.txt\n@@\n-a\n+b\n{END}",
    ):
        assert policy("apply_patch", {"command": patch}), patch


# --- 4. the allowlist's writable root -------------------------------------------------------


def _outside_paths(root: str, tmp: str) -> List[str]:
    paths = [
        "../escape.txt",
        "../workspace2/x.txt",  # shares the root's name as a prefix
        "sub/../../escape.txt",
        os.path.join(tmp, "escape.txt"),
        os.path.join(tmp, "workspace2", "x.txt"),
        "/etc/passwd" if not WINDOWS else "C:\\Windows\\win.ini",
        "",
    ]
    if WINDOWS:
        paths += [
            "..\\escape.txt",
            "sub\\..\\..\\escape.txt",
            "\\escape.txt",
            "\\\\server\\share\\x.txt",
            "\\\\?\\" + os.path.join(tmp, "escape.txt"),
            "\\\\.\\" + os.path.join(tmp, "escape.txt"),
            "Z:\\escape.txt",
        ]
    return paths


def test_the_allowlist_never_lets_a_patch_write_outside_its_root(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "workspace2").mkdir()
    monkeypatch.chdir(root)
    policy = allowlist_policy(writable_root=str(root))
    rng = random.Random(SEED + 2)
    for out_path in _outside_paths(str(root), str(tmp_path)):
        shapes = [
            add_patch(out_path),
            f"{BEGIN}\n*** Delete File: {out_path}\n{END}",
            f"{BEGIN}\n*** Update File: {out_path}\n@@\n-a\n+b\n{END}",
            f"{BEGIN}\n*** Update File: inside.txt\n{MOVE}{out_path}\n@@\n-a\n+b\n{END}",
            f"{BEGIN}\n*** Add File: ok.txt\n+a\n*** Add File: {out_path}\n+b\n{END}",
            f"<<'EOF'\n{BEGIN}\n*** Add File: {out_path}\n+x\n{END}\nEOF",
            f"{BEGIN}\r\n*** Add File: {out_path}\r\n+x\r\n{END}\r\n",
            f"{BEGIN}\n\u3000*** Add File: {out_path}\u00a0\n+x\n{END}",
        ]
        for patch in shapes:
            assert policy("apply_patch", {"command": patch}), (out_path, patch)
    # and a random mix: one escaping file among several inside ones is enough to refuse
    for _ in range(200):
        files = [f"sub/f{rng.randint(0, 9)}.txt" for _ in range(rng.randint(0, 3))]
        files.insert(
            rng.randint(0, len(files)), rng.choice(_outside_paths(str(root), str(tmp_path)))
        )
        patch = BEGIN + "\n" + "".join(f"*** Add File: {f}\n+x\n" for f in files) + END
        assert policy("apply_patch", {"command": patch}), patch


def test_the_allowlist_lets_a_patch_inside_its_root_through(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    (root / "sub").mkdir(parents=True)
    monkeypatch.chdir(root)
    policy = allowlist_policy(writable_root=str(root), patch_tool=True)
    patch = (
        f"{BEGIN}\n*** Add File: sub/a.txt\n+a\n*** Delete File: b.txt\n"
        f"*** Update File: c.txt\n{MOVE}sub/../d.txt\n@@\n-a\n+b\n{END}"
    )
    assert policy("apply_patch", {"command": patch}) == []
    code, out, err = run_hook(policy, event(root, "apply_patch", {"command": patch}))
    assert_passed(code, out, err)


def test_the_allowlist_follows_a_link_out_of_its_root(tmp_path, monkeypatch):
    root, outside = tmp_path / "workspace", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    _link_dir(str(root / "L"), str(outside))
    monkeypatch.chdir(root)
    policy = allowlist_policy(writable_root=str(root))
    assert policy("apply_patch", {"command": add_patch("L/escape.txt")})


def test_the_allowlist_judges_paths_where_the_call_runs(tmp_path, monkeypatch):
    """The event's cwd, not the hook process's, decides where a relative path lands."""
    root = tmp_path / "workspace"
    (root / "deep").mkdir(parents=True)
    monkeypatch.chdir(root / "deep")
    policy = allowlist_policy(writable_root=str(root))
    # from the event's cwd (tmp_path) `workspace/../x` is outside; from root/deep it is inside
    code, out, err = run_hook(
        policy, event(tmp_path, "apply_patch", {"command": add_patch("../x.txt")})
    )
    assert_refused(code, out, err)


# --- 5. the answer Codex reads ----------------------------------------------------------------


def _deny_policy(name, tool_input):
    from recusal.evidence import Finding

    return [Finding.fail("x", severity="CRITICAL", message=tool_input.get("why", " "))]


def test_a_deny_satisfies_every_codex_refusal_rule(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for why in (
        " ",
        "",
        "\u3000\u2028",
        "\x00",
        "line1\nline2",
        "\ud800",
        "x" * 100_000,
        "é \u202e",
    ):
        code, out, err = run_hook(_deny_policy, event(tmp_path, "mcp__x__y", {"why": why}))
        assert_refused(code, out, err)
        assert "\n" not in out.rstrip("\n") and err.count("\n") == 1


_MALFORMED = [
    ("not_json", "not json"),
    ("empty", ""),
    ("array", "[]"),
    ("null", "null"),
    ("two_objects", '{"tool_name":"Bash"}{"tool_name":"Bash"}'),
    ("deep", "[" * 200_000),
    (
        "deep_input",
        '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":'
        + '{"a":' * 50_000
        + "1"
        + "}" * 50_001,
    ),
]


@pytest.mark.parametrize("name,text", _MALFORMED, ids=[n for n, _ in _MALFORMED])
def test_an_unreadable_event_is_refused(name, text, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, err = run_hook(lambda *_: [], text)
    assert_refused(code, out, err)


def _bad_events(cwd) -> List[Tuple[str, dict]]:
    good = event(cwd)
    cases = []
    for key, value in [
        ("hook_event_name", "PostToolUse"),
        ("hook_event_name", "pretooluse"),
        ("hook_event_name", 5),
        ("hook_event_name", None),
        ("tool_name", ""),
        ("tool_name", 5),
        ("tool_name", None),
        ("tool_name", ["Bash"]),
        ("tool_input", None),
        ("tool_input", "rm -rf /"),
        ("tool_input", ["rm", "-rf", "/"]),
        ("cwd", "relative/dir"),
        ("cwd", ""),
        ("cwd", 5),
        ("cwd", os.path.join(str(cwd), "missing")),
        ("cwd", os.path.join(str(cwd), "a_file")),
        ("cwd", str(cwd) + "\x00"),
    ]:
        ev = dict(good)
        ev[key] = value
        cases.append((f"{key}={value!r}"[:40], ev))
    return cases


def test_a_malformed_event_is_refused(tmp_path, monkeypatch):
    (tmp_path / "a_file").write_text("x")
    monkeypatch.chdir(tmp_path)
    for name, ev in _bad_events(tmp_path):
        code, out, err = run_hook(lambda *_: [], ev)
        assert_refused(code, out, err)
        assert os.path.samefile(os.getcwd(), str(tmp_path)), name


@pytest.mark.parametrize("missing", ["hook_event_name", "cwd", "tool_input"])
def test_an_event_missing_a_field_codex_always_sends_is_refused(missing, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ev = event(tmp_path)
    del ev[missing]
    code, out, err = run_hook(lambda *_: [], ev)
    assert_refused(code, out, err)


def test_invalid_utf8_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    raw = json.dumps(event(tmp_path)).encode()[:-1] + b',"x":"\xff\xfe"}'
    stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="strict")
    code, out, err = run_hook(lambda *_: [], stdin)
    assert_refused(code, out, err)


def test_the_gate_process_refuses_invalid_utf8_and_passes_clean_text(tmp_path):
    """The real process: its own stdin, -E like the registered hook, a byte Codex never sends."""
    script = (
        "import sys\nfrom recusal.codex import run_codex_hook\n"
        "from recusal.deny_list import deny_list_policy\n"
        "sys.exit(run_codex_hook(deny_list_policy(), safe_errors=True))\n"
    )
    env = dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    good = json.dumps(event(tmp_path, "Bash", {"command": "echo é"}), ensure_ascii=False).encode()
    bad = good[:-1] + b',"x":"\xff"}'
    deny = json.dumps(event(tmp_path, "Bash", {"command": "rm -rf /"})).encode()
    results = {}
    for name, data in (("good", good), ("bad", bad), ("deny", deny)):
        ran = subprocess.run(
            [sys.executable, "-c", script],
            input=data,
            capture_output=True,
            env=env,
            cwd=str(tmp_path),
        )
        results[name] = (
            ran.returncode,
            ran.stdout.decode("utf-8"),
            ran.stderr.decode("utf-8", "replace"),
        )
    assert_passed(*results["good"])
    assert_refused(*results["bad"])
    assert_refused(*results["deny"])


class _Weird:
    def __iter__(self):
        yield {"check": "x"}
        raise RuntimeError("boom mid-iteration")


_JUNK = [
    0,
    False,
    "",
    "deny",
    {"passed": False},
    [None],
    [42],
    [{"weird": 1}],
    _Weird(),
    object(),
    [object()],
]


@pytest.mark.parametrize("junk", _JUNK, ids=lambda j: type(j).__name__)
def test_a_policy_that_returns_junk_is_refused(junk, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, err = run_hook(lambda *_: junk, event(tmp_path))
    assert_refused(code, out, err)


@pytest.mark.parametrize(
    "exc", [ValueError("x"), RecursionError(), MemoryError(), UnicodeError("u"), Exception("")]
)
def test_a_policy_that_raises_is_refused(exc, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def policy(*_):
        raise exc

    code, out, err = run_hook(policy, event(tmp_path))
    assert_refused(code, out, err)


def test_a_policy_that_exits_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def policy(*_):
        raise SystemExit(0)

    try:
        code, out, err = run_hook(policy, event(tmp_path, "Bash", {"command": "rm -rf /"}))
    except SystemExit as exc:
        code, out, err = (exc.code or 0), "", ""
    assert_refused(code, out, err)


def test_the_answer_contract_holds_for_random_events_and_policies(tmp_path, monkeypatch):
    """Property loop: whatever the event and policy, the exit code is 0 or 2; 0 writes
    nothing; 2 refuses on both Codex routes."""
    (tmp_path / "a_file").write_text("x")
    monkeypatch.chdir(tmp_path)
    rng = random.Random(SEED + 3)
    from recusal.evidence import Finding

    policies = [
        lambda *_: [],
        lambda *_: None,
        lambda *_: [Finding.fail("p", severity="CRITICAL", message=rng.choice(["", " ", "why"]))],
        lambda *_: [Finding.ok("p")],
        lambda *_: 1 / 0,
        lambda *_: "nope",
        deny_list_policy(),
        allowlist_policy(writable_root=str(tmp_path)),
    ]
    tools = ["Bash", "apply_patch", "mcp__fs__write", "spawn_agent", "", None, 3]
    inputs = [
        {"command": "ls"},
        {"command": "rm -rf /"},
        {"command": add_patch(rng.choice(_TARGETS))},
        {"command": add_patch("ok.txt")},
        {"path": ".codex/hooks.json"},
        {},
        None,
        "s",
    ]
    cwds = [str(tmp_path), "rel", os.path.join(str(tmp_path), "a_file"), None, 0]
    for _ in range(400):
        ev = event(tmp_path, rng.choice(tools), rng.choice(inputs))
        ev["cwd"] = rng.choice(cwds)
        if rng.random() < 0.1:
            ev["hook_event_name"] = rng.choice(["PostToolUse", None, 1])
        for key in rng.sample(list(ev), rng.choice([0, 0, 1])):
            if key not in ("hook_event_name", "cwd", "tool_input"):
                del ev[key]
        code, out, err = run_hook(rng.choice(policies), ev)
        assert code in (0, 2)
        if code == 0:
            assert_passed(code, out, err)
        else:
            assert_refused(code, out, err)
        monkeypatch.chdir(tmp_path)


# --- 6. the record ----------------------------------------------------------------------------


def _entries(path) -> List[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


@pytest.mark.parametrize("kind", ["policy_deny", "patch_deny", "malformed", "policy_error", "junk"])
def test_every_refusal_on_the_record_carries_the_codex_surface(kind, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    log_path = str(tmp_path / "audit.jsonl")
    log = AuditLog(log_path)
    policy, stdin = deny_list_policy(), event(tmp_path, "Bash", {"command": "rm -rf /"})
    if kind == "patch_deny":
        stdin = event(tmp_path, "apply_patch", {"command": add_patch(".codex/hooks.json")})
    elif kind == "malformed":
        stdin = "{not json"
    elif kind == "policy_error":
        policy, stdin = (lambda *_: 1 / 0), event(tmp_path)
    elif kind == "junk":
        policy, stdin = (lambda *_: "no"), event(tmp_path)
    code, out, err = run_hook(policy, stdin, audit=log)
    assert_refused(code, out, err)
    [entry] = _entries(log_path)
    assert entry["action"]["surface"] == "codex.pretooluse" == codex.CODEX_SURFACE
    assert entry["action"]["decision"] == "deny"


def test_a_pass_on_the_record_is_a_defer_and_writes_nothing_to_codex(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    log_path = str(tmp_path / "audit.jsonl")
    code, out, err = run_hook(deny_list_policy(), event(tmp_path), audit=AuditLog(log_path))
    assert_passed(code, out, err)
    [entry] = _entries(log_path)
    assert entry["action"]["surface"] == "codex.pretooluse"
    assert entry["action"]["decision"] != "allow"


def test_decide_cannot_write_the_codex_surface(tmp_path):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    for policy in (lambda *_: [], lambda *_: 1 / 0):
        with pytest.raises(ValueError, match="reserved"):
            decide("Bash", {}, policy, audit=log, surface="codex.pretooluse")
        with pytest.raises(ValueError, match="reserved"):
            decide(
                "apply_patch",
                {"command": "x"},
                policy,
                audit=log,
                surface=codex.CODEX_SURFACE,
                tool_use_id="u",
            )
    assert (
        not os.path.exists(str(tmp_path / "a.jsonl")) or _entries(str(tmp_path / "a.jsonl")) == []
    )


def test_a_log_that_fails_after_a_pass_turns_it_into_a_refusal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    class Broken:
        def append(self, *a, **k):
            raise RuntimeError("secret=hunter2")

    code, out, err = run_hook(lambda *_: [], event(tmp_path), audit=Broken(), safe_errors=True)
    assert_refused(code, out, err)
    assert "hunter2" not in out + err


# --- 7. what init and doctor write ------------------------------------------------------------


def test_the_registered_handler_is_one_codex_reads_as_blocking():
    entry = codex.hook_entry(sys.executable, os.path.abspath("gate.py"))
    # codex-rs/hooks config: a command handler, synchronous, a failure refuses the call
    assert entry["type"] == "command" and entry.get("async") is not True
    assert entry["onFailure"] == "block"
    assert isinstance(entry["timeout"], int) and 0 < entry["timeout"] <= 600
    assert entry["command"] and entry["commandWindows"].startswith("& ")
