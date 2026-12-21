"""Round 27: what the Linux and macOS runners showed. Each test runs on every system."""

import os

from recusal import codex, deny_list
from recusal.deny_list import deny_list_policy


def test_a_name_whose_target_cannot_be_read_is_refused(tmp_path, monkeypatch):
    # `/proc/<pid>/fd/0` on Linux: resolving the name is refused by the system
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f.txt").write_text("x")
    real = os.path.realpath

    def unreadable(path, *args, **kwargs):
        if "f.txt" in str(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(deny_list.os.path, "realpath", unreadable)
    findings = deny_list_policy()("Bash", {"command": "ls d/*"})
    assert [f.check for f in findings] == ["too_many_names"]
    # the same line with a name that can be read passes
    monkeypatch.setattr(deny_list.os.path, "realpath", real)
    assert deny_list_policy()("Bash", {"command": "ls d/*"}) == []


def test_no_reading_is_spent_on_a_line_past_the_limit(monkeypatch):
    # round 18's guard, held by what it does rather than by a clock: a line too long to
    # judge is refused, and never expanded
    calls = []
    expand = deny_list._long_names

    def spy(command, *args, **kwargs):
        calls.append(len(command))
        return expand(command, *args, **kwargs)

    monkeypatch.setattr(deny_list, "_long_names", spy)
    policy = deny_list_policy()
    assert policy("Bash", {"command": "a" * 20_000 + "{"})
    assert calls == []
    policy("Bash", {"command": "ls a{b,c}"})
    assert calls


def test_the_hook_gives_the_caller_its_directory_back(tmp_path, monkeypatch):
    # the hook reads relative paths under the event's cwd; a caller in the same process keeps
    # its own (on a runner with two drives, a moved directory changed later tests' paths)
    import io
    import json

    here = tmp_path / "caller"
    project = tmp_path / "project"
    here.mkdir()
    project.mkdir()
    monkeypatch.chdir(here)
    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(project),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
        "tool_use_id": "u",
    }
    for command in ("ls", "rm -rf /"):
        event["tool_input"] = {"command": command}
        out, err = io.StringIO(), io.StringIO()
        codex.run_codex_hook(
            deny_list_policy(), stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err
        )
        assert os.getcwd() == str(here)


def test_an_interpreter_linked_from_inside_the_project_is_inside(tmp_path, monkeypatch):
    # a venv's `bin/python` links to the system interpreter, but the link is the project's
    project = tmp_path / "p"
    exe = project / ".venv" / "bin" / "python"
    elsewhere = tmp_path / "usr" / "bin" / "python3"
    real = os.path.realpath

    def linked(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(exe)):
            return str(elsewhere)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(codex.os.path, "realpath", linked)
    assert codex._inside(str(exe), str(project))
    assert not codex._inside(str(elsewhere), str(project))


def test_an_interpreter_that_leads_into_the_project_is_inside(tmp_path, monkeypatch):
    project = tmp_path / "p"
    outside = tmp_path / "bin" / "python"
    inside = project / ".venv" / "python"
    real = os.path.realpath

    def linked(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(outside)):
            return str(inside)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(codex.os.path, "realpath", linked)
    assert codex._inside(str(outside), str(project))
