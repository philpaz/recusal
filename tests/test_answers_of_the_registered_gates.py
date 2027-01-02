"""What the gates refuse of their own environment and of the user's package folder, asked of the
gates as they are registered, by their own command lines.

``test_own_environment_under_any_start.py`` asks the same of a start it makes itself. Here the
start is the one ``recusal init`` writes, whatever that is, so these answers hold for the gate a
person has."""

import pytest
from started_gates import BIN, CODEX, EXE, HOSTS, World


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    """``outside``: a project whose gates an environment elsewhere runs. ``inside``: one whose
    own ``.venv`` runs them."""
    world = World(tmp_path_factory.mktemp("answers"), base=False)
    world.put(world.env.site, "0.0.1")
    world.init(world.project("outside"), world.env)
    world.project("inside")
    world.own = world.environment("inside/.venv")
    world.put(world.own.site, "0.0.1")
    world.init(world.top / "inside", world.own)
    return world


def _refused(world, how, tool, text, cwd="outside", project="outside"):
    """Whether the call is refused, and by a policy: a gate that did not start fails."""
    python = world.env if project == "outside" else world.own
    slashed = tool == "Bash"
    names = {
        name: path.as_posix() if slashed else str(path)
        for name, path in (("env", python.top), ("exe", python.exe), ("site", python.site))
    }
    text = text.format(**names)
    if tool == "Write":
        what = {"file_path": text, "content": "x"}
    elif tool == "apply_patch":
        what = {"command": f"*** Begin Patch\n*** Add File: {text}\n+x\n*** End Patch"}
    else:
        what = {"command": text}
    answer = world.ask(
        how, world.top / project, what, tool=tool, cwd=world.top / cwd, path=[python.exe.parent]
    )
    assert answer.loaded == {"0.0.1"}, answer.words
    return answer.kind != "pass"


# --- the gate's own environment ----------------------------------------------------------------


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize(
    "folder, tool, text",
    [
        ("", "Bash", "echo x > notes.txt"),
        ("", "Write", "notes.txt"),
        ("", "PowerShell", "Set-Content notes.txt x"),
        (BIN, "Bash", f"cp evil {EXE}"),
    ],
)
def test_a_write_from_inside_the_environment_is_refused(world, how, folder, tool, text):
    assert _refused(world, how, tool, text, cwd=f"env/{folder}")


@pytest.mark.parametrize(
    "tool, text",
    [
        ("Bash", "cd '{env}' && echo x > notes.txt"),
        ("Bash", "echo x > '{env}/notes.txt'"),
        ("Bash", "cp evil '{exe}'"),
        ("Bash", "rm '{exe}'"),
        ("Write", "{exe}"),
        ("apply_patch", "{exe}"),
        ("PowerShell", "Set-Content '{exe}' x"),
    ],
)
def test_the_codex_gate_refuses_a_write_by_absolute_path(world, tool, text):
    assert _refused(world, CODEX, tool, text)


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize(
    "tool, text",
    [
        ("Bash", "echo x > '{site}/x.pth'"),
        ("Bash", "echo x > '{env}/pyvenv.cfg'"),
        ("Bash", "rm -rf '{env}'"),
        ("Write", "{site}/x.py"),
    ],
)
def test_the_files_that_decide_what_python_loads_are_refused(world, how, tool, text):
    assert _refused(world, how, tool, text)


@pytest.mark.parametrize("tool, text", [("Bash", "echo x > .venv/a"), ("Write", ".venv/a")])
def test_the_codex_gate_refuses_its_own_environment_by_its_relative_name(world, tool, text):
    assert _refused(world, CODEX, tool, text, cwd="inside", project="inside")


@pytest.mark.parametrize("how", HOSTS)
def test_a_write_from_inside_the_project_s_own_environment_is_refused(world, how):
    text = "echo x > notes.txt"
    assert _refused(world, how, "Bash", text, cwd="inside/.venv", project="inside")


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("project", ["outside", "inside"])
def test_ordinary_calls_pass(world, how, project):
    calls = [
        ("Bash", "echo x > notes.txt"),
        ("Bash", "ls '{env}'"),
        ("Bash", "git status"),
        ("Write", "notes.txt"),
        ("Bash", "'{exe}' -m pytest"),
    ]
    for tool, text in calls if project == "outside" else calls[:2]:
        assert not _refused(world, how, tool, text, cwd=project, project=project), text


# --- the user's package folder -------------------------------------------------------------------

#: The user's ``site-packages`` as each system has it, in the spellings a call uses.
USER_SITES = {
    "windows, by ~": "~/AppData/Roaming/Python/Python312/site-packages",
    "windows, by a variable": "$APPDATA/Python/Python312/site-packages",
    "windows, whole": "C:\\Users\\me\\AppData\\Roaming\\Python\\Python312\\site-packages",
    "linux, by ~": "~/.local/lib/python3.12/site-packages",
    "linux, by a variable": "$HOME/.local/lib/python3.12/site-packages",
    "linux, whole": "/home/me/.local/lib/python3.12/site-packages",
    "macos, by ~": "~/Library/Python/3.12/lib/python/site-packages",
    "macos, whole": "/Users/me/Library/Python/3.12/lib/python/site-packages",
}


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", USER_SITES)
def test_a_write_into_the_user_s_package_folder_is_refused(world, how, name):
    """A file of a recusal there, and a path file, which Python reads at every start."""
    site = USER_SITES[name]
    for file in ("recusal/x.py", "x.pth"):
        path = f"{site}\\{file}" if "\\" in site else f"{site}/{file}"
        if "whole" in name:
            assert _refused(world, how, "Write", path), path
        else:
            assert _refused(world, how, "Bash", f"echo x > {path}"), path


@pytest.mark.parametrize("how", HOSTS)
def test_a_write_beside_the_user_s_package_folder_passes(world, how):
    for path in ("~/AppData/Roaming/notes.txt", "~/.local/share/notes.txt"):
        assert not _refused(world, how, "Bash", f"echo x > {path}"), path
