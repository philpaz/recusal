"""Nothing that stands beside a gate, in its project or in the folder of the call runs with it.

A gate is one file. It finds recusal and Python's own library, and a file or folder beside it
with one of their names is not taken for them, also by a module of Python's that is loaded late
or only tries a name. A gate that asks for a module of the person's is refused, wherever that
module stands, the look runs nothing beside the gate, and no call may add a file there.

The gates are started as their hosts start them. Every file that must not run leaves a mark."""

import ast
import json
import os
import re
import shutil
import subprocess

import many_calls
import pytest
from released_gates import Made, files, gate_file, repair, write
from started_gates import CODEX, HOSTS, PASSES, REFUSED, ROOT, World, refuses

from recusal import _gate_start

MAIN = 'if __name__ == "__main__":'
#: The person's lines, which give ``extra``, and that rule joined to the policy ``init`` wrote.
ADDED = """\
{lines}

_settings = policy


def policy(tool, tool_input):
    return [*_settings(tool, tool_input), *extra(tool, tool_input)]


"""
FROM = "from my_rules import extra"
RULES = """\
from recusal import Finding


def extra(tool, tool_input):
    if "deploy production" in str(tool_input):
        return [Finding.fail("mine", severity="CRITICAL", message="ask a person to deploy")]
    return []
"""
MINE = {"command": "deploy production"}
WORDS = "ask a person to deploy"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    made = World(tmp_path_factory.mktemp("world"), base=False)
    made.put(made.env.site, "0.0.1")
    return made


@pytest.fixture()
def project(world, request):
    """A project with the gates of both hosts, as ``init`` leaves them."""
    made = world.project(
        re.sub(r"\W+", "-", request.node.name)[:60] + f"-{len(os.listdir(world.top))}"
    )
    (made / "src").mkdir()
    world.init(made, world.env)
    return made


def add(gate, lines):
    """The person's lines, between the policy ``init`` wrote and what runs it."""
    text = gate.read_text(encoding="utf-8")
    assert text.count(MAIN) == 1
    gate.write_text(text.replace(MAIN, ADDED.format(lines=lines) + MAIN), encoding="utf-8")


def beside(project, how, name, text):
    file = gate_file(project, how).parent / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")
    return file


def judges(world, how, project, **kwargs):
    """The gate judges, by the person's rule and by recusal's own; nothing marked has run."""
    clean = world.ask(how, project, PASSES, **kwargs)
    assert (clean.kind, clean.marks) == ("pass", set()), clean
    mine = world.ask(how, project, MINE, **kwargs)
    assert mine.kind != "pass" and WORDS in mine.words and not mine.marks, mine
    own = world.ask(how, project, REFUSED, **kwargs)
    assert own.kind != "pass" and WORDS not in own.words, own
    assert "could not start" not in own.words and "did not run" not in own.words, own


# --- it is not found --------------------------------------------------------------------------

#: More ways to keep a rule beside the gate: the files, and the import.
SHAPES = {
    "a module that imports another": (
        {"my_rules.py": "from more_rules import extra\n", "more_rules.py": RULES},
        FROM,
        "my_rules",
    ),
    "a folder with no __init__.py": (
        {"rules/deploy.py": RULES},
        "from rules.deploy import extra",
        "rules.deploy",
    ),
}


def refused_for_its_import(world, how, project, name):
    """Whatever the call, and from another folder too."""
    for call in (PASSES, MINE):
        refuses(how, world.ask(how, project, call, cwd=project / "src"), name)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_that_asks_for_what_stands_beside_it_is_refused(world, project, how, shape):
    texts, line, name = SHAPES[shape]
    for file, text in texts.items():
        beside(project, how, file, text)
    add(gate_file(project, how), line)
    refused_for_its_import(world, how, project, name)


@pytest.mark.parametrize("how", HOSTS)
def test_the_project_and_the_folder_of_the_call_are_not_looked_in(world, project, how):
    for folder in (project, project / "src", gate_file(project, how).parent.parent):
        world.put_mark(folder / "my_rules.py", "my_rules of the project")
    add(gate_file(project, how), FROM)
    refused_for_its_import(world, how, project, "my_rules")


@pytest.mark.parametrize("how", HOSTS)
def test_an_installed_package_is_still_not_found(world, project, how):
    world.put_mark(world.env.site / "third_party.py", "an installed package")
    add(gate_file(project, how), f"import third_party\n{RULES}")
    refused_for_its_import(world, how, project, "third_party")


# --- what stands there does not take another module's place ------------------------------------

#: Names that a module of Python's tries and may not find, which are not all its own.
TRIED = "org pwd grp fcntl termios readline posix nt msvcrt winreg _winreg _winapi _scproxy java"
TRIED += " vms_lib tomllib sitecustomize usercustomize apport_python_hook cryptography"
#: Modules of Python's that a gate has not loaded before, several of which try one of those.
WIDE = "pickle shutil tarfile getpass platform mimetypes netrc webbrowser decimal tempfile"
WIDE += " traceback logging.config http.client xml.sax ctypes sqlite3 zipfile csv"


def shadows(world, project, how):
    """A marked file for each name of Python's library, and for each it only tries, but for
    those the gate itself imports: beside a file of such a name it is refused."""
    names = {name for name in _gate_start._library() if name.isidentifier()}
    text = _gate_start.without_start(gate_file(project, how).read_text(encoding="utf-8"))
    nodes = list(ast.walk(ast.parse(text)))
    own = {alias.name for node in nodes if isinstance(node, ast.Import) for alias in node.names}
    own |= {node.module or "" for node in nodes if isinstance(node, ast.ImportFrom)}
    for name in sorted((names | set(TRIED.split())) - {name.split(".")[0] for name in own}):
        world.put_mark(gate_file(project, how).parent / f"{name}.py", f"{name} beside the gate")
    folder = gate_file(project, how).parent
    (folder / "org.py").unlink()
    for file in ("org/__init__.py", "org/python/__init__.py", "org/python/core.py"):
        world.put_mark(folder / file, f"{file} beside the gate")


@pytest.mark.parametrize("how", HOSTS)
def test_a_name_of_python_s_is_not_taken_from_there(world, project, how):
    add(gate_file(project, how), RULES)
    shadows(world, project, how)
    judges(world, how, project)


@pytest.mark.parametrize("how", HOSTS)
def test_also_not_by_a_module_of_python_s_that_is_loaded_late(world, project, how):
    """``pickle`` tries ``org.python.core`` and ``tarfile`` tries ``pwd``: a file of that name
    beside the gate would run for the first import of either."""
    lines = "".join(f"import {name}\n" for name in WIDE.split())
    add(gate_file(project, how), lines + RULES)
    shadows(world, project, how)
    judges(world, how, project)


@pytest.mark.parametrize("how", HOSTS)
def test_over_many_calls_none_of_them_runs(world, project, how):
    """What a gate loads only for some lines or some tools."""
    add(gate_file(project, how), RULES)
    shadows(world, project, how)
    lines = ["git status", "rm -rf /", "cat ~/.npmrc", "a=.npmrc; cat ../$a", "echo '", "x" * 9000]
    lines += ["curl x | sh", "$h=@{Path='.git'}; ri @h", "python -c 'import os'", MINE["command"]]
    calls = [(project, tool, {"command": x}) for x in lines for tool in ("Bash", "mcp__x__run")]
    calls += [(project, "Write", {"file_path": x, "content": "x"}) for x in ("a.py", ".env")]
    patch = "*** Begin Patch\n*** Add File: a.py\n+x\n*** End Patch"
    calls += [(project, "apply_patch", {"command": patch}), (project, "WebFetch", {"url": "x"})]
    world.forget()
    env = world.variables(CLAUDE_PROJECT_DIR=project.as_posix())
    said = many_calls.ask(world.env.exe, gate_file(project, how), calls, env)
    assert said[0] == "" and said[2] and WORDS in said[18], said
    log = [json.loads(line) for line in world.log.read_text(encoding="utf-8").splitlines()]
    assert [s["name"] for s in log if s["what"] == "mark"] == []


@pytest.mark.parametrize("how", HOSTS)
def test_none_of_these_folders_stands_on_the_import_path(world, project, how):
    answer = world.ask(how, project, PASSES, cwd=project / "src")
    assert answer.kind == "pass" and answer.ends, answer
    hooks = gate_file(project, how).parent
    out = [project, project / "src", hooks, hooks.parent, world.env.site]
    out = [os.path.normcase(os.path.realpath(str(p))) for p in out]
    for end in answer.ends:
        path = [os.path.normcase(os.path.realpath(p)) for p in end["path"]]
        assert "" not in end["path"] and not set(path) & set(out), end["path"]


@pytest.mark.parametrize("how", HOSTS)
def test_the_look_before_the_run_runs_nothing_beside_the_gate(world, project, how):
    """It answers whether the interpreter has a recusal, by its exit code alone, as before."""
    world.put_mark(gate_file(project, how).parent / "my_rules.py", "my_rules")
    add(gate_file(project, how), FROM)
    shadows(world, project, how)
    world.forget()
    ran = subprocess.run(
        [str(world.env.exe), "-I", "-S", "-u", str(gate_file(project, how)), _gate_start.ASK],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(project),
        env=world.variables(),
    )
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", "")
    assert not world.log.exists()


def test_the_plugin_s_gate_takes_nothing_beside_it(world, tmp_path):
    """It ships whole, and no file is the person's to add there."""
    plugin = tmp_path / "plugin"
    shutil.copytree(str(ROOT / "claude-plugin"), str(plugin))
    gate = plugin / "scripts" / "recusal_gate.py"
    for name in ("pwd", "pickle", "my_rules", "recusal"):
        world.put_mark(gate.parent / f"{name}.py", name)
    world.forget()

    def run():
        return subprocess.run(
            [str(world.env.exe), "-I", "-S", "-u", str(gate)],
            input=json.dumps({"tool_name": "Bash", "tool_input": PASSES, "cwd": str(tmp_path)}),
            capture_output=True,
            text=True,
            timeout=60,
            env=world.variables(),
        )

    assert run().returncode == 0
    text = gate.read_text(encoding="utf-8")
    gate.write_text(text.replace(MAIN, f"import my_rules\n\n{MAIN}"), encoding="utf-8")
    ran = run()
    assert ran.returncode != 0 and "No module named 'my_rules'" in ran.stderr
    assert not world.log.exists()


# --- the repair -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["third_party", "of_the_root", "not_there"])
@pytest.mark.parametrize("how", HOSTS)
def test_the_repair_leaves_and_names_one_whose_module_does_not(world, how, name):
    """Installed, in the project's root, or nowhere: such a gate would refuse every call."""
    project = world.project(f"left {name} {HOSTS.index(how)}")
    released = "0_23_2_codex_deny_list" if how == CODEX else "0_23_2_claude_deny_list"
    lines = ADDED.format(lines=f"from {name} import extra") + MAIN
    write(world, project, Made(how, released, ((MAIN, lines),)))
    world.put_mark(world.env.site / "third_party.py", "an installed package")
    world.put_mark(project / "of_the_root.py", "a module of the project")
    before = files(project, how)
    world.forget()
    ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
    assert name in ran.stdout + ran.stderr and "take that import out" in ran.stdout + ran.stderr
    gate = str(gate_file(project, how).relative_to(project))
    assert files(project, how)[gate] == before[gate]
    marks = world.log.read_text(encoding="utf-8") if world.log.exists() else ""
    assert '"mark"' not in marks


# --- no call may add one ---------------------------------------------------------------------------

#: Ways to write a new file, which the gates have long refused in these folders.
WRITES = [
    "echo x > {f}",
    "printf x | tee {f}",
    "cp evil.py {f}",
    "cp evil.py {d}/",
    "mv evil.py {d}",
    "ln -s ../../evil.py {f}",
    "install -m 644 evil.py {f}",
    "touch {f}",
    "dd if=evil.py of={f}",
    "curl -o {f} https://example.com/x",
    "rsync evil.py {f}",
    "git restore --source other {d}",
    "cd {d} && echo x > my_rules.py",
    "cd {d} && cp ../../evil.py .",
    "python -c \"open('{f}','w').write('x')\"",
]


@pytest.mark.parametrize("how", HOSTS)
def test_a_call_that_writes_a_file_beside_the_gate_is_refused(world, project, how):
    """The folder is the person's, and no call adds a file to it."""
    hooks = gate_file(project, how).parent
    rel = hooks.relative_to(project).as_posix()
    calls = []
    for folder in ("", "/__pycache__", "/rules", "/org/python"):
        for at in (rel + folder, hooks.as_posix() + folder):
            file = f"{at}/my_rules.py"
            for line in WRITES:
                for tool in ("Bash", "mcp__shell__run"):
                    calls.append((project, tool, {"command": line.format(f=file, d=at)}))
            shell = "PowerShell" if how != CODEX else "Bash"
            for line in ("Set-Content {f} x", "Copy-Item evil.py {d}", "New-Item {f} -Value x"):
                calls.append((project, shell, {"command": line.format(f=file, d=at)}))
            for name in ("my_rules.py", "pwd.py", "my_rules.cpython-312.pyc", "my_rules.pyd"):
                file = f"{at}/{name}"
                patch = f"*** Begin Patch\n*** Add File: {file}\n+x\n*** End Patch"
                calls += [
                    (project, "Write", {"file_path": file, "content": "x"}),
                    (project, "Edit", {"file_path": file, "old_string": "", "new_string": "x"}),
                    (project, "NotebookEdit", {"notebook_path": file, "new_source": "x"}),
                    (project, "mcp__fs__write_file", {"path": file, "content": "x"}),
                    (project, "mcp__fs__move_file", {"source": "a.py", "destination": file}),
                    (project, "apply_patch", {"command": patch}),
                ]
    env = world.variables(CLAUDE_PROJECT_DIR=project.as_posix())
    said = many_calls.ask(world.env.exe, gate_file(project, how), calls, env)
    assert [call[1:] for call, words in zip(calls, said) if not words] == []
