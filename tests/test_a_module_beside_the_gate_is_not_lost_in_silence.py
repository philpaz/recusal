"""A gate whose own code imports what its start does not provide refuses every call, in words.

The start finds recusal and Python's own library, and nothing else: no file beside the gate, no
installed package. A rule kept in one of those is not in force, and where the gate catches the
failed import nothing would say so: the call would pass as if the rule had no objection. So the
start asks of the gate's own text what the repair asks of it, before any of it runs. The repair,
the start and ``doctor`` then say the same of one gate, and name the same import.

The gates are those ``init`` writes, with a person's lines in them, started by the command that is
registered for them. An import made of a text by ``exec``, ``eval`` or ``compile`` is not seen."""

import contextlib
import itertools
import json
import py_compile
import re
import shutil
import subprocess
from importlib.machinery import EXTENSION_SUFFIXES

import pytest
from released_gates import Made, files, gate_file, launcher, repair, write
from started_gates import ALL, CODEX, HOSTS, PASSES, POSIX, REFUSED, ROOT, World, refuses

from recusal import _gate_start

MAIN = 'if __name__ == "__main__":'
#: The line of each generated gate that imports the last thing it needs.
IMPORT = re.compile(r"(?m)^( *)from recusal\.settings import .*$")
#: The person's rule, in the policy that ``init`` wrote.
JOINED = """

_settings = policy


def policy(tool, tool_input):
    return [*_settings(tool, tool_input), *extra(tool, tool_input)]


"""
RULES = """\
from recusal import Finding


def extra(tool, tool_input):
    if "deploy production" in str(tool_input):
        return [Finding.fail("mine", severity="CRITICAL", message="ask a person to deploy")]
    return []
"""
NO_RULE = "def extra(tool, tool_input):\n    return []\n"
MINE = {"command": "deploy production"}
WORDS = "ask a person to deploy"
#: What stands beside each of these gates, whether it asks for one of them or not.
BESIDE = {"my_rules.py": RULES, "my_pack/__init__.py": "", "my_pack/deploy.py": RULES}


NUMBER = itertools.count()


def let_go(line, handler="except ImportError"):
    return f"{NO_RULE}\n\ntry:\n    {line}\n{handler}:\n    pass"


def in_the_rule(*lines):
    return "def extra(tool, tool_input):\n    " + "\n    ".join(lines)


FROM = "from my_rules import extra"
#: What a gate asks for and does not get: the import as it is named, and the person's lines.
ASKS = {
    "import a": ("my_rules", "import my_rules\n\nextra = my_rules.extra"),
    "from a import b": ("my_rules", FROM),
    "import a.b": ("my_pack.deploy", "import my_pack.deploy\n\nextra = my_pack.deploy.extra"),
    "from a.b import c": ("my_pack.deploy", "from my_pack.deploy import extra"),
    "in a try": ("my_rules", let_go(FROM)),
    "in a try, a bare except": ("my_rules", let_go(FROM, "except")),
    "in contextlib.suppress": (
        "my_rules",
        f"import contextlib\n\n\n{NO_RULE}\n\nwith contextlib.suppress(ImportError):\n    {FROM}",
    ),
    "in the rule": (
        "my_rules",
        in_the_rule("import my_rules", "return my_rules.extra(tool, tool_input)"),
    ),
    "in a function called for some calls": (
        "my_rules",
        in_the_rule(
            'if "production" in str(tool_input):',
            "    try:",
            "        import my_rules",
            "    except Exception:",
            "        return []",
            "    return my_rules.extra(tool, tool_input)",
            "return []",
        ),
    ),
    "in a class": (
        "my_rules",
        f"{NO_RULE}\n\nclass Rules:\n    try:\n        import my_rules\n"
        "    except ImportError:\n        my_rules = None",
    ),
    "under an if": ("my_rules", f"{NO_RULE}\n\nif __name__ == 'other':\n    import my_rules"),
    "relative": (".my_rules", let_go("from .my_rules import extra")),
    "nothing of the name is there": ("not_there", let_go("import not_there")),
    "an installed package": ("third_party", let_go("import third_party")),
    "__import__": ("__import__", let_go('extra = __import__("my_rules").extra')),
    "import_module": (
        "importlib",
        let_go('import importlib\n    extra = importlib.import_module("my_rules").extra'),
    ),
    "runpy": ("runpy", f"import runpy\n\n\n{NO_RULE}"),
    "pkgutil": ("pkgutil", f"import pkgutil\n\n\n{NO_RULE}"),
    "site": ("site", f"import site\n\n\n{NO_RULE}"),
}
#: What a gate may ask for.
GETS = {
    "the library": "import json\nimport xml.sax\nfrom urllib.parse import urlsplit",
    "recusal": "import recusal.deny_list\nfrom recusal import Finding",
    "the library's, not on this system": "try:\n    import pwd\nexcept ImportError:\n    pwd = None\n"
    "try:\n    import winreg\nexcept ImportError:\n    winreg = None",
    "the library's, of a later Python": "try:\n    import tomllib\nexcept ImportError:\n"
    "    tomllib = None",
    "a name that is only mentioned": '# import my_rules\nNOTE = """\nimport my_rules\n"""\nmy_pack = 1',
}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    made = World(tmp_path_factory.mktemp("world"), base=False)
    made.put(made.env.site, "0.0.1")
    made.put_mark(made.env.site / "third_party.py", "an installed package")
    return made


@pytest.fixture()
def project(world):
    """A project with the gates of both hosts, as ``init`` leaves them."""
    made = world.project(f"p{next(NUMBER)}")
    world.init(made, world.env)
    return made


def beside(world, project, how, texts):
    """Files beside the gate, each of which leaves its name in the log if it runs."""
    for name, text in texts.items():
        file = gate_file(project, how).parent / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"{world.mark(name)}\n{text}", encoding="utf-8")


def add(project, how, lines):
    """The person's lines, between the policy ``init`` wrote and what runs it."""
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    assert text.count(MAIN) == 1
    gate.write_text(text.replace(MAIN, lines + JOINED + MAIN), encoding="utf-8")


def with_rule(lines):
    return f"{lines}\n\n\n{NO_RULE}"


def cannot_start(answer, *names):
    """The exit code that blocks, on both hosts, and words that hold ``names``. The line of the
    registered command may stand beside them."""
    words = " ".join(answer.words.split())
    assert answer.kind == "refused" and not answer.marks, (answer.kind, answer.marks, words)
    assert "Traceback" not in words and "refus" in words, words
    for name in names:
        assert name in words, (name, words)


def judges(world, how, project, **kwargs):
    """The gate answers as it does without the person's lines."""
    clean = world.ask(how, project, PASSES, **kwargs)
    assert (clean.kind, clean.words, clean.marks) == ("pass", "", set()), clean
    own = world.ask(how, project, REFUSED, **kwargs)
    assert own.kind != "pass" and "[FAIL]" in own.words and not own.marks, own


# --- what the start does not provide ----------------------------------------------------------


@pytest.mark.parametrize("what", ASKS)
@pytest.mark.parametrize("how", ALL)
def test_a_gate_that_asks_for_it_refuses_every_call(world, project, how, what):
    """Also a call the rule has nothing to say about."""
    name, lines = ASKS[what]
    beside(world, project, how, BESIDE)
    add(project, how, lines)
    refuses(how, world.ask(how, project, PASSES), name)
    a_file = {"file_path": "a.py", "content": "x"}
    refuses(how, world.ask(how, project, a_file, tool="Write"), name)


@pytest.mark.parametrize("how", HOSTS)
def test_the_gate_itself_says_nothing_else(world, project, how):
    """The whole of its output, without the registered command around it."""
    add(project, how, let_go(FROM))
    event = {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(project)}
    event.update(tool_name="Bash", tool_input=PASSES, turn_id="t", model="m")
    ran = subprocess.run(
        [str(world.env.exe), "-I", "-S", "-u", str(gate_file(project, how))],
        input=json.dumps({**event, "permission_mode": "default"}),
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(project),
        env=world.variables(CLAUDE_PROJECT_DIR=project.as_posix()),
    )
    if how == CODEX:
        assert ran.returncode == 2 and "my_rules" in ran.stderr, ran
        return
    assert (ran.returncode, ran.stderr) == (0, ""), ran
    assert ran.stdout, "the call passes"
    said = json.loads(ran.stdout)
    reason = said["hookSpecificOutput"].pop("permissionDecisionReason")
    assert "my_rules" in reason
    decision = {"hookEventName": "PreToolUse", "permissionDecision": "deny"}
    assert said == {"hookSpecificOutput": decision}


@pytest.mark.parametrize("how", HOSTS)
def test_also_with_nothing_beside_the_gate(world, project, how):
    add(project, how, let_go(FROM))
    refuses(how, world.ask(how, project, MINE), "my_rules")


@pytest.mark.parametrize("how", HOSTS)
def test_also_among_the_imports_init_wrote(world, project, how):
    """In the Codex gate those stand in a ``try`` of its own."""
    gate = gate_file(project, how)
    text, count = IMPORT.subn(r"\g<0>\n\g<1>import my_rules", gate.read_text(encoding="utf-8"))
    assert count == 1
    gate.write_text(text, encoding="utf-8")
    refuses(how, world.ask(how, project, PASSES), "my_rules")


@pytest.mark.parametrize("what", ASKS)
@pytest.mark.parametrize("how", HOSTS)
def test_the_repair_and_doctor_name_the_same(world, project, how, what):
    """And leave the gate file byte for byte. ``doctor`` ends 0 for it, as before."""
    name, lines = ASKS[what]
    beside(world, project, how, BESIDE)
    add(project, how, lines)
    kept, name = files(project, how), re.escape(name)
    code, said = doctor(world, project, how)
    assert code == 0 and re.search(rf"\[(WARN|FAIL|ERROR)\s*\] [^\[]*it \w+ {name}\b", said), said
    ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
    said = ran.stdout + ran.stderr
    assert ran.returncode == 1 and re.search(rf"untouched: it \w+ {name}\b", said), said
    assert files(project, how) == kept


@pytest.mark.parametrize("what", GETS)
@pytest.mark.parametrize("how", HOSTS)
def test_what_a_gate_may_ask_for_is_right_for_all_three(world, project, how, what):
    beside(world, project, how, BESIDE)
    add(project, how, with_rule(GETS[what]))
    judges(world, how, project)
    code, said = doctor(world, project, how)
    assert code == 0 and "[ok ] gate_start" in said, said
    ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
    assert ran.returncode == 0 and "untouched: it" not in ran.stdout + ran.stderr, ran


# --- a library name that a file beside the gate bears --------------------------------------------

#: The person's rule in a file whose name is also one of the library's. The start up to 0.23.2
#: gave Claude Code's gate that file; this one gives it Python's own, which has no such rule.
TAKEN = "from secrets import extra"
#: What stands beside the gate, by its name.
BEARS = {
    "a file": "secrets.py",
    "a package": "secrets",
    "a compiled file": "secrets.pyc",
    "a file of machine code": f"secrets{EXTENSION_SUFFIXES[0]}",
}
#: What stands beside the gate, and the person's lines that import something of that name.
TAKES = {
    "secrets.py": in_the_rule("import secrets", "return secrets.extra(tool, tool_input)"),
    "xml": let_go("from xml.sax import extra"),
}


def bears(world, project, how, name, text=RULES):
    """``name`` beside the gate, with the rule in it and a mark for when it runs."""
    folder = gate_file(project, how).parent
    marked = f"{world.mark(name)}\n{text}"
    if name.endswith(".py"):
        (folder / name).write_text(marked, encoding="utf-8")
    elif name.endswith(".pyc"):
        source = project / "source.txt"
        source.write_text(marked, encoding="utf-8")
        py_compile.compile(str(source), cfile=str(folder / name), doraise=True)
    elif "." in name:
        (folder / name).write_bytes(b"not a program")
    else:
        (folder / name).mkdir()
        (folder / name / "__init__.py").write_text(marked, encoding="utf-8")


def names_both(said, name, taken):
    """The file or folder, and beside it the import."""
    assert name in said and taken in said.replace(name, "", 1), said


@pytest.mark.parametrize("what", BEARS)
@pytest.mark.parametrize("how", ALL)
def test_a_gate_whose_import_a_file_beside_it_bears_the_name_of_is_refused(
    world, project, how, what
):
    """The rule in it would be lost in silence."""
    bears(world, project, how, BEARS[what])
    add(project, how, let_go(TAKEN))
    for call in (PASSES, MINE):
        answer = world.ask(how, project, call)
        refuses(how, answer, "secrets")
        names_both(answer.words, BEARS[what], "secrets")


@pytest.mark.parametrize("name", TAKES)
@pytest.mark.parametrize("how", HOSTS)
def test_wherever_the_import_stands_and_by_its_first_name(world, project, how, name):
    bears(world, project, how, name)
    top = name.split(".")[0]
    add(project, how, TAKES[name])
    answer = world.ask(how, project, PASSES)
    refuses(how, answer, top)
    names_both(answer.words, name, top)


@pytest.mark.parametrize("what", BEARS)
@pytest.mark.parametrize("how", HOSTS)
def test_the_repair_doctor_and_init_name_that_file_too(world, project, how, what):
    bears(world, project, how, BEARS[what])
    add(project, how, let_go(TAKEN))
    kept = files(project, how)
    code, said = doctor(world, project, how)
    found = re.search(r"\[(?:WARN|FAIL|ERROR)\s*\] gate_start(.*)", said)
    assert code == 0 and found, said
    names_both(found.group(1), BEARS[what], "secrets")
    ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
    said = ran.stdout + ran.stderr
    assert ran.returncode == 1 and "untouched" in said, said
    names_both(said, BEARS[what], "secrets")
    names_both(recusal(world, project, how, "init")[1], BEARS[what], "secrets")
    assert files(project, how) == kept


@pytest.mark.parametrize("how", HOSTS)
def test_the_repair_leaves_an_older_gate_beside_such_a_file(world, how):
    """Claude Code's still has the rule on the start it has, and would lose it on the new one."""
    project = world.project(f"older, a library name {HOSTS.index(how)}")
    name = "0_23_2_codex_deny_list" if how == CODEX else "0_23_2_claude_deny_list"
    write(world, project, Made(how, name, ((MAIN, let_go(TAKEN) + JOINED + MAIN),)))
    (gate_file(project, how).parent / "secrets.py").write_text(RULES, encoding="utf-8")
    kept = gate_file(project, how).read_bytes()
    if how != CODEX:
        assert WORDS in world.ask(how, project, MINE).words, "the set-up"
    ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
    assert gate_file(project, how).read_bytes() == kept, ran
    names_both(ran.stdout + ran.stderr, "secrets.py", "secrets")
    if how != CODEX:
        assert WORDS in world.ask(launcher(project, how), project, MINE).words


@pytest.mark.parametrize(
    "names",
    [[], ["pickle.py", "xml", "tarfile.pyc"], ["secrets.txt", "secrets.json", "my_secrets.py"]],
    ids=["nothing beside it", "names it does not import", "files that are no module of the name"],
)
@pytest.mark.parametrize("how", HOSTS)
def test_the_same_import_passes_beside(world, project, how, names):
    for name in names:
        if name.endswith((".txt", ".json")):
            (gate_file(project, how).parent / name).write_text(RULES, encoding="utf-8")
        else:
            bears(world, project, how, name)
    add(project, how, let_go(TAKEN))
    judges(world, how, project)
    code, said = doctor(world, project, how)
    assert code == 0 and "[ok ] gate_start" in said, said


@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_beside_the_gate_never_runs(world, project, how):
    beside(
        world,
        project,
        how,
        {"recusal.py": "", "recusal/__init__.py": "", "recusal/deny_list.py": ""},
    )
    answer = world.ask(how, project, REFUSED)
    assert answer.kind != "pass" and not answer.marks, answer


@pytest.mark.parametrize("name, line", [("recusal.py", "recusal"), ("recusal", "recusal.mine")])
@pytest.mark.parametrize("how", HOSTS)
def test_a_name_the_gate_imports_from_a_recusal_beside_it_is_not_lost(
    world, project, how, name, line
):
    """The start loads the installed one, which has no such name."""
    bears(world, project, how, name)
    if name == "recusal":
        (gate_file(project, how).parent / name / "mine.py").write_text(RULES, encoding="utf-8")
    add(project, how, let_go(f"from {line} import extra"))
    for call in (PASSES, MINE):
        answer = world.ask(how, project, call)
        refuses(how, answer, "recusal")
        assert f"{name}{'' if '.' in name else '/'} stands beside it" in answer.words, answer.words


def test_the_repair_leaves_a_gate_with_a_whole_recusal_beside_it(world):
    """0.23.2's start gave Claude Code's gate that package, and the gate keeps it."""
    project, how = world.project("older, a recusal beside it"), POSIX
    write(world, project, Made(how, "0_23_2_claude_deny_list"))
    folder = gate_file(project, how).parent / "recusal"
    shutil.copytree(str(ROOT / "recusal"), str(folder))
    kept = gate_file(project, how).read_bytes()
    before = world.ask(launcher(project, how), project, REFUSED)
    assert before.kind != "pass" and "[FAIL]" in before.words, "the set-up"
    ran = repair(world, project)
    assert gate_file(project, how).read_bytes() == kept, ran.stdout + ran.stderr
    names_both(ran.stdout + ran.stderr, "recusal/ stands beside it", "it imports recusal")
    after = world.ask(launcher(project, how), project, REFUSED)
    assert (after.kind, after.words) == (before.kind, before.words)


def first(how):
    return "python3" if how == POSIX else "py"


@pytest.mark.parametrize("what", ["from a import b", "in a try"])
@pytest.mark.parametrize("how", [how for how in ALL if how != CODEX])
def test_the_launcher_goes_to_no_other_interpreter(world, project, how, what):
    """Another one might let the call through. The first is looked at and run, and no more."""
    name, lines = ASKS[what]
    add(project, how, lines)
    exe = world.env.exe
    shims = world.shims(f"shims {project.name}", how, python3=exe, python=exe, py=exe)
    answer = world.ask(how, project, PASSES, path=[shims])
    assert [start[0] for start in world.started()] == [first(how)] * 2
    refuses(how, answer, name)


def look(world, project, how):
    return subprocess.run(
        [str(world.env.exe), "-I", "-S", "-u", str(gate_file(project, how)), _gate_start.ASK],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(project),
        env=world.variables(),
    )


@pytest.mark.parametrize("how", HOSTS)
def test_the_look_answers_as_before(world, project, how):
    """It says whether the interpreter has a recusal, by its exit code alone."""
    beside(world, project, how, BESIDE)
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    world.forget()
    for what in ASKS:
        gate.write_text(text, encoding="utf-8")
        add(project, how, ASKS[what][1])
        ran = look(world, project, how)
        assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", ""), what
    assert not world.log.exists()


# --- a question that cannot be asked --------------------------------------------------------------


def run_from_memory(world, project, how):
    """The gate's code as Python already holds it, whatever is on the disk by then."""
    gate = gate_file(project, how)
    held = project / "held.py.txt"
    held.write_bytes(gate.read_bytes())
    code = "import sys; held, gate = sys.argv[1:]; sys.argv = [gate]; "
    code += "code = compile(open(held, encoding='utf-8').read(), gate, 'exec'); "
    code += "exec(code, {'__name__': '__main__', '__file__': gate})"

    def run():
        event = {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(project)}
        event.update(tool_name="Bash", tool_input=PASSES, turn_id="t", model="m")
        return subprocess.run(
            [str(world.env.exe), "-I", "-S", "-u", "-c", code, str(held), str(gate)],
            input=json.dumps({**event, "permission_mode": "default"}),
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(project),
            env=world.variables(CLAUDE_PROJECT_DIR=project.as_posix()),
        )

    return run


@pytest.mark.parametrize("now", ["it is gone", "it does not parse", "it is not UTF-8"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_file_that_cannot_be_read_again_refuses(world, project, how, now):
    run, gate = run_from_memory(world, project, how), gate_file(project, how)
    ran = run()
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", ""), "the set-up"
    if now == "it is gone":
        gate.unlink()
    elif now == "it does not parse":
        gate.write_text(gate.read_text(encoding="utf-8") + "\ndef (\n", encoding="utf-8")
    else:
        gate.write_bytes(gate.read_bytes() + b"# \xff\n")
    ran = run()
    assert ran.returncode == 2 and "refus" in ran.stderr, ran
    assert "Traceback" not in ran.stderr, ran.stderr


@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_file_in_another_encoding_refuses(world, project, how):
    """Python reads it by the line that names the encoding; the start and the repair do not."""
    gate = gate_file(project, how)
    text = gate.read_text(encoding="utf-8")
    text = text.replace("\n", "\n# -*- coding: latin-1 -*-\n", 1)
    text = text.replace(MAIN, 'NAME = "caf\u00e9"\n\n' + MAIN)
    gate.write_bytes(text.encode("latin-1"))
    cannot_start(world.ask(how, project, PASSES), "UTF-8")


@pytest.mark.parametrize("line", ["def (", "from __future__ import annotations"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_python_itself_does_not_take_is_refused(world, project, how, line):
    """No line of such a file runs, the start's neither: the words are Python's and the
    registered command's."""
    add(project, how, f"{line}\n{NO_RULE}")
    assert world.ask(how, project, PASSES).kind == "refused"


#: What the recusal that is loaded may have in the place of the question.
OLDER, RAISES = "an older one, without it", "one where it raises"
OTHERS = {
    OLDER: "\n\ndel _cannot_take\n",
    RAISES: "\n\ndef _cannot_take(*a, **k):\n    raise RuntimeError('made to fail')\n",
}


@pytest.mark.parametrize("other", OTHERS)
@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_that_cannot_be_asked_refuses(world, project, how, other):
    """A gate that imports nothing of the person's, too: it is not known then."""
    module = world.env.site / "recusal" / "_gate_start.py"
    kept = module.read_bytes()
    module.write_bytes(kept + OTHERS[other].encode("utf-8"))
    try:
        cannot_start(world.ask(how, project, PASSES))
    finally:
        module.write_bytes(kept)
    judges(world, how, project)


def test_the_plugin_s_gate_passes_with_a_module_beside_it(world, tmp_path):
    plugin = tmp_path / "plugin"
    shutil.copytree(str(ROOT / "claude-plugin"), str(plugin))
    gate = plugin / "scripts" / "recusal_gate.py"
    world.put_mark(gate.parent / "my_rules.py", "my_rules")
    world.forget()
    ran = subprocess.run(
        [str(world.env.exe), "-I", "-S", "-u", str(gate)],
        input=json.dumps({"tool_name": "Bash", "tool_input": PASSES, "cwd": str(tmp_path)}),
        capture_output=True,
        text=True,
        timeout=60,
        env=world.variables(),
    )
    assert (ran.returncode, ran.stdout, ran.stderr) == (0, "", "")
    assert not world.log.exists()


# --- how Codex's start ends --------------------------------------------------------------------------


@contextlib.contextmanager
def changed(world, *without, more=""):
    """The environment's recusal without some of its folders, or with ``more`` where it loads."""
    site = world.env.site
    init = site / "recusal" / "__init__.py"
    kept = init.read_bytes()
    init.write_bytes(more.encode("utf-8") + kept)
    for name in without:
        (site / name).rename(site / f"{name} aside")
    try:
        yield
    finally:
        for name in without:
            (site / f"{name} aside").rename(site / name)
        init.write_bytes(kept)


@contextlib.contextmanager
def asking(world, other):
    module = world.env.site / "recusal" / "_gate_start.py"
    kept = module.read_bytes()
    module.write_bytes(kept + other.encode("utf-8"))
    try:
        yield
    finally:
        module.write_bytes(kept)


INFO = "recusal-0.0.1.dist-info"
ENDS_0 = """

def _cannot_take(*a, **k):
    raise SystemExit(0)
"""
#: Every kind of refusal the start gives: the gate's own lines, or what is wrong around it.
KINDS = {
    "an import that is not provided": let_go(FROM),
    "an import by a name in a text": ASKS["__import__"][1],
    "a name of the site module's": f"{NO_RULE}\n\nif __name__ == 'other':\n    exit()",
    "an import whose name a file beside it bears": let_go(TAKEN),
    "the gate file is gone": lambda world, gate: gate.unlink(),
    "the gate file does not parse": lambda world, gate: gate.write_text("def (", encoding="utf-8"),
    "the gate file is not UTF-8": lambda world, gate: gate.write_bytes(b"# \xff\n"),
    "a recusal without the question": lambda world, gate: asking(world, OTHERS[OLDER]),
    "the question raises": lambda world, gate: asking(world, OTHERS[RAISES]),
    "the question ends with 0": lambda world, gate: asking(world, ENDS_0),
    "no recusal": lambda world, gate: changed(world, "recusal", INFO),
    "an editable recusal": lambda world, gate: changed(world, "recusal"),
    "a recusal that does not load": lambda world, gate: changed(world, more="1 / 0\n"),
    "a recusal that ends with 0": lambda world, gate: changed(world, more="raise SystemExit(0)\n"),
}


@pytest.mark.parametrize("kind", KINDS)
def test_a_codex_start_never_ends_0_on_a_refusal(world, project, kind):
    """Codex runs the call on a 0 with whatever is on the output, Claude Code's answer too."""
    what = KINDS[kind]
    if isinstance(what, str):
        if kind.endswith("bears"):
            bears(world, project, CODEX, "secrets.py")
        add(project, CODEX, what)
    run = run_from_memory(world, project, CODEX)
    around = None if isinstance(what, str) else what(world, gate_file(project, CODEX))
    with around if hasattr(around, "__enter__") else contextlib.nullcontext():
        ran = run()
    assert (ran.returncode, ran.stdout) == (2, ""), ran
    assert "refus" in ran.stderr and "Traceback" not in ran.stderr, ran.stderr
    ran = run() if around is not None and hasattr(around, "__enter__") else None
    assert ran is None or (ran.returncode, ran.stderr) == (0, ""), "put back"


# --- init, doctor and the repair --------------------------------------------------------------


def recusal(world, project, how, command):
    ran = subprocess.run(
        [str(world.env.exe), "-m", "recusal", command, "--dir", str(project)]
        + (["--host", "codex"] if how == CODEX else []),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
        cwd=str(project),
        env=world.variables([world.env.exe.parent]),
    )
    return ran.returncode, " ".join((ran.stdout + ran.stderr).split())


def doctor(world, project, how):
    return recusal(world, project, how, "doctor")


@pytest.mark.parametrize("what", ["from a import b", "in a try"])
@pytest.mark.parametrize("how", HOSTS)
def test_init_leaves_the_gate_and_names_the_import(world, project, how, what):
    name, lines = ASKS[what]
    beside(world, project, how, BESIDE)
    add(project, how, lines)
    kept = files(project, how)
    _, said = recusal(world, project, how, "init")
    assert files(project, how) == kept
    assert name in said, said


@pytest.mark.parametrize("command", ["init", "the repair"])
@pytest.mark.parametrize("how", HOSTS)
def test_an_older_gate_is_left_with_what_it_had(world, how, command):
    """0.23.2's own start finds the module for Claude Code, and the gate stays on that start. For
    Codex it never did, and nothing here changes that."""
    project = world.project(f"older {command} {HOSTS.index(how)}")
    name = "0_23_2_codex_deny_list" if how == CODEX else "0_23_2_claude_deny_list"
    write(world, project, Made(how, name, ((MAIN, FROM + JOINED + MAIN),)))
    (gate_file(project, how).parent / "my_rules.py").write_text(RULES, encoding="utf-8")
    kept = files(project, how)
    if command == "init":
        _, said = recusal(world, project, how, "init")
    else:
        ran = repair(world, project, *(["--host", "codex"] if how == CODEX else []))
        said = ran.stdout + ran.stderr
        assert "my_rules" in said, said
    gate = str(gate_file(project, how).relative_to(project))
    assert files(project, how)[gate] == kept[gate], said
    if how == CODEX:
        return
    now = launcher(project, how)
    clean, mine = (world.ask(now, project, call) for call in (PASSES, MINE))
    assert clean.kind == "pass" and mine.kind != "pass", (said, clean, mine)
    assert WORDS in mine.words, (said, mine)
