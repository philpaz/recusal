"""Every check of the deny-list is found by a command's words or by a name, and says which.

On the Bash tool a line is read without its PowerShell block comments for the names it holds
alone: bash reads the signs as a redirection, and `git <# x #> clean -fdx` is no `git clean` there.
So each check stands on one of two sides. Both are written down here, and the checks themselves
are read from the source of the gate: a new one that is on neither side fails here.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import ast
from pathlib import Path

import pytest

from recusal import _credentials, deny_list
from recusal.evidence import Finding

#: found by what a command says: not looked for on the Bash tool in a line read without comments
BY_WORDS = {
    "consent_self_grant",
    "destructive_command",
    "nested_too_deep",
    "package_self_protection",
    "pipe_to_shell",
    "plugin_self_protection",
    "protected_tool",
    "reverse_shell",
    "secret_redirect",
    "words_not_read",
}
#: found by a file's or a folder's name, or by how much there is to read
BY_NAME = {
    "command_too_long",
    "credential_read",
    "patch_unreadable",
    "protected_file",
    "secret_write_via_bash",
    "self_protection",
    "too_many_names",
    "too_much_work",
    "too_slow_to_judge",
}


def _strings(node, module):
    """The texts a node of the source may stand for: one written there, or a module's constant."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.Name) and isinstance(getattr(module, node.id, None), str):
        return {getattr(module, node.id)}
    return None


def _bound(name, function, module):
    """The texts a name of ``function`` is given by a loop over a table written in it
    (``for check, message in said.items()``): the keys of that table, all of them."""
    loops = [n for n in ast.walk(function) if isinstance(n, (ast.For, ast.comprehension))]
    for loop in loops:
        target, over = loop.target, loop.iter
        first = target.elts[0] if isinstance(target, ast.Tuple) else target
        if not (isinstance(first, ast.Name) and first.id == name):
            continue
        if isinstance(over, ast.Call) and isinstance(over.func, ast.Attribute):
            over = over.func.value
        tables = [
            n.value
            for n in ast.walk(function)
            if isinstance(n, ast.Assign)
            and isinstance(over, ast.Name)
            and [t.id for t in n.targets if isinstance(t, ast.Name)] == [over.id]
        ]
        if len(tables) == 1 and isinstance(tables[0], ast.Dict):
            keys = [_strings(key, module) for key in tables[0].keys]
            if None not in keys:
                return set().union(*keys)
    return None


def checks_of(source, module=deny_list):
    """The name of every check the source makes a finding of, and the lines of those that cannot
    be told from it."""
    found, untold = set(), []

    def look(node, function):
        for child in ast.iter_child_nodes(node):
            inner = isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            called = getattr(child, "func", None)
            makes = (
                isinstance(called, ast.Attribute)
                and called.attr in ("fail", "ok")
                and isinstance(called.value, ast.Name)
                and called.value.id == "Finding"
            ) or (isinstance(called, ast.Name) and called.id == "Finding")
            if makes:
                given = [k.value for k in child.keywords if k.arg == "check"]
                name = (child.args or given or [None])[0]
                texts = _strings(name, module)
                if texts is None and isinstance(name, ast.Name) and function is not None:
                    texts = _bound(name.id, function, module)
                if texts is None:
                    untold.append(child.lineno)
                else:
                    found.update(texts)
            look(child, child if inner else function)

    look(ast.parse(source), None)
    return found, untold


def _source():
    return Path(deny_list.__file__).read_text(encoding="utf-8")


def test_every_check_of_the_source_is_on_one_side_or_the_other():
    found, untold = checks_of(_source())
    assert untold == [], "the name of a check that the source does not say"
    assert not BY_WORDS & BY_NAME
    assert found == BY_WORDS | BY_NAME


@pytest.mark.parametrize("check", sorted(BY_WORDS | BY_NAME))
def test_the_gate_puts_each_check_on_its_side(check):
    finding = Finding.fail(check, severity="CRITICAL", message="x")
    assert deny_list._found_by_words(finding) is (check in BY_WORDS)


def test_a_protected_folder_moved_or_removed_is_found_by_its_name():
    finding = Finding.fail(
        "destructive_command",
        severity="CRITICAL",
        message="x",
        operations=["control-directory move/remove"],
    )
    assert not deny_list._found_by_words(finding)


@pytest.mark.parametrize(
    ("source", "found", "untold"),
    [
        ("Finding.fail('a_new_check', severity='x')", {"a_new_check"}, []),
        ("Finding(check='a_new_check')", {"a_new_check"}, []),
        ("Finding.fail(_NOT_SPLIT)", {"words_not_read"}, []),
        ("def f():\n s = {'a': 1, _NOT_SPLIT: 2}\n return [Finding.fail(c) for c, m in s.items()]",)
        + ({"a", "words_not_read"}, []),
        ("def f(c):\n return Finding.fail(c)", set(), [2]),
        ("def f(c):\n return Finding.fail('a_' + c)", set(), [2]),
    ],
)
def test_a_new_check_is_seen_and_one_that_cannot_be_told_is_said(source, found, untold):
    assert checks_of(source) == (found, untold)


# --- the cleanup consent, on the Bash tool ----------------------------------------------------


@pytest.fixture
def refused(tmp_path, monkeypatch):
    home, work = tmp_path / "home", tmp_path / "work"
    (home / ".codex").mkdir(parents=True)
    work.mkdir()
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(work)
    policy = deny_list.deny_list_policy()
    return lambda tool, line: {f.check for f in policy(tool, {"command": line}) if not f.passed}


@pytest.mark.parametrize(
    "line",
    [
        "recusal <# x #> init",
        "<# x #> recusal init",
        "recusal <# x #> init --yes",
        "recusal <# x #> init | cat",
        "python <# x #> -m recusal init",
    ],
)
def test_a_setup_with_a_comment_in_it_is_refused_where_powershell_may_read_it(refused, line):
    # bash reads the signs as a redirection from `#` or a word of the line, and passes as before
    assert refused("Bash", line) == set()
    for tool in ("PowerShell", "mcp__shell__run"):
        assert refused(tool, line) == {"consent_self_grant"}, tool
    for tool in ("Bash", "PowerShell", "mcp__shell__run"):
        assert refused(tool, line.replace("<# x #> ", "")) == {"consent_self_grant"}, tool
