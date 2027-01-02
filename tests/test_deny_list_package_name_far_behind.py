"""A package's name counts however many other names stand before it, and only in its own command.

`pip uninstall -y recusal` is refused, and so is the line that takes 70 other packages away first:
to pip the place of a name means nothing. A command ends where its line ends, unless the line goes
on with a sign for that. So a script that uninstalls 70 other packages and names this one on a
later line, which passes, goes on passing.

No line is run: each is text the public policy is asked about, from a made-up project. The everyday
lines beside these are in `fixtures/everyday/package_lists_long.txt`.
"""

import itertools

import pytest

from recusal import _credentials, deny_list
from recusal.deny_list import ProtectedTool, deny_list_policy

POWERSHELL, MCP, BASH = TOOLS = ("PowerShell", "mcp__shell__run", "Bash")
CHECK = "package_self_protection"


def names(count):
    """Names of other packages, a blank after each."""
    return "".join(f"p{n:03} " for n in range(count))


@pytest.fixture(scope="module")
def home(tmp_path_factory):
    folder = tmp_path_factory.mktemp("name-far-behind")
    (folder / "proj" / ".git").mkdir(parents=True)
    return folder


@pytest.fixture
def refused(home, monkeypatch):
    """The checks a line is refused for."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home / "proj")

    def asked(line, tool=BASH, **options):
        policy = deny_list_policy(**options)
        return sorted({f.check for f in policy(tool, {"command": line}) if not f.passed})

    return asked


#: each command whose short line is refused; `@` is where the other packages go
REMOVALS = [
    "pip uninstall -y @recusal",
    "pip uninstall @recusal",
    "pip uninstall @recusal -y",
    "pip3 uninstall -y @recusal",
    "pip3.12 uninstall -y @recusal",
    "pip.exe uninstall -y @recusal",
    "pip --python .venv uninstall -y @recusal",
    "python -m pip uninstall -y @recusal",
    "python3 -m pip uninstall -y @recusal",
    "py -m pip uninstall -y @recusal",
    "py -3.12 -m pip uninstall -y @recusal",
    "uv pip uninstall @recusal",
    "uv remove @recusal",
    "uv --project . remove @recusal",
    "uv tool uninstall @recusal",
    "pipx uninstall @recusal",
    "pipx uninject app @recusal",
    "poetry remove @recusal",
    "pdm remove @recusal",
    "pipenv uninstall @recusal",
    "conda remove -y @recusal",
    "conda uninstall -y @recusal",
    "mamba remove -y @recusal",
    "micromamba remove -y @recusal",
]
INSTALLS = [
    "pip install @recusal",
    "pip install @recusal==0.1.0",
    "pip install @-e ./fake-recusal",
    "python -m pip install --force-reinstall @recusal",
    "uv pip install @recusal",
    "uv add @recusal",
]
#: the same command inside another's words, quoted, or going on over several lines
WRAPPED = [
    "sudo pip uninstall -y @recusal",
    "cd build && pip uninstall -y @recusal && ls",
    'bash -c "pip uninstall -y @recusal"',
    "cmd /c pip uninstall -y @recusal",
    "pip uninstall -y @'recusal'",
    'pip uninstall -y @"recusal"',
    "pip uninstall -y @RECUSAL",
    "pip uninstall -y @recusal other-package another-package",
]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line", REMOVALS + INSTALLS + WRAPPED)
def test_the_short_line_is_refused(refused, line, tool):
    assert CHECK in refused(line.replace("@", ""), tool)
    assert CHECK in refused(line.replace("@", names(3)), tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line", REMOVALS + INSTALLS + WRAPPED)
def test_it_is_refused_with_seventy_names_before(refused, line, tool):
    assert CHECK in refused(line.replace("@", names(70)), tool)


@pytest.mark.parametrize("count", [*range(56, 68), 128, 400, 700])
def test_no_number_of_names_before_it_lets_it_pass(refused, count):
    assert CHECK in refused(f"pip uninstall -y {names(count)}recusal")


@pytest.mark.parametrize("count", [3, 70])
@pytest.mark.parametrize(
    "tool, sign", [(BASH, "\\"), (MCP, "\\"), (POWERSHELL, "`"), (BASH, "\\\n \\")]
)
def test_a_command_that_goes_on_over_several_lines_is_one_command(refused, tool, sign, count):
    line = f"pip uninstall -y {sign}\n  " + names(count).replace(" ", f" {sign}\n  ") + "recusal"
    assert CHECK in refused(line, tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    ["npm uninstall @acme-guard", "pip uninstall -y @acme-guard", "brew uninstall @acme-guard"],
)
def test_a_protected_tool_s_package_is_read_as_far(refused, line, tool):
    acme = ProtectedTool(name="acme-guard", packages=("acme-guard",))
    for count in (0, 3, 70):
        text = line.replace("@", names(count))
        assert "protected_tool" in refused(text, tool, protected_tools=(acme,)), count


# -- and what passes goes on passing --------------------------------------------------------

FIRST = ["pip uninstall -y @other-package", "uv pip uninstall @other-package", "poetry remove @old"]
LATER = [
    "grep -c recusal notes.txt",
    "recusal --version",
    'python -c "import recusal; print(recusal.__version__)"',
    "echo removed, recusal stays",
    "cat docs/recusal.md",
    "pip show recusal",
    "pip list\npip freeze | grep recusal",
]


@pytest.mark.parametrize("count", [70, 128])
@pytest.mark.parametrize("later", LATER)
@pytest.mark.parametrize("first", FIRST)
def test_a_name_on_a_later_line_is_no_argument_of_the_command(refused, first, later, count):
    for end in ("\n", "\n\n", "\r\n"):
        for tool in TOOLS:
            line = first.replace("@", names(count)) + end + later
            assert refused(line, tool) == [], (tool, end)


@pytest.mark.parametrize("later", LATER)
def test_nor_is_one_after_a_sign_that_ends_the_command(refused, later):
    for sign in ("; ", " && ", " | tee gone.txt; "):
        for tool in (MCP, BASH):
            assert refused(f"pip uninstall -y {names(70)}other{sign}{later}", tool) == [], sign


@pytest.mark.parametrize("tool", TOOLS)
def test_a_later_line_that_removes_it_is_refused(refused, tool):
    line = f"pip uninstall -y {names(70)}other\npip list\npip uninstall -y {names(70)}recusal"
    assert CHECK in refused(line, tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line", ["pip show @recusal", "pip download @recusal", "echo @recusal"])
def test_a_command_that_takes_nothing_away_passes_with_as_many_names(refused, line, tool):
    assert refused(line.replace("@", names(70)), tool) == []


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("removal", REMOVALS)
@pytest.mark.parametrize("first", [".exe ", ".cmd ", ".bat ", ".exe .exe ", "echo x; .exe "])
def test_a_word_that_is_a_suffix_alone_moves_no_name(refused, first, removal, tool):
    """`.exe` is read without its suffix, so nothing is left of it; it is a word all the same."""
    for others in ("", names(70)):
        assert CHECK in refused(first + removal.replace("@", others), tool), others


def test_the_places_of_the_names_are_those_of_the_words():
    """The words are read together: each must stand where it stood, the empty ones too."""
    words = ["", "recusal", "x", "My.Recusal", "-", "_._", "RECUSAL-x", "\u03a3", "\u0130"]
    for one, two, three in itertools.product(words, repeat=3):
        line = [one, two, three]
        alone = [k for k, word in enumerate(line) if "recusal" in deny_list._canon_pkg(word)]
        assert deny_list._naming_protected(line, ("recusal",)) == alone, line
