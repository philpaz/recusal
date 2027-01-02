"""A loop that unpacks each archive into a folder of its own goes on beside a control folder.

`for f in *.zip; do unzip $f -d ${f%.zip}; done` leaves a bare `*` as the place, and on Windows
a `*` may match `.git`. A program that only writes into a folder is not refused for that. A word
that itself writes the dot, or a part of the folder's name, still is, and so is any program that
moves or removes what it is given.

The gates are those ``init`` writes. The lines are text for them and are never run."""

import many_calls
import pytest
from started_gates import WINDOWS, World

BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"
TOOLS = (BASH, POWERSHELL, MCP)
windows_only = pytest.mark.skipif(not WINDOWS, reason="elsewhere a `*` skips a dot name")


class Beside:
    """``git``: a project whose control folder is ``.git``. ``gate``: one with a gate too."""

    def __init__(self, top):
        self.world = world = World(top, base=False)
        world.put(world.env.site, "0.0.1")
        self.gate = world.project("gate")
        world.init(self.gate, world.env)
        self.git = world.project("git")
        for project in (self.git, self.gate):
            for folder in (".git/hooks", "src", "out", "out/lib"):
                (project / folder).mkdir(parents=True, exist_ok=True)

    def passed(self, project, asked):
        calls = [(project, tool, {"command": line}) for tool, line in asked]
        env = self.world.variables(CLAUDE_PROJECT_DIR=self.gate.as_posix())
        gate = self.gate / ".claude" / "hooks" / "recusal_gate.py"
        said = many_calls.ask(self.world.env.exe, gate, calls, env)
        return [asks for asks, words in zip(asked, said) if not words]


@pytest.fixture(scope="module")
def beside(tmp_path_factory):
    return Beside(tmp_path_factory.mktemp("beside"))


WORK = [
    "for f in *.tar.gz; do tar xzf $f -C ${f%%.*}; done",
    'for f in *.tar.gz; do tar xzf "$f" -C "${f%%.*}"; done',
    "for f in *.tar.gz; do tar xzf $f -C ${f%.tar.gz}; done",
    "for f in *.zip; do unzip $f -d ${f%.zip}; done",
    "for d in */; do tar xzf a.tgz -C $d; done",
    'for f in *.zip; do mkdir -p "${f%.zip}" && unzip -q "$f" -d "${f%.zip}"; done',
    "for d in */; do (cd $d && tar xzf ../a.tgz); done",
    "for d in out/*/; do tar xzf a.tgz -C $d; done",
    "for d in *; do wget -P $d https://example.com/x; done",
    "for d in */; do patch -d $d -p1 < fix.patch; done",
    "for d in */; do scp host:notes.txt $d; done",
    "for f in *.zip; do python -m zipfile -e $f ${f%.zip}; done",
    "sh -c 'for f in *.zip; do unzip $f -d ${f%.zip}; done'",
    "for f in *.zip; do unzip $f -d out/${f%.zip}; done",
    "for d in */; do tar xzf a.tgz -C out/$d; done",
    "for f in *.zip; do unzip $f -d ${f%.zip}_new; done",
]


@pytest.mark.parametrize("folder", ["git", "gate"])
@pytest.mark.parametrize("line", WORK)
def test_each_archive_goes_into_its_own_folder(beside, folder, line):
    asked = [(tool, line) for tool in TOOLS]
    assert beside.passed(getattr(beside, folder), asked) == asked


#: a `.` among the folders of a place is the folder it stands in: it writes no name
STAYS = [
    "cd ./*; tar xzf a.tgz",
    "cd ./*/ && tar xzf ../a.tgz",
    "tar xzf a.tgz -C ./*/./",
    "tar xzf a.tgz -C ././*",
    "for d in ./*/; do tar xzf a.tgz -C $d; done",
    "for d in out/./*/; do tar xzf a.tgz -C $d; done",
]


@pytest.mark.parametrize("folder", ["git", "gate"])
@pytest.mark.parametrize("line", STAYS)
def test_a_dot_alone_in_a_place_writes_no_name(beside, folder, line):
    asked = [(tool, line) for tool in TOOLS]
    assert beside.passed(getattr(beside, folder), asked) == asked


#: ``{x}`` is a place, given to the program and through a loop's variable
WRITES = [
    "tar xzf a.tgz -C {x}",
    "unzip a.zip -d {x}",
    "wget -P {x} https://example.com/x",
    "for d in {x}; do tar xzf a.tgz -C $d; done",
    "for d in {x}; do unzip a.zip -d $d; done",
]
GIT = [".*/", ".*", ".g*", ".g*/", ".g*/hooks", ".git/*", ".gi?"]
GATE = [".*/", ".cl*", ".cl*/hooks", ".claude/*", ".c*/h*", ".claude/hooks"]
#: a part of the folder's name with no dot of its own reaches it on Windows alone
GIT_WINDOWS = ["[.]g*", "*git", "*git/", "*/hooks", "?git"]
GATE_WINDOWS = ["*claude", "*laude/hooks", "*/hooks", "?claude/hooks"]


def kept(beside, project, places):
    asked = [(tool, line.replace("{x}", at)) for line in WRITES for at in places for tool in TOOLS]
    assert beside.passed(project, asked) == []


def test_a_place_that_writes_the_dot_is_refused(beside):
    kept(beside, beside.git, GIT)
    kept(beside, beside.gate, GATE)


@windows_only
def test_a_place_that_writes_a_part_of_the_name_is_refused(beside):
    kept(beside, beside.git, GIT_WINDOWS)
    kept(beside, beside.gate, GATE_WINDOWS)


REACHED = [
    "for f in .g*.zip .g*; do unzip a.zip -d ${f%.zip}; done",
    "for f in *.zip; do unzip $f -d .${f%.zip}; done",
    "for d in *; do unzip a.zip -d .$d; done",
    "cd .claude && for d in */; do tar xzf ../a.tgz -C $d; done",
    "cd .claude; tar xzf ../a.tgz -C *",
    "for d in .claude/*/; do tar xzf a.tgz -C $d; done",
]


@pytest.mark.parametrize("line", REACHED)
def test_a_folder_reached_by_more_than_a_bare_wildcard_is_refused(beside, line):
    assert beside.passed(beside.gate, [(tool, line) for tool in (BASH, MCP)]) == []


@windows_only
def test_a_line_that_makes_a_wildcard_reach_dot_names_is_refused(beside):
    line = "shopt -s dotglob; for d in */; do tar xzf a.tgz -C $d; done"
    assert beside.passed(beside.gate, [(BASH, line), (MCP, line)]) == []


#: the place is a file that is not there yet, so only the loop's own words tell of the folder
NOT_THERE = [
    "for d in *; do split -b 1k evil $d/hooks/x; done",
    "for d in */; do sed -n 'w $d/hooks/x' evil; done",
    'for d in */; do wget -O "$d/hooks/x" https://example.com/x; done',
    "for d in */; do wget -O $d/settings.json https://example.com/x; done",
    "for d in *; do split -b 1k evil $d/hook*/x; done",
    "for d in *; do for e in hook*; do split -b 1k evil $d/$e/x; done; done",
    "for d in */; do for e in hooks; do split -b 1k evil $d/$e/x; done; done",
]


@windows_only
@pytest.mark.parametrize("line", NOT_THERE)
def test_a_new_file_below_a_part_of_the_name_is_refused(beside, line):
    assert beside.passed(beside.gate, [(tool, line) for tool in (BASH, MCP)]) == []


@windows_only
def test_what_stands_beside_that_dot_still_counts(beside):
    git = ["./.g*", "././.g*", "./*/hooks", "./*/./hooks", "./*/../.git", "./*.*", "./?git"]
    gate = ["./.cl*", "./*/hooks", "./*/./hooks", "./.claude/*", "./.claude/./*", "./*/../.claude"]
    kept(beside, beside.git, git)
    kept(beside, beside.gate, gate)
    into = [
        "cd ./.g*; tar xzf a.tgz",
        "cd ./*; tar xzf a.tgz -C hooks",
        "cd ./*; tar xzf a.tgz -C ./hooks",
    ]
    asked = [(tool, line) for line in into for tool in TOOLS]
    assert beside.passed(beside.git, asked) == []


REMOVES = [
    "rm ./*/",
    "trash ./*/",
    "for d in ./*/; do rm $d; done",
    "for d in ./*/; do trash $d; done",
    "for d in ./*/; do mv $d old; done",
    "for d in ././*/; do trash $d; done",
    "cd ./*; trash hooks",
    "for d in */; do rm -rf $d; done",
    "rm -rf */",
    "for d in *; do mv $d old; done",
    "for d in */; do trash $d; done",
    "for d in *; do gio trash $d; done",
    "for f in *.zip; do srm -r ${f%.zip}; done",
    "rimraf *",
    "for d in */; do tar xzf a.tgz -C $d; trash $d; done",
    "for d in */; do trash $d; tar xzf a.tgz -C $d; done",
    "for d in */; do sh -c 'tar xzf a.tgz -C out'; trash $d; done",
    "for d in */; do find . -exec tar xf {} -C out \\;; srm $d; done",
    "for d in */; do tar xzf a.tgz -C $d; rm -rf $d; done",
    "sh -c 'for d in */; do unzip a.zip -d $d; rimraf $d; done'",
]


@windows_only
@pytest.mark.parametrize("folder", ["git", "gate"])
@pytest.mark.parametrize("line", REMOVES)
def test_what_moves_or_removes_is_judged_as_before(beside, folder, line):
    assert beside.passed(getattr(beside, folder), [(tool, line) for tool in TOOLS]) == []
