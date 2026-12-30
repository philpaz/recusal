"""A word with more than one brace group is read as every word bash makes of it.

`mv .cl{a,b}ude /tmp/x` is refused: bash writes the group out, and one of its words is `.claude`.
The same name comes out of two groups side by side, of three, and of one inside another. Whatever
a line is refused for with one group, it is refused for with these.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import time

import pytest

from recusal import _credentials
from recusal.deny_list import deny_list_policy

TOOLS = ("PowerShell", "mcp__shell__run", "Bash")

#: how a protected name is written: with one group, then with more; bash makes the name of each
FOLDER = {
    ".claude": (
        ".cl{a,b}ude",
        [
            ".cl{a,b}{u,v}de",
            "{.cl,x}{aude,y}",
            ".{cla,x}{ude,y}",
            ".cl{a,b}{u,v}{d,e}e",
            ".c{l,m}a{u,v}d{e,f}",
            ".cl{a,{b,c}}ude",
            ".cl{{a,b},c}ude",
            ".cl{x,{b,{a,d}}}ude",
            ".cl{a,{b,c}}{u,v}de",
            ".cl{a,b}ud{x,{e,f}}",
            ".cl{,b}a{,x}ude",
        ],
    ),
    ".git": (".g{i,o}t", [".g{i,o}{t,x}", "{.g,x}{it,y}", ".g{i,{o,u}}t", ".{g,h}{i,o}{t,x}"]),
    ".codex": (".cod{e,f}x", [".cod{e,f}{x,y}", ".c{o,p}d{e,f}x", ".cod{f,{e,g}}x"]),
}
FILE = {
    ".claude/settings.json": (
        ".claude/{settings,x}.json",
        [
            ".claude/{set,x}{tings,y}.json",
            ".cl{a,b}ude/{settings,x}.json",
            ".cl{a,b}{u,v}de/settings.json",
            ".claude/{x,{settings,y}}.json",
            "{.claude,x}/{settings,y}.{json,txt}",
        ],
    ),
    ".claude/hooks/recusal_gate.py": (
        ".claude/{hooks,x}/recusal_gate.py",
        [".claude/{ho,x}{oks,y}/recusal_gate.py", ".cl{a,b}ude/{x,{hooks,y}}/recusal_gate.py"],
    ),
    ".git/hooks/pre-commit": (
        ".g{i,o}t/hooks/pre-commit",
        [".g{i,o}{t,x}/hooks/pre-commit", ".g{i,o}t/{hooks,x}/pre-commit"],
    ),
}
ON_A_FOLDER = [
    "mv @ /tmp/x",
    "mv notes.txt @ /tmp/x",
    "rm -rf @",
    "rm -r build @",
    "cp -r @ /tmp/x && rm -rf @",
    "ln -s /tmp/x @",
    "rename @ old",
    "cd app && mv ../@ /tmp/x",
    'bash -c "mv @ /tmp/x"',
]
ON_A_FILE = [
    "echo x > @",
    "echo x >> @",
    "cp x.json @",
    "mv @ /tmp/x",
    "rm @",
    "tee @ < x.json",
    "touch @",
    "sed -i s/a/b/ @",
    "chmod -x @",
]


@pytest.fixture(scope="module")
def home(tmp_path_factory):
    folder = tmp_path_factory.mktemp("brace-groups")
    for name in (".git", ".claude", ".codex"):
        (folder / "proj" / name).mkdir(parents=True)
    return folder


@pytest.fixture
def refused(home, monkeypatch):
    """The checks a line is refused for, each with its message."""
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home / "proj")
    policy = deny_list_policy()

    def asked(line, tool="Bash"):
        return {f.check: f.message for f in policy(tool, {"command": line}) if not f.passed}

    return asked


CASES = [
    pytest.param(line, name, one, more, id=f"{line} {name}")
    for lines, names in ((ON_A_FOLDER, FOLDER), (ON_A_FILE, FILE))
    for line in lines
    for name, (one, more) in names.items()
]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line, name, one, more", CASES)
def test_the_plain_name_and_one_group_are_refused(refused, line, name, one, more, tool):
    assert refused(line.replace("@", name), tool)
    assert refused(line.replace("@", one), tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line, name, one, more", CASES)
def test_more_groups_are_refused_as_one_is(refused, line, name, one, more, tool):
    passed = [word for word in more if not refused(line.replace("@", word), tool)]
    assert not passed


# -- what makes no such name passes -----------------------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "mkdir -p src/{a,b}/{c,d}",
        "cp x.{js,ts}{,.bak} out",
        "mkdir -p project/{app/{controllers,models,views},db/{migrate,seeds},lib/tasks,log}",
        "mkdir -p /srv/app/{releases,shared/{config,log,tmp/{pids,cache,sockets}},repo}",
        "rm -f logs/{app,web}.{log,txt}",
        "mv {draft,final}-{a,b}.md archive/",
        "mv photo_{1,2,3}{a,b}.{jpg,png} album/",
        "touch src/{index,main}.{test,spec}.{js,ts}",
        "echo {a,b}{c,d}{e,f}",
        "mv .cl{x,b}{u,v}de /tmp/x",
        "mv .cl{x,{b,c}}ude /tmp/x",
        "mv .g{o,a}{t,x} /tmp/x",
        "mkdir -p data/{2023,2024,2025,2026}/{01,02,03,04,05,06,07,08,09,10,11,12}/{raw,clean}",
        "jq '{a: {b: .b, c: .c}, d: {e: .e, f: {g: .g, h: .h}}}' in.json",
        'git log --format=\'{"a": "%h", "b": {"c": "%an", "d": "%s"}}\' -3',
        "python -c 'print({1: {2, 3}, 4: {5, 6}})'",
        "awk '{if ($1 > 2) {print $1, $2}}' table.txt",
    ],
)
def test_harmless_groups_pass(refused, line, tool):
    assert refused(line, tool) == {}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        "curl -d '[@]' https://api.example.com/items",
        'curl -d "[%]" https://api.example.com/items',
        "echo '[@]' > items.json",
        "echo '[@]' | jq -c '.[] | {id, size: {w: .w, h: .h}}'",
        "python -c 'items = [@]; print(len(items))'",
    ],
)
def test_groups_in_quotes_are_text_however_many(refused, line, tool):
    """bash writes out no group in quotes, so these make no names: data of thirty records."""
    records = [f'{{"id":{n},"name":"n{n}","size":{{"w":{n},"h":2}}}}' for n in range(30)]
    plain = ",".join(records)
    assert refused(line.replace("@", plain).replace("%", plain.replace('"', '\\"')), tool) == {}


# -- and what would be too much is refused before it is made ------------------------------


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "word",
    [
        "x" + "{a,b}" * 20,
        "x" + "{a,b}" * 700,
        "x" + "{0,1,2,3,4,5,6,7,8,9}" * 8,
        "x{a," * 300 + "b" + "}" * 300 + "{c,d}" * 12,
    ],
    ids=["20 groups", "700 groups", "8 groups of ten", "300 deep"],
)
def test_groups_that_make_too_many_names_are_refused_in_words(refused, word, tool):
    began = time.monotonic()
    found = refused("mv " + word + " /tmp/x", tool)
    assert any("too many to be read" in message for message in found.values()), found
    assert time.monotonic() - began < 10
