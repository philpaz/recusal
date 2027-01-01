"""``tar`` does not write into a folder the gate runs from by ``--one-top-level``, nor an archive
onto one of its files.

Both name the place in the line: the option names the folder the archive is unpacked in, and
``tar -cf X`` writes X itself. Packing such a folder, listing or unpacking an archive that stands
in one, and both forms elsewhere go on.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import pytest

from recusal import _credentials
from recusal.deny_list import deny_list_policy

TOOLS = ("PowerShell", "mcp__shell__run", "Bash")

#: ``{d}`` is a folder, in ``{up}`` by the name ``{in}``
UNPACKS = [
    "tar -xf a.tar --one-top-level={d}",
    "tar --one-top-level={d} -xf a.tar",
    "tar -xzf a.tgz --one-top-level='{d}'",
    "tar --extract --file=a.tar --one-top-level={d}/",
    "tar xf a.tar --one-top-level={d}",
    "tar -C {up} -xf a.tar --one-top-level={in}",
    "cd {up} && tar -xf ../a.tar --one-top-level={in}",
    "cd {up}; tar -xf ../a.tar --one-top-level={in}",
]
FOLDERS = {".claude/hooks": (".claude", "hooks"), ".codex/hooks": (".codex", "hooks")}
#: ``{f}`` is a file, in ``{up}`` by the name ``{in}``
WRITES = [
    "tar -cf {f} x",
    "tar -c -f {f} x",
    "tar -czf {f} x",
    "tar -cvzf {f} x",
    "tar -cf '{f}' x",
    "tar -cf ./{f} x",
    "tar cf {f} x",
    "tar czf {f} x",
    "tar -c --file {f} x",
    "tar -c --file={f} x",
    "tar --create --file={f} x",
    "tar --file={f} --create x",
    "tar -C src -cf {f} x",
    "cd {up} && tar -cf {in} ../x",
    "cd {up}; tar cf {in} ../x",
    "cd {up} && tar -cf ../{last}/{in} x",  # the `..` comes back in
]
FILES = {
    ".claude/hooks/recusal_gate.py": (".claude/hooks", "recusal_gate.py"),
    ".claude/settings.json": (".claude", "settings.json"),
    ".codex/hooks.json": (".codex", "hooks.json"),
    ".git/hooks/pre-commit": (".git/hooks", "pre-commit"),
}


#: the file by a name the line gives a value; ``{up}`` and ``{in}`` as above
BY_A_NAME = [
    'D={f}; tar cf "$D" x',
    "D={f}; tar -czf $D x",
    "D={up}; tar cf $D/{in} x",
    "D={up}; tar cf ${D}/{in} x",
    "D={up}; tar cf ${D%/}/{in} x",
    "D='{up}'; tar cf \"$D/{in}\" x",
    "D={up} && tar -cf $D/{in} x",
    "export D={up}; tar --create --file=$D/{in} x",
    "for D in {up}; do tar cf $D/{in} x; done",
    "D={up}; tar -rf $D/{in} x",
    "D={up}; tar uf $D/{in} x",
    "D=dist; D={up}; tar cf $D/{in} x",
    "D={up}; D=dist; tar cf $D/{in} x",  # the second may stand in a branch not taken
    "D={up}; F=$D/{in}; tar cf $F x",
    "D={up} F={in}; tar cf $D/$F x",
    "D=$PWD/{up}; tar cf $D/{in} x",
    "D={up}; tar cf $PWD/$D/{in} x",
    "D={in}; cd {up} && tar cf $D ../x",
    "D={up}; cat l | tar cf $D/{in} -T -",
    "D={up}; echo $(tar cf $D/{in} x)",
    'D={up}; bash -c "tar cf $D/{in} x"',
    "export D={up}; bash -c 'tar cf $D/{in} x'",
    # more values than are kept, and one that is long
    "for D in {up} " + " ".join(f"/out/{k}" for k in range(20)) + "; do tar cf $D/{in} x; done",
    f"D={'./' * 600}{{up}}; tar cf $D/{{in}} x",
]


@pytest.fixture
def refused(tmp_path, monkeypatch):
    """The checks a line is refused for."""
    for folder in (".git/hooks", ".claude/hooks", ".codex/hooks", "src"):
        (tmp_path / "proj" / folder).mkdir(parents=True)
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.chdir(tmp_path / "proj")
    policy = deny_list_policy()

    def asked(line, tool):
        return sorted({f.check for f in policy(tool, {"command": line}) if not f.passed})

    return asked


def _named(line, whole, parts):
    line = line.replace("{d}", whole).replace("{f}", whole)
    line = line.replace("{last}", parts[0].split("/")[-1])
    return line.replace("{up}", parts[0]).replace("{in}", parts[1])


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("line", UNPACKS)
def test_nothing_is_unpacked_into_such_a_folder(refused, line, folder, tool):
    assert refused(f"tar -xf a.tar -C {folder}", tool), "the form that is read already"
    assert refused(_named(line, folder, FOLDERS[folder]), tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("line", WRITES)
def test_no_archive_is_written_onto_such_a_file(refused, line, file, tool):
    assert refused(_named(line, file, FILES[file]), tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("line", BY_A_NAME)
def test_nor_where_a_name_of_the_line_says_which(refused, line, file, tool):
    assert refused(_named(line, file, FILES[file]), tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("name", ["$D", "${D}", "$env:D"])
def test_nor_where_a_name_of_powershell_says_which(refused, name, tool):
    gives = name.replace("{", "").replace("}", "")
    assert refused(f"{gives} = '.claude'; tar cf {name}/settings.json x", tool)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "line",
    [
        # by a name: one the line does not give, one of another place, one of a command's output
        "tar cf $OUT/a.tar x",
        "D=dist; tar cf $D/a.tar x",
        'D=dist; tar cf "${D}/a.tar" x',
        "D=dist; tar czf $D.tgz $D",
        "$D='dist'; tar cf $D/a.tar x",
        "D=/tmp; tar cf $D/a.tar x",
        "D=$HOME/backup; mkdir -p $D; tar czf $D/a.tgz src",
        "D=..; tar cf $D/a.tar x",
        "D=-; tar cf $D x",
        "D=$(mktemp -d); tar cf $D/a.tar x",
        'B="b-$(date +%F).tgz"; tar czf "$B" .',
        "V=1.2; tar czf app-$V.tgz src",
        "for d in a b; do tar czf $d.tgz $d; done",
        f"for d in {' '.join(map(str, range(40)))}; do tar czf $d.tgz $d; done",
        f"for d in {' '.join(map(str, range(40)))}; do tar czf /out/$d.tgz $d; done",
        "for d in */; do tar czf ${d%/}.tgz $d; done",
        "D=.claude; tar cf $OUT/a.tar $D",
        "D=.claude; tar tf $D/a.tar",
        # elsewhere
        "tar -xf a.tar --one-top-level=build",
        "tar -xf a.tar --one-top-level=.claude-old/hooks",
        "tar -xf a.tar --one-top-level",
        "tar -cf out.tar x",
        "tar -czf build/out.tgz src",
        "tar --create --file=out.tar src",
        "cd build && tar -cf out.tar ../src",
        # packed, to a file elsewhere
        "tar -cf out.tar .claude",
        "tar -czf out.tgz .claude .codex",
        "tar --create --file=out.tar .claude",
        "cd .claude && tar czf ../x.tgz .",
        # an archive that stands there is read
        "tar -tf .claude/backup.tar",
        "tar tf .codex/backup.tar",
        "tar -xf .claude/backup.tar -C build",
    ],
)
def test_the_same_forms_elsewhere_and_an_archive_read_pass(refused, line, tool):
    assert refused(line, tool) == []


@pytest.mark.parametrize(
    "line",
    [
        "tar cf out.tar .claude/hooks",
        "tar -tzf .claude/hooks/backup.tgz",
        "tar -xf .claude/hooks/backup.tar --one-top-level=build",
        "git commit -m 'Do not run tar -cf .claude/settings.json x'",
    ],
)
def test_so_they_do_on_bash_where_they_name_what_the_gate_rests_on(refused, line):
    """The other two tools refuse these today for the name in them, and are not asked."""
    assert refused(line, "Bash") == []
