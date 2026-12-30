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
@pytest.mark.parametrize(
    "line",
    [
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
