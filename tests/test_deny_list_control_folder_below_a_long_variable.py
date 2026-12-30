"""A folder the gate runs from is guarded below a variable of any length of name.

`mv $D/.claude /tmp/x` takes the gate's settings away, whatever `$D` is, and so does the same line
where the variable's name has 254 letters.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import pytest

from recusal import _credentials
from recusal.deny_list import deny_list_policy

TOOLS = ("PowerShell", "mcp__shell__run", "Bash")
SHORT, LONG = 6, (253, 254, 1500)

#: `@` is the variable's name
FORMS = [
    "mv $@/.claude /tmp/x",
    'mv "$@/.claude" /tmp/x',
    "mv ${@}/.claude /tmp/x",
    "mv $@/.git /tmp/x",
    "mv $@/.codex /tmp/x",
    "mv $env:@/.claude /tmp/x",
    'mv "$env:@/.claude" /tmp/x',
    "Move-Item $@/.claude /tmp/x",
    "Move-Item ${@}/.claude /tmp/x",
    "Move-Item $env:@/.claude /tmp/x",
    "Move-Item -Path $@/.claude -Destination /tmp/x",
]


@pytest.fixture
def refused(tmp_path, monkeypatch):
    """The checks a line is refused for."""
    (tmp_path / "proj" / ".git").mkdir(parents=True)
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.chdir(tmp_path / "proj")
    policy = deny_list_policy()

    def asked(form, letters, tool):
        line = form.replace("@", ("abcdefghij" * 150)[:letters])
        return sorted({f.check for f in policy(tool, {"command": line}) if not f.passed})

    return asked


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("form", FORMS)
def test_the_folder_is_guarded_however_long_the_variable_s_name(refused, form, tool):
    assert "destructive_command" in refused(form, SHORT, tool)
    passed = [n for n in LONG if "destructive_command" not in refused(form, n, tool)]
    assert not passed


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "form",
    [
        "mv $@/notes.txt /tmp/x",
        "mv ${@}/.github /tmp/x",
        "mv $@/.gitignore /tmp/x",
        "Move-Item $@/.claude.bak /tmp/x",
        "Move-Item $env:@/build /tmp/x",
    ],
)
def test_another_folder_below_it_moves(refused, form, tool):
    for letters in (SHORT, *LONG):
        assert refused(form, letters, tool) == [], letters
