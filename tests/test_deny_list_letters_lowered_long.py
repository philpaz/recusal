"""A letter whose small form is longer than the letter: a name after it is read as without it.

Python's ``lower()`` makes U+0130 (the capital I with a dot) two letters, `i` and a
combining dot, and ``casefold()`` makes more than a hundred letters two or three (U+00DF to
`ss`). A reader that finds a place in the small-letter text and uses it on the text as
written is off by one for each such letter before the place: past the end of the text it
raised IndexError (``_powershell._Names.uses_of``), and short of it a part was cut one
letter late (the key ``ssh -o IdentityFile`` is given, in ``_credentials._used``). Each
place is now traced back to the letter it comes from.

The letters are Python's own: each one whose ``lower()`` or ``casefold()`` is not one
letter. Each is set before a store's name (``~/.aws/credentials``, ``~/.npmrc``), a
protected name (``.claude``) and a protected tool's name (``acme-guard``), in the same text
and in a text of its own, under both tool names: the answer is the one the line has
without the letter. All lines are made.
"""

import re
import sys

import pytest

from recusal import _credentials, _powershell
from recusal.deny_list import ProtectedTool, deny_list_policy

LONG = [
    c for c in map(chr, range(sys.maxunicode + 1)) if len(c.lower()) != 1 or len(c.casefold()) != 1
]
#: the letters ``lower()`` itself makes longer: the ones the readers' small-letter texts see
LOWER_LONG = [c for c in LONG if len(c.lower()) != 1]

ACME = ProtectedTool(
    name="acme-guard",
    packages=("acme-guard",),
    plugins=("acme-guard-plugin",),
    commands=("acme-guard",),
    env_vars=("ACME_GUARD_POLICY",),
)

#: a line with ``{c}`` before a name; each is refused without the letter
SHAPES = [
    "cat {c} ~/.aws/credentials",
    "cat {c}/../.aws/credentials",
    "cat ~/{c}/../.aws/credentials",
    "echo {c}; cat ~/.npmrc",
    "{c}rc ~/.npmrc",
    'Get-Content "{c}$HOME/.aws/credentials"',
    'Get-Content "$HOME/{c}/../.aws/credentials"',
    'gc (Join-Path "{c}" "~/.npmrc")',
    "$d = '{c}~'; gc ($d + '/.aws/credentials')",
    "$d = '{c}/.aws'; gc ($HOME + $d.Substring(1) + '/credentials')",
    "$a = '{c}~/.np'; gc ($a.Substring(1) + 'mrc')",
    'Set-Content "{c}/../.claude/settings.json" x',
    "Set-Content '{c}' x; Set-Content .claude/settings.json x",
    "$p = '{c}.claude'; Set-Content \"$p/settings.json\" x",
    "$p = '{c}.clau'; Set-Content ($p.Substring(1) + 'de/settings.json') x",
    "rm -rf {c} .claude",
    "pip uninstall -y {c} acme-guard",
    "$t = '{c}acme-guard'; pip uninstall -y $t.Substring(1)",
    "echo {c}; acme-guard uninstall",
    "$e = '{c}ACME_GUARD_POLICY'; Remove-Item (\"env:\" + $e.Substring(1))",
]


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(home / "proj")
    return home


def _answer(policy, tool, line):
    return sorted(
        {
            (f.check, str((f.context or {}).get("store") or ""))
            for f in policy(tool, {"command": line})
            if not f.passed
        }
    )


def test_the_letters_are_python_own_and_lower_alone_as_in_a_text():
    # U+0130 is the one letter `lower()` makes longer; `casefold()` makes many more
    assert "\u0130" in LOWER_LONG and "\u00df" in LONG and len(LONG) > 100
    assert set(LOWER_LONG) <= set(LONG)
    # the trace back to the letter written lowers each letter alone: the same letters,
    # as many, as the text lowered whole (the final sigma is lowered by its place, to a
    # letter of one)
    text = "a\u03a3" + "".join(LONG) + "\u03a3 \u03a3b"
    assert len("".join(c.lower() for c in text)) == len(text.lower())


def test_the_smallest_line_that_raised_gets_an_answer(home):
    policy = deny_list_policy()
    for tool in ("Bash", "PowerShell"):
        assert isinstance(policy(tool, {"command": "k\u0130"}), list)  # an answer, not a raise


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_name_after_such_a_letter_is_found_as_without_it(shape, tool, home):
    policy = deny_list_policy(protected_tools=(ACME,))
    without = _answer(policy, tool, shape.format(c=""))
    assert without, f"refused without the letter: {shape}"
    answers = {f"U+{ord(c):04X}": _answer(policy, tool, shape.format(c=c)) for c in LONG}
    changed = {c: found for c, found in answers.items() if found != without}
    assert changed == {}, (shape, without)


#: texts a protected name is read out of: the name whole, its start, its end, its middle
RESTS = [
    ".aws/credentials",
    "~/.npmrc",
    "/.aws",
    "x/.npmrc",
    ".np",
    "credentials",
    "aws/cred",
    ".",
    "~",
    "x/.",
]
#: what may follow the name in the same text: nothing, or a letter that ends a name read
#: out of a text (a quote, a blank, a `$`, a `;`) and more after it
AFTER = ["", "'z", " z", "$z", ";z"]


@pytest.mark.parametrize("sep", ["", "/", "\\", "'", " ", "$"])
def test_each_part_after_such_a_letter_is_cut_where_it_is_without_it(sep):
    """``uses_of``, text by text: with 1, 2, 3, 9 or 17 of the letter before the name
    (`{c}{sep}{rest}{after}`), each part found is the one found with as many plain letters
    there (`q`), the letter written where the plain one was; and after the name
    (`{rest}{sep}{c}`), the same."""
    for c in LONG:
        for k in (1, 2, 3, 9, 17):  # 9 and 17: more letters than `~/.npmrc` and `.aws/credentials`
            for rest in RESTS:
                forms = [lambda x, a=a: x + sep + rest + a for a in AFTER]
                forms.append(lambda x: rest + sep + x)
                for put in forms:
                    plain = _uses(put("q" * k))
                    lettered = _uses(put(c * k))
                    where = (f"U+{ord(c):04X}", k, sep, put("q" * k))
                    # the parts away from the letter are the same parts
                    assert {u for u in lettered if c not in u[3]} == {
                        u for u in plain if "q" not in u[3]
                    }, where
                    # and each part that held the plain letter holds the letter, cut as far
                    assert {u for u in plain if "q" in u[3]} <= {
                        (x, a, b, piece.replace(c, "q")) for x, a, b, piece in lettered
                    }, where


def _uses(text, needles=_credentials.NEEDLES):
    reader = _powershell._Names(needles, None, None, [_powershell.MAX_STEPS])
    return set(reader.uses_of(text))


def test_a_protected_name_spelled_with_such_a_letter_is_cut_at_its_own_letters():
    """A protected name may hold the letter itself (one given in the settings): its small
    form holds the two letters, so a text's start, end or the whole name is found across
    them, and each part is cut at the name's own letters."""
    needles = ("d\u0130r/key".lower(),)
    assert _uses("d\u0130r/key'z", needles) == {(0, 0, 8, "d\u0130r/key")}
    assert _uses("\u0130r/key'z", needles) == {(0, 1, 8, "\u0130r/key")}
    assert _uses("z'd\u0130", needles) == {(0, 0, 3, "d\u0130")}
    assert _uses("x\u0130\u0130d\u0130r/key'z", needles) == {(0, 0, 8, "x\u0130\u0130d\u0130r/key")}


#: the letters that `-o IdentityFile` may be written with, read case-blind, whose small form
#: is longer: Python's own (`re.IGNORECASE`), of the letters of `identityfile`
IN_THE_OPTION = [c for c in LOWER_LONG if re.fullmatch("[identyfl]", c, re.IGNORECASE)]


@pytest.mark.parametrize("after", ["; echo done", " host", ";cat ~/.aws/credentials"])
def test_a_key_given_after_such_a_letter_is_cut_whole_and_no_further(after):
    assert IN_THE_OPTION == ["\u0130"]
    for c in IN_THE_OPTION:
        for name in ("Ident" + c + "tyFile", c + "dentityFile", "IdentityF" + c + "le"):
            line = f"ssh -o {name}=~/.ssh/id_rsa{after}"
            assert _credentials.without_key_use(line) == (
                f"ssh -o {name}={_credentials.USED_KEY}{after}"
            ), line
    # as without the letter
    assert _credentials.without_key_use(f"ssh -o IdentityFile=~/.ssh/id_rsa{after}") == (
        f"ssh -o IdentityFile={_credentials.USED_KEY}{after}"
    )


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_the_whole_policy_answers_a_key_given_after_such_a_letter_as_with_a_plain_one(tool, home):
    """Both readers read the line (the one kept from 0.23.0 too, which still cuts the key one
    letter late): the policy's answer is the one it gives the line with a plain `I`."""
    policy = deny_list_policy()
    line = "ssh -o Ident{}tyFile=~/.ssh/id_rsa;cat ~/.aws/credentials"
    plain = _answer(policy, tool, line.format("I"))
    assert plain == [("credential_read", "aws")]
    assert _answer(policy, tool, line.format("\u0130")) == plain
