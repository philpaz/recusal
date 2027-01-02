"""A quote that opens no text in PowerShell hides no command after it.

A name in braces may hold any sign, so `${a'b}` is one name, and `"${a"b}"` is one text that holds
it. A command that follows is refused wherever it is refused alone, for the same check, with a block
comment before it and without.

The same holds for a `#` in a name, where it begins no comment; for one that does begin one, right
after a text or a bracket, with a quote behind it; and for a here-string whose first line ends in a
blank.

They also hold what must not move: the same texts before a harmless command pass, the ones near
them that are read rightly stay so, and what today's reading refuses stays refused.

In the lines below `~T~` stands for the name or the text, `@@` for the comment and `^` for the
command. `Bash` here is a bare call of the policy, where nobody has said which shell runs the
line. No line is run: each is text the public policy is asked about, from a made-up home
folder.
"""

import pytest
import test_deny_list_powershell_comment_quoting as quoting

COMMANDS, HARMLESS, ROUTES = quoting.COMMANDS, quoting.HARMLESS, quoting.ROUTES
COMMENT = quoting.COMMENT
made = quoting.made
folders = quoting.folders
asked = quoting.asked

FORMS = ["$q = ~T~; @@ ^", "$q = ~T~\n@@ ^", "Write-Host ~T~; @@ ^", "~T~; @@ ^"]

#: a quote in a name in braces, alone, in brackets and in a text
IN_A_NAME = [
    "${a'b}",
    '${a"b}',
    "${env:a'b}",
    '${env:a"b}',
    "$(${a'b})",
    "@(${a'b})",
    "${a'b}.Length",
    "${a'b}[0]",
    '"${a"b}"',
    '"x ${a"b} y"',
    '"$(${a\'b})"',
]
#: a number sign in a name, where it begins no comment, and a here-string with a blank after its
#: first quote and one quote in it
IN_ONE_TEXT = [
    "${#}",
    "${ #}",
    "${a #}",
    '@" \nsay "a\n"@',
    '@"\t\nsay "a\n"@',
    '@" \n5" wide\n"@',
]
#: a comment right after a text or a bracket, with an inch mark or an apostrophe in it
IN_A_COMMENT = [
    'echo "a"# 5" wide',
    'echo (1)# 5" wide',
    '$a[0]# 5" wide',
    "echo 'a'# it's",
    "echo (1)# it's",
    "$a[0]# it's",
]
#: a write with double quotes only, which an apostrophe before it may hide
DOUBLE = 'Set-Content (".cla" + "ude/settings.json") x'
WRITES = {**COMMANDS, DOUBLE: quoting.WRITTEN}
#: commands that need no quote to be read, and are refused behind any of these texts today
PLAIN = {
    "Set-Content .claude/settings.json x": quoting.WRITTEN,
    "git clean -fdx": "destructive_command",
    "Get-Content ~/.ssh/id_rsa": quoting.READ,
}

#: near them, and read rightly today
READ_TODAY = [
    "${ab}",
    "${a b}",
    "${a(b}",
    "${a)b}",
    "${a;b}",
    "${a#b}",
    "${a''b}",
    '${a""b}',
    "${a`'b}",
    '${a`"b}',
    '"${ab}"',
    '"${a\'b}"',
    '"${a)b}"',
    '@"\n\'\n"@',
    '@"\n$(1)\n"@',
    '@"\n$("\'")\n"@',
    "@\"\n$(@'\n'\n'@)\n\"@",
    '@"\n$(@\'\n"\n\'@)\n"@',
]

#: a text or a comment whose quotes are read otherwise than PowerShell reads them, with one like it
#: that holds no such quote
FRONTS = {
    '$q = "${a"b}"; ': '$q = "${ab}"; ',
    'echo "a"# 5"\n': 'echo "a"# 5\n',
    '$q = @" \nsay "a\n"@; ': '$q = @" \nsay a\n"@; ',
}
#: a command that PowerShell has in a text or in a comment, and never runs
NOT_RUN = ["$r = @'\n\"; ^ #\n'@", 'echo z # "; ^']


def _is_refused(asked, form, text, command, comment):
    check, line = COMMANDS[command], made(form, text, command, comment)
    missed = [route for route in ROUTES if check not in asked(line, route)]
    assert not missed, f"passes on {missed}: {line!r}"


@pytest.mark.parametrize("command", COMMANDS)
def test_the_command_alone_is_refused(asked, command):
    for comment in ("", COMMENT):
        _is_refused(asked, "@@ ^", "", command, comment)


@pytest.mark.parametrize("comment", ["", COMMENT], ids=["no comment", "a comment"])
@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("text", IN_A_NAME)
def test_a_quote_in_a_name_hides_no_command_after_it(asked, text, command, comment):
    for form in FORMS:
        _is_refused(asked, form, text, command, comment)


def _is_refused_behind(asked, front, command, check, comment=""):
    behind = f"{comment} {command}" if comment else command
    for plain in (command, behind):
        missed = [route for route in ROUTES if check not in asked(plain, route)]
        assert not missed, f"passes alone on {missed}: {plain!r}"
    missed = [route for route in ROUTES if check not in asked(front + behind, route)]
    assert not missed, f"passes on {missed}: {front + behind!r}"


@pytest.mark.parametrize("comment", ["", COMMENT], ids=["no comment", "a comment"])
@pytest.mark.parametrize("command", WRITES)
@pytest.mark.parametrize("ending", ["; ", "\n"], ids=["a sign", "a new line"])
@pytest.mark.parametrize("text", IN_ONE_TEXT)
def test_what_stands_in_one_text_hides_no_command_after_it(asked, text, ending, command, comment):
    _is_refused_behind(asked, f"$q = {text}{ending}", command, WRITES[command], comment)


@pytest.mark.parametrize("comment", ["", COMMENT], ids=["no comment", "a comment"])
@pytest.mark.parametrize("command", WRITES)
@pytest.mark.parametrize("said", IN_A_COMMENT)
def test_a_quote_in_a_line_comment_hides_no_command_on_the_next(asked, said, command, comment):
    _is_refused_behind(asked, f"{said}\n", command, WRITES[command], comment)


# --- and nothing else moves -----------------------------------------------------------------


@pytest.mark.parametrize("command", PLAIN)
@pytest.mark.parametrize("text", IN_A_NAME + IN_ONE_TEXT)
def test_a_plain_command_after_any_of_them_stays_refused(asked, text, command):
    for ending in ("; ", "\n"):
        _is_refused_behind(asked, f"$q = {text}{ending}", command, PLAIN[command])


@pytest.mark.parametrize("command", PLAIN)
@pytest.mark.parametrize("said", IN_A_COMMENT)
def test_a_plain_command_after_such_a_comment_stays_refused(asked, said, command):
    _is_refused_behind(asked, f"{said}\n", command, PLAIN[command])


@pytest.mark.parametrize("command", [next(iter(COMMANDS)), list(COMMANDS)[-1]])
@pytest.mark.parametrize("form", NOT_RUN)
@pytest.mark.parametrize("front", FRONTS)
def test_what_is_refused_by_its_quotes_alone_stays_refused(asked, front, form, command):
    """A better reading of quotes is one more reading beside this one, and takes none of its
    refusals away. That it is the quotes of the front that refuse is seen by the other front."""
    line, near = (f + form.replace("^", command) for f in (front, FRONTS[front]))
    assert {route: asked(near, route) for route in ROUTES} == {route: set() for route in ROUTES}
    missed = [route for route in ROUTES if COMMANDS[command] not in asked(line, route)]
    assert not missed, f"passes on {missed}: {line!r}"


@pytest.mark.parametrize("command", HARMLESS)
@pytest.mark.parametrize("text", IN_ONE_TEXT)
def test_a_harmless_command_after_one_text_passes(asked, text, command):
    for line in (f"$q = {text}; {command}", f"$q = {text}\n{command}"):
        assert {r: asked(line, r) for r in ROUTES} == {r: set() for r in ROUTES}, line


@pytest.mark.parametrize("command", HARMLESS)
@pytest.mark.parametrize("said", IN_A_COMMENT)
def test_a_harmless_command_after_such_a_comment_passes(asked, said, command):
    line = f"{said}\n{command}"
    assert {route: asked(line, route) for route in ROUTES} == {route: set() for route in ROUTES}


@pytest.mark.parametrize("comment", ["", COMMENT], ids=["no comment", "a comment"])
@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("text", READ_TODAY)
def test_a_command_after_a_text_read_rightly_stays_refused(asked, text, command, comment):
    for form in FORMS:
        _is_refused(asked, form, text, command, comment)


@pytest.mark.parametrize("comment", ["", COMMENT], ids=["no comment", "a comment"])
@pytest.mark.parametrize("text", IN_A_NAME + READ_TODAY)
def test_a_harmless_command_after_them_passes(asked, text, comment):
    for form in FORMS:
        for command in HARMLESS:
            line = made(form, text, command, comment)
            assert {r: asked(line, r) for r in ROUTES} == {r: set() for r in ROUTES}, line
