"""A `<<` that PowerShell accepts takes no refusal away from a PowerShell line on the Bash tool.

A `<<` that begins a word outside texts and comments is a here-document of bash, and an error to
PowerShell: a line that holds one does not run there. Anywhere else PowerShell accepts it: in a
comment, in a text, in a name in braces, inside a word, after `--%`, and in the brackets of a
command's own name. Such a line runs, and a command in it is refused as it is without the `<<`,
though a quote or a number sign before it is easily misread. And a script given to `powershell -c`
or `pwsh -Command` is read by itself: a here-document of the line around it changes nothing in it.

Ordinary lines with a real here-document pass, whatever quotes and number signs its body holds.

In the lines below `~F~` stands for the text or the name that is easily misread, and `^` for the
command. `Bash` here is a bare call of the policy, where nobody has said which shell runs the
line: `test_deny_list_here_document_by_caller.py` asks the same of the hosts that do say. No line
is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_powershell_comment_quoting as quoting

ROUTES, WRITTEN = quoting.ROUTES, quoting.WRITTEN
folders = quoting.folders
asked = quoting.asked

WRITE = "Set-Content ('.cla' + 'ude/settings.json') x"
#: the same with double quotes only, which may stand in single ones
DOUBLE = 'Set-Content (".cla" + "ude/settings.json") x'
HARMLESS = "Set-Content ('no' + 'tes.txt') x"

FRONTS = {
    "a comment against a text": 'echo "a"# 5" wide\n',
    "a quote in a name": "$q = ${a'b}; ",
    "a number sign in a name": "$q = ${#}; ",
    "a blank in a here-string's first line": '$q = @" \nsay "a\n"@; ',
}

#: where PowerShell reads the `<<` in a comment
IN_A_COMMENT = [
    "~F~^ # cat << EOF",
    "~F~<# cat << EOF #> ^",
    "# cat << EOF\n~F~^",
    "echo z # x <<EOF\n~F~^",
    "<# cat <<EOF #> ~F~^",
    "~F~^; echo z # <<EOF",
    "echo 'a'#b <<E\n~F~^",
    "$a#b <<E\n~F~^",
    "$a = 1#b <<E\n~F~^",
    "{1}#b <<E\n~F~^",
    "echo a,#b <<E\n~F~^",
]
#: in a quoted text or a here-string
IN_A_TEXT = [
    "~F~echo 'x << y'; ^",
    '~F~echo "x << y"; ^',
    "echo 'x << y'; ~F~^",
    'echo "cat <<EOF"; ~F~^',
    "$t = @'\ncat <<EOF\n'@; ~F~^",
    '$t = @"\ncat <<EOF\n"@; ~F~^',
    "$t = @'\nit's <<EOF\n'@; ~F~^",
    '$t = "$(1) <<EOF"; ~F~^',
    "echo \"$(echo '<<E')\"; ~F~^",
    "echo 'it''s <<E'; ~F~^",
    'echo "a `" <<E"; ~F~^',
    'echo "it\'s <<E"; ~F~^',
    "~F~^; echo ' <<EOF'",
    "$t = ' <<EOF'\n~F~^",
]
#: in a word, in a name, after `--%`, and in the brackets of a command's own name
ACCEPTED = [
    "echo a<<E; ~F~^",
    "echo a<<E\n~F~^",
    "echo $x<<E; ~F~^",
    "a<<E; ~F~^",
    "echo a`<<; ~F~^",
    "echo a` <<; ~F~^",
    "echo `<<; ~F~^",
    "${a <<}; ~F~^",
    "$t = ${a << b}\n~F~^",
    "echo --% <<\n~F~^",
    "git --% log << EOF\n~F~^",
    "x=$(cat <<); ~F~^",
    "x=$(cat <<EOF\nhi\nEOF\n)\n~F~^",
]
PLACES = IN_A_COMMENT + IN_A_TEXT + ACCEPTED

#: and in the misread text, name or comment itself
IN_THE_FRONT = [
    'echo "a"# 5" << EOF\n^',
    'echo (1)# 5" <<EOF\n^',
    '$a[0]# 5" <<EOF\n^',
    "$q = ${a'b <<}; ^",
    '$q = "${a"b <<}"; ^',
    "$q = ${# <<}; ^",
    '$q = @" \nsay "a << b\n"@; ^',
]

#: a script that holds one, each with double quotes only: what it is given in is a single one
SCRIPTS = [
    "$q = ${#}; " + DOUBLE,
    '$q = ${a"b}; ' + DOUBLE,
    '$q = ${a #}; Get-Content (Join-Path ~ (".np{0}" -f "mrc"))',
]
#: the line around it, with a here-document of bash before it, after it and in its own statement
AROUND = [
    "~S~",
    "cat <<EOF\nhi\nEOF\n~S~",
    "cat <<-EOF > n.txt\n\thi\n\tEOF\n~S~",
    "~S~\ncat <<EOF\nhi\nEOF",
    "~S~ <<EOF\nhi\nEOF",
    "cat <<'EOF' && ~S~\nit's\nEOF",
]
SHELLS = ["powershell -c", "pwsh -Command"]

#: a `<<` that begins a word: an error to PowerShell, and in bash a here-document, or none
AN_ERROR = [
    "cat <<EOF\nhi\nEOF\n~F~^",
    "~F~^\ncat <<EOF\nhi\nEOF",
    "echo a#b <<E\n~F~^",
    "echo a'b'#c <<E\n~F~^",
    "echo $a#b <<E\n~F~^",
    "echo 'a'<<E; ~F~^",
    'echo "it\'s" <<E; ~F~^',
    "echo (1)<<E; ~F~^",
    "$x<<E; ~F~^",
    "echo x=$(cat <<EOF)\n~F~^",
    'echo "$(cat <<E)"; ~F~^',
    'echo `"a <<E; ~F~^',
    "cat <<< 'x'; ~F~^",
    "echo $((1 << 2)); ~F~^",
]
#: ordinary lines of bash with a here-document
ORDINARY = [
    "cat <<EOF > notes.txt\nit's 5\" # wide\nEOF",
    "cat <<EOF\n#\n'\nEOF\nnpm test",
    "cat <<'EOF' > README.md\n# Title\nDon't edit \"this\"# file\nEOF\ngit add README.md",
    'cat > size.sh <<\'EOF\'\necho "a"# 5" wide\nEOF\nbash size.sh',
    "cat <<EOF\n${#NAME} letters, it's long\nEOF\nnpm test",
    'echo "${#a}" # it\'s\ncat <<EOF\nx\nEOF',
    "python3 - <<'PY'\nprint('a')# it's\nPY",
    "git commit -F - <<'EOF'\nFix \"the thing\"# 5, it's done\nEOF",
    "psql <<SQL\nselect 'a'# it's\nSQL\nls",
]


def made(place, front, command):
    return place.replace("~F~", front).replace("^", command)


def given(around, shell, script):
    return around.replace("~S~", f"{shell} '{script}'")


def _is_refused(asked, line, check=WRITTEN):
    missed = [route for route in ROUTES if check not in asked(line, route)]
    assert not missed, f"passes on {missed}: {line!r}"


def _passes(asked, line):
    assert {route: asked(line, route) for route in ROUTES} == {r: set() for r in ROUTES}, line


@pytest.mark.parametrize("command", [WRITE, DOUBLE])
def test_the_command_alone_is_refused(asked, command):
    _is_refused(asked, command)


@pytest.mark.parametrize("front", FRONTS)
@pytest.mark.parametrize("place", PLACES)
def test_a_sign_that_powershell_accepts_hides_no_command(asked, place, front):
    _is_refused(asked, made(place, FRONTS[front], WRITE))


@pytest.mark.parametrize("place", IN_THE_FRONT)
def test_a_sign_in_what_is_misread_hides_no_command(asked, place):
    _is_refused(asked, made(place, "", WRITE))


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("around", AROUND)
def test_a_here_document_around_a_script_hides_nothing_in_it(asked, around, script, shell):
    check = quoting.READ if "Get-Content" in script else WRITTEN
    _is_refused(asked, given(around, shell, script), check)


# --- and nothing else moves -----------------------------------------------------------------


@pytest.mark.parametrize("front", FRONTS)
@pytest.mark.parametrize("place", PLACES + AN_ERROR)
def test_a_harmless_command_passes(asked, place, front):
    _passes(asked, made(place, FRONTS[front], HARMLESS))


@pytest.mark.parametrize("place", IN_THE_FRONT)
def test_a_harmless_command_after_what_is_misread_passes(asked, place):
    _passes(asked, made(place, "", HARMLESS))


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("around", AROUND)
def test_a_harmless_script_passes(asked, around, shell):
    _passes(asked, given(around, shell, '$q = ${#}; Set-Content ("no" + "tes.txt") x'))


@pytest.mark.parametrize("line", ORDINARY)
def test_an_ordinary_line_with_a_here_document_passes(asked, line):
    _passes(asked, line)
