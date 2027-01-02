"""A control folder written with brace groups is found however far behind the program it stands.

With one group, with two side by side and with one inside another, as beside the program. Groups
that would make too many words to be read refuse the line, and never let it by.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_control_folder_named_late as late

ROUTES = late.ROUTES
folders = late.folders
asked = late.asked

FAR = "-v " * 200


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize(
    "folder",
    [".cl{a,b}ude", ".cl{a,b}{u,v}de", ".cl{x,{b,a}}ude", ".g{i,o}{t,x}", ".cod{e,f}{x,y}"],
)
def test_a_folder_in_brace_groups_far_behind_is_refused(asked, folder, route):
    assert "destructive_command" in asked(f"mv {FAR}{folder} /tmp/x", route)


@pytest.mark.parametrize("route", ROUTES)
def test_other_names_in_brace_groups_far_behind_pass(asked, route):
    assert not asked(f"mv {FAR}src/{{a,b}}{{c,d}}.txt docs", route)


@pytest.mark.parametrize("route", ROUTES)
def test_groups_that_make_too_many_words_are_refused(asked, route):
    # few enough words with the quotes taken away, and too many with them
    group = "{" + ",".join(["'a'"] * 200) + "}"
    line = f"mv {FAR}{group}{group} /tmp/x"
    assert len(line) <= 4096
    assert "too_many_names" in asked(line, route)
