"""A name given a value made from its own, step by step, passes where it names no store.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import pytest
import test_deny_list_reading_limits as limits
from test_deny_list_reading_limits_cost import over_the_bounds

ROUTES = limits.ROUTES
folders = limits.folders
asked = limits.asked

STEPS = {
    "three": "a=mrc; a=n$a; a=p$a; a=.$a; cat ../$a",
    "four": "a=rc; a=p$a; a=m$a; a=n$a; a=.$a; cat ../$a",
    "five": "a=c; a=r$a; a=p$a; a=m$a; a=n$a; a=.$a; cat ../$a",
    "six": "a=c; a=r$a; a=p$a; a=m$a; a=n$a; a=.$a; a=../$a; cat $a",
    "three, from its start": "a=.n; a=${a}m; a=${a}p; a=${a}rc; cat ../$a",
    "four, in PowerShell": '$a=\'rc\'; $a="p$a"; $a="m$a"; $a="n$a"; $a=".$a"; cat "../$a"',
}


@pytest.mark.parametrize("steps", STEPS)
def test_pieces_in_an_order_that_makes_no_store_pass(asked, steps):
    line = STEPS[steps]
    assert {route: set(asked(line, route)) for route in ROUTES} == {r: set() for r in ROUTES}


def test_the_lines_are_judged_within_the_stated_time_and_memory(tmp_path):
    assert not over_the_bounds(list(STEPS.values()), tmp_path)
