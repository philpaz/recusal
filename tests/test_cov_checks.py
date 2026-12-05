"""Behaviours of ``recusal.checks`` that the main suites leave unproven.

Each test names the property it protects: a threshold of the wrong type fails the
check instead of crashing it, a window whose boundaries disagree about time zones is
refused with a truthful reason, a plain date is compared fairly against a naive
datetime window and refused against an aware one, ``Z`` and ``+HH:MM``/``-HH:MM``
offsets are honoured, and rows that expose columns as attributes are read.
"""

from types import SimpleNamespace

from recusal.checks import date_range, null_rate, required_keys


def test_a_non_numeric_threshold_fails_the_check_instead_of_raising():
    rows = [{"email": "a@example.com"}]
    finding = null_rate(rows, "email", max_rate="0.5")
    assert finding.passed is False
    assert "max_rate must be a finite number" in finding.message


def test_a_window_mixing_aware_and_naive_boundaries_is_refused_with_its_reason():
    rows = [{"d": "2026-06-01T00:00:00Z"}]
    finding = date_range(rows, "d", "2026-01-01T00:00:00Z", "2026-12-31T00:00:00")
    assert finding.passed is False
    assert "mixed timezone-awareness between boundaries" in finding.message


def test_a_plain_date_is_compared_as_midnight_inside_a_naive_datetime_window():
    window = ("2026-01-01T00:00:00", "2026-12-31T00:00:00")
    inside = date_range([{"d": "2026-06-01"}], "d", *window)
    assert inside.passed is True
    outside = date_range([{"d": "2027-01-01"}, {"d": "2026-03-03"}], "d", *window)
    assert outside.passed is False
    assert outside.context["violation_count"] == 1


def test_a_plain_date_against_an_aware_window_counts_as_a_violation():
    # a date has no zone, so placing it inside an aware window would be a guess
    finding = date_range([{"d": "2026-06-01"}], "d", "2026-01-01T00:00:00Z", "2026-12-31T00:00:00Z")
    assert finding.passed is False
    assert finding.context["violation_count"] == 1


def test_utc_and_signed_offsets_are_honoured_when_placing_a_value_in_the_window():
    rows = [
        {"d": "2026-06-01T12:00:00Z"},  # inside
        {"d": "2026-06-01T20:00:00+02:00"},  # 18:00Z, inside
        {"d": "2026-06-01T23:30:00-05:00"},  # 04:30Z on 2 June, outside
    ]
    finding = date_range(rows, "d", "2026-06-01T00:00:00Z", "2026-06-02T00:00:00Z")
    assert finding.passed is False
    assert finding.context["violation_count"] == 1


def test_rows_that_have_every_required_key_pass_and_name_the_keys():
    finding = required_keys([{"id": 1, "email": "x"}, {"id": 2, "email": "y"}], ["id", "email"])
    assert finding.passed is True
    assert finding.message == "all rows have required keys: id, email."


def test_rows_exposing_columns_as_attributes_are_read():
    rows = [SimpleNamespace(email=e) for e in ("a@x", "b@x", "c@x", None)]
    finding = null_rate(rows, "email", max_rate=0.25)
    assert finding.passed is True
    assert finding.context["null_rate"] == 0.25
