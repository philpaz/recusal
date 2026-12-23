"""Shared by the tests: the figures a timed test measured, printed at the end of every run.

A timed test that passes says nothing of how near its bound it came. The long-line test in
test_deny_list_protected_tools.py keeps each line's figures here, passed or failed, so a run on
any system shows them without a flag.
"""


def pytest_terminal_summary(terminalreporter, config):
    figures = getattr(config, "recusal_timed_lines", None)
    if figures:
        terminalreporter.section("timed long lines")
        for line in figures:
            terminalreporter.write_line(line)
