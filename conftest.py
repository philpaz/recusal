# Present so pytest puts the repo root on sys.path and `import recusal` resolves
# without an editable install.
import os

import pytest


@pytest.fixture(autouse=True)
def _the_current_folder_is_left_as_found():
    """A test that moves the process into another folder and leaves it there fails
    itself: a later test that reads a path against the current folder would otherwise
    fail far from the cause (on Windows a temporary folder may be on another drive).
    Move with ``monkeypatch.chdir``, which moves back."""
    before = os.getcwd()
    yield
    after = os.getcwd()
    if after != before:
        os.chdir(before)
        pytest.fail(f"the test left the current folder at {after}, not {before}")
