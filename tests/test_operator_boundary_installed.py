"""The operator boundary through an installed wheel: the 0.23 release requirement run once, on
the signed C2SP path, with the customer's own check run from an install rather than from this
checkout ("Each attempt is detected by the customer's verify, or the limit is stated plainly
and the headline narrowed to match").

What it does, as an operator and a customer would:

1. It builds a wheel from this checkout with pip and the build backend pyproject.toml pins, or
   takes the one ``RECUSAL_WHEEL`` names, and prints the wheel's name and SHA-256.
2. It makes a new virtual environment in a temporary folder and installs the wheel there with
   the witness extra (``recusal[witness]``), as a customer does, and the pytest this run uses,
   to drive the file below. It prints what was installed.
3. It copies tests/test_operator_boundary.py, alone, into a folder outside any checkout and
   runs it there with that environment's Python and ``RECUSAL_INSTALLED_COMMAND`` set to that
   environment's ``recusal`` command. Every check the file makes is then the customer's
   ``recusal audit check LOG --checkpoint-file FILE --key LOG-KEY --witness WITNESS-KEY``,
   run from the install; every key is made by the install's ``recusal key generate``; the
   operator's log, its delivery and the reference witness are the install's library; and the
   file asserts that recusal is imported from the install and from nowhere else.

It passes only where every test in that file passes in the install, none skipped, and those
are exactly the tests the file defines, each named below under the attempt it tests
(:data:`ATTEMPTS`): the operator controlling the log's signer, forging an entry, and dropping
or holding back records before they reach the witness; and the limits the file states.

Every process it starts runs with a decoy home (``HOME``, ``USERPROFILE``, ``CODEX_HOME``) and a
temporary folder inside this test's own, and without ``PYTHONPATH``, so nothing of this
checkout is importable there. pip runs ``--isolated`` (no user configuration, no ``PIP_*``
variables), with its cache in this test's folder.

Where it is skipped. Building and installing need pip 22.3 or later for this interpreter (for
``--python``, which installs into an environment made without pip, so no ``ensurepip`` is
needed), the ``venv`` module, and the build backend and cryptography from an index or pip's
cache. Where a step of building or installing cannot be done here, the test is skipped and
says which step and why. With ``RECUSAL_REQUIRE_INSTALLED_WHEEL=1`` it fails instead: a
release check must not pass on a skip."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, NoReturn, Optional, Sequence, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[1]
BOUNDARY = ROOT / "tests" / "test_operator_boundary.py"
#: A built wheel to install instead of one built from this checkout.
GIVEN = os.environ.get("RECUSAL_WHEEL")
#: Set to 1: a step of building or installing that cannot be done fails the test.
REQUIRED = os.environ.get("RECUSAL_REQUIRE_INSTALLED_WHEEL") == "1"
#: Seconds any one step may take.
STEP_SECONDS = 900
#: What no process this test starts inherits: what would put this checkout, or another
#: install, or other test options, in front of the install under test.
DROPPED = (
    "PYTHONPATH",
    "PYTHONHOME",
    "VIRTUAL_ENV",
    "__PYVENV_LAUNCHER__",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "RECUSAL_INSTALLED_COMMAND",
)

#: Each test of tests/test_operator_boundary.py, under the attempt by the operator it tests.
ATTEMPTS: Dict[str, Tuple[str, ...]] = {
    "the control: the command is the install's, and the honest history is witnessed": (
        "test_the_command_is_the_recusal_imported",
        "test_the_honest_history_is_witnessed",
    ),
    "(a) the operator controls the log's signer": (
        "test_a_rewritten_history_signed_by_the_log_key_alone_is_witness_missing",
        "test_a_rewritten_history_cosigned_by_a_witness_the_customer_did_not_configure",
        "test_the_witness_s_checkpoint_beside_a_log_rewritten_under_it_is_a_conflict",
    ),
    "(b) forging an entry": (
        "test_an_entry_forged_inside_the_witnessed_prefix_is_a_conflict",
        "test_an_entry_edited_in_place_inside_the_witnessed_prefix_is_broken",
        "test_an_entry_forged_after_the_witnessed_prefix_is_unwitnessed_never_witnessed",
        "test_a_cosignature_forged_under_the_witness_s_name_and_key_id_fails",
        "test_a_line_under_the_witness_s_name_by_another_key_is_witness_missing",
        "test_the_witness_s_cosignature_copied_from_another_checkpoint_fails",
    ),
    "(c) dropping or holding back records": (
        "test_records_withheld_stay_unwitnessed_and_with_nothing_cosigned_since_the_checkpoint_ages",
        "test_a_log_cut_below_the_witnessed_size_is_short",
        "test_the_witness_refuses_a_rollback_and_cosigns_next_only_what_extends",
        "test_a_split_view_is_refused_by_the_one_witness",
    ),
    "limits, stated": (
        "test_limit_a_record_the_operator_never_writes_is_not_seen",
        "test_limit_records_held_back_and_left_out_show_nowhere_overdue_is_the_witness_s_silence",
        "test_limit_records_held_back_and_left_out_while_the_old_head_is_cosigned_again_show_nowhere",
        "test_limit_an_entry_written_false_and_delivered_is_witnessed_as_written",
        "test_limit_a_witness_that_colludes_cosigns_a_rewritten_history",
        "test_limit_a_witness_key_handed_over_by_the_operator_passes_as_the_customer_s",
        "test_limit_without_witness_the_log_key_is_the_operator_vouching_for_itself",
    ),
}


def _attempt(name: str) -> str:
    """The attempt a test of the file (``name``, with its parameters, if any) is named under."""
    base = name.split("[", 1)[0]
    return next((a for a, names in ATTEMPTS.items() if base in names), "named under none")


def test_every_test_of_the_operator_boundary_is_named_under_one_attempt():
    """The file's tests and :data:`ATTEMPTS` are one list: a test added there is placed here,
    under the attempt it tests, before the installed run can pass."""
    defined = re.findall(r"^def (test_\w+)\(", BOUNDARY.read_text(encoding="utf-8"), re.M)
    named = [name for names in ATTEMPTS.values() for name in names]
    assert len(set(named)) == len(named)
    assert sorted(defined) == sorted(named)


def _version() -> str:
    """The package version this checkout's source names (pyproject.toml reads it from there)."""
    text = (ROOT / "recusal" / "__init__.py").read_text(encoding="utf-8")
    found = re.search(r'^__version__ = "([^"]+)"$', text, re.M)
    assert found is not None, "recusal/__init__.py names no __version__"
    return found.group(1)


def _installed_version(name: str) -> Optional[str]:
    """The version of the distribution ``name`` this interpreter has, or ``None``."""
    from importlib import metadata

    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Run:
    """The processes of one installed run, in the folder ``top``: each with a decoy home and
    temporary folder there, each command and what it printed shown."""

    def __init__(self, top: Path) -> None:
        self.top = top
        self.home, self.temp, self.cache = top / "home", top / "temp", top / "pip-cache"
        for folder in (self.home, self.temp):
            folder.mkdir()

    def env(self, **extra: str) -> Dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in DROPPED}
        home, temp = str(self.home), str(self.temp)
        env.update(HOME=home, USERPROFILE=home, CODEX_HOME=home)
        env.update(TMP=temp, TEMP=temp, TMPDIR=temp)
        env.update(extra)
        return env

    def run(self, args: Sequence[str], cwd: Path, **extra: str) -> Tuple[int, str]:
        """``args`` as a process in ``cwd``: its exit code and what it printed (stdout, then
        stderr), both shown."""
        print(f"$ {' '.join(args)}")
        done = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=self.env(**extra),
            cwd=str(cwd),
            timeout=STEP_SECONDS,
        )
        printed = done.stdout + done.stderr
        print(printed.rstrip("\n"))
        print(f"exit {done.returncode}")
        return done.returncode, printed

    def step(self, what: str, args: Sequence[str]) -> str:
        """A step of building or installing: what it printed, or the test is skipped (or
        fails, with :data:`REQUIRED`) where it cannot be done here."""
        try:
            code, printed = self.run(args, self.top)
        except (OSError, subprocess.TimeoutExpired) as exc:
            _cannot(what, f"{type(exc).__name__}: {exc}")
        if code != 0:
            tail = "\n".join(printed.strip().splitlines()[-12:])
            _cannot(what, f"exit {code}:\n{tail}")
        return printed


def _cannot(what: str, why: str) -> NoReturn:
    message = f"the installed-wheel run cannot {what} here: {why}"
    if REQUIRED:
        pytest.fail(message + "\n(RECUSAL_REQUIRE_INSTALLED_WHEEL=1: a skip is a failure)")
    pytest.skip(message)


def _pip(*args: str) -> List[str]:
    return [sys.executable, "-m", "pip", *args]


#: What every pip step is given: no user configuration, no prompt, no version check (its cache
#: in the test's folder follows, per step, as ``--cache-dir``).
PIP_OPTIONS = ("--isolated", "--disable-pip-version-check", "--no-input")
#: What a pip step that downloads is given after its command's name.
QUIET = ("--progress-bar", "off")


def _cases(junit: Path) -> List[Tuple[str, str]]:
    """Each test case the junit report at ``junit`` holds: its name, and ``passed``,
    ``failure``, ``error`` or ``skipped``."""
    out = []
    for case in ET.parse(str(junit)).getroot().iter("testcase"):
        tags = [child.tag for child in case if child.tag in ("failure", "error", "skipped")]
        out.append((case.get("name", ""), tags[0] if tags else "passed"))
    return out


def test_the_operator_s_three_attempts_through_an_installed_wheel(tmp_path):
    run = Run(tmp_path)
    version = _version()
    cache = ("--cache-dir", str(run.cache))

    # pip, for this interpreter, without this checkout on its path
    found = re.match(r"pip ([0-9]+)\.([0-9]+)", run.step("find pip", _pip("--version")))
    if found is None or (int(found.group(1)), int(found.group(2))) < (22, 3):
        _cannot("install into a new environment", "it needs pip 22.3 or later (--python)")

    # 1. the wheel: built from this checkout, or given
    if GIVEN is None:
        wheels = tmp_path / "wheel"
        build = _pip(*PIP_OPTIONS, "wheel", *QUIET, "--no-deps", *cache, "--wheel-dir", str(wheels))
        run.step("build the wheel", [*build, str(ROOT)])
        built = sorted(wheels.glob("recusal-*.whl"))
        assert len(built) == 1, built
        wheel = built[0]
    else:
        wheel = Path(GIVEN).resolve()
        assert wheel.is_file(), f"RECUSAL_WHEEL names no file: {GIVEN}"
    assert wheel.name == f"recusal-{version}-py3-none-any.whl", wheel.name
    print(f"the wheel: {wheel.name}, sha256 {_sha256(wheel)}")

    # 2. a new environment, and the wheel installed there with the witness extra
    venv = tmp_path / "venv"
    run.step("make a new environment", [sys.executable, "-m", "venv", "--without-pip", str(venv)])
    bin_ = venv / ("Scripts" if os.name == "nt" else "bin")
    python = bin_ / ("python.exe" if os.name == "nt" else "python")
    command = bin_ / ("recusal.exe" if os.name == "nt" else "recusal")
    wants = [f"{wheel}[witness]", f"pytest=={pytest.__version__}"]
    crypto = _installed_version("cryptography")
    if crypto is not None:  # the cryptography this suite runs with, the dev lock's
        wants.append(f"cryptography=={crypto}")
    into = _pip("--python", str(python), *PIP_OPTIONS)
    run.step("install the wheel", [*into, "install", *QUIET, *cache, *wants])
    frozen = run.step("list what is installed", [*into, "list", "--format=freeze"])
    assert f"recusal=={version}" in frozen.splitlines(), frozen
    assert any(line.startswith("cryptography==") for line in frozen.splitlines()), frozen
    assert command.is_file(), f"the install has no recusal command at {command}"

    # 3. the file, alone, in a folder outside any checkout, run from the install
    folder = tmp_path / "run"
    (folder / "tests").mkdir(parents=True)
    copy = folder / "tests" / BOUNDARY.name
    shutil.copyfile(str(BOUNDARY), str(copy))
    print(f"{copy.name}: sha256 {_sha256(copy)}, this checkout's: {_sha256(BOUNDARY)}")
    assert copy.read_bytes() == BOUNDARY.read_bytes()
    code, where = run.run([str(python), "-c", "import recusal; print(recusal.__file__)"], folder)
    assert code == 0, where
    assert venv.resolve() in Path(where.strip()).resolve().parents, where
    junit = tmp_path / "boundary.xml"
    pytest_args = ["-p", "no:cacheprovider", "-v", "-rA", "--junitxml", str(junit)]
    pytest_args += ["--basetemp", str(tmp_path / "boundary-tmp"), f"tests/{BOUNDARY.name}"]
    code, printed = run.run(
        [str(python), "-m", "pytest", *pytest_args],
        folder,
        RECUSAL_INSTALLED_COMMAND=str(command),
    )
    assert junit.is_file(), printed[-4000:]
    cases = _cases(junit)

    # each attempt: every one of its tests passed in the install, none skipped
    for attempt in ATTEMPTS:
        print(f"{attempt}:")
        for name, outcome in cases:
            if _attempt(name) == attempt:
                print(f"  {outcome}: {name}")
    missed = [f"{_attempt(n)}: {n}: {o}" for n, o in cases if o != "passed"]
    assert not missed, "in the install, these did not pass:\n" + "\n".join(missed)
    ran = {name.split("[", 1)[0] for name, _ in cases}
    assert ran == {name for names in ATTEMPTS.values() for name in names}
    assert code == 0, printed[-4000:]
