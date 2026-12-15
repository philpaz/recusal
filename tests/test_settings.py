"""The settings file, end to end: what a person writes in ``.recusal.json``, read by
:func:`recusal.settings.settings_policy`, judged through :func:`recusal.decide` and put on
an audit log, with whether the tool ran checked beside the record.

Every test writes its own home folder and projects in a temporary folder and points HOME
and USERPROFILE there: no test reads or writes a real settings file."""

import json
import os
import threading

import pytest

from recusal import AuditLog, decide
from recusal.audit import load
from recusal.settings import SETTINGS_NAME, SettingsError, load_settings, settings_policy

CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}
#: a list nested deeper than Python's JSON parser follows on 3.9 to 3.13
DEEP = "[" * 30000 + "]" * 30000


def _parser_stops_on(text):
    """Whether this interpreter's JSON parser raises RecursionError on ``text``: 3.14 reads
    nesting this deep, and then the strict schema refuses the file instead."""
    try:
        json.loads(text)
    except RecursionError:
        return True
    return False


#: what the reader says about a refuse list nested that deep, on this interpreter
DEEP_SAYS = (
    "nested too deeply" if _parser_stops_on(DEEP) else "refuse[0]: each entry must be an object"
)


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A home folder and two projects, each with a `build` folder; the call runs in the
    first project."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    projects = []
    for name in ("one", "two"):
        project = tmp_path / name
        (project / "build").mkdir(parents=True)
        (project / "src").mkdir()
        projects.append(project)
    monkeypatch.chdir(projects[0])
    return home, projects[0], projects[1]


def _write(folder, doc):
    data = doc if isinstance(doc, (bytes, str)) else json.dumps(doc)
    path = folder / SETTINGS_NAME
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _run(policy, command, log):
    """Ask the gate through decide, on the record, and run the 'tool' only if it was not
    refused: what ran and what the record says, side by side."""
    ran = []
    decision = decide("Bash", {"command": command}, policy, audit=log, surface="test")[0]
    if decision != "deny":
        ran.append(command)
    entry = load(log.path)[-1]
    return decision, ran, entry


def test_a_cleanup_the_home_file_allows_runs_and_its_entry_and_settings_are_on_the_record(
    place, tmp_path
):
    home, project, _other = place
    _write(home, CLEANUP)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    policy = settings_policy(str(project))
    decision, ran, entry = _run(policy, "rm -rf build", log)
    assert decision != "deny" and ran == ["rm -rf build"]
    control = entry["action"]["control"]
    assert control["settings_sha256"] == policy.settings.sha256
    assert control["settings_sources"] == [str(home / SETTINGS_NAME)]
    assert control["settings_entries"] == [f"allow remove build ({home / SETTINGS_NAME})"]


def test_the_same_cleanup_is_refused_where_the_project_protects_the_folder(place, tmp_path):
    home, _one, project = place
    _write(home, CLEANUP)
    _write(project, {"version": 1, "protect": ["build/"]})
    os.chdir(project)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    policy = settings_policy(str(project))
    decision, ran, entry = _run(policy, "rm -rf build", log)
    assert decision == "deny" and ran == []
    checks = [f["check"] for f in entry["failures"]]
    assert "settings_protect" in checks and "destructive_command" in checks
    message = next(f["message"] for f in entry["failures"] if f["check"] == "settings_protect")
    assert "'build/'" in message and str(project / SETTINGS_NAME) in message
    control = entry["action"]["control"]
    assert control["settings_sources"] == [str(home / SETTINGS_NAME), str(project / SETTINGS_NAME)]
    assert control["settings_entries"] == [f"protect 'build/' ({project / SETTINGS_NAME})"]


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf build src",  # one target the exception does not name
        "rm -rf build; rm -rf src",  # more than one command
        "rm -rf build && ls",
        "rm -rf ../two/build",  # outside this project
        "rm -rf .",  # the project itself
        "rm -rf build/sub/..",  # not plainly the folder
        'rm -rf "build"',  # quoted: a word the shell changes
        "rm -rf b*",
        "rm -rf $HOME/build",
        "sudo rm -rf build",
        "rm -rfv build",  # a flag the exception does not read
        "find build -delete",
        "rm -rf dist",  # a folder the home file does not name
    ],
)
def test_a_cleanup_line_that_is_not_exactly_the_allowed_folder_stays_refused(
    place, tmp_path, command
):
    home, project, _other = place
    _write(home, CLEANUP)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), command, log)
    assert decision == "deny" and ran == [], command
    assert "settings_entries" not in entry["action"]["control"], command


def test_every_target_must_qualify_and_two_allowed_folders_may_go_together(place, tmp_path):
    home, project, _other = place
    _write(
        home,
        {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build", "dist"]}]},
    )
    (project / "dist").mkdir()
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    policy = settings_policy(str(project))
    assert _run(policy, "rm -rf build dist", log)[0] != "deny"
    assert _run(policy, "rm -r -f ./build/ dist", log)[0] != "deny"
    assert _run(policy, "rm -rf build dist src", log)[0] == "deny"


def test_the_exception_waives_only_the_delete_refusal_never_another_check(place, tmp_path):
    from recusal.deny_list import DEFAULT_PROTECTED_PATHS

    home, project, _other = place
    _write(home, CLEANUP)
    policy = settings_policy(str(project))
    # without settings the same policy refuses exactly as the deny-list does
    plain = settings_policy(str(project), home=str(tmp_path / "nowhere"))
    assert [f.check for f in plain("Bash", {"command": "rm -rf build"})] == ["destructive_command"]
    assert policy("Bash", {"command": "rm -rf build"}) == []
    # where another check also refuses the allowed line, that refusal stays, and the grant,
    # which changes no decision there, waives nothing (review of 0.22.0, finding 5)
    guarded = settings_policy(str(project), protected_paths=DEFAULT_PROTECTED_PATHS + ("build",))
    assert [f.check for f in guarded("Bash", {"command": "rm -rf build"})] == [
        "destructive_command",
        "self_protection",
    ]


def test_a_protected_folder_below_the_cleanup_folder_keeps_the_cleanup_refused(place):
    home, project, _other = place
    _write(home, CLEANUP)
    _write(project, {"version": 1, "protect": ["build/keep"]})
    checks = [f.check for f in settings_policy(str(project))("Bash", {"command": "rm -rf build"})]
    assert "settings_protect" in checks and "destructive_command" in checks


def test_with_no_project_root_the_policy_judges_cleanup_as_the_deny_list_does(place):
    home, _project, _other = place
    _write(home, CLEANUP)
    found = settings_policy(None)("Bash", {"command": "rm -rf build"})
    assert [f.check for f in found] == ["destructive_command"]


def test_a_caller_cannot_write_settings_provenance_where_no_settings_are_in_force(place, tmp_path):
    _home, project, _other = place
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    forged = {"settings_sha256": "0" * 64, "settings_sources": ["x"], "settings_entries": ["y"]}
    decide(
        "Bash",
        {"command": "pytest -q"},
        settings_policy(str(project)),
        audit=log,
        surface="test",
        control=forged,
    )
    control = load(log.path)[-1]["action"]["control"]
    assert not {"settings_sha256", "settings_sources", "settings_entries"} & set(control)


def test_with_no_project_root_ordinary_work_is_judged_and_cleanup_gets_no_exception(
    place, tmp_path
):
    home, _project, _other = place
    _write(home, CLEANUP)
    policy = settings_policy(None)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, _entry = _run(policy, "pytest -q", log)
    assert decision != "deny" and ran == ["pytest -q"]
    decision, ran, entry = _run(policy, "rm -rf build", log)
    assert decision == "deny" and ran == []
    assert "settings_entries" not in entry["action"]["control"]


@pytest.mark.parametrize(
    "where, text, says",
    # short ids: pytest puts the id in an environment variable, which Windows caps
    ids=lambda value: str(value)[:48],
    argvalues=[
        ("home", '{"version": 1, "version": 1}', "holds the same key twice"),
        ("home", '{"version": 1, "hunter2": 1, "hunter2": 2}', "holds the same key twice"),
        (
            "home",
            '{"version": 1, "allow": [{"rule": "credential_read", "remove": ["build"]}]}',
            "no exception can name that rule",
        ),
        (
            "home",
            '{"version": 1, "allow": [{"rule": "destructive_command", "remove": ["src"]}]}',
            "only build, dist, node_modules",
        ),
        (
            "home",
            '{"version": 1, "allow": [{"rule": "destructive_command", "git": ["reset --hard"]}]}',
            "only 'clean -fdx' can be named",
        ),
        ("home", '{"version": 2}', '"version" must be 1'),
        ("home", '{"version": 1, "hunter2": "x"}', "not one of allow, protect, refuse, version"),
        ("home", '{"version": 1, "protect": false}', "write it in that project's settings file"),
        ("home", '{"version": 1, "protect": null}', "write it in that project's settings file"),
        ("home", '{"version": 1, "protect": []}', "write it in that project's settings file"),
        ("home", '{"version": 1, "allow": null}', '"allow" must be a list'),
        ("home", '{"version": 1, "allow": false}', '"allow" must be a list'),
        ("home", '{"version": 1, "refuse": {}}', '"refuse" must be a list'),
        ("project", '{"version": 1, "protect": null}', '"protect" must be a list'),
        ("project", '{"version": 1, "protect": false}', '"protect" must be a list'),
        (
            "home",
            '{"version": 1, "refuse": ' + DEEP + "}",
            DEEP_SAYS,
        ),
        (
            "home",
            '{"version": 1, "refuse": ['
            + ", ".join(['{"program": "npm", "words": ["x"]}'] * 65)
            + "]}",
            "holds more than 64 entries",
        ),
        (
            "project",
            '{"version": 1, "protect": [' + ", ".join(['"a/"'] * 65) + "]}",
            "holds more than 64 entries",
        ),
        (
            "home",
            '{"version": 1, "allow": [{"rule": "destructive_command", "remove": ['
            + ", ".join(['"build"'] * 65)
            + "]}]}",
            "holds more than 64 entries",
        ),
        (
            "home",
            '{"version": 1, "refuse": [{"program": "npm", "words": ['
            + ", ".join(['"x"'] * 65)
            + "]}]}",
            "holds more than 64 entries",
        ),
        ("home", '{"version": 1}' + " " * 65536, "larger than 65536 bytes"),
        ("home", "{not json", "not valid JSON"),
        (
            "project",
            '{"version": 1, "allow": []}',
            "read only from the settings file in the home folder",
        ),
        ("project", '{"version": 1, "protect": ["../elsewhere"]}', "a folder inside the project"),
        ("project", '{"version": 1, "protect": ["/etc"]}', "not an absolute one"),
    ],
)
def test_a_settings_file_that_cannot_be_read_refuses_every_call_naming_the_file(
    place, where, text, says
):
    home, project, _other = place
    path = _write(home if where == "home" else project, text)
    with pytest.raises(SettingsError) as raised:
        load_settings(str(home), str(project))
    assert str(path) in str(raised.value) and says in str(raised.value)
    assert "hunter2" not in str(raised.value)
    policy = settings_policy(str(project))
    for tool, args in (("Bash", {"command": "pytest -q"}), ("Read", {"file_path": "README.md"})):
        found = policy(tool, args)
        assert [f.check for f in found] == ["settings_error"], (tool, found)
        assert str(path) in found[0].message and "hunter2" not in found[0].message


def test_a_caller_cannot_write_the_settings_provenance(place, tmp_path):
    home, project, _other = place
    _write(home, CLEANUP)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    forged = {"settings_sha256": "0" * 64, "settings_entries": ["allow remove src"]}
    decide(
        "Bash",
        {"command": "rm -rf build"},
        settings_policy(str(project)),
        audit=log,
        surface="test",
        control=forged,
    )
    control = load(log.path)[-1]["action"]["control"]
    assert control["settings_sha256"] != "0" * 64
    assert control["settings_entries"] == [f"allow remove build ({home / SETTINGS_NAME})"]


def test_two_calls_at_once_under_different_settings_each_record_their_own(
    place, tmp_path, monkeypatch
):
    home, one, two = place
    _write(home, CLEANUP)
    _write(two, {"version": 1, "protect": ["build/"]})
    # both calls are inside their policies before either is recorded (review of 0.22.0,
    # finding 10: meeting only before the call, one slot shared by both policies could pass)
    _held_inside_the_policy(monkeypatch, threading.Barrier(2))
    policies = {"one": settings_policy(str(one)), "two": settings_policy(str(two))}
    logs = {name: AuditLog(str(tmp_path / f"{name}.jsonl")) for name in policies}
    out = {}

    def ask(name):
        # the same line under each project's settings, at the same moment
        out[name] = decide(
            "Bash", {"command": "rm -rf build"}, policies[name], audit=logs[name], surface="test"
        )[0]

    os.chdir(one)
    threads = [threading.Thread(target=ask, args=(name,)) for name in policies]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out["one"] != "deny"
    # project two's root is two, but the call runs in one: its target is not under two's
    # root, so no project exception applies and the default refusal stands
    assert out["two"] == "deny"
    first = load(logs["one"].path)[-1]["action"]["control"]
    second = load(logs["two"].path)[-1]["action"]["control"]
    assert first["settings_entries"] == [f"allow remove build ({home / SETTINGS_NAME})"]
    assert "settings_entries" not in second
    assert first["settings_sha256"] != second["settings_sha256"]


def _held_inside_the_policy(monkeypatch, meet):
    """Every settings policy built after this waits at ``meet`` inside each call, after it
    has started the call's record and before it writes an entry to it: two calls at once
    are then both inside the policy before either is recorded."""
    from recusal import deny_list

    real = deny_list.deny_list_policy

    def held(**options):
        inner = real(**options)

        def policy(tool_name, tool_input):
            found = inner(tool_name, tool_input)
            meet.wait(timeout=60)
            return found

        return policy

    monkeypatch.setattr(deny_list, "deny_list_policy", held)


def test_two_calls_at_once_through_one_policy_each_record_their_own_entry(
    place, tmp_path, monkeypatch
):
    """Review of the shipped 0.22.0, finding 10: the test above gives each thread its own
    policy, so it passed with the per-call variable replaced by one plain slot per policy.
    Here one policy judges two calls at once, in two threads held together inside the
    policy call: one granted by the home file, one refused by the project's protect entry.
    Each record names its own call's entry and no other."""
    home, project, _other = place
    _write(home, CLEANUP)
    path = _write(project, PROTECT)
    _held_inside_the_policy(monkeypatch, threading.Barrier(2))
    shared = settings_policy(str(project))
    calls = {
        "grant": ("Bash", {"command": "rm -rf build"}),
        "protect": ("Write", {"file_path": "infra/a.tf", "content": "x"}),
    }
    logs = {name: AuditLog(str(tmp_path / f"{name}.jsonl")) for name in calls}
    out = {}

    def ask(name):
        tool, tool_input = calls[name]
        out[name] = decide(tool, tool_input, shared, audit=logs[name], surface="test")[0]

    threads = [threading.Thread(target=ask, args=(name,)) for name in calls]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out == {"grant": "defer", "protect": "deny"}
    grant = load(logs["grant"].path)[-1]["action"]["control"]["settings_entries"]
    protect = load(logs["protect"].path)[-1]["action"]["control"]["settings_entries"]
    assert grant == [f"allow remove build ({home / SETTINGS_NAME})"]
    assert protect == [f"protect 'infra/' ({path})"]


REFUSE = {
    "version": 1,
    "refuse": [
        {"program": "npm", "words": ["publish"]},
        {"program": "kubectl", "words": ["delete"]},
        {"program": "git", "words": ["push origin main"]},
    ],
}


@pytest.mark.parametrize(
    "command",
    [
        "npm publish",
        "npm --registry r publish",
        "NPM.cmd Publish",
        "/usr/bin/npm publish",
        "sudo env A=1 npx npm publish",
        'bash -c "npm publish"',
        "x=publish; npm $x",
        "npm test && npm publish",
        "kubectl --namespace prod --context c delete pod x",
        "git push origin main",
        "git -C . push origin main",
        "git push --force origin main",  # an option between the words
        "git push origin feature main",  # still pushes main
    ],
)
def test_a_refuse_entry_refuses_its_command_however_it_is_run(place, command):
    home, project, _other = place
    _write(home, REFUSE)
    found = settings_policy(str(project))("Bash", {"command": command})
    assert "settings_refuse" in [f.check for f in found], command


@pytest.mark.parametrize(
    "command",
    [
        "npm ci",
        "npm run publish-docs",
        "echo npm publish",
        "git push origin feature",
        "kubectl get pods",
    ],
)
def test_a_refuse_entry_leaves_other_work_alone(place, command):
    home, project, _other = place
    _write(home, REFUSE)
    assert settings_policy(str(project))("Bash", {"command": command}) == [], command


def test_a_project_file_may_refuse_and_the_refusal_names_the_entry_on_the_record(place, tmp_path):
    _home, project, _other = place
    path = _write(
        project, {"version": 1, "refuse": [{"program": "terraform", "words": ["destroy"]}]}
    )
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    policy = settings_policy(str(project))
    decision, ran, entry = _run(policy, "terraform -chdir=infra destroy", log)
    assert decision == "deny" and ran == []
    message = next(f["message"] for f in entry["failures"] if f["check"] == "settings_refuse")
    assert "terraform destroy" in message and str(path) in message
    assert entry["action"]["control"]["settings_entries"] == [f"refuse terraform destroy ({path})"]
    # the same entry refuses an MCP shell's argument list too
    found = policy("mcp__shell__run", {"cmd": "terraform", "args": ["destroy", "-auto-approve"]})
    assert [f.check for f in found] == ["settings_refuse"]


@pytest.mark.parametrize(
    "entry, says",
    [
        ({"program": "/usr/bin/npm", "words": ["publish"]}, "with no path or blank"),
        ({"program": "npm", "words": ["--force"]}, "none an option or quoted"),
        ({"program": "npm", "words": ["push  origin"]}, "none an option or quoted"),
        ({"program": "npm", "words": []}, "a list of words or phrases"),
        ({"program": "npm", "words": ["publish"], "hunter2": "x"}, "and nothing else"),
    ],
)
def test_a_refuse_entry_that_cannot_be_read_refuses_every_call(place, entry, says):
    _home, project, _other = place
    path = _write(project, {"version": 1, "refuse": [entry]})
    found = settings_policy(str(project))("Bash", {"command": "ls"})
    assert [f.check for f in found] == ["settings_error"]
    assert str(path) in found[0].message and says in found[0].message


@pytest.mark.parametrize(
    "entry, says",
    [
        ("inf*", "no wildcard or brace"),
        ("*", "no wildcard or brace"),
        ("infra/*.tf", "no wildcard or brace"),
        ("in?ra/", "no wildcard or brace"),
        ("[i]nfra/", "no wildcard or brace"),
        ("{infra,ops}/", "no wildcard or brace"),
        (" infra", "no blank at either end"),
        ("infra ", "no blank at either end"),
        ("infra /live", "no blank at either end"),
        ("infra/\tlive", "no blank at either end"),
    ],
)
def test_a_protect_entry_that_would_protect_nothing_refuses_every_call(place, entry, says):
    """Review of the shipped 0.22.0, finding 8: an entry is matched as written, name by
    name, so a wildcard, a brace list or a stray blank protected no folder, and the file
    was taken as protecting one (`touch infra/x` passed under `inf*`). The file is refused,
    naming the entry's place, as any entry that cannot be read is."""
    _home, project, _other = place
    (project / "infra").mkdir()
    path = _write(project, {"version": 1, "protect": ["ok/", entry]})
    found = settings_policy(str(project))("Bash", {"command": "touch infra/x"})
    assert [f.check for f in found] == ["settings_error"]
    assert f"{path}: protect[1]" in found[0].message and says in found[0].message


@pytest.mark.parametrize(
    "entry",
    ["$PWD/infra", "infra/$X", "%TEMP%/x", "infra\u0000", "in\nfra", "infra/\x7f"],
    ids=repr,
)
def test_a_protect_entry_with_a_variable_or_a_control_character_refuses_every_call(place, entry):
    """Review of fix-0.22.1: these loaded and protected no folder, a variable being matched
    as written and no folder name the gate reads holding a control character."""
    _home, project, _other = place
    path = _write(project, {"version": 1, "protect": ["ok/", entry]})
    found = settings_policy(str(project))("Bash", {"command": "ls"})
    assert [f.check for f in found] == ["settings_error"]
    assert f"{path}: protect[1]" in found[0].message and "no variable" in found[0].message


#: Entries no Windows folder can have, or that name one by a name not its own: they loaded
#: and protected nothing there (review of fix-0.22.1). Elsewhere each is a folder's name.
NOT_ON_WINDOWS = [
    "CON",
    "nul/",
    "aux.d/x",
    "COM1.txt",
    "lpt\u00b9",
    "...",
    "infra/../",
    "in|fra/",
    'in"fra/',
    "infra</",
    "infra>/",
    "INFRA~1",
    "src/INFRA~12/",
]


@pytest.mark.parametrize("entry", NOT_ON_WINDOWS, ids=repr)
def test_an_entry_no_windows_folder_can_have_refuses_every_call_there(place, entry):
    _home, project, _other = place
    path = _write(project, {"version": 1, "protect": [entry]})
    found = settings_policy(str(project))("Bash", {"command": "ls"})
    if os.name == "nt" or entry == "infra/../":
        assert [f.check for f in found] == ["settings_error"], entry
        assert f"{path}: protect[0]" in found[0].message
    else:
        assert found == [], entry


@pytest.mark.parametrize("system", ["nt", "posix"])
def test_the_windows_names_are_errors_on_windows_only(monkeypatch, system):
    from recusal import settings

    monkeypatch.setattr(settings.os, "name", system)
    for entry in [e for e in NOT_ON_WINDOWS if e != "infra/../"]:
        if system == "nt":
            with pytest.raises(SettingsError, match="Windows can hold"):
                settings._protect_of("f", [entry])
        else:
            assert settings._protect_of("f", [entry])[0][0] == entry
    # names Windows can hold load on both
    for entry in ["infra", "a.b/c d/", ".github/workflows/", "console/", "nul1", "comx"]:
        assert settings._protect_of("f", [entry])[0][0] == entry


def test_a_protect_entry_with_a_blank_or_dot_inside_a_name_is_read(place):
    _home, project, _other = place
    _write(project, {"version": 1, "protect": ["my infra/", ".github/", "a.b/c d/"]})
    policy = settings_policy(str(project))
    assert policy("Bash", {"command": "ls"}) == []
    assert "settings_protect" in [f.check for f in policy("Bash", {"command": "touch a.b/c\\ d/x"})]


GIT_CLEAN = {"version": 1, "allow": [{"rule": "destructive_command", "git": ["clean -fdx"]}]}


def test_git_clean_is_allowed_only_by_its_own_entry_and_on_the_record(place, tmp_path):
    home, project, _other = place
    _write(home, GIT_CLEAN)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), "git clean -fdx", log)
    assert decision != "deny" and ran == ["git clean -fdx"]
    assert entry["action"]["control"]["settings_entries"] == [
        f"allow git clean up to -fdx ({home / SETTINGS_NAME}); judged git clean -fdx"
    ]
    # its own consent: the cleanup entry alone does not allow it, and it does not allow cleanup
    assert _run(settings_policy(str(project)), "rm -rf build", log)[0] == "deny"
    _write(home, CLEANUP)
    assert _run(settings_policy(str(project)), "git clean -fdx", log)[0] == "deny"


@pytest.mark.parametrize(
    "allow, command, refuse",
    [
        (CLEANUP, "rm -rf build", {"program": "rm", "words": ["build"]}),
        (GIT_CLEAN, "git clean -fdx", {"program": "git", "words": ["clean"]}),
    ],
)
def test_a_grant_is_on_the_record_only_where_it_let_the_call_through(
    place, tmp_path, allow, command, refuse
):
    """Review of the shipped 0.22.0, finding 5: with a home grant and a project refuse
    entry for the same call, the call was refused and the record named both entries, as
    though the grant had changed the decision. Only the entry that refused it is named,
    and the refusal the grant would have waived stays among the failures."""
    home, project, _other = place
    _write(home, allow)
    path = _write(project, {"version": 1, "refuse": [refuse]})
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), command, log)
    assert decision == "deny" and ran == []
    label = f"{refuse['program']} {refuse['words'][0]}"
    assert entry["action"]["control"]["settings_entries"] == [f"refuse {label} ({path})"]
    checks = [f["check"] for f in entry["failures"]]
    assert "settings_refuse" in checks and "destructive_command" in checks
    # the same grant with nothing else refusing is on the record, and lets the call through
    _write(project, {"version": 1})
    decision, ran, entry = _run(settings_policy(str(project)), command, log)
    assert decision != "deny" and ran == [command]
    assert entry["action"]["control"]["settings_entries"][0].startswith("allow ")


@pytest.mark.parametrize(
    "command, judged",
    [
        ("git clean -fd", "-fd"),
        ("git clean -f -d -x", "-fdx"),
        ("git clean -xdf", "-xdf"),
        ("git clean -f", "-f"),
    ],
)
def test_the_record_keeps_the_grant_and_the_invocation_judged_apart(
    place, tmp_path, command, judged
):
    """The grant is a ceiling (Philip, 2026-12-11): a call within it is allowed, and the
    record names both what the entry grants and the flags of the line the gate judged."""
    home, project, _other = place
    _write(home, GIT_CLEAN)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), command, log)
    assert decision != "deny" and ran == [command]
    assert entry["action"]["control"]["settings_entries"] == [
        f"allow git clean up to -fdx ({home / SETTINGS_NAME}); judged git clean {judged}"
    ]


@pytest.mark.parametrize("command", ["git clean -fd", "git clean -f -d -x", "git clean -xdf"])
def test_the_git_entry_allows_git_clean_with_its_own_flags(place, command):
    home, project, _other = place
    _write(home, GIT_CLEAN)
    assert settings_policy(str(project))("Bash", {"command": command}) == [], command


@pytest.mark.parametrize(
    "command",
    [
        "git clean -ffdx",  # a second -f also deletes nested repositories
        "git clean -fdx src",
        "git -C sub clean -fdx",
        "git clean -fdx && ls",
        "git clean --force",
        "git clean -fdxe keep",
        "git clean -fdxq",  # a flag the entry does not name
        "git clean '-fdx'",  # quoted: a word the shell changes
        "git reset --hard",
    ],
)
def test_a_line_that_is_not_plainly_git_clean_with_those_flags_stays_refused(place, command):
    home, project, _other = place
    _write(home, GIT_CLEAN)
    found = settings_policy(str(project))("Bash", {"command": command})
    assert "destructive_command" in [f.check for f in found], command


def test_git_clean_is_refused_with_no_root_outside_it_or_over_a_protected_folder(place):
    home, project, other = place
    _write(home, GIT_CLEAN)
    assert settings_policy(None)("Bash", {"command": "git clean -fdx"}) != []
    assert settings_policy(str(other))("Bash", {"command": "git clean -fdx"}) != []
    _write(project, {"version": 1, "protect": ["src/generated"]})
    found = settings_policy(str(project))("Bash", {"command": "git clean -fdx"})
    assert "settings_protect" in [f.check for f in found]
    assert "'src/generated'" in next(f.message for f in found if f.check == "settings_protect")
    # run inside a folder the protected one is not in, it is allowed
    os.chdir(project / "build")
    assert settings_policy(str(project))("Bash", {"command": "git clean -fdx"}) == []


def test_git_clean_is_judged_in_the_folder_the_host_names_for_the_call(place):
    """The Claude Code hook names the event's cwd for the call (round two of fix-0.22.1):
    `git clean` is judged there, not in the process's folder."""
    from recusal.settings import call_folder

    home, project, _other = place
    _write(home, GIT_CLEAN)
    _write(project, {"version": 1, "protect": ["src/generated"]})
    policy = settings_policy(str(project))
    os.chdir(project)  # the process over the protected folder, the call in build
    with call_folder(str(project / "build")):
        assert policy("Bash", {"command": "git clean -fdx"}) == []
    os.chdir(project / "build")  # the process in build, the call at the root
    with call_folder(str(project)):
        found = policy("Bash", {"command": "git clean -fdx"})
    assert "settings_protect" in [f.check for f in found]


PROTECT = {"version": 1, "protect": ["infra/", ".github/workflows/"]}
PATCH = "\n".join(
    ["*** Begin Patch", "*** Update File: infra/a.tf", "@@", "-a", "+b", "*** End Patch"]
)


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("Write", {"file_path": "infra/main.tf", "content": "x"}),
        ("Edit", {"file_path": "./INFRA/a.tf", "old_string": "a", "new_string": "b"}),
        ("NotebookEdit", {"notebook_path": "infra/n.ipynb", "new_source": "x"}),
        ("apply_patch", {"command": PATCH}),
        ("Bash", {"command": "echo x > infra/a.tf"}),
        ("Bash", {"command": "sed -i s/a/b/ infra/a.tf"}),
        ("Bash", {"command": "echo x > in\\fra/a.tf"}),  # bash reads `in\fra` as `infra`
        ("Bash", {"command": "cp src/a infra/"}),
        ("Bash", {"command": "mv infra old"}),
        ("Bash", {"command": "cd infra && echo x > a.tf"}),
        ("Bash", {"command": "d=infra; rm $d/a.tf"}),
        ("Bash", {"command": "echo x > .github/workflows/ci.yml"}),
        ("Bash", {"command": "mv .github elsewhere"}),  # a folder holding a protected one
        ("Bash", {"command": "touch infra/new.tf"}),  # a line that only creates
        ("Bash", {"command": "mkdir infra/modules"}),
        ("Bash", {"command": "mkdir -p infra/a/b"}),
        ("Bash", {"command": "cd infra && touch x"}),
        ("Bash", {"command": r"MKDIR.EXE infra\x"}),
        ("Bash", {"command": "md infra/x"}),
        ("Bash", {"command": "mkfifo infra/p"}),
        ("PowerShell", {"command": "mkdir infra/x"}),
        ("mcp__shell__run", {"cmd": "rm", "args": ["infra/a.tf"]}),
    ],
)
def test_a_change_to_a_protected_folder_is_refused_naming_the_entry(place, tool, tool_input):
    _home, project, _other = place
    (project / "infra").mkdir()
    path = _write(project, PROTECT)
    found = settings_policy(str(project))(tool, tool_input)
    protect = [f for f in found if f.check == "settings_protect"]
    assert protect, (tool, tool_input)
    assert str(path) in protect[0].message
    assert "'infra/'" in protect[0].message or "'.github/workflows/'" in protect[0].message


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("Write", {"file_path": "myinfra/main.tf", "content": "x"}),
        ("Write", {"file_path": "notinfra/x", "content": "x"}),
        ("Write", {"file_path": "src/infra.py", "content": "x"}),
        ("Read", {"file_path": "infra/a.tf"}),
        ("Bash", {"command": "cat infra/a.tf"}),
        ("Bash", {"command": "echo x > src/a.py"}),
        ("Bash", {"command": "cp a.txt ."}),  # a write that holds the root is not a removal
        ("Bash", {"command": "echo x > .github/ISSUE_TEMPLATE.md"}),
        ("Bash", {"command": "pytest -q"}),
        ("Bash", {"command": "touch src/a.py"}),
        ("Bash", {"command": "mkdir -p build/infra"}),
        ("Bash", {"command": "mkdir infrastructure"}),
        ("Bash", {"command": "cat infra/touch.md"}),
    ],
)
def test_work_beside_a_protected_folder_is_not_refused(place, tool, tool_input):
    _home, project, _other = place
    _write(project, PROTECT)
    assert settings_policy(str(project))(tool, tool_input) == [], (tool, tool_input)


BLANK = {"version": 1, "protect": ["my infra/", "a/my infra/"]}


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("Write", {"file_path": "my infra/a.tf", "content": "x"}),
        ("Bash", {"command": 'echo x > "my infra/a.tf"'}),
        ("Bash", {"command": "echo x > 'my infra/a.tf'"}),
        ("Bash", {"command": r"echo x > my\ infra/a.tf"}),
        ("Bash", {"command": 'echo x >"my infra/a.tf"'}),
        ("Bash", {"command": 'echo x > "my infra/a.tf'}),  # an unbalanced quote
        ("Bash", {"command": 'mv "my infra" old'}),
        ("Bash", {"command": 'mv old "my infra"'}),
        ("Bash", {"command": 'cp src/a "my infra/"'}),
        ("Bash", {"command": 'rm "my infra/a.tf"'}),
        ("Bash", {"command": 'cd "my infra" && echo x > a.tf'}),
        ("Bash", {"command": 'echo x | tee "a/my infra/b.tf"'}),
        ("Bash", {"command": "mv a elsewhere"}),  # the folder holding a protected one
        ("Bash", {"command": 'touch "my infra/x"'}),
        ("Bash", {"command": r"mkdir a/my\ infra/x"}),
    ],
)
def test_a_protected_folder_with_a_blank_in_its_name_is_protected_in_the_shell_too(
    place, tool, tool_input
):
    _home, project, _other = place
    (project / "my infra").mkdir()
    (project / "a" / "my infra").mkdir(parents=True)
    _write(project, BLANK)
    found = settings_policy(str(project))(tool, tool_input)
    assert "settings_protect" in [f.check for f in found], (tool, tool_input)


@pytest.mark.parametrize(
    "command",
    [
        'cat "my infra/a.tf"',
        'ls "my infra"',
        'echo x > "my infrastructure/a.tf"',
        "echo x > my/infra.tf",
        'echo x > "src/my infra.txt"',
    ],
)
def test_beside_a_protected_folder_with_a_blank_in_its_name_is_not_refused(place, command):
    _home, project, _other = place
    _write(project, BLANK)
    assert settings_policy(str(project))("Bash", {"command": command}) == [], command


def test_a_protected_change_is_on_the_record_and_no_root_means_no_project_file(place, tmp_path):
    _home, project, _other = place
    path = _write(project, PROTECT)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), "echo x > infra/a.tf", log)
    assert decision == "deny" and ran == []
    assert entry["action"]["control"]["settings_entries"] == [f"protect 'infra/' ({path})"]
    # with no trusted root the project's file is never read, so nothing names it
    assert settings_policy(None)("Bash", {"command": "echo x > infra/a.tf"}) == []


def test_a_write_after_a_cd_is_read_from_the_folder_it_cds_into(place):
    _home, project, _other = place
    path = _write(project, {"version": 1, "protect": ["infra/live"]})
    policy = settings_policy(str(project))
    found = policy("Bash", {"command": "cd infra && echo x > live/a.tf"})
    assert "settings_protect" in [f.check for f in found]
    assert str(path) in next(f.message for f in found if f.check == "settings_protect")
    assert policy("Bash", {"command": "cd infra && echo x > test/a.tf"}) == []


@pytest.mark.parametrize(
    "tool, tool_input",
    [
        ("Bash", {"command": "echo x > $PWD/infra/a.tf"}),
        ("Bash", {"command": "echo x > ${PWD}/infra/a.tf"}),
        ("Bash", {"command": 'echo x > "$(pwd)/infra/a.tf"'}),
        ("Bash", {"command": "echo x > $(pwd)/infra/a.tf"}),
        ("Bash", {"command": "echo x > `pwd`/infra/a.tf"}),
        ("Bash", {"command": "cd $PWD/infra && touch a"}),
        ("Bash", {"command": "rm -rf $PWD"}),
        ("Bash", {"command": "echo x > $HOME/../one/infra/a.tf"}),
        ("Write", {"file_path": "infra./a.tf", "content": "x"}),
        ("Bash", {"command": "echo x > 'infra '/a.tf"}),
        ("Bash", {"command": "cd infra. && touch a"}),
        # found by a review of fix-0.22.1 (2026-12-13)
        ("Bash", {"command": "echo x > $( pwd )/infra/a.tf"}),
        ("Bash", {"command": "echo x > $(pwd -P)/infra/a.tf"}),
        ("Bash", {"command": "echo x > $(pwd -L)/infra/a.tf"}),
        ("Bash", {"command": "echo x > `pwd -P`/infra/a.tf"}),
        ("Bash", {"command": "echo x > ~+/infra/a.tf"}),
        ("Bash", {"command": "echo x > ${PWD%/}/infra/a.tf"}),
        ("Bash", {"command": "echo x > ${PWD:-.}/infra/a.tf"}),
        ("Bash", {"command": "echo x > $(realpath .)/infra/a.tf"}),
        ("Bash", {"command": "echo x > $(cd . && pwd)/infra/a.tf"}),
        ("Bash", {"command": 'Set-Content "$(Get-Location)\\infra\\a.tf" x'}),
        ("Bash", {"command": 'Set-Content "$($PWD.Path)\\infra\\a.tf" x'}),
        ("Bash", {"command": "Set-Content -Path:infra\\a.tf -Value x"}),
        ("Bash", {"command": "Set-Content -LiteralPath:infra\\a.tf x"}),
        ("Bash", {"command": "Out-File -FilePath:infra\\a.tf"}),
        ("Bash", {"command": 'cmd /c "echo x > %CD%\\infra\\a.tf"'}),
        ("Bash", {"command": "Set-Content Microsoft.PowerShell.Core\\FileSystem::infra\\a.tf x"}),
        ("Bash", {"command": "Set-Content FileSystem::infra\\a.tf x"}),
        ("Bash", {"command": "echo x > infra::$INDEX_ALLOCATION/a.tf"}),
        ("Bash", {"command": "echo x > infra:$i30:$INDEX_ALLOCATION/a.tf"}),
        ("Bash", {"command": "touch infra:a.tf"}),
    ],
)
def test_other_spellings_of_a_protected_path_are_read_as_it(place, tool, tool_input):
    """Review of the shipped 0.22.0, finding 2: a protected path spelled from the call's
    folder (`$PWD`, `$(pwd)`), from the home folder (`$HOME`), or with the trailing dot or
    blank Windows drops from a name, was let through. Each is read as the deny-list reads
    its own controls."""
    _home, project, _other = place
    (project / "infra").mkdir()
    _write(project, PROTECT)
    found = settings_policy(str(project))(tool, tool_input)
    assert "settings_protect" in [f.check for f in found], (tool, tool_input)


@pytest.mark.parametrize(
    "command",
    ["cd; cd one/infra && touch a.tf", "cd\ncd one/infra\ntouch a.tf", "CD; cd one/infra; touch a"],
)
def test_a_bare_cd_moves_into_the_home_folder(place, monkeypatch, command):
    """Review of fix-0.22.1: a bare `cd` moves into the home folder (bash, zsh, PowerShell 7),
    and the folder a line moved into after it was read from the call's folder instead."""
    _home, project, _other = place
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(project.parent))  # the project is home/one
    (project / "infra").mkdir()
    _write(project, PROTECT)
    policy = settings_policy(str(project))
    assert "settings_protect" in [f.check for f in policy("Bash", {"command": command})]
    # without the bare cd, the same words name one/one/infra, which is not protected
    without = command.split(";", 1)[1] if ";" in command.split("\n")[0] else command[3:]
    assert policy("Bash", {"command": without}) == [], without


@pytest.mark.skipif(os.name != "nt", reason="drive letters and long paths are Windows names")
@pytest.mark.parametrize("form", ["git bash", "long path"])
def test_windows_spellings_of_a_protected_path_are_read_as_it(place, form):
    _home, project, _other = place
    (project / "infra").mkdir()
    _write(project, PROTECT)
    root = str(project)
    if form == "git bash":
        # Git Bash and WSL write C:\x as /c/x
        posix = "/" + root[0].lower() + root[2:].replace("\\", "/")
        tool, tool_input = "Bash", {"command": f"echo x > {posix}/infra/a.tf"}
    else:
        tool, tool_input = "Write", {"file_path": "\\\\?\\" + root + "\\infra\\a.tf"}
    found = settings_policy(root)(tool, tool_input)
    assert "settings_protect" in [f.check for f in found], tool_input


def test_a_folder_moved_into_from_the_one_before_is_read_where_it_is(place):
    _home, project, _other = place
    _write(project, {"version": 1, "protect": ["a/b/c/"]})
    policy = settings_policy(str(project))
    found = policy("Bash", {"command": "cd a && cd b && cd c && echo x > f"})
    assert "settings_protect" in [f.check for f in found]
    assert policy("Bash", {"command": "cd a && cd b && echo x > f"}) == []
    assert policy("Bash", {"command": "cd a; cd ..; cd b; cd c; echo x > f"}) == []


@pytest.mark.parametrize("folder", ["$PWD/infra", "$(pwd)/infra", "$HOME/../one/infra"])
def test_a_folder_moved_into_by_another_spelling_is_read_where_it_is(place, folder):
    _home, project, _other = place
    _write(project, {"version": 1, "protect": ["infra/live/"]})
    policy = settings_policy(str(project))
    found = policy("Bash", {"command": f"cd {folder} && echo x > live/a.tf"})
    assert "settings_protect" in [f.check for f in found], folder
    assert policy("Bash", {"command": f"cd {folder} && echo x > test/a.tf"}) == []


@pytest.mark.parametrize(
    "command",
    [
        "echo $PWD > notes.txt",
        "cd $PWD && touch src/a.py",
        "echo x > src/infra./a",
        "echo x > $HOME/notes.txt",
        "cd; ls",
        "cd; echo x > notes.txt",
        "cd; cd ../one/src && touch a.py",
        "echo x > ~+/src/a.py",
        "echo x > ${PWD%/}/src/a.py",
        "echo x > $( pwd )/src/a.py",
        "Set-Content -Path:src\\a.py x",
        "Set-Content FileSystem::src\\a.py x",
        "echo x > src::$INDEX_ALLOCATION/a.py",
        "echo x > $(mktemp -d)/infra/a.tf",
        'cmd /c "echo x > %CD%\\src\\a.py"',
    ],
)
def test_the_same_spellings_beside_a_protected_folder_are_not_refused(place, command):
    _home, project, _other = place
    _write(project, PROTECT)
    assert settings_policy(str(project))("Bash", {"command": command}) == [], command


@pytest.mark.parametrize("entry", ["Infra/", "infra./"])
def test_an_entry_written_with_capitals_protects_the_folder_however_it_is_spelled(place, entry):
    # Windows drops a trailing dot from a name, so `infra.` is the folder `infra` there
    _home, project, _other = place
    _write(project, {"version": 1, "protect": [entry]})
    policy = settings_policy(str(project))
    for command in ("echo x > infra/a.tf", "echo x > INFRA/a.tf", "cd Infra && touch a"):
        assert "settings_protect" in [f.check for f in policy("Bash", {"command": command})]


#: 64 protect entries, as a project file a cloned repository ships may hold
MANY = {"version": 1, "protect": [f"p{i}/" for i in range(63)] + ["infra/"]}


def _words(n):
    return " ".join(f"w{i}" for i in range(n))


#: 64 folders, each moved into from the one before: as deep, and as many, as a call may hold
NESTED = "".join(f"cd d{i};" for i in range(64))
FOLDERS = "moves into more than 64 folders"


@pytest.mark.parametrize(
    "doc, command, says",
    [
        # the review's two lines: 14 s and 176 s on 0.22.0; refused past the folders bound
        (PROTECT, "cd a && " * 500 + "echo x > y", FOLDERS),
        (MANY, "cd a;" * 816 + "rm -rf ~", FOLDERS),
        # one folder moved into 600 times, and ten folders each 40 times: past the bound
        (PROTECT, "cd a;" * 600 + "touch " + _words(60), FOLDERS),
        (PROTECT, "".join(f"cd a{i};" for i in range(10)) * 40 + "touch x", FOLDERS),
        # 64 nested folders, 180 words, 64 entries: just under the joins bound, read
        (MANY, NESTED + "touch " + _words(180), None),
        # one folder moved into and out of 32 times, with 500 words: read once per folder
        (PROTECT, "cd a; cd ..;" * 32 + "touch " + _words(500), None),
        # each of 1,500 words the same: each word read once, in all readings
        (PROTECT, "cd a;cd b;cd c;cd d;cd e;cd f;touch " + "x " * 1500, None),
    ],
)
def test_a_long_line_is_judged_reading_a_bounded_number_of_paths(
    place, monkeypatch, doc, command, says
):
    """Review of the shipped 0.22.0, finding 4: the protect check joined every word of every
    reading with every folder a line moves into and read each against every entry, so one
    4,000-character line took 14 s with one entry and 176 s with 64; a host that lets a
    timed-out hook's call through would have let it through. The bound is counted, not
    timed: each path read is one normalisation and one compare per entry, and a count does
    not move with the machine, so this cannot flake. On 0.22.0 the count passes the bound
    within the first line, and the check stops there. No line names a protected path: each
    is passed by the protect check, or refused naming the bound it passes."""
    from recusal import settings
    from recusal.deny_list import _MAX_JOINED

    _home, project, _other = place
    _write(project, doc)
    real = settings._relative_ci
    read = []

    def counted(target, root):
        read.append(target)
        if len(read) > _MAX_JOINED:
            raise AssertionError(f"the protect check read more than {_MAX_JOINED} paths")
        return real(target, root)

    monkeypatch.setattr(settings, "_relative_ci", counted)
    found = settings_policy(str(project))("Bash", {"command": command})
    protect = [f.message for f in found if f.check == "settings_protect"]
    assert protect == ([] if says is None else [protect[0]]) and len(read) <= _MAX_JOINED
    assert says is None or says in protect[0]


def test_lines_past_the_folders_bound_are_refused_naming_it(place):
    _home, project, _other = place
    _write(project, PROTECT)
    policy = settings_policy(str(project))
    assert policy("Bash", {"command": NESTED + "touch x"}) == []
    over = "".join(f"cd d{i};" for i in range(65)) + "touch x"
    found = policy("Bash", {"command": over})
    assert [f.check for f in found] == ["settings_protect"] and FOLDERS in found[0].message
    # the bound is the call's: two lines under it, together over it
    half = "".join(f"cd d{i};" for i in range(40)) + "touch x"
    assert policy("Bash", {"command": half}) == []
    twice = {"steps": [{"command": half}, {"command": half.replace("cd d", "cd f")}]}
    found = policy("mcp__shell__run", twice)
    assert [f.check for f in found] == ["settings_protect"] and FOLDERS in found[0].message


def test_a_line_past_the_bound_is_refused_naming_it_with_the_entries_on_the_record(place, tmp_path):
    from recusal.deny_list import _MAX_JOINED

    _home, project, _other = place
    path = _write(project, PROTECT)
    # 40 nested folders (80 to read from) and 420 words: more joins than the bound, and no
    # protected path
    over = "".join(f"cd e{i};" for i in range(40)) + "touch " + _words(420)
    # the same folders and 300 words: under the bound, and passed
    under = "".join(f"cd e{i};" for i in range(40)) + "touch " + _words(300)
    policy = settings_policy(str(project))
    assert policy("Bash", {"command": under}) == []
    # the bound is the call's: two lines under it, together over it
    part = "".join(f"cd e{i};" for i in range(20)) + "touch " + _words(420)
    assert policy("Bash", {"command": part}) == []
    twice = {"steps": [{"command": part}, {"command": part.replace("cd e", "cd f")}]}
    found = policy("mcp__shell__run", twice)
    assert [f.check for f in found] == ["settings_protect"]
    assert f"joins more than {_MAX_JOINED} words" in found[0].message
    found = policy("Bash", {"command": over})
    assert [f.check for f in found] == ["settings_protect"]
    assert f"joins more than {_MAX_JOINED} words" in found[0].message
    assert str(path) in found[0].message
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    decision, ran, entry = _run(settings_policy(str(project)), over, log)
    assert decision == "deny" and ran == []
    assert entry["action"]["control"]["settings_entries"] == [
        f"protect 'infra/' ({path})",
        f"protect '.github/workflows/' ({path})",
    ]


def test_a_line_longer_than_the_deny_list_reads_is_refused_by_the_protect_check_too(place):
    _home, project, _other = place
    path = _write(project, PROTECT)
    found = settings_policy(str(project))("Bash", {"command": "echo " + "x " * 2100 + "> y"})
    protect = [f for f in found if f.check == "settings_protect"]
    assert len(protect) == 1 and "longer than 4096 characters" in protect[0].message
    assert str(path) in protect[0].message


@pytest.mark.parametrize(
    "tool, key",
    [("Write", "file_path"), ("Edit", "file_path"), ("Bash", "command")],
)
def test_the_agent_cannot_write_either_settings_file_present_or_not(place, tool, key):
    home, project, _other = place
    policy = settings_policy(str(project))
    for path in (home / SETTINGS_NAME, project / SETTINGS_NAME, project / "src" / SETTINGS_NAME):
        assert not path.exists()
        value = f'echo {{}} > "{path}"' if tool == "Bash" else str(path)
        found = policy(tool, {key: value, "content": "{}", "old_string": "a", "new_string": "b"})
        assert "self_protection" in [f.check for f in found], (tool, path)
    # reading it is not a change
    assert policy("Read", {"file_path": str(project / SETTINGS_NAME)}) == []


def test_a_built_policy_keeps_its_settings_and_an_edit_applies_by_building_a_new_one(
    place, tmp_path
):
    """An embedded policy keeps the settings it was built with (Philip, 2026-12-11):
    removing a grant from the file does not revoke it in the running policy; a policy built
    after the edit refuses and records the new digest; a broken replacement refuses."""
    home, project, _other = place
    _write(home, CLEANUP)
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    before = settings_policy(str(project))
    decision, _ran, entry = _run(before, "rm -rf build", log)
    old_digest = entry["action"]["control"]["settings_sha256"]
    assert decision != "deny"

    path = _write(home, {"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]})
    after = settings_policy(str(project))
    decision, _ran, entry = _run(before, "rm -rf build", log)
    assert decision != "deny"
    assert entry["action"]["control"]["settings_sha256"] == old_digest
    decision, _ran, entry = _run(after, "rm -rf build", log)
    assert decision == "deny"
    new_digest = entry["action"]["control"]["settings_sha256"]
    assert new_digest != old_digest
    assert "settings_entries" not in entry["action"]["control"]

    path.write_text('{"version": 1, "allow": [', encoding="utf-8")
    broken = settings_policy(str(project))
    found = broken("Bash", {"command": "ls"})
    assert [f.check for f in found] == ["settings_error"] and str(path) in found[0].message
    assert _run(before, "rm -rf build", log)[0] != "deny"  # the first still keeps its own


@pytest.mark.parametrize(
    "name, value",
    [("cleanup", frozenset({"src"})), ("protect", ()), ("sha256", "0" * 64), ("git_clean", True)],
)
def test_a_built_policy_s_settings_cannot_be_changed(place, name, value):
    """The digest is taken once, so the settings it names must stay the ones applied."""
    home, project, _other = place
    _write(home, CLEANUP)
    _write(project, PROTECT)
    policy = settings_policy(str(project))
    settings = policy.settings
    with pytest.raises(AttributeError):
        setattr(settings, name, value)
    with pytest.raises(AttributeError):
        delattr(settings, name)
    assert isinstance(settings.cleanup, frozenset) and isinstance(settings.protect, tuple)
    assert all(isinstance(parts, tuple) for _w, parts in settings.protect)
    assert settings_policy(str(project))("Bash", {"command": "rm -rf src"}) != []


def test_two_policies_judging_in_the_same_thread_keep_their_own_entries(place, tmp_path):
    """Each policy's entries for a call belong to that policy: a second policy judging in
    the same thread does not replace or clear the first one's."""
    home, project, other = place
    _write(home, CLEANUP)
    _write(project, PROTECT)
    first = settings_policy(str(project))
    second = settings_policy(str(other))
    assert first("Write", {"file_path": "infra/a.tf", "content": "x"})
    second("Bash", {"command": "ls"})
    entries = first.get_control_identity()["settings_entries"]
    assert entries and entries[0].startswith("protect 'infra/'")
    assert "settings_entries" not in second.get_control_identity()
    second.reset_control_identity()
    assert first.get_control_identity()["settings_entries"] == entries

    log_one = AuditLog(str(tmp_path / "one.jsonl"))
    log_two = AuditLog(str(tmp_path / "two.jsonl"))
    _decision, _ran, one = _run(first, "rm -rf build", log_one)
    _decision, _ran, two = _run(second, "ls", log_two)
    assert one["action"]["control"]["settings_entries"][0].startswith("allow remove build")
    assert "settings_entries" not in two["action"]["control"]
    assert one["action"]["control"]["settings_sha256"] == first.settings.sha256
    assert two["action"]["control"]["settings_sha256"] == second.settings.sha256


def test_two_tasks_judging_through_one_policy_in_the_same_thread_keep_their_own_entries(
    place,
):
    """Review of the shipped 0.22.0, finding 10: the test above uses two policies, so it
    passed with the per-call variable replaced by one plain slot per policy. Here two
    asyncio tasks in one thread share one policy, and each reads its call's entries only
    after the other task has judged its own call."""
    import asyncio

    home, project, _other = place
    _write(home, CLEANUP)
    path = _write(project, PROTECT)
    shared = settings_policy(str(project))

    async def ask(tool_name, tool_input, mine, theirs):
        shared(tool_name, tool_input)
        mine.set()
        await theirs.wait()  # the other task judges its call before this one reads
        return shared.get_control_identity().get("settings_entries")

    async def both():
        protect_done, grant_done = asyncio.Event(), asyncio.Event()
        return await asyncio.gather(
            ask("Write", {"file_path": "infra/a.tf", "content": "x"}, protect_done, grant_done),
            ask("Bash", {"command": "rm -rf build"}, grant_done, protect_done),
        )

    protect, grant = asyncio.run(both())
    assert protect == [f"protect 'infra/' ({path})"]
    assert grant == [f"allow remove build ({home / SETTINGS_NAME})"]


def test_a_snapshot_built_from_lists_holds_no_list_that_could_change_it():
    from recusal.settings import Settings, _Refuse

    phrase = ["publish"]
    parts = ["infra"]
    settings = Settings(
        cleanup=["build"],
        protect=[("infra/", parts)],
        sources=["a"],
        sha256="0" * 64,
        refuse=[_Refuse("npm", [phrase], "a", "npm publish")],
    )
    phrase.append("x")
    parts.append("x")
    assert settings.protect == (("infra/", ("infra",)),)
    assert settings.refuse[0].phrases == (("publish",),)


def test_any_failure_reading_the_settings_refuses_every_call_naming_only_its_class(
    place, monkeypatch
):
    """Beyond the errors the reader names, anything that fails while the settings are read
    gives a policy that refuses every call; the failure's own text is never repeated."""
    import recusal.settings as settings_module

    def broken(home, project_root):
        raise MemoryError("hunter2")

    _home, project, _other = place
    monkeypatch.setattr(settings_module, "load_settings", broken)
    found = settings_policy(str(project))("Bash", {"command": "ls"})
    assert [f.check for f in found] == ["settings_error"]
    assert "MemoryError" in found[0].message and "hunter2" not in found[0].message


def test_a_settings_file_is_read_no_further_than_the_limit(place, monkeypatch):
    """A large file is refused without being read whole: the reader asks for one byte past
    the limit, and no more."""
    import recusal.settings as settings_module
    from recusal.settings import MAX_SETTINGS_BYTES

    home, project, _other = place
    _write(home, '{"version": 1}' + " " * (4 * MAX_SETTINGS_BYTES))
    asked = []
    real_open = open

    class Counting:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.handle.close()

        def read(self, size=-1):
            asked.append(size)
            return self.handle.read(size)

    monkeypatch.setattr(
        settings_module, "open", lambda *a, **k: Counting(real_open(*a, **k)), raising=False
    )
    with pytest.raises(SettingsError, match="larger than"):
        load_settings(str(home), str(project))
    assert asked == [MAX_SETTINGS_BYTES + 1]
