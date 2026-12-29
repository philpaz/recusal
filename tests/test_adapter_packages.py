"""The adapter packages under ``adapters/`` are separate distributions, and the kernel does
not know they exist.

No SDK is imported: these read the package metadata and sources. They hold the boundary the
separation exists for: ``recusal`` keeps zero runtime dependencies and imports nothing from
an adapter, each adapter depends on the kernel through its public surface only, and what an
adapter's wheel declares matches what is in the tree.
"""

import ast
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTERS = ROOT / "adapters"

#: Every adapter package: directory, distribution name, import name, the framework's
#: distribution it must depend on.
PACKAGES = {
    "openai-agents-mcp": (
        "recusal-openai-agents-mcp",
        "recusal_openai_agents_mcp",
        "openai-agents",
    ),
    "crewai": ("recusal-crewai", "recusal_crewai", "crewai"),
    "langchain": ("recusal-langchain", "recusal_langchain", "langchain"),
    "langgraph": ("recusal-langgraph", "recusal_langgraph", "langgraph"),
    "openai-agents": ("recusal-openai-agents", "recusal_openai_agents", "openai-agents"),
    "google-adk": ("recusal-google-adk", "recusal_google_adk", "google-adk"),
    "llamaindex": ("recusal-llamaindex", "recusal_llamaindex", "llama-index-core"),
    "openai": ("recusal-openai", "recusal_openai", "openai"),
    "pydantic-ai": ("recusal-pydantic-ai", "recusal_pydantic_ai", "pydantic-ai-slim"),
}

#: The kernel modules an adapter may import. ``recusal`` is the public package surface;
#: ``recusal.invocation`` is public from 0.14.0 (CHANGELOG.md) and ``recusal.audit`` is the
#: audit module the README documents.
KERNEL_IMPORTS = {"recusal", "recusal.audit", "recusal.invocation"}

#: The public names ``recusal.invocation`` 0.18.0 adds. A name of the kernel is public for
#: an adapter where this document or the changelog calls it public (STABILITY.md "Adapter
#: packages"): each of these is named in the changelog, under the heading of the release
#: that adds it.
INVOCATION_0_18_0 = {
    "KEYWORD",
    "POSITION",
    "ObjectDropped",
    "KindDiffers",
    "HeldObjectDropped",
    "UnjudgedParameter",
    "judge_tool",
    "judged_parameters",
    "refusal_reason",
}

#: Names an adapter may take from a kernel module that is otherwise off limits.
#: ``identity_getter`` is public from 0.14.0 (CHANGELOG.md) and lives beside the Claude
#: Code hook, whose other names an adapter has no business importing.
KERNEL_NAMES = {"recusal.claude_code": {"identity_getter", "findings_of"}}

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="tomllib is in the standard library from Python 3.11"
)


def _project(directory: str) -> dict:
    import tomllib

    return tomllib.loads((ADAPTERS / directory / "pyproject.toml").read_text(encoding="utf-8"))


def _sources(directory: str):
    return sorted((ADAPTERS / directory / "src").rglob("*.py"))


def _imports(path: Path) -> set:
    """Every absolute module a file imports, at any depth."""
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module)
    return found


def test_every_adapter_directory_is_registered_here():
    on_disk = {path.parent.name for path in ADAPTERS.glob("*/pyproject.toml")}
    assert on_disk == set(PACKAGES), sorted(on_disk ^ set(PACKAGES))


def test_the_kernel_declares_no_dependency_and_names_no_adapter():
    import tomllib

    kernel = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert kernel["project"]["dependencies"] == []
    assert kernel["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["recusal"]
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for _, (distribution, module, _framework) in PACKAGES.items():
        assert distribution not in text and module not in text


def test_the_kernel_imports_nothing_from_an_adapter():
    modules = {module for _, module, _ in PACKAGES.values()}
    for path in sorted((ROOT / "recusal").rglob("*.py")):
        tops = {name.split(".")[0] for name in _imports(path)}
        assert not tops & modules, f"{path.name} imports an adapter package"
        assert "adapters" not in tops, path.name


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_is_its_own_distribution_depending_on_the_kernel(directory):
    distribution, module, framework = PACKAGES[directory]
    project = _project(directory)["project"]
    assert project["name"] == distribution
    assert project["license"] == "Apache-2.0"
    requirements = project["dependencies"]
    kernel = [r for r in requirements if re.match(r"recusal(?![-\w])", r)]
    assert len(kernel) == 1, requirements
    # A floor at the release that made `decide` public, and a ceiling below the next major.
    assert re.fullmatch(r"recusal>=0\.\d+\.\d+,<1", kernel[0]), kernel[0]
    assert any(r.startswith(framework) for r in requirements), requirements
    for requirement in requirements:
        assert ">=" in requirement and "<" in requirement, f"{requirement} is not bounded"
    # an adapter that imports another adapter declares it as a requirement
    imported = {name.split(".")[0] for path in _sources(directory) for name in _imports(path)}
    for other, (other_dist, other_module, _f) in PACKAGES.items():
        if other != directory and other_module in imported:
            assert any(r.startswith(other_dist + ">=") for r in requirements), other_dist


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_builds_with_the_kernels_pinned_backend(directory):
    import tomllib

    kernel = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert _project(directory)["build-system"] == kernel["build-system"]


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_ships_the_repository_license(directory):
    license_file = ADAPTERS / directory / "LICENSE"
    assert license_file.read_bytes() == (ROOT / "LICENSE").read_bytes()
    assert _project(directory)["project"]["license-files"] == ["LICENSE", "NOTICE"]


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_ships_the_repository_notice(directory):
    """Apache-2.0 section 4(d): a redistribution carries the NOTICE, so every wheel ships it."""
    notice_file = ADAPTERS / directory / "NOTICE"
    assert notice_file.read_bytes() == (ROOT / "NOTICE").read_bytes()


def test_the_kernel_ships_the_notice():
    import tomllib

    kernel = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert kernel["project"]["license-files"] == ["LICENSE", "NOTICE"]
    assert b"Copyright 2026 Philip Paz" in (ROOT / "NOTICE").read_bytes()


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_wheel_packages_the_module_the_metadata_names(directory):
    _, module, _ = PACKAGES[directory]
    hatch = _project(directory)["tool"]["hatch"]
    assert hatch["build"]["targets"]["wheel"]["packages"] == [f"src/{module}"]
    assert hatch["version"]["path"] == f"src/{module}/__init__.py"
    init = (ADAPTERS / directory / "src" / module / "__init__.py").read_text(encoding="utf-8")
    assert re.search(r'^__version__ = "\d+\.\d+\.\d+"$', init, re.M)


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_every_exported_name_is_defined(directory):
    _, module, _ = PACKAGES[directory]
    tree = ast.parse(
        (ADAPTERS / directory / "src" / module / "__init__.py").read_text(encoding="utf-8")
    )
    exported = next(
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "__all__"
    )
    bound = {"__version__"}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            bound.update(alias.asname or alias.name for alias in node.names)
    assert set(exported) <= bound, sorted(set(exported) - bound)
    assert not [name for name in exported if name.startswith("_") and name != "__version__"]


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_reaches_the_kernel_through_its_public_surface_only(directory):
    """No ``recusal._private`` module, no ``recusal.claude_code`` internals, and no import
    of the repository's examples or tests: an installed adapter has neither."""
    siblings = {module for key, (_d, module, _f) in PACKAGES.items() if key != directory}
    for path in _sources(directory):
        for name in _imports(path):
            top = name.split(".")[0]
            if top == "recusal" and name not in KERNEL_NAMES:
                assert name in KERNEL_IMPORTS, f"{path.name} imports {name}"
            assert top not in {"examples", "tests", "adapters"}, f"{path.name} imports {name}"
            # another adapter is reached through its public, top-level names only
            if top in siblings:
                assert name == top, f"{path.name} imports {name}, private to {top}"


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_takes_only_the_named_public_names_from_a_guarded_kernel_module(
    directory,
):
    for path in _sources(directory):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in KERNEL_NAMES, f"{path.name}: import {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module in KERNEL_NAMES:
                taken = {alias.name for alias in node.names}
                extra = sorted(taken - KERNEL_NAMES[node.module])
                assert not extra, f"{path.name} takes {extra} from {node.module}"


def test_the_names_the_invocation_module_adds_in_0_18_0_are_defined_and_in_the_changelog():
    from recusal import invocation

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for name in sorted(INVOCATION_0_18_0):
        assert hasattr(invocation, name), name
        assert f"`{name}`" in changelog or f"`{name}(" in changelog, name


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_takes_only_public_names_of_the_invocation_module(directory):
    """A name an adapter takes from ``recusal.invocation`` is one the module defines
    without a leading underscore, and the changelog names it."""
    from recusal import invocation

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for path in _sources(directory):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module == "recusal.invocation":
                for alias in node.names:
                    assert not alias.name.startswith("_"), (path.name, alias.name)
                    assert hasattr(invocation, alias.name), (path.name, alias.name)
                    assert f"`{alias.name}" in changelog, (path.name, alias.name)


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_has_no_default_policy_and_no_demo_code(directory):
    """What to refuse is the adopter's decision. A library gate that fell back to a
    demonstration policy would allow everything that policy does not name."""
    # the names looked for are the examples' own: under another name none would be found
    demos = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "examples").glob("*_gate.py"))
    assert " as sql_scope_policy " in demos and "\nEXECUTED: " in demos and "def main(" in demos
    for path in _sources(directory):
        text = path.read_text(encoding="utf-8")
        assert "sql_scope_policy" not in text, path.name
        assert "EXECUTED" not in text and "def main(" not in text, path.name
        # demo code edits the import path or exits the process; naming SystemExit to let
        # it pass through untouched is neither
        assert "sys.path" not in text, path.name
        assert "raise SystemExit" not in text and "sys.exit(" not in text, path.name


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_ci_builds_installs_and_smoke_tests_the_wheel(directory):
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert f"adapters/{directory}/smoke_test.py" in ci
    assert f"python -m build --no-isolation --outdir dist-adapters adapters/{directory}" in ci
    assert (ADAPTERS / directory / "smoke_test.py").is_file()
    assert (ADAPTERS / directory / "README.md").is_file()


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_every_adapter_wheel_job_covers_312_and_its_declared_minimum(directory):
    project = _project(directory)["project"]
    minimum = project["requires-python"].removeprefix(">=")
    minimum_environment = f"/tmp/adapter-py{minimum.replace('.', '')}"
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci.split(f"  adapter-{directory}-wheel:\n", 1)[1].split("\n  # ", 1)[0]
    _, module, _framework = PACKAGES[directory]

    assert f"name: {project['name']} wheel (build, install, smoke)" in job
    versions = re.findall(r'^\s+python-version: "([\d.]+)"$', job, re.M)
    assert versions == ["3.12", minimum], (directory, versions)
    adapter_build = f"python -m build --no-isolation --outdir dist-adapters adapters/{directory}"
    assert job.count(adapter_build) == 1
    assert job.count("python -m pip install --require-hashes -r release-requirements.txt") == 1
    assert f"python -m venv {minimum_environment}" in job
    builds = [
        match.start()
        for match in re.finditer(r"python -m build --no-isolation --outdir dist-adapters", job)
    ]
    minimum_setup = job.rindex(f'python-version: "{minimum}"')
    assert len(builds) == 2 + sum(
        requirement.split(">", 1)[0] in {values[0] for values in PACKAGES.values()}
        for requirement in project["dependencies"]
    ), (directory, builds)
    assert max(builds) < minimum_setup, (directory, "wheel build moved off Python 3.12")

    lock = f"requirements/adapter-{directory}.txt"
    lock_roots = (ROOT / lock).read_text(encoding="utf-8").splitlines()[0]
    assert f"| python>={minimum}" in lock_roots, (directory, lock_roots)
    assert job.count(f"pip install --quiet --require-hashes -r {lock}") == 2
    assert job.count("/tmp/adapter/bin/pip check") == 1
    assert job.count(f"{minimum_environment}/bin/pip check") == 1

    # Include companion adapter wheels required by LangChain and OpenAI Agents MCP.
    distribution_modules = {values[0]: values[1] for values in PACKAGES.values()}
    wheel_files = {"dist-adapters/recusal-*.whl"}
    wheel_files.add(f"dist-adapters/{project['name'].replace('-', '_')}-*.whl")
    for requirement in project["dependencies"]:
        dependency = re.match(r"[A-Za-z0-9_.-]+", requirement).group(0)
        if dependency in distribution_modules:
            wheel_files.add(f"dist-adapters/{dependency.replace('-', '_')}-*.whl")
    installs = [
        line.strip().split("--no-deps ", 1)[1].split()
        for line in job.splitlines()
        if "/bin/pip install --quiet --no-deps " in line
    ]
    assert len(installs) == 2, (directory, installs)
    assert all(sorted(install) == sorted(wheel_files) for install in installs), (
        directory,
        installs,
    )

    smoke = f'cd /tmp && {{environment}}/bin/python "$GITHUB_WORKSPACE/adapters/{directory}/smoke_test.py"'
    assert job.count(smoke.format(environment="/tmp/adapter")) == 1
    assert job.count(smoke.format(environment=minimum_environment)) == 1
    type_checks = re.findall(r"^\s+cd /tmp && (/tmp/[^ ]+/bin/python -m mypy .+)$", job, re.M)
    assert len(type_checks) == 2, (directory, type_checks)
    flags = [command.split("-m mypy ", 1)[1] for command in type_checks]
    assert flags[0].removeprefix("--python-version 3.12 ") == flags[1].removeprefix(
        f"--python-version {minimum} "
    ), (directory, flags)
    assert flags[0].startswith("--python-version 3.12 ")
    assert flags[1].startswith(f"--python-version {minimum} ")
    assert all(f"-p {module}" in command for command in flags)
    assert any(command.startswith("/tmp/adapter/bin/python ") for command in type_checks)
    assert any(command.startswith(f"{minimum_environment}/bin/python ") for command in type_checks)


@pytest.mark.parametrize("directory", sorted(PACKAGES))
def test_the_adapter_ships_inline_types_and_ci_checks_them_as_installed(directory):
    """``py.typed`` is a claim to every user's type checker. It is made only where CI
    type-checks the installed package against the framework's own types, with the
    checker the kernel pins."""
    import tomllib

    _, module, _ = PACKAGES[directory]
    marker = ADAPTERS / directory / "src" / module / "py.typed"
    assert marker.is_file() and marker.read_bytes() == b""
    assert "Typing :: Typed" in _project(directory)["project"]["classifiers"]
    kernel = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev = kernel["project"]["optional-dependencies"]["dev"]
    pin = next(spec for spec in dev if spec.startswith("mypy"))
    flags = "--check-untyped-defs --warn-unused-ignores --warn-redundant-casts"
    ci_flags = f"--python-version 3.12 {flags}"
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = ci.split(f"  adapter-{directory}-wheel:\n", 1)[1].split("\n  # ", 1)[0]
    if directory in {
        "pydantic-ai",
        "openai",
        "openai-agents",
        "openai-agents-mcp",
        "langchain",
        "langgraph",
    }:
        ci_flags = (
            "--python-version 3.12 --check-untyped-defs --disallow-untyped-defs --disallow-incomplete-defs "
            "--warn-unused-ignores --warn-redundant-casts"
        )
    elif directory == "crewai":
        ci_flags = (
            "--python-version 3.12 --check-untyped-defs --disallow-untyped-defs --disallow-incomplete-defs "
            "--warn-unused-ignores --warn-redundant-casts"
        )
    elif directory == "google-adk":
        ci_flags = (
            "--python-version 3.12 --check-untyped-defs --disallow-untyped-defs "
            "--disallow-incomplete-defs --warn-unused-ignores --warn-redundant-casts"
        )
    # the checker is a root of the hash-locked file the job installs, at the kernel's pin
    lock = (ROOT / "requirements" / f"adapter-{directory}.txt").read_text(encoding="utf-8")
    assert pin in lock.splitlines()[0].split()
    assert (
        f"/tmp/adapter/bin/pip install --quiet --require-hashes -r requirements/adapter-{directory}.txt"
        in job
    )
    assert f"cd /tmp && /tmp/adapter/bin/python -m mypy {ci_flags} -p {module}\n" in job
    build = (ROOT / ".github" / "workflows" / "build-adapter-dist.yml").read_text("utf-8")
    assert (
        '/tmp/wheelcheck/bin/pip install --quiet --require-hashes -r "requirements/adapter-$DIRECTORY.txt"'
        in build
    )
    assert f'-m mypy {flags} -p "$MODULE"' in build


def _table(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    return text.split("<!-- adapter-packages:start -->", 1)[1].split(
        "<!-- adapter-packages:end -->", 1
    )[0]


def test_the_architecture_table_lists_exactly_the_packages_and_their_requirements():
    rows = re.findall(
        r"^\| `([\w-]+)` \| `adapters/([\w-]+)` \| `(\w+)` \| `([^`]+)` \| (3\.\d+)\+ \|$",
        _table("docs/ARCHITECTURE.md"),
        re.M,
    )
    documented = {
        directory: (dist, module, req, python) for dist, directory, module, req, python in rows
    }
    assert set(documented) == set(PACKAGES), sorted(set(documented) ^ set(PACKAGES))
    for directory, (distribution, module, framework) in PACKAGES.items():
        project = _project(directory)["project"]
        dist, mod, requirement, python = documented[directory]
        assert (dist, mod) == (distribution, module)
        assert requirement in project["dependencies"], requirement
        assert requirement.startswith(framework)
        assert project["requires-python"] == f">={python}"


def test_the_readme_table_lists_exactly_the_packages():
    rows = re.findall(r"^\| \[`([\w-]+)`\]\(([^)]+)\) \|", _table("README.md"), re.M)
    expected = {
        (dist, f"https://github.com/philpaz/recusal/tree/main/adapters/{directory}")
        for directory, (dist, _module, _framework) in PACKAGES.items()
    }
    assert set(rows) == expected, sorted(set(rows) ^ expected)
    table = _table("README.md")
    for _dist, module, _framework in PACKAGES.values():
        assert f"from {module} import" in table, module


def test_the_readme_links_every_package_to_its_page_on_pypi():
    """Each adapter is published under its own name. Its row in the README's table links its
    PyPI page with a badge of the version PyPI serves, and the top of the README links the
    kernel's page beside the website."""
    table = _table("README.md")
    for dist, _module, _framework in PACKAGES.values():
        badge = f"[![PyPI](https://img.shields.io/pypi/v/{dist})](https://pypi.org/project/{dist}/)"
        assert table.count(badge) == 1, dist
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    top = readme.split("**Contents:**", 1)[0]
    assert "**On PyPI: [recusal](https://pypi.org/project/recusal/)**" in top


def _diagram_edges(rel):
    """The ``a --> b`` edges of the one Mermaid diagram in a document."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    blocks = re.findall(r"```mermaid\n(.*?)```", text, re.S)
    assert len(blocks) == 1, f"{rel} has {len(blocks)} Mermaid diagrams"
    return set(re.findall(r"^\s*([a-z0-9-]+) --> ([a-z0-9-]+)\s*$", blocks[0], re.M)), blocks[0]


def test_the_dependency_diagram_is_the_packages_and_their_requirements():
    """Every adapter points at the kernel, an adapter that requires another points at it,
    and nothing points out of the kernel: the picture is the dependency metadata."""
    edges, block = _diagram_edges("adapters/README.md")
    expected = set()
    for directory, (distribution, _module, _framework) in PACKAGES.items():
        expected.add((distribution, "recusal"))
        for requirement in _project(directory)["project"]["dependencies"]:
            name = re.match(r"[A-Za-z0-9_.-]+", requirement).group(0)
            if name.startswith("recusal-"):
                expected.add((distribution, name))
    assert edges == expected, sorted(edges ^ expected)
    assert not [source for source, _target in edges if source == "recusal"]
    for distribution, _module, _framework in PACKAGES.values():
        assert distribution in block, distribution


def test_the_readme_opening_counts_the_adapters_that_exist():
    words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    opening = readme.split("## See it refuse", 1)[0]
    assert f"[{words[len(PACKAGES)]} adapter packages](#the-kernel-and-its-adapters)" in opening
    assert "## The kernel and its adapters\n" in readme
    index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    assert f"the {words[len(PACKAGES)]} installable gates" in index
    assert "(../adapters/README.md)" in index


def test_negative_control_the_import_reader_sees_a_private_kernel_import(tmp_path):
    probe = tmp_path / "probe.py"
    probe.write_text("from recusal.claude_code import decide\nimport examples.x\n", "utf-8")
    assert _imports(probe) == {"recusal.claude_code", "examples.x"}
    assert not {"recusal.claude_code"} <= KERNEL_IMPORTS
