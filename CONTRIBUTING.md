# Contributing to Recusal

Thanks for your interest. Recusal is deliberately small, and contributions should keep it
that way.

## Principles (please read first)

Recusal has a constitution, see [`CONSTITUTION.md`](CONSTITUTION.md). Two rules constrain
almost every change:

- **No model in the decision path.** Evidence-gathering may use a model *upstream*;
  adjudication must stay deterministic.
- **Don't grow the kernel.** New capability is a new check, not a change to
  `compute_verdict`. See [`docs/EXTENDING.md`](docs/EXTENDING.md).
- **The same evidence gives the same verdict on every supported Python.** A check that
  passes on 3.12 and fails on 3.9 for the same input breaks the determinism the whole
  project rests on. Standard-library parsers whose accepted input changed between
  versions are therefore not used in `recusal/`: `date.fromisoformat`,
  `datetime.fromisoformat` and `time.fromisoformat` accept more formats from Python 3.11
  on (`20260615`, `2026-06-15T10:00:00.5`, `2026-W24-1`). Parse against one explicit
  grammar instead, and reject everything else on every version.
  `tests/test_cross_version_determinism.py` enforces this in CI.

Before proposing anything that changes behavior, read [`STABILITY.md`](STABILITY.md): it
lists what is frozen, what each version number promises, and why a manifest schema change
is now a major release. A PR that crosses one of those lines is not rejected, but it needs
to say so in its own description.

## Development setup

```bash
git clone https://github.com/philpaz/recusal
cd recusal
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest -q
```

Python 3.9+. **Zero runtime dependencies**, please keep `recusal/` standard-library only.

## What makes a good PR

- A new **check** (a function returning `Finding`s), or an improvement to an existing adapter.
- Tests for it. We test heavy, invariants in `tests/test_contract_invariants.py`, edge
  cases per surface. A check without edge-case tests won't merge.
- If your change touches the kernel's behavior, extend the Hypothesis property tests in
  `tests/test_kernel_properties.py` rather than only adding examples: verdict
  monotonicity, order-independence, the decision fold, fail-closed coercion, and
  fingerprint stability are generative locks, and a kernel change that cannot state its
  invariant is a kernel change we cannot review.
- Keep findings pure (no I/O); put structured detail in `context`, not the message.

## Definition of done

A PR merges only when every one of these required checks is green on its final commit.
They are the same for every contribution, large or small:

| check | what it proves |
|---|---|
| `test (ubuntu-24.04, 3.9)` | the full gate on the oldest supported Python, on the last runner image that ships a 3.9 build |
| `test (ubuntu-latest, 3.10)` | the full gate on 3.10 |
| `test (ubuntu-latest, 3.11)` | the full gate on 3.11 |
| `test (ubuntu-latest, 3.12)` | the full gate on 3.12 |
| `test (ubuntu-latest, 3.13)` | the full gate on 3.13 |
| `test (ubuntu-latest, 3.14)` | the full gate on 3.14 |
| `test (ubuntu-latest, 3.15)` | the full gate on the newest supported Python |
| `test (macos-latest, 3.12)` | the full gate on macOS |
| `test (windows-latest, 3.12)` | the full gate on Windows |
| `Operator boundary, installed wheel (ubuntu-latest)` | the operator boundary (`tests/test_operator_boundary.py`) passes through a wheel built from the checkout and installed with the witness extra, on Linux; a skip fails it |
| `Operator boundary, installed wheel (macos-latest)` | the same, on macOS |
| `Operator boundary, installed wheel (windows-latest)` | the same, on Windows |
| `Workflow audit (zizmor)` | every workflow passes the security audit |
| `Contributor credit` | a heads-up if a commit lists an AI tool or a bot as a contributor; never blocks a PR (see below) |
| `Dogfood the GitHub Action` | the shipped GitHub Action still gates correctly |
| `Action ref selects the implementation` | an Action ref runs the code at that ref |
| `Hash-locked release environment builds` | the release build is unaffected |
| `LangGraph example (Python 3.10)` | the pinned LangGraph adapter works on its minimum supported Python |
| `LangGraph example (Python 3.12)` | the pinned LangGraph adapter works on the current cross-platform smoke Python |
| `OpenAI Agents example (Python 3.10)` | the pinned OpenAI Agents SDK adapter works on its minimum supported Python |
| `OpenAI Agents example (Python 3.12)` | the pinned OpenAI Agents SDK adapter works on the current cross-platform smoke Python |
| `OpenAI API example (Python 3.10)` | the pinned OpenAI API adapter (Responses and Chat Completions) works on its minimum supported Python, in a lane that installs the OpenAI SDK and no other framework |
| `OpenAI API example (Python 3.12)` | the pinned OpenAI API adapter works on the current cross-platform smoke Python |
| `Google ADK example (Python 3.11)` | the pinned Google ADK adapter works on its minimum supported Python |
| `Google ADK example (Python 3.12)` | the pinned Google ADK adapter works on the current cross-platform smoke Python |
| `CrewAI example (Python 3.11)` | the pinned CrewAI adapter works on its minimum supported Python |
| `CrewAI example (Python 3.12)` | the pinned CrewAI adapter works on the current cross-platform smoke Python |
| `Pydantic AI example (Python 3.11)` | the pinned Pydantic AI adapter works on its minimum supported Python |
| `Pydantic AI example (Python 3.12)` | the pinned Pydantic AI adapter works on the current cross-platform smoke Python |
| `LlamaIndex example (Python 3.11)` | the pinned LlamaIndex adapter works on its minimum supported Python |
| `LlamaIndex example (Python 3.12)` | the pinned LlamaIndex adapter works on the current cross-platform smoke Python |
| `recusal-google-adk wheel (build, install, smoke)` | the `recusal-google-adk` package builds with the hash-locked toolchain on Python 3.12, and that wheel gates and records a Google ADK agent, by callback and by runner plugin, from outside the checkout on Python 3.12 and its declared minimum Python 3.11; both installed environments are type-checked |
| `recusal-openai-agents wheel (build, install, smoke)` | the `recusal-openai-agents` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records an OpenAI Agents SDK agent from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.10 |
| `recusal-langgraph wheel (build, install, smoke)` | the `recusal-langgraph` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records a LangGraph ToolNode, sync and async, from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.10 |
| `recusal-langchain wheel (build, install, smoke)` | the `recusal-langchain` package builds with the hash-locked toolchain on Python 3.12; its installed wheel (with the `recusal-langgraph` wheel it depends on) gates and records a LangChain `create_agent` agent, sync and async, from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.10 |
| `recusal-crewai wheel (build, install, smoke)` | the `recusal-crewai` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records a CrewAI crew and stops gating once uninstalled, from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.11 |
| `recusal-llamaindex wheel (build, install, smoke)` | the `recusal-llamaindex` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records a LlamaIndex agent from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.11 |
| `recusal-openai-agents-mcp wheel (build, install, smoke)` | the `recusal-openai-agents-mcp` package builds with the hash-locked toolchain on Python 3.12; its installed wheel (with the `recusal-openai-agents` wheel it depends on) gates and records a local MCP server and a hosted MCP approval from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.10 |
| `recusal-openai wheel (build, install, smoke)` | the `recusal-openai` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records SDK-validated Responses and Chat Completions objects from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.10 |
| `recusal-pydantic-ai wheel (build, install, smoke)` | the `recusal-pydantic-ai` package builds with the hash-locked toolchain on Python 3.12; its installed wheel gates and records a Pydantic AI agent from outside the checkout, with smoke tests and installed-package type checks on Python 3.12 and its declared minimum, Python 3.11 |
| `Every adapter with the oldest kernel it allows` | each adapter's smoke test passes beside the oldest `recusal` its package accepts |
| `Cookbook with the MCP SDK (Python 3.12)` | cookbook recipe 14 runs with the real MCP SDK, not skipped |

"The full gate" is the same four commands in every `test` job, and all four must pass:
`ruff check .`, `ruff format --check .`, `mypy`, and `pytest -q` (the whole suite, not
only the tests you touched). Run them locally before you push; they are the commands in
[Development setup](#development-setup).

**AI-assisted contributions are welcome.** Use any tool you like; the work is judged like
any other by the checks above, and you are credited as its author. Many assistants add a
`Co-authored-by:` line for themselves (Claude Code, Codex, Cursor, Grok and others), and
GitHub would list the tool as a repository contributor. You don't need to do anything
about it: `Contributor credit` points it out as a heads-up, and the maintainer removes the
line when merging, keeping you as the author. A person who worked on the change with you
is credited as a co-author as usual.

**Please leave "Allow edits by maintainers" ticked** when you open the pull request
(GitHub ticks it by default). Your pull request is merged by moving `main` to your own
commits, so it shows as Merged and the commits stay yours. If `main` has moved since you
branched, that needs a rebase, and with the box ticked the maintainer can do it for you,
keeping you as the author. If you would rather rebase yourself, or your fork belongs to
an organization (GitHub does not offer the box there), that works too: the maintainer
will ask.

What else a reviewer will check before merging:

- **The change is proven, not just passing.** New behavior comes with a test that fails
  without it. Reviewers will often put the old code back and confirm your test catches it.
- **Same answer on every Python.** If your change parses or compares input, it gives the
  same result on 3.9 and on the newest supported version (see Principles).
- **Documentation matches the code.** If you change behavior a document describes, update
  that document in the same PR.
- **An example that needs more than the core says so.** An example under `examples/` may
  need an optional third-party package or a newer Python than the package does. If it
  does, it must refuse clearly when the requirement is missing (a message and a non-zero
  exit, not an import error), its tests must skip with a named reason, and nothing under
  `recusal/` may import the package. The core stays standard-library only.

Workflow changes follow the existing jobs: actions pinned to full commit SHAs with the tag
in a comment, `persist-credentials: false`, and no permissions beyond what the job needs.
The zizmor audit above enforces this. `tests/test_contributing_checks.py` fails if this
table and the jobs in `.github/workflows/ci.yml` ever disagree.

## What each adapter has

Recusal's adapters cover the frameworks in the README's
[Works with](README.md#works-with) table. We are deep testing these nine now, and will
look to add more in the future. Help with the nine is very welcome. This is what
each one has, so that "Tested" means the same thing for all of them, and what a change to one
keeps:

1. **The example.** `examples/<runtime>_gate.py`, offline and deterministic (no model,
   no API key), following the rules for examples above. Take the signature check, the
   JSON-domain check and the detached copy from `recusal.invocation`; do not copy them
   into the example (`tests/test_invocation.py` refuses a second definition).
2. **Its tests.** `tests/test_<runtime>_gate.py`: refusals, allowed calls, a policy that
   raises, and an ungated negative control.
3. **Its surface probe.** `tests/test_compat_<runtime>.py`, modeled on
   `tests/test_compat_langgraph.py`, which pins what the gate can see in that framework:
   every way the framework can run a tool passes through the hook (each one checked
   against an ungated control); the hook sees the arguments the tool runs with; a hook
   that raises stops the call. Anything the gate cannot see (tools that run on the
   provider's servers, for example) is named in the example's docstring.
4. **The pinned lane.** Jobs in `.github/workflows/ci.yml` named
   `<Runtime> example (Python <version>)` that install exact versions (`package==x.y.z`)
   and run the tests and the probe, plus their rows in the table above.
5. **The latest lane.** The same packages, unpinned, in the matrix of
   `.github/workflows/compat.yml`.
6. **The README row.** Its status in Works with becomes Tested, linking the example.
7. **The conformance row.** Register the example in `tests/test_adapter_conformance.py`:
   one normalizer per route the framework offers, from the example's `run_calls` to the
   suite's `(refused, text)` outcomes and `(name, arguments)` executions. The suite then
   runs the same five invariants against it as against every other adapter (the policy
   judged what ran, a refusal runs nothing and is read by the model, calls are judged
   separately, a raising policy fails closed, the ungated control runs), and the file
   joins the runtime's pinned jobs and latest-lane rows. A drift lock fails when a Tested
   `*_gate.py` example is missing from the registry.
8. **The audited route.** `examples/<runtime>_audit.py` and
   `tests/test_<runtime>_audit.py`, modeled on `examples/pydantic_ai_audit.py`. The gate's
   own refusal function takes the recording arguments and passes them to `decide`, so
   there is no second decision path; the companion adds the surface label and the
   framework's call id, or says in its docstring that the hook has none. Its tests hold
   the three rules in
   [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#how-a-gate-puts-its-decision-on-the-record)
   (a judged call is bound to what executes, a call refused before judgment is one
   entry, an unwritable log refuses), decision equivalence with the plain gate, and an
   unaudited negative control. Add its row to that document's table and to the README's
   Works with table; `tests/test_audited_routes.py` fails without the file or the row.

Each gate is its own distribution under `adapters/<runtime>/`: the gate and its audited route
are in the package, the example files import it and keep only the offline demonstration, and a
CI job builds the wheel and smoke-tests it from an install. The package is named in
`tests/test_adapter_packages.py`, in `PACKAGED` in `tests/test_audited_routes.py`, and in the
package tables of `README.md` and `docs/ARCHITECTURE.md`.
Nothing under `recusal/` changes for an adapter, and the kernel never depends on one.

`tests/test_compat_process.py` fails if a pinned runtime is missing its surface probe or
its latest-lane entry, or if the two lanes install different packages, and
`tests/test_adapter_conformance.py` fails if a runtime lane does not run the conformance
suite. How tested runtimes are kept working as frameworks release is in
[`STABILITY.md`](STABILITY.md#integrations).

## What we'll likely decline

- A runtime dependency in the core.
- Anything that puts an LLM in the verdict path.
- Scope creep that turns the kernel into a framework.

## Code of conduct

Participation is governed by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) (Contributor
Covenant). Please read it before engaging.

## Reporting issues

Security-relevant reports: see [`SECURITY.md`](SECURITY.md). Everything else: open an issue
with a minimal reproduction, the templates under
[`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/) will guide you.

## License

By contributing, you agree your contributions are licensed under the project's
[Apache-2.0 License](LICENSE).
