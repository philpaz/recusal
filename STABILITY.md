# Stability and compatibility policy

Recusal is the thing empowered to refuse. A control that changes underneath you is not a
control, so this page states exactly what will not move, what a version number promises,
and what has to be true before this project calls itself 1.0.

As of **0.8.0** the classifier is `Development Status :: 4 - Beta`.

## The honest starting point

Between 2026-07-05 and 2026-07-27 this project published twenty-three releases. That was
a hardening phase driven by thirteen external review cycles, not by users asking for
changes, and it included eight MCP manifest schema versions (v1 to v8), each after the
first refusing its predecessor and forcing a deliberate re-pin. A reader is right to see that cadence as
instability rather than velocity.

This policy is the change. From 0.8.0 forward the rules below apply, and the first of them
is that a release now needs a reason a user would recognize.

## What is frozen

These are the surfaces a behavior-preserving change must not alter. The full technical
statement lives in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md); this is the promise
attached to it.

1. **The evidence kernel.** `Finding`, `Verdict`, `Severity`, `Decision`, the
   `compute_verdict` fold (failed CRITICAL to `FAIL`, failed ERROR to `RETRY`, otherwise
   `PASS`), and the named empty-evidence intents `evaluate_policy` / `certify_evidence`.
   Finding order, check names, severities, and context keys are part of this.
2. **Manifest schema version 8.** Canonical manifest bytes and every source, instruction,
   declaration, resolved-executable, and observation-scope fingerprint.
3. **Fail-closed behavior.** A policy that raises, a malformed `PreToolUse` event, a
   missing or corrupt manifest, an unwritable audit log, and an unverifiable strict pin all
   refuse. None of these becomes permissive without a major version.
4. **CLI commands, JSON shapes, and exit codes**, including the deliberate exception that
   `recusal demo` exits 0 when it ran and adjudicates nothing.
5. **Claude Code hook semantics.** A clean verdict defers, a non-clean verdict denies, and
   the audit control identity is owned by the implementation, never by the caller.
6. **The version lock** among the Python package, the plugin, the marketplace entry, the
   vendored runtime, and the release metadata.
7. **The authorization surface**, since 0.9.0: the request, context, constraints and
   receipt shapes, the nine dimension names and their check names in order, the rule
   that a required dimension with no finding refuses, and the receipt digest. It joined
   the perimeter as a MINOR addition with the kernel byte-identical to 0.8.0 (pinned by
   test), and it is held to the same freeze from here on.

New in 0.23, and in Beta: `recusal audit check` (its output, its JSON keys and its exit
codes), `recusal key generate`, and the reference witness and delivery modules
(`recusal.witness`, `recusal.deliver`, `recusal.tlog_witness`, `recusal.tlog_deliver`) are
outside the frozen list above until a release says otherwise.

The kernel's byte pin moved once, in 0.12.4, for a fix: a `Finding` built with a string
severity, an unknown level, or a non-bool `passed` folded as a PASS, because the fold
compared the enum by identity and read the outcome by truthiness. The fold rule for valid
evidence is unchanged; the fix makes malformed evidence refuse instead of pass, which is
the fail-closed promise in item 3 applied to the kernel's own inputs. A fix of that kind
is a PATCH and is named in the CHANGELOG; a change to what valid evidence folds to is
still a MAJOR.

## What a version number promises

Recusal applies **full semantic versioning from 0.8.0 onward**, including at `0.x`. Pre-1.0
SemVer technically permits breaking changes in a minor release, and this project used that
latitude through 0.7.x. It no longer does.

| Change | Version |
|---|---|
| Any break in the frozen list above, including a manifest schema version that refuses older manifests | **MAJOR** |
| New public surface: a new check, subcommand, adapter, or optional parameter that leaves existing behavior identical | **MINOR** |
| Fixes, documentation, CI, performance, and internal refactors with no public surface change | **PATCH** |
| Dropping an end-of-life Python interpreter | **MINOR**, named in the changelog |

A security fix ships in whichever of the three fits, and says so explicitly.

## The manifest schema, specifically

The schema moved from v5 to v8 in July 2026. Each step closed a named identity gap:
runtime-name identity (v6), the resolved executable behind a launch template (v7), and the
operator-declared observation scope (v8).

**Version 8 is frozen.** If a future gap genuinely requires a v9, it is a major version,
the migration is documented before the release, and older manifests keep refusing loudly
with a migration message rather than being read under new rules. A pin that a newer Recusal
cannot verify must fail closed, never degrade quietly. That behavior is itself part of the
frozen contract.

## Deprecation

Nothing inside the frozen perimeter is removed without all three of:

1. a release that marks it deprecated in [`CHANGELOG.md`](CHANGELOG.md), naming the
   replacement;
2. a runtime warning where one is possible, emitted on **stderr**, never stdout, because in
   a `PreToolUse` hook stdout is the decision channel and a stray line there is a
   protocol-level defect, not a nuisance;
3. removal no earlier than the next major version.

Private helpers (leading underscore) are not covered, but they are still moved
deliberately, because external code can couple to anything importable.

## Release cadence

A release needs a reason a user would recognize: a fix, a named capability, or a security
issue. Hardening that no user asked for accumulates on `main` until there is a reason to
cut a version. Provenance and signing requirements are unchanged: every release is built by
the reusable builder workflow, signed at the release boundary, and independently verifiable
by the procedure in [`docs/VERIFY.md`](docs/VERIFY.md).

## Supported versions

The latest minor receives fixes. Security fixes land on the latest minor; anything older is
best-effort, and the report process is in [`SECURITY.md`](SECURITY.md).

Python **3.9 or newer**, tested in CI on 3.9 through 3.15 on Linux, and on 3.12 on macOS
and Windows.
The 3.9 floor stays until holding it forces a compromise in the enforcement code, and the
release toolchain is pinned to versions that still validate it.

## Integrations

An integration is a tested example for another agent framework, such as
`examples/langgraph_gate.py`. It lives under `examples/`, not in the package, so it is
outside the frozen list above; changing one is a PATCH. A runtime marked **Tested** in the
README's [Works with](README.md#works-with) table is supported at the exact versions the
README names, and it is checked in two lanes:

- **Pinned lane, on every pull request.** Required CI jobs install exactly the versions
  the README names and run the example's tests, its surface probe
  (`tests/test_compat_<runtime>.py`), which pins what the gate can see in that framework,
  and the shared conformance suite (`tests/test_adapter_conformance.py`), which holds
  every adapter to the same invariants.
- **Latest lane, weekly and on demand.** `.github/workflows/compat.yml` installs the
  newest release of the same packages and runs the same tests and probe. It never runs on
  a pull request, so a framework release can never block a contribution.

When the latest lane fails, the maintainer opens an issue naming the release and what
broke. Until it is fixed, the pinned versions stay the supported ones and the README says
which newer release is not supported yet. When the latest lane passes on a newer release,
a pull request moves the pin in the example, the README and `ci.yml` together (a test
keeps the three in step), so "Tested" always names a version CI ran. A runtime whose
latest lane stays red through a whole minor release of Recusal, or whose framework is no
longer maintained, goes back from Tested to Wanted, and the changelog says so.

**Adapter packages.** An integration can also be published as its own distribution
under `adapters/`; [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#adapter-packages) lists
the ones that exist. An adapter
package is outside the frozen list above, like the example it came from, and it has
its own version: a framework's breaking change is answered by a release of that
adapter, never by a release of `recusal`. Its public names are the ones in its
`__all__`. It depends on `recusal` only through names this document or the changelog
calls public (`tests/test_adapter_packages.py` holds that), and `recusal` declares no
dependency on, and imports nothing from, any adapter. The same two lanes test it, and
a third job builds its wheel and runs it from an install outside the checkout.

The weekly `compat.yml` workflow also runs `wheel-smoke-latest`, a Python 3.12 matrix
with one row per adapter. It builds the kernel, adapter, and required sibling wheels from
the same checkout with the hash-locked release toolchain, then smokes the installed
wheels outside the checkout. Before installation it resolves the unpinned newest
framework packages and constrains their resolved versions, so an adapter's upper bound
cannot silently lower the framework version under test. This is upstream drift detection;
it does not extend the **Tested** support versions named in the README.

What every supported runtime has is listed in
[`CONTRIBUTING.md`](CONTRIBUTING.md#what-each-adapter-has). Where to ask for help is in
[`SUPPORT.md`](SUPPORT.md).

## What 1.0 will mean, and what earns it

1.0 is a promise that the perimeter above is stable **in practice**, not just in intent.
This project does not schedule that; it earns it. The preconditions, stated so the claim can
be checked rather than announced:

- manifest v8 unchanged through a period of real adopter use;
- at least one deployment outside the maintainer's own machines exercising both the
  `PreToolUse` hook and MCP pinning;
- the environment-bound validation closed by someone's real environment: the enterprise
  managed-settings patterns, named as open in [`SECURITY.md`](SECURITY.md) ("One
  validation that remains open"). The hook-timeout outcome, listed here until 0.10.0, is
  no longer open: Claude Code now documents it as fail-open, and
  [`SECURITY.md`](SECURITY.md) says so;
- two consecutive minor releases with no breaking change needed.

Until then the number stays `0.x` and the classifier stays Beta. A project whose entire
argument is that claims should be checkable does not get to make an unearned one about
itself.
