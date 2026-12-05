# Recusal documentation

Deterministic governance for AI agents, an independent verifier that can refuse to
certify a tool call *before* it runs. Start with whichever door fits you:

## Start here

- **Twenty seconds, before any of the reading**: `pip install recusal && recusal demo`
  shows the gate refusing a wrong-subject write, a destructive command, a drifted MCP
  catalog, and a call whose authority expired. Offline, no API key, no clone.
- **[FAQ](FAQ.md)**: the questions people ask before adopting: *do I need this? doesn't
  Claude already do it? is it ready to use?* The fastest orientation.
- **[WHY](WHY.md)**: the long-form "so what," written for the people who own the decision
  to run agents that take real actions (engineering, platform/SRE, risk/compliance).
- **[../README](../README.md)**: the project overview, install, and copy-paste integrations.

## Understand the design

- **[ARCHITECTURE](ARCHITECTURE.md)**: dependency direction, the public compatibility
  perimeter, and the incremental MCP decomposition policy.
- **[../CONSTITUTION](../CONSTITUTION.md)**: the four rules and *why each one helps*:
  builders can't grade their own work · deterministic before AI · the judge owns evidence,
  not progression · a gate that can't say no isn't a gate.
- **[EVIDENCE](EVIDENCE.md)**: the contract: `Finding`, `Verdict`, `Severity`, `Decision`,
  and `compute_verdict`. Two objects and one function; the whole spine.
- **[ENTERPRISE](ENTERPRISE.md)**: reference architecture for an isolated enterprise
  deployment of Recusal: an authenticated broker, immutable
  prepared actions, atomic budget and replay in the database, audit acknowledgement
  before dispatch, and a separate executor that alone holds the business credential. A
  position on how we would build it, not a deployment claim; nothing in it is built yet.

## Use it

- **[HOWTO](HOWTO.md)**: the three integration paths (Claude Code hook, in deny-list or
  default-deny allowlist posture, Messages API manual loop, Managed Agents) plus direct
  adjudication, audit, and failure routing.
- **[MCP](MCP.md)**: MCP governance in full: the call-time gate, discovery-integrity
  pinning (`recusal mcp pin` / `verify` / `manifest_policy`), the three tool-call
  boundaries, and every named residual and scope statement.
- **[CLI](CLI.md)**: every command and flag of `python -m recusal`, as `--help` prints them,
  kept complete by a test that reads the parser.
- **[EXAMPLE](EXAMPLE.md)**: one complete, copy-paste configuration for a real use case
  (a database-admin agent left in auto mode), shown end to end: install, hook, settings,
  and what the agent experiences when it tries something it shouldn't.
- **[EXAMPLE-SUPPORT](EXAMPLE-SUPPORT.md)**: an offline customer-support agent walkthrough combining the wrong-subject and email-domain policies.
- **[COOKBOOK](COOKBOOK.md)**: copy-paste policies for the actions people actually gate:
  destructive shell, unscoped SQL, secret-file writes, wrong-subject writes, egress
  allowlists, injection quarantine, action budgets, quality gates. Lift one and adapt it.
- **[FRAMEWORKS](FRAMEWORKS.md)**: each framework gate in detail (LangGraph, LangChain,
  the OpenAI Agents SDK and its MCP tools, the OpenAI API, Google ADK, CrewAI, Pydantic
  AI): where it attaches, what it hands the policy, what it refuses and what it cannot
  see.
- **[Adapter packages](../adapters/README.md)**: the nine installable gates, one per
  framework (LangGraph, LangChain, the OpenAI API and Agents SDK, Google ADK, CrewAI,
  LlamaIndex, Pydantic AI), which ones build on another, and how each is built, signed and
  released. Each package's own README says what it gates and what its hook cannot see.
- **[EXTENDING](EXTENDING.md)**: write your own checks, bundle policies, gate an agent loop
  of your own, customize severities and the failure taxonomy.

## Evaluate it

- **[AUDIT-CORRECTION](AUDIT-CORRECTION.md)**: an engineering note on a refused call the audit
  log showed as allowed: what happened, what 0.19.0 changed, and what can still happen.
- **[LANDSCAPE](LANDSCAPE.md)**: where Recusal sits among frameworks, guardrails, evals,
  observability, and the closest documented peers (Microsoft's toolkit, AEGIS, Anthropic's auto mode).
- **[PROVEN](PROVEN.md)**: Recusal governs its own repository: a real Claude Code hook
  refusing real destructive tool calls, CI-locked and reproducible verbatim.
- **[REVIEW](REVIEW.md)**: what an in-depth review of a package consisted of: the threat
  model, the generated corpus, the keyword matrix and mutation testing, with the
  command that reproduces each number and a plain statement of what none of it shows.
- **[REVIEW-LOG](REVIEW-LOG.md)**: the review of each package, round by round: what each
  round found, what is fixed, what is still open, and where you can help.
- **[VERIFY](VERIFY.md)**: check the artifacts yourself: build provenance naming the
  reusable builder, Sigstore bundles, and PyPI's own attestation, with the negative
  controls and an honest statement of what none of it establishes. The project's own
  argument, applied to the project's own releases.
- **[REFERENCES](REFERENCES.md)**: primary sources for every empirical claim the docs make
  (self-grading bias, agent failure modes, MCP attack rates, the regulatory and standards
  drivers), each with an honest note on what it does and does not support.

## Depend on it

- **[../STABILITY](../STABILITY.md)**: what is frozen, what each version number promises,
  why a manifest schema change is now a major release, and the preconditions 1.0 has to
  meet before it is claimed.

## Contribute

- **[../CONTRIBUTING](../CONTRIBUTING.md)** · **[../CODE_OF_CONDUCT](../CODE_OF_CONDUCT.md)**
  · **[../SECURITY](../SECURITY.md)** · **[../CHANGELOG](../CHANGELOG.md)**

---

The mental model, everywhere: **gather evidence → compute a verdict → act on it
(allow / retry / refuse).** No model in the decision path.
