# Recusal Gate (Claude Code plugin)

**This plugin denies tool calls.** It registers a `PreToolUse` hook that checks every
tool call Claude Code proposes, in every project, and refuses the dangerous ones before
they run. A refusal holds even under `bypassPermissions`. No model makes the decision:
the shipped deny list does.

## What it refuses

- Destructive shell commands, such as `rm -rf`.
- Git commands that throw away work or history, such as `git reset --hard`,
  `git branch -D` or `git push --delete`.
- Writes to secret files, such as `.env`.
- Writes to the controls that govern the session: `.claude/settings.json`, `.mcp.json`
  and the MCP manifest.
- Reads of a credential store, such as `cat ~/.ssh/id_rsa`: SSH keys, cloud credentials,
  tokens and the kubeconfig. Reading a project's `.env` is not refused by default.
- Uninstalling, reinstalling or shadowing the `recusal` package itself.

Anything else defers: Claude Code's own permission prompts still apply. The plugin adds
refusals and never removes one.

## Install

```bash
claude plugin marketplace add philpaz/recusal
claude plugin install recusal-gate@recusal
```

No `pip install` is needed. The plugin carries its own copy of the Recusal runtime
(`vendor/recusal`), and it refuses every tool call rather than run with a missing,
substituted or mismatched copy.

## Usage

There is nothing to set up. Once the plugin is installed, every tool call Claude Code
proposes, in every project, goes through the gate before it runs. Most calls pass
without a word. When one is refused, Claude Code shows the reason, and Claude gets it
too, so it can try another way:

```text
Recusal refused `Bash` [FAIL]: refusing destructive command (rm -r)
```

Here it is in Claude Code, refusing `git push --delete` in a scratch repository:

![Claude Code showing "Did not run 1 call" for git push --delete, with the reason "Recusal refused Bash [FAIL]: refusing destructive command (git history loss)"](https://raw.githubusercontent.com/philpaz/recusal/main/claude-plugin/refusal.png)

To see it working, ask Claude to run something the gate refuses that would do no harm if
it ran, such as `git push --delete origin no-such-branch`.

To turn it off for a while, and back on:

```bash
claude plugin disable recusal-gate@recusal
claude plugin enable recusal-gate@recusal
```

**Why it runs on every tool call.** A gate can only refuse a call it sees, so the plugin
registers one `PreToolUse` hook that matches every tool, Bash and file writes included.
The hook only answers "deny" or lets the call go on to Claude Code's own checks. It runs
on your machine, makes no network call, writes no log and changes no file. If it cannot
run (no Python 3.9 or newer, a missing or altered copy of its runtime), it refuses the
call instead of letting it through. The hook is a small shell launcher
(`scripts/gate.sh`) that starts the gate in Python and refuses the call if it can't; it
writes no file: the `>&2` you may see sends its error message to the screen.

## Limits

- The deny list matches text, so a command can be disguised past it, and `python
  script.py` runs code no string check reads. For a narrow, high-stakes channel, use
  `python -m recusal init --posture allowlist` instead, which refuses everything not
  named.
- The launcher is POSIX: macOS, Linux, and Windows with Git Bash. On Windows without Git
  Bash, use `python -m recusal init`, which registers a PowerShell launcher.
- Claude Code lets a hook that times out through (600 seconds by default); the shipped
  policy decides in milliseconds.

To tailor the policy to one project, scaffold a project gate with `python -m recusal
init` and edit it. Full documentation, the security model and how to verify a release:
<https://github.com/philpaz/recusal>.

## License

Apache-2.0, the same as the repository ([`LICENSE`](../LICENSE)).
