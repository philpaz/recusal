# Worked example: a customer-support agent

This example shows how to add deterministic checks before a support agent's tools run. It combines two existing Recusal recipes:

- A record update may only target the customer bound to the current support conversation.
- An email may only use a recipient domain on an explicit allowlist.

The example is intentionally offline. It uses synthetic in-memory customer records and a simulated email function. It does not connect to a customer database or send email.

## The use case

A support agent can look up a customer, update a support record, and prepare an email. Two mistakes should be refused before the tool runs:

- Updating a different customer's record from the one bound to the conversation.
- Sending an email to a domain the support team has not approved.

The two checks are separate, so the same policy can be used around different tools in a plain Python agent loop.

## 1. Get the project and install it

~~~bash
git clone https://github.com/philpaz/recusal.git
cd recusal
python -m pip install -e .
~~~

## 2. Run the example

From the repository root:

~~~bash
python examples/customer_support_agent.py
~~~

The complete runnable loop is in [`examples/customer_support_agent.py`](../examples/customer_support_agent.py). It also reuses the existing [subject guard](../examples/subject_guard.py) and [egress allowlist](../examples/egress_allowlist.py).

## 3. Compose the gate

The example creates one policy by combining the two existing checks:

~~~python
def support_policy(tool_name, tool_input):
    return (
        subject_guard(tool_name, tool_input)
        + egress_guard(tool_name, tool_input)
    )
~~~

The subject guard examines calls named `update_record` and checks their `id` against the active customer. The egress guard examines `send_email` and checks its literal `to` address against the configured domains.

The example then calls Recusal before dispatching a tool:

~~~python
decision, reason = decide(tool_name, tool_input, support_policy)
if decision != "defer":
    # Refuse the call and return the reason to the agent.
    return None

# The host's own permission checks still decide whether to execute.
return execute_tool(tool_name, tool_input)
~~~

A clean Recusal result is **defer**, not an authorization grant. The small demo host chooses to run the call after Recusal defers. A real application must still enforce its own user, role, and business permissions.

## 4. What the agent sees

The sample looks up the active customer and successfully updates that customer's synthetic record. It then tries an update for a different customer and an email to an unapproved domain. Both are refused before their tools execute.

Example output (the refusal reasons are printed by the installed Recusal version):

~~~text
LOOKUP C1001: Taylor Example
ALLOW update_record for C1001: status=resolved
REFUSE update_record: Recusal refused this call
  Reason: <subject-guard refusal reason>
REFUSE send_email: Recusal refused this call
  Reason: <egress-allowlist refusal reason>
~~~

No real record is changed. No email is sent. The successful update changes only the in-memory example dictionary.

## 5. Important limits

The egress example checks the literal arguments passed to `send_email`, `http_post`, and `webhook`. It is not a network firewall. It cannot see a destination constructed inside a shell command, a tool's internal requests, DNS changes, or another path outside the gate.

For a production support system:

- Use authenticated customer lookup and least-privilege credentials.
- Keep the conversation's active customer identity under trusted application control, not model control.
- Validate allowed record fields in the application before updating them.
- Use a real email provider only after the gate and the application's own authorization checks pass.
- Add transport-level egress restrictions; do not treat a literal-argument check as a complete network boundary.

For the underlying policies, see [Recipe 4: wrong-subject write guard](COOKBOOK.md#4-wrong-subject-write-guard-the-signature-recipe) and [Recipe 5: egress allowlist](COOKBOOK.md#5-egress-allowlist-stop-exfiltration).

---

**Recusal | Deterministic governance for AI agent tool calls**
