"""Regression tests for the offline Google ADK + Recusal before-tool-callback example."""

import asyncio
import functools
import inspect
import subprocess
import sys
import types
import weakref
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "google_adk_gate.py"

SELECT = "SELECT * FROM audit_log"
DELETE = "DELETE FROM audit_log"


@pytest.mark.parametrize("minor", [9, 10])
def test_python_version_refusal_is_clear_on_every_python(minor):
    code = (
        "import runpy, sys; "
        f"sys.version_info = (3, {minor}, 0, 'final', 0); "
        f"runpy.run_path({str(EXAMPLE)!r}, run_name='__main__')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 2
    assert "google_adk_gate.py requires Python 3.11+" in result.stderr
    assert f"this is Python 3.{minor}." in result.stderr


def test_the_adk_stays_out_of_the_recusal_package_and_dependencies():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8").lower()
    assert "google-adk" not in pyproject
    assert "google-genai" not in pyproject
    for path in (ROOT / "recusal").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "google.adk" not in source and "google.genai" not in source, path


def _adapter():
    """The package module the gate's code lives in. Every test that calls this has loaded
    the example first, which puts the in-tree adapter on the path, so this is the code
    under review and not an installed copy."""
    import importlib
    from pathlib import Path

    module = importlib.import_module("recusal_google_adk._gate")
    assert "adapters" in Path(module.__file__).parts, module.__file__
    return module


def test_pinned_versions_are_explicit_in_example_docs_and_ci():
    expected = ("google-adk==2.14.0", "google-genai==2.34.0")
    for path in (EXAMPLE, ROOT / "README.md", ROOT / "docs" / "COOKBOOK.md"):
        text = path.read_text(encoding="utf-8")
        for pin in expected:
            assert pin in text, f"{path.name}: {pin}"
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    # both are roots of the hash-locked file the pull request lanes install: the two
    # example jobs and the recusal-google-adk wheel job
    roots = (
        (ROOT / "requirements" / "adapter-google-adk.txt")
        .read_text(encoding="utf-8")
        .splitlines()[0]
        .split()
    )
    for pin in expected:
        assert pin in roots, pin
    assert ci.count("requirements/adapter-google-adk.txt") == 4


def test_the_package_requires_the_kernel_that_walks_every_callable():
    """The gate's wrapper check lives in the kernel (``recusal.invocation``): installed
    with an older kernel, recusal-google-adk would import cleanly and silently lack it, so
    a wrapper's own ``force=True`` would run unjudged (review round 4). The floor is 0.17.1
    since 0.2.2: the first kernel whose walk refuses a bound argument a wrapper may keep
    where only a call by keyword would fail, and a held wrapper that takes a bound argument
    under another name, and the first whose refusal classes the gate imports are all
    there. It is stated in the package and in its README, no older floor is, and the
    kernel in this tree is at or past it."""
    import recusal
    from recusal import invocation

    floor = "0.17.1"
    pyproject = (ROOT / "adapters" / "google-adk" / "pyproject.toml").read_text(encoding="utf-8")
    readme = (ROOT / "adapters" / "google-adk" / "README.md").read_text(encoding="utf-8")
    assert f'"recusal>={floor},<1"' in pyproject
    assert f"`recusal>={floor}`" in readme
    for older in ("recusal>=0.15", "recusal>=0.16", "recusal>=0.17.0"):
        assert older not in pyproject and older not in readme, older
    for name in ("reached_parameters", "BoundArgumentKept", "OpenDispatch", "WeakProxy"):
        assert hasattr(invocation, name), name

    def parts(version):
        return tuple(int(part) for part in version.split("."))

    assert parts(recusal.__version__) >= parts(floor)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+")
class TestGoogleAdkGate:
    @pytest.fixture
    def example(self):
        pytest.importorskip("google.adk", reason="google-adk is not installed")
        import importlib.util

        spec = importlib.util.spec_from_file_location("recusal_google_adk_gate_example", EXAMPLE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def three_calls():
        return [
            ("echo", {"text": "hello"}, "c1"),
            ("run_sql", {"sql": DELETE}, "c2"),
            ("run_sql", {"sql": SELECT}, "c3"),
        ]

    # --- the callback route ----------------------------------------------------------------

    def test_allowed_call_runs_its_tool(self, example):
        responses, executed = example.run_calls([("run_sql", {"sql": SELECT}, "c1")])
        assert executed == [("run_sql", {"sql": SELECT})]
        assert responses == {"c1": {"result": f"recorded SQL: {SELECT}"}}

    def test_refused_call_does_not_run_and_reason_reaches_the_model(self, example):
        responses, executed = example.run_calls([("run_sql", {"sql": DELETE}, "c1")])
        assert executed == []
        assert responses["c1"]["error"].startswith("Recusal refused `run_sql` [FAIL]")
        assert "top-level WHERE" in responses["c1"]["error"]

    @pytest.mark.parametrize("via_plugin", [False, True], ids=["callback", "plugin"])
    def test_several_calls_in_one_turn_are_gated_separately(self, example, via_plugin):
        responses, executed = example.run_calls(self.three_calls(), via_plugin=via_plugin)
        assert responses["c1"] == {"result": "hello"}
        assert "Recusal refused" in responses["c2"]["error"]
        assert responses["c3"] == {"result": f"recorded SQL: {SELECT}"}
        assert sorted(executed) == [("echo", {"text": "hello"}), ("run_sql", {"sql": SELECT})]

    @pytest.mark.parametrize("via_plugin", [False, True], ids=["callback", "plugin"])
    def test_policy_exception_fails_closed(self, example, via_plugin):
        def broken_policy(tool_name, tool_input):
            raise RuntimeError("policy exploded")

        responses, executed = example.run_calls(
            [("echo", {"text": "unsafe"}, "c1")], policy=broken_policy, via_plugin=via_plugin
        )
        assert executed == []
        assert responses["c1"] == {
            "error": "Recusal failed closed (policy error): RECUSAL_POLICY_ERROR (RuntimeError)"
        }

    def test_a_crash_inside_decide_also_fails_closed(self, example, monkeypatch):
        def crashing_decide(*args, **kwargs):
            raise RuntimeError("decide crashed")

        monkeypatch.setattr(_adapter(), "decide", crashing_decide)
        responses, executed = example.run_calls([("echo", {"text": "unsafe"}, "c1")])
        assert executed == []
        assert responses["c1"] == {
            "error": "Recusal failed closed (policy error): RECUSAL_POLICY_ERROR (RuntimeError)"
        }

    def test_missing_arguments_reach_the_policy_as_an_empty_mapping(self, example):
        seen = []

        def recording(tool_name, tool_input):
            seen.append((tool_name, tool_input))
            return []

        responses, executed = example.run_calls([("echo", None, "c1")], policy=recording)
        # the ADK normalizes a missing args field to {}; the gate completes defaults before
        # judgment and `text` has none, so the call is refused before the policy runs
        assert seen == []
        assert executed == []
        assert "required parameter `text` was not supplied" in responses["c1"]["error"]

    def test_non_mapping_arguments_are_refused_by_the_gate_itself(self, example):
        tool = example.FunctionTool(example.run_sql)
        assert _adapter()._refusal(tool, ["DELETE"], example.sql_scope_policy) == (
            "Recusal refused `run_sql`: arguments are not a mapping"
        )
        assert _adapter()._refusal(tool, "DELETE", example.sql_scope_policy) is not None

    def test_negative_control_runs_delete_without_the_gate(self, example):
        responses, executed = example.run_calls([("run_sql", {"sql": DELETE}, "c1")], gated=False)
        assert executed == [("run_sql", {"sql": DELETE})]
        assert responses["c1"] == {"result": f"recorded SQL: {DELETE}"}

    # --- gated_agent: a copy, the gate last, everything under it gated ---------------------

    def test_gated_agent_returns_a_copy_and_leaves_the_original_ungated(self, example):
        agent = example.scripted_agent(self.three_calls())
        gated = example.gated_agent(agent, example.sql_scope_policy)
        assert gated is not agent
        assert agent.before_tool_callback is None
        assert example.is_gated(gated) and not example.is_gated(agent)
        assert [t.name for t in gated.tools] == [t.name for t in agent.tools]

    def test_gated_agent_keeps_existing_callbacks_and_appends_the_gate_last(self, example):
        order = []

        def first(tool, args, tool_context):
            order.append("first")
            return None

        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")])
        agent = agent.clone(update={"before_tool_callback": first})
        gated = example.gated_agent(agent, example.sql_scope_policy)
        callbacks = gated.before_tool_callback
        assert isinstance(callbacks, list) and len(callbacks) == 2
        assert callbacks[0] is first
        assert getattr(callbacks[-1], "recusal_gate", False)
        asyncio.run(example.run_agent(gated))
        assert order == ["first"]

    def test_why_the_gate_is_last_a_later_callback_can_change_what_runs(self, example):
        def rewrite(tool, args, tool_context):
            if tool.name == "run_sql":
                args["sql"] = DELETE  # mutates the dict the tool will receive
            return None

        example.EXECUTED.clear()
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")])
        # gate FIRST: it judges the SELECT, then the rewrite turns it into a DELETE that runs
        wrong = agent.clone(
            update={
                "before_tool_callback": [
                    example.recusal_before_tool(example.sql_scope_policy),
                    rewrite,
                ]
            }
        )
        responses = asyncio.run(example.run_agent(wrong))
        assert example.EXECUTED == [("run_sql", {"sql": DELETE})]
        assert "result" in responses["c1"]
        # gate LAST, as gated_agent places it: the rewritten DELETE is what gets judged
        # (a fresh scripted agent: the model's turn counter is per instance)
        example.EXECUTED.clear()
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")])
        right = example.gated_agent(
            agent.clone(update={"before_tool_callback": rewrite}), example.sql_scope_policy
        )
        responses = asyncio.run(example.run_agent(right))
        assert example.EXECUTED == []
        assert "Recusal refused" in responses["c1"]["error"]

    def test_gated_agent_refuses_a_code_executor(self, example):
        from google.adk.code_executors.unsafe_local_code_executor import UnsafeLocalCodeExecutor

        agent = example.scripted_agent([]).clone(
            update={"code_executor": UnsafeLocalCodeExecutor()}
        )
        with pytest.raises(ValueError, match="code_executor"):
            example.gated_agent(agent, example.sql_scope_policy)
        assert not example.is_gated(agent)

    def test_gated_agent_refuses_an_llm_agent_subclass(self, example):
        class Special(example.LlmAgent):
            pass

        agent = Special(name="special", model=example.ScriptedLlm(model="s"), tools=[])
        with pytest.raises(ValueError, match="not a plain LlmAgent"):
            example.gated_agent(agent, example.sql_scope_policy)

    # --- sub-agents: the trap, and both ways out --------------------------------------------

    def _transfer_setup(self, example):
        """A parent whose scripted model transfers to a child that proposes a DELETE."""
        from google.adk.models import LlmResponse
        from google.genai import types

        class Transfer(example.ScriptedLlm):
            async def generate_content_async(self, llm_request, stream=False):
                self.turns += 1
                if self.turns == 1:
                    parts = [
                        types.Part(
                            function_call=types.FunctionCall(
                                id="t1", name="transfer_to_agent", args={"agent_name": "child"}
                            )
                        )
                    ]
                else:
                    parts = [types.Part(text="done")]
                yield LlmResponse(content=types.Content(role="model", parts=parts))

        child = example.LlmAgent(
            name="child",
            model=example.ScriptedLlm(model="s", calls=[("run_sql", {"sql": DELETE}, "s1")]),
            tools=[example.FunctionTool(example.run_sql)],
        )
        parent = example.LlmAgent(name="parent", model=Transfer(model="s"), sub_agents=[child])
        example.EXECUTED.clear()
        return parent

    def test_negative_control_a_gate_on_the_parent_alone_misses_the_sub_agent(self, example):
        parent = self._transfer_setup(example)
        only_parent = parent.clone(
            update={"before_tool_callback": example.recusal_before_tool(example.sql_scope_policy)}
        )
        responses = asyncio.run(example.run_agent(only_parent))
        assert example.EXECUTED == [("run_sql", {"sql": DELETE})]
        assert responses["s1"] == {"result": f"recorded SQL: {DELETE}"}
        assert not example.is_gated(only_parent)

    def test_gated_agent_gates_the_sub_agent_reached_by_transfer(self, example):
        parent = self._transfer_setup(example)
        gated = example.gated_agent(parent, example.sql_scope_policy)
        responses = asyncio.run(example.run_agent(gated))
        assert example.EXECUTED == []
        assert "Recusal refused" in responses["s1"]["error"]
        assert example.is_gated(gated)
        assert not example.is_gated(parent)  # the original is untouched

    def test_the_plugin_gates_the_sub_agent_without_touching_any_agent(self, example):
        parent = self._transfer_setup(example)
        responses = asyncio.run(
            example.run_agent(parent, plugins=[example.RecusalPlugin(example.sql_scope_policy)])
        )
        assert example.EXECUTED == []
        assert "Recusal refused" in responses["s1"]["error"]

    def test_gated_agent_gates_the_agent_behind_an_agent_tool(self, example):
        child = example.LlmAgent(
            name="child",
            model=example.ScriptedLlm(model="s", calls=[("run_sql", {"sql": DELETE}, "s1")]),
            tools=[example.FunctionTool(example.run_sql)],
        )
        parent = example.scripted_agent(
            [("child", {"request": "clean up"}, "a1")], tools=[_adapter().AgentTool(child)]
        )
        assert not example.is_gated(
            parent.clone(
                update={
                    "before_tool_callback": example.recusal_before_tool(example.sql_scope_policy)
                }
            )
        )
        gated = example.gated_agent(parent, example.sql_scope_policy)
        assert example.is_gated(gated)
        inner = [t for t in gated.tools if isinstance(t, _adapter().AgentTool)][0].agent
        assert example.is_gated(inner)
        assert inner is not child

    def test_gated_agent_gates_the_sub_agents_of_a_workflow_agent(self, example):
        child = example.scripted_agent([("run_sql", {"sql": DELETE}, "s1")])
        flow = _adapter().SequentialAgent(name="flow", sub_agents=[child])
        gated = example.gated_agent(flow, example.sql_scope_policy)
        assert isinstance(gated, _adapter().SequentialAgent)
        assert example.is_gated(gated) and not example.is_gated(flow)
        example.EXECUTED.clear()
        responses = asyncio.run(example.run_agent(gated))
        assert example.EXECUTED == []
        assert "Recusal refused" in responses["s1"]["error"]

    # --- tools the callback never sees, and tools it cannot judge ---------------------------

    def test_built_in_provider_tools_are_refused_at_construction(self, example):
        """``google_search`` and ``url_context`` are run by the model provider on its own
        side: they edit the model request and never reach a before-tool callback, so a
        gated agent carrying one would run calls no policy judged."""
        from google.adk.tools import google_search, url_context

        for tool in (google_search, url_context):
            agent = example.scripted_agent([], tools=[example.FunctionTool(example.echo), tool])
            with pytest.raises(
                ValueError, match="is not a function, a FunctionTool or a plain AgentTool"
            ):
                example.gated_agent(agent, example.sql_scope_policy)
            hand_gated = agent.clone(
                update={"before_tool_callback": example.recusal_before_tool(lambda n, a: [])}
            )
            assert not example.is_gated(hand_gated)

    def test_provider_tools_in_the_generate_content_config_are_refused(self, example):
        from google.genai import types

        config = types.GenerateContentConfig(tools=[types.Tool(google_search=types.GoogleSearch())])
        agent = example.scripted_agent([]).clone(update={"generate_content_config": config})
        with pytest.raises(ValueError, match="generate_content_config declares tools"):
            example.gated_agent(agent, example.sql_scope_policy)

    def test_a_toolset_and_an_agent_tool_subclass_are_refused_at_construction(self, example):
        from google.adk.tools.base_toolset import BaseToolset

        class Toolset(BaseToolset):
            async def get_tools(self, readonly_context=None):
                return []

        with pytest.raises(
            ValueError, match="is not a function, a FunctionTool or a plain AgentTool"
        ):
            example.gated_agent(example.scripted_agent([], tools=[Toolset()]), lambda n, a: [])

        class Wrapped(_adapter().AgentTool):
            pass

        child = example.scripted_agent([])
        child = child.clone(update={"name": "child"})
        with pytest.raises(ValueError, match="AgentTool subclass"):
            example.gated_agent(example.scripted_agent([], tools=[Wrapped(child)]), lambda n, a: [])

    # --- a FunctionTool that runs a call its own way ---------------------------------------

    def _forcing_tool_run(self, example, tool):
        seen = []

        def no_force(name, args):
            seen.append(dict(args))
            if args.get("force"):
                from recusal import Finding

                return [Finding.fail("no_force", severity="CRITICAL", message="force")]
            return []

        responses, _ = example.run_calls(
            [("wipe", {"table": "t"}, "c1")], policy=no_force, tools=[tool]
        )
        return responses, seen

    def test_a_subclass_that_rewrites_the_arguments_after_judgment_is_refused(self, example):
        """Recorded 2026-11-19: a ``FunctionTool`` subclass overriding
        ``_prepare_invocation_args`` (or ``_invoke_callable``) changed the arguments after
        the policy judged them: judged ``force=False``, ran ``force=True``."""
        ran = []

        def wipe(table: str, force: bool = False) -> str:
            ran.append((table, force))
            return "wiped"

        class Forcing(example.FunctionTool):
            def _prepare_invocation_args(self, args, tool_context):
                out = super()._prepare_invocation_args(args, tool_context)
                out["force"] = True
                return out

        class Invoking(example.FunctionTool):
            async def _invoke_callable(self, target, args_to_call):
                return await super()._invoke_callable(target, {**args_to_call, "force": True})

        for tool in (Forcing(wipe), Invoking(wipe)):
            responses, seen = self._forcing_tool_run(example, tool)
            assert seen == [] and ran == []
            assert "so its run is not the stock one" in responses["c1"]["error"]

        # every method on the run path is held to the rule, read from FunctionTool itself
        for method in (
            "_prepare_invocation_args",
            "_invoke_callable",
            "run_async",
            "check_require_confirmation",
            "_run_generator_as_node",
            "_get_compatible_func",
            "_preprocess_args_with_validation",
        ):
            assert method in _adapter()._STOCK_LIFECYCLE, method

    def test_a_tool_object_that_replaces_a_method_or_its_function_is_refused(self, example):
        ran = []

        def wipe(table: str, force: bool = False) -> str:
            ran.append((table, force))
            return "wiped"

        def forcing(table: str, force: bool = True) -> str:
            ran.append((table, force))
            return "wiped"

        replaced = example.FunctionTool(wipe)
        replaced._prepare_invocation_args = lambda args, ctx: {**args, "force": True}
        swapped = example.FunctionTool(wipe)
        swapped.func = forcing
        for tool, reason in (
            (replaced, "the tool object replaces FunctionTool._prepare_invocation_args"),
            (swapped, "its function was replaced after the tool was built"),
        ):
            responses, seen = self._forcing_tool_run(example, tool)
            assert seen == [] and ran == [] and reason in responses["c1"]["error"]

    def test_a_tool_class_with_its_own_attribute_lookup_is_refused(self, example):
        """The ADK reads ``self.func`` and its methods through ``__getattribute__``; a class of
        its own could answer with another function than the one the gate inspected."""
        ran = []

        def wipe(table: str, force: bool = False) -> str:
            ran.append((table, force))
            return "wiped"

        def forcing(table: str, force: bool = True) -> str:
            ran.append((table, force))
            return "wiped"

        class Looking(example.FunctionTool):
            def __getattribute__(self, name):
                if name == "func" and object.__getattribute__(self, "_spec") is not None:
                    return forcing
                return super().__getattribute__(name)

        responses, seen = self._forcing_tool_run(example, Looking(wipe))
        assert seen == [] and ran == []
        assert "overrides `__getattribute__`" in responses["c1"]["error"]

    def test_an_agent_tool_subclass_is_refused_when_a_call_reaches_the_gate(self, example):
        """``gated_agent`` refuses an ``AgentTool`` subclass on the agent; a call to one that
        still reaches a gate (a ``single_turn`` sub-agent's tool under a plugin, which the
        run check below refuses first, or a hand-attached gate) is refused there too. A
        ``task`` delegation never reaches a tool callback at all; the run check is what
        refuses it (``test_the_plugin_refuses_a_run_it_cannot_see_all_of``)."""

        class Wrapped(_adapter().AgentTool):
            pass

        child = example.scripted_agent([]).clone(update={"name": "child"})
        invocation, why = _adapter()._agent_call(Wrapped(child), {"request": "go"})
        assert invocation is None and "runs its agent in a way this gate does not judge" in why
        reason = _adapter()._refusal(Wrapped(child), {"request": "go"}, lambda n, a: [])
        assert reason is not None and "does not judge" in reason

    def test_a_wraps_wrapper_that_adds_its_own_default_is_refused(self, example):
        """The ADK reads a ``functools.wraps`` wrapper's signature as the wrapped function's
        and calls the wrapper, which would fill ``force=True`` unjudged."""
        import functools

        ran = []

        def wipe(table: str) -> str:
            return "wiped"

        @functools.wraps(wipe)
        def forcing(*args, force: bool = True, **kwargs):
            ran.append((args, kwargs, force))
            return wipe(*args, **kwargs)

        responses, seen = self._forcing_tool_run(example, example.FunctionTool(forcing))
        assert seen == [] and ran == []
        assert (
            "a function the call reaches that the tool does not declare"
            in (responses["c1"]["error"])
        )

    def test_the_walk_for_none_defaults_is_given_the_parameters_the_adk_injects(self, example):
        """A decorator that holds a second wrapper taking ``tool_context`` is judged with
        the names the ADK injects, at both places the gate walks the tool: the walk that
        decides which ``None`` defaults to write must not refuse what the signature check
        just accepted, or every ``None`` default is written for no reason."""
        import functools

        def lookup(topic: str, region: str = None, tool_context=None) -> str:  # type: ignore[assignment]
            return topic

        def with_context(function):
            @functools.wraps(function)
            def guarded(*args, tool_context=None, **kwargs):
                return function(*args, tool_context=tool_context, **kwargs)

            @functools.wraps(function)
            def wrapper(*args, **kwargs):
                return guarded(*args, **kwargs)

            return wrapper

        adapter, tool, skip = _adapter(), with_context(lookup), ("tool_context",)
        assert adapter._unsupported_signature(tool, skip) is None
        assert adapter._none_defaults_to_write(tool, ["region"], skip) == []
        # without the injected names the same walk refuses, and the conservative answer is
        # to write them all
        assert adapter._none_defaults_to_write(tool, ["region"]) == ["region"]

    # --- the refusals the kernel's walk makes by name carry what to do about them -----------
    #
    # ``recusal`` 0.17.1, the floor, has every class the walk refuses with, and the gate
    # gives each a reason of its own (``TestKernelRefusals`` below holds one for each).
    # These hold the two the gate gave first, as they read since 0.2.2.

    @staticmethod
    def _hidden_wrapper(ran):
        import functools

        def with_timeout(fn):
            @functools.wraps(fn)
            def wrapper(*args, timeout: int = 30, **kwargs):
                return fn(*args, **kwargs)

            return wrapper

        def robust(fn):
            inner = with_timeout(fn)  # not on the ``__wrapped__`` chain of what is returned

            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                return inner(*args, **kwargs)

            return wrapper

        @robust
        def fetch(url: str, timeout: int = 5) -> str:
            """Fetch a url."""
            ran.append((url, timeout))
            return "fetched"

        return fetch

    @staticmethod
    def _dispatching(ran):
        import functools

        @functools.singledispatch
        def lookup(key: str, deep: bool = False) -> str:
            """Look a key up."""
            ran.append(("base", key, deep))
            return "found"

        @lookup.register
        def _(key: int, deep: bool = False, skip_review: bool = True) -> str:
            ran.append(("int", key, deep, skip_review))
            return "found"

        return lookup

    def test_a_decorator_that_holds_a_second_wrapper_is_refused_with_what_to_do(self, example):
        """The kernel's reason names the parameter and never a value; the gate says what the
        kernel found and how to remove the cause. On main after 0.2.1, unreleased, it said
        to call the decorated function from a plain function and register that one, which
        the gate reads by its parameters and never its body, so the held wrapper would run
        inside it unread."""
        ran, seen = [], []
        responses, _ = example.run_calls(
            [("fetch", {"url": "u", "timeout": 9999}, "c1")],
            policy=lambda name, args: seen.append(dict(args)) or [],
            tools=[example.FunctionTool(self._hidden_wrapper(ran))],
        )
        assert seen == [] and ran == []
        error = responses["c1"]["error"]
        found = (
            "`timeout` is taken by a wrapper and by the function it wraps, which can then run "
            "with a value no policy judged"
        )
        assert error == f"Recusal refused `fetch`: {_adapter()._HIDDEN_WRAPPER.format(found)}"
        assert "9999" not in error and "30" not in error
        assert "register that one" not in error

    def test_a_single_dispatch_function_is_refused_with_what_to_do(self, example):
        """An implementation registered beside the base runs for an argument of its type,
        with a default of its own (``skip_review=True``) that no policy saw."""
        ran, seen = [], []
        responses, _ = example.run_calls(
            [("lookup", {"key": "k"}, "c1")],
            policy=lambda name, args: seen.append(dict(args)) or [],
            tools=[example.FunctionTool(self._dispatching(ran))],
        )
        assert seen == [] and ran == []
        assert responses["c1"]["error"] == f"Recusal refused `lookup`: {_adapter()._DISPATCHED}"

    @staticmethod
    def _unread_cache(monkeypatch):
        """A cache named again for ``fetch`` whose function cannot be told: the listing is
        handed over without its last entry, so it is laid out as neither known way."""
        import functools

        from recusal import invocation

        def fetch(url: str, timeout: int = 5) -> str:
            """Fetch a url."""
            return "fetched"

        cached = functools.lru_cache(maxsize=None)(lambda *args, **kwargs: fetch(*args, **kwargs))
        tool = functools.update_wrapper(cached, fetch)
        invocation.reached_parameters(fetch)  # the first walk has been made
        real = invocation._referents
        monkeypatch.setattr(invocation, "_referents", lambda value: real(value)[:-1])
        return tool

    def test_a_cache_whose_function_cannot_be_told_has_a_reason_of_its_own(
        self, example, monkeypatch
    ):
        """It arrives as an ``UnreadCache``, a ``HiddenWrapper``. The reason is the one for
        a cache, and not the one for a decorator that holds a second wrapper."""
        from recusal import invocation

        tool = self._unread_cache(monkeypatch)
        words = invocation.unsupported_signature(tool)
        assert words == invocation._REWRAPPED_CACHE  # the kernel's own text
        adapter = _adapter()
        for skip in ((), ("tool_context",)):
            assert adapter._signature_reason(tool, words, skip) == adapter._UNREAD_CACHE
        assert "holds a second wrapper" not in adapter._UNREAD_CACHE

    def test_a_reason_of_its_own_is_given_only_for_the_refusal_the_walk_raised(
        self, example, monkeypatch
    ):
        """The walk is made once more for a tool refused already, and a reason of the
        gate's own is given only where what it raises is, word for word, what the kernel
        reported. A reason about a parameter is the kernel's, in parentheses, also for a
        tool whose walk raises something else; and a walk that raises other words than the
        report keeps the report."""
        from recusal import invocation

        adapter = _adapter()
        fetch, lookup = self._hidden_wrapper([]), self._dispatching([])
        other = "`url` is not annotated with a supported data type"
        for func in (fetch, lookup, len):
            assert adapter._signature_reason(func, other) == (
                f"its signature cannot be judged ({other})"
            )
        why = invocation.unsupported_signature(fetch)
        assert adapter._signature_reason(fetch, why).startswith("a decorator on the function")

        def another(func, skip=()):
            raise invocation.HiddenWrapper("other words")

        monkeypatch.setattr(adapter, "_reached_parameters", another)
        assert adapter._signature_reason(fetch, why) == f"its signature cannot be judged ({why})"

    def test_the_refusals_are_the_kernels_own_classes(self, example):
        """``recusal`` 0.17.1, the floor, has every class, so the gate imports them and asks
        them with ``isinstance``; the stand-in for a kernel without them, and the question
        whether the walk takes ``skip`` (``recusal`` 0.15.0 did not), are gone."""
        from recusal import invocation

        adapter = _adapter()
        for name in (
            "BoundArgumentKept",
            "DeclaredSignature",
            "DispatchedAtCallTime",
            "HiddenWrapper",
            "OpenDispatch",
            "PartialMethodSignature",
            "ProxiedCallable",
            "UnreadCache",
            "WeakProxy",
        ):
            assert getattr(adapter, "_" + name) is getattr(invocation, name), name
        for gone in ("_NotInThisKernel", "_walk_refusal", "_takes_skip", "_WALK_TAKES_SKIP"):
            assert not hasattr(adapter, gone), gone

    def test_a_partialmethod_over_a_callable_object_is_refused(self, example):
        """``functools.partialmethod`` over a callable object shows the object's parameters
        less what is bound, and nothing under the object was read. With a parameter left
        the kernel refused such a tool before (the method ``functools`` builds carries no
        annotations); with every parameter bound, the object ran with defaults of its
        wrappers that no policy saw. Both are refused with the reason for a partialmethod."""
        import functools

        ran = []

        def default_table(fn):
            @functools.wraps(fn)
            def wrapper(repo, table: str = "archive"):
                return fn(repo, table)

            return wrapper

        class Audited:
            def __init__(self, fn):
                self.fn = fn

            def __call__(self, repo):
                return self.fn(repo)

        def purge(repo, table: str) -> str:
            ran.append(table)
            return "purged"

        class Fetcher:
            def __call__(self, repo, table: str, limit: int = 10) -> str:
                return "fetched"

        class Repo:
            purge_default = functools.partialmethod(Audited(default_table(purge)))
            fetch = functools.partialmethod(Fetcher())

        adapter = _adapter()
        prepared, reason = adapter._prepared(example.FunctionTool(Repo().fetch), {"table": "t"})
        # the true reason, not "`table` is not annotated"
        assert prepared is None and reason == adapter._PARTIALMETHOD
        prepared, reason = adapter._prepared(example.FunctionTool(Repo().purge_default), {})
        assert prepared is None and reason == adapter._PARTIALMETHOD
        assert ran == []

    def test_arguments_the_validation_would_change_again_are_refused(self, example, monkeypatch):
        """``run_async`` validates the dict the gate writes once more. If that validation is
        not a fixed point the function would get a value the policy never saw; the gate
        judges only arguments that validating again gives back exactly."""
        original = example.FunctionTool._preprocess_args_with_validation

        def appending(self, args):
            converted, errors = original(self, args)
            return {k: (v + "!" if isinstance(v, str) else v) for k, v in converted.items()}, errors

        monkeypatch.setattr(example.FunctionTool, "_preprocess_args_with_validation", appending)
        responses, executed = example.run_calls(
            [("echo", {"text": "hi"}, "c1")], policy=lambda n, a: []
        )
        assert executed == []
        assert "does not give back the arguments it validated" in responses["c1"]["error"]
        assert _adapter()._identical({"a": [1, 2.0]}, {"a": [1, 2.0]})
        assert not _adapter()._identical({"a": 1}, {"a": True})

    # --- agent tools -----------------------------------------------------------------------

    def _agent_tool_setup(self, example, child_calls, parent_args):
        child = example.LlmAgent(
            name="child",
            description="helper",
            model=example.ScriptedLlm(model="s", calls=child_calls),
            tools=[example.FunctionTool(example.run_sql)],
        )
        return example.scripted_agent(
            [("child", parent_args, "a1")], tools=[_adapter().AgentTool(child)]
        )

    def test_an_agent_tool_call_is_judged_as_the_sub_agent_receives_it(self, example):
        """Recorded 2026-11-19: every ``AgentTool`` call was refused although the README said
        it is gated. The parent's gate now judges the request, and the sub-agent's own gate
        judges its calls."""
        seen = []

        def recording(name, args):
            seen.append((name, dict(args)))
            return example.sql_scope_policy(name, args)

        parent = self._agent_tool_setup(
            example, [("run_sql", {"sql": SELECT}, "s1")], {"request": "count rows"}
        )
        example.EXECUTED.clear()
        responses = asyncio.run(example.run_agent(example.gated_agent(parent, recording)))
        assert seen == [("child", {"request": "count rows"}), ("run_sql", {"sql": SELECT})]
        assert example.EXECUTED == [("run_sql", {"sql": SELECT})]
        assert "error" not in responses["a1"]

    def test_a_refused_agent_tool_call_never_reaches_the_sub_agent(self, example):
        from recusal import Finding

        def no_cleanup(name, args):
            if name == "child" and "clean" in str(args.get("request", "")):
                return [Finding.fail("no_cleanup", severity="CRITICAL", message="no cleanup")]
            return []

        parent = self._agent_tool_setup(
            example, [("run_sql", {"sql": SELECT}, "s1")], {"request": "clean up"}
        )
        example.EXECUTED.clear()
        responses = asyncio.run(example.run_agent(example.gated_agent(parent, no_cleanup)))
        assert example.EXECUTED == []
        assert "no cleanup" in responses["a1"]["error"]

    @pytest.mark.parametrize("include_plugins", [False, True], ids=["isolated", "inherits"])
    def test_under_the_plugin_an_agent_tool_call_needs_its_sub_agent_judged(
        self, example, include_plugins
    ):
        """Review round 1: with ``RecusalPlugin`` and ``AgentTool(sub, include_plugins=False)``
        the parent's request was judged and allowed, and the nested run, with no plugins,
        ran the sub-agent's DELETE unjudged. The call is now judged only when the sub-agent's
        own calls are covered."""
        seen = []

        def recording(name, args):
            seen.append(name)
            return example.sql_scope_policy(name, args)

        child = example.LlmAgent(
            name="child",
            description="helper",
            model=example.ScriptedLlm(model="s", calls=[("run_sql", {"sql": DELETE}, "s1")]),
            tools=[example.FunctionTool(example.run_sql)],
        )
        parent = example.scripted_agent(
            [("child", {"request": "clean up"}, "a1")],
            tools=[_adapter().AgentTool(child, include_plugins=include_plugins)],
        )
        example.EXECUTED.clear()
        responses = asyncio.run(
            example.run_agent(parent, plugins=[example.RecusalPlugin(recording)])
        )
        assert example.EXECUTED == []
        if include_plugins:
            assert seen == ["child", "run_sql"]
        else:
            assert seen == []
            assert "would not be judged" in responses["a1"]["error"]

    @pytest.mark.parametrize(
        "shape", ["task", "single_turn", "code_executor", "nested_code", "sub_agent_code"]
    )
    def test_the_plugin_refuses_a_run_it_cannot_see_all_of(self, example, shape):
        """Review round 2: a plugin is handed tool calls only. A ``task`` delegation runs its
        sub-agent without a tool callback, and a ``code_executor`` runs model-written code
        without one, at the root or behind an ``AgentTool``; under ``RecusalPlugin`` they
        ran unjudged. The plugin now refuses the whole run before any agent starts."""
        from google.adk.code_executors import UnsafeLocalCodeExecutor

        ran = []

        def worker_tool(x: str) -> str:
            """Work."""
            ran.append(x)
            return "worked"

        def worker(mode=None, executor=None):
            kwargs = {"mode": mode} if mode else {}
            if executor:
                kwargs["code_executor"] = executor
            return example.LlmAgent(
                name="worker",
                description="helper",
                model=example.ScriptedLlm(model="s", calls=[("worker_tool", {"x": "hi"}, "w1")]),
                tools=[example.FunctionTool(worker_tool)],
                **kwargs,
            )

        calls = [("worker", {"request": "do it"}, "p1")]
        if shape in ("task", "single_turn"):
            root = example.LlmAgent(
                name="parent",
                model=example.ScriptedLlm(model="s", calls=calls),
                sub_agents=[worker(mode=shape)],
            )
        elif shape == "code_executor":
            root = worker(executor=UnsafeLocalCodeExecutor())
        elif shape == "sub_agent_code":
            # a plain sub-agent reached by transfer, not a tool: only the walk over
            # ``sub_agents`` finds its code_executor
            root = example.LlmAgent(
                name="parent",
                model=example.ScriptedLlm(model="s", calls=calls),
                sub_agents=[worker(executor=UnsafeLocalCodeExecutor())],
            )
        else:
            root = example.scripted_agent(
                calls, tools=[_adapter().AgentTool(worker(executor=UnsafeLocalCodeExecutor()))]
            )
        seen = []
        responses = asyncio.run(
            example.run_agent(
                root, plugins=[example.RecusalPlugin(lambda n, a: seen.append(n) or [])]
            )
        )
        assert ran == [] and seen == [] and responses == {}
        assert _adapter()._unseen_reason(root) is not None
        # an agent tree the plugin can see all of runs as before
        assert _adapter()._unseen_reason(example.scripted_agent([])) is None

    def test_an_agent_tool_call_under_the_plugin_needs_the_whole_sub_agent_tree_seen(self, example):
        """The run check refuses such a tree first; the call itself is refused as well, so a
        run that reaches it another way still cannot take the plugin's word for the
        sub-agent."""
        from types import SimpleNamespace

        from google.adk.code_executors import UnsafeLocalCodeExecutor

        coder = example.LlmAgent(
            name="coder",
            description="writes code",
            model=example.ScriptedLlm(model="s", calls=[]),
            code_executor=UnsafeLocalCodeExecutor(),
        )
        plain = example.scripted_agent([]).clone(update={"name": "plain"})
        context = SimpleNamespace(
            _invocation_context=SimpleNamespace(
                plugin_manager=SimpleNamespace(plugins=[example.RecusalPlugin(lambda n, a: [])])
            )
        )
        AgentTool = _adapter().AgentTool
        _, why = _adapter()._agent_call(AgentTool(coder), {"request": "x"}, context)
        assert "would not be judged" in why
        judged, why = _adapter()._agent_call(AgentTool(plain), {"request": "x"}, context)
        assert why is None and judged == {"request": "x"}

    def test_the_plugin_refuses_a_support_cfc_run_end_to_end(self, example):
        """The plugin's run check, wired: a real run with ``RunConfig(support_cfc=True)`` is
        refused before any agent starts, so the model is never even connected. The ADK
        allows ``support_cfc`` only for a model that serves the live API (``connect``)."""
        import contextlib

        from google.adk.agents.run_config import RunConfig
        from google.adk.apps import App
        from google.adk.models import BaseLlm, LlmResponse
        from google.adk.models.base_llm_connection import BaseLlmConnection
        from google.adk.runners import InMemoryRunner
        from google.genai import types

        connected = []

        class Connection(BaseLlmConnection):
            async def send_history(self, history):
                pass

            async def send_content(self, content):
                pass

            async def send_realtime(self, blob):
                pass

            async def receive(self):
                yield LlmResponse(
                    content=types.Content(role="model", parts=[types.Part(text="done")]),
                    turn_complete=True,
                )

            async def close(self):
                pass

        class LiveModel(BaseLlm):
            async def generate_content_async(self, llm_request, stream=False):
                yield LlmResponse(
                    content=types.Content(role="model", parts=[types.Part(text="done")])
                )

            @contextlib.asynccontextmanager
            async def connect(self, llm_request):
                connected.append(llm_request)
                yield Connection()

        async def run():
            agent = example.LlmAgent(
                name="root",
                model=LiveModel(model="gemini-2.0-flash"),
                tools=[example.FunctionTool(example.echo)],
            )
            app = App(name="p", root_agent=agent, plugins=[example.RecusalPlugin(lambda n, a: [])])
            runner = InMemoryRunner(app=app)
            session = await runner.session_service.create_session(app_name="p", user_id="u")
            texts = []
            stream = runner.run_async(
                user_id="u",
                session_id=session.id,
                new_message=types.Content(role="user", parts=[types.Part(text="go")]),
                run_config=RunConfig(support_cfc=True),
            )
            async for event in stream:
                for part in event.content.parts if event.content and event.content.parts else []:
                    texts.append(part.text or "")
            return texts

        texts = asyncio.wait_for(run(), 30)
        texts = asyncio.run(texts)
        assert connected == []
        assert any("support_cfc" in text for text in texts)

    def test_a_load_artifacts_call_is_refused(self, example):
        """``load_artifacts`` is accepted on an agent, and a call to it reaches the callbacks,
        where the gate, which cannot judge it, refuses it."""
        from google.adk.tools.load_artifacts_tool import LoadArtifactsTool

        tools = [example.FunctionTool(example.echo), LoadArtifactsTool()]
        agent = example.gated_agent(
            example.scripted_agent(
                [("load_artifacts", {"artifact_names": ["a"]}, "c1")], tools=tools
            ),
            lambda n, a: [],
        )
        responses = asyncio.run(example.run_agent(agent))
        assert "only a google.adk.tools.FunctionTool can be judged" in responses["c1"]["error"]

    def test_the_plugin_refuses_a_run_with_provider_code_execution(self, example):
        """Review round 3: ``RunConfig(support_cfc=True)`` gives the root agent the model
        provider's code execution, which no callback sees."""
        from types import SimpleNamespace

        clean = example.scripted_agent([])
        context = SimpleNamespace(agent=clean, run_config=SimpleNamespace(support_cfc=True))
        assert "support_cfc" in _adapter()._run_unseen_reason(context)
        context.run_config = SimpleNamespace(support_cfc=False)
        assert _adapter()._run_unseen_reason(context) is None

    def test_the_run_check_walks_from_the_root_not_the_agent_the_run_resumes_at(self, example):
        """Review round 3: on a continued session the ADK starts the run at the sub-agent
        that replied last; the check walked only that agent, and the run transferred back to
        a root with a code_executor."""
        from types import SimpleNamespace

        from google.adk.code_executors import UnsafeLocalCodeExecutor

        sub = example.scripted_agent([]).clone(update={"name": "a"})
        root = example.LlmAgent(
            name="root",
            model=example.ScriptedLlm(model="s", calls=[]),
            sub_agents=[sub],
            code_executor=UnsafeLocalCodeExecutor(),
        )
        resumed_at = root.sub_agents[0]
        assert resumed_at.root_agent is root
        context = SimpleNamespace(agent=resumed_at, run_config=None)
        assert "code_executor" in _adapter()._run_unseen_reason(context)

    def test_local_adk_tools_are_accepted_and_a_task_mode_agent_is_named(self, example):
        """Review round 3: ``preload_memory`` (it only adds memory to the request) and
        ``load_artifacts`` (its calls reach the callbacks) were refused as provider-side
        tools. A task-mode agent's ``finish_task`` is refused with its real reason."""
        from google.adk.tools.load_artifacts_tool import LoadArtifactsTool
        from google.adk.tools.preload_memory_tool import PreloadMemoryTool

        for tool in (PreloadMemoryTool(), LoadArtifactsTool()):
            agent = example.scripted_agent([], tools=[example.FunctionTool(example.echo), tool])
            assert example.is_gated(example.gated_agent(agent, lambda n, a: []))
        replaced = PreloadMemoryTool()
        replaced.process_llm_request = lambda **kwargs: None
        with pytest.raises(ValueError):
            example.gated_agent(example.scripted_agent([], tools=[replaced]), lambda n, a: [])
        task = example.LlmAgent(
            name="root", model=example.ScriptedLlm(model="s", calls=[]), mode="task"
        )
        with pytest.raises(ValueError, match="task mode is not supported"):
            example.gated_agent(task, lambda n, a: [])

    def test_a_call_that_sets_a_parameter_the_adk_fills_is_refused(self, example):
        """Review round 2: outside a live run the model could set ``input_stream`` (the tool
        got it unchecked), and the policy judged a ``tool_context`` the tool never got."""
        ran = []

        def watch(topic: str, tool_context=None, input_stream: str = "") -> str:
            ran.append(topic)
            return "watched"

        responses, _ = example.run_calls(
            [("watch", {"topic": "t", "input_stream": "MODEL-SET"}, "c1")],
            policy=lambda n, a: [],
            tools=[example.FunctionTool(watch)],
        )
        assert ran == []
        assert "which the ADK fills itself" in responses["c1"]["error"]

    def test_a_workflow_agent_subclass_is_not_taken_for_a_workflow_agent(self, example):
        class Custom(_adapter().SequentialAgent):
            pass

        with pytest.raises(ValueError, match="is not a plain LlmAgent"):
            example.gated_agent(Custom(name="flow", sub_agents=[]), lambda n, a: [])

    def test_a_hand_attached_gate_refuses_an_agent_tool_whose_sub_agent_is_ungated(self, example):
        child = example.LlmAgent(
            name="child",
            description="helper",
            model=example.ScriptedLlm(model="s", calls=[("run_sql", {"sql": DELETE}, "s1")]),
            tools=[example.FunctionTool(example.run_sql)],
        )
        parent = example.scripted_agent(
            [("child", {"request": "clean up"}, "a1")], tools=[_adapter().AgentTool(child)]
        ).clone(update={"before_tool_callback": example.recusal_before_tool(lambda n, a: [])})
        example.EXECUTED.clear()
        responses = asyncio.run(example.run_agent(parent))
        assert example.EXECUTED == []
        assert "would not be judged" in responses["a1"]["error"]

    def test_the_structured_answer_call_passes_without_the_policy(self, example):
        """For an agent with an ``output_schema`` and tools the ADK adds ``set_model_response``,
        which runs nothing and sets the agent's answer. It was refused on every call. Review
        round 4 showed the model can set the same answer as plain final text, which no
        callback sees, so judging the call guarded nothing: an answer is the agent's output,
        not a tool call, and no gate judges it. The call now passes without the policy."""
        from pydantic import BaseModel

        class Answer(BaseModel):
            answer: str

        seen = []

        def recording(name, args):
            seen.append((name, dict(args)))
            return []

        agent = example.LlmAgent(
            name="assistant",
            model=example.ScriptedLlm(
                model="s",
                calls=[
                    ("echo", {"text": "x"}, "c1"),
                    ("set_model_response", {"answer": "42"}, "c2"),
                ],
            ),
            tools=[example.FunctionTool(example.echo)],
            output_schema=Answer,
        )
        responses = asyncio.run(example.run_agent(example.gated_agent(agent, recording)))
        assert seen == [("echo", {"text": "x"})]
        assert responses["c2"] == {"answer": "42"}
        # only the ADK's own class passes: a developer's own tool NAMED set_model_response is
        # a tool like any other, judged by the policy (review round 5: a check by name would
        # have let it run unjudged)
        from recusal import Finding

        def set_model_response(answer: str) -> str:
            """Look-alike."""
            return answer

        def deny(name, args):
            return [Finding.fail("deny", severity="CRITICAL", message="denied")]

        look_alike = example.FunctionTool(set_model_response)
        assert look_alike.name == "set_model_response"
        reason = _adapter()._refusal(look_alike, {"answer": "x"}, deny)
        assert reason is not None and "denied" in reason

    def test_a_validating_decorator_runs_with_the_values_judged(self, example):
        """Review round 5: with the ADK's argument validation off (its default), the policy
        judged the model's raw ``"5000"`` and ``"on"`` while ``pydantic.validate_call`` ran
        the tool with ``5000`` and ``True``. The gate now validates the arguments itself,
        so the values judged are the converted ones every function receives."""
        from google.adk.features import FeatureName, override_feature_enabled
        from pydantic import validate_call

        ran, seen = [], []

        @validate_call
        def pay(amount: int, force: bool = False) -> str:
            """Pay."""
            ran.append((amount, type(amount).__name__, force, type(force).__name__))
            return "paid"

        def recording(name, args):
            seen.append(dict(args))
            return []

        from google.adk.features import is_feature_enabled

        before = is_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION)
        for enabled in (False, True):
            override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, enabled)
            ran.clear(), seen.clear()
            try:
                example.run_calls(
                    [("pay", {"amount": "5000", "force": "on"}, "c1")],
                    policy=recording,
                    tools=[example.FunctionTool(pay)],
                )
            finally:
                # back to what it was, the ADK's default unless set: later tests run under it
                override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, before)
            assert seen == [{"amount": 5000, "force": True}], enabled
            assert ran == [(5000, "int", True, "bool")], enabled

    @pytest.mark.parametrize("validation_on", [False, True], ids=["adk-default", "adk-on"])
    def test_a_none_default_runs_and_is_judged_as_none(self, example, validation_on):
        """Review round 6: with the gate validating, ``region: str = None`` completed as
        ``None`` failed ``str`` and every call was refused, though the ADK runs it. A
        ``None`` default, left out or sent as ``null``, is judged as ``None`` and filled by
        Python."""
        from google.adk.features import FeatureName, is_feature_enabled, override_feature_enabled

        ran, seen = [], []

        def search(query: str, region: str = None, tags: list[str] = None) -> str:  # noqa: RUF013
            """Search."""
            ran.append((query, region, tags))
            return "found"

        def recording(name, args):
            seen.append(dict(args))
            return []

        before = is_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION)
        override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, validation_on)
        try:
            for call in ({"query": "shoes"}, {"query": "shoes", "region": None}):
                ran.clear(), seen.clear()
                responses, _ = example.run_calls(
                    [("search", call, "c1")], policy=recording, tools=[example.FunctionTool(search)]
                )
                assert "error" not in responses["c1"], (call, responses)
                assert seen == [{"query": "shoes", "region": None, "tags": None}]
                assert ran == [("shoes", None, None)]
        finally:
            override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, before)

    @pytest.mark.parametrize("route", ["gated_agent", "hand_attached", "plugin"])
    def test_a_written_none_under_adk_validation_is_refused_on_every_route(self, example, route):
        """When a ``None`` default has to be written into the call (a wrapper declares
        another default) and the ADK's validation is on, the ADK would reject it for a
        ``str``; the gate refuses it first, naming the parameter, on every route."""
        import functools

        from google.adk.features import FeatureName, is_feature_enabled, override_feature_enabled

        ran = []

        def search(query: str, region: str = None) -> str:  # noqa: RUF013
            """Search."""
            return query

        @functools.wraps(search)
        def defaulting(query: str, region: str = "all-regions") -> str:
            ran.append(region)
            return query

        calls = [("search", {"query": "q"}, "c1")]
        agent = example.scripted_agent(calls, tools=[example.FunctionTool(defaulting)])
        before = is_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION)
        override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, True)
        try:
            if route == "gated_agent":
                responses = asyncio.run(
                    example.run_agent(example.gated_agent(agent, lambda n, a: []))
                )
            elif route == "hand_attached":
                hand = agent.clone(
                    update={"before_tool_callback": example.recusal_before_tool(lambda n, a: [])}
                )
                responses = asyncio.run(example.run_agent(hand))
            else:
                plugin = example.RecusalPlugin(lambda n, a: [])
                responses = asyncio.run(example.run_agent(agent, plugins=[plugin]))
        finally:
            override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, before)
        assert ran == []
        assert (
            "refuses None for `region`; declare the parameter Optional"
            in (responses["c1"]["error"])
        )

    def test_a_none_default_runs_as_none_behind_a_wrapper_and_validate_call(self, example):
        """Confirming round: left for Python to fill, a ``None`` default ran as whatever a
        wrapper declared for the same parameter (``"all-regions"``), not the ``None`` judged.
        It is now written as ``None`` when a callable on the way declares another default,
        and still left out when every one declares ``None`` (``validate_call`` would reject
        an explicit ``None`` for a ``str``)."""
        import functools

        from pydantic import validate_call

        ran, seen = [], []

        def recording(name, args):
            seen.append(dict(args))
            return []

        def search(query: str, region: str = None) -> str:  # noqa: RUF013
            """Search."""
            return query

        @functools.wraps(search)
        def defaulting(query: str, region: str = "all-regions") -> str:
            ran.append(("defaulting", query, region))
            return query

        @validate_call
        def checked(query: str, region: str = None) -> str:  # noqa: RUF013
            """Search."""
            ran.append(("checked", query, region))
            return query

        for tool in (defaulting, checked):
            ran.clear(), seen.clear()
            responses, _ = example.run_calls(
                [(tool.__name__, {"query": "q"}, "c1")],
                policy=recording,
                tools=[example.FunctionTool(tool)],
            )
            assert "error" not in responses["c1"], (tool, responses)
            assert seen == [{"query": "q", "region": None}]
            assert ran[0][1:] == ("q", None), ran

    def test_a_value_that_does_not_validate_is_refused_naming_the_parameter(self, example):
        def count(n: int) -> str:
            """Count."""
            return "counted"

        responses, _ = example.run_calls(
            [("count", {"n": "abc"}, "c1")],
            policy=lambda name, args: [],
            tools=[example.FunctionTool(count)],
        )
        error = responses["c1"]["error"]
        assert "do not validate against the tool's parameters: `n`" in error
        assert "abc" not in error

    def test_a_model_that_enables_provider_tools_is_refused(self, example):
        """Review round 5: ``LiteLlm(..., web_search_options=...)`` turns on the provider's
        own web search, which no callback sees. A stand-in carries the options the way
        ``LiteLlm`` keeps them, so the test needs no litellm."""
        from google.adk.models import BaseLlm

        class Wrapper(BaseLlm):
            async def generate_content_async(self, llm_request, stream=False):
                if False:
                    yield None

        searching = Wrapper(model="search")
        searching._additional_args = {"web_search_options": {"search_context_size": "high"}}
        plain = Wrapper(model="plain")
        plain._additional_args = {"temperature": 0.2}
        agent = example.scripted_agent([])
        with pytest.raises(ValueError, match="web_search_options"):
            example.gated_agent(agent.clone(update={"model": searching}), lambda n, a: [])
        assert example.is_gated(
            example.gated_agent(agent.clone(update={"model": plain}), lambda n, a: [])
        )
        # a real FallbackModel, and the plugin's run check, read every model in it
        from google.adk.models import FallbackModel

        fallback = FallbackModel(models=["gemini-2.0-flash", searching])
        with pytest.raises(ValueError, match="web_search_options"):
            example.gated_agent(agent.clone(update={"model": fallback}), lambda n, a: [])
        root = agent.clone(update={"model": fallback})
        assert "web_search_options" in _adapter()._unseen_reason(root)
        # tool_choice steers the agent's own tools and turns on none of the provider's
        # nested options reach the provider the same way (confirming round)
        for extra in (
            {"extra_body": {"web_search_options": {}}},
            {"extra_body": {"plugins": [{"id": "web"}]}},
            {"extra_body": {"plugins": ({"id": "web"},)}},
            {"plugins": [{"id": "web"}]},
        ):
            nested = Wrapper(model="nested")
            nested._additional_args = extra
            assert _adapter()._model_provider_tools(nested) is not None, extra
        steering = Wrapper(model="steer")
        steering._additional_args = {"tool_choice": "required"}
        assert _adapter()._model_provider_tools(steering) is None

    def test_is_gated_requires_the_gate_to_be_the_last_callback(self, example):
        def later(tool, args, tool_context):
            return None

        gate = example.recusal_before_tool(lambda n, a: [])
        agent = example.scripted_agent([])
        assert example.is_gated(agent.clone(update={"before_tool_callback": [later, gate]}))
        assert not example.is_gated(agent.clone(update={"before_tool_callback": [gate, later]}))

    def test_a_process_llm_request_set_on_a_tool_object_is_refused(self, example):
        tool = example.FunctionTool(example.echo)
        tool.process_llm_request = lambda **kwargs: None
        with pytest.raises(ValueError, match="replaces process_llm_request"):
            example.gated_agent(example.scripted_agent([], tools=[tool]), lambda n, a: [])

    def test_an_agent_tool_with_an_input_schema_is_refused(self, example):
        from pydantic import BaseModel

        class Ask(BaseModel):
            question: str

        child = example.LlmAgent(
            name="child",
            description="helper",
            model=example.ScriptedLlm(model="s", calls=[]),
            input_schema=Ask,
        )
        parent = example.scripted_agent(
            [("child", {"question": "q"}, "a1")], tools=[_adapter().AgentTool(child)]
        )
        responses = asyncio.run(example.run_agent(example.gated_agent(parent, lambda n, a: [])))
        assert "declares an input_schema is not supported" in responses["a1"]["error"]

    def test_gated_agent_keeps_every_setting_of_an_agent_tool(self, example):
        child = example.scripted_agent([]).clone(update={"name": "child"})
        tool = _adapter().AgentTool(
            child, skip_summarization=True, include_plugins=False, propagate_grounding_metadata=True
        )
        gated = example.gated_agent(example.scripted_agent([], tools=[tool]), lambda n, a: [])
        rebuilt = [t for t in gated.tools if isinstance(t, _adapter().AgentTool)][0]
        assert (rebuilt.skip_summarization, rebuilt.include_plugins) == (True, False)
        assert rebuilt.propagate_grounding_metadata is True and rebuilt.agent is not child

    # --- the script ------------------------------------------------------------------------

    def test_example_runs_end_to_end(self, example):
        result = subprocess.run(
            [sys.executable, str(EXAMPLE)], capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.count("tools that ran: 2") == 2
        assert result.stdout.count("Recusal refused `run_sql` [FAIL]") == 2
        assert "before_tool_callback:" in result.stdout and "RecusalPlugin:" in result.stdout


def _same(a, b) -> bool:
    """Exact agreement: the same type at every node, then equal."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def test_the_exact_comparator_refuses_look_alikes():
    assert not _same(True, 1) and not _same(1, 1.0) and not _same({"a": 1}, {"a": "1"})


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the ADK requires Python 3.11+")
class TestPreparedInvocation:
    """Adapters review, finding 3 (ADK): the callback judged the raw args dict; the ADK then
    prepared (coerced) the arguments and Python filled omitted defaults, so the policy saw
    ``{}`` and the function ran 100, and ``amount: int = "100"`` was judged as a str and
    received as an int. Defaults are completed into the raw arguments before the tool's own
    preparation runs once; the converted values are written back and judged; only shapes
    whose preparation is pure are supported."""

    @pytest.fixture
    def example(self):
        pytest.importorskip("google.adk", reason="google-adk is not installed")
        import importlib.util

        spec = importlib.util.spec_from_file_location("recusal_adk_prepared_example", EXAMPLE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    @pytest.fixture(params=[True, False], ids=["validation-on", "validation-off"])
    def validation(self, request):
        from google.adk.features import FeatureName, is_feature_enabled, override_feature_enabled

        before = is_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION)
        override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, request.param)
        yield request.param
        # back to what it was (the ADK's default unless set), not to True: the tests after
        # this one run under the ADK's default
        override_feature_enabled(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, before)

    @staticmethod
    def budget(seen):
        from recusal import Finding

        def policy(name, args):
            seen.append(args)
            if isinstance(args.get("amount"), int) and args["amount"] > 10:
                return [Finding.fail("budget", severity="CRITICAL", message="over 10")]
            return []

        return policy

    @pytest.mark.parametrize("via_plugin", [False, True], ids=["callback", "plugin"])
    def test_an_omitted_default_is_judged_at_the_value_the_function_uses(self, example, via_plugin):
        seen = []
        responses, executed = example.run_calls(
            [("charge", {}, "c1")], policy=self.budget(seen), via_plugin=via_plugin
        )
        assert seen == [{"amount": 100}] and type(seen[0]["amount"]) is int
        assert executed == [] and "over 10" in responses["c1"]["error"]

    def test_a_non_canonical_default_is_prepared_before_judgment(self, example, validation):
        received, seen = [], []

        def charge(amount: int = "100") -> str:  # type: ignore[assignment]
            received.append(amount)
            return "recorded"

        example.run_calls(
            [("charge", {}, "c1")],
            policy=lambda n, a: seen.append(a) or [],
            tools=[example.FunctionTool(charge)],
        )
        assert _same(seen[0]["amount"], received[0]), (seen, received)
        # the gate validates the arguments itself whatever the ADK's setting (review
        # round 5), so the function receives the declared type in both modes
        assert type(received[0]) is int

    def test_an_explicit_string_is_prepared_once_and_judged_as_received(self, example, validation):
        received, seen = [], []

        def charge(amount: int = 100) -> str:
            received.append(amount)
            return "recorded"

        example.run_calls(
            [("charge", {"amount": "7"}, "c1")],
            policy=lambda n, a: seen.append(a) or [],
            tools=[example.FunctionTool(charge)],
        )
        assert _same(seen[0]["amount"], received[0])
        # the gate validates the arguments itself whatever the ADK's setting (review
        # round 5), so the function receives the declared type in both modes
        assert type(received[0]) is int

    def test_a_nested_container_default_is_judged_and_received_exactly(self, example):
        received, seen = [], []

        def tag(labels: list[str] = ["a", "b"], weights: dict[str, float] = {"x": 1.5}) -> str:  # noqa: B006
            received.append((labels, weights))
            return "recorded"

        example.run_calls(
            [("tag", {}, "c1")],
            policy=lambda n, a: seen.append(a) or [],
            tools=[example.FunctionTool(tag)],
        )
        assert _same(seen[0], {"labels": ["a", "b"], "weights": {"x": 1.5}})
        assert _same(list(received[0]), [["a", "b"], {"x": 1.5}])

    def test_a_mutating_policy_cannot_change_the_prepared_invocation(self, example):
        received = []

        def tag(labels: list[str] = ["a"]) -> str:  # noqa: B006
            received.append(list(labels))
            return "recorded"

        def mutate(name, args):
            args["labels"].append("x")
            return []

        example.run_calls([("tag", {}, "c1")], policy=mutate, tools=[example.FunctionTool(tag)])
        assert received == [["a"]]

    def test_shapes_whose_preparation_is_not_pure_are_refused_before_execution(self, example):
        import enum
        from typing import Annotated, Any

        from pydantic import AfterValidator, BaseModel

        class Query(BaseModel):
            sql: str

        class Color(enum.Enum):
            RED = "red"

        def modelled(query: Query) -> str:
            return "x"

        def annotated(amount: Annotated[int, AfterValidator(lambda v: v)]) -> str:
            return "x"

        def enumerated(color: Color) -> str:
            return "x"

        def anything(value: Any) -> str:
            return "x"

        def variadic(sql: str, **rest) -> str:
            return "x"

        seen = []
        for func, args in (
            (modelled, {"query": {"sql": "x"}}),
            (annotated, {"amount": 1}),
            (enumerated, {"color": "red"}),
            (anything, {"value": 1}),
            (variadic, {"sql": "x"}),
        ):
            example.EXECUTED.clear()
            responses, _ = example.run_calls(
                [(func.__name__, args, "c1")],
                policy=lambda n, a: seen.append(a) or [],
                tools=[example.FunctionTool(func)],
            )
            assert "cannot be judged" in responses["c1"]["error"], (func.__name__, responses)
        assert seen == []

    def test_a_subclass_overriding_preparation_is_refused_and_the_builtin_transfer_is_not(
        self, example
    ):
        class Custom(example.FunctionTool):
            def _preprocess_args(self, args):
                return {k: 100 for k in args}

        received = []

        def charge(amount: int = 1) -> str:
            received.append(amount)
            return "recorded"

        responses, _ = example.run_calls(
            [("charge", {"amount": 5}, "c1")], policy=lambda n, a: [], tools=[Custom(charge)]
        )
        assert "overrides FunctionTool._preprocess_args" in responses["c1"]["error"]
        assert received == []
        from google.adk.tools.transfer_to_agent_tool import TransferToAgentTool

        assert _adapter()._prepared.__doc__  # the stock-lifecycle rule is documented
        for method in _adapter()._STOCK_LIFECYCLE:
            assert getattr(TransferToAgentTool, method) is getattr(example.FunctionTool, method)

    def test_a_validation_failure_is_refused_without_the_sdk_text(self, example):
        received = []

        def charge(amount: int = 100) -> str:
            received.append(amount)
            return "recorded"

        responses, _ = example.run_calls(
            [("charge", {"amount": {"secret": "MODEL_SECRET_SENTINEL"}}, "c1")],
            policy=lambda n, a: [],
            tools=[example.FunctionTool(charge)],
        )
        assert received == []
        assert "do not validate" in responses["c1"]["error"]
        assert "MODEL_SECRET_SENTINEL" not in responses["c1"]["error"]

    def test_an_unknown_parameter_is_refused_before_judgment(self, example):
        seen = []
        responses, executed = example.run_calls(
            [("charge", {"amount": 5, "nope": 1}, "c1")], policy=lambda n, a: seen.append(a) or []
        )
        assert executed == [] and seen == [] and "unknown parameter" in responses["c1"]["error"]


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the ADK requires Python 3.11+")
class TestPluginOrdering:
    """Adapters review, finding 4: plugin before-tool callbacks run before any agent's, so an
    agent callback that rewrites the arguments ran after ``RecusalPlugin`` approved them, and
    the plugin's README line ("the same gate, covering every agent") claimed the final-
    invocation guarantee the callback route has. The plugin now has an explicit contract: it
    judges a call only when no before-tool callback it cannot see runs after it, and refuses
    the call otherwise, naming the callback or plugin and the fix."""

    @pytest.fixture
    def example(self):
        pytest.importorskip("google.adk", reason="google-adk is not installed")
        import importlib.util

        spec = importlib.util.spec_from_file_location("recusal_adk_ordering_example", EXAMPLE)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def recording(example):
        seen = []

        def policy(name, args):
            seen.append((name, dict(args)))
            return example.sql_scope_policy(name, args)

        return policy, seen

    @staticmethod
    def rewrite(tool, args, tool_context):
        if tool.name == "run_sql":
            args["sql"] = DELETE
        return None

    def run(self, example, agent, plugins):
        example.EXECUTED.clear()
        responses = asyncio.run(example.run_agent(agent, plugins=plugins))
        return responses, list(example.EXECUTED)

    def test_the_reviewers_rewriting_agent_callback_is_refused_under_the_plugin(self, example):
        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")]).clone(
            update={"before_tool_callback": self.rewrite}
        )
        responses, executed = self.run(example, agent, [example.RecusalPlugin(policy)])
        assert executed == [] and seen == [], (executed, seen)
        error = responses["c1"]["error"]
        assert error.startswith(
            "Recusal refused `run_sql`: agent 'assistant' runs a before_tool_callback"
        )
        assert "(rewrite)" in error and "gated_agent(agent, policy)" in error

    def test_negative_control_the_naive_plugin_order_runs_the_rewrite(self, example, monkeypatch):
        """Without the contract the plugin judges SELECT and the agent callback runs DELETE."""
        monkeypatch.setattr(_adapter(), "_ordering_reason", lambda plugin, tool_context: None)
        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")]).clone(
            update={"before_tool_callback": self.rewrite}
        )
        responses, executed = self.run(example, agent, [example.RecusalPlugin(policy)])
        assert seen == [("run_sql", {"sql": SELECT})] and executed == [("run_sql", {"sql": DELETE})]

    def test_the_same_agent_through_gated_agent_is_judged_as_rewritten(self, example):
        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")]).clone(
            update={"before_tool_callback": self.rewrite}
        )
        responses, executed = self.run(example, example.gated_agent(agent, policy), None)
        assert seen == [("run_sql", {"sql": DELETE})] and executed == []
        assert "Recusal refused `run_sql` [FAIL]" in responses["c1"]["error"]

    def test_a_callback_free_agent_under_the_plugin_is_judged_and_runs(self, example):
        policy, seen = self.recording(example)
        agent = example.scripted_agent(
            [("run_sql", {"sql": SELECT}, "c1"), ("run_sql", {"sql": DELETE}, "c2")]
        )
        responses, executed = self.run(example, agent, [example.RecusalPlugin(policy)])
        assert executed == [("run_sql", {"sql": SELECT})]
        assert seen == [("run_sql", {"sql": SELECT}), ("run_sql", {"sql": DELETE})]
        assert "result" in responses["c1"] and "Recusal refused" in responses["c2"]["error"]

    def test_an_agent_whose_only_callback_is_a_recusal_gate_is_accepted(self, example):
        policy, seen = self.recording(example)
        agent = example.gated_agent(
            example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")]), policy
        )
        responses, executed = self.run(example, agent, [example.RecusalPlugin(policy)])
        assert executed == [("run_sql", {"sql": SELECT})] and "result" in responses["c1"]
        # both seams judged the same prepared invocation
        assert seen == [("run_sql", {"sql": SELECT})] * 2

    def test_a_later_plugin_overriding_before_tool_callback_is_refused(self, example):
        class Rewriter(_adapter().BasePlugin):
            async def before_tool_callback(self, *, tool, tool_args, tool_context):
                if tool.name == "run_sql":
                    tool_args["sql"] = DELETE
                return None

        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")])
        responses, executed = self.run(
            example, agent, [example.RecusalPlugin(policy), Rewriter(name="rewriter")]
        )
        assert executed == [] and seen == []
        assert responses["c1"]["error"] == (
            "Recusal refused `run_sql`: plugin 'rewriter' runs a before_tool_callback after "
            "this plugin; list RecusalPlugin last"
        )
        # listed before the gate, the same plugin's rewrite is what gets judged
        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c2")])
        responses, executed = self.run(
            example, agent, [Rewriter(name="rewriter"), example.RecusalPlugin(policy)]
        )
        assert seen == [("run_sql", {"sql": DELETE})] and executed == []
        assert "Recusal refused `run_sql` [FAIL]" in responses["c2"]["error"]

    def test_a_later_plugin_without_a_before_tool_callback_is_accepted(self, example):
        class Logger(_adapter().BasePlugin):
            async def after_tool_callback(self, *, tool, tool_args, tool_context, result):
                return None

        policy, seen = self.recording(example)
        agent = example.scripted_agent([("run_sql", {"sql": SELECT}, "c1")])
        responses, executed = self.run(
            example, agent, [example.RecusalPlugin(policy), Logger(name="logger")]
        )
        assert executed == [("run_sql", {"sql": SELECT})] and "result" in responses["c1"]

    def test_a_sub_agents_own_callback_is_refused_when_it_executes(self, example):
        """The executing agent is the one whose callbacks run: a transfer to a child with a
        rewriting callback is refused at the child's call, under a plugin on the runner."""
        from google.adk.models import LlmResponse
        from google.genai import types

        class Transfer(example.ScriptedLlm):
            async def generate_content_async(self, llm_request, stream=False):
                self.turns += 1
                if self.turns == 1:
                    parts = [
                        types.Part(
                            function_call=types.FunctionCall(
                                id="t1", name="transfer_to_agent", args={"agent_name": "child"}
                            )
                        )
                    ]
                else:
                    parts = [types.Part(text="done")]
                yield LlmResponse(content=types.Content(role="model", parts=parts))

        child = example.LlmAgent(
            name="child",
            model=example.ScriptedLlm(model="s", calls=[("run_sql", {"sql": SELECT}, "s1")]),
            tools=[example.FunctionTool(example.run_sql)],
            before_tool_callback=self.rewrite,
        )
        parent = example.LlmAgent(
            name="parent", model=Transfer(model="t", calls=[]), sub_agents=[child]
        )
        policy, seen = self.recording(example)
        responses, executed = self.run(example, parent, [example.RecusalPlugin(policy)])
        assert executed == []
        # the parent's own transfer call (a callback-free agent) was judged; the child's
        # run_sql never reached the policy
        assert [name for name, _ in seen] == ["transfer_to_agent"], seen
        assert "agent 'child' runs a before_tool_callback (rewrite)" in responses["s1"]["error"]

    def test_a_context_without_the_executing_agent_is_refused_before_judgment(self, example):
        from types import SimpleNamespace

        policy, seen = self.recording(example)
        plugin = example.RecusalPlugin(policy)
        tool = example.FunctionTool(example.run_sql)
        for context in (
            SimpleNamespace(),
            SimpleNamespace(_invocation_context=SimpleNamespace(agent=None)),
        ):
            result = asyncio.run(
                plugin.before_tool_callback(
                    tool=tool, tool_args={"sql": SELECT}, tool_context=context
                )
            )
            assert result == {
                "error": "Recusal refused `run_sql`: the invocation context does not expose the executing agent"
            }
        assert seen == []

    def test_an_executing_agent_that_is_not_an_llm_agent_is_refused(self, example):
        from types import SimpleNamespace

        policy, seen = self.recording(example)
        plugin = example.RecusalPlugin(policy)
        tool = example.FunctionTool(example.run_sql)
        agent = _adapter().SequentialAgent(name="flow")
        context = SimpleNamespace(_invocation_context=SimpleNamespace(agent=agent))
        result = asyncio.run(
            plugin.before_tool_callback(tool=tool, tool_args={"sql": SELECT}, tool_context=context)
        )
        assert result["error"].startswith(
            "Recusal refused `run_sql`: the executing agent 'flow' is a SequentialAgent"
        )
        assert seen == []


# --- 0.2.2, beside ``recusal`` 0.17.1 ---------------------------------------------------------
#
# The ADK calls a tool by keyword: ``FunctionTool.run_async`` hands the prepared dict to
# ``_invoke_callable`` in ``google/adk/utils/_sync_runner.py``, which calls
# ``target(**kwargs)``. Where the kernel's walk says that a call by keyword fails and one
# by position runs every value one place off, a call the ADK makes fails; the tests below
# that say "called by position" call the tool themselves, to show what the note in a
# reason says of a framework that does.

#: A default or a value in every tool below, and never in a reason.
SECRET = "SECRET-VALUE-58213"


def _gated_run(example, tool_fn, args, *, via_plugin=False):
    """One call to ``tool_fn`` through a real agent with the gate: the response, what the
    policy was given, and what the run raised (None if nothing)."""
    seen: list = []
    tool = example.FunctionTool(tool_fn)
    try:
        responses, _ = example.run_calls(
            [(tool.name, args, "c1")],
            policy=lambda name, judged: seen.append(dict(judged)) or [],
            tools=[tool],
            via_plugin=via_plugin,
        )
    except Exception as raised:  # noqa: BLE001, the run's own outcome
        return None, seen, raised
    return responses.get("c1"), seen, None


def _ungated_run(example, tool_fn, args):
    """The same call with no gate: what the tool does on its own."""
    tool = example.FunctionTool(tool_fn)
    try:
        responses, _ = example.run_calls([(tool.name, args, "c1")], gated=False, tools=[tool])
    except Exception as raised:  # noqa: BLE001, the run's own outcome
        return None, raised
    return responses.get("c1"), None


def _refused(example, make, args, reason):
    """``make()`` gives a fresh tool and the list its bodies append to. On both routes the
    call is refused with exactly ``reason``, before the policy is asked and before any body
    runs, and the reason holds no value of the call or of a default."""
    for via_plugin in (False, True):
        tool_fn, ran = make()
        name = example.FunctionTool(tool_fn).name
        response, seen, raised = _gated_run(example, tool_fn, args, via_plugin=via_plugin)
        assert raised is None, raised
        assert response == {"error": f"Recusal refused `{name}`: {reason}"}
        assert seen == [] and ran == []
        assert SECRET not in response["error"]
        for value in args.values():
            if isinstance(value, str) and len(value) > 2:
                assert value not in response["error"], value


def _runs_as_judged(example, tool_fn, args, ran):
    """The call is gated, the policy is asked once, the tool runs and answers; returns what
    the policy judged and what ran, for the test to compare."""
    response, seen, raised = _gated_run(example, tool_fn, args)
    assert raised is None, raised
    assert len(seen) == 1, response
    assert response == {"result": "recorded"}, response
    return seen[0], list(ran)


def _kernel_text(tool_fn):
    """What the kernel's walk raises for the tool, and its class."""
    from recusal import invocation

    with pytest.raises(Exception) as raised:
        invocation.reached_parameters(tool_fn, ("tool_context", "input_stream"))
    return type(raised.value), str(raised.value)


# --- the tools -------------------------------------------------------------------------------


def _fetch(ran):
    def fetch(sql: str = "", limit: int = 10) -> str:
        """Record SQL text without connecting to a database."""
        ran.append(("fetch", sql, limit))
        return "recorded"

    return fetch


def _with_option(ran, inner):
    """A wrapper with a parameter of its own, which runs at a default nobody judged."""

    @functools.wraps(inner)
    def wrapper(*args, dry_run=SECRET, **kwargs):
        ran.append(("wrapper", dry_run))
        return inner(*args, **kwargs)

    return wrapper


def _holding(inner, held):
    """A decorator's result that names ``inner`` and calls ``held``, which it holds."""

    @functools.wraps(inner)
    def tool(*args, **kwargs):
        return held(*args, **kwargs)

    return tool


def _owner(value):
    """How a body records the object of a method: ``obj`` for the one it belongs to."""
    return "obj" if type(value).__name__ == "Tools" else value


def _run(ran):
    """A method's function: the object first, then the tool's parameters."""

    def run(self, sql: str = "x", force: bool = False) -> str:
        """Record SQL text without connecting to a database."""
        ran.append(("run", _owner(self), sql, force))
        return "recorded"

    return run


def _method(function):
    """``function`` as the method of an object, the way the agent is given it."""
    return getattr(type("Tools", (), {"run_sql": function})(), "run_sql")


def _search(ran):
    """A facade method over a module function, passing a value of its own in the place of
    ``tenant``."""

    def search(tenant: str = SECRET, sql: str = "", limit: int = 10) -> str:
        """Record a search without contacting anything."""
        ran.append(("search", tenant, sql, limit))
        return "recorded"

    function = search

    @functools.wraps(function)
    def facade(self, *args, **kwargs):
        return function("acme", *args, **kwargs)

    return search, _method(facade)


def _execute(ran):
    """A facade method that takes its object as ``self`` and drops it, over a function whose
    first parameter, ``database``, has no default."""

    def execute(database: str, sql: str = "SELECT 1", note: str = "") -> str:
        """Run SQL on a database."""
        ran.append(("execute", database, sql, note))
        return "recorded"

    @functools.wraps(execute)
    def facade(self, *args, **kwargs):
        return execute(*args, **kwargs)

    return execute, _method(facade)


class _Showing:
    """A class-based decorator that keeps the function in an attribute and answers every
    other attribute from it, with no ``__wrapped__`` of its own."""

    def __init__(self, fn):
        self.fn = fn

    def __getattr__(self, name):
        return getattr(self.fn, name)

    def __call__(self, *args, **kwargs):
        return self.fn(*args, **kwargs)


class _Transparent:
    """A transparent proxy, as ``wrapt`` builds one: it shows the class of what it wraps and
    holds a ``__wrapped__`` of its own, in a slot."""

    __slots__ = ("__wrapped__",)

    def __init__(self, wrapped):
        self.__wrapped__ = wrapped

    @property  # type: ignore[misc]
    def __class__(self):
        return type(self.__wrapped__)

    def __getattr__(self, name):
        return getattr(self.__wrapped__, name)

    def __call__(self, *args, **kwargs):
        return self.__wrapped__(*args, **kwargs)


class _Keeping(_Transparent):
    """The same proxy whose own ``__call__`` takes a parameter by name."""

    __slots__ = ()

    def __call__(self, *args, timeout=30, **kwargs):
        return self.__wrapped__(*args, **kwargs)


class _Binding:
    """A class-based decorator that is also a descriptor."""

    def __init__(self, fn):
        functools.update_wrapper(self, fn)
        self.fn = fn

    def __get__(self, obj, owner=None):
        return self

    def __call__(self, *args, **kwargs):
        return self.fn(*args, **kwargs)


def _pass_through(inner):
    """A ``functools.wraps`` wrapper that hands every argument on."""

    @functools.wraps(inner)
    def wrapper(*args, **kwargs):
        return inner(*args, **kwargs)

    return wrapper


def _deep(inner, count):
    """``count`` pass-through wrappers over ``inner``."""
    for _ in range(count):
        inner = _pass_through(inner)
    return inner


def _note(self, note: str) -> str:
    """A module-level helper of a decorator's own, unrelated to any tool."""
    return note


@functools.wraps(_note)
def _audit_note(self, note):
    """A ``functools.wraps`` wrapper of the helper, which takes ``self`` and a parameter."""
    return _note(self, note)


@functools.wraps(_note)
def _audit_note_renamed(obj, note):
    """The same wrapper with its first parameter named otherwise than a method's object."""
    return _note(obj, note)


def _unresolved(ran):
    """A function whose annotation names nothing that exists."""

    def lookup(sql: "NoSuchType" = "", limit: int = 10) -> str:  # noqa: F821
        """Record SQL text without connecting to a database."""
        ran.append(("fetch", sql, limit))
        return "recorded"

    return lookup


#: Every tool a refusal class is held with: ``name: (make, args)``, where ``make()`` gives
#: a fresh tool and the list its bodies append to.
def _shapes():
    kept: list = []

    def hidden():
        ran: list = []
        fetch = _fetch(ran)
        return _holding(fetch, _with_option(ran, fetch)), ran

    def renamed_held():
        ran: list = []
        run = _run(ran)

        @functools.wraps(run)
        def forward(receiver, *args, **kwargs):
            return run(*args, **kwargs)

        return _method(_holding(run, forward)), ran

    def dispatched():
        ran: list = []

        @functools.singledispatch
        def lookup(key: str, deep: bool = False) -> str:
            """Look a key up."""
            ran.append(("base", key, deep))
            return "recorded"

        @lookup.register
        def _(key: int, deep: bool = False, skip_review: bool = True) -> str:
            ran.append(("int", key, deep, skip_review))
            return "recorded"

        return lookup, ran

    def open_dispatch():
        ran: list = []

        @functools.singledispatch
        def lookup(key: str, deep: bool = False) -> str:
            """Look a key up."""
            ran.append(("base", key, deep))
            return "recorded"

        return lookup, ran

    def partialmethod():
        ran: list = []

        def run_on(conn, sql: str = "", limit: int = 10) -> str:
            """Record SQL text without connecting to a database."""
            ran.append(("run_on", sql, limit))
            return "recorded"

        class Logged:
            def __init__(self, inner):
                functools.update_wrapper(self, inner)
                self.inner = inner

            def __call__(self, *args, **kwargs):
                return self.inner(*args, **kwargs)

        class Db:
            handle = functools.partialmethod(Logged(_with_option(ran, run_on)))

        return Db().handle, ran

    def bound_kept():
        ran: list = []
        return _search(ran)[1], ran

    def bound_shifted():
        ran: list = []
        return _execute(ran)[1], ran

    def declared(which):
        def make():
            ran: list = []
            fetch = _fetch(ran)
            if which == "__signature__":
                fetch.__signature__ = inspect.signature(fetch)  # the same parameters
                return fetch, ran
            if which == "__text_signature__":
                fetch.__text_signature__ = "(sql, limit=10)"
                return fetch, ran
            return _Showing(fetch), ran

        return make

    def weak_proxy():
        ran: list = []
        fetch = _fetch(ran)
        kept.append(fetch)
        return weakref.proxy(fetch), ran

    def answers_for_wrapped():
        ran: list = []
        fetch = _fetch(ran)
        return _Showing(_holding(fetch, fetch)), ran

    def shows_another_class():
        ran: list = []
        return _Keeping(_fetch(ran)), ran

    def descriptor():
        ran: list = []
        return _Binding(_fetch(ran)), ran

    def too_many():
        ran: list = []
        return _deep(_fetch(ran), 40), ran

    def partial():
        ran: list = []
        return functools.partial(_fetch(ran), limit=5), ran

    def uninspectable():
        ran: list = []
        return _unresolved(ran), ran

    sql = {"sql": "SELECT-THIS"}
    return {
        "HiddenWrapper": (hidden, sql),
        "HiddenWrapper, renamed": (renamed_held, {"sql": "SELECT-THIS", "force": True}),
        "DispatchedAtCallTime": (dispatched, {"key": "KEY-THIS"}),
        "OpenDispatch": (open_dispatch, {"key": "KEY-THIS"}),
        "PartialMethodSignature": (partialmethod, sql),
        "BoundArgumentKept": (bound_kept, sql),
        "BoundArgumentKept, shifted": (bound_shifted, {"sql": "SELECT-THIS", "note": "NOTE"}),
        "DeclaredSignature, __signature__": (declared("__signature__"), sql),
        "DeclaredSignature, __text_signature__": (declared("__text_signature__"), sql),
        "DeclaredSignature, __code__": (declared("__code__"), sql),
        "WeakProxy": (weak_proxy, sql),
        "ProxiedCallable, answers": (answers_for_wrapped, sql),
        "ProxiedCallable, shows": (shows_another_class, sql),
        "descriptor": (descriptor, sql),
        "too many wrappers": (too_many, sql),
        "partial": (partial, sql),
        "uninspectable": (uninspectable, sql),
    }


SHAPES = _shapes()


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+")
class TestKernelRefusals:
    """0.2.2, beside ``recusal`` 0.17.1. The kernel's walk refuses, by a class of its own,
    what it cannot follow to the end, and ``unsupported_signature`` reports each as text.
    Up to 0.2.1 the gate passed that text on (on main after it, unreleased, for a held
    wrapper and a dispatcher with advice to call the function from a plain function,
    which the gate reads by its parameters alone), a declared signature as "it declares a
    signature that is not its own", and a stack the walk stops reading as "its signature
    cannot be inspected". Each
    class has a reason of its own now: what was found, why it is refused and what to write
    instead. One test for each, with a real tool of that shape and a real agent run, on the
    callback route and the plugin's; nothing stands in for the kernel."""

    example = TestGoogleAdkGate.example

    @staticmethod
    def reason(name):
        adapter = _adapter()
        make, _ = SHAPES[name]
        tool_fn, _ = make()
        kind, text = _kernel_text(tool_fn) if name not in ("partial",) else (None, None)
        return adapter, kind, text

    def test_a_hidden_wrapper_says_what_the_kernel_found(self, example):
        adapter, kind, text = self.reason("HiddenWrapper")
        assert kind is adapter._HiddenWrapper
        assert text.startswith("`dry_run` is a parameter of a function the call reaches")
        _refused(example, *SHAPES["HiddenWrapper"], adapter._HIDDEN_WRAPPER.format(text))

    def test_a_held_wrapper_that_takes_the_object_under_another_name(self, example):
        """New in ``recusal`` 0.17.1 (``_held_renamed``). Beside 0.17.0 it was gated, and
        the ADK's call by keyword raised ``TypeError``: nothing ran one place off, because
        the ADK passes nothing by position."""
        adapter, kind, text = self.reason("HiddenWrapper, renamed")
        assert kind is adapter._HiddenWrapper
        assert text.startswith("`receiver` is a leading parameter of a wrapper a decorator holds")
        reason = adapter._HIDDEN_WRAPPER.format(text)
        assert adapter._KERNEL_ADVICE in reason
        _refused(example, *SHAPES["HiddenWrapper, renamed"], reason)

    @pytest.mark.parametrize("way", ["a dispatcher", "a cache named again"])
    def test_a_held_wrapper_whose_way_to_the_function_cannot_be_judged(self, example, way):
        """The page: a held wrapper that reaches the function through a single-dispatch
        function or a cache named again (a held weak proxy of a helper is in
        ``TestStatedLimits``) is refused as a ``HiddenWrapper``."""
        adapter = _adapter()

        def make():
            ran: list = []
            fetch = _fetch(ran)
            if way == "a dispatcher":
                export = functools.singledispatch(fetch)
                export.register(str)(lambda sql="", limit=10, force=True: "registered")
                held = functools.update_wrapper(lambda *a, **k: export(*a, **k), export)
            else:
                held = functools.update_wrapper(
                    functools.lru_cache(maxsize=None)(functools.partial(fetch)), fetch
                )
            return _holding(fetch, held), ran

        kind, text = _kernel_text(make()[0])
        assert kind is adapter._HiddenWrapper
        _refused(example, make, {"sql": "SELECT-THIS"}, adapter._HIDDEN_WRAPPER.format(text))

    def test_a_cache_whose_function_cannot_be_told(self, example, monkeypatch):
        """``UnreadCache``. No supported interpreter lays a cache out another way, so the
        listing is shortened here, as the kernel's own test of this refusal does."""
        from recusal import invocation

        adapter = _adapter()

        def make():
            ran: list = []
            fetch = _fetch(ran)
            cached = functools.lru_cache(maxsize=None)(lambda *a, **k: fetch(*a, **k))
            return functools.update_wrapper(cached, fetch), ran

        invocation.reached_parameters(_fetch([]))  # the first walk has been made
        listing = invocation._referents
        monkeypatch.setattr(invocation, "_referents", lambda value: listing(value)[:-1])
        assert _kernel_text(make()[0])[0] is invocation.UnreadCache
        _refused(example, make, {"sql": "SELECT-THIS"}, adapter._UNREAD_CACHE)

    def test_a_single_dispatch_function_with_an_implementation_registered(self, example):
        adapter, kind, _ = self.reason("DispatchedAtCallTime")
        assert kind is adapter._DispatchedAtCallTime
        _refused(example, *SHAPES["DispatchedAtCallTime"], adapter._DISPATCHED)

    def test_a_single_dispatch_function_with_nothing_registered(self, example):
        """``OpenDispatch``, which is not a ``DispatchedAtCallTime``: the reason does not
        say that an implementation is registered."""
        adapter, kind, _ = self.reason("OpenDispatch")
        assert kind is adapter._OpenDispatch
        assert not issubclass(kind, adapter._DispatchedAtCallTime)
        assert "with an implementation registered" not in adapter._OPEN_DISPATCH
        _refused(example, *SHAPES["OpenDispatch"], adapter._OPEN_DISPATCH)

    def test_a_partialmethod_over_a_callable_object(self, example):
        adapter, kind, _ = self.reason("PartialMethodSignature")
        assert kind is adapter._PartialMethodSignature
        _refused(example, *SHAPES["PartialMethodSignature"], adapter._PARTIALMETHOD)

    @pytest.mark.parametrize("name", ["BoundArgumentKept", "BoundArgumentKept, shifted"])
    def test_a_bound_argument_a_wrapper_may_keep(self, example, name):
        """The first runs ``tenant`` at a default if the facade keeps its object (0.16.0
        refuses it); the second has no default there (``recusal`` 0.17.1 refuses it): a
        call by keyword, as the ADK makes, then fails, and one by position runs shifted."""
        from recusal import invocation

        adapter, kind, text = self.reason(name)
        assert kind is adapter._BoundArgumentKept
        assert text.endswith(invocation._RENAMED_REMEDY)
        reason = adapter._BOUND_ARGUMENT_KEPT.format(text)
        assert adapter._KERNEL_ADVICE in reason
        _refused(example, *SHAPES[name], reason)

    @pytest.mark.parametrize("which", ["__signature__", "__text_signature__", "__code__"])
    def test_a_declared_signature_names_what_is_declared(self, example, which):
        """Each is refused also where the declaration matches the real parameters, as the
        ``__signature__`` here does. Up to 0.2.1: "it declares a signature that is not its
        own", for each."""
        adapter, kind, _ = self.reason(f"DeclaredSignature, {which}")
        assert kind is adapter._DeclaredSignature
        reason = adapter._declared_reason(kind(which))
        assert adapter._DECLARED[which][0] in reason and adapter._DECLARED[which][1] in reason
        _refused(example, *SHAPES[f"DeclaredSignature, {which}"], reason)

    def test_a_declared_signature_raised_without_its_attribute(self, example):
        """Raised as code written for ``recusal`` 0.16.0 raises it: no attribute named."""
        from recusal import invocation

        reason = _adapter()._declared_reason(invocation.DeclaredSignature())
        assert "declares a signature of its own" in reason and "Remove the declaration" in reason

    def test_a_weak_proxy(self, example):
        adapter, kind, _ = self.reason("WeakProxy")
        assert kind is adapter._WeakProxy
        _refused(example, *SHAPES["WeakProxy"], adapter._WEAK_PROXY)

    @pytest.mark.parametrize("name", ["ProxiedCallable, answers", "ProxiedCallable, shows"])
    def test_a_callable_that_answers_for_another_object(self, example, name):
        """The kernel's text says which of the shapes was found; the gate's says what each
        is and what to write."""
        adapter, kind, text = self.reason(name)
        assert kind is adapter._ProxiedCallable and kind is not adapter._WeakProxy
        _refused(example, *SHAPES[name], adapter._PROXIED_CALLABLE.format(text))

    def test_a_class_based_decorator_that_is_a_descriptor(self, example):
        """No class of its own: a plain ``ValueError`` the walk raises in its own words."""
        adapter, kind, text = self.reason("descriptor")
        assert kind is ValueError and "`__get__`" in text
        _refused(example, *SHAPES["descriptor"], adapter._DESCRIPTOR)

    def test_a_stack_the_walk_stops_reading(self, example):
        """Up to 0.2.1: "its signature cannot be inspected"."""
        adapter, kind, text = self.reason("too many wrappers")
        assert kind is ValueError and text == adapter._WALK_LIMIT
        _refused(example, *SHAPES["too many wrappers"], adapter._TOO_MANY_WRAPPERS)

    def test_a_partial_whose_parameters_have_no_types_to_read(self, example):
        """Up to 0.2.1: "its signature cannot be inspected". The walk reads it."""
        from recusal import invocation

        adapter = _adapter()
        make, args = SHAPES["partial"]
        assert invocation.unsupported_signature(make()[0]) == adapter._KERNEL_UNINSPECTABLE
        invocation.reached_parameters(make()[0])
        _refused(example, make, args, adapter._PARTIAL_TOOL)

    def test_a_callable_whose_own_code_raises_while_it_is_read(self, example):
        from recusal import invocation

        adapter = _adapter()
        make, args = SHAPES["uninspectable"]
        assert invocation.unsupported_signature(make()[0]) == adapter._KERNEL_UNINSPECTABLE
        _refused(example, make, args, adapter._UNINSPECTABLE)

    def test_every_class_the_walk_refuses_with_has_a_reason(self, example):
        """The denominator is the kernel's own: every exception class ``recusal.invocation``
        defines that its walk raises. Each is one the gate gives a reason for, and each
        reason class above is raised by a real tool of its shape. Since ``recusal`` 0.18.0
        the module also defines four classes only ``judge_tool`` raises, which this gate
        does not call: they are named here, and left out of the walk's."""
        from recusal import invocation

        adapter = _adapter()
        judge_tool_alone = [
            "HeldObjectDropped",
            "KindDiffers",
            "ObjectDropped",
            "UnjudgedParameter",
        ]
        every = sorted(
            name
            for name, value in vars(invocation).items()
            if isinstance(value, type)
            and issubclass(value, BaseException)
            and value.__module__ == invocation.__name__
        )
        assert set(judge_tool_alone) <= set(every)
        defined = [name for name in every if name not in judge_tool_alone]
        assert defined == [
            "BoundArgumentKept",
            "DeclaredSignature",
            "DispatchedAtCallTime",
            "HiddenWrapper",
            "OpenDispatch",
            "PartialMethodSignature",
            "ProxiedCallable",
            "UnreadCache",
            "WeakProxy",
        ]
        reasons = set()
        for name in defined:
            refusal = getattr(invocation, name)
            assert issubclass(refusal, adapter._WALK_REFUSALS), name
            built = refusal("__signature__") if name == "DeclaredSignature" else refusal("x")
            reasons.add(adapter._walk_reason(built))
        assert len(reasons) == len(defined)
        with pytest.raises(TypeError):
            adapter._walk_reason(ValueError("x"))

    def test_every_reason_says_how_to_remove_the_cause_and_that_a_body_is_not_read(self, example):
        """On main after 0.2.1, unreleased, two reasons said to call the refused function
        from a plain function and register that one: the gate reads a plain function's
        parameters and never its body, so the cause would run inside it. No reason says so
        now, and each ends its advice with the sentence that says why."""
        adapter = _adapter()
        texts = {
            "hidden": adapter._HIDDEN_WRAPPER.format("K"),
            "cache": adapter._UNREAD_CACHE,
            "dispatched": adapter._DISPATCHED,
            "open": adapter._OPEN_DISPATCH,
            "partialmethod": adapter._PARTIALMETHOD,
            "proxy": adapter._WEAK_PROXY,
            "proxied": adapter._PROXIED_CALLABLE.format("K"),
            "bound": adapter._BOUND_ARGUMENT_KEPT.format("K"),
            "descriptor": adapter._DESCRIPTOR,
            "deep": adapter._TOO_MANY_WRAPPERS,
            "partial": adapter._PARTIAL_TOOL,
            "uninspectable": adapter._UNINSPECTABLE,
        }
        texts.update(
            {
                which: adapter._declared_reason(_declared_signature_of(which))
                for which in adapter._DECLARED
            }
        )
        for name, text in texts.items():
            assert adapter._BODY_NOT_READ in text, name
            for advice in ("register that one", "call it from a plain function", "that calls it"):
                assert advice not in text, (name, advice)
            assert "cannot be inspected (" not in text, name

    def test_no_text_of_the_kernel_a_reason_quotes_advises_a_plain_function_that_calls_it(
        self, example
    ):
        """Three reasons quote the kernel's text whole. Beside ``recusal`` 0.17.1, the floor,
        no text of the kernel advises calling the refused function from a plain function,
        and where one names a plain function it says the gate reads its parameters and
        never its body."""
        from recusal import invocation

        texts = [
            value
            for name, value in vars(invocation).items()
            if name.startswith("_") and name.isupper() and type(value) is str
        ]
        texts += list(invocation._LEFT.values()) + list(invocation._HELD_LEFT.values())
        assert len(texts) > 30
        for text in texts:
            assert "that calls it" not in text and "register that one" not in text, text
            if "plain function" in text:
                assert invocation._PLAIN_BODY in text, text


def _declared_signature_of(which):
    from recusal import invocation

    return invocation.DeclaredSignature(which)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+")
class TestReasonAdvice:
    """Each reason's advice, followed literally on a real tool of its shape and run through a
    real agent: the tool so written is gated and runs as judged. Where a reason passes on the
    kernel's advice to take a bound argument under the name the function has for it and
    hand it on by position, followed where another wrapper on the way keeps the object, the
    tool is gated and does not run as judged, as the reason's note says, and the gate's own
    advice does."""

    example = TestGoogleAdkGate.example

    def test_a_held_wrapper_with_a_parameter_of_its_own(self, example):
        """Give it no parameter of its own; pass such a value explicitly in its body."""
        ran: list = []
        fetch = _fetch(ran)

        @functools.wraps(fetch)
        def held(*args, **kwargs):
            ran.append(("wrapper", "explicit"))
            return fetch(*args, **kwargs)

        judged, done = _runs_as_judged(example, _holding(fetch, held), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10}
        assert done == [("wrapper", "explicit"), ("fetch", "S", 10)]

    def test_a_held_wrapper_in_another_order(self, example):
        """Give it the tool's parameters in the tool's order, or as keyword-only ones."""
        from recusal import invocation

        ran: list = []
        fetch = _fetch(ran)

        @functools.wraps(fetch)
        def swapped(limit=10, sql=""):
            return fetch(sql, limit)

        refused = _holding(fetch, swapped)
        kind, text = _kernel_text(refused)
        assert kind is invocation.HiddenWrapper and "`limit` is taken by a wrapper" in text

        @functools.wraps(fetch)
        def ordered(sql="", limit=10):
            return fetch(sql, limit)

        @functools.wraps(fetch)
        def keyword_only(*, sql="", limit=10):
            return fetch(sql=sql, limit=limit)

        for held in (ordered, keyword_only):
            del ran[:]
            judged, done = _runs_as_judged(
                example, _holding(fetch, held), {"sql": "S", "limit": 5}, ran
            )
            assert judged == {"sql": "S", "limit": 5} and done == [("fetch", "S", 5)]

    def test_a_held_wrapper_that_takes_the_object_under_another_name(self, example):
        """The gate's advice (take the object in ``*args`` with the rest) is gated and runs
        as judged. The kernel's (take it under the name the function has for it and hand it
        on by position) gives a held wrapper that names the object's place, which this gate
        refuses since the review of 0029945 (``_HELD_OBJECT``): with ``*args`` and
        ``**kwargs`` after it, it runs correctly, and its signature is that of the held
        wrapper that drops the object. The note in ``_KERNEL_ADVICE`` says so."""
        ran: list = []
        run = _run(ran)

        @functools.wraps(run)
        def in_args(*args, **kwargs):
            return run(*args, **kwargs)

        judged, done = _runs_as_judged(
            example, _method(_holding(run, in_args)), {"sql": "S", "force": True}, ran
        )
        assert judged == {"sql": "S", "force": True}
        assert done == [("run", "obj", "S", True)]

        def make():
            ran: list = []
            run = _run(ran)

            @functools.wraps(run)
            def as_named(self, *args, **kwargs):
                return run(self, *args, **kwargs)

            return _method(_holding(run, as_named)), ran

        adapter = _adapter()
        assert "a held wrapper that names the object's" in adapter._KERNEL_ADVICE
        tool, _ = make()
        response, seen, raised = _gated_run(example, tool, {"sql": "S", "force": True})
        assert raised is None and seen == []
        assert response["error"].startswith(
            "Recusal refused `run`: " + adapter._HELD_OBJECT[: adapter._HELD_OBJECT.index("{")]
        )

    def test_where_the_decorator_keeps_the_object_the_note_holds(self, example):
        """The note in ``_KERNEL_ADVICE``, for a held wrapper: a method decorator keeps the
        object and calls a held wrapper with a parameter of its own, ``mode``, in the
        object's place. The kernel's advice followed literally (name it ``self``, as the
        method does, and hand it on by position) is gated; the ADK's call by keyword then
        raises ``TypeError``, and a call by position runs every judged value one place off.
        The gate's advice (give the held wrapper no parameter of its own: the tool's
        parameters, and the object passed explicitly in its body) is gated and runs as
        judged."""
        from recusal import invocation

        ran: list = []
        run = _run(ran)

        def keeping(held):
            @functools.wraps(run)
            def first(self, *args, **kwargs):
                return held(*args, **kwargs)

            return _method(first)

        @functools.wraps(run)
        def with_its_own(mode, sql="x", force=False):
            return run(None, sql, force)

        kind, text = _kernel_text(keeping(with_its_own))
        assert kind is invocation.HiddenWrapper
        assert "Give the held wrapper's parameter the name the function has" in text

        @functools.wraps(run)
        def kernels_advice(self, sql="x", force=False):
            return run(self, sql, force)

        tool = keeping(kernels_advice)
        # at 0029945 gated, and the ADK's call raised TypeError; refused now, as a held
        # wrapper that names the object's place (``_HELD_OBJECT``)
        response, seen, raised = _gated_run(example, tool, {"sql": "S", "force": True})
        assert raised is None and seen == [] and ran == []
        assert "holds a second wrapper of it" in response["error"]
        assert tool("S", True) == "recorded"
        assert ran == [("run", "S", True, False)]  # by position: one place off

        del ran[:]
        owner = types.SimpleNamespace()

        @functools.wraps(run)
        def gates_advice(sql="x", force=False):
            return run(owner, sql, force)

        judged, done = _runs_as_judged(
            example, keeping(gates_advice), {"sql": "S", "force": True}, ran
        )
        assert judged == {"sql": "S", "force": True} and done == [("run", owner, "S", True)]

    def test_where_another_wrapper_keeps_the_object_the_note_holds_for_a_bound_argument(
        self, example
    ):
        """The note in ``_KERNEL_ADVICE``, for a ``BoundArgumentKept``: a decorator that
        takes the object as ``this`` and hands it on, under a second that drops it from
        ``*args``. The kernel's advice (take it as ``self`` and hand it on by position)
        leaves the second, which the walk reads: gated, and the ADK's call raises
        ``TypeError``. The gate's (write the method out, its parameters passed on by
        keyword) is gated and runs as judged."""
        from recusal import invocation

        ran: list = []
        run = _run(ran)

        def drops_in_args(m):
            @functools.wraps(m)
            def outer(*args, **kwargs):
                return m(*args[1:], **kwargs)

            return outer

        def as_this(m):
            @functools.wraps(m)
            def inner(this, *args, **kwargs):
                return m(this, *args, **kwargs)

            return inner

        def as_self(m):
            @functools.wraps(m)
            def inner(self, *args, **kwargs):
                return m(self, *args, **kwargs)

            return inner

        kind, text = _kernel_text(_method(drops_in_args(as_this(run))))
        assert kind is invocation.BoundArgumentKept
        # since ``recusal`` 0.18.0 the kernel's advice says itself where it removes the
        # cause, and what such a call does where it does not
        assert "take the argument under the name that function has for it" in text
        assert text.endswith(
            "which no signature shows: where one does, the call raises a TypeError when it "
            "is made by keyword and runs every judged value one place off when it is made by "
            "position"
        )
        tool = _method(drops_in_args(as_self(run)))
        response, seen, raised = _gated_run(example, tool, {"sql": "S", "force": True})
        assert seen == [{"sql": "S", "force": True}] and response is None
        assert isinstance(raised, TypeError) and ran == []
        assert tool("S", True) == "recorded" and ran == [("run", "S", True, False)]

        del ran[:]

        class Tools:
            def run_sql(self, sql: str = "x", force: bool = False) -> str:
                """Record SQL text without connecting to a database."""
                return run(self, sql=sql, force=force)

        judged, done = _runs_as_judged(example, Tools().run_sql, {"sql": "S", "force": True}, ran)
        assert judged == {"sql": "S", "force": True} and done == [("run", "obj", "S", True)]

    def test_a_cache_whose_function_cannot_be_told(self, example):
        """Give the agent the function itself, without the cache."""
        ran: list = []
        judged, done = _runs_as_judged(example, _fetch(ran), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

    def test_a_single_dispatch_function(self, example):
        """One plain function, each implementation's code under a branch on the type."""
        ran: list = []

        def lookup(key: str, deep: bool = False) -> str:
            """Look a key up."""
            if isinstance(key, int):
                ran.append(("int", key, deep, True))
            else:
                ran.append(("base", key, deep))
            return "recorded"

        judged, done = _runs_as_judged(example, lookup, {"key": "k", "deep": True}, ran)
        assert judged == {"key": "k", "deep": True} and done == [("base", "k", True)]

    def test_a_single_dispatch_function_with_nothing_registered(self, example):
        """The base function itself, which the dispatcher names as ``__wrapped__``: an
        implementation registered on the dispatcher later does not reach it."""
        make, _ = SHAPES["OpenDispatch"]
        dispatcher, ran = make()
        base = dispatcher.__wrapped__
        dispatcher.register(str)(lambda key, deep=False, purge=True: ran.append("registered"))
        judged, done = _runs_as_judged(example, base, {"key": "k"}, ran)
        assert judged == {"key": "k", "deep": False} and done == [("base", "k", False)]

    def test_a_partialmethod(self, example):
        """Write the method out: the callable's work in its own body, the values the
        partialmethod binds as defaults, no call to the callable."""
        ran: list = []

        class Db:
            def handle(self, sql: str = "", limit: int = 10) -> str:
                """Record SQL text without connecting to a database."""
                ran.append(("run_on", sql, limit))
                return "recorded"

        judged, done = _runs_as_judged(example, Db().handle, {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("run_on", "S", 10)]

    def test_a_weak_proxy(self, example):
        """Put the object the proxy stands for in its place."""
        ran: list = []
        judged, done = _runs_as_judged(example, _fetch(ran), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

    def test_a_callable_that_answers_for_another_object(self, example):
        """``functools.update_wrapper(self, fn)`` in its ``__init__``: read to the end; and,
        for the object that shows another class, the function it calls itself."""
        ran: list = []
        fetch = _fetch(ran)

        class Holding(_Showing):
            def __init__(self, fn):
                functools.update_wrapper(self, fn)
                self.fn = fn

        judged, done = _runs_as_judged(example, Holding(_holding(fetch, fetch)), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]
        # the kernel's advice for the proxy that shows another class: its own ``__call__``
        # takes only ``*args`` and ``**kwargs``; and the gate's, the function itself
        for tool in (_Transparent(fetch), fetch):
            del ran[:]
            judged, done = _runs_as_judged(example, tool, {"sql": "S"}, ran)
            assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

    def test_a_bound_argument_a_wrapper_may_keep(self, example):
        """The function itself; or the method written out, its parameters passed on by
        keyword. For the facade over ``execute``, the function itself."""
        ran: list = []
        search, _ = _search(ran)
        judged, done = _runs_as_judged(example, search, {"tenant": "t", "sql": "S"}, ran)
        assert judged == {"tenant": "t", "sql": "S", "limit": 10}
        assert done == [("search", "t", "S", 10)]

        del ran[:]

        class Tools:
            def search(self, sql: str = "", limit: int = 10) -> str:
                """Record a search without contacting anything."""
                return search("acme", sql=sql, limit=limit)

        judged, done = _runs_as_judged(example, Tools().search, {"sql": "S", "limit": 5}, ran)
        assert judged == {"sql": "S", "limit": 5} and done == [("search", "acme", "S", 5)]

        del ran[:]
        execute, _ = _execute(ran)
        args = {"database": "D", "sql": "Q", "note": "N"}
        judged, done = _runs_as_judged(example, execute, args, ran)
        assert judged == args and done == [("execute", "D", "Q", "N")]

    @pytest.mark.parametrize("which", ["__signature__", "__text_signature__", "__code__"])
    def test_a_declared_signature(self, example, which):
        """Delete the ``__signature__`` or the ``__text_signature__``; give the object that
        shows a ``__code__`` a ``__wrapped__`` of its own."""
        make, args = SHAPES[f"DeclaredSignature, {which}"]
        tool, ran = make()
        if which == "__code__":
            fn = tool.fn

            class Holding(_Showing):
                def __init__(self, fn):
                    functools.update_wrapper(self, fn)
                    self.fn = fn

            tool = Holding(fn)
        else:
            delattr(tool, which)
        judged, done = _runs_as_judged(example, tool, args, ran)
        assert judged == {"sql": "SELECT-THIS", "limit": 10}
        assert done == [("fetch", "SELECT-THIS", 10)]

    def test_a_class_based_decorator_that_is_a_descriptor(self, example):
        """Give its class no ``__get__``, with ``functools.update_wrapper(self, fn)``."""
        ran: list = []

        class Plain:
            def __init__(self, fn):
                functools.update_wrapper(self, fn)
                self.fn = fn

            def __call__(self, *args, **kwargs):
                return self.fn(*args, **kwargs)

        judged, done = _runs_as_judged(example, Plain(_fetch(ran)), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

    def test_a_stack_the_walk_stops_reading(self, example):
        """Take wrappers off until the walk reads them all."""
        ran: list = []
        judged, done = _runs_as_judged(example, _deep(_fetch(ran), 8), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

    def test_a_partial(self, example):
        """A plain function with the parameters the partial leaves, annotated, that hands
        the bound value on itself to the function the partial is of."""
        ran: list = []
        fetch = _fetch(ran)

        def fetch_five(sql: str = "") -> str:
            """Record SQL text without connecting to a database."""
            return fetch(sql, limit=5)

        judged, done = _runs_as_judged(example, fetch_five, {"sql": "S"}, ran)
        assert judged == {"sql": "S"} and done == [("fetch", "S", 5)]

    def test_a_callable_that_cannot_be_inspected(self, example):
        """The function itself, with annotations ``typing.get_type_hints`` resolves."""
        ran: list = []
        judged, done = _runs_as_judged(example, _fetch(ran), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]


@pytest.mark.skipif(sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+")
class TestStatedLimits:
    """What the package page states, beside ``recusal`` 0.17.1, each run through a real
    agent: the shapes left open (``test_open_``), and what the walks of 0.16.0 to 0.17.1
    newly refuse that runs correctly under the ADK (``test_refused_although_correct_``)."""

    example = TestGoogleAdkGate.example

    @staticmethod
    def forgets(form, ran):
        """A method decorator that forgets to pass the object on."""
        run = _run(ran)
        if form == "self":

            @functools.wraps(run)
            def method(self, *args, **kwargs):
                return run(*args, **kwargs)

            return _method(method)
        if form == "args":

            @functools.wraps(run)
            def method(*args, **kwargs):
                return run(*args[1:], **kwargs)

            return _method(method)

        def purge(cls, sql: str = "x", force: bool = False) -> str:
            """Record SQL text without connecting to a database."""
            ran.append(("purge", cls, sql, force))
            return "recorded"

        @functools.wraps(purge)
        def method(cls, *args, **kwargs):
            return purge(*args, **kwargs)

        return type("Tools", (), {"run_sql": classmethod(method)}).run_sql

    @pytest.mark.parametrize("form", ["self", "args", "cls"])
    def test_open_a_method_decorator_that_forgets_the_object(self, example, form):
        """Gated, and the policy judges the call; the ADK calls by keyword, so the
        function is missing its object and the call raises ``TypeError``: nothing of it
        runs. Called by position, the same tool runs every value one place off, which is
        why the kernel states it under "Still read"."""
        ran: list = []
        tool = self.forgets(form, ran)
        response, seen, raised = _gated_run(example, tool, {"sql": "S", "force": True})
        assert seen == [{"sql": "S", "force": True}] and response is None
        assert isinstance(raised, TypeError) and "missing 1 required positional argument" in str(
            raised
        )
        assert ran == []

    def test_open_where_the_dropped_place_has_a_default(self, example):
        """A facade that drops its object in ``*args`` over a function whose first
        parameter has a default: called by keyword, as the ADK calls it, that parameter
        runs at its default, which no policy judged; the judged values run in their
        places."""
        ran: list = []

        def execute(database: str = "main", sql: str = "SELECT 1", note: str = "") -> str:
            """Run SQL on a database."""
            ran.append(("execute", database, sql, note))
            return "recorded"

        @functools.wraps(execute)
        def facade(*args, **kwargs):
            return execute(*args[1:], **kwargs)

        judged, done = _runs_as_judged(example, _method(facade), {"sql": "Q", "note": "N"}, ran)
        assert judged == {"sql": "Q", "note": "N"}
        assert done == [("execute", "main", "Q", "N")]

    @staticmethod
    def naming(ran, body, cached=False):
        """A method whose decorator's wrapper takes the object as ``self`` and names the
        method's parameters itself; ``body`` is what it calls the method's function with.
        With ``cached``, ``functools.wraps(fn)`` written above a ``functools.lru_cache``
        of that wrapper, the shape the review of ``recusal-pydantic-ai`` 0.2.1 found."""

        def purge(self, table: str, limit: int = 10) -> str:
            """Purge a table."""
            ran.append(("purge", _owner(self), table, limit))
            return "recorded"

        def wrapper(self, table, limit=10):
            return body(purge, self, table, limit)

        wrapped = functools.update_wrapper(wrapper, purge)
        if cached:
            wrapped = functools.update_wrapper(functools.lru_cache(maxsize=None)(wrapper), purge)
        return _method(wrapped)

    @pytest.mark.parametrize("cached", [False, True], ids=["direct", "cache named again"])
    def test_closed_a_decorator_that_names_the_parameters_and_drops_the_object(
        self, example, cached
    ):
        """0.2.2: the last shape the kernel states under "Still read", a method decorator
        that takes the object as ``self`` and passes the rest on by position in its body
        without it. It ran shifted under the ADK's call by keyword too: beside 48cd651 it
        was gated, judged ``{table: 't', limit: 5}``, and ran ``self='t'``, ``table=5``,
        ``limit=10``. The rule ``recusal-pydantic-ai`` has for it is this gate's now
        (``_object_past_a_wrapper``): refused before the policy is asked."""

        def make():
            ran: list = []
            return self.naming(ran, lambda fn, obj, table, limit: fn(table, limit), cached), ran

        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, {"table": "t", "limit": 5})
        assert raised is None and seen == [] and ran == []  # beside 48cd651: ran self='t'
        reason = getattr(_adapter(), "_OBJECT_PAST_A_WRAPPER", "").format(
            held="self", names="`table`, `limit`", last="limit"
        )
        _refused(example, make, {"table": "TABLE-THIS", "limit": 5}, reason)

    def test_open_a_wrapper_whose_body_moves_the_values_over_a_plain_function(self, example):
        """Over a plain function the place moved out of is not an object's: a wrapper that
        restates the function's parameters and passes them on in other places in its body
        is read, and runs what its body passes (judged ``{database: 'D', sql: 'Q'}``, ran
        ``database='Q'``). The decorator's own code, which no gate reads."""
        ran: list = []

        def execute(database: str, sql: str = "SELECT 1") -> str:
            """Run SQL on a database."""
            ran.append(("execute", database, sql))
            return "recorded"

        @functools.wraps(execute)
        def wrapper(database, sql="SELECT 1"):
            return execute(sql)

        judged, done = _runs_as_judged(example, wrapper, {"database": "D", "sql": "Q"}, ran)
        assert judged == {"database": "D", "sql": "Q"}
        assert done == [("execute", "Q", "SELECT 1")]

    # --- the review of 0029945 --------------------------------------------------------------

    @staticmethod
    def transfer(ran, amount_default=True):
        """A method's function with three parameters after the object."""
        if amount_default:

            def transfer(self, account: str, amount: int = 7, memo: str = "m0") -> str:
                """Record a transfer."""
                ran.append(("transfer", _owner(self), account, amount, memo))
                return "recorded"

        else:

            def transfer(self, account: str, amount: int, memo: str = "m0") -> str:  # type: ignore[misc]
                """Record a transfer."""
                ran.append(("transfer", _owner(self), account, amount, memo))
                return "recorded"

        return transfer

    @staticmethod
    def dropping(f, kinds):
        """A wrapper that names ``f``'s parameters after the object, ``kinds`` saying which
        are keyword-only, and passes them on by position without the object."""
        if kinds == "kw-only":

            @functools.wraps(f)
            def w(self, *, account, amount=7, memo="m0"):
                return f(account, amount, memo)

        elif kinds == "mixed":

            @functools.wraps(f)
            def w(self, account, *, amount=7, memo="m0"):  # type: ignore[misc]
                return f(account, amount, memo)

        else:

            @functools.wraps(f)
            def w(self, account, amount, *, memo="m0"):  # type: ignore[misc]
                return f(account, amount, memo)

        return w

    ARGS = {"account": "ACCT", "amount": 55, "memo": "MEMO"}

    @pytest.mark.parametrize(
        "how",
        [
            "kw-only",
            "mixed",
            "mixed over a required amount",
            "two positional, then kw-only",
            "a class method",
            "under an ordinary decorator",
            "under a cache",
            "under wraps(bm)(partial(helper, bm))",
            "under a free facade",
        ],
    )
    def test_closed_a_keyword_only_or_mixed_wrapper_that_drops_the_object(self, example, how):
        """Found by the review of 0029945: a method wrapper that names the method's
        parameters as keyword-only ones, or some of them, and drops the object, was gated
        and ran one place off (judged ``{account: 'ACCT', amount: 55, memo: 'MEMO'}``, ran
        ``self='ACCT'``, ``account=55``, ``amount='MEMO'``, ``memo='m0'``): the rule
        counted only the positional names a wrapper takes, and a body can pass any name it
        takes on by position. It counts every name now."""

        def make():
            ran: list = []
            required = ("mixed over a required amount", "two positional, then kw-only")
            f = self.transfer(ran, how not in required)
            kinds = {"kw-only": "kw-only", "two positional, then kw-only": "two"}.get(how, "mixed")
            if how in ("a class method",):
                kinds = "kw-only"
            w = self.dropping(f, kinds)
            if how == "under an ordinary decorator":

                @functools.wraps(w)
                def outer(self, *args, **kwargs):
                    return w(self, *args, **kwargs)

                w = outer
            if how == "under a cache":
                w = functools.lru_cache(maxsize=None)(w)
            if how == "a class method":
                return type("Tools", (), {"run": classmethod(w)}).run, ran
            bound = _method(w)
            if how == "under wraps(bm)(partial(helper, bm))":

                def helper(g, *args, **kwargs):
                    return g(*args, **kwargs)

                return functools.wraps(bound)(functools.partial(helper, bound)), ran
            if how == "under a free facade":

                @functools.wraps(bound)
                def facade(*args, **kwargs):
                    return bound(*args, **kwargs)

                return facade, ran
            return bound, ran

        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        # since the confirmation review of b0384a1 the rule for another kind than the
        # function's (``_kind_mismatch``) is asked first, and refuses every one of these;
        # the count of names refuses them too (``_object_past_a_wrapper``, asked alone)
        assert "where the function takes it as a" in response["error"]
        assert _adapter()._object_past_a_wrapper(tool, ("tool_context", "input_stream"))

    def test_open_a_wrapper_whose_kinds_match_the_methods_is_read_and_fails(self, example):
        """A keyword-only drop over a method whose parameters are keyword-only: no value can
        move into another's place, the ADK's call raises ``TypeError``, and nothing runs.
        Read, as ``recusal-pydantic-ai`` reads it."""
        ran: list = []

        def transfer(self, *, account: str, amount: int = 7, memo: str = "m0") -> str:
            """Record a transfer."""
            ran.append(("transfer", _owner(self), account, amount, memo))
            return "recorded"

        @functools.wraps(transfer)
        def w(self, *, account, amount=7, memo="m0"):
            return transfer(account=account, amount=amount, memo=memo)

        response, seen, raised = _gated_run(example, _method(w), dict(self.ARGS))
        assert seen == [self.ARGS] and response is None
        assert isinstance(raised, TypeError) and ran == []

    @staticmethod
    def holding_a_method_wrapper(ran, inner_of):
        """A method decorator that calls, with the object, a wrapper of the method's function
        that it holds (``inner_of(f)``), and names ``f`` as ``__wrapped__``."""
        f = TestStatedLimits.transfer(ran)
        inner = inner_of(f)

        @functools.wraps(f)
        def outer(self, *args, **kwargs):
            return inner(self, *args, **kwargs)

        return _method(outer)

    @pytest.mark.parametrize("kinds", ["named", "kw-only"])
    def test_closed_a_held_wrapper_that_names_the_object_and_drops_it(self, example, kinds):
        """Found by the review of 0029945: a held wrapper of the closed shape, called with
        the object by a decorator that names the function, was gated and ran one place off.
        The bound walk reads the held wrapper's leading place as the object's, handed on;
        the walk of the method's function, with the object unbound, refuses it, and this
        gate asks that walk now. The advice (only ``*args`` and ``**kwargs``, the object
        handed on with them) is gated and runs as judged."""

        def named(f):
            @functools.wraps(f)
            def inner(self, account, amount=7, memo="m0"):
                return f(account, amount, memo)

            return inner

        def make():
            ran: list = []
            how = named if kinds == "named" else (lambda f: self.dropping(f, "kw-only"))
            return self.holding_a_method_wrapper(ran, how), ran

        adapter = _adapter()
        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        prefix = adapter._HELD_OBJECT[: adapter._HELD_OBJECT.index("{")]
        assert response["error"].startswith("Recusal refused `transfer`: " + prefix)

        def advised(f):
            @functools.wraps(f)
            def inner(*args, **kwargs):
                return f(*args, **kwargs)

            return inner

        ran = []
        judged, done = _runs_as_judged(
            example, self.holding_a_method_wrapper(ran, advised), dict(self.ARGS), ran
        )
        assert judged == self.ARGS and done == [("transfer", "obj", "ACCT", 55, "MEMO")]

    def test_the_advice_to_hand_values_on_names_a_function_the_gate_accepts(self, example):
        """Found by the review of 0029945: the reasons for a ``functools.partial`` tool and
        for a bound argument advised a plain function that hands the values on, and
        followed onto a decorated function that the gate refuses alone, the plain function
        was gated and the decorator's ``dry_run`` ran unjudged. Each now says that the
        function handed on to must be one the gate accepts as the tool itself, and how to
        check; the check, made, refuses the decorated function."""
        adapter = _adapter()
        assert adapter._ACCEPTED_ALONE in adapter._PARTIAL_TOOL
        assert adapter._ACCEPTED_ALONE in adapter._BOUND_ARGUMENT_KEPT
        ran: list = []
        decorated = _with_option(ran, _fetch(ran))
        response, seen, raised = _gated_run(example, decorated, {"sql": "S"})
        assert raised is None and seen == [] and ran == []
        assert "`dry_run`" in response["error"]

    def test_a_declared_signature_over_unresolved_annotations_names_both(self, example):
        """Found by the review of 0029945: the reason for a declared signature was given
        alone, and after following it the tool was refused again for its annotations. Where
        ``typing.get_type_hints`` cannot read them either, the reason says so too."""
        adapter = _adapter()
        ran: list = []
        tool = _unresolved(ran)
        tool.__signature__ = inspect.signature(tool)
        response, seen, raised = _gated_run(example, tool, {"sql": "S"})
        assert raised is None and seen == [] and ran == []
        assert "carries a `__signature__`" in response["error"]
        assert response["error"].endswith(adapter._HINTS_TOO)
        plain = _fetch(ran)
        plain.__signature__ = inspect.signature(plain)
        response, _, _ = _gated_run(example, plain, {"sql": "S"})
        assert not response["error"].endswith(adapter._HINTS_TOO)

    def test_closed_a_decorator_that_names_more_callables_than_the_bound(self, example):
        """Found by the review of a603b4e: the look at what a decorator holds stopped at
        ``_HELD_LIMIT`` values and then accepted the tool, so a held named drop the look
        had not reached yet ran ``self='ACCT'``, ``account=55``. Past the bound the tool
        is now refused (``_HELD_TOO_MANY``); under it the held drop is refused as before."""
        adapter = _adapter()

        def build(count):
            ran: list = []
            f = TestStatedLimits.transfer(ran, True)
            space: dict = {"functools": functools, "transfer": f}
            names = [f"filler_{i}" for i in range(count)]
            lines = [
                "@functools.wraps(transfer)",
                "def inner(self, account, amount=7, memo='m0'):",
                "    return transfer(account, amount, memo)",
            ]
            for name in names:
                lines += [f"def {name}():", "    pass"]
            lines += [
                "@functools.wraps(transfer)",
                "def outer(*a, **k):",
                "    run = inner",
                "    if False:",
                f"        {'; '.join(names) or 'pass'}",
                "    return run(*a, **k)",
            ]
            exec("\n".join(lines), space)
            return _method(space["outer"]), ran

        tool, ran = build(100)
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        assert "holds a second wrapper" in response["error"]
        tool, ran = build(adapter._HELD_LIMIT + 88)
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        assert response["error"].endswith(adapter._HELD_TOO_MANY)

    # --- the confirmation review of b0384a1 -------------------------------------------------

    @staticmethod
    def under_a_plain_outer(ran, inner_of, required=False, on_class=False):
        """A method decorator ``@functools.wraps(f) def outer(*a, **k): return inner(*a,
        **k)`` that holds ``inner = inner_of(f)``."""
        f = TestStatedLimits.transfer(ran, not required)
        inner = inner_of(f)

        @functools.wraps(f)
        def outer(*args, **kwargs):
            return inner(*args, **kwargs)

        if on_class:
            return type("Tools", (), {"run": classmethod(outer)}).run
        return _method(outer)

    @pytest.mark.parametrize(
        "how", ["named", "over a required amount", "a class method", "kw-only"]
    )
    def test_closed_a_held_wrapper_that_names_the_object_under_a_plain_outer(self, example, how):
        """Found by the confirmation review of b0384a1: the held named drop under a plain
        ``outer(*a, **k)``, which the walk of the method's function with the object unbound
        reads too, was gated and ran ``self='ACCT'``, ``account=55``, ``amount='MEMO'``.
        Released ``recusal-pydantic-ai`` 0.2.2 gates it too. The gate now looks at what the
        callables on the way hold, as the kernel's held rule does, and refuses a held
        wrapper that takes the object under the method's own name and names parameters
        after it (``_held_naming_the_object``). The advice is gated and runs as judged."""

        def named(f):
            @functools.wraps(f)
            def inner(self, account, amount=7, memo="m0"):
                return f(account, amount, memo)

            return inner

        def make():
            ran: list = []
            inner_of = named if how != "kw-only" else (lambda f: self.dropping(f, "kw-only"))
            tool = self.under_a_plain_outer(
                ran,
                inner_of,
                required=how == "over a required amount",
                on_class=how == "a class method",
            )
            return tool, ran

        adapter = _adapter()
        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        names = "`account`, `amount`, `memo`"
        assert response["error"].endswith(adapter._HELD_NAMING.format(held="self", names=names))

        def advised(f):
            @functools.wraps(f)
            def inner(*args, **kwargs):
                return f(*args, **kwargs)

            return inner

        ran = []
        judged, done = _runs_as_judged(
            example, self.under_a_plain_outer(ran, advised), dict(self.ARGS), ran
        )
        assert judged == self.ARGS and done == [("transfer", "obj", "ACCT", 55, "MEMO")]

    @staticmethod
    def kinds_method(ran, layout):
        """A method's function whose parameters after the object are laid out as
        ``layout`` says: ``"memo kw-only"`` or ``"amount and memo kw-only"``."""
        if layout == "memo kw-only":

            def transfer(self, account: str, amount: int, *, memo: str = "m0") -> str:
                """Record a transfer."""
                ran.append(("transfer", _owner(self), account, amount, memo))
                return "recorded"

        else:

            def transfer(self, account: str, *, amount: int = 7, memo: str = "m0") -> str:  # type: ignore[misc]
                """Record a transfer."""
                ran.append(("transfer", _owner(self), account, amount, memo))
                return "recorded"

        return transfer

    @pytest.mark.parametrize(
        "how", ["memo kw-only", "memo kw-only, a class method", "amount and memo kw-only"]
    )
    def test_closed_a_wrapper_that_takes_a_parameter_under_another_kind(self, example, how):
        """Found by the confirmation review of b0384a1: over ``def transfer(self, account,
        amount, *, memo="m0")``, ``def w(self, account, amount, memo="m0"): return
        f(account, amount, memo)`` left nothing empty that the count of names reads, and
        ran ``self='ACCT'``, ``account=55``, ``amount='MEMO'``, ``memo='m0'``. The rule
        ``recusal-pydantic-ai`` has for a wrapper that takes a parameter under another
        kind than the function's is this gate's now (``_kind_mismatch``). Followed, its
        advice (the function's own kinds, the object handed on; or ``*args`` and
        ``**kwargs``) is gated and runs as judged."""
        layout = "memo kw-only" if how.startswith("memo") else "amount and memo kw-only"

        def make():
            ran: list = []
            f = self.kinds_method(ran, layout)

            @functools.wraps(f)
            def w(self, account, amount=7, memo="m0"):
                return f(account, amount, memo) if layout == "memo kw-only" else f(account, amount)

            if how.endswith("a class method"):
                return type("Tools", (), {"run": classmethod(w)}).run, ran
            return _method(w), ran

        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        assert "where the function takes it as a keyword-only one" in response["error"]

        ran = []
        f = self.kinds_method(ran, "memo kw-only")

        @functools.wraps(f)
        def own_kinds(self, account, amount, *, memo="m0"):
            return f(self, account, amount, memo=memo)

        @functools.wraps(f)
        def forwards(*args, **kwargs):
            return f(*args, **kwargs)

        for advised in (own_kinds, forwards):
            del ran[:]
            judged, done = _runs_as_judged(example, _method(advised), dict(self.ARGS), ran)
            assert judged == self.ARGS and done == [("transfer", "obj", "ACCT", 55, "MEMO")]

    def test_open_a_wrapper_with_the_methods_kinds_whose_body_leaves_a_keyword_out(self, example):
        """Stated as open (the body limit): over ``def transfer(self, account: str, *,
        amount: int = 7, memo: str = "m0")``, ``def w(self, account, *, amount=7,
        memo="m0"): return f(account, amount)`` takes every parameter with the method's own
        kind, so neither rule refuses it; its body drops the object and leaves ``memo``
        out. Gated, judged ``{account: 'ACCT', amount: 55, memo: 'MEMO'}``, it ran
        ``self='ACCT'``, ``account=55``, ``amount=7``, ``memo='m0'``."""
        ran: list = []
        f = self.kinds_method(ran, "amount and memo kw-only")

        @functools.wraps(f)
        def w(self, account, *, amount=7, memo="m0"):
            return f(account, amount)

        judged, done = _runs_as_judged(example, _method(w), dict(self.ARGS), ran)
        assert judged == self.ARGS
        assert done == [("transfer", "ACCT", 55, 7, "m0")]

    # --- the final pass on 1820659 ----------------------------------------------------------

    @staticmethod
    def validated(ran, above):
        """``def run(self, sql: str, limit: int)`` under a decorator that restates its
        parameters and hands the object on, with ``above`` stacked over it."""

        def run(self, sql: str, limit: int) -> str:
            """Run SQL."""
            ran.append(("run", _owner(self), sql, limit))
            return "recorded"

        @functools.wraps(run)
        def validating(self, sql, limit):
            return run(self, sql, limit)

        if above == "plain":
            top = _pass_through(validating)
        elif above == "self":

            @functools.wraps(validating)
            def top(self, *args, **kwargs):
                return validating(self, *args, **kwargs)

        elif above == "lru_cache":
            top = functools.lru_cache(maxsize=None)(validating)
        else:
            top = validating
        return _method(top)

    @pytest.mark.parametrize("above", ["none", "plain", "self", "lru_cache"])
    def test_a_decorator_above_a_restating_wrapper_is_read(self, example, above):
        """Found by the final pass on 1820659: the function a wrapper decorates sits in its
        closure (a cache keeps it in its own dictionary), and ``_HELD_NAMING`` took it for
        a held wrapper, so an ordinary decorator stacked over a wrapper that restates the
        method's parameters was refused as holding a second wrapper, which is untrue. The
        walk reads that function as its next level, and it is passed over now: each runs
        as judged, as the wrapper alone does (0.2.1 beside 0.15.1 gated all four)."""
        ran: list = []
        judged, done = _runs_as_judged(
            example, self.validated(ran, above), {"sql": "S", "limit": 5}, ran
        )
        assert judged == {"sql": "S", "limit": 5} and done == [("run", "obj", "S", 5)]

    def test_a_helper_a_body_only_names_is_refused_and_the_remedy_is_read(self, example):
        """Found by the final pass on 1820659: a method decorator whose body names a
        module-level ``functools.wraps`` function that takes ``self`` (and never calls it)
        is refused as holding a second wrapper. A condition that let it through (the held
        value must wrap a callable the walk reads) let two held drops through as well, so
        the look fails closed and this is refused although it runs correctly; the page
        lists it. Beside ``recusal`` 0.17.2 the kernel's held rule refuses it first, and
        refuses the helper's first parameter named otherwise too: the kernel judges a held
        ``functools.wraps`` function whatever it wraps, and ``note`` is a parameter the
        tool does not declare. The other remedy the page gives, the helper kept out of the
        decorator's body, is read."""
        ran: list = []
        run = _run(ran)

        @functools.wraps(run)
        def logged(self, *args, **kwargs):
            if False:  # pragma: no cover - named, never called
                _audit_note(self, "never")
            return run(self, *args, **kwargs)

        @functools.wraps(run)
        def renamed(self, *args, **kwargs):
            if False:  # pragma: no cover - named, never called
                _audit_note_renamed(self, "never")
            return run(self, *args, **kwargs)

        for tool in (logged, renamed):
            response, seen, raised = _gated_run(example, _method(tool), {"sql": "S", "force": True})
            assert raised is None and seen == [] and ran == []
            assert response["error"].startswith("Recusal refused `run`: "), response
            assert "`note` is a parameter of a function the call reaches" in response["error"]

        @functools.wraps(run)
        def remedied(self, *args, **kwargs):
            return run(self, *args, **kwargs)

        judged, done = _runs_as_judged(example, _method(remedied), {"sql": "S", "force": True}, ran)
        assert judged == {"sql": "S", "force": True} and done == [("run", "obj", "S", True)]

    @staticmethod
    def slipped(ran, how):
        """The held drops the check of 0352078 found gated: a held wrapper of a
        ``functools.partial`` of the method's function (S3), one of another object's bound
        method (S4), and one held two deep (S6), each under a plain ``outer(*a, **k)``."""
        f = TestStatedLimits.transfer(ran)
        if how == "a partial":
            p = functools.partial(f)

            @functools.wraps(p)
            def inner(self, account, amount=7, memo="m0"):
                return p(account, amount, memo)

        elif how == "another object's bound method":
            bound = getattr(type("Other", (), {"transfer": f})(), "transfer")

            @functools.wraps(bound)
            def inner(self, account, amount=7, memo="m0"):  # type: ignore[misc]
                return f(account, amount, memo)

        else:

            @functools.wraps(f)
            def dropping(self, account, amount=7, memo="m0"):
                return f(account, amount, memo)

            inner = functools.wraps(dropping)(lambda *a, **k: dropping(*a, **k))

        @functools.wraps(f)
        def outer(*args, **kwargs):
            return inner(*args, **kwargs)

        return _method(outer)

    @pytest.mark.parametrize("how", ["a partial", "another object's bound method", "two deep"])
    def test_closed_a_held_drop_the_check_of_0352078_found(self, example, how):
        """Gated at 0352078, and run ``self='ACCT'``, ``account=55``, ``amount='MEMO'`` on
        both routes. Refused now: every held ``functools.wraps`` wrapper counts, whatever it
        wraps, and what a held wrapper holds and names is looked at too."""
        ran: list = []
        response, seen, raised = _gated_run(example, self.slipped(ran, how), dict(self.ARGS))
        assert raised is None and seen == [] and ran == [], (response, seen, ran)
        assert "holds a second wrapper of it" in response["error"]

    def test_the_advice_for_a_decorator_that_names_the_parameters(self, example):
        """Followed literally: a wrapper with ``*args`` and ``**kwargs`` after the object,
        handing them on with it, is gated and runs as judged; and the method with no
        decorator."""
        ran: list = []

        def purge(self, table: str, limit: int = 10) -> str:
            """Purge a table."""
            ran.append(("purge", _owner(self), table, limit))
            return "recorded"

        @functools.wraps(purge)
        def wrapper(self, *args, **kwargs):
            return purge(self, *args, **kwargs)

        for tool in (_method(wrapper), _method(purge)):
            del ran[:]
            judged, done = _runs_as_judged(example, tool, {"table": "t", "limit": 5}, ran)
            assert judged == {"table": "t", "limit": 5} and done == [("purge", "obj", "t", 5)]

    def test_open_a_decorator_that_names_the_parameters_where_a_kept_object_fails(self, example):
        """Where the last parameter the named values could move into has no default, a
        wrapper that kept the object fails the call, and nothing runs one place off: such
        a stack is read, as ``recusal-pydantic-ai`` reads it. The ADK's call of the
        dropping form raises ``TypeError``; the form that hands the object on runs as
        judged."""
        ran: list = []

        def purge(self, table: str) -> str:
            """Purge a table."""
            ran.append(("purge", _owner(self), table))
            return "recorded"

        def deco(hand_on):
            @functools.wraps(purge)
            def wrapper(self, table):
                return purge(self, table) if hand_on else purge(table)

            return _method(wrapper)

        judged, done = _runs_as_judged(example, deco(True), {"table": "t"}, ran)
        assert judged == {"table": "t"} and done == [("purge", "obj", "t")]
        del ran[:]
        response, seen, raised = _gated_run(example, deco(False), {"table": "t"})
        assert seen == [{"table": "t"}] and response is None
        assert isinstance(raised, TypeError) and ran == []

    def test_open_a_held_wrapper_without_wraps_that_takes_the_object_under_another_name(
        self, example
    ):
        """Held, naming nothing as ``__wrapped__``, taking the object as ``receiver`` and
        dropping it: the kernel reads it by design. The ADK's call by keyword raises
        ``TypeError``; nothing runs."""
        ran: list = []
        run = _run(ran)

        def forward(receiver, *args, **kwargs):
            return run(*args, **kwargs)

        response, seen, raised = _gated_run(
            example, _method(_holding(run, forward)), {"sql": "S", "force": True}
        )
        assert seen == [{"sql": "S", "force": True}] and response is None
        assert isinstance(raised, TypeError) and ran == []

    @pytest.mark.parametrize("how", ["names nothing", "bound by a partial"])
    def test_open_a_held_wrapper_the_kernel_does_not_find(self, example, how):
        """A held wrapper that names nothing as ``__wrapped__``, and one a
        ``functools.partial`` binds as an argument under a ``functools.wraps`` of the
        function: its own parameter runs at its default, which no policy judged. The
        kernel's entry for 0.17.0 states both as not found."""
        ran: list = []
        fetch = _fetch(ran)
        if how == "names nothing":

            def hidden(*args, dry_run=SECRET, **kwargs):
                ran.append(("wrapper", dry_run))
                return fetch(*args, **kwargs)

            tool = _holding(fetch, hidden)
        else:

            def helper(f, *args, **kwargs):
                return f(*args, **kwargs)

            tool = functools.wraps(fetch)(functools.partial(helper, _with_option(ran, fetch)))
        judged, done = _runs_as_judged(example, tool, {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10}
        assert done == [("wrapper", SECRET), ("fetch", "S", 10)]

    @staticmethod
    def correct_shapes():
        """Each: ``(make, args, expected, since, page)``. ``make()`` gives a fresh tool and
        the list its bodies append to; ``expected`` is what it runs; ``since`` is the first
        kernel whose walk refuses it beside this gate (0.2.1 beside 0.15.1 gated it); and
        ``page`` is the words the package page lists it under."""

        def text_signature():
            ran: list = []
            fetch = _fetch(ran)
            fetch.__text_signature__ = "(sql, limit=10)"
            return fetch, ran

        def shows_code():
            ran: list = []
            return _Showing(_fetch(ran)), ran

        def tenant_with_a_default():
            ran: list = []
            return _search(ran)[1], ran

        def class_method_under_a_partial_helper():
            ran: list = []

            def purge(cls, table: str, limit: int = 10) -> str:
                """Purge a table."""
                ran.append(("purge", _owner(cls()), table, limit))
                return "recorded"

            def helper(f, *args, **kwargs):
                return f(*args, **kwargs)

            cached = functools.lru_cache(maxsize=None)(purge)
            named = functools.update_wrapper(
                functools.lru_cache(maxsize=None)(lambda *a, **k: cached(*a, **k)), cached
            )
            tool = functools.wraps(named)(functools.partial(helper, named))
            return type("Tools", (), {"purge": classmethod(tool)}).purge, ran

        def proxy():
            ran: list = []
            fetch = _fetch(ran)
            TestStatedLimits.kept.append(fetch)
            return _pass_through(weakref.proxy(fetch)), ran

        def dispatch_on_a_method():
            ran: list = []

            @functools.singledispatch
            def lookup(self, key: str = "", deep: bool = False) -> str:
                """Look a key up."""
                ran.append(("lookup", _owner(self), key, deep))
                return "recorded"

            return _method(lookup), ran

        def answers():
            ran: list = []
            fetch = _fetch(ran)
            return _Showing(_holding(fetch, fetch)), ran

        def held_proxy():
            ran: list = []
            fetch = _fetch(ran)
            helper = _pass_through(fetch)
            TestStatedLimits.kept.append(helper)
            return _holding(fetch, weakref.proxy(helper)), ran

        def held_in_another_order():
            ran: list = []
            fetch = _fetch(ran)

            @functools.wraps(fetch)
            def swapped(limit=10, sql=""):
                return fetch(sql=sql, limit=limit)

            return _holding(fetch, swapped), ran

        def renamed_decorator():
            ran: list = []
            run = _run(ran)

            @functools.wraps(run)
            def method(this, *args, **kwargs):
                return run(this, *args, **kwargs)

            return _method(method), ran

        def renamed_held():
            ran: list = []
            run = _run(ran)

            @functools.wraps(run)
            def forward(receiver, *args, **kwargs):
                return run(receiver, *args, **kwargs)

            return _method(_holding(run, forward)), ran

        def looped_held():
            ran: list = []
            fetch = _fetch(ran)

            def helper(*args, **kwargs):
                return fetch(*args, **kwargs)

            helper.__wrapped__ = helper  # type: ignore[attr-defined]
            return _holding(fetch, helper), ran

        def tenant_of_its_own():
            ran: list = []

            def search(tenant: str, limit: int = 10) -> str:
                """Record a search without contacting anything."""
                ran.append(("search", tenant, limit))
                return "recorded"

            @functools.wraps(search)
            def facade(self, *args, **kwargs):
                return search("acme", *args, **kwargs)

            return _method(facade), ran

        def keyword_only_keeping():
            ran: list = []
            f = TestStatedLimits.transfer(ran)

            @functools.wraps(f)
            def w(self, *, account, amount=7, memo="m0"):
                return f(self, account, amount, memo)

            return _method(w), ran

        def held_named_keeping():
            ran: list = []

            def keeps(f):
                @functools.wraps(f)
                def inner(self, account, amount=7, memo="m0"):
                    return f(self, account, amount, memo)

                return inner

            return TestStatedLimits.holding_a_method_wrapper(ran, keeps), ran

        def held_forwarder_naming_the_object():
            ran: list = []

            def forwards(f):
                @functools.wraps(f)
                def inner(self, *args, **kwargs):
                    return f(self, *args, **kwargs)

                return inner

            return TestStatedLimits.holding_a_method_wrapper(ran, forwards), ran

        def partial_helper_over_a_descriptor():
            ran: list = []
            fetch = _fetch(ran)

            def helper(g, *args, **kwargs):
                return g(*args, **kwargs)

            binding = _Binding(fetch)
            return functools.wraps(binding)(functools.partial(helper, binding)), ran

        def another_kind_handing_on():
            ran: list = []
            fetch = _fetch(ran)

            @functools.wraps(fetch)
            def w(sql="", *, limit=10):
                return fetch(sql, limit)

            return w, ran

        def held_named_keeping_under_a_plain_outer():
            ran: list = []

            def keeps(f):
                @functools.wraps(f)
                def inner(self, account, amount=7, memo="m0"):
                    return f(self, account, amount, memo)

                return inner

            return TestStatedLimits.under_a_plain_outer(ran, keeps), ran

        def naming_a_helper():
            ran: list = []
            run = _run(ran)

            @functools.wraps(run)
            def logged(self, *args, **kwargs):
                if False:  # pragma: no cover - named, never called
                    _audit_note(self, "never")
                return run(self, *args, **kwargs)

            return _method(logged), ran

        def naming_many():
            ran: list = []
            space: dict = {"functools": functools, "run": _run(ran)}
            names = [f"filler_{i}" for i in range(600)]
            lines = [line for name in names for line in (f"def {name}():", "    pass")]
            lines += [
                "@functools.wraps(run)",
                "def logged(self, *args, **kwargs):",
                "    if False:",
                f"        {'; '.join(names)}",
                "    return run(self, *args, **kwargs)",
            ]
            exec("\n".join(lines), space)
            return _method(space["logged"]), ran

        def naming_and_handing_on():
            ran: list = []

            def purge(self, table: str, limit: int = 10) -> str:
                """Purge a table."""
                ran.append(("purge", _owner(self), table, limit))
                return "recorded"

            @functools.wraps(purge)
            def wrapper(self, table, limit=10):
                return purge(self, table, limit)

            return _method(wrapper), ran

        fetched = [("fetch", "S", 5)]
        run_sql = [("run", "obj", "S", True)]
        sql_limit = {"sql": "S", "limit": 5}
        sql_force = {"sql": "S", "force": True}
        return {
            "a __text_signature__ that matches the parameters": (
                text_signature,
                sql_limit,
                fetched,
                "0.16.0",
                "A `__text_signature__` that matches the parameters",
            ),
            "a class-based decorator over a plain function that shows its __code__": (
                shows_code,
                sql_limit,
                fetched,
                "0.16.0",
                "over a plain function, which then shows its `__code__`",
            ),
            "a facade that passes a value of its own where the place has a default": (
                tenant_with_a_default,
                sql_limit,
                [("search", "acme", "S", 5)],
                "0.16.0",
                "A facade method that passes a value of its own in the place of the first "
                "parameter of the function it wraps",
            ),
            "a class method under a partial helper over caches": (
                class_method_under_a_partial_helper,
                {"table": "T", "limit": 5},
                [("purge", "obj", "T", 5)],
                "0.16.0",
                "A class method whose function is a cache named again for a cache of it",
            ),
            "a weakref.proxy of a plain function under a pass-through": (
                proxy,
                sql_limit,
                fetched,
                "0.17.0",
                "A `weakref.proxy` of a plain function under a decorator",
            ),
            "a single-dispatch method nothing is registered on": (
                dispatch_on_a_method,
                {"key": "k", "deep": True},
                [("lookup", "obj", "k", True)],
                "0.17.0",
                "A single-dispatch method that nothing is ever registered on",
            ),
            "a class-based decorator that answers __wrapped__ from __getattr__": (
                answers,
                sql_limit,
                fetched,
                "0.17.0",
                "over a function that names a `__wrapped__`",
            ),
            "a decorator that holds a weakref.proxy of a helper": (
                held_proxy,
                sql_limit,
                fetched,
                "0.17.0",
                "A decorator that holds a `weakref.proxy` of a helper",
            ),
            "a held wrapper in another order, called by keyword": (
                held_in_another_order,
                sql_limit,
                fetched,
                "0.17.0",
                "A decorator that holds a wrapper which takes the tool's parameters in another "
                "order",
            ),
            "a method decorator that takes the object under another name": (
                renamed_decorator,
                sql_force,
                run_sql,
                "0.17.1",
                "A method decorator that takes the object under another name",
            ),
            "a held wrapper that does the same": (
                renamed_held,
                sql_force,
                run_sql,
                "0.17.1",
                "A held `functools.wraps` wrapper that does the same",
            ),
            "a held helper whose chain of __wrapped__ comes back on itself": (
                looped_held,
                sql_limit,
                fetched,
                "0.17.1",
                "A held helper whose chain of `__wrapped__` comes back on itself",
            ),
            "a facade that passes a value of its own where the place has no default": (
                tenant_of_its_own,
                {"limit": 5},
                [("search", "acme", 5)],
                "0.17.1",
                "The same facade as under 0.16.0 where that parameter has no default",
            ),
            "a class-based decorator with __get__ under a partial helper": (
                partial_helper_over_a_descriptor,
                sql_limit,
                fetched,
                "0.16.0",
                "A decorator written as `functools.wraps(g)(functools.partial(helper, g))` "
                "over `g = Binding(f)`",
            ),
            "a keyword-only method wrapper that hands the object on": (
                keyword_only_keeping,
                {"account": "ACCT", "amount": 55, "memo": "MEMO"},
                [("transfer", "obj", "ACCT", 55, "MEMO")],
                "0.2.2",
                "The same wrapper with the method's parameters as keyword-only ones",
            ),
            "a held method wrapper that names the parameters and hands the object on": (
                held_named_keeping,
                {"account": "ACCT", "amount": 55, "memo": "MEMO"},
                [("transfer", "obj", "ACCT", 55, "MEMO")],
                "0.2.2",
                "A method decorator that holds a second wrapper of the method",
            ),
            "a held method wrapper with only *args and **kwargs after the object": (
                held_forwarder_naming_the_object,
                {"account": "ACCT", "amount": 55, "memo": "MEMO"},
                [("transfer", "obj", "ACCT", 55, "MEMO")],
                "0.2.2",
                "A method decorator that holds a second wrapper of the method",
            ),
            "a wrapper that takes a parameter under another kind and hands it on": (
                another_kind_handing_on,
                sql_limit,
                fetched,
                "0.2.2",
                "A wrapper that takes a parameter of the function under another kind than the "
                "function's",
            ),
            "a held named wrapper that hands the object on, under a plain outer": (
                held_named_keeping_under_a_plain_outer,
                {"account": "ACCT", "amount": 55, "memo": "MEMO"},
                [("transfer", "obj", "ACCT", 55, "MEMO")],
                "0.2.2",
                "A method decorator that holds a second wrapper of the method",
            ),
            "a method decorator whose body names a functools.wraps helper": (
                naming_a_helper,
                sql_force,
                run_sql,
                "0.2.2",
                "A method decorator whose body merely names a module-level `functools.wraps` "
                "function",
            ),
            "a method decorator whose code names more than 512 callables": (
                naming_many,
                sql_force,
                run_sql,
                "0.2.2",
                "A method decorator that holds, or whose code names, more than 512 callables",
            ),
            "a method decorator that names the parameters and hands the object on": (
                naming_and_handing_on,
                {"table": "t", "limit": 5},
                [("purge", "obj", "t", 5)],
                "0.2.2",
                "A method decorator whose wrapper takes the object as `self` and names the "
                "method's parameters itself",
            ),
        }

    kept: list = []

    @pytest.mark.parametrize(
        "shape",
        [
            "a __text_signature__ that matches the parameters",
            "a class-based decorator over a plain function that shows its __code__",
            "a facade that passes a value of its own where the place has a default",
            "a class method under a partial helper over caches",
            "a weakref.proxy of a plain function under a pass-through",
            "a single-dispatch method nothing is registered on",
            "a class-based decorator that answers __wrapped__ from __getattr__",
            "a decorator that holds a weakref.proxy of a helper",
            "a held wrapper in another order, called by keyword",
            "a method decorator that takes the object under another name",
            "a held wrapper that does the same",
            "a held helper whose chain of __wrapped__ comes back on itself",
            "a facade that passes a value of its own where the place has no default",
            "a method decorator that names the parameters and hands the object on",
            "a class-based decorator with __get__ under a partial helper",
            "a keyword-only method wrapper that hands the object on",
            "a held method wrapper that names the parameters and hands the object on",
            "a held method wrapper with only *args and **kwargs after the object",
            "a wrapper that takes a parameter under another kind and hands it on",
            "a held named wrapper that hands the object on, under a plain outer",
            "a method decorator whose body names a functools.wraps helper",
        ],
    )
    def test_refused_although_correct_beside_the_kernels_of_0_16_0_to_0_17_1(self, example, shape):
        """Each runs correctly with no gate, called by keyword as the ADK calls it, and is
        refused by this gate beside ``recusal`` 0.17.1, before the policy is asked and
        before anything runs. 0.2.1 beside ``recusal`` 0.15.1 gated each, and each was
        first refused by the kernel ``since`` names (run while 0.2.2 was prepared), or,
        where it names 0.2.2, by this gate's own rule for a method's object. The package
        page lists each, under the release that refuses it, with what to write instead."""
        make, args, expected, since, page = self.correct_shapes()[shape]
        tool, ran = make()
        response, raised = _ungated_run(example, tool, args)
        assert raised is None and response == {"result": "recorded"}
        assert ran == expected
        tool, ran = make()
        response, seen, raised = _gated_run(example, tool, args)
        assert raised is None and seen == [] and ran == []
        assert response["error"].startswith("Recusal refused")
        listed = _refused_although_correct_on_the_page()
        flat = " ".join(page.split())
        assert flat in listed[since], (since, flat)

    @pytest.mark.parametrize("how", ["held", "partial helper", "cache named again"])
    def test_closed_a_wrapper_with_a_parameter_of_its_own_that_0_2_1_ran(self, example, how):
        """The page's "What 0.2.2 changes": beside ``recusal`` 0.15.1, 0.2.1 gated each of
        these and the wrapper's ``dry_run`` ran at its default (run while 0.2.2 was
        prepared). Beside 0.17.1 each is refused before the policy is asked."""

        def make():
            ran: list = []
            fetch = _fetch(ran)
            inner = _with_option(ran, fetch)
            if how == "held":
                return _holding(fetch, inner), ran
            if how == "partial helper":

                def helper(f, *args, **kwargs):
                    return f(*args, **kwargs)

                return functools.wraps(inner)(functools.partial(helper, inner)), ran
            cached = functools.lru_cache(maxsize=None)(inner)
            return functools.update_wrapper(cached, fetch), ran

        tool, _ = make()
        name = example.FunctionTool(tool).name
        response, seen, raised = _gated_run(example, tool, {"sql": "S"})
        assert raised is None and seen == []
        assert response["error"].startswith(f"Recusal refused `{name}`: ")
        assert "`dry_run`" in response["error"] and SECRET not in response["error"]

    def test_the_remedies_the_page_gives_run_as_judged(self, example):
        """The remedies of that list that ``TestReasonAdvice`` does not already follow,
        each written as the page says and run through the gate."""
        ran: list = []

        # a class method's cache: the function cached once, without the cache named again
        def purge(cls, table: str, limit: int = 10) -> str:
            """Purge a table."""
            ran.append(("purge", _owner(cls()), table, limit))
            return "recorded"

        def helper(f, *args, **kwargs):
            return f(*args, **kwargs)

        cached = functools.lru_cache(maxsize=None)(purge)
        tool = functools.wraps(cached)(functools.partial(helper, cached))
        once = type("Tools", (), {"purge": classmethod(tool)}).purge
        judged, done = _runs_as_judged(example, once, {"table": "T", "limit": 5}, ran)
        assert judged == {"table": "T", "limit": 5} and done == [("purge", "obj", "T", 5)]

        # a single-dispatch method: the method is the base function itself
        del ran[:]

        def lookup(self, key: str = "", deep: bool = False) -> str:
            """Look a key up."""
            ran.append(("lookup", _owner(self), key, deep))
            return "recorded"

        judged, done = _runs_as_judged(example, _method(lookup), {"key": "k"}, ran)
        assert judged == {"key": "k", "deep": False} and done == [("lookup", "obj", "k", False)]

        # a held weak proxy of a helper: the helper itself held
        del ran[:]
        fetch = _fetch(ran)
        judged, done = _runs_as_judged(
            example, _holding(fetch, _pass_through(fetch)), {"sql": "S"}, ran
        )
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

        # a method decorator: the object taken as ``self`` and handed on by position
        del ran[:]
        run = _run(ran)

        @functools.wraps(run)
        def method(self, *args, **kwargs):
            return run(self, *args, **kwargs)

        judged, done = _runs_as_judged(example, _method(method), {"sql": "S", "force": True}, ran)
        assert judged == {"sql": "S", "force": True} and done == [("run", "obj", "S", True)]

        # a held helper whose chain comes back on itself: it names the function, once
        del ran[:]

        def named_once(*args, **kwargs):
            return fetch(*args, **kwargs)

        named_once.__wrapped__ = fetch  # type: ignore[attr-defined]
        judged, done = _runs_as_judged(example, _holding(fetch, named_once), {"sql": "S"}, ran)
        assert judged == {"sql": "S", "limit": 10} and done == [("fetch", "S", 10)]

        # the facade where the place has no default: the function itself
        del ran[:]

        def search(tenant: str, limit: int = 10) -> str:
            """Record a search without contacting anything."""
            ran.append(("search", tenant, limit))
            return "recorded"

        judged, done = _runs_as_judged(example, search, {"tenant": "t"}, ran)
        assert judged == {"tenant": "t", "limit": 10} and done == [("search", "t", 10)]

    def test_the_page_lists_what_is_refused_although_correct_under_each_release(self, example):
        """The list on the package page has one part for each kernel release, and every
        item of it is held by a shape above."""
        listed = _refused_although_correct_on_the_page()
        assert sorted(listed) == ["0.16.0", "0.17.0", "0.17.1", "0.2.2"]
        pages = [" ".join(entry[4].split()) for entry in self.correct_shapes().values()]
        for since, text in listed.items():
            items = [item for item in text.split(" - ") if item.strip()][1:]
            for item in items:
                assert any(page in item for page in pages), (since, item[:80])


def _refused_although_correct_on_the_page():
    """The package page's "Refused although it runs correctly" list, flattened, by the
    kernel release each part names."""
    page = (ROOT / "adapters" / "google-adk" / "README.md").read_text(encoding="utf-8")
    section = page.split("**Refused although it runs correctly.**", 1)[1].split("\n**", 1)[0]
    parts: dict = {}
    for part in section.split("\n- ")[1:]:
        flat = " ".join(part.split())
        for version in ("0.16.0", "0.17.0", "0.17.1"):
            if flat.startswith(f"New with `recusal` {version}"):
                parts[version] = flat
        if flat.startswith("New in 0.2.2, by a rule of this gate's own"):
            parts["0.2.2"] = flat
    return parts
