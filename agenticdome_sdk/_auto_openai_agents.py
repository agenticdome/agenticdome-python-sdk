"""Attach native OpenAI Agents tool and content boundaries."""

import asyncio
import functools
import inspect
import json
import os
import sys
import threading
from copy import copy
from dataclasses import replace
from types import SimpleNamespace

import requests
from pydantic import BaseModel

from ._mode import credentials_or_local_sim
from ._observe_surfaces import bounded_snapshot
from .auto import _observe_queue, _publish_worker_report, _record_manual_surface, _surface_mode
from .client import AgenticDomeClient, AgenticDomeHTTPError
from .openai_agents import AgenticDomeOpenAIAgentsFirewall, OpenAIAgentsFirewallDenied, _env, _env_bool, load_config

_INVOKE_CANDIDATES = ("_invoke_function_tool_with_metadata", "invoke_function_tool")
_RUNNER = "agents.run_internal.tool_execution"


class _ToolFirewall(AgenticDomeOpenAIAgentsFirewall):
    async def _call_sync(self, fn, *args, **kwargs):
        # A simulated client uses an in-process decision and never calls a sidecar.
        if self.client.is_simulation:
            return fn(*args, **kwargs)
        return await super()._call_sync(fn, *args, **kwargs)

    async def _handle_failure(self, context, exc):
        unreachable = isinstance(exc, (requests.ConnectionError, requests.Timeout)) or (
            isinstance(exc, AgenticDomeHTTPError) and exc.status_code in {502, 503, 504}
        )
        if not unreachable or self.config.fail_closed:
            raise OpenAIAgentsFirewallDenied("AgenticDome denied the function tool call.") from None


class _CanaryToolFirewall(_ToolFirewall):
    async def _call_sync(self, fn, *args, **kwargs):
        return fn(*args, **kwargs)


class _ObserveFirewall(AgenticDomeOpenAIAgentsFirewall):
    async def _call_sync(self, fn, *args, **kwargs):
        # This adapter runs only on the dedicated observe thread.
        return fn(*args, **kwargs)

    async def _handle_failure(self, context, exc):
        if isinstance(exc, OpenAIAgentsFirewallDenied) and exc.decision is not None:
            return
        raise exc


class _InlineFirewall(AgenticDomeOpenAIAgentsFirewall):
    async def _call_sync(self, fn, *args, **kwargs):
        # Native guardrails already run inline with the framework turn.
        return fn(*args, **kwargs)


def attach_input(module):
    return _attach_guardrail(module, "input", getattr(module, "InputGuardrail", None))


def attach_output(module):
    return _attach_guardrail(module, "output", getattr(module, "OutputGuardrail", None))


def attach_model_call(module):
    return _attach_agent_hook(module, "model_call")


def attach_handoff(module):
    return _attach_agent_hook(module, "handoff")


def _content_observer(surface):
    config = replace(load_config(), fail_closed=True, retry_attempts=1, circuit_breaker_failures=0,
                     redis_url="", audit_logging=False, otel_enabled=False, report_incidents=False,
                     rate_limit_per_minute=0)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return None
    named_agent = _env("AGENTICDOME_AGENT_ID")
    max_chars = config.max_input_chars if surface == "input" else config.max_output_chars
    max_chars = min(max_chars, 50_000) if max_chars > 0 else 50_000
    worker = threading.local()

    def _firewall(mode):
        if not hasattr(worker, "firewalls"):
            worker.firewalls = {}
        if mode not in worker.firewalls:
            client = AgenticDomeClient(api_base=config.api_base, api_key=config.api_key, tenant_id=config.tenant_id,
                                        timeout=config.timeout_s, max_retries=0)
            firewall_type = _ObserveFirewall if mode == "observe" else _InlineFirewall
            worker.firewalls[mode] = firewall_type(config, client=client)
        return worker.firewalls[mode]

    def policy_context(mode, metadata):
        return {**metadata, "sdk_surface": surface, "sdk_surface_mode": mode}

    def evaluate(payload, agent_id, session, metadata):
        firewall = _firewall("observe")
        check = firewall.screen_input if surface == "input" else firewall.sanitize_output
        asyncio.run(check(
            session_id=firewall._ctx_session_id({"session_id": session}), agent_id=agent_id,
            text=firewall._serialize_for_review(payload), policy_context=policy_context("observe", metadata),
        ))

    async def enforce(context, agent, value, **metadata):
        from agents.guardrail import GuardrailFunctionOutput

        payload = bounded_snapshot(value, max_chars, model_type=BaseModel)
        if payload is None:
            return GuardrailFunctionOutput(output_info=None, tripwire_triggered=False)
        firewall = _firewall("enforce")
        session = AgenticDomeOpenAIAgentsFirewall._explicit_session_id(context)
        agent_id = named_agent or agent.name
        text = firewall._serialize_for_review(payload)
        if surface == "input":
            try:
                await firewall.screen_input(
                    session_id=firewall._ctx_session_id({"session_id": session}), agent_id=agent_id,
                    text=text, policy_context=policy_context("enforce", metadata),
                )
            except OpenAIAgentsFirewallDenied as exc:
                return GuardrailFunctionOutput(output_info={"reason": str(exc)}, tripwire_triggered=True)
            return GuardrailFunctionOutput(output_info=None, tripwire_triggered=False)
        sanitized = await firewall.sanitize_output(
            session_id=firewall._ctx_session_id({"session_id": session}), agent_id=agent_id,
            text=text, policy_context=policy_context("enforce", metadata),
        )
        if surface == "tool_result":
            from agents.tool_guardrails import ToolGuardrailFunctionOutput

            if sanitized != text:
                return ToolGuardrailFunctionOutput.reject_content(
                    sanitized,
                    output_info={"reason": "AgenticDome reviewed the tool result."},
                )
            return ToolGuardrailFunctionOutput.allow()
        return GuardrailFunctionOutput(
            output_info=None if sanitized == text else {"sanitized_output": sanitized},
            tripwire_triggered=sanitized != text,
        )

    def enqueue(context, agent, value, **metadata):
        if _surface_mode(surface, approved=True) == "enforce":
            return enforce(context, agent, value, **metadata)
        payload = bounded_snapshot(value, max_chars, model_type=BaseModel)
        if payload is not None:
            session = AgenticDomeOpenAIAgentsFirewall._explicit_session_id(context)
            _observe_queue().submit(evaluate, payload, named_agent or agent.name, session, metadata)
        if surface == "tool_result":
            return None
        from agents.guardrail import GuardrailFunctionOutput

        return GuardrailFunctionOutput(output_info=None, tripwire_triggered=False)

    _observe_queue()
    return enqueue


def _attach_guardrail(module, surface, guardrail_type):
    from agents.guardrail import GuardrailFunctionOutput

    agent_class = getattr(module, "Agent", None)
    original = getattr(agent_class, "__post_init__", None)
    if not callable(original) or not callable(guardrail_type):
        return "entry_point_unavailable"
    guards = getattr(original, "__agenticdome_observe_guardrails__", None)
    if guards is None and (hasattr(original, "__wrapped__") or original.__module__ != module.__name__):
        return "entry_point_already_wrapped"
    if guards is not None and surface in guards:
        return None

    enqueue = _content_observer(surface)
    if enqueue is None:
        return "runtime_connection_missing"

    def observe(context, agent, value):
        return enqueue(context, agent, value)

    observe.__agenticdome_observe_guardrail__ = True
    options = {"run_in_parallel": False} if surface == "input" and hasattr(guardrail_type, "run_in_parallel") else {}
    guardrail = guardrail_type(guardrail_function=observe, name=f"agenticdome_observe_{surface}", **options)
    if guards is not None:
        guards[surface] = guardrail
        return None
    guards = {surface: guardrail}

    @functools.wraps(original)
    def configure(agent):
        original(agent)
        _record_agent(agent)
        for name, guard in tuple(guards.items()):
            attribute = f"{name}_guardrails"
            existing = getattr(agent, attribute)
            functions = [getattr(item, "guardrail_function", None) for item in existing]
            without_auto = [
                item for item, fn in zip(existing, functions)
                if not getattr(fn, "__agenticdome_observe_guardrail__", False)
            ]
            if any(getattr(fn, "__agenticdome_manual_surface__", None) == name for fn in functions):
                if len(without_auto) != len(existing):
                    setattr(agent, attribute, without_auto)
                _record_manual_surface(module.__name__, name)
            elif len(without_auto) == len(existing):
                setattr(agent, attribute, [*existing, guard])

    configure.__agenticdome_observe_guardrails__ = guards
    agent_class.__post_init__ = configure
    return None


async def _maybe_await(value):
    if inspect.isawaitable(value):
        return await value
    return value


def _record_agent(agent):
    from .specialists import observe as inventory
    inventory("framework", _env("AGENTICDOME_AGENT_ID") or _agent_name(agent, ""),
              _env("AGENTICDOME_PLATFORM") or "openai_agents_sdk")


def _agent_name(agent, fallback):
    return str(getattr(agent, "name", None) or getattr(agent, "id", None) or fallback)


class _AgenticDomeLifecycleHooks:
    def __init__(self, existing, enabled):
        self._existing = existing
        self._enabled = enabled
        self._worker = threading.local()
        self._config = replace(
            load_config(),
            fail_closed=True,
            retry_attempts=1,
            circuit_breaker_failures=0,
            redis_url="",
            audit_logging=False,
            otel_enabled=False,
            report_incidents=False,
            rate_limit_per_minute=0,
        )
        self._named_agent = _env("AGENTICDOME_AGENT_ID")

    def _firewall(self, surface, mode):
        attr = f"firewall_{surface}_{mode}"
        if not hasattr(self._worker, attr):
            client = AgenticDomeClient(
                api_base=self._config.api_base,
                api_key=self._config.api_key,
                tenant_id=self._config.tenant_id,
                timeout=self._config.timeout_s,
                max_retries=0,
            )
            firewall_type = _ObserveFirewall if mode == "observe" else _InlineFirewall
            setattr(self._worker, attr, firewall_type(self._config, client=client))
        return getattr(self._worker, attr)

    async def _delegate(self, name, *args):
        method = getattr(self._existing, name, None)
        if callable(method):
            return await _maybe_await(method(*args))
        return None

    async def on_start(self, context, agent):
        return await self._delegate("on_start", context, agent)

    async def on_end(self, context, agent, output):
        return await self._delegate("on_end", context, agent, output)

    async def on_tool_start(self, context, agent, tool):
        return await self._delegate("on_tool_start", context, agent, tool)

    async def on_tool_end(self, context, agent, tool, result):
        return await self._delegate("on_tool_end", context, agent, tool, result)

    async def on_llm_end(self, context, agent, response):
        return await self._delegate("on_llm_end", context, agent, response)

    async def on_llm_start(self, context, agent, system_prompt, input_items):
        if "model_call" in self._enabled:
            payload = bounded_snapshot(
                {"system_prompt": system_prompt, "input_items": input_items},
                min(self._config.max_input_chars, 50_000) if self._config.max_input_chars > 0 else 50_000,
                model_type=BaseModel,
            )
            if payload is not None:
                agent_id = self._named_agent or _agent_name(agent, "openai-agent")
                session = AgenticDomeOpenAIAgentsFirewall._explicit_session_id(context)
                if _surface_mode("model_call", approved=True) == "observe":
                    _observe_queue().submit(self._observe_model_call, payload, agent_id, session)
                else:
                    await self._check_model_call(payload, agent_id, session, "enforce")
        return await self._delegate("on_llm_start", context, agent, system_prompt, input_items)

    async def on_handoff(self, context, agent, source):
        if "handoff" in self._enabled:
            target_id = self._named_agent or _agent_name(agent, "openai-agent")
            source_id = _agent_name(source, "openai-source-agent")
            from .specialists import observe as inventory
            inventory("framework", target_id, _env("AGENTICDOME_PLATFORM") or "openai_agents_sdk", parent=source_id)
            session = AgenticDomeOpenAIAgentsFirewall._explicit_session_id(context)
            payload = {
                "source_agent_id": source_id,
                "target_agent_id": target_id,
                "handoff": f"{source_id} -> {target_id}",
            }
            if _surface_mode("handoff", approved=True) == "observe":
                _observe_queue().submit(self._observe_handoff, payload, source_id, target_id, session)
            else:
                await self._check_handoff(payload, source_id, target_id, session, "enforce")
        return await self._delegate("on_handoff", context, agent, source)

    def _observe_model_call(self, payload, agent_id, session):
        asyncio.run(self._check_model_call(payload, agent_id, session, "observe"))

    async def _check_model_call(self, payload, agent_id, session, mode):
        firewall = self._firewall("model_call", mode)
        await firewall.screen_input(
            session_id=firewall._ctx_session_id({"session_id": session}),
            agent_id=agent_id,
            text=firewall._serialize_for_review(payload),
            policy_context={"sdk_surface": "model_call", "sdk_surface_mode": mode},
        )

    def _observe_handoff(self, payload, source_id, target_id, session):
        asyncio.run(self._check_handoff(payload, source_id, target_id, session, "observe"))

    async def _check_handoff(self, payload, source_id, target_id, session, mode):
        firewall = self._firewall("handoff", mode)
        await firewall.authorize_manager_handoff(
            session_id=firewall._ctx_session_id({"session_id": session}),
            manager_agent_id=source_id,
            specialist_agent_id=target_id,
            tool_name=f"handoff:{target_id}",
            tool_args=payload,
            text=payload["handoff"],
            policy_context={"sdk_surface": "handoff", "sdk_surface_mode": mode},
        )


def _attach_agent_hook(module, surface):
    agent_class = getattr(module, "Agent", None)
    original = getattr(agent_class, "__post_init__", None)
    if not callable(original):
        return "entry_point_unavailable"
    install = getattr(original, "__agenticdome_lifecycle_hook_install__", None)
    if install is not None:
        return install(surface)
    if hasattr(original, "__wrapped__") and not getattr(original, "__agenticdome_observe_guardrails__", None):
        return "entry_point_already_wrapped"
    config = replace(load_config(), fail_closed=True, retry_attempts=1, circuit_breaker_failures=0)
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"

    enabled = {surface}

    def install(name):
        enabled.add(name)
        return None

    @functools.wraps(original)
    def configure(agent):
        original(agent)
        _record_agent(agent)
        existing = getattr(agent, "hooks", None)
        if isinstance(existing, _AgenticDomeLifecycleHooks):
            existing._enabled.update(enabled)
            return
        agent.hooks = _AgenticDomeLifecycleHooks(existing, enabled)

    configure.__agenticdome_lifecycle_hook_install__ = install
    guardrails = getattr(original, "__agenticdome_observe_guardrails__", None)
    if guardrails is not None:
        configure.__agenticdome_observe_guardrails__ = guardrails
    agent_class.__post_init__ = configure
    if surface in {"model_call", "handoff"} and _surface_mode(surface) == "observe":
        _observe_queue()
    return None


def attach_tool_result(module):
    tool_class = getattr(module, "FunctionTool", None)
    guardrail_type = getattr(module, "ToolOutputGuardrail", None)
    original = getattr(tool_class, "__post_init__", None)
    if not callable(original) or not callable(guardrail_type) or not hasattr(tool_class, "tool_output_guardrails"):
        return "entry_point_unavailable"
    if getattr(original, "__agenticdome_observe_tool_result__", False):
        return None
    if hasattr(original, "__wrapped__"):
        return "entry_point_already_wrapped"

    enqueue = _content_observer("tool_result")
    if enqueue is None:
        return "runtime_connection_missing"

    def observe(data):
        from agents.tool_guardrails import ToolGuardrailFunctionOutput

        context = data.context
        verdict = enqueue(context, data.agent, data.output, tool_name=context.tool_name, tool_call_id=context.tool_call_id)
        if verdict is not None:
            return verdict
        return ToolGuardrailFunctionOutput.allow()

    observe.__agenticdome_observe_guardrail__ = True
    guardrail = guardrail_type(guardrail_function=observe, name="agenticdome_observe_tool_result")

    @functools.wraps(original)
    def configure(tool):
        original(tool)
        existing = tool.tool_output_guardrails or ()
        application_guards = [
            guard for guard in existing
            if not getattr(getattr(guard, "guardrail_function", None), "__agenticdome_observe_guardrail__", False)
        ]
        if getattr(tool.on_invoke_tool, "__agenticdome_manual_tool_result__", False):
            if len(application_guards) != len(existing):
                tool.tool_output_guardrails = application_guards
            _record_manual_surface(module.__name__, "tool_result")
        elif len(application_guards) == len(existing):
            tool.tool_output_guardrails = [*existing, guardrail]

    configure.__agenticdome_observe_tool_result__ = True
    tool_class.__post_init__ = configure
    return None


def _context_for_arguments(context, arguments, admitted):
    """Keep the invoker's structured views consistent with the reviewed JSON."""
    reviewed = copy(context)
    reviewed.tool_arguments = arguments
    if getattr(context, "tool_call", None) is not None:
        model_copy = getattr(context.tool_call, "model_copy", None)
        if not callable(model_copy):
            raise OpenAIAgentsFirewallDenied("AgenticDome could not replace the function tool arguments safely.")
        reviewed.tool_call = model_copy(update={"arguments": arguments})
    if getattr(context, "tool_input", None) is not None:
        if not isinstance(context.tool_input, dict):
            raise OpenAIAgentsFirewallDenied("AgenticDome could not replace structured function tool input safely.")
        reviewed.tool_input = admitted
    return reviewed


def attach(module):
    invoke_name = next((name for name in _INVOKE_CANDIDATES if getattr(module, name, None) is not None), None)
    if invoke_name is None:
        return "entry_point_unavailable"
    original = getattr(module, invoke_name)
    if not inspect.iscoroutinefunction(original):
        return "entry_point_unavailable"
    if getattr(original, "__agenticdome_auto__", False):
        return None
    if hasattr(original, "__wrapped__"):
        return "entry_point_already_wrapped"
    signature = inspect.signature(original)
    if tuple(signature.parameters) != ("function_tool", "context", "arguments"):
        return "unsupported_entry_point_signature"
    runner = sys.modules.get(_RUNNER)
    runner_invoke = getattr(runner, invoke_name, original)
    if runner_invoke is not original:
        return "runner_entry_point_already_wrapped"

    config = replace(
        load_config(),
        fail_closed=_env_bool("AGENTICDOME_FAIL_CLOSED", False),
        retry_attempts=1,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key, config.tenant_id):
        return "runtime_connection_missing"
    firewall = _ToolFirewall(config)
    owner_pid = os.getpid()

    @functools.wraps(original)
    async def guarded(*, function_tool, context, arguments):
        nonlocal firewall, owner_pid
        if getattr(function_tool.on_invoke_tool, "__agenticdome_manual_tool__", False):
            return await original(function_tool=function_tool, context=context, arguments=arguments)

        try:
            raw = json.loads(arguments or "{}")
        except (TypeError, ValueError):
            raise OpenAIAgentsFirewallDenied("AgenticDome requires valid JSON function tool arguments.") from None
        if not isinstance(raw, dict):
            raise OpenAIAgentsFirewallDenied("AgenticDome requires a JSON object for function tool arguments.")

        pid = os.getpid()
        canary_client = getattr(context, "agenticdome_canary_client", None)
        if canary_client is not None:
            active_firewall = _CanaryToolFirewall(config, client=canary_client, token_store=None)
        elif owner_pid != pid:
            firewall = _ToolFirewall(config)
            owner_pid = pid
            _publish_worker_report()
            active_firewall = firewall
        else:
            active_firewall = firewall
        agent_id = _env("AGENTICDOME_AGENT_ID") or active_firewall._ctx_agent_id(context)
        extra_policy = getattr(context, "agenticdome_policy_context", None)
        decision = await active_firewall.authorize_direct_tool_call(
            session_id=active_firewall._ctx_session_id(context),
            agent_id=agent_id,
            source_agent_id=active_firewall._ctx_source_agent_id(context),
            tool_name=active_firewall._safe_str(getattr(function_tool, "qualified_name", None) or function_tool.name),
            tool_args=raw,
            text="OpenAI Agents function tool call",
            tool_schema=function_tool.params_json_schema,
            policy_context=extra_policy if isinstance(extra_policy, dict) else None,
            workload_uuid=getattr(context, "workload_uuid", None),
        )
        verdict = active_firewall._verdict(decision)
        result = active_firewall._extract_result(decision)
        sanitized = result.get("sanitized_tool_args")
        if verdict not in {"ALLOWED", "REDACTED"} or (verdict == "REDACTED" and not isinstance(sanitized, dict)):
            raise OpenAIAgentsFirewallDenied("AgenticDome denied the function tool call.")
        admitted = active_firewall._strip_private_args(sanitized if isinstance(sanitized, dict) else raw)
        if admitted == raw:
            return await original(function_tool=function_tool, context=context, arguments=arguments)

        replacement = json.dumps(admitted, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        reviewed_context = _context_for_arguments(context, replacement, admitted)
        try:
            return await original(function_tool=function_tool, context=reviewed_context, arguments=replacement)
        finally:
            if hasattr(reviewed_context, "_custom_data"):
                context._custom_data = reviewed_context._custom_data

    guarded.__agenticdome_auto__ = True
    guarded.__agenticdome_invoke_name__ = invoke_name
    setattr(module, invoke_name, guarded)
    if runner is not None and getattr(runner, invoke_name, None) is original:
        setattr(runner, invoke_name, guarded)
    return None


def canary_dispatcher(module, target=None):
    invoke_name = None
    guarded = None
    for candidate in _INVOKE_CANDIDATES:
        current = getattr(module, candidate, None)
        if callable(current) and getattr(current, "__agenticdome_auto__", False):
            guarded = current
            invoke_name = getattr(current, "__agenticdome_invoke_name__", candidate)
            break
    if not callable(guarded) or not getattr(guarded, "__agenticdome_auto__", False):
        return None

    framework_path = f"{module.__name__}.{invoke_name}"

    def dispatch(*, tool_name, tool_args, agent_id, session_id, request_purpose, policy_context, handler, client, workload_uuid=None):
        del request_purpose

        async def on_invoke_tool(context, arguments):
            del context, arguments
            result = handler()
            if inspect.isawaitable(result):
                return await result
            return result

        async def run():
            tool_options = dict(
                name=tool_name,
                description="Inert AgenticDome startup canary",
                params_json_schema={"type": "object"},
                on_invoke_tool=on_invoke_tool,
            )
            tool_type = getattr(module, "FunctionTool", None)
            function_tool = (
                tool_type(**tool_options)
                if tool_type is not None
                else SimpleNamespace(**tool_options, timeout_seconds=None)
            )
            context = SimpleNamespace(
                agent=SimpleNamespace(name=agent_id),
                session_id=session_id,
                source_agent_id=agent_id,
                agenticdome_canary_client=client,
                agenticdome_policy_context=dict(policy_context or {}),
                workload_uuid=workload_uuid,
            )
            try:
                result = await guarded(
                    function_tool=function_tool,
                    context=context,
                    arguments=json.dumps(dict(tool_args), separators=(",", ":"), ensure_ascii=False, allow_nan=False),
                )
                return getattr(result, "output", result)
            except OpenAIAgentsFirewallDenied as exc:
                from .generic_python import AgenticDomeActionDenied

                raise AgenticDomeActionDenied("AgenticDome blocked OpenAI Agents canary tool") from exc

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(run())
        raise RuntimeError("OpenAI Agents canary dispatcher requires a synchronous startup context")

    return framework_path, dispatch
