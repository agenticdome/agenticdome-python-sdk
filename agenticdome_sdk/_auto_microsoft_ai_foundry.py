"""Attach Microsoft AI Foundry middleware to newly constructed clients."""

from __future__ import annotations

import functools
import os
from dataclasses import replace
from typing import Any

from ._mode import credentials_or_local_sim
from .auto import _publish_worker_report, _record_manual_surface
from .microsoft_ai_foundry import AgenticDomeMicrosoftAIFoundryFirewall, load_config

_STATE_ATTR = "__agenticdome_auto_surfaces__"
_ATTR_NAME = "agenticdome_middleware"


def attach_input(module):
    return _attach(module, "input")


def attach_tool_call(module):
    return _attach(module, "tool_call")


def attach_tool_result(module):
    return _attach(module, "tool_result")


def attach_output(module):
    return _attach(module, "output")


def _attach(module, surface: str):
    client_class = getattr(module, "AIProjectClient", None)
    original = getattr(client_class, "__init__", None)
    if not callable(original):
        return "entry_point_unavailable"
    state = getattr(original, _STATE_ATTR, None)
    if isinstance(state, set):
        state.add(surface)
        return None
    if hasattr(original, "__wrapped__") or not str(getattr(original, "__module__", "")).startswith(
        ("azure.ai.projects", "azure.ai.projects.")
    ):
        return "entry_point_already_wrapped"

    config = replace(
        load_config(),
        fail_closed=False,
        retry_attempts=1,
        circuit_breaker_failures=0,
        redis_url="",
        audit_logging=False,
        otel_enabled=False,
        report_incidents=False,
        block_on_sensitive_output=False,
    )
    if not credentials_or_local_sim(config.api_base, config.api_key or config.bearer_token, config.tenant_id):
        return "runtime_connection_missing"

    owner_pid = os.getpid()
    firewall = AgenticDomeMicrosoftAIFoundryFirewall(config=config)
    surfaces = {surface}

    @functools.wraps(original)
    def guarded(self, *args, **kwargs):
        nonlocal firewall, owner_pid
        pid = os.getpid()
        if owner_pid != pid:
            firewall = AgenticDomeMicrosoftAIFoundryFirewall(config=config)
            owner_pid = pid
            _publish_worker_report()
        result = original(self, *args, **kwargs)
        if _has_manual_middleware(getattr(self, _ATTR_NAME, None)):
            for name in tuple(surfaces):
                _record_manual_surface(module.__name__, name)
            return result
        firewall.install_on_client(self, attr_name=_ATTR_NAME)
        return result

    setattr(guarded, _STATE_ATTR, surfaces)
    guarded.__agenticdome_auto__ = True
    client_class.__init__ = guarded
    return None


def _has_manual_middleware(value: Any) -> bool:
    if value is None:
        return False
    values = value if isinstance(value, list) else [value]
    return any(
        isinstance(item, AgenticDomeMicrosoftAIFoundryFirewall)
        or item.__class__.__module__ == "agenticdome_sdk.microsoft_ai_foundry"
        for item in values
    )
