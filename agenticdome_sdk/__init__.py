"""Public SDK imports, loaded when a workload uses them."""

from importlib import import_module

# Startup reports are size-bounded and repeated custom tool bindings are coalesced.
BOUNDED_STARTUP_REPORTS = True

_EXPORTS = {
    "OwnershipGuard": ".ownership",
    "OwnershipDenied": ".ownership",
    "ResourceRule": ".ownership",
    "AgenticDomeClient": ".client",
    "AgenticDomeError": ".client",
    "AgenticDomeHTTPError": ".client",
    "ApprovalRequired": ".client",
    "IDENTITY_CONTEXT_VERSION": ".identity",
    "canonicalize_identity_context": ".identity",
    "enrich_policy_context": ".identity",
    "create_dpop_proof": ".proof",
    "generate_rsa_proof_key": ".proof",
    "jwk_thumbprint": ".proof",
    "LIVE_MODE": "._mode",
    "LOCAL_SIM_MODE": "._mode",
    "is_local_sim_mode": "._mode",
    "resolve_mode": "._mode",
    "VerifiedActionContext": ".lifecycle",
    "VerifiedActionDenied": ".lifecycle",
    "VerifiedActionReporter": ".lifecycle",
    "verified_action": ".lifecycle",
    "ExecutionSpy": ".action_path_proof",
    "CANARY_TOOL_NAME": ".canary",
    "run_first_block_canary": ".canary",
    "verify_canary_proof": ".canary",
    "AgenticDomeActionDenied": ".generic_python",
    "guarded_tool_executor": ".generic_python",
    "protect": ".auto",
    "tool": ".generic_python",
}
__all__ = list(_EXPORTS)


def __getattr__(name):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(_EXPORTS[name], __name__)
    value = getattr(module, "guarded_tool_executor" if name == "tool" else name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))
