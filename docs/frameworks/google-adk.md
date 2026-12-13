# Google ADK integration

Register AgenticDome callbacks when constructing each `LlmAgent`, attach them to
an existing agent, or register the plugin helper centrally. Explicitly secure
local tools that can cause a side effect.

## Try it without an account

```bash
pip install "agenticdome-python-sdk[google-adk]"
export AGENTICDOME_MODE=local_sim
agenticdome-demo --framework google-adk --scenario both
```

**Demo scope:** this command evaluates two fixed inputs with a deterministic,
bundled public baseline. It does not contact AgenticDome, load tenant policy,
execute tools, or instantiate Google ADK. The framework option is a label and
guide selector, not a Google ADK integration test.

## Attach in production

Configure the assigned runtime first:

```bash
unset AGENTICDOME_MODE
agenticdome connect --workload-name "<workload-name>"   # once, in the workload folder
export AGENTICDOME_API_BASE="https://your-assigned-sidecar.example.com"
export AGENTICDOME_TENANT_ID="your-tenant-id"
export AGENTICDOME_API_KEY="<runtime-sdk-key-from-your-secret-manager>"
# Keyless alternative on Kubernetes, Lambda, Cloud Run or Azure: an approved
# workload federation rule (platform rollout) replaces AGENTICDOME_API_KEY.
```

Run `agenticdome-demo --framework google-adk --scenario both --live` to obtain
real tenant-engine decisions for those fixed inputs. That checks the assigned
sidecar, not Google ADK attachment; the code below attaches the adapter to the
real application boundary.

For managed service, the API base is assigned in the selected supported
geographic region, subject to availability. A contracted Sovereign runtime is
inside the customer-controlled environment. Normal SDK calls do not require
customer-managed Redis; see [runtime location and Redis responsibilities](../runtime-deployment.md).

Pass the application-owned model into the same factory that constructs every
protected ADK agent:

```python
from typing import Any

from google.adk.agents import LlmAgent
from agenticdome_sdk.google_adk import AgenticDomeGoogleADKFirewall

def build_secured_agent(*, model: Any) -> LlmAgent:
    firewall = AgenticDomeGoogleADKFirewall()
    return LlmAgent(
        name="support-agent",
        model=model,
        instruction="Help support users safely.",
        **firewall.build_callback_kwargs(),
    )
```

Use `install_on_agent(...)` for an existing agent, `create_plugin()` for
central registration and `wrap_tool_handler(...)`/`secure_tool(...)` for local
tools. Prefer async callbacks in async ADK runtimes.

See the [Google ADK API guide](../../README.md#google-adk) for callbacks,
plugins, tools, handoffs, schema validation and streaming examples.

## Launch checks

- Every production agent receives callbacks from the central factory.
- Tool handlers use sanitized arguments before local execution.
- Stable ADK session/run/trace identifiers are available to every callback.
- Google Cloud principal and project context is passed when authenticated.
- Delegation across workers uses shared, one-time verification state.

Configuration alone does not register ADK callbacks, and remote tools remain
outside the local process boundary.
