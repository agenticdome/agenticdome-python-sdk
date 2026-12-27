# Custom Python integration

Use the core client when your application owns the runtime loop: API handlers,
Celery workers, routers, bespoke agents, tool executors or custom gateways.
Make the policy check part of the same function that owns execution.

## Try it without an account

```bash
pip install agenticdome-python-sdk
export AGENTICDOME_MODE=local_sim
agenticdome-demo --framework custom-python --scenario both
```

**Demo scope:** this command evaluates two fixed inputs with a deterministic,
bundled public baseline. It does not contact AgenticDome, load tenant policy,
or execute either example tool. The framework option labels this core-client
example; it is not a live application integration test.

## Attach in production

Configure the assigned runtime first. The executor remains application-owned:

```bash
unset AGENTICDOME_MODE
agenticdome connect --workload-name "<workload-name>"   # once, in the workload folder
export AGENTICDOME_API_BASE="https://your-assigned-sidecar.example.com"
export AGENTICDOME_TENANT_ID="your-tenant-id"
export AGENTICDOME_API_KEY="<runtime-sdk-key-from-your-secret-manager>"
# Keyless alternative on Kubernetes, Lambda, Cloud Run or Azure: an approved
# workload federation rule (platform rollout) replaces AGENTICDOME_API_KEY.
```

Run `agenticdome-demo --framework custom-python --scenario both --live` to
obtain real tenant-engine decisions for those fixed inputs. That checks the
assigned sidecar; the code below is what places the client at the application's
real execution boundary.

For managed service, the API base is assigned in the selected supported
geographic region, subject to availability. A contracted Sovereign runtime is
inside the customer-controlled environment. Normal SDK calls do not require
customer-managed Redis; see [runtime location and Redis responsibilities](../runtime-deployment.md).

If your application has one explicit tool dispatcher, the guided preview can
propose this small, reviewable edit instead of asking you to hand-write the
authorization call:

```python
from agenticdome_sdk.generic_python import guarded_tool_executor

from agenticdome_sdk import AgenticDomeClient

client = AgenticDomeClient(mode="live", execution_broker_mode="enforce")

@guarded_tool_executor(client=client)
def execute_tool(tool_name, tool_args, agent_id, session_id, registered_tools):
    action = registered_tools[tool_name]
    return action(**tool_args)
```

The decorator requires those four named parameters, checks the assigned
runtime before entering the function body, refuses blocked/unknown decisions,
refuses offline simulation for a real action, and substitutes returned
sanitized arguments. Both synchronous and asynchronous
dispatchers are supported. The application must obtain `agent_id` and
`session_id` from trusted request/session context—not from untrusted prompt
text—and route every tool through the decorated function. Output review,
delegated-token verification, and executors outside this dispatcher remain
separate work. If the CLI cannot identify this exact pattern, it leaves the
source unchanged and gives you the manual core-client pattern below.

```python
from typing import Any, Callable, Dict

from agenticdome_sdk import AgenticDomeClient

def secured_customer_lookup(
    *,
    customer_id: str,
    execute_customer_lookup: Callable[[str], Any],
) -> Dict[str, Any]:
    client = AgenticDomeClient(mode="live", execution_broker_mode="enforce")
    decision = client.guardrail_validate(
        text="Support agent requests a customer lookup.",
        agent_id="support-agent",
        session_id="stable-session-id",
        direction="outbound",
        platform="python",
        tool_name="crm.customer.read",
        tool_args={"customer_id": customer_id},
    )

    if decision.get("verdict") != "ALLOWED":
        raise PermissionError("Action unavailable or denied")
    for field in ("sanitized_tool_args", "sanitized_args"):
        if field in decision and decision[field] != {"customer_id": customer_id}:
            raise PermissionError("Review and authorise the replacement before execution")
    raw_output = execute_customer_lookup(customer_id)
    return client.mesh_validate(
        agent_id="support-agent",
        session_id="stable-session-id",
        direction="output",
        platform="python",
        text=str(raw_output),
    )
```

Use the A2A authorization and verification methods when a manager delegates a
sensitive tool to another agent. For high-impact outbound HTTP execution, use
the documented broker receipt and enforcement headers at the last responsible
moment.

See the [core client API guide](../../README.md#core-sdk-client-custom-runtimes)
for prompt, tool, A2A, DLP, incident and brokered-execution examples.

## Test a deployed dispatcher

A startup sample checks its own route. For a custom dispatcher use Connect → SDK →
Step 6 to download `agenticdome_check.py`. Integrate its async adapter once with
two synthetic inputs for the same tool and replace only the final side effect.
Run the pair after deployment and require one allowed invocation, zero denied
invocations and matching tenant receipts. A timeout, missing permit or SDK
exception alone cannot prove a policy denial. An early screening block does
not demonstrate denial at the execution broker. This diagnostic does not
promote a release or add to operational enforcement counts.

## Launch checks

- The real function is unreachable before an allowed decision.
- Sanitized arguments/text replace originals when returned.
- Output is reviewed before return, storage, logging or planner reuse.
- Delegation authorization is verified at the target execution boundary.
- Fail-closed behavior is tested against an unavailable sidecar.

A check performed in an unrelated helper does not protect another raw executor
path. Keep the decision and execution boundary structurally adjacent.
