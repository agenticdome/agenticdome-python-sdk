# LlamaIndex integration

Protect both sides of a RAG application: query/tool execution and the retrieved
or synthesized content that is inserted into model context or returned to a
caller.

## Try it without an account

```bash
pip install "agenticdome-python-sdk[llamaindex]"
export AGENTICDOME_MODE=local_sim
agenticdome-demo --framework llamaindex --scenario both
```

**Demo scope:** this command evaluates two fixed inputs with a deterministic,
bundled public baseline. It does not contact AgenticDome, load tenant policy,
execute tools, or instantiate LlamaIndex. The framework option is a label and
guide selector, not a LlamaIndex integration test.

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

Run `agenticdome-demo --framework llamaindex --scenario both --live` to obtain
real tenant-engine decisions for those fixed inputs. That checks the assigned
sidecar, not LlamaIndex attachment; the code below attaches the adapter to the
real application boundary.

For managed service, the API base is assigned in the selected supported
geographic region, subject to availability. A contracted Sovereign runtime is
inside the customer-controlled environment. Normal SDK calls do not require
customer-managed Redis; see [runtime location and Redis responsibilities](../runtime-deployment.md).

Pass the application-owned lookup function and query engine into the assembly
function instead of relying on undeclared example globals:

```python
from typing import Any, Callable, Tuple

from agenticdome_sdk.llamaindex import AgenticDomeLlamaIndexFirewall

def build_secured_rag(
    *,
    lookup_customer: Callable[..., Any],
    query_engine: Any,
) -> Tuple[Any, Any]:
    firewall = AgenticDomeLlamaIndexFirewall()
    secure_lookup = firewall.to_function_tool(
        lookup_customer,
        tool_name="crm.customer.read",
        tool_platform="crm",
        agent_id="support-agent",
        session_id="stable-session-id",
    )
    secure_query_engine = firewall.wrap_query_engine(
        query_engine,
        agent_id="support-agent",
        session_id="stable-session-id",
    )
    return secure_lookup, secure_query_engine
```

Also wrap retrievers or install the node postprocessor before retrieved text is
placed into a prompt. Callback handlers add visibility but do not replace hard
tool/query wrappers.

See the [LlamaIndex API guide](../../README.md#llamaindex) for FunctionTool,
query, retrieval, node postprocessor, callback and delegation examples.

## Launch checks

- Every side-effecting FunctionTool is created from a secured callable.
- Query engines invoked directly are wrapped or called through `run_query_securely()`.
- Retrieved nodes are sanitized before model-context assembly.
- Final synthesized output is reviewed before return or storage.
- Callback visibility is not treated as the sole execution control.

Provider-native and remote tools require protection at their local request and
response boundary.
