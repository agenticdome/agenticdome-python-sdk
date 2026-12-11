# AgenticDome Python framework integration guides

Choose the runtime that owns your agent, graph, tool or gateway boundary. Each
guide uses the same production contract: install the matching SDK extra, use
browser-approved workload login or workload federation, start with
`agenticdome run -- <your existing command>`, review the startup hook report,
and then prove both an allowed and blocked real path. Manual adapter code below
is the reviewed fallback when automatic hooks do not own the boundary.

| Integration | Guide | Primary protected boundary |
| --- | --- | --- |
| CrewAI | [CrewAI](crewai.md) | Crew bootstrap, LLM/tool hooks and local tools |
| PydanticAI | [PydanticAI](pydanticai.md) | Agent hooks and decorated tools |
| LangGraph / LangChain | [LangGraph](langgraph.md) | Graph nodes, transitions and tool nodes |
| Microsoft Agent Framework | [Microsoft Agent Framework](microsoft-agent-framework.md) | Agent run, middleware and function tools |
| Microsoft AutoGen | [AutoGen](autogen.md) | Team/Core message and tool execution |
| Microsoft AI Foundry | [Microsoft AI Foundry](microsoft-ai-foundry.md) | Client/run boundary and local tool executor |
| OpenAI Agents SDK | [OpenAI Agents SDK](openai-agents.md) | Runner guardrails and function tools |
| Anthropic Claude Agent SDK | [Claude Agent SDK](claude-agent-sdk.md) | Options hooks, query/client and SDK tools |
| Hugging Face smolagents | [smolagents](smolagents.md) | Agent run, generated code and native tools |
| Agno | [Agno](agno.md) | Agent/Team hooks, tools and returned content |
| Google ADK | [Google ADK](google-adk.md) | Agent callbacks and local tools |
| LlamaIndex | [LlamaIndex](llamaindex.md) | Query, retrieval and FunctionTool boundaries |
| AWS Bedrock | [AWS Bedrock](aws-bedrock.md) | boto3 calls, tool use and action groups |
| MCP host / gateway | [MCP](../mcp-integration.md) | JSON-RPC forwarding and returned content |
| Custom Python | [Custom Python](custom-python.md) | Application-owned prompt/tool/output boundary |

## Shared keyless-first path

1. Install the matching package extra.
2. Run `AGENTICDOME_MODE=local_sim` with one allowed and one blocked fixed
   scenario to understand the SDK decision flow. This deterministic offline
   demo does not import or execute the selected framework and is not runtime
   assurance evidence.
3. Use browser-approved workload login or an approved federation rule:
   `agenticdome login --scope workload:login --workload <workload-uuid>`.
4. Start the workload through `agenticdome run -- <your existing command>` and
   review the startup hook report. Plain custom Python tools still need the
   reviewed decorator or a Gateway route.
5. Prove safe, blocked, redacted and sidecar-unavailable behavior on the real
   framework path before production, then run SDK Assurance and Performance
   Smoke.

Runtime/SDK API keys remain a legacy fallback for clients that cannot use
browser-approved login or workload federation. A copied key is credential evidence
only; it does not prove attachment, runtime decisions or enforcement.

For managed service, AgenticDome assigns the runtime in the customer's selected
supported geographic region, subject to availability. Under a Sovereign
deployment, the runtime is placed inside the contracted customer-controlled
VPC, cloud, or on-premises boundary. Normal SDK use does not require customers
to install Redis; Redis is optional only for Python delegation state that must
cross application processes, workers, or pods. See
[Runtime location and Redis responsibilities](../runtime-deployment.md).

The offline simulator proves core SDK control flow, not framework attachment or
tenant enforcement. The `--framework` option labels the fixed demo payload and
selects the relevant guidance; it does not instantiate that framework. Adding
`--live` sends those same inputs to the assigned sidecar and proves the real
engine decision path, but application-level framework attachment must still be
tested at the actual prompt, tool, delegation, and output boundaries. The
public SDK does not expose AgenticDome policy algorithms, private threat
signatures, decision-token formats or control-plane internals.

Use the [production integration playbook](../../examples/PRODUCTION_INTEGRATION.md)
for the cross-framework handoff checklist and the
[performance evidence guide](../performance-evidence.md) when publishing
latency or throughput results.
