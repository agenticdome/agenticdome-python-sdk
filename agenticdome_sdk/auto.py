"""Attach version-checked SDK hooks without importing optional frameworks."""

from __future__ import annotations

import importlib.metadata
import inspect
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from time import time
from types import ModuleType

from . import _hook_status, _startup_report
from .hook_catalog import FRAMEWORK_HOOK_CATALOG, version_satisfies_certification


@dataclass(frozen=True)
class _Target:
    framework: str
    package: str
    entry_point: str
    adapter: str
    surface: str = "tool_call"
    installer: str = "attach"
    additional: tuple[tuple[str, str, str], ...] = ()
    not_available: tuple[tuple[str, str, str], ...] = ()

    def hooks(self):
        return ((self.surface, self.entry_point, self.installer), *self.additional)

    def unavailable(self):
        return self.not_available


_TARGETS = {
    "mcp.client.session": _Target(
        "mcp", "mcp", "ClientSession.call_tool", "._auto_mcp",
        additional=(("tool_result", "ClientSession.call_tool", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "ClientSession.call_tool (raw MCP client boundary)",
                "The raw MCP client only sends a selected tool call to a server; it does not own the user's "
                "upstream prompt. Use an MCP host or agent-framework input hook for prompt ingress checks.",
            ),
            (
                "model_call",
                "ClientSession.call_tool (raw MCP client boundary)",
                "The raw MCP client does not call an LLM or assemble model context.",
            ),
            (
                "handoff",
                "ClientSession.call_tool (raw MCP client boundary)",
                "The raw MCP client transport has no native agent delegation or graph-transition event.",
            ),
            (
                "retrieval",
                "ClientSession.call_tool (raw MCP client boundary)",
                "The raw MCP client receives tool responses, but it has no separate native retrieval lifecycle "
                "event for RAG documents.",
            ),
            (
                "output",
                "ClientSession.call_tool (raw MCP client boundary)",
                "The raw MCP client returns a tool result to the application; it does not own the agent's final "
                "response leaving the workload.",
            ),
        ),
    ),
    "mcp.server.fastmcp.tools.base": _Target(
        "mcp", "mcp", "Tool.run", "._auto_fastmcp",
        additional=(("tool_result", "Tool.run", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "Tool.run (FastMCP server tool handler boundary)",
                "The FastMCP server tool handler receives a validated tool invocation; it does not own the user's "
                "upstream prompt. Use an MCP host or agent-framework input hook for prompt ingress checks.",
            ),
            (
                "model_call",
                "Tool.run (FastMCP server tool handler boundary)",
                "The FastMCP server tool handler does not call an LLM or assemble model context.",
            ),
            (
                "handoff",
                "Tool.run (FastMCP server tool handler boundary)",
                "The FastMCP server tool handler has no native agent delegation or graph-transition event.",
            ),
            (
                "retrieval",
                "Tool.run (FastMCP server tool handler boundary)",
                "The FastMCP server tool handler executes one selected tool; it has no separate native retrieval "
                "lifecycle event for RAG documents.",
            ),
            (
                "output",
                "Tool.run (FastMCP server tool handler boundary)",
                "The FastMCP server tool handler returns a tool result to its caller; it does not own the agent's "
                "final response leaving the workload.",
            ),
        ),
    ),
    "langgraph.prebuilt.tool_node": _Target(
        "langgraph", "langgraph", "ToolNode (sync and async tool wrappers)", "._auto_langgraph",
        additional=(("tool_result", "ToolNode (completed tool message)", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "ToolNode (native tool execution boundary)",
                "LangGraph's ToolNode receives an already selected tool call; it does not own the user's upstream "
                "prompt. Use the LangGraph input node or LangChain middleware integration for prompt ingress checks.",
            ),
            (
                "model_call",
                "ToolNode (native tool execution boundary)",
                "LangGraph's ToolNode does not call an LLM or assemble model context at this boundary.",
            ),
            (
                "handoff",
                "ToolNode (native tool execution boundary)",
                "LangGraph's ToolNode has no native graph-transition or agent-delegation event. Use the transition "
                "node integration for handoff authorization.",
            ),
            (
                "retrieval",
                "ToolNode (native tool execution boundary)",
                "LangGraph's ToolNode executes tools but has no separate native retriever completion lifecycle event.",
            ),
            (
                "output",
                "ToolNode (native tool execution boundary)",
                "LangGraph's ToolNode returns a tool message to the graph; it does not own the agent's final response "
                "leaving the workload.",
            ),
        ),
    ),
    "langgraph.pregel.main": _Target(
        "langgraph", "langgraph", "Pregel.invoke/ainvoke graph boundary", "._auto_langgraph",
        surface="input", installer="attach_graph_input",
        additional=(("output", "Pregel.invoke/ainvoke graph boundary", "attach_graph_output"),),
        not_available=(
            (
                "model_call",
                "Pregel.invoke/ainvoke graph boundary",
                "LangGraph's compiled graph invocation boundary owns graph input and final graph output, but it "
                "does not expose each underlying LLM request before it is sent.",
            ),
            (
                "tool_call",
                "Pregel.invoke/ainvoke graph boundary",
                "LangGraph's compiled graph invocation boundary does not execute selected tools directly. Tool "
                "execution is owned by the native ToolNode boundary.",
            ),
            (
                "tool_result",
                "Pregel.invoke/ainvoke graph boundary",
                "LangGraph's compiled graph invocation boundary returns the final graph result. Native tool result "
                "observation is owned by the ToolNode completed-tool-message boundary.",
            ),
            (
                "handoff",
                "Pregel.invoke/ainvoke graph boundary",
                "The installed LangGraph compiled graph boundary has no separate native handoff authorization event.",
            ),
            (
                "retrieval",
                "Pregel.invoke/ainvoke graph boundary",
                "The installed LangGraph compiled graph boundary has no separate native retriever completion event.",
            ),
        ),
    ),
    "agents.tool": _Target(
        "openai-agents", "openai-agents", "FunctionTool native invocation", "._auto_openai_agents",
        additional=(("tool_result", "FunctionTool.tool_output_guardrails", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "FunctionTool native invocation (native function-tool boundary)",
                "OpenAI Agents' native function-tool boundary receives an already selected tool call; it does not "
                "own the user's upstream prompt. Use the Agent input guardrail boundary for prompt ingress checks.",
            ),
            (
                "model_call",
                "FunctionTool native invocation (native function-tool boundary)",
                "OpenAI Agents' native function-tool boundary executes a selected function tool; it does not own "
                "individual model requests or assembled model context.",
            ),
            (
                "handoff",
                "FunctionTool native invocation (native function-tool boundary)",
                "OpenAI Agents' native function-tool boundary has no native handoff authorization event.",
            ),
            (
                "retrieval",
                "FunctionTool native invocation (native function-tool boundary)",
                "OpenAI Agents' native function-tool boundary has no separate native retriever completion event.",
            ),
            (
                "output",
                "FunctionTool native invocation (native function-tool boundary)",
                "OpenAI Agents' native function-tool boundary returns a tool result to the runner; it does not own "
                "the agent's final response leaving the workload. Use the Agent output guardrail boundary for final "
                "output checks.",
            ),
        ),
    ),
    "agents.agent": _Target(
        "openai-agents", "openai-agents", "Agent.input_guardrails", "._auto_openai_agents",
        surface="input", installer="attach_input",
        additional=(
            ("output", "Agent.output_guardrails", "attach_output"),
            ("model_call", "Agent.hooks.on_llm_start", "attach_model_call"),
            ("handoff", "Agent.hooks.on_handoff", "attach_handoff"),
        ),
        not_available=(
            (
                "tool_result",
                "Agent input/output guardrail boundary",
                "OpenAI Agents exposes tool results on FunctionTool.tool_output_guardrails, not on the Agent "
                "input/output guardrail boundary.",
            ),
            (
                "retrieval",
                "Agent input/output guardrail boundary",
                "OpenAI Agents' Agent guardrails have no separate native retriever completion event for RAG content.",
            ),
        ),
    ),
    "pydantic_ai": _Target(
        "pydanticai", "pydantic-ai", "toolsets.function.FunctionToolset.call_tool", "._auto_pydantic",
        additional=(
            ("input", "Agent.capabilities.before_run", "attach_input"),
            ("model_call", "Agent.capabilities.before_model_request", "attach_model_call"),
            ("tool_result", "Agent.capabilities.after_tool_execute", "attach_tool_result"),
            ("output", "Agent.capabilities.after_run", "attach_output"),
        ),
        not_available=(
            (
                "handoff",
                "Agent capabilities / FunctionToolset.call_tool",
                "PydanticAI's native capability hooks expose run, model, tool and output lifecycle events, but no "
                "separate agent handoff or delegation event at this boundary. Use the manual delegation helpers for "
                "handoff authorization when a tool routes work to another agent.",
            ),
            (
                "retrieval",
                "Agent capabilities / FunctionToolset.call_tool",
                "PydanticAI does not expose a separate retriever completion lifecycle event. Retrieved content reaches "
                "the agent as tool output or model context, so automatic retrieval coverage is not available at this "
                "native boundary.",
            ),
        ),
    ),
    "pydantic_ai.toolsets.function": _Target(
        "pydanticai", "pydantic-ai", "FunctionToolset.call_tool", "._auto_pydantic",
        not_available=(
            (
                "input",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's native function-tool boundary receives an already selected tool call; it does not "
                "own the user's upstream prompt. Use the Agent capabilities boundary for prompt ingress checks.",
            ),
            (
                "model_call",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's native function-tool boundary executes a selected function tool; it does not own "
                "individual model requests or assembled model context.",
            ),
            (
                "tool_result",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's FunctionToolset.call_tool checks before the handler runs. Tool-result observation "
                "is owned by the Agent capabilities after_tool_execute boundary.",
            ),
            (
                "handoff",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's native function-tool boundary has no separate agent handoff or delegation event.",
            ),
            (
                "retrieval",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's native function-tool boundary has no separate retriever completion lifecycle event.",
            ),
            (
                "output",
                "FunctionToolset.call_tool (native function-tool boundary)",
                "PydanticAI's native function-tool boundary returns a tool result to the agent; it does not own "
                "the final response leaving the workload.",
            ),
        ),
    ),
    "crewai.hooks.tool_hooks": _Target(
        "crewai", "crewai", "run_before_tool_call_hooks", "._auto_crewai",
        additional=(("tool_result", "register_after_tool_call_hook", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "run_before_tool_call_hooks (native tool hook boundary)",
                "CrewAI's native tool hook boundary receives an already selected tool call; it does not own the "
                "user's upstream prompt. Use the CrewAI input interception boundary for prompt ingress checks.",
            ),
            (
                "model_call",
                "run_before_tool_call_hooks (native tool hook boundary)",
                "CrewAI's native tool hook boundary executes selected tools; it does not own model requests or "
                "assembled model context. Use CrewAI's model interception points for model-call coverage.",
            ),
            (
                "handoff",
                "run_before_tool_call_hooks (native tool hook boundary)",
                "CrewAI's native tool hook boundary has no native agent handoff or delegation authorization event.",
            ),
            (
                "retrieval",
                "run_before_tool_call_hooks (native tool hook boundary)",
                "CrewAI's native tool hook boundary executes selected tools but has no separate native retriever "
                "completion lifecycle event.",
            ),
            (
                "output",
                "run_before_tool_call_hooks (native tool hook boundary)",
                "CrewAI's native tool hook boundary returns a tool result to the crew; it does not own the final "
                "response leaving the workload. Use CrewAI's output interception point for final output checks.",
            ),
        ),
    ),
    "crewai.hooks.dispatch": _Target(
        "crewai", "crewai", "register (InterceptionPoint.INPUT)", "._auto_crewai", surface="input", installer="attach_input",
        additional=(
            ("model_call", "register (InterceptionPoint.PRE_MODEL_CALL)", "attach_model_call"),
            ("output", "register (InterceptionPoint.OUTPUT)", "attach_output"),
        ),
        not_available=(
            (
                "handoff",
                "register (InterceptionPoint.INPUT/PRE_MODEL_CALL/OUTPUT)",
                "CrewAI's input, model-call and output interception boundaries have no native agent handoff or "
                "delegation authorization event.",
            ),
            (
                "retrieval",
                "register (InterceptionPoint.INPUT/PRE_MODEL_CALL/OUTPUT)",
                "CrewAI's input, model-call and output interception boundaries have no separate native retriever "
                "completion lifecycle event.",
            ),
        ),
    ),
    "smolagents.tools": _Target(
        "smolagents", "smolagents", "Tool.__call__", "._auto_smolagents",
        additional=(("tool_result", "Tool.__call__ return value", "attach_tool_result"),),
        not_available=(
            (
                "input",
                "Tool.__call__ (native tool execution boundary)",
                "smolagents Tool.__call__ receives an already selected tool call; it does not own the user's "
                "upstream prompt. Use the smolagents agent-run integration for prompt ingress checks.",
            ),
            (
                "model_call",
                "Tool.__call__ (native tool execution boundary)",
                "smolagents Tool.__call__ executes a selected tool; it does not own model requests or assembled "
                "model context.",
            ),
            (
                "handoff",
                "Tool.__call__ (native tool execution boundary)",
                "smolagents Tool.__call__ has no native agent handoff or delegation authorization event. Use the "
                "managed-agent wrapper for delegation checks.",
            ),
            (
                "retrieval",
                "Tool.__call__ (native tool execution boundary)",
                "smolagents Tool.__call__ executes tools but has no separate native retriever completion lifecycle "
                "event.",
            ),
            (
                "output",
                "Tool.__call__ (native tool execution boundary)",
                "smolagents Tool.__call__ returns a tool result to the agent; it does not own the final response "
                "leaving the workload. Use the smolagents agent-run integration for final output checks.",
            ),
        ),
    ),
    "smolagents.agents": _Target(
        "smolagents", "smolagents", "MultiStepAgent.run", "._auto_smolagents",
        surface="input", installer="attach_input",
        additional=(("output", "MultiStepAgent.run return value", "attach_output"),),
        not_available=(
            (
                "model_call",
                "MultiStepAgent.run",
                "smolagents MultiStepAgent.run owns task ingress and the final run return value, but it does not "
                "expose each underlying model request before it is sent.",
            ),
            (
                "tool_call",
                "MultiStepAgent.run",
                "smolagents MultiStepAgent.run is the agent lifecycle boundary. Native tool execution is owned by "
                "Tool.__call__.",
            ),
            (
                "tool_result",
                "MultiStepAgent.run",
                "smolagents MultiStepAgent.run returns the completed agent result. Native tool result observation is "
                "owned by Tool.__call__.",
            ),
            (
                "handoff",
                "MultiStepAgent.run",
                "smolagents managed-agent delegation is represented as a tool-like managed agent call; this run "
                "boundary has no separate native handoff authorization event.",
            ),
            (
                "retrieval",
                "MultiStepAgent.run",
                "smolagents MultiStepAgent.run has no separate native retriever completion lifecycle event.",
            ),
        ),
    ),
    "claude_agent_sdk.types": _Target(
        "claude", "claude-agent-sdk", "ClaudeAgentOptions.hooks", "._auto_claude",
        surface="input", installer="attach_input",
        additional=(
            ("tool_call", "ClaudeAgentOptions.hooks[PreToolUse]", "attach_tool_call"),
            ("tool_result", "ClaudeAgentOptions.hooks[PostToolUse]", "attach_tool_result"),
            ("handoff", "ClaudeAgentOptions.hooks[SubagentStart/SubagentStop]", "attach_handoff"),
        ),
        not_available=(
            (
                "model_call",
                "ClaudeAgentOptions.hooks",
                "Claude Agent SDK options hooks expose prompt and tool lifecycle events in the installed release, "
                "but no native per-model request hook before each LLM call.",
            ),
            (
                "retrieval",
                "ClaudeAgentOptions.hooks",
                "Claude Agent SDK options hooks do not expose a separate retriever completion lifecycle event.",
            ),
            (
                "output",
                "ClaudeAgentOptions.hooks",
                "Claude Agent SDK options hooks do not own the final message stream leaving the workload in this "
                "auto-attach boundary. Use the explicit secure_query or client wrapper for output review.",
            ),
        ),
    ),
    "google.adk.tools.function_tool": _Target(
        "google-adk", "google-adk", "FunctionTool._invoke_callable", "._auto_google_adk",
        not_available=(
            (
                "input",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The ADK FunctionTool boundary receives an already selected tool call; it does not own the user's "
                "upstream prompt. Use an agent input or model callback boundary for prompt ingress checks.",
            ),
            (
                "model_call",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The ADK FunctionTool boundary executes a selected tool; it does not own model requests or assembled "
                "model context. Use the LlmAgent before-model callback boundary for model-call observation.",
            ),
            (
                "tool_result",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The installed ADK FunctionTool boundary returns the handler value directly and exposes no separate "
                "native post-tool result callback at this boundary.",
            ),
            (
                "handoff",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The ADK FunctionTool boundary has no native agent handoff or delegation authorization event.",
            ),
            (
                "retrieval",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The ADK FunctionTool boundary has no separate native retriever completion lifecycle event.",
            ),
            (
                "output",
                "FunctionTool._invoke_callable (native function-tool boundary)",
                "The ADK FunctionTool boundary returns a tool result to the agent; it does not own the final response "
                "leaving the workload.",
            ),
        ),
    ),
    "google.adk.agents.llm_agent": _Target(
        "google-adk", "google-adk", "LlmAgent.canonical_before_model_callbacks", "._auto_google_adk",
        surface="model_call", installer="attach_model_call",
        additional=(
            ("input", "LlmAgent.canonical_before_agent_callbacks", "attach_input"),
            ("tool_result", "LlmAgent.canonical_after_tool_callbacks", "attach_tool_result"),
            ("output", "LlmAgent.canonical_after_model_callbacks", "attach_output"),
        ),
        not_available=(
            (
                "tool_call",
                "LlmAgent lifecycle/model callback boundary",
                "The ADK LlmAgent callbacks receive agent ingress, model request and model response events; tool "
                "execution is owned by FunctionTool.",
            ),
            (
                "handoff",
                "LlmAgent lifecycle/model callback boundary",
                "The ADK LlmAgent callbacks have no native agent handoff or delegation authorization event.",
            ),
            (
                "retrieval",
                "LlmAgent lifecycle/model callback boundary",
                "The ADK LlmAgent callbacks have no separate native retriever completion lifecycle event.",
            ),
        ),
    ),
    "llama_index.core.base.base_retriever": _Target(
        "llamaindex", "llama-index", "dispatcher (RetrievalEndEvent)", "._auto_llamaindex",
        surface="retrieval", installer="attach_retrieval",
        not_available=(
            (
                "input",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event returns retrieved nodes; it does not own the user's "
                "upstream prompt entering the agent. Use the query-engine input boundary for query ingress checks.",
            ),
            (
                "model_call",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event does not call an LLM or assemble a model request.",
            ),
            (
                "tool_call",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event is a RAG document boundary, not a tool execution boundary.",
            ),
            (
                "tool_result",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event returns retrieved documents, not a framework tool result.",
            ),
            (
                "handoff",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event has no native agent handoff or graph-transition event.",
            ),
            (
                "output",
                "dispatcher (RetrievalEndEvent)",
                "The LlamaIndex retriever completion event returns documents to the query flow; it does not own the "
                "agent's final response leaving the workload.",
            ),
        ),
    ),
    "llama_index.core.base.base_query_engine": _Target(
        "llamaindex", "llama-index", "dispatcher (QueryStartEvent)", "._auto_llamaindex",
        surface="input", installer="attach_query_input",
        additional=(("output", "dispatcher (QueryEndEvent)", "attach_query_output"),),
        not_available=(
            (
                "model_call",
                "dispatcher (QueryStartEvent / QueryEndEvent)",
                "The LlamaIndex query-engine dispatcher observes query ingress and final query response events; it "
                "does not expose each underlying LLM request.",
            ),
            (
                "tool_call",
                "dispatcher (QueryStartEvent / QueryEndEvent)",
                "The LlamaIndex query-engine dispatcher is not a native tool execution boundary.",
            ),
            (
                "tool_result",
                "dispatcher (QueryStartEvent / QueryEndEvent)",
                "The LlamaIndex query-engine dispatcher reports query responses, not individual framework tool "
                "results.",
            ),
            (
                "handoff",
                "dispatcher (QueryStartEvent / QueryEndEvent)",
                "The LlamaIndex query-engine dispatcher has no native agent handoff or graph-transition event.",
            ),
            (
                "retrieval",
                "dispatcher (QueryStartEvent / QueryEndEvent)",
                "The query-engine start/end dispatcher does not expose retrieved document nodes. Use the retriever "
                "completion boundary for retrieval observation.",
            ),
        ),
    ),
    "botocore.client": _Target(
        "bedrock", "boto3", "BaseClient._make_api_call (Bedrock Runtime)", "._auto_aws_bedrock",
        surface="model_call", installer="attach_model_call",
        additional=(
            ("input", "BaseClient._make_api_call (Bedrock Agent Runtime input)", "attach_input"),
            ("output", "BaseClient._make_api_call (Bedrock Runtime response)", "attach_output"),
            ("retrieval", "BaseClient._make_api_call (Bedrock Agent Runtime retrieval)", "attach_retrieval"),
        ),
        not_available=(
            (
                "tool_call",
                "BaseClient._make_api_call (Bedrock native client boundary)",
                "The botocore Bedrock client sends model and agent-runtime API calls; it does not expose a local "
                "action-group handler before execution. Use the Bedrock action-group wrapper for manual tool checks.",
            ),
            (
                "tool_result",
                "BaseClient._make_api_call (Bedrock native client boundary)",
                "The botocore Bedrock client can observe locally returned model text, but it does not own a native "
                "tool-result lifecycle event.",
            ),
            (
                "handoff",
                "BaseClient._make_api_call (Bedrock native client boundary)",
                "The botocore Bedrock client boundary does not expose local agent handoff or delegation events.",
            ),
        ),
    ),
    "azure.ai.projects": _Target(
        "foundry", "azure-ai-projects", "AIProjectClient.agenticdome_middleware",
        "._auto_microsoft_ai_foundry",
        surface="input", installer="attach_input",
        additional=(
            ("tool_call", "AIProjectClient.agenticdome_middleware.before_tool_call", "attach_tool_call"),
            ("tool_result", "AIProjectClient.agenticdome_middleware.after_tool_call", "attach_tool_result"),
            ("output", "AIProjectClient.agenticdome_middleware.after_run", "attach_output"),
        ),
        not_available=(
            (
                "model_call",
                "AIProjectClient.agenticdome_middleware",
                "The installed Azure AI Projects client can host AgenticDome middleware for run, tool and output "
                "lifecycle checks, but it does not expose each underlying model request before it is sent.",
            ),
            (
                "handoff",
                "AIProjectClient.agenticdome_middleware",
                "AIProjectClient middleware does not expose a native agent handoff or delegation authorization "
                "event at this client boundary.",
            ),
            (
                "retrieval",
                "AIProjectClient.agenticdome_middleware",
                "AIProjectClient middleware has no separate native retriever completion lifecycle event.",
            ),
        ),
    ),
    "agno.agent.agent": _Target(
        "agno", "agno", "Agent.__init__ hook lists", "._auto_agno",
        surface="input", installer="attach_input",
        additional=(
            ("tool_call", "Agent.tool_hooks", "attach_tool_call"),
            ("output", "Agent.post_hooks", "attach_output"),
            ("retrieval", "Agent.knowledge_retriever", "attach_retrieval"),
        ),
        not_available=(
            (
                "model_call",
                "Agent.__init__ hook lists",
                "Agno 3.0 exposes pre, tool and post hook lists on Agent construction, but no native hook that owns "
                "each model request before it is sent.",
            ),
            (
                "tool_result",
                "Agent.__init__ hook lists",
                "Agno's tool hook list authorizes the selected tool call. The installed release does not expose a "
                "separate native post-tool result hook before the result returns to the agent.",
            ),
            (
                "handoff",
                "Agent.__init__ hook lists",
                "Agno exposes delegation patterns through tools and teams, but this native hook list has no separate "
                "handoff authorization event.",
            ),
        ),
    ),
    "autogen_core": _Target(
        "autogen", "autogen-agentchat", "SingleThreadedAgentRuntime.intervention_handlers", "._auto_autogen",
        surface="input", installer="attach_input",
        additional=(
            ("tool_call", "SingleThreadedAgentRuntime.intervention_handlers[FunctionCall]", "attach_tool_call"),
            ("handoff", "SingleThreadedAgentRuntime.intervention_handlers[HandoffMessage]", "attach_handoff"),
            ("output", "SingleThreadedAgentRuntime.intervention_handlers.on_response", "attach_output"),
        ),
        not_available=(
            (
                "model_call",
                "SingleThreadedAgentRuntime.intervention_handlers",
                "AutoGen Core intervention handlers see runtime messages and function calls, but the installed "
                "0.7.5 runtime does not expose each underlying LLM request before it is sent.",
            ),
            (
                "tool_result",
                "SingleThreadedAgentRuntime.intervention_handlers",
                "AutoGen Core intervention handlers expose generic responses, but the installed runtime does not "
                "provide a separate native post-tool result lifecycle event before the result returns to the agent.",
            ),
            (
                "retrieval",
                "SingleThreadedAgentRuntime.intervention_handlers",
                "AutoGen Core intervention handlers do not expose a separate retriever completion lifecycle event.",
            ),
        ),
    ),
}
_finder = None
_lock = RLock()
_SURFACES = frozenset({"input", "model_call", "tool_call", "tool_result", "handoff", "retrieval", "output"})
_ENFORCEABLE_SURFACES = frozenset({"input", "model_call", "tool_result", "handoff", "retrieval", "output"})
_DYNAMIC_MODE_SURFACES = {
    "crewai": frozenset({"input", "model_call", "output", "tool_result"}),
    "langgraph": frozenset({"input", "output"}),
    "openai-agents": frozenset({"input", "model_call", "output", "tool_result", "handoff"}),
}
_CUSTOM_PYTHON_UNAVAILABLE = (
    (
        "input",
        "agenticdome_sdk.tool (explicit function decorator)",
        "Plain Python functions have no framework-owned prompt ingress. Use an agent-framework input hook or the "
        "Gateway for zero-code prompt ingress coverage.",
    ),
    (
        "model_call",
        "agenticdome_sdk.tool (explicit function decorator)",
        "The explicit function decorator authorizes one local tool executor; it does not call an LLM or assemble "
        "model context.",
    ),
    (
        "tool_result",
        "agenticdome_sdk.tool (explicit function decorator)",
        "The explicit function decorator checks before the handler runs. It does not own a native post-handler "
        "result lifecycle; use a framework adapter with tool-result hooks for automatic result observation.",
    ),
    (
        "handoff",
        "agenticdome_sdk.tool (explicit function decorator)",
        "A plain Python function has no native agent delegation or graph-transition event.",
    ),
    (
        "retrieval",
        "agenticdome_sdk.tool (explicit function decorator)",
        "A plain Python function has no native retriever completion event for RAG documents.",
    ),
    (
        "output",
        "agenticdome_sdk.tool (explicit function decorator)",
        "The explicit function decorator returns a tool result to the application; it does not own the agent's final "
        "response leaving the workload.",
    ),
)


def _enabled_surfaces():
    configured = os.getenv("AGENTICDOME_SURFACES")
    if configured is not None:
        return _SURFACES.intersection(name.strip().lower() for name in configured.split(","))
    try:
        config_path = Path("agenticdome.toml")
        if not config_path.is_file():
            return _SURFACES
        with config_path.open("rb") as handle:
            try:
                import tomllib
            except ModuleNotFoundError:
                import tomli as tomllib

            values = tomllib.loads(handle.read(65536).decode()).get("surfaces", {})
    except (OSError, ValueError):
        return _SURFACES
    return _SURFACES.difference(name for name in _SURFACES if isinstance(values, dict) and values.get(name) is False)


def _enforced_surfaces():
    configured = os.getenv("AGENTICDOME_ENFORCE_SURFACES")
    if configured is None:
        return frozenset()
    return _ENFORCEABLE_SURFACES.intersection(name.strip().lower() for name in configured.split(","))


def _surface_mode(surface, *, approved=False):
    if approved and _surface_policy_configured() and surface in _finder.surface_policy.enforced:
        return "enforce"
    return "enforce" if surface in _enforced_surfaces() else "observe"


def _surface_policy_configured():
    return _finder is not None and _finder.surface_policy is not None


class _AttachLoader:
    def __init__(self, loader, attach):
        self._loader = loader
        self._attach = attach

    def __getattr__(self, name):
        return getattr(self._loader, name)

    def exec_module(self, module):
        self._loader.exec_module(module)
        self._attach(module)


class _HookFinder:
    def __init__(self):
        self.reported_pid = None
        self._reporter = None
        self._observe_queue = None
        self._observe_pid = None
        self._canary_proof = None
        self.surface_policy = None
        self._surface_policy_pid = None
        self.launch_id, self.started_at = _hook_status.launch_details()
        self.manual_frameworks = {name.strip().lower() for name in os.getenv("AGENTICDOME_AUTO_SKIP", "").split(",")}
        self.surfaces = _enabled_surfaces()
        self.entries = {}
        self.manual_surfaces = set()
        for module, target in _TARGETS.items():
            for surface, entry_point, _ in target.hooks():
                self.entries[module, surface] = {
                    "framework": target.framework, "entry_point": f"{module}.{entry_point}", "surface": surface,
                    "state": "not_found" if surface in self.surfaces else "disabled",
                }
            for surface, entry_point, reason in target.unavailable():
                self.entries[module, surface] = {
                    "framework": target.framework, "entry_point": f"{module}.{entry_point}", "surface": surface,
                    "reason": reason,
                    "state": "not_found" if surface in self.surfaces else "disabled",
                }
        if "tool_call" not in self.surfaces and sys.stderr is not None:
            sys.stderr.write("AgenticDome: automatic tool checks are disabled for this workload.\n")

    def record_custom_python_tool(self):
        module = "agenticdome_sdk.generic_python"
        entry_point = f"{module}.agenticdome_sdk.tool"
        if (module, "tool_call") not in self.entries:
            self.entries[module, "tool_call"] = {
                "framework": "custom-python",
                "entry_point": entry_point,
                "surface": "tool_call",
                "state": "not_found" if "tool_call" in self.surfaces else "disabled",
            }
            for surface, unavailable_entry, reason in _CUSTOM_PYTHON_UNAVAILABLE:
                self.entries[module, surface] = {
                    "framework": "custom-python",
                    "entry_point": unavailable_entry,
                    "surface": surface,
                    "reason": reason,
                    "state": "not_found" if surface in self.surfaces else "disabled",
                }
        for surface, _, reason in _CUSTOM_PYTHON_UNAVAILABLE:
            if surface in self.surfaces:
                self.entries[module, surface] = {
                    **self.entries[module, surface],
                    "state": "not_available",
                    "reason": reason,
                    "version": None,
                    "package": None,
                }
        if "tool_call" in self.surfaces:
            # Some applications bind their executor on every request. Report
            # once per worker, including when the process has just forked.
            entry = self.entries[module, "tool_call"]
            if (entry.get("reason") == "explicit_decorator" and entry.get("state") == "hooked"
                    and self.reported_pid == os.getpid()):
                return
            self.entries[module, "tool_call"] = {
                **self.entries[module, "tool_call"],
                "state": "hooked",
                "reason": "explicit_decorator",
                "version": None,
                "package": None,
            }
        self.publish()

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in _TARGETS:
            return None
        for finder in tuple(sys.meta_path):
            if isinstance(finder, _HookFinder) or not hasattr(finder, "find_spec"):
                continue
            spec = finder.find_spec(fullname, path, target)
            if spec is None:
                continue
            if callable(getattr(spec.loader, "exec_module", None)):
                spec.loader = _AttachLoader(spec.loader, self.attach)
            else:
                self._record(fullname, "skipped", reason="unsupported_import_loader")
                self.publish()
            return spec
        return None

    def _record(self, module, state, *, surface=None, **details):
        for key, entry in self.entries.items():
            if key[0] == module and entry["state"] != "disabled" and (surface is None or key[1] == surface):
                self.entries[key] = {**entry, **details, "state": state}

    def _record_disabled_metadata(self, module, **details):
        for key, entry in self.entries.items():
            if key[0] == module and entry["state"] == "disabled":
                self.entries[key] = {**entry, **details}

    def attach(self, module: ModuleType):
        name = module.__name__
        target = _TARGETS[name]
        installs = [(surface, method) for surface, _, method in target.hooks() if surface in self.surfaces]
        unavailable = [surface for surface, _, _ in target.unavailable() if surface in self.surfaces]
        if not installs and not unavailable:
            return
        try:
            if target.framework in self.manual_frameworks:
                self._record(name, "skipped", reason="manual_integration_selected")
                return
            packages = FRAMEWORK_HOOK_CATALOG[target.framework]["packages"]
            versions = {package: importlib.metadata.version(package) for package in packages}
            version = versions[target.package]
            self._record_disabled_metadata(name, version=version, package=target.package)
            for package, bounds in packages.items():
                if version_satisfies_certification(versions[package], bounds) is not True:
                    self._record(name, "skipped", version=versions[package], reason="outside_certified_range",
                                 package=package)
                    return
            for surface, _, reason in target.unavailable():
                if surface in self.surfaces:
                    self._record(name, "not_available", surface=surface, version=version, reason=reason,
                                 package=target.package)
            if not installs:
                return
            adapter = importlib.import_module(target.adapter, __package__)
            for surface, method in installs:
                try:
                    status = getattr(adapter, method)(module)
                except Exception:
                    status = "attachment_failed"
                mode = _surface_mode(surface) if surface != "tool_call" and status is None else None
                canary_framework_path = (
                    self._register_canary_dispatcher(adapter, module, target)
                    if surface == "tool_call" and not status else None
                )
                self._record(name, "skipped" if status else "hooked", surface=surface,
                             version=version, reason=status, package=target.package, mode=mode,
                             canary_framework_path=canary_framework_path)
        except importlib.metadata.PackageNotFoundError:
            self._record(name, "skipped", reason="package_version_unavailable")
        except Exception:
            self._record(name, "skipped", reason="attachment_failed")
        finally:
            self.publish()

    def _register_canary_dispatcher(self, adapter, module: ModuleType, target: _Target):
        factory = getattr(adapter, "canary_dispatcher", None)
        if not callable(factory):
            return None
        try:
            if len(inspect.signature(factory).parameters) >= 2:
                result = factory(module, target)
            else:
                result = factory(module)
        except Exception:
            return None
        if not isinstance(result, tuple) or len(result) != 2:
            return None
        framework_path, dispatcher = result
        if not framework_path or not callable(dispatcher):
            return None
        try:
            from .canary import register_canary_dispatcher

            register_canary_dispatcher(str(framework_path), dispatcher)
            return str(framework_path)
        except Exception:
            return None

    def report(self):
        report = {
            "schema": _hook_status.SCHEMA,
            "pid": os.getpid(),
            "observed_at": time(),
            "launch_id": self.launch_id,
            "started_at": self.started_at,
            "hooked": [],
            "skipped": [],
            "not_found": [],
            "disabled": [],
            "not_available": [],
            "observe_queue": self._observe_queue.counters() if self._observe_pid == os.getpid() else {"sent": 0, "dropped": 0, "failed": 0},
        }
        if os.getenv("AGENTICDOME_GUNICORN_MASTER_PID") == str(os.getpid()):
            report["process_role"] = "supervisor"
        if self._canary_proof is not None:
            report["canary_proof"] = dict(self._canary_proof)
        for entry in self.entries.values():
            state = entry["state"]
            row = {key: value for key, value in entry.items() if key != "state" and value is not None}
            surface = row.get("surface")
            if state == "hooked" and surface in _DYNAMIC_MODE_SURFACES.get(row.get("framework"), ()):
                row["mode"] = _surface_mode(surface, approved=True)
            report[state].append(row)
        for name, surface in sorted(self.manual_surfaces):
            entry = self.entries[name, surface]
            report["skipped"].append({
                "framework": entry["framework"], "surface": surface, "version": entry.get("version"),
                "entry_point": entry["entry_point"] + " (manual integration)", "reason": "manual_integration_present",
            })
        return report

    def publish(self):
        pid = os.getpid()
        if self._surface_policy_pid != pid:
            self._surface_policy_pid = pid
            from ._surface_policy import SurfacePolicyRefresh, configured_target

            previous = self.surface_policy
            target = configured_target()
            if target:
                initial = previous.enforced if previous and previous.target == target else frozenset()
                self.surface_policy = SurfacePolicyRefresh(target, initial)
                self.surface_policy.start()
            else:
                self.surface_policy = None
        report = self.report()
        if self.reported_pid != report["pid"]:
            self._reporter = None
        self.reported_pid = report["pid"]
        _hook_status.save(report)
        try:
            if _startup_report.enabled():
                if self._reporter is None:
                    self._reporter = _startup_report.StartupReporter()
                self._reporter.submit(report)
        except (OSError, RuntimeError):
            pass
        if sys.stderr is not None:
            try:
                sys.stderr.write(json.dumps(report) + "\n")
            except (OSError, ValueError):
                pass

    def record_canary(self, result):
        if (
            self._canary_proof is not None and isinstance(result, dict)
            and result.get("status") == "skipped" and result.get("reason") == "already_ran"
        ):
            return
        self._canary_proof = _summarize_canary_result(result)
        self.publish()


def protect() -> dict:
    """Install supported Python hooks and return the current attachment report."""
    global _finder
    with _lock:
        if _finder is None:
            _startup_report.bind_connected_workload()
            _finder = _HookFinder()
            sys.meta_path.insert(0, _finder)
            if hasattr(os, "register_at_fork"):
                os.register_at_fork(after_in_child=_after_fork)
            for name in _TARGETS:
                if name in sys.modules:
                    _finder.attach(sys.modules[name])
            _finder.publish()
        else:
            for name in _TARGETS:
                if name in sys.modules:
                    _finder.attach(sys.modules[name])
            _publish_worker_report()
        report = _finder.report()
    canary_result = _run_startup_canary(report)
    if canary_result is not None:
        with _lock:
            if _finder is not None:
                _finder.record_canary(canary_result)
                report = _finder.report()
    return report


def _run_startup_canary(report):
    if report.get("process_role") == "supervisor":
        return None
    try:
        from .canary import maybe_run_startup_canary

        return maybe_run_startup_canary(Path.cwd(), hook_report=report)
    except Exception:
        return None


def _summarize_canary_result(result):
    if not isinstance(result, dict):
        return {"status": "incomplete", "reason": "invalid_result"}
    summary = {
        "schema": result.get("schema"),
        "status": result.get("status"),
    }
    for key in ("reason", "proof_sha256", "framework_path", "observed_at"):
        value = result.get(key)
        if isinstance(value, str) and value:
            summary[key] = value
    latency = result.get("total_latency_ms")
    if isinstance(latency, (int, float)):
        summary["total_latency_ms"] = latency
    action_path = result.get("action_path")
    if isinstance(action_path, dict):
        summary["action_path"] = {
            key: action_path[key]
            for key in (
                "decision_count", "handler_attempt_count", "live_decisions",
                "ordered_handler_evidence", "sdk_decision_path",
                "sdk_action_boundary_verified", "policy_context_verified",
                "request_shape_verified", "runtime_canary_rule_verified",
            )
            if key in action_path
        }
    return summary


def _publish_worker_report():
    """Publish after a fork once the child enters Python user code."""
    with _lock:
        if _finder is not None and _finder.reported_pid != os.getpid():
            _finder.publish()


def report_worker_startup():
    """Report a forked worker after application import, without installing another hook."""
    with _lock:
        if _finder is None:
            return
        _publish_worker_report()
        report = _finder.report()
    result = _run_startup_canary(report)
    if result is not None:
        with _lock:
            _finder.record_canary(result)


def _after_fork():
    global _lock
    _lock = RLock()
    if _finder is not None:
        # A parent's test is not proof for this child. No I/O in the fork callback.
        _finder._canary_proof = None


def _observe_queue():
    # Observe workers may have inherited the parent process's state at fork.
    pid = os.getpid()
    if _finder._observe_pid != pid:
        with _lock:
            if _finder._observe_pid != pid:
                from ._observe_surfaces import ObserveQueue

                _finder._observe_queue = ObserveQueue(report=_finder.publish)
                _finder._observe_pid = pid
    return _finder._observe_queue


def _record_manual_surface(module, surface):
    with _lock:
        key = (module, surface)
        if _finder is not None and key in _finder.entries and key not in _finder.manual_surfaces:
            _finder.manual_surfaces.add(key)
            _finder.publish()


def _record_custom_python_tool():
    with _lock:
        if _finder is not None:
            _finder.record_custom_python_tool()
