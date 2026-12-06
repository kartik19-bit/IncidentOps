"""
src/agent/nodes/reasoner.py

Autonomous Multi-MCP Repository Auditor Reasoner Node:
1. Explores repository structure and reads configuration/dependencies.
2. Parallelizes Multi-MCP tool consultations (PyPI, CVE, AST, Secrets, CI/CD, Architecture).
3. Synthesizes an executive repository audit with concrete improvements and ready-to-merge patches.
"""

import asyncio
from typing import Dict, Any, Literal
from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage

from src.config import settings
from src.agent.state import RepoAuditorState
from src.agent.tools import ALL_AUDITOR_TOOLS
from src.router.dispatcher import get_model_chain, dispatcher
from src.router.classifier import ModelTier
from src.router.cost_tracker import cost_tracker
from src.guardrails.pii_scrubber import PIIScrubber

SYSTEM_PROMPT = """You are an Autonomous Principal Software Architect and Security Auditor.
Your goal is to inspect the target repository, consult multiple specialized MCP servers, find real architectural/security/dependency issues, and provide concrete, actionable improvements.

AVAILABLE MCP SERVERS & TOOLS:
- `explore_repo_structure`: Scan file hierarchy
- `read_repo_file`: Read manifests, configurations, or source files
- `mcp_check_package_registry`: PyPI Registry MCP (version drift, advisories)
- `mcp_check_cve_vulnerabilities`: CVE Security MCP (vulnerability feeds, CVSS)
- `mcp_analyze_code_quality`: AST Quality MCP (bare excepts, dangerous eval/exec)
- `mcp_scan_secrets`: In-House Secret Scanner MCP (high-entropy keys, tokens, PEMs)
- `mcp_audit_cicd_docker`: In-House CI/CD & Docker MCP (unpinned images, root container execution)
- `mcp_analyze_architecture`: In-House Architecture MCP (coupling & module graph)

AUDIT PROCEDURE:
1. First, call `explore_repo_structure` and `read_repo_file` on dependency manifests (e.g. pyproject.toml, requirements.txt, or setup.py).
2. Proactively call MULTIPLE MCP tools in parallel in your turns (PyPI checks for top libraries, CVE search for framework, secret scanner, docker/cicd audit, and AST inspection of key files).
3. Once sufficient multi-MCP findings are collected (usually 2-4 iterations), finish and generate a comprehensive Executive Improvement Report with markdown tables, severity levels, and ready-to-merge patch suggestions.
"""


async def reasoner_node(state: RepoAuditorState) -> Dict[str, Any]:
    """
    Autonomous LLM reasoning node with native Multi-MCP tool binding.
    """
    messages = list(state.get("messages", []))

    if not any(isinstance(m, SystemMessage) for m in messages):
        messages.insert(0, SystemMessage(content=SYSTEM_PROMPT))

    has_api_key = bool(
        (settings.ANTHROPIC_API_KEY and not settings.ANTHROPIC_API_KEY.startswith("your_"))
        or (settings.OPENAI_API_KEY and not settings.OPENAI_API_KEY.startswith("your_"))
    )

    if not has_api_key:
        raise ValueError(
            "Configuration Error: Missing LLM API Key. Please provide ANTHROPIC_API_KEY or OPENAI_API_KEY in .env"
        )

    model = get_model_chain(ModelTier.TIER_2_REASONING)
    model_with_tools = model.bind_tools(ALL_AUDITOR_TOOLS)

    import time
    start_t = time.perf_counter()
    response = await model_with_tools.ainvoke(messages)
    duration_ms = round((time.perf_counter() - start_t) * 1000, 2)
    current_iter = state.get("iteration", 0) + 1

    # Record token usage in cost tracker
    model_name = getattr(response, "response_metadata", {}).get("model_name", "gpt-4o")
    usage = getattr(response, "usage_metadata", {}) or {}
    input_tokens = usage.get("input_tokens", 800)
    output_tokens = usage.get("output_tokens", 250)
    cost_tracker.record_call(model_name, ModelTier.TIER_2_REASONING.value, input_tokens, output_tokens)

    spans = list(state.get("trace_spans", []))
    tools_called = [tc["name"] for tc in response.tool_calls] if hasattr(response, "tool_calls") and response.tool_calls else []
    spans.append({
        "step": f"reasoner_iter_{current_iter}",
        "action": f"Tier-2 Reasoning: Planned {len(tools_called)} actions" if tools_called else "Tier-2 Reasoning: Concluded inspection",
        "duration_ms": duration_ms,
        "status": "success",
        "details": f"Dispatched: {', '.join(tools_called)}" if tools_called else "Proceeding to final report synthesis"
    })

    return {
        "messages": [response],
        "iteration": current_iter,
        "trace_spans": spans,
    }


async def tool_node(state: RepoAuditorState) -> Dict[str, Any]:
    """
    Executes the LLM's requested tool and MCP queries concurrently in parallel.
    """
    messages = state.get("messages", [])
    if not messages:
        return {}

    last_message = messages[-1]
    if not isinstance(last_message, AIMessage) or not last_message.tool_calls:
        return {}

    tools_by_name = {t.name: t for t in ALL_AUDITOR_TOOLS}
    tool_messages = []
    findings = list(state.get("mcp_findings", []))

    async def _run_tool(tool_call):
        name = tool_call["name"]
        args = tool_call["args"]
        call_id = tool_call["id"]
        tool = tools_by_name.get(name)

        if tool:
            try:
                if hasattr(tool, "ainvoke"):
                    res = await tool.ainvoke(args)
                else:
                    res = tool.invoke(args)
            except Exception as e:
                res = f"Tool execution error on {name}: {str(e)}"
        else:
            res = f"Tool '{name}' not found."

        res_str = PIIScrubber.scrub(str(res))
        return (
            ToolMessage(content=res_str, name=name, tool_call_id=call_id),
            {"tool": name, "args": args, "result": res_str[:300]}
        )

    import time
    start_t = time.perf_counter()
    # Run all requested tool calls in parallel for maximum speed
    results = await asyncio.gather(*[_run_tool(tc) for tc in last_message.tool_calls])
    total_tool_duration = round((time.perf_counter() - start_t) * 1000, 2)

    for t_msg, finding in results:
        tool_messages.append(t_msg)
        findings.append(finding)

    spans = list(state.get("trace_spans", []))
    spans.append({
        "step": f"parallel_mcp_exec",
        "action": f"Executed {len(results)} Multi-MCP calls concurrently",
        "duration_ms": total_tool_duration,
        "status": "success",
        "details": f"Parallel batch resolution: {', '.join([tc['name'] for tc in last_message.tool_calls])}"
    })

    return {
        "messages": tool_messages,
        "mcp_findings": findings,
        "trace_spans": spans,
    }


def should_continue(state: RepoAuditorState) -> Literal["tools", "synthesize"]:
    """
    Conditional Edge:
    Loops while the model emits tool calls and budget permits.
    """
    messages = state.get("messages", [])
    if not messages:
        return "synthesize"

    last_message = messages[-1]
    if isinstance(last_message, AIMessage) and last_message.tool_calls:
        if state.get("iteration", 0) < state.get("max_iterations", 8):
            return "tools"

    return "synthesize"


async def synthesize_node(state: RepoAuditorState) -> Dict[str, Any]:
    """
    Synthesizes the gathered Multi-MCP findings into a structured Executive Report.
    Only feeds clean text messages and structured findings to prevent OpenAI 400 Bad Request
    when a trailing AIMessage contains unanswered tool_calls.
    """
    repo = state.get("repo_target", "Target Repository")
    findings = state.get("mcp_findings", [])
    
    findings_context = "\n".join([
        f"- Tool [{f.get('tool')}]: Target={f.get('args')} => Finding: {str(f.get('result'))[:300]}"
        for f in findings
    ])

    prompt = (
        f"You are the Principal Software Architect and Security Auditor.\n"
        f"You have completed your multi-MCP inspection of '{repo}'.\n\n"
        f"EVIDENCE COLLECTED ACROSS SPECIALIZED MCP SERVERS:\n"
        f"{findings_context or 'Standard repository layout observed.'}\n\n"
        f"Synthesize this evidence into a comprehensive, high-value Executive Audit Report.\n"
        f"Requirements:\n"
        f"1. Executive Summary: Architecture rating, overall security posture, risk grade.\n"
        f"2. MCP Discovery Breakdown:\n"
        f"   - Dependencies & Registry Status (PyPI findings)\n"
        f"   - Vulnerabilities & CVE Advisories\n"
        f"   - Code Quality & Anti-Patterns (AST inspection)\n"
        f"   - Secrets & Credentials Exposure (High entropy & API keys)\n"
        f"   - Container & CI/CD Posture (Docker, GitHub Actions)\n"
        f"3. Concrete Action Plan & Patches: Ready-to-merge code diffs, upgraded versions, and refactoring."
    )

    model = get_model_chain(ModelTier.TIER_2_REASONING)
    import time
    start_t = time.perf_counter()
    response = await model.ainvoke([
        SystemMessage(content="You are an expert Principal Security Auditor and Software Architect."),
        HumanMessage(content=prompt)
    ])
    syn_duration = round((time.perf_counter() - start_t) * 1000, 2)

    # Record synthesis token usage
    model_name = getattr(response, "response_metadata", {}).get("model_name", "gpt-4o")
    usage = getattr(response, "usage_metadata", {}) or {}
    input_tokens = usage.get("input_tokens", 1500)
    output_tokens = usage.get("output_tokens", 800)
    cost_tracker.record_call(model_name, ModelTier.TIER_2_REASONING.value, input_tokens, output_tokens)

    spans = list(state.get("trace_spans", []))
    spans.append({
        "step": "synthesis",
        "action": "Executive Report & Patch Synthesis",
        "duration_ms": syn_duration,
        "status": "success",
        "details": f"Generated actionable Markdown report ({len(response.content)} chars)"
    })

    return {
        "messages": [response],
        "audit_report_markdown": PIIScrubber.scrub(response.content),
        "trace_spans": spans,
    }
