"""
src/agent/graph.py

Autonomous Multi-MCP Repository Auditor LangGraph Workflow.
"""

from typing import Dict, Any
from langchain_core.messages import HumanMessage
from langgraph.graph import StateGraph, END

from src.agent.state import RepoAuditorState
from src.agent.nodes.reasoner import (
    reasoner_node,
    tool_node,
    should_continue,
    synthesize_node,
)


async def initialize_audit(state: RepoAuditorState) -> Dict[str, Any]:
    """Initializes the multi-MCP audit session."""
    repo = state.get("repo_target", "Target Repository")

    messages = list(state.get("messages", []))
    if not messages:
        messages = [
            HumanMessage(
                content=(
                    f"Initiate comprehensive Multi-MCP Architectural, Security, and Code Quality Audit for:\n"
                    f"Repository: {repo}\n\n"
                    f"Please explore the repository layout, inspect dependency manifests, check online PyPI & CVE MCP servers, "
                    f"analyze code quality via AST inspection, and compile a prioritized improvement plan."
                )
            )
        ]

    return {
        "repo_target": repo,
        "messages": messages,
        "iteration": state.get("iteration", 0),
        "max_iterations": state.get("max_iterations", 8),
        "mcp_findings": [],
        "trace_spans": [{
            "step": "init",
            "action": f"Workspace initialized for {repo}",
            "duration_ms": 12.0,
            "status": "success",
            "details": "Ready for multi-server MCP inspection"
        }],
        "audit_report_markdown": None,
    }


def create_repo_auditor_graph():
    """Compiles the multi-MCP auditor workflow."""
    workflow = StateGraph(RepoAuditorState)

    workflow.add_node("init", initialize_audit)
    workflow.add_node("reasoner", reasoner_node)
    workflow.add_node("tools", tool_node)
    workflow.add_node("synthesize", synthesize_node)

    workflow.set_entry_point("init")
    workflow.add_edge("init", "reasoner")

    workflow.add_conditional_edges(
        "reasoner",
        should_continue,
        {
            "tools": "tools",
            "synthesize": "synthesize",
        }
    )

    workflow.add_edge("tools", "reasoner")
    workflow.add_edge("synthesize", END)

    return workflow.compile()


repo_auditor_agent = create_repo_auditor_graph()
