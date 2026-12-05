"""
src/agent/state.py

Defines the centralized state container for the Autonomous Repo Auditor.
Tracks tool trajectory, multi-MCP audit findings, security advisories, and final report.
"""

from typing import TypedDict, List, Dict, Any, Optional, Sequence, Annotated
from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class RepoAuditorState(TypedDict):
    """
    Central state schema for multi-MCP repository audits.
    """
    messages: Annotated[Sequence[BaseMessage], add_messages]

    # Target repository metadata
    repo_target: str

    # Iteration budget
    iteration: int
    max_iterations: int

    # Multi-MCP Findings gathered
    mcp_findings: List[Dict[str, Any]]

    # Step-by-step Execution Tracing Spans
    trace_spans: List[Dict[str, Any]]

    # Final Comprehensive Audit Report
    audit_report_markdown: Optional[str]
