"""
src/agent/tools.py

Suite of tools for autonomous repository exploration, AST code auditing,
and Multi-MCP consultations.
"""

import os
import re
from pathlib import Path
from typing import Dict, Any, List
from langchain_core.tools import tool

from src.agent.workspace import get_active_workspace
from src.agent.mcp_bridge import mcp_hub
from src.guardrails.repo_guardrail import InputGuardrail, GuardrailViolationError
from src.guardrails.pii_scrubber import PIIScrubber


@tool
def explore_repo_structure(max_depth: int = 3) -> str:
    """
    Scans the repository directory tree and identifies key project configuration files
    (e.g., requirements.txt, pyproject.toml, Dockerfile, tests/, src/, README.md).
    """
    workspace = get_active_workspace()
    tree = []

    for root, dirs, files in os.walk(workspace):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "venv", ".venv", "node_modules", ".pytest_cache"}]
        rel = Path(root).relative_to(workspace)
        depth = len(rel.parts)
        if depth > max_depth:
            continue

        indent = "  " * depth
        folder_name = rel.name or workspace.name
        tree.append(f"{indent}📁 {folder_name}/")

        for f in files[:10]:
            tree.append(f"{indent}  📄 {f}")
        if len(files) > 10:
            tree.append(f"{indent}  ... ({len(files) - 10} more files)")

        if len(tree) > 60:
            tree.append("... [Output truncated for brevity]")
            break

    return "\n".join(tree)


@tool
def read_repo_file(relative_path: str, max_lines: int = 150) -> str:
    """
    Reads the content of any file in the repository (e.g. requirements.txt, main.py, README.md).
    """
    workspace = get_active_workspace()
    try:
        target = InputGuardrail.assert_safe_workspace_path(workspace, workspace / relative_path)
    except GuardrailViolationError as ge:
        return str(ge)

    if not target.exists():
        return f"File '{relative_path}' not found in repository."

    try:
        lines = []
        with open(target, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, 1):
                if idx > max_lines:
                    lines.append(f"... [{idx} truncated. Showing first {max_lines} lines]")
                    break
                lines.append(f"{idx:4d} | {PIIScrubber.scrub(line.rstrip())}")
        return "\n".join(lines)
    except Exception as e:
        return f"Error reading file '{relative_path}': {str(e)}"


@tool
async def mcp_check_package_registry(package_name: str) -> Dict[str, Any]:
    """
    Online MCP Server 1: Queries the PyPI Package Registry for latest releases,
    deprecations, and known package advisories.
    """
    return await mcp_hub.call_tool("pypi_registry", "get_package_metadata", {"package_name": package_name})


@tool
async def mcp_check_cve_vulnerabilities(keyword_or_cve: str) -> Dict[str, Any]:
    """
    Online MCP Server 2: Queries the National/CIRCL CVE Vulnerability database
    for published security advisories, CVSS scores, and mitigation vectors.
    """
    return await mcp_hub.call_tool("cve_security", "search_cve", {"keyword_or_cve": keyword_or_cve})


@tool
async def mcp_analyze_code_quality(relative_path: str) -> Dict[str, Any]:
    """
    Local MCP Server 3: Performs AST (Abstract Syntax Tree) static inspection of Python source code.
    Identifies anti-patterns, bare excepts, dangerous dynamic execution (eval/exec), and complexity metrics.
    """
    res = mcp_hub.call_tool("code_quality", "ast_inspect", {"relative_path": relative_path})
    if hasattr(res, "__await__"):
        return await res
    return res


@tool
async def mcp_scan_secrets(target_path: str = "") -> Dict[str, Any]:
    """
    Local In-House MCP Server 4: High-entropy secret and credential detector.
    Scans files for leaked API keys, tokens, SSH/RSA private keys, and passwords.
    """
    res = mcp_hub.call_tool("secret_scanner", "scan_secrets", {"target_path": target_path})
    if hasattr(res, "__await__"):
        return await res
    return res


@tool
async def mcp_audit_cicd_docker() -> Dict[str, Any]:
    """
    Local In-House MCP Server 5: Docker & CI/CD Security Auditor.
    Inspects Dockerfiles and GitHub Actions workflows for root execution, unpinned base images,
    and elevated token permissions.
    """
    res = mcp_hub.call_tool("cicd_audit", "audit_pipelines", {})
    if hasattr(res, "__await__"):
        return await res
    return res


@tool
async def mcp_analyze_architecture() -> Dict[str, Any]:
    """
    Local In-House MCP Server 6: Architecture & Module Dependency Coupling Graph.
    Analyzes internal Python module fan-in, fan-out, and module dependencies.
    """
    res = mcp_hub.call_tool("arch_dependency", "analyze_graph", {})
    if hasattr(res, "__await__"):
        return await res
    return res


ALL_AUDITOR_TOOLS = [
    explore_repo_structure,
    read_repo_file,
    mcp_check_package_registry,
    mcp_check_cve_vulnerabilities,
    mcp_analyze_code_quality,
    mcp_scan_secrets,
    mcp_audit_cicd_docker,
    mcp_analyze_architecture,
]
