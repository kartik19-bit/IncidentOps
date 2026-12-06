"""
src/mcp/auditor_server.py

Real Model Context Protocol (MCP) Server over SSE (Server-Sent Events) using mcp 2.x MCPServer.
Exposes all 6 IncidentOps auditing tools over JSON-RPC 2.0:
1. query_pypi_registry
2. query_cve_vulnerabilities
3. analyze_code_quality
4. scan_for_secrets
5. audit_cicd_and_docker
6. analyze_architecture

Run standalone on Windows or Linux:
    python -m src.mcp.auditor_server --host 127.0.0.1 --port 8002
"""

import argparse
import asyncio
from typing import Dict, Any
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from src.agent.mcp_bridge import mcp_hub

mcp_server = MCPServer(
    name="IncidentOps-MultiMCP-Server",
    instructions="Autonomous Repository Security, Dependency & Architecture Auditing MCP Server",
)


@mcp_server.tool()
async def query_pypi_registry(package_name: str) -> Dict[str, Any]:
    """Query live PyPI registry & OSV.dev for package metadata, version drift, and pinned CVEs."""
    return await mcp_hub._query_pypi(package_name)


@mcp_server.tool()
async def query_cve_vulnerabilities(keyword_or_cve: str) -> Dict[str, Any]:
    """Query OSV.dev & CIRCL CVE feeds for security advisories and CVSS scores."""
    return await mcp_hub._query_cve(keyword_or_cve)


@mcp_server.tool()
def analyze_code_quality(relative_path: str, workspace_path: str = "") -> Dict[str, Any]:
    """AST static inspection of Python source files for bare excepts and eval/exec risks."""
    return mcp_hub._analyze_code_quality(relative_path, workspace_path=workspace_path)


@mcp_server.tool()
def scan_for_secrets(target_path: str = "", workspace_path: str = "") -> Dict[str, Any]:
    """Regex + Shannon-entropy secret scanner for API keys, tokens, and PEM private keys."""
    return mcp_hub._scan_for_secrets(target_path, workspace_path=workspace_path)


@mcp_server.tool()
def audit_cicd_and_docker(workspace_path: str = "") -> Dict[str, Any]:
    """Audits Dockerfiles and GitHub Actions workflows for security misconfigurations."""
    return mcp_hub._audit_cicd_and_docker(workspace_path=workspace_path)


@mcp_server.tool()
def analyze_architecture(workspace_path: str = "") -> Dict[str, Any]:
    """Maps internal Python module imports and coupling hotspots."""
    return mcp_hub._analyze_architecture(workspace_path=workspace_path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IncidentOps MCP SSE Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8002, help="Bind port")
    args = parser.parse_args()

    security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    print(f"[MCP SSE Server] Starting IncidentOps-MultiMCP-Server on http://{args.host}:{args.port}/sse")
    asyncio.run(
        mcp_server.run_sse_async(
            host=args.host,
            port=args.port,
            transport_security=security,
        )
    )
