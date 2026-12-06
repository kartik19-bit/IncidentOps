"""
src/agent/mcp_bridge.py

Lightweight MCP SSE Client Bridge.
Connects to the standalone MCPServer (src/mcp/auditor_server.py) over SSE/JSON-RPC,
with an automatic in-process fallback if the SSE server is not running locally.
"""

import inspect
import json
import os
from typing import Any, Dict

from mcp import ClientSession
from mcp.client.sse import sse_client

from src.agent.workspace import get_active_workspace

MCP_SSE_URL = os.getenv("MCP_SSE_URL", "http://127.0.0.1:8002/sse")

SERVER_TO_MCP_TOOL = {
    "pypi_registry": "query_pypi_registry",
    "cve_security": "query_cve_vulnerabilities",
    "code_quality": "analyze_code_quality",
    "secret_scanner": "scan_for_secrets",
    "cicd_audit": "audit_cicd_and_docker",
    "arch_dependency": "analyze_architecture",
}


class MultiMCPHub:
    """Thin MCP SSE client wrapper (keeps `mcp_hub.call_tool(...)` compatible with tools.py)."""

    async def call_tool(self, server_name: str, tool_name: str, arguments: Dict[str, Any] = None) -> Any:
        args = dict(arguments or {})
        mcp_tool_name = SERVER_TO_MCP_TOOL.get(server_name)
        if not mcp_tool_name:
            return {"error": f"Unknown MCP server: {server_name}"}

        if server_name in ("code_quality", "secret_scanner", "cicd_audit", "arch_dependency"):
            args.setdefault("workspace_path", str(get_active_workspace()))

        sse_url = os.getenv("MCP_SSE_URL", MCP_SSE_URL)
        try:
            async with sse_client(sse_url, timeout=5.0, sse_read_timeout=30.0) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(mcp_tool_name, args)
                    if result.content and hasattr(result.content[0], "text"):
                        try:
                            return json.loads(result.content[0].text)
                        except Exception:
                            return {"result": result.content[0].text}
                    return {"status": "completed"}
        except Exception as sse_err:
            if os.getenv("MCP_STRICT_SSE", "").lower() == "true":
                return {"error": f"MCP SSE server unreachable at {sse_url}: {sse_err}"}

        # Fallback: call the same tool functions directly if SSE server wasn't started locally
        from src.mcp.auditor_server import (
            query_pypi_registry,
            query_cve_vulnerabilities,
            analyze_code_quality,
            scan_for_secrets,
            audit_cicd_and_docker,
            analyze_architecture,
        )

        local_fn = {
            "query_pypi_registry": query_pypi_registry,
            "query_cve_vulnerabilities": query_cve_vulnerabilities,
            "analyze_code_quality": analyze_code_quality,
            "scan_for_secrets": scan_for_secrets,
            "audit_cicd_and_docker": audit_cicd_and_docker,
            "analyze_architecture": analyze_architecture,
        }[mcp_tool_name]

        if inspect.iscoroutinefunction(local_fn):
            return await local_fn(**args)
        return local_fn(**args)


mcp_hub = MultiMCPHub()
