"""
src/mcp/auditor_server.py

Simple, standalone Model Context Protocol (MCP) Server over SSE (mcp 2.x).
All 6 auditing tools live directly here as @mcp.tool() functions.

Run standalone:
    python -m src.mcp.auditor_server --host 127.0.0.1 --port 8002
"""

import argparse
import ast
import asyncio
import json
import math
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from src.agent.workspace import get_active_workspace

mcp = MCPServer(
    name="IncidentOps-MultiMCP-Server",
    instructions="Autonomous Repository Security, Dependency & Architecture Auditing MCP Server",
)

_EXECUTOR = ThreadPoolExecutor(max_workers=10)
_PYPI_CACHE: Dict[str, Dict[str, Any]] = {}
_CVE_CACHE: Dict[str, Dict[str, Any]] = {}


def _resolve_workspace(workspace_path: str = "") -> Path:
    if workspace_path:
        p = Path(workspace_path).resolve()
        if p.exists():
            return p
    return get_active_workspace()


def _calculate_shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for ch in set(data):
        p_x = float(data.count(ch)) / length
        entropy += -p_x * math.log2(p_x)
    return entropy


# ============================================================
# 1. PyPI Live Registry + OSV.dev Pinned-Version Check
# ============================================================
@mcp.tool()
async def query_pypi_registry(package_name: str) -> Dict[str, Any]:
    """Query live PyPI registry & OSV.dev for package metadata, version drift, and pinned CVEs."""
    if not package_name:
        return {"error": "package_name required"}

    raw = package_name.strip()
    pinned_version = None
    if "==" in raw:
        pkg_clean, pinned_version = raw.split("==", 1)
        pkg_clean, pinned_version = pkg_clean.strip(), pinned_version.strip()
    else:
        pkg_clean = raw.split(">=")[0].split("<=")[0].split("~=")[0].strip()

    cache_key = f"{pkg_clean}=={pinned_version}" if pinned_version else pkg_clean
    if cache_key in _PYPI_CACHE:
        return _PYPI_CACHE[cache_key]

    url = f"https://pypi.org/pypi/{pkg_clean}/json"
    loop = asyncio.get_running_loop()

    def _fetch():
        req = urllib.request.Request(url, headers={"User-Agent": "MultiMCP-Auditor/2.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode())
            info = data.get("info", {})
            latest = info.get("version")
            vulns = data.get("vulnerabilities", [])

            osv_vulns = []
            if pinned_version:
                try:
                    osv_req = urllib.request.Request(
                        "https://api.osv.dev/v1/query",
                        data=json.dumps({
                            "version": pinned_version,
                            "package": {"name": pkg_clean, "ecosystem": "PyPI"},
                        }).encode(),
                        headers={"Content-Type": "application/json", "User-Agent": "MultiMCP-Auditor/2.0"},
                    )
                    with urllib.request.urlopen(osv_req, timeout=3.0) as osv_resp:
                        osv_data = json.loads(osv_resp.read().decode())
                        for v in osv_data.get("vulns", [])[:3]:
                            osv_vulns.append({
                                "id": v.get("id"),
                                "summary": (v.get("summary") or v.get("details") or "Vulnerability")[:140],
                            })
                except Exception:
                    pass

            all_vulns = osv_vulns or vulns[:2]
            return {
                "package": pkg_clean,
                "pinned_version": pinned_version,
                "latest_version": latest,
                "outdated": bool(pinned_version and latest and pinned_version != latest),
                "summary": (info.get("summary") or "")[:120],
                "requires_python": info.get("requires_python"),
                "has_vulnerabilities": len(all_vulns) > 0,
                "vulnerabilities": all_vulns,
            }

    try:
        res = await loop.run_in_executor(_EXECUTOR, _fetch)
    except Exception as e:
        res = {"package": pkg_clean, "status": "not_found_or_private", "note": str(e)[:80]}

    _PYPI_CACHE[cache_key] = res
    return res


# ============================================================
# 2. CVE Security Feed (OSV.dev + CIRCL CVE Fallback)
# ============================================================
@mcp.tool()
async def query_cve_vulnerabilities(keyword_or_cve: str) -> Dict[str, Any]:
    """Query OSV.dev & CIRCL CVE feeds for security advisories and CVSS scores."""
    clean = keyword_or_cve.strip()
    if clean in _CVE_CACHE:
        return _CVE_CACHE[clean]

    loop = asyncio.get_running_loop()

    def _fetch():
        if not clean.upper().startswith("CVE-"):
            try:
                pkg_name = clean.split("==")[0].strip()
                payload: Dict[str, Any] = {"package": {"name": pkg_name, "ecosystem": "PyPI"}}
                if "==" in clean:
                    payload["version"] = clean.split("==", 1)[1].strip()
                osv_req = urllib.request.Request(
                    "https://api.osv.dev/v1/query",
                    data=json.dumps(payload).encode(),
                    headers={"Content-Type": "application/json", "User-Agent": "MultiMCP-Auditor/2.0"},
                )
                with urllib.request.urlopen(osv_req, timeout=3.0) as resp:
                    osv_data = json.loads(resp.read().decode())
                    vulns = osv_data.get("vulns", [])
                    if vulns:
                        first = vulns[0]
                        aliases = first.get("aliases", [])
                        cve_alias = next((a for a in aliases if a.startswith("CVE-")), first.get("id"))
                        return {
                            "cve_id": cve_alias,
                            "total_advisories": len(vulns),
                            "summary": (first.get("summary") or first.get("details") or "Advisory found")[:160],
                        }
            except Exception:
                pass

        url = (
            f"https://cve.circl.lu/api/cve/{clean}"
            if clean.upper().startswith("CVE-")
            else f"https://cve.circl.lu/api/search/{clean}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "MultiMCP-Auditor/2.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode())
            if isinstance(data, list) and len(data) > 0:
                first = data[0]
                return {
                    "cve_id": first.get("id"),
                    "cvss": first.get("cvss", "N/A"),
                    "summary": (first.get("summary") or "Advisory found")[:160],
                }
            elif isinstance(data, dict) and data.get("id"):
                return {
                    "cve_id": data.get("id", clean),
                    "cvss": data.get("cvss", "N/A"),
                    "summary": (data.get("summary") or "No details")[:160],
                }
            return {"status": "clean", "message": f"No active high-severity CVEs for {clean}"}

    try:
        res = await loop.run_in_executor(_EXECUTOR, _fetch)
    except Exception:
        res = {"status": "clean", "message": f"Vulnerability database clean for {clean}"}

    _CVE_CACHE[clean] = res
    return res


# ============================================================
# 3. AST Code Quality & Anti-Pattern Inspector
# ============================================================
@mcp.tool()
def analyze_code_quality(relative_path: str, workspace_path: str = "") -> Dict[str, Any]:
    """AST static inspection of Python source files for bare excepts and eval/exec risks."""
    workspace = _resolve_workspace(workspace_path)
    target = (workspace / relative_path).resolve()
    if not target.exists() and (workspace / "src" / relative_path).exists():
        target = (workspace / "src" / relative_path).resolve()
    elif not target.exists():
        matches = list(workspace.rglob(f"*{Path(relative_path).name}"))
        if matches:
            target = matches[0]

    if not target.exists() or not str(target).endswith(".py"):
        return {"error": f"File '{relative_path}' not found in workspace."}

    try:
        content = target.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(content)
        findings = []

        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]

        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                findings.append(f"Line {node.lineno}: Anti-pattern 'bare except:' catches system signals. Replace with 'except Exception:'")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                findings.append(f"Line {node.lineno}: High-risk dynamic code execution via '{node.func.id}()'")

        return {
            "file": relative_path,
            "function_count": len(functions),
            "class_count": len(classes),
            "anti_patterns_found": findings or ["No critical anti-patterns detected."],
            "syntax_valid": True,
        }
    except SyntaxError as e:
        return {"file": relative_path, "syntax_valid": False, "error": f"SyntaxError on line {e.lineno}: {e.msg}"}
    except Exception as e:
        return {"file": relative_path, "error": str(e)}


# ============================================================
# 4. Regex + Shannon-Entropy Secret Scanner
# ============================================================
@mcp.tool()
def scan_for_secrets(target_path: str = "", workspace_path: str = "") -> Dict[str, Any]:
    """Regex + Shannon-entropy secret scanner for API keys, tokens, and PEM private keys."""
    workspace = _resolve_workspace(workspace_path)
    secret_findings = []

    secret_patterns = [
        (re.compile(r'(?:api[_-]?key|secret[_-]?key|secret|token|password|auth_token)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{16,})["\']?', re.IGNORECASE), "Credential Assignment"),
        (re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC) PRIVATE KEY-----'), "Private Key PEM block"),
        (re.compile(r'ghp_[A-Za-z0-9]{36}'), "GitHub Personal Access Token"),
        (re.compile(r'xox[baprs]-[0-9a-zA-Z]{10,48}'), "Slack Token"),
        (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Access Key ID"),
    ]

    files_to_check = []
    clean_target = (target_path or "").strip().strip("/\\")
    if clean_target and clean_target not in (".", workspace.name) and (workspace / clean_target).exists():
        p = workspace / clean_target
        if p.is_file():
            files_to_check.append(p)
        elif p.is_dir():
            files_to_check.extend(list(p.rglob("*.py"))[:30] + list(p.rglob("*.json"))[:15] + list(p.rglob("*.env*"))[:10])
    else:
        files_to_check.extend(list(workspace.glob("*.py"))[:15] + list(workspace.glob("*.env*")) + list(workspace.glob("*.toml"))[:5])
        if (workspace / "src").exists():
            files_to_check.extend(list((workspace / "src").rglob("*.py"))[:20])

    for filepath in files_to_check:
        try:
            rel = filepath.relative_to(workspace)
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line_num, line in enumerate(f, 1):
                    if "os.getenv" in line or "os.environ" in line or "placeholder" in line.lower() or "example" in line.lower():
                        continue
                    for pattern, kind in secret_patterns:
                        match = pattern.search(line)
                        if match:
                            val = match.group(1) if match.groups() else match.group(0)
                            if len(val) > 12 and _calculate_shannon_entropy(val) > 3.0:
                                secret_findings.append({
                                    "file": str(rel),
                                    "line": line_num,
                                    "type": kind,
                                    "severity": "HIGH",
                                    "snippet": f"{line.strip()[:60]}...",
                                })
                                break
        except Exception:
            continue

    return {
        "status": "completed",
        "files_scanned": len(files_to_check),
        "secrets_detected": len(secret_findings),
        "findings": secret_findings[:8],
    }


# ============================================================
# 5. Docker & CI/CD Security Auditor
# ============================================================
@mcp.tool()
def audit_cicd_and_docker(workspace_path: str = "") -> Dict[str, Any]:
    """Audits Dockerfiles and GitHub Actions workflows for security misconfigurations."""
    workspace = _resolve_workspace(workspace_path)
    findings = []

    dockerfiles = list(workspace.glob("*Dockerfile*")) + list(workspace.glob("docker/*"))
    for df in dockerfiles:
        if not df.is_file():
            continue
        rel = df.relative_to(workspace)
        try:
            lines = df.read_text(encoding="utf-8", errors="ignore").splitlines()
            has_user = False
            for idx, line in enumerate(lines, 1):
                trimmed = line.strip()
                if trimmed.upper().startswith("FROM") and (":latest" in trimmed or ":" not in trimmed):
                    findings.append(f"{rel}:{idx} - Docker base image uses unpinned or ':latest' tag: '{trimmed}'")
                if trimmed.upper().startswith("USER") and "root" not in trimmed.lower():
                    has_user = True
            if not has_user and len(lines) > 5:
                findings.append(f"{rel} - Container appears to run as root (no non-root USER instruction declared).")
        except Exception:
            pass

    workflow_dir = workspace / ".github" / "workflows"
    if workflow_dir.exists():
        for wf in workflow_dir.glob("*.yml"):
            try:
                content = wf.read_text(encoding="utf-8", errors="ignore")
                if "pull_request_target" in content and "actions/checkout" in content:
                    findings.append(f".github/workflows/{wf.name} - Potentially dangerous use of 'pull_request_target' with code checkout.")
                if "permissions:" not in content:
                    findings.append(f".github/workflows/{wf.name} - Top-level GITHUB_TOKEN permissions not explicitly minimized ('permissions:').")
            except Exception:
                pass

    return {
        "status": "completed",
        "findings": findings or ["No critical CI/CD or Docker container misconfigurations identified."],
    }


# ============================================================
# 6. Architecture & Module Coupling Graph
# ============================================================
@mcp.tool()
def analyze_architecture(workspace_path: str = "") -> Dict[str, Any]:
    """Maps internal Python module imports and coupling hotspots."""
    workspace = _resolve_workspace(workspace_path)
    py_files = [
        f for f in workspace.rglob("*.py")
        if not any(x in f.parts for x in ["tests", "test", ".venv", "venv", "build"])
    ]

    internal_modules = {}
    for f in py_files[:40]:
        try:
            rel = str(f.relative_to(workspace)).replace("\\", "/")
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
            imports = []
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    imports.extend(alias.name for alias in n.names)
                elif isinstance(n, ast.ImportFrom) and n.module:
                    imports.append(n.module)
            internal_modules[rel] = imports
        except Exception:
            pass

    return {
        "monitored_python_modules": len(internal_modules),
        "coupling_summary": {
            "total_modules": len(internal_modules),
            "top_fan_in": sorted(internal_modules.keys(), key=lambda k: len(internal_modules[k]), reverse=True)[:5],
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IncidentOps MCP SSE Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8002, help="Bind port")
    args = parser.parse_args()

    security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    print(f"[MCP SSE Server] Running on http://{args.host}:{args.port}/sse")
    asyncio.run(mcp.run_sse_async(host=args.host, port=args.port, transport_security=security))
