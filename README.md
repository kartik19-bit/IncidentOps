# IncidentOps 🔍
### Autonomous Multi-MCP Repository Auditor with LangGraph, Real MCP (SSE), ChromaDB RAG & Guardrails

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/frontend-React%20%2B%20Tailwind-61DAFB.svg)](https://react.dev/)
[![LangGraph](https://img.shields.io/badge/orchestration-LangGraph-orange.svg)](https://github.com/langchain-ai/langgraph)
[![MCP SSE](https://img.shields.io/badge/MCP-SSE%20JSON--RPC-purple.svg)](https://modelcontextprotocol.io/)
[![ChromaDB](https://img.shields.io/badge/RAG-ChromaDB-blueviolet.svg)](https://www.trychroma.com/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%2016-336791.svg)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/docker-5--Container%20Compose-2496ED.svg)](https://www.docker.com/)

> **IncidentOps** is a full-stack autonomous AI code-auditing and security intelligence platform. Given any public GitHub repository URL or local project directory, it shallow-clones the codebase into an isolated workspace, orchestrates **6 specialized MCP tools over real SSE (JSON-RPC 2.0)** via a **LangGraph cyclical state machine**, enforces **Input & Output Guardrails** (SSRF, path traversal, prompt injection, and PII/secret redaction), indexes findings into **ChromaDB** for interactive **RAG Q&A**, persists per-user audit history in **PostgreSQL**, and exports stylized **PDF** security reports.

---

## 🏛️ 5-Container System Architecture

```mermaid
flowchart LR
    Browser["User Browser (:5173)"] -->|"HTTP / & /api/*"| Frontend["frontend (React + Nginx :80 -> :5173)"]
    Frontend -->|"Reverse Proxy /api/*"| Backend["backend (FastAPI + LangGraph :8000)"]
    Backend -->|"MCP SSE JSON-RPC (:8002/sse)"| MCP["mcp-server (MCPServer :8002)"]
    Backend -->|"SQLAlchemy (:5432 / host :5434)"| Postgres[("postgres-db (PostgreSQL 16 + pgdata)")]
    Backend -->|"HttpClient (:8000 / host :8001)"| Chroma[("chromadb (Vector DB + chroma_data)")]
    MCP <-->|"Shared repo_cache volume"| Backend
```

### LangGraph Execution Pipeline
1. **`init`**: Initializes `RepoAuditorState` and execution trace spans.
2. **`reasoner`**: Tier-2 LLM planner (`gpt-4o` / Claude Sonnet) with all 8 tools bound; tracks token usage and USD cost.
3. **`tools`**: Executes batched tool calls **concurrently** via `asyncio.gather`, calling `mcp-server` over SSE (`mcp.client.sse.sse_client` + `ClientSession`).
4. **`synthesize`**: Compiles collected evidence into a structured Markdown audit report with remediation patches.

---

## 🛠️ Core Capabilities

### 1. Real MCP Server over SSE (`src/mcp/auditor_server.py`)
| MCP Tool | Scope | What It Detects |
| :--- | :--- | :--- |
| **`query_pypi_registry`** | External (Cached) | Outdated dependencies, version drift, and exact pinned-version CVEs via **PyPI + OSV.dev** |
| **`query_cve_vulnerabilities`** | External (Cached) | Published CVEs, advisory counts, and CVSS scores via **OSV.dev + CIRCL CVE** |
| **`analyze_code_quality`** | In-House (`ast`) | Bare `except:` blocks, dangerous `eval()`/`exec()`, function/class metrics |
| **`scan_for_secrets`** | In-House (Shannon Entropy) | High-entropy API keys, AWS/Slack/GitHub tokens, PEM private keys, `.env` secrets |
| **`audit_cicd_and_docker`** | In-House | Unpinned `:latest` Docker images, root containers, permissive `GITHUB_TOKEN` / `pull_request_target` |
| **`analyze_architecture`** | In-House (`ast`) | Internal Python module import graph and top coupling hotspots |

### 2. Input & Output Security Guardrails (`src/guardrails/`)
- **Input Guardrails (`repo_guardrail.py`)**:
  - **SSRF & Shell-Injection Protection**: Blocks private/metadata URLs (`169.254.169.254`, `127.0.0.1`, `10.*`, `192.168.*`) and shell metacharacters before `git clone`.
  - **Workspace Path-Traversal Sandbox**: Prevents `read_repo_file` from escaping the cloned repo directory (`../../.env`).
  - **Prompt-Injection Guard**: Blocks jailbreak/system-prompt-extraction queries in RAG Q&A.
- **Output / Egress Guardrails (`pii_scrubber.py`)**:
  - Redacts Bearer tokens, JWTs, hardcoded secrets, emails, and `sk_live_`/`pk_test_` keys (`[REDACTED_*]`) before sending tool outputs to external LLMs or saving reports.

### 3. Auth, Persistence, RAG Q&A & PDF Export
- **Strict JWT Auth & User Isolation**: Auditing, history, RAG chat, and PDF export require authentication (`401` when logged out); users can only view and query their own audits.
- **PostgreSQL Persistence (`src/db/models.py`, `src/db/database.py`)**: Stores `User`, `AuditRecord` (with `trace_spans_json`), and `MCPTrajectoryRecord` (falls back to AppData SQLite only if Postgres is unreachable).
- **ChromaDB RAG Q&A (`src/rag/repo_rag.py`)**: Chunks audit reports and MCP findings per `audit_id` for metadata-filtered vector retrieval (`n_results=5`) via `POST /api/audit/chat`.
- **One-Click PDF Export (`src/api/pdf_exporter.py`)**: Generates in-memory ReportLab security & architecture reports via `GET /api/audits/{audit_id}/pdf`.
- **Slide-Over React UI Drawers (`frontend/src/App.jsx`)**: Dedicated right-hand drawers for **Ask Repo RAG**, **MCP Trajectory** (filterable by server), **Execution Trace** (millisecond spans), and **My History**.

---

## 📁 Project Structure

```text
IncidentOps/
├── docker-compose.yml          # 5-container stack (postgres-db, chromadb, mcp-server, backend, frontend)
├── Dockerfile                  # Python 3.12 + git image shared by backend & mcp-server
├── .github/workflows/ci.yml    # GitHub Actions CI (pytest + React Vite build)
├── requirements.txt            # Python dependencies
├── .env.example                # Environment template (OpenAI, Postgres port 5434, JWT)
├── frontend/
│   ├── Dockerfile              # Multi-stage Node 20 -> Nginx Alpine build
│   ├── nginx.conf              # Serves React SPA + reverse-proxies /api/ to backend:8000
│   └── src/App.jsx             # React + Tailwind UI, auth gate, dynamic cards & 4 drawers
├── src/
│   ├── api/                    # FastAPI routes (main.py), JWT (auth.py), Pydantic (schemas.py), PDF (pdf_exporter.py)
│   ├── agent/                  # LangGraph (graph.py, state.py), Reasoner/Tools (nodes/reasoner.py, tools.py), MCP client (mcp_bridge.py), Git clone (workspace.py)
│   ├── mcp/auditor_server.py   # Standalone MCPServer over SSE with all 6 @mcp.tool() functions
│   ├── guardrails/             # InputGuardrail (repo_guardrail.py), PIIScrubber (pii_scrubber.py), SQLValidator
│   ├── db/                     # SQLAlchemy ORM models (models.py) & engine/session (database.py)
│   ├── rag/repo_rag.py         # ChromaDB HttpClient/PersistentClient RAG indexing & Q&A
│   ├── router/                 # Tiered LLM routing (dispatcher.py, classifier.py, cost_tracker.py)
│   └── cli/app.py              # Rich terminal CLI mode
└── tests/                      # Pytest suite (guardrails, router, repo auditor, auth gates)
```

---

## 🚀 Quick Start

### Option A: Docker Compose (Recommended — Starts All 5 Containers)
```powershell
cp .env.example .env
# Add your OPENAI_API_KEY in .env

docker compose up --build -d
```
- **Web UI:** `http://localhost:5173`
- **FastAPI Docs:** `http://localhost:8000/docs`
- **MCP SSE Server:** `http://localhost:8002/sse`
- **PostgreSQL:** `localhost:5434` (`postgres` / `postgres` / `incidentops`)
- **ChromaDB:** `http://localhost:8001`

---

### Option B: Local Development (Windows / Python Virtualenv)
```powershell
python -m venv incidentops_env
.\incidentops_env\Scripts\Activate.ps1
pip install -r requirements.txt

cd frontend
npm install
cd ..

cp .env.example .env
# Add OPENAI_API_KEY in .env
```

Run in 3 terminals:
```powershell
# Terminal 1 — MCP SSE Server
.\incidentops_env\Scripts\python -m src.mcp.auditor_server --host 127.0.0.1 --port 8002

# Terminal 2 — FastAPI Backend
.\incidentops_env\Scripts\python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir src

# Terminal 3 — React Frontend
cd frontend
npm run dev
```

### Run Tests
```powershell
.\incidentops_env\Scripts\python -m pytest tests/ -q
```
