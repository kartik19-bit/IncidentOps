# IncidentOps 🔍
### Autonomous Multi-MCP Repository Auditor with LangGraph, ChromaDB RAG & Full-Stack Observability

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/frontend-React%20%2B%20Tailwind-61DAFB.svg)](https://react.dev/)
[![LangGraph](https://img.shields.io/badge/orchestration-LangGraph-orange.svg)](https://github.com/langchain-ai/langgraph)
[![ChromaDB](https://img.shields.io/badge/RAG-ChromaDB-purple.svg)](https://www.trychroma.com/)
[![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL%20%7C%20SQLite-336791.svg)](https://www.postgresql.org/)

> **IncidentOps** is an autonomous AI code-auditing and security intelligence platform. Given any public GitHub repository URL or local project directory, it shallow-clones the codebase into an isolated workspace, orchestrates **6 specialized MCP servers concurrently** via a **LangGraph cyclical state machine**, indexes findings into **ChromaDB** for interactive **RAG Q&A**, persists per-user audit history in **PostgreSQL/SQLite**, and exports executive **PDF** security reports.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    User["React + Tailwind UI (Slide-Over Drawers)"] -->|"REST API + JWT Auth"| FastAPI["FastAPI Backend (src/api/main.py)"]
    FastAPI --> WS["Workspace Manager (Isolated OS Temp Shallow Clone)"]
    FastAPI --> Graph["LangGraph Workflow (src/agent/graph.py)"]

    subgraph "LangGraph Cyclical State Machine"
        Init["init: Initialize State & Trace"] --> Reasoner["reasoner: Tier-2 LLM Planner"]
        Reasoner -->|"Tool Calls"| Tools["tools: Concurrent asyncio.gather"]
        Tools -->|"ToolMessages + Findings"| Reasoner
        Reasoner -->|"Complete / Budget Reached"| Syn["synthesize: Executive Report"]
    end

    subgraph "6 Specialized MCP Servers (src/agent/mcp_bridge.py)"
        Tools --> PyPI["PyPI Registry MCP (Live)"]
        Tools --> CVE["CIRCL CVE Security MCP (Live)"]
        Tools --> AST["AST Code Quality MCP (In-House)"]
        Tools --> Secrets["Entropy Secret Scanner MCP (In-House)"]
        Tools --> CICD["Docker & CI/CD Security MCP (In-House)"]
        Tools --> Arch["Architecture Coupling Graph MCP (In-House)"]
    end

    Syn --> DB[("PostgreSQL / SQLite (Users, Audits, Traces)")]
    Syn --> RAG[("ChromaDB Vector Store (RepoKnowledgeRAG)")]
    DB --> PDF["ReportLab PDF Exporter"]
    RAG --> Chat["Interactive Repo RAG Q&A"]
```

---

## 🛠️ Core Capabilities

### 1. 6 Specialized MCP Servers (Live + In-House)
| MCP Server / Tool | Scope | What It Detects |
| :--- | :--- | :--- |
| **PyPI Registry MCP** | External (Cached) | Outdated dependencies, version drift, and upstream package advisories |
| **CIRCL CVE Security MCP** | External (Cached) | Published CVEs, CVSS severity scores, and security advisories |
| **AST Code Quality MCP** | In-House (`ast`) | Bare `except:` blocks, dangerous `eval()`/`exec()`, function/class metrics |
| **Secret Scanner MCP** | In-House (Shannon Entropy) | High-entropy API keys, AWS/Slack/GitHub tokens, PEM private keys |
| **Docker & CI/CD Security MCP** | In-House | Unpinned `:latest` Docker images, root containers, permissive `GITHUB_TOKEN` |
| **Architecture Coupling MCP** | In-House (`ast`) | Internal module dependency graph and top fan-in hotspots |

### 2. Performance & Cost Telemetry
- **Concurrent Tool Execution**: Batched tool calls execute in parallel via `asyncio.gather`.
- **In-Memory Caching**: Deduplicates PyPI and CVE HTTP requests across thread pools.
- **Tiered LLM Routing & Tracking**: Tracks token usage and USD cost per reasoning/synthesis turn.

### 3. Persistence, RAG Q&A & PDF Reporting
- **PostgreSQL / SQLite Persistence**: Stores user accounts (JWT auth), audit reports, cost telemetry, execution trace spans, and MCP trajectories via SQLAlchemy.
- **ChromaDB Repository RAG**: Automatically chunks and indexes each audit report and its MCP findings for context-aware follow-up Q&A (`POST /api/audit/chat`).
- **One-Click PDF Export**: Generates stylized security and architecture reports via ReportLab (`GET /api/audits/{audit_id}/pdf`).
- **Slide-Over UI Drawers**: Clean React interface with dedicated right-hand drawers for **Ask Repo RAG**, **MCP Trajectory** (filterable by server), **Execution Trace** (millisecond spans), and **Audit History**.

---

## 🚀 Quick Start

### 1. Backend Setup
```powershell
# Create and activate virtual environment
python -m venv incidentops_env
.\incidentops_env\Scripts\Activate.ps1

# Install Python dependencies
pip install -r requirements.txt

# Configure environment variables
cp .env.example .env
# Add your OPENAI_API_KEY (and optional ANTHROPIC_API_KEY, DATABASE_URL, JWT_SECRET) in .env
```

### 2. Frontend Setup
```powershell
cd frontend
npm install
cd ..
```

### 3. Run Both Servers
**Terminal 1 — FastAPI Backend:**
```powershell
.\incidentops_env\Scripts\python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir src
```

**Terminal 2 — React Frontend:**
```powershell
cd frontend
npm run dev
```

Open **`http://localhost:5173`** in your browser.

### Optional: CLI Mode
You can also run an audit directly from the terminal:
```powershell
python -m src.cli.app "https://github.com/pallets/flask"
```
