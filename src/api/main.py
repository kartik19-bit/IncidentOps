"""
src/api/main.py

FastAPI Web Backend for Autonomous Multi-MCP Repository Auditor.
Exposes REST audit triggers, user authentication, persistent PostgreSQL / SQLite history,
and static frontend delivery.
"""

from pathlib import Path
import json
from typing import List, Optional
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from src.agent.graph import repo_auditor_agent
from src.agent.workspace import set_active_workspace, get_active_workspace
from src.router.cost_tracker import cost_tracker
from src.db.database import (
    get_db, User, AuditRecord, MCPTrajectoryRecord, hash_password, verify_password, DB_BACKEND
)
from src.api.auth import create_access_token, get_current_user_optional, get_current_user
from src.api.schemas import (
    AuditRequest, AuditResponse, MCPFinding, CostMetrics, TraceSpan,
    UserRegisterRequest, UserLoginRequest, AuthResponse, AuditHistorySummary,
    ChatQuestionRequest, ChatAnswerResponse
)
from src.rag.repo_rag import repo_rag
from src.api.pdf_exporter import generate_audit_pdf
from src.guardrails.repo_guardrail import InputGuardrail, GuardrailViolationError
from src.guardrails.pii_scrubber import PIIScrubber
from fastapi.responses import Response

app = FastAPI(
    title="Autonomous Multi-MCP Repository Auditor API",
    description="Backend API for Multi-MCP Code Audits & Architectural Reviews",
    version="2.0.0",
)

# Enable CORS for any frontend origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"


@app.get("/health")
async def health_check():
    return {"status": "ok", "service": "Multi-MCP Repo Auditor v2", "database": DB_BACKEND}


# ==========================================
# USER AUTHENTICATION & SESSION ROUTES
# ==========================================

@app.post("/api/auth/register", response_model=AuthResponse)
def register_user(req: UserRegisterRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == req.email.lower().strip()).first()
    if existing:
        raise HTTPException(status_code=400, detail="User with this email already exists.")

    new_user = User(
        email=req.email.lower().strip(),
        password_hash=hash_password(req.password),
        name=req.name or "Security Lead"
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    token = create_access_token({"sub": str(new_user.id), "email": new_user.email})
    return AuthResponse(
        access_token=token,
        user_id=new_user.id,
        email=new_user.email,
        name=new_user.name
    )


@app.post("/api/auth/login", response_model=AuthResponse)
def login_user(req: UserLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email.lower().strip()).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = create_access_token({"sub": str(user.id), "email": user.email})
    return AuthResponse(
        access_token=token,
        user_id=user.id,
        email=user.email,
        name=user.name
    )


@app.get("/api/auth/me")
def get_me(user: Optional[User] = Depends(get_current_user_optional)):
    if not user:
        return {"authenticated": False, "user": None}
    return {
        "authenticated": True,
        "user": {
            "id": user.id,
            "email": user.email,
            "name": user.name
        }
    }


# ==========================================
# MULTI-MCP AUDIT & PERSISTENCE ROUTES
# ==========================================

@app.post("/api/audit", response_model=AuditResponse)
async def trigger_audit(
    request: AuditRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Triggers an autonomous Multi-MCP repository audit (requires authenticated user).
    Clones the target GitHub repo and executes the LangGraph reasoning machine.
    Saves results to PostgreSQL / SQLite for the logged-in user.
    """
    try:
        repo = InputGuardrail.validate_repo_target(request.repo_url)
    except GuardrailViolationError as ge:
        raise HTTPException(status_code=400, detail=str(ge))

    try:
        workspace = set_active_workspace(repo)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to ingest repository: {str(e)}")

    initial_state = {
        "repo_target": repo,
        "max_iterations": request.max_iterations,
    }

    try:
        final_state = await repo_auditor_agent.ainvoke(initial_state)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Audit execution error: {str(e)}")

    summary = cost_tracker.get_summary()

    raw_findings = final_state.get("mcp_findings", [])
    findings = [
        MCPFinding(
            tool=f.get("tool", ""),
            args=f.get("args", {}),
            result=f.get("result", "")
        )
        for f in raw_findings
    ]

    raw_spans = final_state.get("trace_spans", [])
    spans = [
        TraceSpan(
            step=s.get("step", "span"),
            action=s.get("action", ""),
            duration_ms=s.get("duration_ms"),
            status=s.get("status", "success"),
            details=s.get("details", "")
        )
        for s in raw_spans
    ]

    report_md = final_state.get("audit_report_markdown") or "No audit report generated."

    # Persist audit run in PostgreSQL / SQLite
    audit_rec = AuditRecord(
        user_id=current_user.id if current_user else None,
        repo_target=repo,
        workspace_path=str(workspace),
        audit_report_markdown=report_md,
        total_calls=summary.total_calls,
        total_tokens=summary.total_tokens,
        actual_cost_usd=summary.actual_cost_usd,
        savings_percent=summary.savings_percent,
        trace_spans_json=json.dumps([s.model_dump() for s in spans]),
        created_at=datetime.now(timezone.utc)
    )
    db.add(audit_rec)
    db.commit()
    db.refresh(audit_rec)

    # Persist tool trajectories
    for f in findings:
        traj = MCPTrajectoryRecord(
            audit_id=audit_rec.id,
            tool_name=f.tool,
            query_target=str(f.args),
            finding_summary=f.result[:500]
        )
        db.add(traj)
    db.commit()

    # Automatically index audit findings and report in ChromaDB RAG Vector Store
    try:
        repo_rag.index_audit(
            audit_id=audit_rec.id,
            repo_target=repo,
            report_markdown=report_md,
            mcp_findings=[f.model_dump() for f in findings],
            workspace_path=str(workspace)
        )
    except Exception as rag_err:
        print(f"Warning: RAG indexing failed: {rag_err}")

    return AuditResponse(
        audit_id=audit_rec.id,
        repo_target=repo,
        workspace_path=str(workspace),
        mcp_findings=findings,
        trace_spans=spans,
        audit_report_markdown=report_md,
        cost_telemetry=CostMetrics(
            total_calls=summary.total_calls,
            total_tokens=summary.total_tokens,
            actual_cost_usd=summary.actual_cost_usd,
            savings_percent=summary.savings_percent
        ),
        created_at=audit_rec.created_at.isoformat()
    )


@app.get("/api/audits/history", response_model=List[AuditHistorySummary])
def get_audit_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Returns past audits saved strictly for the currently authenticated user."""
    audits = (
        db.query(AuditRecord)
        .filter(AuditRecord.user_id == current_user.id)
        .order_by(AuditRecord.created_at.desc())
        .limit(20)
        .all()
    )
    return [
        AuditHistorySummary(
            id=a.id,
            repo_target=a.repo_target,
            total_calls=a.total_calls,
            total_tokens=a.total_tokens,
            actual_cost_usd=a.actual_cost_usd,
            created_at=a.created_at.strftime("%Y-%m-%d %H:%M UTC")
        )
        for a in audits
    ]


@app.get("/api/audits/{audit_id}", response_model=AuditResponse)
def get_audit_by_id(
    audit_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    audit = (
        db.query(AuditRecord)
        .filter(AuditRecord.id == audit_id, AuditRecord.user_id == current_user.id)
        .first()
    )
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found or access denied.")

    findings = [
        MCPFinding(
            tool=t.tool_name,
            args={"target": t.query_target},
            result=t.finding_summary or ""
        )
        for t in audit.trajectories
    ]

    # Parse trace spans if stored
    spans = []
    if audit.trace_spans_json:
        try:
            raw_sp = json.loads(audit.trace_spans_json)
            spans = [TraceSpan(**s) for s in raw_sp]
        except Exception:
            spans = []

    return AuditResponse(
        audit_id=audit.id,
        repo_target=audit.repo_target,
        workspace_path=audit.workspace_path or "",
        mcp_findings=findings,
        trace_spans=spans,
        audit_report_markdown=audit.audit_report_markdown,
        cost_telemetry=CostMetrics(
            total_calls=audit.total_calls,
            total_tokens=audit.total_tokens,
            actual_cost_usd=audit.actual_cost_usd,
            savings_percent=audit.savings_percent
        ),
        created_at=audit.created_at.isoformat()
    )


# ==========================================
# REPO RAG Q&A & PDF EXPORT ENDPOINTS
# ==========================================

@app.post("/api/audit/chat", response_model=ChatAnswerResponse)
async def chat_with_audit_repo(
    req: ChatQuestionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    RAG-powered interactive Q&A assistant for a specific audited repository.
    Retrieves semantic chunks from ChromaDB and answers using Tier-2 reasoning.
    """
    try:
        clean_question = InputGuardrail.validate_chat_question(req.question)
    except GuardrailViolationError as ge:
        raise HTTPException(status_code=400, detail=str(ge))

    # Ensure audit exists and belongs to the logged-in user
    audit = (
        db.query(AuditRecord)
        .filter(AuditRecord.id == req.audit_id, AuditRecord.user_id == current_user.id)
        .first()
    )
    if not audit:
        raise HTTPException(status_code=404, detail="Audit record not found or access denied.")

    res = await repo_rag.answer_question(
        audit_id=req.audit_id,
        repo_target=req.repo_target or audit.repo_target,
        user_question=clean_question
    )

    return ChatAnswerResponse(
        answer=PIIScrubber.scrub(res["answer"]),
        audit_id=req.audit_id,
        repo_target=res["repo_target"],
        sources_used=res["sources_used"]
    )


@app.get("/api/audits/{audit_id}/pdf")
def download_audit_pdf(
    audit_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Generates and downloads a branded PDF security and architecture report for the owning user.
    """
    audit = (
        db.query(AuditRecord)
        .filter(AuditRecord.id == audit_id, AuditRecord.user_id == current_user.id)
        .first()
    )
    if not audit:
        raise HTTPException(status_code=404, detail="Audit record not found or access denied.")

    mcp_findings = [
        {"tool": t.tool_name, "args": t.query_target, "result": t.finding_summary}
        for t in audit.trajectories
    ]

    cost_dict = {
        "total_calls": audit.total_calls,
        "total_tokens": audit.total_tokens,
        "actual_cost_usd": audit.actual_cost_usd,
        "savings_percent": audit.savings_percent
    }

    clean_repo_name = audit.repo_target.rstrip("/").split("/")[-1].replace(".git", "")
    pdf_bytes = generate_audit_pdf(
        repo_target=audit.repo_target,
        audit_id=audit.id,
        report_markdown=audit.audit_report_markdown,
        cost_telemetry=cost_dict,
        mcp_findings=mcp_findings,
        created_at=audit.created_at.strftime("%Y-%m-%d %H:%M UTC")
    )

    filename = f"audit_report_{clean_repo_name}_#{audit.id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# Serve frontend static build if available
if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path == "health":
            raise HTTPException(status_code=404, detail="Not Found")
        file_path = FRONTEND_DIST / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(FRONTEND_DIST / "index.html")
