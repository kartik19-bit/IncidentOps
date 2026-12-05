"""
src/api/schemas.py

Pydantic schemas for the Autonomous Multi-MCP Repository Auditor API.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime
from pydantic import BaseModel, Field


class UserRegisterRequest(BaseModel):
    email: str = Field(..., description="User email address")
    password: str = Field(..., min_length=4)
    name: Optional[str] = "Security Lead"


class UserLoginRequest(BaseModel):
    email: str
    password: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: int
    email: str
    name: Optional[str]


class AuditRequest(BaseModel):
    repo_url: str = Field(..., description="Public GitHub repository URL or local project path")
    max_iterations: int = Field(default=6, ge=1, le=15, description="Max tool iterations budget")


class MCPFinding(BaseModel):
    tool: str
    args: Dict[str, Any]
    result: str


class CostMetrics(BaseModel):
    total_calls: int
    total_tokens: int
    actual_cost_usd: float
    savings_percent: float


class TraceSpan(BaseModel):
    step: str
    action: str
    duration_ms: Optional[float] = None
    status: str = "success"
    details: Optional[str] = None


class AuditResponse(BaseModel):
    audit_id: Optional[int] = None
    repo_target: str
    workspace_path: str
    mcp_findings: List[MCPFinding]
    trace_spans: List[TraceSpan] = []
    audit_report_markdown: str
    cost_telemetry: CostMetrics
    created_at: Optional[str] = None


class AuditHistorySummary(BaseModel):
    id: int
    repo_target: str
    total_calls: int
    total_tokens: int
    actual_cost_usd: float
    created_at: str


class ChatQuestionRequest(BaseModel):
    audit_id: int
    repo_target: str
    question: str


class ChatAnswerResponse(BaseModel):
    answer: str
    audit_id: int
    repo_target: str
    sources_used: int
