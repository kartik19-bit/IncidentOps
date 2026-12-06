"""
src/db/models.py

SQLAlchemy ORM Models for IncidentOps:
- User: Authenticated user accounts
- AuditRecord: Completed repository audits, cost telemetry, and execution trace spans
- MCPTrajectoryRecord: Individual MCP tool calls & findings linked to an audit
"""

from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, Text, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    name = Column(String(100), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    audits = relationship("AuditRecord", back_populates="user", cascade="all, delete-orphan")


class AuditRecord(Base):
    __tablename__ = "audit_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    repo_target = Column(String(500), nullable=False, index=True)
    workspace_path = Column(String(500), nullable=True)
    audit_report_markdown = Column(Text, nullable=False)
    total_calls = Column(Integer, default=0)
    total_tokens = Column(Integer, default=0)
    actual_cost_usd = Column(Float, default=0.0)
    savings_percent = Column(Float, default=0.0)
    trace_spans_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    user = relationship("User", back_populates="audits")
    trajectories = relationship("MCPTrajectoryRecord", back_populates="audit", cascade="all, delete-orphan")


class MCPTrajectoryRecord(Base):
    __tablename__ = "mcp_trajectories"

    id = Column(Integer, primary_key=True, autoincrement=True)
    audit_id = Column(Integer, ForeignKey("audit_records.id"), nullable=False, index=True)
    tool_name = Column(String(100), nullable=False)
    query_target = Column(Text, nullable=True)
    finding_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    audit = relationship("AuditRecord", back_populates="trajectories")
