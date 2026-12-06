"""
src/db/database.py

Database Persistence Layer with PostgreSQL & SQLite Fallback.
Stores:
1. User Accounts (id, email, hashed_password, created_at)
2. Audit Runs (id, user_id, repo_target, findings_count, report_markdown, cost_usd, created_at)
3. MCP Tool Trajectory Logs (id, audit_id, tool_name, query_args, result_snippet, timestamp)

Supports PostgreSQL connection string via DATABASE_URL or POSTGRES_URL.
If PostgreSQL is not running or credentials are not supplied, gracefully falls back to local SQLite.
"""

import os
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any
from dotenv import load_dotenv
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Text, DateTime, ForeignKey, Boolean
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from src.config import settings

load_dotenv()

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


# Connect to PostgreSQL if configured, otherwise fallback to appdata SQLite (outside repo)
_appdata_dir = Path(os.getenv("LOCALAPPDATA", Path.home())) / "IncidentOps"
_appdata_dir.mkdir(parents=True, exist_ok=True)
_fallback_db_file = _appdata_dir / "audit_storage.db"

raw_db_url = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL")
if raw_db_url:
    if raw_db_url.startswith("postgres://"):
        raw_db_url = raw_db_url.replace("postgres://", "postgresql://", 1)
    DB_URL = raw_db_url
else:
    DB_URL = f"sqlite:///{_fallback_db_file}"

DB_BACKEND = "postgresql" if DB_URL.startswith("postgresql") else "sqlite"

try:
    engine = create_engine(DB_URL, echo=False)
    # Test connection
    with engine.connect() as conn:
        pass
except Exception as db_err:
    print(f"[DB Warning] Could not connect to configured DB ({db_err}); falling back to SQLite at {_fallback_db_file}")
    DB_URL = f"sqlite:///{_fallback_db_file}"
    DB_BACKEND = "sqlite"
    engine = create_engine(DB_URL, echo=False)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Create tables
Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    """Hashes a password with SHA-256 and salt."""
    salt = "incidentops_secure_salt_2026"
    return hashlib.sha256((password + salt).encode("utf-8")).hexdigest()


def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed
