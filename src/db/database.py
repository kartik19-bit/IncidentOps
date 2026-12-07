"""
src/db/database.py

Database Engine, Session Management & Auth Helpers.
Connects to PostgreSQL via DATABASE_URL / POSTGRES_URL, with an AppData SQLite fallback.
"""

import os
import hashlib
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.db.models import Base, User, AuditRecord, MCPTrajectoryRecord

load_dotenv()

# Connect to PostgreSQL if configured, otherwise fallback to appdata SQLite (outside repo)
_appdata_dir = Path(os.getenv("LOCALAPPDATA", Path.home())) / "IncidentOps"
_appdata_dir.mkdir(parents=True, exist_ok=True)
_fallback_db_file = _appdata_dir / "audit_storage.db"

raw_db_url = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL")
if raw_db_url:
    if raw_db_url.startswith("postgres://"):
        raw_db_url = raw_db_url.replace("postgres://", "postgresql+psycopg2://", 1)
    elif raw_db_url.startswith("postgresql://"):
        raw_db_url = raw_db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
    DB_URL = raw_db_url
else:
    DB_URL = f"sqlite:///{_fallback_db_file}"

DB_BACKEND = "postgresql" if DB_URL.startswith("postgresql") else "sqlite"

try:
    engine = create_engine(DB_URL, echo=False)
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
