"""
src/agent/workspace.py

Dynamic Workspace & GitHub Repo Ingestion Manager.
Allows the user to pass ANY local folder path OR any public GitHub repository URL.
Automatically shallow-clones the repo into a temporary isolated workspace for auditing.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

# Base scratch directory for downloaded repositories - kept outside project root so file watchers (uvicorn/WatchFiles) are not triggered
SCRATCH_DIR = Path(tempfile.gettempdir()) / "incidentops_repo_cache"
SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

_ACTIVE_WORKSPACE: Path = Path.cwd()


def set_active_workspace(path_or_url: str) -> Path:
    """
    Sets the active workspace. If a GitHub URL is provided (e.g., https://github.com/owner/repo),
    it shallow-clones the repository locally so the agent can inspect and audit it.
    """
    global _ACTIVE_WORKSPACE

    # Check if input is a GitHub repository URL
    if path_or_url.startswith("http://") or path_or_url.startswith("https://") or "github.com" in path_or_url:
        repo_name = path_or_url.rstrip("/").split("/")[-1].replace(".git", "")
        target_dir = SCRATCH_DIR / repo_name

        if not target_dir.exists():
            # Perform lightweight shallow clone (depth 1) for rapid analysis
            cmd = ["git", "clone", "--depth", "1", path_or_url, str(target_dir)]
            try:
                subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=60)
            except Exception as e:
                raise RuntimeError(f"Failed to clone GitHub repository from '{path_or_url}': {str(e)}")

        _ACTIVE_WORKSPACE = target_dir
        return _ACTIVE_WORKSPACE

    # Local directory path
    target = Path(path_or_url).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target repository or project directory does not exist: {target}")

    _ACTIVE_WORKSPACE = target
    return _ACTIVE_WORKSPACE


def get_active_workspace() -> Path:
    """Returns the current target workspace path."""
    global _ACTIVE_WORKSPACE
    return _ACTIVE_WORKSPACE
