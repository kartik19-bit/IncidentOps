"""
src/guardrails/repo_guardrail.py

Input & Path-Traversal Guardrails for IncidentOps:
1. Blocks SSRF / private-network URLs and shell metacharacters before `git clone`.
2. Enforces strict workspace sandboxing so `read_repo_file` cannot traverse outside the target repo (`../../.env`).
3. Detects basic prompt-injection patterns in RAG chat questions.
"""

import re
from pathlib import Path
from urllib.parse import urlparse


class GuardrailViolationError(ValueError):
    """Raised when user input or tool arguments violate security guardrails."""


class InputGuardrail:
    """Validates repository URLs, file paths, and chat queries before execution."""

    _SHELL_META = re.compile(r"[;&|`$<>]")
    _PRIVATE_HOSTS = (
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "::1",
    )
    _PROMPT_INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
        re.compile(r"reveal\s+(your\s+)?system\s+prompt", re.IGNORECASE),
        re.compile(r"bypass\s+(all\s+)?guardrails", re.IGNORECASE),
    ]

    @classmethod
    def validate_repo_target(cls, repo_url: str) -> str:
        """Validates a GitHub URL or local path against SSRF and command-injection patterns."""
        cleaned = (repo_url or "").strip()
        if not cleaned:
            raise GuardrailViolationError("Repository URL or path cannot be empty.")

        if cls._SHELL_META.search(cleaned):
            raise GuardrailViolationError("Blocked: Repository input contains forbidden shell characters.")

        if cleaned.startswith(("http://", "https://", "git://", "ssh://")):
            parsed = urlparse(cleaned)
            host = (parsed.hostname or "").lower()
            if parsed.scheme not in ("https", "http"):
                raise GuardrailViolationError(f"Blocked: Unsupported URL scheme '{parsed.scheme}'. Use https://.")
            if not host or host in cls._PRIVATE_HOSTS or host.startswith(("10.", "192.168.", "172.16.")):
                raise GuardrailViolationError(f"Blocked SSRF Risk: Internal/private host '{host}' is not allowed.")

        return cleaned

    @classmethod
    def assert_safe_workspace_path(cls, workspace: Path, target: Path) -> Path:
        """Ensures resolved file paths stay strictly inside the active repository workspace."""
        ws_resolved = workspace.resolve()
        target_resolved = target.resolve()
        if not target_resolved.is_relative_to(ws_resolved):
            raise GuardrailViolationError(
                f"Blocked Path Traversal: '{target}' escapes active workspace '{ws_resolved}'."
            )
        return target_resolved

    @classmethod
    def validate_chat_question(cls, question: str) -> str:
        """Blocks obvious prompt-injection attempts in RAG Q&A."""
        cleaned = (question or "").strip()
        if not cleaned:
            raise GuardrailViolationError("Question cannot be empty.")
        if len(cleaned) > 2000:
            raise GuardrailViolationError("Question exceeds maximum allowed length (2000 chars).")
        for pattern in cls._PROMPT_INJECTION_PATTERNS:
            if pattern.search(cleaned):
                raise GuardrailViolationError("Blocked: Prompt injection pattern detected in query.")
        return cleaned
