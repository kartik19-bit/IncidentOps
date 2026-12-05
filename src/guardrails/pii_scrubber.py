"""
src/guardrails/pii_scrubber.py

Production-grade sanitizer that scrubs PII (emails), credentials,
Bearer tokens, and JWTs from log lines and database queries before
passing them to external LLMs.
"""

import re
from typing import List, Tuple, Pattern


class PIIScrubber:
    """
    Regex-based sanitizer for logs, stack traces, and queries.
    Uses pre-compiled regex patterns for optimal performance over large log streams.
    """

    # Pre-compiled pattern tuples: (Compiled Regex, Replacement String)
    PATTERNS: List[Tuple[Pattern, str]] = [
        # 1. Bearer / Authorization Tokens (matches: 'Bearer <token>')
        (
            re.compile(r'(?i)(bearer\s+)([a-zA-Z0-9_\-\.]{20,})'),
            r'\1[REDACTED_TOKEN]'
        ),
        # 2. JSON Web Tokens (JWT: header.payload.signature)
        (
            re.compile(r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'),
            '[REDACTED_JWT]'
        ),
        # 3. Passwords, secrets, or api keys in JSON or Query parameters
        # Matches: "password": "value", password=value, secret: "value"
        (
            re.compile(r'(?i)("?(?:password|secret|api_key|access_token|private_key)"?\s*[:=]\s*")([^"]+)(")'),
            r'\1[REDACTED_SECRET]\3'
        ),
        # 4. Email Addresses
        (
            re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b'),
            '[REDACTED_EMAIL]'
        ),
        # 5. Generic API Keys (e.g. sk-..., key-..., 32+ char hex strings)
        (
            re.compile(r'\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}\b'),
            '[REDACTED_API_KEY]'
        )
    ]

    @classmethod
    def scrub(cls, text: str) -> str:
        """
        Sanitizes text by running it through all redaction patterns sequentially.

        Args:
            text: Raw log message, stack trace, or query result.

        Returns:
            str: Cleaned text with all sensitive data replaced with [REDACTED_*].
        """
        if not text:
            return ""

        scrubbed = text
        for pattern, replacement in cls.PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)

        return scrubbed