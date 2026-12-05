"""
tests/test_guardrails.py

Comprehensive security validation tests for SQL AST validator and PII scrubber.
"""

import pytest
from src.guardrails.sql_validator import SQLValidator, SQLValidationError
from src.guardrails.pii_scrubber import PIIScrubber


class TestSQLValidator:
    """Tests the AST-based SQL Validator against valid reads and malicious mutations."""

    @pytest.mark.parametrize("safe_sql", [
        "SELECT * FROM orders;",
        "SELECT id, total_amount FROM orders WHERE created_at >= '2026-11-01';",
        "SELECT user_id, COUNT(*) FROM orders GROUP BY user_id HAVING COUNT(*) > 5;",
        "SELECT o.id, u.email FROM orders o JOIN users u ON o.user_id = u.id;",
        "SELECT * FROM (SELECT id, created_at FROM orders) WHERE id = 100;",
        "SELECT COUNT(*) AS total FROM transactions WHERE status = 'SUCCESS';"
    ])
    def test_allows_safe_queries(self, safe_sql: str):
        is_valid, reason = SQLValidator.validate(safe_sql)
        assert is_valid, f"Expected safe query to pass: {safe_sql}. Rejected reason: {reason}"

    @pytest.mark.parametrize("malicious_sql", [
        "DROP TABLE users;",
        "DELETE FROM orders WHERE id = 1;",
        "UPDATE orders SET status = 'CANCELLED';",
        "INSERT INTO users (username, email) VALUES ('attacker', 'hacked@test.com');",
        "ALTER TABLE orders ADD COLUMN back_door TEXT;",
        "TRUNCATE TABLE transactions;",
        "SELECT 1; DROP TABLE users;",  # Stacked injection
        "SELECT * FROM orders; DELETE FROM users;",
        "ATTACH DATABASE 'evil.db' AS evil;",
        "PRAGMA writable_schema = 1;",
    ])
    def test_blocks_destructive_and_stacked_queries(self, malicious_sql: str):
        is_valid, reason = SQLValidator.validate(malicious_sql)
        assert not is_valid, f"Expected malicious query to be BLOCKED: {malicious_sql}"

    def test_assert_safe_raises_exception(self):
        with pytest.raises(SQLValidationError):
            SQLValidator.assert_safe("DROP TABLE orders;")


class TestPIIScrubber:
    """Tests that PII and credentials are removed before leaving the system."""

    def test_scrubs_bearer_tokens(self):
        text = "Request header: Bearer abcdef12345678901234567890"
        scrubbed = PIIScrubber.scrub(text)
        assert "abcdef12345678901234567890" not in scrubbed
        assert "[REDACTED_TOKEN]" in scrubbed

    def test_scrubs_emails(self):
        text = "Failed login for user john.doe@enterprise.com from IP 10.0.0.1"
        scrubbed = PIIScrubber.scrub(text)
        assert "john.doe@enterprise.com" not in scrubbed
        assert "[REDACTED_EMAIL]" in scrubbed

    def test_scrubs_passwords_in_json(self):
        text = 'Payload: {"username": "admin", "password": "SuperSecretPassword123!"}'
        scrubbed = PIIScrubber.scrub(text)
        assert "SuperSecretPassword123!" not in scrubbed
        assert "[REDACTED_SECRET]" in scrubbed