"""
src/guardrails/sql_validator.py

Production-grade SQL AST validator using sqlglot.
Guarantees that an LLM agent cannot execute any mutating, DDL, or stacked statements.
"""

from typing import Tuple, Optional, Set, Type
import sqlglot 
from sqlglot import exp


class SQLValidationError(Exception):
    """Custom exception raised when a query violates safety guardrails."""
    pass


# Tuple of forbidden AST node types from sqlglot.exp
# If ANY of these nodes appear anywhere in the syntax tree, the query is immediately rejected.
FORBIDDEN_EXPRESSIONS: Tuple[Type[exp.Expression], ...] = (
    exp.Insert,      # INSERT INTO ...
    exp.Update,      # UPDATE table SET ...
    exp.Delete,      # DELETE FROM ...
    exp.Drop,        # DROP TABLE / DROP VIEW ...
    exp.Alter,       # ALTER TABLE ...
    exp.Create,      # CREATE TABLE / CREATE INDEX ...
    exp.Command,     # SQLite specific commands (e.g. VACUUM, PRAGMA when parsed as command)
    exp.Pragma,      # Direct PRAGMA execution
)


class SQLValidator:
    """
    Validates SQL queries against a strict read-only policy using AST traversal.
    """

    @classmethod
    def validate(cls, sql: str, dialect: str = "sqlite") -> Tuple[bool, Optional[str]]:
        """
        Validates whether a SQL query string is safe to execute.

        Args:
            sql: The raw SQL query string from the agent or user.
            dialect: The SQL dialect (default: "sqlite"). Can be "postgres", "mysql", etc.

        Returns:
            Tuple[bool, Optional[str]]: 
                - (True, None) if the query is safe.
                - (False, "Reason for rejection") if unsafe.
        """
        # Guard 1: Empty or whitespace-only input
        if not sql or not sql.strip():
            return False, "Query cannot be empty."

        cleaned_sql = sql.strip()

        # Guard 2: AST Parsing
        try:
            parsed_statements = sqlglot.parse(cleaned_sql, read=dialect)
        except Exception as exc:
            # If the SQL is syntactically invalid or cannot be parsed, reject it immediately
            return False, f"SQL Syntax/Parsing Error: {str(exc)}"

        # Guard 3: Reject empty AST
        if not parsed_statements:
            return False, "No valid SQL statement found."

        # Guard 4: Strictly reject stacked / multi-statement execution
        # An attacker or hallucinating LLM might try: "SELECT 1; DROP TABLE users;"
        if len(parsed_statements) > 1:
            return False, (
                f"Stacked/multi-statement queries are forbidden. "
                f"Found {len(parsed_statements)} statements."
            )

        root = parsed_statements[0]
        if root is None:
            return False, "Unable to resolve SQL root expression."

        # Guard 5: The root expression MUST be a SELECT statement
        # This catches top-level DROP, DELETE, INSERT, etc.
        if not isinstance(root, exp.Select):
            return False, (
                f"Only SELECT statements are permitted. "
                f"Received statement type: '{root.key.upper()}'"
            )

        # Guard 6: Deep AST Walk
        # Walk the entire syntax tree to catch any sneaky mutations embedded inside subqueries or CTEs.
        for node in root.walk():
            if isinstance(node, FORBIDDEN_EXPRESSIONS):
                return False, (
                    f"Forbidden operation '{node.key.upper()}' detected inside query AST."
                )

        return True, None

    @classmethod
    def assert_safe(cls, sql: str, dialect: str = "sqlite") -> None:
        """
        Raises SQLValidationError if the query is unsafe.
        Convenience wrapper for database execution callers.
        """
        is_valid, reason = cls.validate(sql, dialect=dialect)
        if not is_valid:
            raise SQLValidationError(reason)