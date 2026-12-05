"""
tests/test_agent_evals.py

End-to-end evaluation benchmark verifying autonomous triage resolution.
"""

import asyncio
from src.agent.graph import incident_agent


def test_end_to_end_504_incident_triage():
    """
    Simulates a live 504 checkout incident and verifies the agent:
    1. Collects evidence of connection pool exhaustion and slow queries.
    2. Achieves >= 85% confidence score.
    3. Identifies the root cause and generates the exact index remediation DDL.
    """
    async def run_eval():
        initial_state = {
            "alert": "HTTP 504 Gateway Timeout during checkout on /api/v1/orders/recent",
            "target_service": "order-management-service"
        }
        return await incident_agent.ainvoke(initial_state)

    final_state = asyncio.run(run_eval())

    # Assertions
    assert final_state["is_resolved"] is True
    assert final_state["confidence_score"] >= 0.85
    assert len(final_state["evidence"]) >= 2
    assert "orders" in str(final_state["root_cause"]).lower()
    assert "idx_orders_created_at" in str(final_state["remediation_plan"])
