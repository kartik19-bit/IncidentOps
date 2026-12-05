"""
tests/test_agent_trajectory.py

Agentic Evaluation Harness:
Tests the autonomous Multi-Agent Swarm on 5 core engineering criteria:
1. Multi-Specialist Tool Dispatch: Telemetry & Database evidence collection.
2. Episodic Vector Memory (ChromaDB RAG): Historical runbook similarity retrieval.
3. Swarm Commander Synthesis: Ground-truth root cause matching.
4. SLA Remediation Proposal: Valid CREATE INDEX statement.
5. Deterministic Resolution SLA: Incident marked resolved with post-mortem generated.
"""

import pytest

from src.agent.graph import incident_agent
from tests.eval_dataset import EVAL_BENCHMARKS


@pytest.mark.asyncio
async def test_agent_evals_database_timeout():
    """
    Evaluates the multi-agent swarm on the primary database timeout scenario:
    Verifies multi-specialist dispatch, vector memory retrieval, and root cause accuracy.
    """
    scenario = EVAL_BENCHMARKS[0]  # db_timeout_missing_index

    initial_state = {
        "alert": scenario["alert"],
        "target_service": scenario["target_service"],
    }

    final_state = await incident_agent.ainvoke(initial_state)

    # 1. Swarm Resolution Audit
    assert final_state.get("is_resolved") is True, "Swarm should mark incident as resolved"
    assert final_state.get("confidence_score", 0) >= 0.85, "Confidence score must be >= 85%"

    # 2. Multi-Specialist Evidence Audit (Autonomous Tool Selection)
    evidence = final_state.get("evidence", [])
    evidence_types = {e.get("type") for e in evidence}
    assert "query_service_logs" in evidence_types, "LLM must call query_service_logs"
    assert "analyze_slow_queries" in evidence_types, "LLM must call analyze_slow_queries"
    assert "search_runbook_memory" in evidence_types, "LLM must call search_runbook_memory"

    # 3. ChromaDB Episodic Memory Match Audit
    raw_runbooks = next(e["findings"] for e in evidence if e["type"] == "search_runbook_memory")
    import json
    runbooks = json.loads(raw_runbooks) if isinstance(raw_runbooks, str) else raw_runbooks
    assert len(runbooks) > 0, "ChromaDB must return at least 1 matching runbook"
    matched_ids = [rb["id"] for rb in runbooks]
    assert "RB-001-DB-TIMEOUT" in matched_ids, "Should match RB-001-DB-TIMEOUT from vector store"

    # 4. Ground-Truth Diagnosis Audit
    root_cause = final_state.get("root_cause", "").lower()
    has_keyword = any(kw in root_cause for kw in scenario["expected_root_cause_keywords"])
    assert has_keyword, f"Root cause '{root_cause}' must contain one of {scenario['expected_root_cause_keywords']}"

    # 5. Remediation Plan Audit
    remediation = final_state.get("remediation_plan", "")
    assert "CREATE INDEX" in remediation.upper(), "Remediation plan must propose a CREATE INDEX statement"
    assert final_state.get("postmortem_markdown") is not None, "Post-mortem markdown must be generated"


@pytest.mark.asyncio
async def test_agent_evals_trajectory_bounds():
    """
    Evaluates that the agent swarm handles diverse alerts deterministically.
    """
    initial_state = {
        "alert": "Unknown transient intermittent packet drop",
        "target_service": "mesh-proxy",
    }

    final_state = await incident_agent.ainvoke(initial_state)
    assert final_state.get("is_resolved") is True
    assert final_state.get("postmortem_markdown") is not None, "Agent must produce post-mortem"


@pytest.mark.parametrize("benchmark", EVAL_BENCHMARKS)
@pytest.mark.asyncio
async def test_agent_evals_across_all_benchmarks(benchmark):
    """
    Evaluates the agent dynamically across all 4 operational incident domains:
    1. Database Query Bottlenecks (504 Timeout)
    2. Host Resource Exhaustion (CPU/Memory Spikes)
    3. Code Regression / Deployment Drift (500 Spike)
    4. Downstream Network Outages (502 Bad Gateway)
    Verifies ground-truth root cause keywords and relevant tool selection for any input.
    """
    initial_state = {
        "alert": benchmark["alert"],
        "target_service": benchmark["target_service"],
    }

    final_state = await incident_agent.ainvoke(initial_state)

    # 1. Verification of Resolution
    assert final_state.get("is_resolved") is True, f"Incident {benchmark['id']} must be marked resolved"

    # 2. Tool Relevance Audit
    evidence = final_state.get("evidence", [])
    evidence_types = {e.get("type") for e in evidence}
    assert any(tool in evidence_types for tool in benchmark["expected_tools"]), (
        f"For alert '{benchmark['alert']}', expected one of {benchmark['expected_tools']}, got {evidence_types}"
    )

    # 3. Ground-Truth Root Cause Keyword Audit
    root_cause = final_state.get("root_cause", "").lower()
    has_keyword = any(kw in root_cause for kw in benchmark["expected_root_cause_keywords"])
    assert has_keyword, (
        f"Root cause '{root_cause}' must match keywords in {benchmark['expected_root_cause_keywords']}"
    )


