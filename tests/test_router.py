"""
tests/test_router.py

Verifies Semantic Router classification and financial cost tracking.
"""

import pytest
from src.router.classifier import TaskClassifier, ModelTier
from src.router.cost_tracker import CostTracker


class TestTaskClassifier:
    """Verifies prompt tier classification logic."""

    def test_classifies_fast_tier_for_simple_tasks(self):
        tier = TaskClassifier.classify("Extract the status code from this line")
        assert tier == ModelTier.TIER_1_FAST

    def test_classifies_reasoning_tier_for_hypotheses(self):
        tier = TaskClassifier.classify("Hypothesize the root cause of the database connection saturation")
        assert tier == ModelTier.TIER_2_REASONING

    def test_respects_explicit_metadata_stage(self):
        tier = TaskClassifier.classify("Check query", context_metadata={"stage": "hypothesis"})
        assert tier == ModelTier.TIER_2_REASONING


class TestCostTracker:
    """Verifies token recording and financial savings calculations."""

    def test_tracks_tokens_and_calculates_savings(self):
        tracker = CostTracker()
        
        # 1. Record a cheap Tier 1 call (Haiku)
        tracker.record_call(
            model="claude-3-5-haiku-latest",
            tier="tier_1_fast",
            prompt_tokens=2000,
            completion_tokens=400
        )

        summary = tracker.get_summary()
        assert summary.total_calls == 1
        assert summary.total_tokens == 2400
        assert summary.actual_cost_usd < summary.baseline_cost_usd
        assert summary.savings_percent > 0.0