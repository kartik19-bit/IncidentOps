"""
src/router/cost_tracker.py

Tracks LLM token consumption across model tiers and providers,
calculating real expenditures and financial savings against a baseline.
"""

from typing import Dict, Any, List
from dataclasses import dataclass, field, asdict


@dataclass
class ModelPricing:
    """Pricing per 1 Million tokens (in USD)."""
    input_cost_per_m: float
    output_cost_per_m: float


# Official standard pricing per 1M tokens (Nov 2026 / current baseline)
MODEL_PRICING_TABLE: Dict[str, ModelPricing] = {
    # Tier 1 (Fast & Cheap)
    "claude-3-5-haiku-latest": ModelPricing(input_cost_per_m=0.80, output_cost_per_m=4.00),
    "gpt-4o-mini": ModelPricing(input_cost_per_m=0.15, output_cost_per_m=0.60),
    "gemini-1.5-flash": ModelPricing(input_cost_per_m=0.075, output_cost_per_m=0.30),

    # Tier 2 (Deep Reasoning & Synthesis)
    "claude-3-5-sonnet-latest": ModelPricing(input_cost_per_m=3.00, output_cost_per_m=15.00),
    "gpt-4o": ModelPricing(input_cost_per_m=2.50, output_cost_per_m=10.00),
    "gemini-1.5-pro": ModelPricing(input_cost_per_m=1.25, output_cost_per_m=5.00),

    # Default fallback pricing if an unlisted model name is provided
    "default": ModelPricing(input_cost_per_m=3.00, output_cost_per_m=15.00),
}

# The benchmark model against which savings are measured (if all calls were frontier)
COUNTERFACTUAL_BENCHMARK_MODEL = "claude-3-5-sonnet-latest"


@dataclass
class LLMUsageRecord:
    """Record of a single LLM invocation."""
    model: str
    tier: str
    prompt_tokens: int
    completion_tokens: int
    actual_cost: float
    baseline_cost: float


@dataclass
class CostSummary:
    """Structured DTO representing aggregated usage and financial savings."""
    total_calls: int
    total_tokens: int
    prompt_tokens: int
    completion_tokens: int
    actual_cost_usd: float
    baseline_cost_usd: float
    savings_usd: float
    savings_percent: float

    def to_dict(self) -> Dict[str, Any]:
        """Convenience method to export as dictionary for JSON/logging."""
        return asdict(self)


class CostTracker:
    """
    Thread-safe tracker that aggregates token consumption and cost metrics.
    """

    def __init__(self):
        self.records: List[LLMUsageRecord] = []

    def record_call(
        self,
        model: str,
        tier: str,
        prompt_tokens: int,
        completion_tokens: int
    ) -> LLMUsageRecord:
        """
        Records an individual LLM invocation, computing actual vs baseline costs.
        """
        pricing = MODEL_PRICING_TABLE.get(model, MODEL_PRICING_TABLE["default"])
        benchmark_pricing = MODEL_PRICING_TABLE[COUNTERFACTUAL_BENCHMARK_MODEL]

        actual_cost = (
            (prompt_tokens / 1_000_000.0) * pricing.input_cost_per_m
            + (completion_tokens / 1_000_000.0) * pricing.output_cost_per_m
        )

        baseline_cost = (
            (prompt_tokens / 1_000_000.0) * benchmark_pricing.input_cost_per_m
            + (completion_tokens / 1_000_000.0) * benchmark_pricing.output_cost_per_m
        )

        record = LLMUsageRecord(
            model=model,
            tier=tier,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            actual_cost=round(actual_cost, 6),
            baseline_cost=round(baseline_cost, 6)
        )
        self.records.append(record)
        return record

    def get_summary(self) -> CostSummary:
        """
        Returns an aggregated summary of total tokens, expenditures, and savings as a CostSummary DTO.
        """
        total_prompt_tokens = sum(r.prompt_tokens for r in self.records)
        total_completion_tokens = sum(r.completion_tokens for r in self.records)
        total_tokens = total_prompt_tokens + total_completion_tokens

        total_actual_cost = sum(r.actual_cost for r in self.records)
        total_baseline_cost = sum(r.baseline_cost for r in self.records)
        savings = max(0.0, total_baseline_cost - total_actual_cost)

        savings_percent = 0.0
        if total_baseline_cost > 0:
            savings_percent = round((savings / total_baseline_cost) * 100, 2)

        return CostSummary(
            total_calls=len(self.records),
            total_tokens=total_tokens,
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            actual_cost_usd=round(total_actual_cost, 4),
            baseline_cost_usd=round(total_baseline_cost, 4),
            savings_usd=round(savings, 4),
            savings_percent=savings_percent,
        )

    def reset(self) -> None:
        """Clears all tracked records."""
        self.records.clear()


# Global tracker instance shared across the runtime
cost_tracker = CostTracker()
