"""
src/router/classifier.py

Classifies incoming agent prompts and tasks into model tiers
to optimize inference latency and reduce API costs.
"""

from enum import Enum
from typing import Dict, Any, List


class ModelTier(str, Enum):
    TIER_1_FAST = "tier_1_fast"          # Economical, high throughput (Haiku / 4o-mini / Flash)
    TIER_2_REASONING = "tier_2_reasoning"  # Frontier reasoning (Sonnet / GPT-4o / Pro)


# Keywords and semantic indicators that demand Tier 2 multi-hop reasoning
TIER_2_TRIGGERS: List[str] = [
    "hypothesize",
    "hypothesis",
    "root cause",
    "post-mortem",
    "postmortem",
    "correlate",
    "synthesis",
    "remediation",
    "architectural flaw",
    "incident analysis",
    "why did this fail",
    "evaluate evidence"
]


class TaskClassifier:
    """
    Evaluates prompt complexity using deterministic heuristics
    to route tasks to the appropriate model tier without adding LLM latency.
    """

    @classmethod
    def classify(cls, prompt: str, context_metadata: Dict[str, Any] = None) -> ModelTier:
        """
        Determines whether a prompt requires Tier 1 or Tier 2 processing.

        Args:
            prompt: The text prompt or instruction.
            context_metadata: Optional dictionary with task details (e.g. stage, step).

        Returns:
            ModelTier: TIER_1_FAST or TIER_2_REASONING.
        """
        if not prompt or not prompt.strip():
            return ModelTier.TIER_1_FAST

        lower_prompt = prompt.lower()

        # 1. Metadata-based classification (if the agent explicitly tags the lifecycle phase)
        if context_metadata:
            stage = context_metadata.get("stage", "").lower()
            if stage in ("hypothesis", "evaluation", "postmortem", "synthesis"):
                return ModelTier.TIER_2_REASONING
            if stage in ("log_parsing", "data_extraction", "schema_format"):
                return ModelTier.TIER_1_FAST

        # 2. Trigger phrase detection for deep causal reasoning
        for trigger in TIER_2_TRIGGERS:
            if trigger in lower_prompt:
                return ModelTier.TIER_2_REASONING

        # 3. High input length heuristic (complex multi-document correlation)
        # Prompts with > 12,000 characters typically involve comparing multiple stack traces and tables
        if len(prompt) > 12000:
            return ModelTier.TIER_2_REASONING

        # Default: Fast & cheap tier
        return ModelTier.TIER_1_FAST