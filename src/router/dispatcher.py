"""
src/router/dispatcher.py - Clean & Minimal

Uses native LangChain models with automatic .with_fallbacks()
for clean multi-provider failover and cost tracking.
"""

from typing import Dict, Any, Optional
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI

from src.config import settings
from src.router.classifier import TaskClassifier, ModelTier
from src.router.cost_tracker import cost_tracker


def get_model_chain(tier: ModelTier):
    """
    Returns primary model with automatic fallback.
    If ANTHROPIC_API_KEY is present and valid, use Claude; otherwise directly use OpenAI
    so requests don't waste 30-60 seconds timing out trying an empty Anthropic endpoint!
    """
    has_anthropic = bool(settings.ANTHROPIC_API_KEY and not settings.ANTHROPIC_API_KEY.startswith("your_"))
    
    if tier == ModelTier.TIER_1_FAST:
        openai_model = ChatOpenAI(
            model="gpt-4o-mini",
            api_key=settings.OPENAI_API_KEY,
            timeout=30.0
        )
        if has_anthropic:
            primary = ChatAnthropic(
                model="claude-3-5-haiku-latest",
                api_key=settings.ANTHROPIC_API_KEY,
                timeout=30.0
            )
            return primary.with_fallbacks([openai_model])
        return openai_model
    else:
        openai_model = ChatOpenAI(
            model="gpt-4o",
            api_key=settings.OPENAI_API_KEY,
            timeout=45.0
        )
        if has_anthropic:
            primary = ChatAnthropic(
                model="claude-3-5-sonnet-latest",
                api_key=settings.ANTHROPIC_API_KEY,
                timeout=45.0
            )
            return primary.with_fallbacks([openai_model])
        return openai_model


class ModelDispatcher:
    """Dispatches prompts to the appropriate model tier with automatic failover."""

    async def dispatch(
        self,
        prompt: str,
        system_prompt: str = "",
        context_metadata: Dict[str, Any] = None,
        forced_tier: Optional[ModelTier] = None
    ) -> Dict[str, Any]:
        # 1. Decide Tier: Fast vs Deep Reasoning
        tier = forced_tier or TaskClassifier.classify(prompt, context_metadata=context_metadata)

        # 2. Check if API keys exist - Fail fast, no fake simulation!
        has_api_key = bool(
            (settings.ANTHROPIC_API_KEY and not settings.ANTHROPIC_API_KEY.startswith("your_"))
            or (settings.OPENAI_API_KEY and not settings.OPENAI_API_KEY.startswith("your_"))
        )

        if not has_api_key:
            raise ValueError(
                f"Configuration Error: Missing API key for {tier.value}. Please configure ANTHROPIC_API_KEY "
                "or OPENAI_API_KEY in .env to run the LLM Router."
            )

        # 3. Execute with automatic fallback
        chain = get_model_chain(tier)
        messages = []
        if system_prompt:
            messages.append(SystemMessage(content=system_prompt))
        messages.append(HumanMessage(content=prompt))

        response = await chain.ainvoke(messages)

        # 4. Record tokens in our cost tracker
        model_name = getattr(response, "response_metadata", {}).get("model_name", "unknown")
        usage = getattr(response, "usage_metadata", {}) or {}
        input_tokens = usage.get("input_tokens", len(prompt) // 4)
        output_tokens = usage.get("output_tokens", 150)

        cost_tracker.record_call(model_name, tier.value, input_tokens, output_tokens)

        return {
            "content": response.content,
            "tier": tier.value,
            "model_used": model_name
        }


# Global dispatcher instance
dispatcher = ModelDispatcher()
