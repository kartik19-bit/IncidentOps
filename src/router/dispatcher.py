"""
src/router/dispatcher.py - Clean & Minimal

Returns native LangChain models with automatic .with_fallbacks()
for clean multi-provider failover.
"""

from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI

from src.config import settings
from src.router.classifier import ModelTier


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
