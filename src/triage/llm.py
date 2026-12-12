"""LLM access: an ordered chain of free providers with retries and fallback, plus tracing.

`with_fallbacks` objects can't `bind_tools`, so callers pass a transform (e.g. bind tools)
that is applied to every provider before the fallback chain is built.
"""

from collections.abc import Callable

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.runnables import Runnable

from triage.config import Settings, get_settings


def get_chat_models(settings: Settings | None = None) -> list[BaseChatModel]:
    """Providers in `llm_chain` order; any provider without a key/model is skipped."""
    s = settings or get_settings()
    models: list[BaseChatModel] = []
    for name in s.llm_chain:
        if name == "groq" and s.groq_api_key:
            from langchain_groq import ChatGroq

            models.append(ChatGroq(model=s.groq_model, api_key=s.groq_api_key,
                                   max_retries=s.max_retries, temperature=0))
        elif name == "gemini" and s.gemini_api_key:
            from langchain_google_genai import ChatGoogleGenerativeAI

            models.append(ChatGoogleGenerativeAI(model=s.gemini_model, google_api_key=s.gemini_api_key,
                                                 max_retries=s.max_retries, temperature=0))
        elif name == "ollama" and s.ollama_model:
            from langchain_ollama import ChatOllama

            models.append(ChatOllama(model=s.ollama_model, base_url=s.ollama_base_url,
                                     num_ctx=s.ollama_num_ctx, num_predict=s.ollama_num_predict,
                                     client_kwargs={"timeout": s.ollama_timeout_s}, temperature=0))
    if not models:
        raise RuntimeError("No LLM provider configured: set GROQ_API_KEY, GEMINI_API_KEY or OLLAMA_MODEL")
    return models


def chain(models: list[BaseChatModel], transform: Callable[[BaseChatModel], Runnable]) -> Runnable:
    """Apply `transform` to each provider and fall back to the next one on any error."""
    first, *rest = [transform(m) for m in models]
    return first.with_fallbacks(rest) if rest else first


def tracing_callbacks(settings: Settings | None = None) -> list:
    """Langfuse LangChain handler when keys are configured, otherwise no tracing."""
    s = settings or get_settings()
    if not (s.langfuse_public_key and s.langfuse_secret_key):
        return []
    from langfuse import Langfuse
    from langfuse.langchain import CallbackHandler

    Langfuse(public_key=s.langfuse_public_key, secret_key=s.langfuse_secret_key, host=s.langfuse_host)
    return [CallbackHandler(public_key=s.langfuse_public_key)]
