from fakes import FailingChatModel, ScriptedChatModel
from langchain_core.messages import AIMessage

from triage.config import Settings
from triage.llm import chain, get_chat_models, tracing_callbacks


def test_chain_skips_providers_without_keys():
    models = get_chat_models(Settings(_env_file=None, ollama_model="qwen3:8b"))
    assert len(models) == 1
    assert type(models[0]).__name__ == "ChatOllama"


def test_chain_follows_configured_order():
    s = Settings(_env_file=None, groq_api_key="g", gemini_api_key="m", ollama_model="q",
                 llm_chain=["ollama", "groq"])
    names = [type(m).__name__ for m in get_chat_models(s)]
    assert names == ["ChatOllama", "ChatGroq"]


def test_falls_back_on_rate_limit():
    ok = ScriptedChatModel(responses=[AIMessage(content="ok")])
    runnable = chain([FailingChatModel(), ok], lambda m: m)
    assert runnable.invoke("hi").content == "ok"


def test_no_langfuse_without_keys():
    assert tracing_callbacks(Settings(_env_file=None)) == []


def test_ollama_context_window_fits_agent_prompt():
    """Ollama's default context (2-4K tokens) silently truncates the agent prompt."""
    models = get_chat_models(Settings(_env_file=None, ollama_model="q"))
    assert models[0].num_ctx == 8192


def test_ollama_output_is_capped_and_times_out():
    """A degenerate generation filled the 8K window and Ollama context-shifted forever (dev run)."""
    m = get_chat_models(Settings(_env_file=None, ollama_model="q"))[0]
    assert m.num_predict == 1024
    assert m.client_kwargs["timeout"] == 300
