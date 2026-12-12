"""Settings loaded from environment variables / .env. Secrets never live in code."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # LLM providers, tried in llm_chain order; providers without a key are skipped.
    groq_api_key: str = ""
    gemini_api_key: str = ""
    ollama_model: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    gemini_model: str = "gemini-3.8-flash"
    ollama_base_url: str = "http://localhost:11434"
    ollama_num_ctx: int = 8192  # Ollama default (2-4K) silently truncates the agent prompt
    ollama_num_predict: int = 1024  # verdict ~300 tokens; uncapped, a looping model context-shifts forever
    ollama_timeout_s: int = 300
    max_retries: int = 4
    llm_chain: list[str] = ["groq", "gemini", "ollama"]

    # Threat intel
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""

    # Tracing
    langfuse_public_key: str = ""
    langfuse_secret_key: str = ""
    langfuse_host: str = "https://cloud.langfuse.com"

    # Approval notifications (n8n -> Telegram)
    n8n_webhook_url: str = ""

    data_dir: Path = Path("./data")
    agent_mode: Literal["single", "multi"] = "single"
    step_cap: int = 12

    # Public demo (Hugging Face Space): preload demo/*.json and rate-limit live triage per IP.
    demo_mode: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
