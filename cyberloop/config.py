from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from .catalog import Whitelist


class Settings(BaseSettings):
    """Runtime configuration read from environment variables and the .env file."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    llm_provider: Literal["ollama", "openai", "anthropic"] = "ollama"
    llm_model: str = "qwen3.5:4b"
    llm_temperature: float = 0.0
    llm_seed: int = 42
    llm_max_retries: int = 2
    llm_num_ctx: int = 4096
    llm_keep_alive: str = "30m"
    llm_num_predict: int = 1024
    llm_timeout_s: float = 300
    ollama_base_url: str = "http://localhost:11434"
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None

    target_url: str = "http://localhost:8080"
    max_iterations: int = 3
    defense_whitelist: Whitelist = "per_attack"
    history_db: str = "data/history.db"
