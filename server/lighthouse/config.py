from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LIGHTHOUSE_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./lighthouse.db"
    # Shared secret agents use once to register and obtain their per-host token.
    enrollment_key: str = "change-me-enrollment"
    # Token for read/admin API until a proper dashboard login exists.
    admin_token: str = "change-me-admin"
    # Max. decompressed request body size for scan uploads.
    max_body_bytes: int = 50 * 1024 * 1024
    sql_echo: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
