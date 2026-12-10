"""Process-level configuration, read from environment variables.

Only things needed to boot live here (database URL, bind address).
Everything a user may want to tune at runtime, such as severity bands and
patch deadlines, is stored in the database and edited from the dashboard.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Config(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VW_")

    database_url: str = "sqlite:///./vulnwarden.db"
    # Run the background feed scheduler. Turn off for tests or for extra
    # API-only replicas when scaling out.
    feeds_enabled: bool = True
    # Optional free NVD API key; raises NVD's rate limit tenfold.
    nvd_api_key: str | None = None


config = Config()
