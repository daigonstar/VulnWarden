"""Process-level configuration, read from environment variables.

Only things needed to boot live here (database URL, bind address).
Everything a user may want to tune at runtime, such as severity bands and
patch deadlines, is stored in the database and edited from the dashboard.
"""
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Config(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VW_")

    database_url: str = "sqlite:///./vulnwarden.db"
    # Run the background feed scheduler. Turn off for tests or for extra
    # API-only replicas when scaling out.
    feeds_enabled: bool = True
    # Optional free NVD API key; raises NVD's rate limit tenfold.
    nvd_api_key: str | None = None

    # Agent port (HTTPS). Agents enrol and report here; the dashboard stays
    # on the plain HTTP port until step 4 adds logins.
    agent_port: int = 8443
    # Your own certificate and key (PEM files) for the agent port. Without
    # them the server makes its own and agents pin its key.
    tls_cert: str | None = None
    tls_key: str | None = None
    # Extra names for the generated certificate, comma separated. Agents
    # pin the key, so this is cosmetic unless something else checks names.
    tls_hostnames: Annotated[list[str], NoDecode] = []
    # Where the agent binaries built into the image live.
    agent_dist: str = "/srv/agent-dist"

    @field_validator("tls_hostnames", mode="before")
    @classmethod
    def split_names(cls, v):
        return [s.strip() for s in v.split(",") if s.strip()] if isinstance(v, str) else v


config = Config()
