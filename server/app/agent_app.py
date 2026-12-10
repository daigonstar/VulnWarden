"""The app served on the HTTPS agent port.

Separate from the dashboard app so that agents can only reach their own
endpoints, and the dashboard API is never exposed on the agent port.
"""
from fastapi import FastAPI

from . import __version__
from .routers import agent

agent_app = FastAPI(title="VulnWarden agent API", version=__version__, docs_url=None, redoc_url=None,
                    openapi_url=None)
agent_app.include_router(agent.router)


@agent_app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}
