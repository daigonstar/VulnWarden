import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import __version__, policy
from .config import config
from .db import Base, SessionLocal, add_missing_columns, engine
from .defaults import seed
from .feeds import default_adapters
from .feeds.scheduler import Scheduler, ensure_states
from .routers import devices, feeds, settings, vulns

STATIC = Path(__file__).parent / "static"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Step 1 uses create_all; versioned migrations arrive with the first
    # schema change that needs them.
    Base.metadata.create_all(engine)
    add_missing_columns(engine)
    adapters = default_adapters()
    with SessionLocal() as session:
        seed(session)
        ensure_states(session, adapters)
    app.state.adapters = adapters
    app.state.recompute = lambda: policy.recompute_all_in_background(SessionLocal)
    app.state.scheduler = None
    if config.feeds_enabled:
        app.state.scheduler = Scheduler(SessionLocal, adapters)
        app.state.scheduler.start()
    yield
    if app.state.scheduler:
        app.state.scheduler.stop()


app = FastAPI(title="VulnWarden", version=__version__, lifespan=lifespan)
app.include_router(settings.router)
app.include_router(vulns.router)
app.include_router(feeds.router)
app.include_router(devices.router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="dashboard")
