from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import __version__
from .db import Base, SessionLocal, engine
from .defaults import seed
from .routers import settings

STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Step 1 uses create_all; versioned migrations arrive with the first
    # schema change that needs them.
    Base.metadata.create_all(engine)
    with SessionLocal() as session:
        seed(session)
    yield


app = FastAPI(title="VulnWarden", version=__version__, lifespan=lifespan)
app.include_router(settings.router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="dashboard")
