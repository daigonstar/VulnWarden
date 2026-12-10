"""Starts the server: the dashboard on HTTP and the agent API on HTTPS.

Both run in one process and share the database. The dashboard app owns
startup work (schema, defaults, feed scheduler); the agent app has none.

    python -m app.serve
"""
import asyncio
import logging

import uvicorn

from .agent_app import agent_app
from .config import config
from .db import Base, SessionLocal, add_missing_columns, engine
from .main import app
from .tls import load_or_create

log = logging.getLogger("vulnwarden")


async def serve() -> None:
    Base.metadata.create_all(engine)
    add_missing_columns(engine)
    with SessionLocal() as session:
        tls = load_or_create(session)
    app.state.tls = agent_app.state.tls = tls
    cert, key = tls.write_files()
    log.info("agent port %d uses a %s certificate; key pin sha256//%s",
             config.agent_port, tls.source, tls.pin)
    servers = [
        uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8080, proxy_headers=True)),
        uvicorn.Server(uvicorn.Config(agent_app, host="0.0.0.0", port=config.agent_port, lifespan="off",
                                      ssl_certfile=cert, ssl_keyfile=key)),
    ]
    tasks = [asyncio.create_task(s.serve()) for s in servers]
    # When either stops (signal or failure), stop the other too.
    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for s in servers:
        s.should_exit = True
    await asyncio.gather(*tasks, return_exceptions=True)
    for t in done:
        if t.exception():
            raise t.exception()


if __name__ == "__main__":
    asyncio.run(serve())
