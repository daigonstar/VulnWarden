from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import FeedState

router = APIRouter(prefix="/api/feeds", tags=["feeds"])


def _adapters(request: Request) -> dict:
    return {a.name: a for a in request.app.state.adapters}


@router.get("")
def list_feeds(request: Request, session: Session = Depends(get_session)) -> list[dict]:
    states = {s.source: s for s in session.scalars(select(FeedState))}
    out = []
    for name, a in _adapters(request).items():
        s = states.get(name)
        out.append({
            "source": name, "title": a.title, "url": a.url,
            "enabled": s.enabled if s else True,
            "running": bool(s and s.running_since),
            "last_started": s.last_started if s else None,
            "last_success": s.last_success if s else None,
            "last_error": s.last_error if s else None,
            "last_count": s.last_count if s else None,
        })
    return out


@router.put("/{source}")
def set_enabled(source: str, request: Request, enabled: bool = Body(..., embed=True),
                session: Session = Depends(get_session)) -> dict:
    if source not in _adapters(request):
        raise HTTPException(404, f"unknown feed {source!r}")
    state = session.get(FeedState, source) or FeedState(source=source, cursor={})
    state.enabled = enabled
    session.add(state)
    session.commit()
    return {"source": source, "enabled": enabled}


@router.post("/{source}/sync", status_code=202)
def sync_now(source: str, request: Request) -> dict:
    if source not in _adapters(request):
        raise HTTPException(404, f"unknown feed {source!r}")
    scheduler = request.app.state.scheduler
    if scheduler is None:
        raise HTTPException(409, "feed syncing is turned off on this server (VW_FEEDS_ENABLED=false)")
    scheduler.trigger(source)
    return {"source": source, "queued": True}
