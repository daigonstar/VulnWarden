from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..defaults import DEFAULT_SETTINGS
from ..models import Setting, SeverityBand
from ..policy import POLICY_SETTINGS
from ..schemas import SeverityBandIn, SeverityBandOut

router = APIRouter(prefix="/api", tags=["settings"])


def _recompute(request: Request) -> None:
    """Re-apply severity bands and deadlines to every stored vulnerability."""
    request.app.state.recompute()


def _check_value(key: str, value: Any) -> None:
    expected = type(DEFAULT_SETTINGS[key])
    if type(value) is not expected:
        raise HTTPException(422, f"{key} must be {expected.__name__}")
    if expected is int and value < 0:
        raise HTTPException(422, f"{key} must not be negative")
    if key == "agent_interval_minutes" and not 5 <= value <= 7 * 24 * 60:
        raise HTTPException(422, "agent_interval_minutes must be between 5 and 10080 (one week)")
    if expected is list and not all(isinstance(v, str) and v.strip() for v in value):
        raise HTTPException(422, f"{key} must be a list of names")
    if expected is dict and not all(
            isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 10 for v in value.values()):
        raise HTTPException(422, f"{key} values must be scores from 0 to 10")


@router.get("/settings")
def list_settings(session: Session = Depends(get_session)) -> dict[str, Any]:
    return {s.key: s.value for s in session.scalars(select(Setting))}


@router.put("/settings/{key}")
def put_setting(key: str, request: Request, value: Any = Body(...),
                session: Session = Depends(get_session)) -> dict[str, Any]:
    if key not in DEFAULT_SETTINGS:
        raise HTTPException(404, f"unknown setting {key!r}")
    _check_value(key, value)
    session.merge(Setting(key=key, value=value))
    session.commit()
    if key in POLICY_SETTINGS:
        _recompute(request)
    return {key: value}


@router.get("/severity-bands", response_model=list[SeverityBandOut])
def list_bands(session: Session = Depends(get_session)):
    return session.scalars(select(SeverityBand).order_by(SeverityBand.rank)).all()


@router.put("/severity-bands", response_model=list[SeverityBandOut])
def replace_bands(bands: list[SeverityBandIn], request: Request, session: Session = Depends(get_session)):
    """Replace the whole band table in one go so ranges stay consistent."""
    names = [b.name for b in bands]
    if len(set(names)) != len(names):
        raise HTTPException(422, "band names must be unique")
    ordered = sorted(bands, key=lambda b: b.min_score)
    for a, b in zip(ordered, ordered[1:]):
        if b.min_score <= a.max_score:
            raise HTTPException(422, f"bands {a.name} and {b.name} overlap")
    session.query(SeverityBand).delete()
    for b in bands:
        session.add(SeverityBand(**b.model_dump()))
    session.commit()
    _recompute(request)
    return session.scalars(select(SeverityBand).order_by(SeverityBand.rank)).all()
