from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..defaults import DEFAULT_SETTINGS
from ..models import SeverityBand, Setting
from ..schemas import SeverityBandIn, SeverityBandOut

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/settings")
def list_settings(session: Session = Depends(get_session)) -> dict[str, Any]:
    return {s.key: s.value for s in session.scalars(select(Setting))}


@router.put("/settings/{key}")
def put_setting(key: str, value: Any = Body(...), session: Session = Depends(get_session)) -> dict[str, Any]:
    if key not in DEFAULT_SETTINGS:
        raise HTTPException(404, f"unknown setting {key!r}")
    expected = type(DEFAULT_SETTINGS[key])
    if type(value) is not expected:
        raise HTTPException(422, f"{key} must be {expected.__name__}")
    session.merge(Setting(key=key, value=value))
    session.commit()
    return {key: value}


@router.get("/severity-bands", response_model=list[SeverityBandOut])
def list_bands(session: Session = Depends(get_session)):
    return session.scalars(select(SeverityBand).order_by(SeverityBand.rank)).all()


@router.put("/severity-bands", response_model=list[SeverityBandOut])
def replace_bands(bands: list[SeverityBandIn], session: Session = Depends(get_session)):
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
    return session.scalars(select(SeverityBand).order_by(SeverityBand.rank)).all()
