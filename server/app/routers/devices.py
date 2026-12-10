"""Dashboard API for devices and enrolment tokens (dashboard port only)."""
import secrets
import shlex
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, select
from sqlalchemy.orm import Session

from .. import devices
from ..config import config
from ..db import get_session
from ..feeds.store import utcnow
from ..models import Device, DeviceFinding, DevicePackage, EnrolmentToken, SeverityBand, Vulnerability
from ..remediation import fix_step
from ..feeds.scheduler import load_settings
from .agent import available_arches, server_pin, sha256_hex

router = APIRouter(prefix="/api", tags=["devices"])


@router.get("/agent-info")
def agent_info(request: Request):
    pin = server_pin(request)
    tls = request.app.state.tls
    return {"port": config.agent_port, "pin": f"sha256//{pin}", "tls_source": tls.source,
            "cert_expires": tls.not_after, "binaries": available_arches()}


# --- enrolment tokens ------------------------------------------------------

class TokenIn(BaseModel):
    label: str | None = Field(None, max_length=200)
    hours: int = Field(24, ge=1, le=24 * 30)
    max_uses: int = Field(1, ge=1, le=1000)
    # Agent URL as the devices will reach it, e.g. https://vulnwarden.lan:8443.
    server_url: str = Field(pattern=r"^https://[A-Za-z0-9.\-\[\]:]+/?$", max_length=300)


def _token_row(t: EnrolmentToken) -> dict:
    return {"id": t.id, "label": t.label, "created_at": t.created_at, "expires_at": t.expires_at,
            "max_uses": t.max_uses, "uses": t.uses}


@router.post("/enrolment-tokens", status_code=201)
def create_token(body: TokenIn, request: Request, session: Session = Depends(get_session)):
    token = "vwt_" + secrets.token_urlsafe(32)
    now = utcnow()
    t = EnrolmentToken(token_hash=sha256_hex(token), label=body.label, created_at=now,
                       expires_at=now + timedelta(hours=body.hours), max_uses=body.max_uses, uses=0)
    session.add(t)
    session.commit()
    url = body.server_url.rstrip("/")
    pin = server_pin(request)
    q = shlex.quote
    return _token_row(t) | {
        "token": token,
        "install_command": (f"curl -fsSL --insecure --pinnedpubkey {q('sha256//' + pin)} {q(url + '/agent/install.sh')}"
                            f" | sudo sh -s -- --token {q(token)}"),
        "enrol_command": (f"sudo vulnwarden-agent enrol --server {q(url)} --pin {q('sha256//' + pin)}"
                          f" --token {q(token)} && sudo vulnwarden-agent install-service"),
    }


@router.get("/enrolment-tokens")
def list_tokens(session: Session = Depends(get_session)):
    rows = session.scalars(select(EnrolmentToken)
                           .where(EnrolmentToken.expires_at > utcnow(),
                                  EnrolmentToken.uses < EnrolmentToken.max_uses)
                           .order_by(EnrolmentToken.created_at.desc()))
    return [_token_row(t) for t in rows]


@router.delete("/enrolment-tokens/{token_id}", status_code=204)
def delete_token(token_id: int, session: Session = Depends(get_session)):
    session.execute(delete(EnrolmentToken).where(EnrolmentToken.id == token_id))
    session.commit()


# --- devices ---------------------------------------------------------------

def _device_row(d: Device, interval: int, stale_upgrade_days: int) -> dict:
    now = utcnow()
    upgrade_stale = (d.pkg_format == "pacman" and d.last_full_upgrade is not None
                     and now - d.last_full_upgrade > timedelta(days=stale_upgrade_days))
    return {
        "id": d.id, "hostname": d.hostname, "os_name": d.os_name, "os_id": d.os_id,
        "os_version": d.os_version, "kernel": d.kernel, "arch": d.arch, "pkg_format": d.pkg_format,
        "agent_version": d.agent_version, "enrolled_at": d.enrolled_at, "last_seen": d.last_seen,
        "last_ip": d.last_ip, "revoked": d.revoked_at is not None, "package_count": d.package_count,
        "reboot_required": d.reboot_required, "ubuntu_pro": d.ubuntu_pro,
        "last_full_upgrade": d.last_full_upgrade, "upgrade_stale": upgrade_stale,
        "stale": d.revoked_at is None and devices.is_stale(d, interval, now),
        "ecosystems": d.ecosystems or [],
        "has_data": bool(d.ecosystems),
    }


def _settings(session: Session) -> tuple[int, int]:
    s = load_settings(session)
    return int(s["agent_interval_minutes"]), int(s["stale_upgrade_days"])


@router.get("/devices")
def list_devices(session: Session = Depends(get_session)):
    interval, stale_days = _settings(session)
    today = date.today()
    V = Vulnerability
    stmt = (select(DeviceFinding.device_id, V.severity,
                   func.count(func.distinct(DeviceFinding.vuln_id)).label("n"),
                   func.count(func.distinct(case((V.due_date < today, DeviceFinding.vuln_id)))).label("overdue"),
                   func.count(func.distinct(case((V.kev.is_(True), DeviceFinding.vuln_id)))).label("kev"),
                   func.count(func.distinct(case((DeviceFinding.status == "fixed", DeviceFinding.vuln_id))))
                   .label("fixable"))
            .join(V, V.id == DeviceFinding.vuln_id)
            .group_by(DeviceFinding.device_id, V.severity))
    counts: dict[str, dict] = {}
    for r in session.execute(stmt):
        c = counts.setdefault(r.device_id, {"by_severity": {}, "total": 0, "overdue": 0, "kev": 0, "fixable": 0})
        c["by_severity"][r.severity or "unscored"] = r.n
        c["total"] += r.n
        c["overdue"] += r.overdue
        c["kev"] += r.kev
        c["fixable"] += r.fixable
    bands = [{"name": b.name, "colour": b.colour}
             for b in session.scalars(select(SeverityBand).order_by(SeverityBand.rank))]
    empty = {"by_severity": {}, "total": 0, "overdue": 0, "kev": 0, "fixable": 0}
    rows = [_device_row(d, interval, stale_days) | {"findings": counts.get(d.id, empty)}
            for d in session.scalars(select(Device).order_by(Device.hostname))]
    return {"interval_minutes": interval, "bands": bands, "devices": rows}


def _get_device(session: Session, device_id: str) -> Device:
    d = session.get(Device, device_id)
    if d is None:
        raise HTTPException(404, "device not found")
    return d


@router.get("/devices/{device_id}")
def get_device(device_id: str, session: Session = Depends(get_session)):
    d = _get_device(session, device_id)
    interval, stale_days = _settings(session)
    V = Vulnerability
    rows = session.execute(
        select(DeviceFinding, V.severity, V.score, V.due_date, V.kev, V.epss, V.title, V.description)
        .join(V, V.id == DeviceFinding.vuln_id).where(DeviceFinding.device_id == d.id)).all()
    findings = []
    for f, severity, score, due, kev, epss, title, desc in rows:
        findings.append({
            "vuln_id": f.vuln_id, "package": f.package, "installed": f.installed,
            "affected_package": f.affected_package, "ecosystem": f.ecosystem, "fixed": f.fixed,
            "status": f.status, "advisory": f.advisory, "source": f.source,
            "severity": severity, "score": score, "due_date": due, "kev": kev, "epss": epss,
            "summary": title or (desc or "")[:200],
            "fix": fix_step(f.ecosystem, f.affected_package, f.fixed, f.status, f.advisory),
        })
    # Most urgent first: overdue/soonest deadline, then highest score.
    findings.sort(key=lambda x: (x["due_date"] is None, x["due_date"] or date.max, -(x["score"] or 0),
                                 x["vuln_id"], x["package"]))
    return _device_row(d, interval, stale_days) | {
        "findings": findings,
        "fix_commands": devices.fix_commands(d.pkg_format or "", findings),
    }


@router.get("/devices/{device_id}/packages")
def device_packages(device_id: str, session: Session = Depends(get_session)):
    d = _get_device(session, device_id)
    return [{"name": p.name, "version": p.version, "arch": p.arch, "source": p.source}
            for p in session.scalars(select(DevicePackage).where(DevicePackage.device_id == d.id)
                                     .order_by(DevicePackage.name))]


@router.post("/devices/{device_id}/revoke")
def revoke_device(device_id: str, session: Session = Depends(get_session)):
    """Stop the device's key working. Its history stays until deleted."""
    d = _get_device(session, device_id)
    d.revoked_at = utcnow()
    session.execute(delete(DeviceFinding).where(DeviceFinding.device_id == d.id))
    session.commit()
    return {"revoked": True}


@router.delete("/devices/{device_id}", status_code=204)
def delete_device(device_id: str, session: Session = Depends(get_session)):
    d = _get_device(session, device_id)
    session.execute(delete(DeviceFinding).where(DeviceFinding.device_id == d.id))
    session.execute(delete(DevicePackage).where(DevicePackage.device_id == d.id))
    session.delete(d)
    session.commit()
