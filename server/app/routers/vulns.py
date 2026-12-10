from datetime import date, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, case, exists, func, or_, select
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import AffectedPackage, Device, DeviceFinding, FeedState, SeverityBand, Vulnerability, VulnScore
from ..policy import Policy
from ..remediation import fix_step

router = APIRouter(prefix="/api", tags=["vulnerabilities"])

UNSCORED = "unscored"
SORTS = {
    "due": Vulnerability.due_date,
    "score": Vulnerability.score,
    "published": Vulnerability.published,
    "epss": Vulnerability.epss,
    "id": Vulnerability.id,
}


def _filters(severity: str | None, kev: bool | None, q: str | None, ecosystem: str | None,
             due: str | None, published_days: int | None, today: date,
             on_devices: bool | None = None) -> list:
    conds = []
    if on_devices:  # found on at least one enrolled device
        conds.append(exists().where(DeviceFinding.vuln_id == Vulnerability.id))
    if severity:
        conds.append(Vulnerability.severity.is_(None) if severity == UNSCORED
                     else Vulnerability.severity == severity)
    if kev is not None:
        conds.append(Vulnerability.kev.is_(kev))
    if q:
        like = f"%{q.strip()}%"
        conds.append(or_(Vulnerability.id.ilike(like), Vulnerability.title.ilike(like),
                         Vulnerability.description.ilike(like)))
    if ecosystem == "*":  # any distro package data at all
        conds.append(exists().where(AffectedPackage.vuln_id == Vulnerability.id))
    elif ecosystem:
        conds.append(exists().where(
            AffectedPackage.vuln_id == Vulnerability.id,
            or_(AffectedPackage.ecosystem == ecosystem, AffectedPackage.ecosystem.like(f"{ecosystem}:%"))))
    if due:
        if due == "overdue":
            conds.append(Vulnerability.due_date < today)
        elif due == "none":
            conds.append(Vulnerability.due_date.is_(None))
        elif due == "later":
            conds.append(Vulnerability.due_date > today + timedelta(days=90))
        else:
            conds.append(and_(Vulnerability.due_date >= today,
                              Vulnerability.due_date <= today + timedelta(days=int(due))))
    if published_days:
        conds.append(Vulnerability.published >= today - timedelta(days=published_days))
    return conds


DueFilter = Literal["overdue", "7", "30", "90", "later", "none"]


def _row(v: Vulnerability) -> dict:
    desc = v.description or ""
    return {
        "id": v.id, "title": v.title,
        "summary": desc[:280] + ("…" if len(desc) > 280 else ""),
        "published": v.published, "score": v.score, "score_source": v.score_source,
        "severity": v.severity, "patch_days": v.patch_days, "due_date": v.due_date,
        "kev": v.kev, "epss": v.epss, "epss_percentile": v.epss_percentile,
    }


@router.get("/vulns")
def list_vulns(
    severity: str | None = None,
    kev: bool | None = None,
    q: str | None = Query(None, max_length=200),
    ecosystem: str | None = Query(None, max_length=100),
    due: DueFilter | None = None,
    published_days: int | None = Query(None, ge=1, le=36500),
    on_devices: bool | None = None,
    sort: Literal["due", "score", "published", "epss", "id"] = "due",
    order: Literal["asc", "desc"] = "asc",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
):
    today = date.today()
    conds = _filters(severity, kev, q, ecosystem, due, published_days, today, on_devices)
    total = session.scalar(select(func.count()).select_from(Vulnerability).where(*conds))
    col = SORTS[sort]
    ordering = col.desc() if order == "desc" else col.asc()
    rows = session.scalars(
        select(Vulnerability).where(*conds)
        .order_by(col.is_(None), ordering, Vulnerability.id)  # empty values last
        .offset((page - 1) * page_size).limit(page_size))
    return {"total": total, "page": page, "page_size": page_size, "items": [_row(v) for v in rows]}


@router.get("/vulns/summary")
def summary(
    ecosystem: str | None = Query(None, max_length=100),
    published_days: int | None = Query(None, ge=1, le=36500),
    kev: bool | None = None,
    on_devices: bool | None = None,
    session: Session = Depends(get_session),
):
    """Counts by severity band and by patch due date, for the overview."""
    today = date.today()
    conds = _filters(None, kev, None, ecosystem, None, published_days, today, on_devices)
    d = Vulnerability.due_date
    buckets = {
        "overdue": d < today,
        "7": and_(d >= today, d <= today + timedelta(days=7)),
        "30": and_(d > today + timedelta(days=7), d <= today + timedelta(days=30)),
        "90": and_(d > today + timedelta(days=30), d <= today + timedelta(days=90)),
        "later": d > today + timedelta(days=90),
        "none": d.is_(None),
    }
    cols = [func.count().label("total"),
            func.sum(case((Vulnerability.kev.is_(True), 1), else_=0)).label("kev")]
    cols += [func.sum(case((cond, 1), else_=0)).label(f"due_{k}") for k, cond in buckets.items()]
    stmt = select(Vulnerability.severity, *cols).where(*conds).group_by(Vulnerability.severity)
    by_sev = {r.severity: r._mapping for r in session.execute(stmt)}

    bands = session.scalars(select(SeverityBand).order_by(SeverityBand.rank)).all()
    groups = []
    for name, colour, patch_days in [(b.name, b.colour, b.patch_days) for b in bands] + [(None, "#9ca3af", None)]:
        r = by_sev.get(name)
        groups.append({
            "severity": name or UNSCORED, "colour": colour, "patch_days": patch_days,
            "total": (r["total"] if r else 0) or 0, "kev": (r["kev"] if r else 0) or 0,
            "due": {k: ((r[f"due_{k}"] if r else 0) or 0) for k in buckets},
        })
    due_totals = {k: sum(g["due"][k] for g in groups) for k in buckets}
    last_sync = session.scalar(select(func.max(FeedState.last_success)))
    return {"total": sum(g["total"] for g in groups), "groups": groups, "due": due_totals,
            "last_sync": last_sync}


@router.get("/vulns/{vuln_id}")
def get_vuln(vuln_id: str, session: Session = Depends(get_session)):
    v = session.get(Vulnerability, vuln_id.strip().upper()) or session.get(Vulnerability, vuln_id.strip())
    if v is None:
        raise HTTPException(404, "vulnerability not found")
    policy = Policy.load(session)
    scores = session.scalars(select(VulnScore).where(VulnScore.vuln_id == v.id)
                             .order_by(VulnScore.category, VulnScore.source)).all()
    affected = session.scalars(select(AffectedPackage).where(AffectedPackage.vuln_id == v.id)
                               .order_by(AffectedPackage.ecosystem, AffectedPackage.package)).all()
    on_devices = session.execute(
        select(DeviceFinding, Device.hostname).join(Device, Device.id == DeviceFinding.device_id)
        .where(DeviceFinding.vuln_id == v.id).order_by(Device.hostname, DeviceFinding.package)).all()
    return _row(v) | {
        "devices": [{"device_id": f.device_id, "hostname": host, "package": f.package,
                     "installed": f.installed, "fixed": f.fixed, "status": f.status} for f, host in on_devices],
        "description": v.description, "modified": v.modified, "first_seen": v.first_seen,
        "references": v.references or [],
        "kev_added": v.kev_added, "kev_due": v.kev_due, "kev_ransomware": v.kev_ransomware,
        "kev_action": v.kev_action,
        "scores": [{
            "source": s.source, "category": s.category, "cvss_version": s.cvss_version,
            "vector": s.vector, "base_score": s.base_score, "label": s.label,
            "effective": s.base_score if s.base_score is not None else policy.label_score(s.label),
            "used": s.source == v.score_source,
        } for s in scores],
        "affected": [{
            "source": a.source, "ecosystem": a.ecosystem, "package": a.package,
            "introduced": a.introduced, "fixed": a.fixed, "status": a.status, "advisory": a.advisory,
            "fix": fix_step(a.ecosystem, a.package, a.fixed, a.status, a.advisory),
        } for a in affected],
    }


@router.get("/ecosystems")
def ecosystems(session: Session = Depends(get_session)) -> list[str]:
    """Distro (and distro:release) names that have affected-package data, for filters."""
    names = session.scalars(select(AffectedPackage.ecosystem).distinct()).all()
    top = {n.partition(":")[0] for n in names}
    return sorted(top | set(names))
