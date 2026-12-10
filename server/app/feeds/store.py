"""Bulk write helpers shared by the feed adapters.

These work on PostgreSQL (production) and SQLite (tests and quick local
runs). Every adapter writes through them, so the adapters only translate a
source's format into plain dicts.
"""
import threading
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from sqlalchemy import Table, bindparam, delete, func, select, update
from sqlalchemy.orm import Session

from ..models import AffectedPackage, Vulnerability, VulnScore

CHUNK = 1000

# Feed syncs and full severity recomputes write to the same rows. Within one
# server process they take turns, which avoids lock waits and deadlocks;
# across replicas, a sync that still hits one fails and is retried later.
WRITE_LOCK = threading.RLock()

VULN_COLUMNS = {c.name for c in Vulnerability.__table__.columns}


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def parse_dt(value: str | None) -> datetime | None:
    """Parse the ISO-8601 variants the feeds use into naive UTC."""
    if not value:
        return None
    value = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        try:
            dt = datetime.fromisoformat(value[:19])
        except ValueError:
            return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def chunks(items: Sequence, size: int = CHUNK) -> Iterable[Sequence]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _insert(session: Session, table: Table):
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:  # pragma: no cover - only the two dialects above are supported
        raise RuntimeError(f"unsupported database dialect {dialect!r}")
    return insert(table)


def upsert_vulns(session: Session, rows: Iterable[dict], overwrite: Iterable[str] = ()) -> set[str]:
    """Insert or update vulnerabilities.

    Columns named in `overwrite` replace what is stored. Every other column
    in the rows only fills a value that is still empty, so a distro tracker
    can supply a description without clobbering the one from NVD.
    Returns the ids written.
    """
    merged: dict[str, dict] = {}
    for row in rows:
        merged.setdefault(row["id"], {}).update(row)
    if not merged:
        return set()
    overwrite = set(overwrite)
    table = Vulnerability.__table__
    # Every row in one statement needs the same keys.
    keys = sorted(set().union(*merged.values()) & VULN_COLUMNS)
    now = utcnow()
    # Sorted, so concurrent writers lock rows in the same order.
    full = [{k: r.get(k) for k in keys} | {"first_seen": now} for _, r in sorted(merged.items())]
    stmt = _insert(session, table)
    set_ = {}
    for k in keys:
        if k == "id":
            continue
        set_[k] = stmt.excluded[k] if k in overwrite else func.coalesce(table.c[k], stmt.excluded[k])
    for part in chunks(full):
        if set_:
            session.execute(stmt.on_conflict_do_update(index_elements=["id"], set_=set_), part)
        else:
            session.execute(stmt.on_conflict_do_nothing(index_elements=["id"]), part)
    return set(merged)


def ensure_vulns(session: Session, ids: Iterable[str]) -> None:
    upsert_vulns(session, ({"id": i} for i in ids))


def update_vulns(session: Session, rows: list[dict], columns: Sequence[str]) -> None:
    """Update columns on vulnerabilities that already exist; unknown ids are ignored."""
    table = Vulnerability.__table__
    stmt = (update(table).where(table.c.id == bindparam("b_id"))
            .values({c: bindparam(f"b_{c}") for c in columns}))
    rows = sorted(rows, key=lambda r: r["id"])  # consistent lock order
    for part in chunks(rows, 5000):
        session.connection().execute(stmt, [{f"b_{k}": v for k, v in r.items()} for r in part])


def replace_scores(session: Session, source: str, vuln_ids: Iterable[str], rows: list[dict],
                   everything: bool = False) -> set[str]:
    """Replace this source's scores for the given vulnerabilities.

    With everything=True all of the source's previous scores are removed
    first, for feeds that are downloaded as one complete snapshot.
    Returns every vulnerability whose scores may have changed.
    """
    return _replace(session, VulnScore, source, vuln_ids, rows, everything)


def replace_affected(session: Session, source: str, vuln_ids: Iterable[str], rows: list[dict],
                     everything: bool = False) -> set[str]:
    """Same as replace_scores, for affected packages."""
    return _replace(session, AffectedPackage, source, vuln_ids, rows, everything)


def _replace(session, model, source, vuln_ids, rows, everything) -> set[str]:
    table = model.__table__
    changed = {r["vuln_id"] for r in rows} | set(vuln_ids)
    if everything:
        changed |= set(session.scalars(select(table.c.vuln_id).where(table.c.source == source).distinct()))
        session.execute(delete(table).where(table.c.source == source))
    else:
        for part in chunks(sorted(set(vuln_ids))):
            session.execute(delete(table).where(table.c.source == source, table.c.vuln_id.in_(part)))
    if not rows:
        return changed
    ensure_vulns(session, {r["vuln_id"] for r in rows})
    if model is VulnScore:
        # One row per (vuln, source): keep the last one given.
        rows = list({r["vuln_id"]: r for r in rows}.values())
    keys = [c.name for c in table.columns if c.name != "id"]
    rows = [{k: r.get(k, source if k == "source" else None) for k in keys} for r in rows]
    for part in chunks(rows, 5000):
        session.execute(table.insert(), part)
    return changed


def delete_vulns(session: Session, ids: Iterable[str]) -> None:
    """Remove vulnerabilities (for example CVEs that were rejected)."""
    ids = sorted(set(ids))
    for part in chunks(ids):
        for model in (VulnScore, AffectedPackage):
            session.execute(delete(model).where(model.vuln_id.in_(part)))
        session.execute(delete(Vulnerability).where(Vulnerability.id.in_(part)))
