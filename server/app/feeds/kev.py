"""CISA Known Exploited Vulnerabilities catalog.

https://www.cisa.gov/known-exploited-vulnerabilities-catalog

Downloaded whole each time (about 2 MB). Entries that drop out of the
catalog lose their KEV flag.
"""
from datetime import date

from sqlalchemy import select

from ..models import Vulnerability
from .base import Adapter, Http, SyncContext
from .store import update_vulns, upsert_vulns

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def parse(entry: dict) -> dict:
    return {
        "id": entry["cveID"].strip().upper(),
        "title": entry.get("vulnerabilityName"),
        "description": entry.get("shortDescription"),
        "kev": True,
        "kev_added": _date(entry.get("dateAdded")),
        "kev_due": _date(entry.get("dueDate")),
        "kev_ransomware": (entry.get("knownRansomwareCampaignUse") or "").lower() == "known",
        "kev_action": entry.get("requiredAction"),
    }


class KevAdapter(Adapter):
    name = "kev"
    title = "CISA Known Exploited Vulnerabilities"
    url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http or Http()

    def sync(self, ctx: SyncContext) -> int:
        data = self.http.json(URL)
        rows = [parse(e) for e in data.get("vulnerabilities", []) if e.get("cveID")]
        listed = {r["id"] for r in rows}
        before = set(ctx.session.scalars(select(Vulnerability.id).where(Vulnerability.kev.is_(True))))
        upsert_vulns(ctx.session, rows,
                     overwrite={"title", "kev", "kev_added", "kev_due", "kev_ransomware", "kev_action"})
        dropped = before - listed
        update_vulns(ctx.session, [{"id": i, "kev": False} for i in dropped], ["kev"])
        ctx.session.commit()
        ctx.add_touched(listed | dropped)
        ctx.cursor = {"catalog_version": data.get("catalogVersion")}
        return len(rows)
