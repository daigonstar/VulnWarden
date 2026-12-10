"""FIRST Exploit Prediction Scoring System.

https://www.first.org/epss/

EPSS is the estimated probability that a CVE is exploited in the next 30
days. It is published once a day, so a sync is skipped when the day's
scores are already stored. Scores are only stored for CVEs another source
already knows about; EPSS covers every published CVE, which NVD does too.
"""
from .base import Adapter, Http, SyncContext
from .store import update_vulns

API = "https://api.first.org/data/v1/epss"
PAGE = 10000


class EpssAdapter(Adapter):
    name = "epss"
    title = "FIRST EPSS"
    url = "https://www.first.org/epss/"
    min_interval_minutes = 120

    def __init__(self, http: Http | None = None):
        self.http = http or Http(min_interval=1.0, timeout=180)

    def sync(self, ctx: SyncContext) -> int:
        first = self.http.json(API, params={"limit": 1})
        day = (first.get("data") or [{}])[0].get("date")
        if day and ctx.cursor.get("date") == day:
            return 0
        offset, count = 0, 0
        while True:
            page = self.http.json(API, params={"limit": PAGE, "offset": offset})
            rows = [{"id": d["cve"], "epss": float(d["epss"]), "epss_percentile": float(d["percentile"])}
                    for d in page.get("data", [])]
            update_vulns(ctx.session, rows, ["epss", "epss_percentile"])
            ctx.session.commit()
            count += len(rows)
            offset += PAGE
            if not rows or offset >= page.get("total", 0):
                break
        ctx.cursor = {"date": day}
        return count
