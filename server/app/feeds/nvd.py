"""NIST National Vulnerability Database (CVE API 2.0).

https://nvd.nist.gov/developers/vulnerabilities

NVD records carry two kinds of score: NVD's own analysis ("Primary", from
nvd@nist.gov) and scores supplied by the CNA that published the CVE or by
CISA's ADP ("Secondary"). They are stored as separate sources, "nvd" and
"cna", because NIST now enriches only a subset of CVEs; many new CVEs
arrive with a CNA score and no NVD score, and the score_source_priority
setting decides which one counts.

The first sync pages through the whole database (about 450k CVEs: roughly
25 minutes without an API key, because of NVD's public rate limit) and
saves its position after every page so a restart resumes. Later syncs ask
only for CVEs modified since the last one. Set VW_NVD_API_KEY to raise the
rate limit (keys are free: https://nvd.nist.gov/developers/request-an-api-key).
"""
from datetime import timedelta

from ..config import config
from .base import CNA, NVD, Adapter, Http, SyncContext
from .store import delete_vulns, parse_dt, replace_scores, upsert_vulns, utcnow

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=120)  # NVD's limit for lastMod date ranges
METRIC_KEYS = [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
               ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def parse_scores(cve: dict) -> list[dict]:
    """Best score from NVD itself and best score from anyone else (CNA/ADP)."""
    best: dict[str, dict] = {}
    metrics = cve.get("metrics") or {}
    for key, version in METRIC_KEYS:  # newest version first
        for m in metrics.get(key, []):
            data = m.get("cvssData") or {}
            source = NVD if m.get("type") == "Primary" else CNA
            if source in best or data.get("baseScore") is None:
                continue
            best[source] = {
                "vuln_id": cve["id"], "source": source, "category": source,
                "cvss_version": version, "vector": data.get("vectorString"),
                "base_score": float(data["baseScore"]),
                "label": data.get("baseSeverity") or m.get("baseSeverity"),
            }
    return list(best.values())


def parse_cve(cve: dict) -> dict:
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    refs = [r["url"] for r in cve.get("references", [])[:25] if r.get("url")]
    return {"id": cve["id"], "description": desc, "published": parse_dt(cve.get("published")),
            "modified": parse_dt(cve.get("lastModified")), "references": refs}


class NvdAdapter(Adapter):
    name = "nvd"
    title = "NIST NVD"
    url = "https://nvd.nist.gov/"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http

    def _client(self) -> Http:
        if self.http:
            return self.http
        key = config.nvd_api_key
        # Public limits: 5 requests / 30 s without a key, 50 / 30 s with one.
        return Http(min_interval=0.7 if key else 6.5, headers={"apiKey": key} if key else None)

    def sync(self, ctx: SyncContext) -> int:
        http = self._client()
        try:
            started = utcnow()
            if "last_modified" not in ctx.cursor:
                # A full load may span several runs; changes since it began
                # are picked up by the next incremental sync.
                started = parse_dt(ctx.cursor.setdefault("full_started", started.isoformat()))
                count = self._full(http, ctx)
            else:
                count = self._incremental(http, ctx, parse_dt(ctx.cursor["last_modified"]), started)
            # Overlap a little so nothing modified mid-sync is missed.
            ctx.cursor = {"last_modified": (started - timedelta(minutes=15)).isoformat()}
            return count
        finally:
            if http is not self.http:
                http.close()

    def _full(self, http: Http, ctx: SyncContext) -> int:
        index = int(ctx.cursor.get("full_index", 0))
        ctx.touched = None  # everything changes on a full load
        count = 0
        while True:
            data = http.json(API, params={"startIndex": index, "resultsPerPage": PAGE})
            count += self._store(ctx, data)
            index += data.get("resultsPerPage", 0)
            ctx.cursor["full_index"] = index
            ctx.save_cursor()
            if not data.get("resultsPerPage") or index >= data.get("totalResults", 0):
                return count

    def _incremental(self, http: Http, ctx: SyncContext, since, until) -> int:
        count = 0
        while since < until:
            end = min(since + MAX_WINDOW, until)
            index = 0
            while True:
                data = http.json(API, params={
                    "lastModStartDate": _fmt(since), "lastModEndDate": _fmt(end),
                    "startIndex": index, "resultsPerPage": PAGE})
                count += self._store(ctx, data)
                index += data.get("resultsPerPage", 0)
                if not data.get("resultsPerPage") or index >= data.get("totalResults", 0):
                    break
            since = end
        return count

    def _store(self, ctx: SyncContext, data: dict) -> int:
        cves = [v["cve"] for v in data.get("vulnerabilities", [])]
        rejected = [c["id"] for c in cves if c.get("vulnStatus") == "Rejected"]
        live = [c for c in cves if c.get("vulnStatus") != "Rejected"]
        delete_vulns(ctx.session, rejected)
        ids = upsert_vulns(ctx.session, (parse_cve(c) for c in live),
                           overwrite={"description", "published", "modified", "references"})
        scores = [s for c in live for s in parse_scores(c)]
        for source in (NVD, CNA):
            replace_scores(ctx.session, source, ids, [s for s in scores if s["source"] == source])
        ctx.session.commit()
        ctx.add_touched(ids)
        return len(cves)
