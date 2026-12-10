"""OSV (Open Source Vulnerabilities) data, used for several distros.

https://osv.dev/ and https://google.github.io/osv.dev/data/

The OSV bucket holds, per ecosystem, a zip of every record plus a
modified_id.csv index listing each record's last-modified time. The first
sync of an ecosystem downloads the zip; later syncs read the index and fetch
only the records that changed, which matters for big, busy ecosystems such
as Ubuntu (a ~1 GB zip, with thousands of records touched every day).

Three adapters use this:

* UbuntuAdapter: Canonical's own CVE records (UBUNTU-CVE-*), with Ubuntu's
  priority, fixed versions per release (including Ubuntu Pro), and
  still-open issues. Canonical's JSON API is far too slow for a full sync
  (20 records per request), so it is not used.
* RedHatAdapter: Red Hat's advisories (RHSA/RHBA/RHEA). Red Hat's own
  security data API on access.redhat.com is not needed.
* OsvAdapter: any extra ecosystems named in the osv_ecosystems setting
  (default: Alpine).
"""
import csv
import io
import json
import logging
import os
import zipfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from cvss import CVSS2, CVSS3, CVSS4
from sqlalchemy import delete, select

from ..models import AffectedPackage
from .base import DISTRO, OSV, Adapter, FeedError, Http, SyncContext
from .store import chunks, parse_dt, replace_affected, replace_scores, upsert_vulns

log = logging.getLogger(__name__)

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
CVSS_TYPES = {"CVSS_V4": (CVSS4, "4.0"), "CVSS_V3": (CVSS3, None), "CVSS_V2": (CVSS2, "2.0")}
SKIP_SUFFIXES = ("-debuginfo", "-debugsource", "-dbgsym")
# Above this many changed records, re-downloading the zip is quicker.
BULK_THRESHOLD = 20_000
BATCH = 2000


def ecosystem_key(ecosystem: str) -> str:
    """Normalise an OSV ecosystem name into VulnWarden's "<distro>[:<release>]" form.

    'Alpine:v3.20' -> 'alpine:v3.20', 'Ubuntu:22.04:LTS' -> 'ubuntu:22.04',
    'Ubuntu:Pro:18.04:LTS' -> 'ubuntu:pro:18.04', 'Rocky Linux:9' -> 'rockylinux:9',
    'Red Hat:enterprise_linux:9::appstream' -> 'redhat:enterprise_linux:9::appstream'.
    """
    name, _, rest = ecosystem.partition(":")
    name = name.lower().replace(" ", "")
    rest = rest.lower()
    if rest.endswith(":lts"):
        rest = rest[:-4]
    return f"{name}:{rest}" if rest else name


def cvss_score(severity: list[dict]) -> tuple[str, str, float] | None:
    """Best CVSS score in an OSV severity list, ignoring copies of NVD's."""
    for kind in ("CVSS_V4", "CVSS_V3", "CVSS_V2"):
        for s in severity or []:
            if s.get("type") != kind or (s.get("source") or "").upper() == "NVD":
                continue
            cls, version = CVSS_TYPES[kind]
            vector = s.get("score") or ""
            try:
                base = float(cls(vector).base_score)
            except Exception:
                continue
            if version is None:  # CVSS:3.0/... or CVSS:3.1/...
                version = vector[5:8] if vector.startswith("CVSS:3.") else "3.1"
            return version, vector, base
    return None


def severity_label(severity: list[dict]) -> str | None:
    """A distro's own rating, e.g. Ubuntu's {"type": "Ubuntu", "score": "medium"}."""
    for s in severity or []:
        if s.get("type") not in CVSS_TYPES and isinstance(s.get("score"), str):
            return s["score"].strip().capitalize() or None
    return None


def parse_record(rec: dict, source: str, category: str,
                 keep_ecosystem: Callable[[str], bool] = lambda eco: True,
                 ) -> tuple[list[dict], list[dict], list[dict]]:
    """Returns (vulnerabilities, affected rows, scores) for one OSV record."""
    rid = rec["id"]
    cves = {a.strip().upper() for a in (rec.get("upstream") or []) + (rec.get("aliases") or [])
            if a.upper().startswith("CVE-")}
    if rid.upper().startswith("CVE-"):
        cves.add(rid.upper())
    ids = sorted(cves) or [rid]
    # An advisory covering several CVEs describes the update, not each CVE,
    # so its text and date are only used for a single-CVE record.
    single = len(ids) == 1
    vulns = [{"id": i, "description": (rec.get("details") or rec.get("summary")) if single else None,
              "published": parse_dt(rec.get("published")) if single else None} for i in ids]
    affected = []
    for aff in rec.get("affected") or []:
        pkg = aff.get("package") or {}
        name, eco = pkg.get("name"), pkg.get("ecosystem")
        if not name or not eco or name.endswith(SKIP_SUFFIXES) or not keep_ecosystem(ecosystem_key(eco)):
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            introduced = fixed = last_affected = None
            for ev in rng.get("events") or []:
                introduced = ev.get("introduced", introduced)
                fixed = ev.get("fixed", fixed)
                last_affected = ev.get("last_affected", last_affected)
            if introduced == "0":
                introduced = None
            for i in ids:
                affected.append({"vuln_id": i, "ecosystem": ecosystem_key(eco), "package": name,
                                 "introduced": introduced, "fixed": fixed,
                                 "last_affected": None if fixed else last_affected,
                                 "status": "fixed" if fixed else "open", "advisory": rid})
    scores = []
    # An advisory's rating describes the advisory as a whole; only trust it
    # for a CVE when the record is about that one CVE.
    if single:
        parsed = cvss_score(rec.get("severity"))
        label = severity_label(rec.get("severity"))
        if parsed or label:
            version, vector, base = parsed or (None, None, None)
            scores.append({"vuln_id": ids[0], "source": source, "category": category,
                           "cvss_version": version, "vector": vector, "base_score": base, "label": label})
    return vulns, affected, scores


class OsvEcosystem:
    """Keeps one OSV ecosystem in sync as one VulnWarden source."""

    def __init__(self, http: Http, ecosystem: str, source: str, category: str,
                 include: Callable[[str], bool] = lambda rid: True,
                 keep_ecosystem: Callable[[str], bool] = lambda eco: True):
        self.http = http
        self.keep_ecosystem = keep_ecosystem
        self.ecosystem = ecosystem
        self.source = source
        self.category = category
        self.include = include
        self.base = f"{BUCKET}/{quote(ecosystem)}"

    def sync(self, ctx: SyncContext, since: str | None) -> tuple[int, str | None]:
        """Returns (records processed, new high-water mark for `since`)."""
        index = self._index()
        newest = index[0][0] if index else since
        changed = [rid for ts, rid in index if (since is None or ts > since) and self.include(rid)]
        if since is None or len(changed) > BULK_THRESHOLD:
            return self._bulk(ctx), newest
        return self._incremental(ctx, changed), newest

    def _index(self) -> list[tuple[str, str]]:
        r = self.http.get(f"{self.base}/modified_id.csv")
        if r.status_code == 404:
            raise FeedError(f"OSV has no ecosystem named {self.ecosystem!r}")
        rows = [(row[0], row[1]) for row in csv.reader(io.StringIO(r.text)) if len(row) >= 2]
        rows.sort(reverse=True)
        return rows

    def _write(self, ctx: SyncContext, records: Iterable[dict], replace_by_record: bool) -> int:
        vulns, affected, scores, rids = [], [], [], []
        for rec in records:
            if rec.get("withdrawn"):
                rids.append(rec["id"])
                continue
            v, a, s = parse_record(rec, self.source, self.category, self.keep_ecosystem)
            vulns += v
            affected += a
            scores += s
            rids.append(rec["id"])
        upsert_vulns(ctx.session, vulns, overwrite=())
        if replace_by_record:
            # Rows are keyed by the record (advisory) they came from, since
            # several advisories can cover one CVE.
            for part in chunks(rids):
                ctx.session.execute(delete(AffectedPackage).where(
                    AffectedPackage.source == self.source, AffectedPackage.advisory.in_(part)))
        replace_affected(ctx.session, self.source, (), affected)
        ctx.add_touched(replace_scores(ctx.session, self.source, {s["vuln_id"] for s in scores}, scores))
        return len(rids)

    def _bulk(self, ctx: SyncContext) -> int:
        path, _ = self.http.download(f"{self.base}/all.zip")
        try:
            # Remove the old snapshot and load the new one in one transaction,
            # so the dashboard never sees the source half-empty.
            ctx.add_touched(replace_affected(ctx.session, self.source, (), [], everything=True))
            ctx.add_touched(replace_scores(ctx.session, self.source, (), [], everything=True))
            count = 0
            with zipfile.ZipFile(path) as z:
                names = [n for n in z.namelist() if n.endswith(".json") and self.include(n[:-5])]
                for part in chunks(names, BATCH):
                    count += self._write(ctx, (json.loads(z.read(n)) for n in part), replace_by_record=False)
                    ctx.session.flush()
            ctx.session.commit()
            log.info("OSV %s: loaded %d records from the full export", self.ecosystem, count)
            return count
        finally:
            os.unlink(path)

    def _fetch(self, rid: str) -> dict | None:
        r = self.http.get(f"{self.base}/{quote(rid)}.json")
        return None if r.status_code == 404 else r.json()

    def _incremental(self, ctx: SyncContext, changed: list[str]) -> int:
        count = 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            for part in chunks(changed, BATCH // 4):
                fetched = list(pool.map(self._fetch, part))
                records = [r for r in fetched if r]
                # Records that disappeared from the bucket count as withdrawn.
                gone = set(part) - {r["id"] for r in records}
                records += [{"id": rid, "withdrawn": True} for rid in gone]
                count += self._write(ctx, records, replace_by_record=True)
                ctx.session.commit()
        return count


class UbuntuAdapter(Adapter):
    name = "ubuntu"
    title = "Ubuntu CVE Tracker (via OSV)"
    url = "https://ubuntu.com/security/cves"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http or Http(timeout=1800)

    def sync(self, ctx: SyncContext) -> int:
        # Every Ubuntu release and Pro stream together is about 4 million
        # package rows, mostly kernel flavours; the ubuntu_releases setting
        # keeps the ones in use. Changing it triggers a full reload.
        releases = sorted({r.strip().lower() for r in ctx.settings.get("ubuntu_releases", []) if r.strip()})
        since = ctx.cursor.get("since") if ctx.cursor.get("releases") == releases else None
        # USN notices duplicate the per-CVE records, so only those are used.
        eco = OsvEcosystem(self.http, "Ubuntu", self.name, DISTRO,
                           include=lambda rid: rid.startswith("UBUNTU-CVE-"),
                           keep_ecosystem=lambda key: key.partition(":")[2] in releases if releases else True)
        count, new_since = eco.sync(ctx, since)
        ctx.cursor = {"since": new_since, "releases": releases}
        return count


class RedHatAdapter(Adapter):
    name = "redhat"
    title = "Red Hat security advisories (via OSV)"
    url = "https://access.redhat.com/security/data"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http or Http(timeout=900)

    def sync(self, ctx: SyncContext) -> int:
        # Red Hat publishes fixes for dozens of products (RHEL, EUS streams,
        # Satellite, OpenShift, JBoss, ...); the redhat_products setting
        # picks which ones to keep. Changing it triggers a full reload.
        products = sorted({p.strip().lower() for p in ctx.settings.get("redhat_products", []) if p.strip()})
        since = ctx.cursor.get("since") if ctx.cursor.get("products") == products else None
        eco = OsvEcosystem(self.http, "Red Hat", self.name, DISTRO,
                           keep_ecosystem=lambda key: key.split(":")[1] in products if products else True)
        count, new_since = eco.sync(ctx, since)
        ctx.cursor = {"since": new_since, "products": products}
        return count


class OsvAdapter(Adapter):
    name = "osv"
    title = "OSV ecosystems"
    url = "https://osv.dev/"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http or Http(timeout=900)

    def sync(self, ctx: SyncContext) -> int:
        wanted = [e.strip() for e in ctx.settings.get("osv_ecosystems", []) if e.strip()]
        since = dict(ctx.cursor.get("since") or {})
        count = 0
        for name in wanted:
            eco = OsvEcosystem(self.http, name, f"osv:{ecosystem_key(name)}", OSV)
            n, since[name] = eco.sync(ctx, since.get(name))
            count += n
            ctx.cursor = {"since": since}
            ctx.save_cursor()
        # Drop data from ecosystems that were removed from the setting.
        keep = {f"osv:{ecosystem_key(e)}" for e in wanted}
        stale = set(ctx.session.scalars(
            select(AffectedPackage.source).where(AffectedPackage.source.like("osv:%")).distinct())) - keep
        for source in stale:
            ctx.add_touched(replace_affected(ctx.session, source, (), [], everything=True))
            ctx.add_touched(replace_scores(ctx.session, source, (), [], everything=True))
        ctx.session.commit()
        ctx.cursor = {"since": {e: s for e, s in since.items() if e in wanted}}
        return count
