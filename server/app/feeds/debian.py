"""Debian Security Tracker.

https://security-tracker.debian.org/tracker/

The tracker publishes one JSON document (about 100 MB) keyed by source
package, then CVE, then release. It is streamed rather than loaded whole,
and only re-downloaded when it changes.

Debian gives an urgency (unimportant / low / medium / high) rather than a
CVSS score; the label is stored and mapped to a score by the label_scores
setting.
"""
import os

import ijson

from .base import DISTRO, Adapter, Http, SyncContext
from .store import replace_affected, replace_scores

URL = "https://security-tracker.debian.org/tracker/data/json"
URGENCY_ORDER = ["unimportant", "low", "medium", "high"]


def parse_package(package: str, cves: dict, affected: list, labels: dict) -> None:
    for cve, info in cves.items():
        if not cve.startswith("CVE-"):
            continue  # TEMP- ids have no stable identity
        for release, rel in (info.get("releases") or {}).items():
            fixed = rel.get("fixed_version")
            urgency = (rel.get("urgency") or "").rstrip("*").strip()
            if rel.get("status") == "resolved":
                if not fixed or fixed == "0":
                    continue  # never affected in this release
                status = "fixed"
            elif urgency == "end-of-life":
                status = "wontfix"
            else:  # open / undetermined
                status, fixed = "open", None
            affected.append({"vuln_id": cve, "ecosystem": f"debian:{release}", "package": package,
                             "introduced": None, "fixed": fixed, "status": status, "advisory": None})
            if urgency in URGENCY_ORDER:
                cur = labels.get(cve)
                if cur is None or URGENCY_ORDER.index(urgency) > URGENCY_ORDER.index(cur):
                    labels[cve] = urgency


def parse_file(path: str) -> tuple[list[dict], list[dict]]:
    affected: list[dict] = []
    labels: dict[str, str] = {}
    with open(path, "rb") as f:
        for package, cves in ijson.kvitems(f, "", use_float=True):
            parse_package(package, cves, affected, labels)
    scores = [{"vuln_id": c, "category": DISTRO, "label": u.capitalize()} for c, u in labels.items()]
    return affected, scores


class DebianAdapter(Adapter):
    name = "debian"
    title = "Debian Security Tracker"
    url = "https://security-tracker.debian.org/tracker/"
    min_interval_minutes = 60

    def __init__(self, http: Http | None = None):
        self.http = http or Http(timeout=600)

    def sync(self, ctx: SyncContext) -> int:
        path, etag = self.http.download(URL, ctx.cursor.get("etag"))
        if path is None:
            return 0
        try:
            affected, scores = parse_file(path)
        finally:
            os.unlink(path)
        replace_affected(ctx.session, self.name, (), affected, everything=True)
        changed = replace_scores(ctx.session, self.name, (), scores, everything=True)
        ctx.session.commit()
        ctx.add_touched(changed)
        ctx.cursor = {"etag": etag}
        return len(affected)
