"""Arch Linux Security Tracker.

https://security.archlinux.org/

Each AVG (Arch Vulnerability Group) lists packages, the affected and fixed
versions, a severity, and the CVEs it covers. The whole tracker is one
JSON file of under 1 MB, so it is downloaded and replaced in full.
"""
from .base import DISTRO, Adapter, Http, SyncContext
from .store import replace_affected, replace_scores

URL = "https://security.archlinux.org/issues/all.json"
STATUS = {"fixed": "fixed", "vulnerable": "open", "testing": "open", "unknown": "open"}
SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def parse(groups: list[dict]) -> tuple[list[dict], list[dict]]:
    affected, labels = [], {}
    for g in groups:
        status = STATUS.get((g.get("status") or "").lower())
        if status is None:  # "Not affected"
            continue
        advisory = (g.get("advisories") or [None])[0] or g.get("name")
        severity = (g.get("severity") or "").lower()
        for cve in g.get("issues") or []:
            cve = cve.strip().upper()
            for pkg in g.get("packages") or []:
                affected.append({"vuln_id": cve, "ecosystem": "arch", "package": pkg,
                                 "introduced": None, "fixed": g.get("fixed"),
                                 "last_affected": g.get("affected") if status == "open" else None,
                                 "status": status, "advisory": advisory})
            if severity in SEVERITY_ORDER:
                current = labels.get(cve)
                if current is None or SEVERITY_ORDER.index(severity) > SEVERITY_ORDER.index(current):
                    labels[cve] = severity
    scores = [{"vuln_id": cve, "category": DISTRO, "label": label.capitalize()}
              for cve, label in labels.items()]
    return affected, scores


class ArchAdapter(Adapter):
    name = "arch"
    title = "Arch Linux Security Tracker"
    url = "https://security.archlinux.org/"
    min_interval_minutes = 30

    def __init__(self, http: Http | None = None):
        self.http = http or Http()

    def sync(self, ctx: SyncContext) -> int:
        groups = self.http.json(URL)
        affected, scores = parse(groups)
        replace_affected(ctx.session, self.name, (), affected, everything=True)
        changed = replace_scores(ctx.session, self.name, (), scores, everything=True)
        ctx.session.commit()
        ctx.add_touched(changed)
        return len(groups)
