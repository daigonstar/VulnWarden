"""Turns per-source scores into one severity and patch deadline per vulnerability.

Everything here is driven by settings edited from the dashboard:

* score_source_priority: which kind of source wins when several scored the
  same vulnerability (default: distro, then the CNA, then NVD, then OSV).
* label_scores: the 0-10 value used for sources that only give a label.
* severity bands: score range -> severity name and patch window.
* kev_patch_days: shorter deadline for known-exploited vulnerabilities.

The results are stored on each vulnerability so the dashboard can filter
and sort quickly. They are recomputed after every feed sync (for the rows
it touched) and in full whenever a band or one of these settings changes.
"""
import logging
import threading
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .defaults import DEFAULT_SETTINGS
from .feeds.store import WRITE_LOCK, chunks, update_vulns
from .models import Setting, SeverityBand, Vulnerability, VulnScore

log = logging.getLogger(__name__)

POLICY_SETTINGS = {"score_source_priority", "label_scores", "kev_patch_days"}

# Newer CVSS versions win over older ones from the same kind of source.
CVSS_RANK = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}


@dataclass
class Band:
    name: str
    min_score: float
    max_score: float
    patch_days: int


@dataclass
class Policy:
    bands: list[Band]
    priority: list[str]
    label_scores: dict[str, float]
    kev_patch_days: int

    @classmethod
    def load(cls, session: Session) -> "Policy":
        settings = dict(DEFAULT_SETTINGS)
        settings.update({s.key: s.value for s in session.scalars(select(Setting))})
        bands = [Band(b.name, b.min_score, b.max_score, b.patch_days)
                 for b in session.scalars(select(SeverityBand).order_by(SeverityBand.rank))]
        return cls(bands=bands,
                   priority=[str(p).lower() for p in settings["score_source_priority"]],
                   label_scores={str(k).lower(): float(v) for k, v in settings["label_scores"].items()},
                   kev_patch_days=int(settings["kev_patch_days"]))

    def label_score(self, label: str | None) -> float | None:
        if not label:
            return None
        return self.label_scores.get(label.strip().lower())

    def pick_score(self, scores: Iterable[VulnScore]) -> tuple[float | None, str | None]:
        """Choose the score to use from every source's opinion.

        Categories are tried in the configured priority order (any category
        not listed comes last). Within a category a real CVSS score beats a
        label, a newer CVSS version beats an older one, and otherwise the
        highest score wins, so disagreeing sources err on the safe side.
        """
        order = {cat: i for i, cat in enumerate(self.priority)}
        best_key, best = None, (None, None)
        for s in scores:
            if s.base_score is not None:
                value, kind = s.base_score, (1, CVSS_RANK.get(s.cvss_version or "", 0))
            else:
                value, kind = self.label_score(s.label), (0, 0)
            if value is None:
                continue
            key = (-order.get(s.category, len(order)), kind, value)
            if best_key is None or key > best_key:
                best_key, best = key, (value, s.source)
        return best

    def band_for(self, score: float | None) -> Band | None:
        if score is None:
            return None
        for b in self.bands:
            if b.min_score <= score <= b.max_score:
                return b
        return None

    def apply(self, vuln: dict, scores: Iterable[VulnScore]) -> dict:
        score, source = self.pick_score(scores)
        band = self.band_for(score)
        start = (vuln["published"] or vuln["first_seen"])
        start = start.date() if start else date.today()
        due = start + timedelta(days=band.patch_days) if band else None
        patch_days = band.patch_days if band else None
        if vuln["kev"]:
            kev_due = (vuln["kev_added"] or start) + timedelta(days=self.kev_patch_days)
            if due is None or kev_due < due:
                due = kev_due
                patch_days = min(patch_days, self.kev_patch_days) if patch_days is not None else self.kev_patch_days
        return {"id": vuln["id"], "score": score, "score_source": source,
                "severity": band.name if band else None, "patch_days": patch_days, "due_date": due}


def recompute(session: Session, ids: Iterable[str] | None = None) -> int:
    """Recompute stored severity and due date. ids=None means every vulnerability."""
    policy = Policy.load(session)
    if ids is None:
        ids = list(session.scalars(select(Vulnerability.id)))
    else:
        ids = sorted(set(ids))
    cols = (Vulnerability.id, Vulnerability.published, Vulnerability.first_seen,
            Vulnerability.kev, Vulnerability.kev_added)
    done = 0
    for part in chunks(ids, 2000):
        by_vuln = defaultdict(list)
        for s in session.scalars(select(VulnScore).where(VulnScore.vuln_id.in_(part))):
            by_vuln[s.vuln_id].append(s)
        rows = [policy.apply(dict(r._mapping), by_vuln[r.id])
                for r in session.execute(select(*cols).where(Vulnerability.id.in_(part)))]
        update_vulns(session, rows, ["score", "score_source", "severity", "patch_days", "due_date"])
        session.commit()
        done += len(rows)
    return done


_full_lock = threading.Lock()
_full_pending = threading.Event()


def recompute_all_in_background(session_factory) -> None:
    """Run a full recompute on a worker thread.

    Several changes in quick succession (say, editing three bands) collapse
    into as few runs as possible, and a change made while a run is in
    progress always triggers one more run afterwards.
    """
    def run():
        while _full_pending.is_set():
            if not _full_lock.acquire(blocking=False):
                return  # the running worker will see the pending flag
            try:
                while _full_pending.is_set():
                    _full_pending.clear()
                    with WRITE_LOCK, session_factory() as session:
                        n = recompute(session)
                    log.info("recomputed severity for %d vulnerabilities", n)
            except Exception:
                log.exception("severity recompute failed")
            finally:
                _full_lock.release()

    _full_pending.set()
    threading.Thread(target=run, name="vw-recompute", daemon=True).start()
