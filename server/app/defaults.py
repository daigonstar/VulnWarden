"""Default policy, written to the database on first start only."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Setting, SeverityBand

DEFAULT_BANDS = [
    # name, min, max, patch_days, colour, rank
    ("Critical", 9.0, 10.0, 7, "#b91c1c", 1),
    ("High", 7.0, 8.9, 30, "#ea580c", 2),
    ("Medium", 4.0, 6.9, 90, "#ca8a04", 3),
    ("Low", 0.1, 3.9, 180, "#2563eb", 4),
    ("None", 0.0, 0.0, 365, "#6b7280", 5),
]

DEFAULT_SETTINGS = {
    # Known-exploited (CISA KEV) vulnerabilities get this deadline if it is
    # shorter than the one from their severity band.
    "kev_patch_days": 14,
    # Which scores to prefer when sources disagree, highest priority first.
    "score_source_priority": ["distro", "cna", "nvd", "osv"],
    # How often to refresh vulnerability feeds, in minutes.
    "feed_refresh_minutes": 360,
    # Score given to sources that only publish a label (Debian urgency,
    # Ubuntu priority, Arch severity, ...). Keys are matched case-insensitively.
    "label_scores": {
        "critical": 9.5, "high": 8.0, "important": 8.0, "medium": 5.5,
        "moderate": 5.5, "low": 2.5, "negligible": 0.5, "unimportant": 0.5,
    },
    # Extra OSV ecosystems to import affected-package data from, using the
    # names on https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt
    # (Debian, Ubuntu, Red Hat and Arch have their own dedicated feeds).
    "osv_ecosystems": ["Alpine"],
    # Ubuntu releases to import, as "<version>" or "pro:<version>" (Ubuntu
    # Pro / ESM), e.g. "24.04", "pro:20.04", "pro:fips-updates:22.04".
    # Empty means all of them (about 4 million package rows).
    "ubuntu_releases": ["22.04", "24.04", "26.04", "26.10"],
    # Red Hat products to import fixes for, by the product part of Red Hat's
    # OSV ecosystem name ("Red Hat:<product>:<version>..."), for example
    # enterprise_linux, rhel_eus, openshift or satellite. Empty means all
    # (over 2.5 million package rows).
    "redhat_products": ["enterprise_linux"],
    # Flag rolling-release machines (e.g. Arch) that have not fully
    # upgraded for this many days.
    "stale_upgrade_days": 14,
    # How often agents report, in minutes. Devices pick up a change at their
    # next check-in; one that misses two check-ins is shown as stale.
    "agent_interval_minutes": 360,
}


def seed(session: Session) -> None:
    if session.scalar(select(SeverityBand).limit(1)) is None:
        for name, lo, hi, days, colour, rank in DEFAULT_BANDS:
            session.add(SeverityBand(name=name, min_score=lo, max_score=hi,
                                     patch_days=days, colour=colour, rank=rank))
    existing = set(session.scalars(select(Setting.key)))
    for key, value in DEFAULT_SETTINGS.items():
        if key not in existing:
            session.add(Setting(key=key, value=value))
    session.commit()
