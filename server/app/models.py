from datetime import date, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class Setting(Base):
    """Free-form key/value settings edited from the dashboard."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[object] = mapped_column(JSON)


class SeverityBand(Base):
    """Maps a score range to a severity label and a patch deadline.

    Bands are matched on a normalised 0-10 score so they keep working no
    matter which source (NVD, a CNA, a distro, CVSS v3 or v4) supplied it.
    """

    __tablename__ = "severity_bands"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    min_score: Mapped[float] = mapped_column(Float)
    max_score: Mapped[float] = mapped_column(Float)
    patch_days: Mapped[int] = mapped_column(Integer)
    colour: Mapped[str] = mapped_column(String(16))
    rank: Mapped[int] = mapped_column(Integer)


# --- Vulnerability data (step 2) -------------------------------------------
#
# The model is deliberately source-agnostic. A vulnerability is keyed by its
# CVE id where it has one (otherwise by the advisory id), and every source
# writes its own rows in vuln_scores and affected_packages. Nothing assumes
# NVD is complete or present, so when NVD stops scoring some CVEs (or a
# source changes how it tags them), only that source's adapter changes.

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str | None] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    published: Mapped[datetime | None] = mapped_column(DateTime, index=True)
    modified: Mapped[datetime | None] = mapped_column(DateTime)
    references: Mapped[list | None] = mapped_column(JSON)
    # When VulnWarden first heard of it. Used as the start of the patch
    # window when no source gives a publication date.
    first_seen: Mapped[datetime | None] = mapped_column(DateTime)

    # CISA Known Exploited Vulnerabilities.
    kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    kev_added: Mapped[date | None] = mapped_column(Date)
    kev_due: Mapped[date | None] = mapped_column(Date)
    kev_ransomware: Mapped[bool | None] = mapped_column(Boolean)
    kev_action: Mapped[str | None] = mapped_column(Text)

    # FIRST EPSS: probability of exploitation in the next 30 days.
    epss: Mapped[float | None] = mapped_column(Float, index=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float)

    # Derived from vuln_scores and the dashboard policy. Stored so the
    # dashboard can filter and sort hundreds of thousands of rows cheaply;
    # recomputed whenever scores, bands or settings change.
    score: Mapped[float | None] = mapped_column(Float, index=True)
    score_source: Mapped[str | None] = mapped_column(String(64))
    severity: Mapped[str | None] = mapped_column(String(32), index=True)
    patch_days: Mapped[int | None] = mapped_column(Integer)
    due_date: Mapped[date | None] = mapped_column(Date, index=True)


class VulnScore(Base):
    """One score per (vulnerability, source).

    `source` is the specific origin ("nvd", "cna", "debian", "arch", ...),
    `category` is the group used by the score_source_priority setting
    ("nvd", "cna", "distro", "osv"). `score` is always normalised to 0-10:
    either the CVSS base score or, for sources that only give a label such
    as "High", the value configured for that label.
    """

    __tablename__ = "vuln_scores"
    __table_args__ = (UniqueConstraint("vuln_id", "source"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vuln_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(16))
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    vector: Mapped[str | None] = mapped_column(String(200))
    base_score: Mapped[float | None] = mapped_column(Float)
    label: Mapped[str | None] = mapped_column(String(32))


class AffectedPackage(Base):
    """A package a source says is affected, and the version that fixes it.

    `ecosystem` is "<distro>[:<release>]", for example "arch",
    "debian:bookworm", "ubuntu:noble", "alpine:v3.20" or "redhat:el9".
    The agent (step 3) matches installed packages against these rows.
    """

    __tablename__ = "affected_packages"
    __table_args__ = (Index("ix_affected_eco_pkg", "ecosystem", "package"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vuln_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(64), index=True)
    ecosystem: Mapped[str] = mapped_column(String(100))
    package: Mapped[str] = mapped_column(String(200))
    introduced: Mapped[str | None] = mapped_column(String(100))
    fixed: Mapped[str | None] = mapped_column(String(100))
    # fixed: a fixed version exists; open: affected, no fix yet;
    # wontfix: the distro decided not to fix it.
    status: Mapped[str] = mapped_column(String(16))
    advisory: Mapped[str | None] = mapped_column(String(100))


class FeedState(Base):
    """Sync bookkeeping for one feed adapter."""

    __tablename__ = "feed_state"

    source: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    cursor: Mapped[dict | None] = mapped_column(JSON)
    running_since: Mapped[datetime | None] = mapped_column(DateTime)
    last_started: Mapped[datetime | None] = mapped_column(DateTime)
    last_finished: Mapped[datetime | None] = mapped_column(DateTime)
    last_success: Mapped[datetime | None] = mapped_column(DateTime)
    last_error: Mapped[str | None] = mapped_column(Text)
    last_count: Mapped[int | None] = mapped_column(Integer)
