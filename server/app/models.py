from sqlalchemy import JSON, Float, Integer, String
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
