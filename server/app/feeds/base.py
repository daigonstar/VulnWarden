"""What every feed adapter shares: HTTP access and the sync context."""
import logging
import os
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy.orm import Session

from .. import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"VulnWarden/{__version__} (+https://github.com/daigonstar/VulnWarden)"

# Categories understood by the score_source_priority setting.
NVD, CNA, DISTRO, OSV = "nvd", "cna", "distro", "osv"


class FeedError(RuntimeError):
    pass


class Http:
    """A small wrapper around httpx with retries and polite pacing."""

    def __init__(self, min_interval: float = 0.0, headers: dict | None = None, timeout: float = 120):
        self.client = httpx.Client(timeout=timeout, follow_redirects=True,
                                   headers={"User-Agent": USER_AGENT, **(headers or {})})
        self.min_interval = min_interval
        self._last = 0.0

    def close(self) -> None:
        self.client.close()

    def _pace(self) -> None:
        wait = self._last + self.min_interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def get(self, url: str, *, params: dict | None = None, headers: dict | None = None,
            attempts: int = 5) -> httpx.Response:
        for attempt in range(1, attempts + 1):
            self._pace()
            try:
                r = self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as e:
                err: Exception | str = e
            else:
                if r.status_code < 400 or r.status_code == 404:
                    return r
                if r.status_code not in (403, 429) and r.status_code < 500:
                    raise FeedError(f"GET {url} returned HTTP {r.status_code}")
                err = f"HTTP {r.status_code}"
            if attempt == attempts:
                raise FeedError(f"GET {url} failed after {attempts} attempts: {err}")
            delay = min(60, 2 ** attempt)
            log.warning("GET %s failed (%s); retrying in %ss", url, err, delay)
            time.sleep(delay)
        raise AssertionError("unreachable")

    def json(self, url: str, **kw) -> Any:
        r = self.get(url, **kw)
        if r.status_code == 404:
            raise FeedError(f"GET {url} returned HTTP 404")
        return r.json()

    def download(self, url: str, etag: str | None = None) -> tuple[str | None, str | None]:
        """Stream a large file to a temporary path.

        Returns (path, etag). path is None when the server says the file is
        unchanged since `etag`. The caller deletes the file.
        """
        headers = {"If-None-Match": etag} if etag else {}
        for attempt in range(1, 4):
            self._pace()
            fd, path = tempfile.mkstemp(prefix="vw-feed-")
            try:
                with os.fdopen(fd, "wb") as out, \
                        self.client.stream("GET", url, headers=headers) as r:
                    if r.status_code == 304:
                        os.unlink(path)
                        return None, etag
                    if r.status_code >= 400:
                        raise FeedError(f"GET {url} returned HTTP {r.status_code}")
                    for block in r.iter_bytes(1 << 20):
                        out.write(block)
                    return path, r.headers.get("etag") or r.headers.get("last-modified")
            except (httpx.TransportError, FeedError) as e:
                if os.path.exists(path):
                    os.unlink(path)
                if attempt == 3:
                    raise FeedError(f"download of {url} failed: {e}") from e
                time.sleep(2 ** attempt * 5)
        raise AssertionError("unreachable")


@dataclass
class SyncContext:
    session: Session
    source: str = ""
    cursor: dict = field(default_factory=dict)
    settings: dict = field(default_factory=dict)
    # Vulnerabilities whose scores or KEV status changed; their severity is
    # recomputed after the sync. None means "too many, recompute all".
    touched: set[str] | None = field(default_factory=set)

    def add_touched(self, ids) -> None:
        if self.touched is not None:
            self.touched |= set(ids)

    def save_cursor(self) -> None:
        """Persist progress mid-sync so a restart can resume."""
        from ..models import FeedState
        state = self.session.get(FeedState, self.source)
        state.cursor = dict(self.cursor)
        self.session.commit()


class Adapter:
    """Base class for one vulnerability source."""

    name: str = ""          # short id, also the FeedState key
    title: str = ""         # shown on the dashboard
    url: str = ""           # where people can read about the source
    min_interval_minutes: int = 0  # never sync more often than this

    def sync(self, ctx: SyncContext) -> int:
        """Fetch new data, write it, and return how many records were processed."""
        raise NotImplementedError
