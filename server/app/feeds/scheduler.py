"""Runs feed adapters in the background.

One worker thread checks every minute which feeds are due (per the
feed_refresh_minutes setting) and runs them one after another. A feed is
claimed in the database before it runs, so several server replicas can
share one database without syncing the same feed twice.
"""
import logging
import threading
import traceback
from datetime import timedelta

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from .. import devices, policy
from ..defaults import DEFAULT_SETTINGS
from ..models import FeedState, Setting
from .base import Adapter, SyncContext
from .store import WRITE_LOCK, utcnow

log = logging.getLogger(__name__)

# A claim older than this is assumed to belong to a crashed worker.
STALE_CLAIM = timedelta(hours=6)
# Above this many changed rows a full recompute is cheaper than a targeted one.
FULL_RECOMPUTE_THRESHOLD = 50_000


def ensure_states(session: Session, adapters: list[Adapter]) -> None:
    known = set(session.scalars(select(FeedState.source)))
    for a in adapters:
        if a.name not in known:
            session.add(FeedState(source=a.name, enabled=True, cursor={}))
    session.commit()


def load_settings(session: Session) -> dict:
    settings = dict(DEFAULT_SETTINGS)
    settings.update({s.key: s.value for s in session.scalars(select(Setting))})
    return settings


def claim(session: Session, source: str) -> bool:
    now = utcnow()
    result = session.execute(
        update(FeedState)
        .where(FeedState.source == source,
               or_(FeedState.running_since.is_(None), FeedState.running_since < now - STALE_CLAIM))
        .values(running_since=now, last_started=now))
    session.commit()
    return result.rowcount == 1


def run_adapter(session_factory: sessionmaker, adapter: Adapter) -> bool:
    """Run one adapter if it can be claimed. Returns False if another worker has it."""
    with WRITE_LOCK:
        return _run_adapter(session_factory, adapter)


def _run_adapter(session_factory: sessionmaker, adapter: Adapter) -> bool:
    with session_factory() as session:
        if not claim(session, adapter.name):
            return False
        state = session.get(FeedState, adapter.name)
        ctx = SyncContext(session=session, source=adapter.name, cursor=dict(state.cursor or {}),
                          settings=load_settings(session))
        error, count = None, None
        try:
            count = adapter.sync(ctx)
        except Exception as e:  # keep the scheduler alive whatever a feed does
            session.rollback()
            log.exception("feed %s failed", adapter.name)
            error = f"{type(e).__name__}: {e}"[:2000]
            log.debug("%s", traceback.format_exc())
        try:
            if error is None:
                touched = ctx.touched
                if touched is None or len(touched) > FULL_RECOMPUTE_THRESHOLD:
                    policy.recompute(session)
                elif touched:
                    policy.recompute(session, touched)
        except Exception as e:
            session.rollback()
            log.exception("recompute after %s failed", adapter.name)
            error = f"recompute failed: {e}"[:2000]
        state = session.get(FeedState, adapter.name)
        now = utcnow()
        state.running_since = None
        state.last_finished = now
        state.last_error = error
        if error is None:
            state.cursor = ctx.cursor
            state.last_success = now
            state.last_count = count
        session.commit()
        log.info("feed %s finished: %s", adapter.name, error or f"{count} records")
        return True


def is_due(state: FeedState, adapter: Adapter, refresh_minutes: int) -> bool:
    if not state.enabled or state.running_since is not None:
        return False
    if state.last_started is None:
        return True
    interval = timedelta(minutes=max(refresh_minutes, adapter.min_interval_minutes))
    return utcnow() - state.last_started >= interval


class Scheduler:
    def __init__(self, session_factory: sessionmaker, adapters: list[Adapter], tick_seconds: int = 60):
        self.session_factory = session_factory
        self.adapters = adapters
        self.by_name = {a.name: a for a in adapters}
        self.tick = tick_seconds
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._forced: set[str] = set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        with self.session_factory() as session:
            ensure_states(session, self.adapters)
        self._thread = threading.Thread(target=self._loop, name="vw-feeds", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def trigger(self, source: str) -> None:
        """Run a feed as soon as the worker is free, even if it is not due."""
        with self._lock:
            self._forced.add(source)
        self._wake.set()

    def run_due(self) -> None:
        with self.session_factory() as session:
            states = {s.source: s for s in session.scalars(select(FeedState))}
            refresh = int(load_settings(session)["feed_refresh_minutes"])
        ran = False
        for adapter in self.adapters:
            if self._stop.is_set():
                break
            with self._lock:
                forced = adapter.name in self._forced
                self._forced.discard(adapter.name)
            state = states.get(adapter.name)
            if state is None:
                continue
            if forced or is_due(state, adapter, refresh):
                ran = run_adapter(self.session_factory, adapter) or ran
        if ran:
            # New vulnerability data: re-check every device against it.
            devices.rematch_all(self.session_factory)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_due()
            except Exception:
                log.exception("feed scheduler tick failed")
            self._wake.wait(self.tick)
            self._wake.clear()
