import json
import os

os.environ["VW_DATABASE_URL"] = "sqlite://"
os.environ["VW_FEEDS_ENABLED"] = "false"

import pytest  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app import db  # noqa: E402

# One shared in-memory database for every connection in the test run.
db.engine = db.create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
db.SessionLocal.configure(bind=db.engine)

import app.main as main  # noqa: E402
from app import policy  # noqa: E402

main.engine = db.engine


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    """Empty schema per test, and recomputes run inline instead of on a thread."""
    db.Base.metadata.drop_all(db.engine)
    db.Base.metadata.create_all(db.engine)
    with db.SessionLocal() as s:
        main.seed(s)
    monkeypatch.setattr(policy, "recompute_all_in_background",
                        lambda factory: policy.recompute(factory()))
    yield


@pytest.fixture
def session():
    with db.SessionLocal() as s:
        yield s


class FakeResponse:
    def __init__(self, body, status_code=200):
        self.body, self.status_code = body, status_code
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        return json.loads(self.text)


class FakeHttp:
    """Stands in for feeds.base.Http, serving canned responses by URL."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.calls = []

    def json(self, url, params=None, **kw):
        self.calls.append((url, params))
        r = self.responses[url]
        return r(params) if callable(r) else r

    def get(self, url, **kw):
        self.calls.append((url, None))
        r = self.responses.get(url)
        if r is None:
            return FakeResponse("not found", 404)
        r = r() if callable(r) else r
        return r if isinstance(r, FakeResponse) else FakeResponse(r)

    def download(self, url, etag=None):
        self.calls.append((url, etag))
        return self.responses[url](etag)

    def close(self):
        pass
