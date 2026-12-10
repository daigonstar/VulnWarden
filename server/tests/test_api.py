import os

os.environ["VW_DATABASE_URL"] = "sqlite://"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app import db  # noqa: E402

# One shared in-memory database for every connection in the test run.
db.engine = db.create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
db.SessionLocal.configure(bind=db.engine)

import app.main as main  # noqa: E402

main.engine = db.engine


def client():
    return TestClient(main.app)


def test_health_and_dashboard():
    with client() as c:
        assert c.get("/api/health").json()["status"] == "ok"
        assert "VulnWarden" in c.get("/").text


def test_default_bands_seeded():
    with client() as c:
        names = [b["name"] for b in c.get("/api/severity-bands").json()]
        assert names == ["Critical", "High", "Medium", "Low", "None"]


def test_replace_bands_rejects_overlap():
    with client() as c:
        bad = [
            {"name": "A", "min_score": 5, "max_score": 10, "patch_days": 1, "colour": "#ffffff", "rank": 1},
            {"name": "B", "min_score": 0, "max_score": 5, "patch_days": 1, "colour": "#ffffff", "rank": 2},
        ]
        assert c.put("/api/severity-bands", json=bad).status_code == 422


def test_replace_bands_ok():
    with client() as c:
        good = [
            {"name": "Urgent", "min_score": 8, "max_score": 10, "patch_days": 3, "colour": "#ff0000", "rank": 1},
            {"name": "Later", "min_score": 0, "max_score": 7.9, "patch_days": 60, "colour": "#00ff00", "rank": 2},
        ]
        r = c.put("/api/severity-bands", json=good)
        assert r.status_code == 200
        assert [b["name"] for b in r.json()] == ["Urgent", "Later"]


def test_settings_validation():
    with client() as c:
        assert c.put("/api/settings/kev_patch_days", json=10).json() == {"kev_patch_days": 10}
        assert c.put("/api/settings/kev_patch_days", json="ten").status_code == 422
        assert c.put("/api/settings/nope", json=1).status_code == 404
        assert c.get("/api/settings").json()["kev_patch_days"] == 10
