from datetime import date, datetime, timedelta

from fastapi.testclient import TestClient

import app.main as main
from app import db, policy
from app.feeds.base import Adapter
from app.feeds.scheduler import claim, ensure_states, run_adapter
from app.models import AffectedPackage, FeedState, Vulnerability, VulnScore

TODAY = date.today()


def add(session, vid, published_days_ago=10, kev=False, scores=(), affected=()):
    session.add(Vulnerability(id=vid, description=f"{vid} description",
                              published=datetime.combine(TODAY - timedelta(days=published_days_ago), datetime.min.time()),
                              kev=kev, kev_added=TODAY - timedelta(days=1) if kev else None))
    for src, cat, base, label in scores:
        session.add(VulnScore(vuln_id=vid, source=src, category=cat, base_score=base, label=label,
                              cvss_version="3.1" if base is not None else None))
    for eco, pkg, fixed in affected:
        session.add(AffectedPackage(vuln_id=vid, source=eco.split(":")[0], ecosystem=eco, package=pkg,
                                    fixed=fixed, status="fixed" if fixed else "open"))
    session.commit()


def get(session, vid):
    session.expire_all()
    return session.get(Vulnerability, vid)


def test_default_priority_prefers_distro_then_cna(session):
    add(session, "CVE-A", scores=[("nvd", "nvd", 9.8, None), ("arch", "distro", None, "Low")])
    add(session, "CVE-B", scores=[("nvd", "nvd", 9.8, None), ("cna", "cna", 6.0, None)])
    policy.recompute(session)
    a, b = get(session, "CVE-A"), get(session, "CVE-B")
    assert (a.score, a.score_source, a.severity) == (2.5, "arch", "Low")
    assert (b.score, b.score_source, b.severity) == (6.0, "cna", "Medium")
    assert b.due_date == TODAY - timedelta(days=10) + timedelta(days=90)


def test_within_a_category_cvss_beats_label_and_highest_wins(session):
    add(session, "CVE-C", scores=[("debian", "distro", None, "Critical"), ("ubuntu", "distro", 5.0, "Medium"),
                                  ("redhat", "distro", 7.0, None)])
    policy.recompute(session)
    assert get(session, "CVE-C").score_source == "redhat"


def test_kev_deadline_and_unscored(session):
    add(session, "CVE-K", kev=True, scores=[("nvd", "nvd", 5.0, None)])
    add(session, "CVE-U")
    policy.recompute(session)
    k, u = get(session, "CVE-K"), get(session, "CVE-U")
    assert k.due_date == TODAY - timedelta(days=1) + timedelta(days=14) and k.patch_days == 14
    assert (u.severity, u.due_date) == (None, None)


def test_settings_changes_reapply_policy(session):
    add(session, "CVE-A", scores=[("nvd", "nvd", 9.8, None), ("arch", "distro", None, "Low")])
    with TestClient(main.app) as c:
        assert c.put("/api/settings/score_source_priority", json=["nvd", "distro"]).status_code == 200
        assert get(session, "CVE-A").severity == "Critical"
        bands = [{"name": "Hot", "min_score": 9, "max_score": 10, "patch_days": 2, "colour": "#ff0000", "rank": 1},
                 {"name": "Cold", "min_score": 0, "max_score": 8.9, "patch_days": 99, "colour": "#0000ff", "rank": 2}]
        assert c.put("/api/severity-bands", json=bands).status_code == 200
        v = get(session, "CVE-A")
        assert (v.severity, v.patch_days) == ("Hot", 2)
        assert c.put("/api/settings/label_scores", json={"low": 11}).status_code == 422
        assert c.put("/api/settings/osv_ecosystems", json=["Alpine", ""]).status_code == 422


def seed_list(session):
    add(session, "CVE-2026-0001", published_days_ago=200, scores=[("nvd", "nvd", 9.8, None)],
        affected=[("arch", "openssl", "3.0.1-1")])
    add(session, "CVE-2026-0002", published_days_ago=3, kev=True, scores=[("nvd", "nvd", 7.5, None)],
        affected=[("debian:bookworm", "curl", None)])
    add(session, "CVE-2026-0003", published_days_ago=1)
    policy.recompute(session)


def test_list_filters_and_sorting(session):
    seed_list(session)
    with TestClient(main.app) as c:
        ids = lambda **p: [v["id"] for v in c.get("/api/vulns", params=p).json()["items"]]  # noqa: E731
        assert ids() == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]  # due soonest, unscored last
        assert ids(severity="High") == ["CVE-2026-0002"]
        assert ids(severity="unscored") == ["CVE-2026-0003"]
        assert ids(kev="true") == ["CVE-2026-0002"]
        assert ids(ecosystem="debian") == ["CVE-2026-0002"]
        assert ids(ecosystem="arch") == ["CVE-2026-0001"]
        assert ids(ecosystem="*") == ["CVE-2026-0001", "CVE-2026-0002"]
        assert ids(due="overdue") == ["CVE-2026-0001"]
        assert ids(published_days=30, sort="published", order="desc") == ["CVE-2026-0003", "CVE-2026-0002"]
        assert ids(q="0003 desc") == ["CVE-2026-0003"]
        page = c.get("/api/vulns", params={"page_size": 2, "page": 2}).json()
        assert page["total"] == 3 and len(page["items"]) == 1


def test_summary_groups_by_severity_and_due(session):
    seed_list(session)
    with TestClient(main.app) as c:
        s = c.get("/api/vulns/summary").json()
        groups = {g["severity"]: g for g in s["groups"]}
        assert s["total"] == 3
        assert groups["Critical"]["total"] == 1 and groups["Critical"]["due"]["overdue"] == 1
        assert groups["High"]["kev"] == 1 and groups["High"]["due"]["30"] == 1
        assert groups["unscored"]["due"]["none"] == 1
        assert c.get("/api/vulns/summary", params={"published_days": 30}).json()["total"] == 2


def test_detail_has_scores_and_fix_steps(session):
    seed_list(session)
    with TestClient(main.app) as c:
        v = c.get("/api/vulns/cve-2026-0001").json()
        assert v["scores"][0]["used"] is True
        assert v["affected"][0]["fix"] == "Upgrade openssl to 3.0.1-1 or later: sudo pacman -Syu"
        assert c.get("/api/vulns/CVE-1999-0000").status_code == 404
        assert "CVE-2026-0002" in c.get("/api/vulns/CVE-2026-0002").json()["id"]
        assert "debian" in c.get("/api/ecosystems").json()


def test_feed_endpoints():
    with TestClient(main.app) as c:
        feeds = {f["source"]: f for f in c.get("/api/feeds").json()}
        assert {"nvd", "kev", "epss", "osv", "debian", "ubuntu", "redhat", "arch"} <= set(feeds)
        assert c.put("/api/feeds/epss", json={"enabled": False}).json()["enabled"] is False
        assert {f["source"]: f for f in c.get("/api/feeds").json()}["epss"]["enabled"] is False
        assert c.put("/api/feeds/nope", json={"enabled": False}).status_code == 404
        assert c.post("/api/feeds/nvd/sync").status_code == 409  # scheduler off in tests


class Boom(Adapter):
    name = "boom"

    def sync(self, ctx):
        raise RuntimeError("feed down")


class Ok(Adapter):
    name = "ok"

    def sync(self, ctx):
        ctx.session.add(Vulnerability(id="CVE-OK"))
        ctx.session.add(VulnScore(vuln_id="CVE-OK", source="x", category="nvd", base_score=9.9))
        ctx.session.commit()
        ctx.add_touched({"CVE-OK"})
        ctx.cursor = {"n": 1}
        return 1


def test_scheduler_records_failures_and_successes(session):
    ensure_states(session, [Boom(), Ok()])
    assert run_adapter(db.SessionLocal, Boom())
    assert run_adapter(db.SessionLocal, Ok())
    session.expire_all()
    boom, ok = session.get(FeedState, "boom"), session.get(FeedState, "ok")
    assert "feed down" in boom.last_error and boom.running_since is None and boom.last_success is None
    assert ok.last_error is None and ok.cursor == {"n": 1} and ok.last_count == 1
    assert get(session, "CVE-OK").severity == "Critical"  # touched rows were recomputed


def test_claim_prevents_double_runs(session):
    ensure_states(session, [Ok()])
    assert claim(session, "ok")
    assert not claim(session, "ok")
    assert not run_adapter(db.SessionLocal, Ok())
