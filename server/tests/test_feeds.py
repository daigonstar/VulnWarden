import json
import zipfile
from datetime import date, timedelta

from conftest import FakeHttp
from sqlalchemy import select

from app.feeds import arch, debian, epss, kev, nvd, osv
from app.feeds.base import SyncContext
from app.feeds.store import utcnow
from app.models import AffectedPackage, Vulnerability, VulnScore


def ctx(session, **kw):
    return SyncContext(session=session, source=kw.pop("source", "test"), **kw)


def scores(session, vuln_id):
    return {s.source: s for s in session.scalars(select(VulnScore).where(VulnScore.vuln_id == vuln_id))}


def affected(session, vuln_id):
    return session.scalars(select(AffectedPackage).where(AffectedPackage.vuln_id == vuln_id)
                           .order_by(AffectedPackage.ecosystem, AffectedPackage.package)).all()


# ---------- NVD ----------

def nvd_cve(cid, status="Analyzed", primary=7.5, secondary=None, v4=None):
    metrics = {}
    if primary is not None:
        metrics["cvssMetricV31"] = [{"source": "nvd@nist.gov", "type": "Primary",
                                     "cvssData": {"baseScore": primary, "vectorString": "CVSS:3.1/AV:N",
                                                  "baseSeverity": "HIGH"}}]
    if secondary is not None:
        metrics.setdefault("cvssMetricV31", []).append(
            {"source": "cna@example.org", "type": "Secondary",
             "cvssData": {"baseScore": secondary, "vectorString": "CVSS:3.1/AV:L", "baseSeverity": "MEDIUM"}})
    if v4 is not None:
        metrics["cvssMetricV40"] = [{"source": "cna@example.org", "type": "Secondary",
                                     "cvssData": {"baseScore": v4, "vectorString": "CVSS:4.0/AV:N",
                                                  "baseSeverity": "CRITICAL"}}]
    return {"cve": {"id": cid, "vulnStatus": status, "published": "2026-12-01T10:00:00.000",
                    "lastModified": "2026-12-02T10:00:00.000", "metrics": metrics,
                    "descriptions": [{"lang": "en", "value": f"{cid} desc"}],
                    "references": [{"url": "https://example.org/a"}]}}


def test_nvd_scores_split_by_source_and_newest_version_wins():
    out = {s["source"]: s for s in nvd.parse_scores(nvd_cve("CVE-1", primary=7.5, secondary=5.0, v4=9.1)["cve"])}
    assert out["nvd"]["base_score"] == 7.5 and out["nvd"]["category"] == "nvd"
    assert out["cna"]["base_score"] == 9.1 and out["cna"]["cvss_version"] == "4.0"


def test_nvd_cna_only_record_is_kept():
    out = nvd.parse_scores(nvd_cve("CVE-1", primary=None, secondary=6.1)["cve"])
    assert [(s["source"], s["base_score"]) for s in out] == [("cna", 6.1)]


def test_nvd_full_sync_pages_and_handles_rejected(session):
    pages = {
        0: {"resultsPerPage": 2, "totalResults": 3, "vulnerabilities": [nvd_cve("CVE-2026-0001"), nvd_cve("CVE-2026-0002")]},
        2: {"resultsPerPage": 1, "totalResults": 3, "vulnerabilities": [nvd_cve("CVE-2026-0002", status="Rejected")]},
    }
    http = FakeHttp({nvd.API: lambda p: pages[p["startIndex"]]})
    c = ctx(session, source="nvd")
    # save_cursor needs a FeedState row
    from app.models import FeedState
    session.add(FeedState(source="nvd", cursor={}))
    session.commit()
    assert nvd.NvdAdapter(http=http).sync(c) == 3
    assert session.get(Vulnerability, "CVE-2026-0001").description == "CVE-2026-0001 desc"
    assert session.get(Vulnerability, "CVE-2026-0002") is None
    assert "last_modified" in c.cursor and c.touched is None


def test_nvd_incremental_splits_long_ranges(session):
    seen = []

    def page(p):
        seen.append((p["lastModStartDate"], p["lastModEndDate"]))
        return {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}

    c = ctx(session, cursor={"last_modified": (utcnow() - timedelta(days=300)).isoformat()})
    nvd.NvdAdapter(http=FakeHttp({nvd.API: page})).sync(c)
    assert len(seen) == 3  # 300 days in windows of at most 120


# ---------- Arch ----------

ARCH = [
    {"name": "AVG-1", "packages": ["openssl", "lib32-openssl"], "status": "Fixed", "severity": "High",
     "fixed": "3.0.1-1", "issues": ["CVE-2026-1000"], "advisories": ["ASA-202601-01"]},
    {"name": "AVG-2", "packages": ["vim"], "status": "Vulnerable", "severity": "Low",
     "fixed": None, "issues": ["CVE-2026-1000", "CVE-2026-1001"], "advisories": []},
    {"name": "AVG-3", "packages": ["foo"], "status": "Not affected", "severity": "Critical",
     "fixed": None, "issues": ["CVE-2026-1002"], "advisories": []},
]


def test_arch_sync(session):
    arch.ArchAdapter(http=FakeHttp({arch.URL: ARCH})).sync(ctx(session))
    rows = affected(session, "CVE-2026-1000")
    assert [(r.package, r.status, r.fixed, r.advisory) for r in rows] == [
        ("lib32-openssl", "fixed", "3.0.1-1", "ASA-202601-01"),
        ("openssl", "fixed", "3.0.1-1", "ASA-202601-01"),
        ("vim", "open", None, "AVG-2"),
    ]
    assert scores(session, "CVE-2026-1000")["arch"].label == "High"  # highest of High/Low
    assert session.get(Vulnerability, "CVE-2026-1002") is None


def test_arch_resync_replaces_old_rows(session):
    a = arch.ArchAdapter(http=FakeHttp({arch.URL: ARCH}))
    a.sync(ctx(session))
    a.http = FakeHttp({arch.URL: ARCH[:1]})
    a.sync(ctx(session))
    assert affected(session, "CVE-2026-1001") == []
    assert "arch" not in scores(session, "CVE-2026-1001")


# ---------- Debian ----------

DEBIAN = {
    "openssl": {
        "CVE-2026-2000": {"description": "d", "releases": {
            "bookworm": {"status": "resolved", "fixed_version": "3.0.2-1", "urgency": "medium"},
            "trixie": {"status": "open", "urgency": "high*"},
            "forky": {"status": "resolved", "fixed_version": "0", "urgency": "not yet assigned"}}},
        "TEMP-0001-ABC": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}},
    },
    "oldthing": {"CVE-2026-2001": {"releases": {"bullseye": {"status": "open", "urgency": "end-of-life"}}}},
}


def test_debian_sync(session, tmp_path):
    path = tmp_path / "debian.json"

    def download(etag):
        if etag == "v1":
            return None, "v1"
        path.write_text(json.dumps(DEBIAN))
        return str(path), "v1"

    adapter = debian.DebianAdapter(http=FakeHttp({debian.URL: download}))
    c = ctx(session)
    assert adapter.sync(c) == 3
    rows = {r.ecosystem: r for r in affected(session, "CVE-2026-2000")}
    assert set(rows) == {"debian:bookworm", "debian:trixie"}  # forky never affected
    assert rows["debian:bookworm"].fixed == "3.0.2-1" and rows["debian:trixie"].status == "open"
    assert scores(session, "CVE-2026-2000")["debian"].label == "High"
    assert affected(session, "CVE-2026-2001")[0].status == "wontfix"
    assert session.get(Vulnerability, "TEMP-0001-ABC") is None
    # Unchanged file: nothing is downloaded or rewritten.
    assert adapter.sync(ctx(session, cursor=c.cursor)) == 0


# ---------- OSV: Ubuntu, Red Hat, extra ecosystems ----------

def osv_rec(rid, cves, pkg, eco, fixed=None, severity=None):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": rid, "upstream": cves, "published": "2026-12-01T00:00:00Z", "details": f"{rid} details",
            "severity": severity or [],
            "affected": [{"package": {"name": pkg, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def make_zip(tmp_path, records):
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    return str(path)


def index(*rows):
    return "\n".join(f"{ts},{rid}" for ts, rid in rows) + "\n"


UBUNTU_SEV = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "NVD"},
              {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
              {"type": "Ubuntu", "score": "medium", "source": "SELF"}]


def test_osv_record_mapping():
    rec = osv_rec("RHSA-2026:1", ["CVE-2026-4000", "CVE-2026-4001"], "kernel",
                  "Red Hat:enterprise_linux:9::baseos", "0:5.14.0-1.el9",
                  [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}])
    rec["affected"].append(dict(rec["affected"][0], package={"name": "kernel-debuginfo",
                                                              "ecosystem": "Red Hat:enterprise_linux:9::baseos"}))
    vulns, rows, sc = osv.parse_record(rec, "redhat", "distro")
    assert [v["id"] for v in vulns] == ["CVE-2026-4000", "CVE-2026-4001"]
    assert [(r["ecosystem"], r["package"], r["advisory"]) for r in rows] == [
        ("redhat:enterprise_linux:9::baseos", "kernel", "RHSA-2026:1")] * 2
    assert sc == []  # an advisory-wide score is not pinned on each CVE

    _, _, sc = osv.parse_record(dict(rec, upstream=["CVE-2026-4000"]), "redhat", "distro")
    assert sc[0]["base_score"] == 9.8 and sc[0]["cvss_version"] == "3.1"


def test_osv_ubuntu_scores_ignore_nvd_copy():
    rec = osv_rec("UBUNTU-CVE-2026-3000", ["CVE-2026-3000"], "curl", "Ubuntu:24.04:LTS", "8.5.0-2ubuntu10.6", UBUNTU_SEV)
    _, rows, sc = osv.parse_record(rec, "ubuntu", "distro")
    assert rows[0]["ecosystem"] == "ubuntu:24.04"
    assert (sc[0]["base_score"], sc[0]["label"]) == (5.5, "Medium")


def test_ecosystem_key():
    assert osv.ecosystem_key("Rocky Linux:9") == "rockylinux:9"
    assert osv.ecosystem_key("Ubuntu:Pro:18.04:LTS") == "ubuntu:pro:18.04"
    assert osv.ecosystem_key("Alpine") == "alpine"


def test_ubuntu_bulk_then_incremental(session, tmp_path):
    base = f"{osv.BUCKET}/Ubuntu"
    first = [osv_rec("UBUNTU-CVE-2026-3000", ["CVE-2026-3000"], "curl", "Ubuntu:24.04:LTS", None, UBUNTU_SEV),
             osv_rec("UBUNTU-CVE-2026-3001", ["CVE-2026-3001"], "vim", "Ubuntu:24.04:LTS", "2:9.1-1"),
             osv_rec("USN-1-1", ["CVE-2026-3000"], "curl", "Ubuntu:24.04:LTS", "8.6")]
    http = FakeHttp({
        f"{base}/modified_id.csv": index(("2026-12-01T00:00:00Z", "UBUNTU-CVE-2026-3000"), ("2026-12-01T00:00:00Z", "UBUNTU-CVE-2026-3001")),
        f"{base}/all.zip": lambda etag: (make_zip(tmp_path, first), None),
    })
    adapter = osv.UbuntuAdapter(http=http)
    c = ctx(session, source="ubuntu")
    assert adapter.sync(c) == 2  # the USN record is skipped
    assert c.cursor["since"] == "2026-12-01T00:00:00Z"
    assert affected(session, "CVE-2026-3000")[0].status == "open"
    assert scores(session, "CVE-2026-3000")["ubuntu"].label == "Medium"

    # Next day: curl got a fix, the vim record was withdrawn (gone), a new CVE appeared.
    fixed = osv_rec("UBUNTU-CVE-2026-3000", ["CVE-2026-3000"], "curl", "Ubuntu:24.04:LTS", "8.5.0-2ubuntu10.7", UBUNTU_SEV)
    new = osv_rec("UBUNTU-CVE-2026-3002", ["CVE-2026-3002"], "zlib", "Ubuntu:22.04:LTS", "1:1.2.11")
    http.calls.clear()
    http.responses = {
        f"{base}/modified_id.csv": index(("2026-12-02T00:00:00Z", "UBUNTU-CVE-2026-3000"),
                                         ("2026-12-02T00:00:00Z", "UBUNTU-CVE-2026-3001"),
                                         ("2026-12-02T01:00:00Z", "UBUNTU-CVE-2026-3002"),
                                         ("2026-11-01T00:00:00Z", "UBUNTU-CVE-2020-0001")),
        f"{base}/UBUNTU-CVE-2026-3000.json": fixed,
        f"{base}/UBUNTU-CVE-2026-3002.json": new,
    }
    assert adapter.sync(c) == 3
    assert c.cursor["since"] == "2026-12-02T01:00:00Z"
    assert [(r.status, r.fixed) for r in affected(session, "CVE-2026-3000")] == [("fixed", "8.5.0-2ubuntu10.7")]
    assert affected(session, "CVE-2026-3001") == []
    assert affected(session, "CVE-2026-3002")[0].ecosystem == "ubuntu:22.04"
    assert not any("all.zip" in url for url, _ in http.calls)


def test_redhat_incremental_keeps_other_advisories(session, tmp_path):
    base = f"{osv.BUCKET}/Red%20Hat"
    a1 = osv_rec("RHSA-2026:1", ["CVE-2026-4000"], "openssl", "Red Hat:enterprise_linux:9::baseos", "1:3.0.7-1.el9")
    a2 = osv_rec("RHSA-2026:2", ["CVE-2026-4000"], "openssl", "Red Hat:enterprise_linux:8::baseos", "1:1.1.1k-1.el8")
    sat = osv_rec("RHSA-2026:3", ["CVE-2026-4000"], "openssl", "Red Hat:satellite:6.18::el9", "1:3.0.7-1.el9sat")
    http = FakeHttp({f"{base}/modified_id.csv": index(("2026-12-01T00:00:00Z", "RHSA-2026:1"),
                                                      ("2026-12-01T00:00:00Z", "RHSA-2026:2"),
                                                      ("2026-12-01T00:00:00Z", "RHSA-2026:3")),
                     f"{base}/all.zip": lambda etag: (make_zip(tmp_path, [a1, a2, sat]), None)})
    adapter = osv.RedHatAdapter(http=http)
    c = ctx(session, source="redhat", settings={"redhat_products": ["enterprise_linux"]})
    adapter.sync(c)
    assert len(affected(session, "CVE-2026-4000")) == 2  # Satellite filtered out
    a2b = osv_rec("RHSA-2026:2", ["CVE-2026-4000"], "openssl", "Red Hat:enterprise_linux:8::baseos", "1:1.1.1k-2.el8")
    http.responses = {f"{base}/modified_id.csv": index(("2026-12-02T00:00:00Z", "RHSA-2026:2"),
                                                       ("2026-12-01T00:00:00Z", "RHSA-2026:1"),
                                                       ("2026-12-01T00:00:00Z", "RHSA-2026:3")),
                      f"{base}/RHSA-2026%3A2.json": a2b}
    adapter.sync(c)
    assert sorted(r.fixed for r in affected(session, "CVE-2026-4000")) == ["1:1.1.1k-2.el8", "1:3.0.7-1.el9"]


def test_osv_adapter_imports_and_drops_removed_ecosystems(session, tmp_path):
    from app.models import FeedState
    session.add(FeedState(source="osv", cursor={}))
    session.commit()
    rec = osv_rec("ALPINE-CVE-2026-5000", ["CVE-2026-5000"], "musl", "Alpine:v3.21", "1.2.5-r1")
    http = FakeHttp({f"{osv.BUCKET}/Alpine/modified_id.csv": index(("2026-12-01T00:00:00Z", rec["id"])),
                     f"{osv.BUCKET}/Alpine/all.zip": lambda etag: (make_zip(tmp_path, [rec]), None)})
    adapter = osv.OsvAdapter(http=http)
    adapter.sync(ctx(session, source="osv", settings={"osv_ecosystems": ["Alpine"]}))
    row = affected(session, "CVE-2026-5000")[0]
    assert (row.source, row.ecosystem, row.fixed) == ("osv:alpine", "alpine:v3.21", "1.2.5-r1")
    adapter.sync(ctx(session, source="osv", settings={"osv_ecosystems": []}))
    assert affected(session, "CVE-2026-5000") == []


# ---------- KEV and EPSS ----------

def test_kev_flags_and_unflags(session):
    entry = {"cveID": "CVE-2026-6000", "vulnerabilityName": "Thing RCE", "dateAdded": "2026-12-01",
             "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known", "requiredAction": "Patch."}
    adapter = kev.KevAdapter(http=FakeHttp({kev.URL: {"vulnerabilities": [entry]}}))
    adapter.sync(ctx(session))
    v = session.get(Vulnerability, "CVE-2026-6000")
    assert v.kev and v.kev_added == date(2026, 12, 1) and v.kev_ransomware and v.title == "Thing RCE"
    adapter.http = FakeHttp({kev.URL: {"vulnerabilities": []}})
    adapter.sync(ctx(session))
    session.expire_all()
    assert not session.get(Vulnerability, "CVE-2026-6000").kev


def test_epss_updates_known_cves_once_a_day(session):
    session.add(Vulnerability(id="CVE-2026-7000"))
    session.commit()
    data = [{"cve": "CVE-2026-7000", "epss": "0.5", "percentile": "0.9", "date": "2026-12-09"},
            {"cve": "CVE-2026-7999", "epss": "0.1", "percentile": "0.2", "date": "2026-12-09"}]
    http = FakeHttp({epss.API: lambda p: {"data": data[: p["limit"]], "total": 2}})
    c = ctx(session)
    assert epss.EpssAdapter(http=http).sync(c) == 2
    session.expire_all()
    assert session.get(Vulnerability, "CVE-2026-7000").epss == 0.5
    assert session.get(Vulnerability, "CVE-2026-7999") is None
    assert epss.EpssAdapter(http=http).sync(ctx(session, cursor=c.cursor)) == 0




def test_ubuntu_release_filter_and_reload_on_change(session, tmp_path):
    base = f"{osv.BUCKET}/Ubuntu"
    rec = osv_rec("UBUNTU-CVE-2026-3100", ["CVE-2026-3100"], "curl", "Ubuntu:24.04:LTS", "8.6")
    rec["affected"].append(dict(rec["affected"][0], package={"name": "curl", "ecosystem": "Ubuntu:Pro:18.04:LTS"}))
    http = FakeHttp({f"{base}/modified_id.csv": index(("2026-12-01T00:00:00Z", rec["id"])),
                     f"{base}/all.zip": lambda etag: (make_zip(tmp_path, [rec]), None)})
    adapter = osv.UbuntuAdapter(http=http)
    c = ctx(session, source="ubuntu", settings={"ubuntu_releases": ["24.04"]})
    adapter.sync(c)
    assert [r.ecosystem for r in affected(session, "CVE-2026-3100")] == ["ubuntu:24.04"]
    c.settings = {"ubuntu_releases": ["24.04", "pro:18.04"]}
    adapter.sync(c)  # nothing new upstream, but the setting changed: full reload
    assert [r.ecosystem for r in affected(session, "CVE-2026-3100")] == ["ubuntu:24.04", "ubuntu:pro:18.04"]
