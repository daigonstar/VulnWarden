"""Enrolment, reports, matching and the devices API."""
import gzip
import hashlib
import json
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import devices, policy
from app.agent_app import agent_app
from app.feeds.store import utcnow
from app.models import AffectedPackage, EnrolmentToken, Vulnerability, VulnScore
from app.routers import agent as agent_router

SERVER = "https://vw.lan:8443"


@pytest.fixture(autouse=True)
def fresh_tls():
    """Each test has a fresh database, so forget the key cached from the last one."""
    for a in (main.app, agent_app):
        a.state.tls = None
    yield


@pytest.fixture
def dash():
    with TestClient(main.app) as c:
        yield c


@pytest.fixture
def agent():
    return TestClient(agent_app, base_url=SERVER)


def make_token(dash, **kw):
    r = dash.post("/api/enrolment-tokens", json={"server_url": SERVER, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def enrol(agent, token, machine_id="m1", hostname="laptop"):
    return agent.post("/api/agent/enrol", json={"token": token, "hostname": hostname, "machine_id": machine_id,
                                                "agent_version": "0.3.0"})


ARCH_OS = {"id": "arch", "id_like": [], "pretty_name": "Arch Linux"}


def report_body(os=ARCH_OS, fmt="pacman", packages=(), **extra):
    return {"agent_version": "0.3.0", "hostname": "laptop", "machine_id": "m1", "os": os, "kernel": "6.12.1-arch1-1",
            "arch": "x86_64", "pkg_format": fmt, "reboot_required": False, "packages": list(packages), **extra}


def send_report(agent, creds, body, gz=True):
    data = json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {creds['device_id']}.{creds['device_key']}",
               "Content-Type": "application/json"}
    if gz:
        data = gzip.compress(data)
        headers["Content-Encoding"] = "gzip"
    return agent.post("/api/agent/report", content=data, headers=headers)


def seed_vulns(session):
    rows = [
        ("CVE-2026-0001", 9.8, "arch", "openssl", "3.4.1-1", "fixed"),
        ("CVE-2026-0002", 5.0, "arch", "openssl", "3.4.0-1", "fixed"),  # already fixed on the device
        ("CVE-2026-0003", 7.5, "arch", "xz", None, "open"),
        ("CVE-2026-0004", 7.5, "debian:trixie", "openssl", "3.5.1-1", "fixed"),
        ("CVE-2026-0005", 7.5, "redhat:enterprise_linux:9::baseos", "openssl", "1:3.0.7-28.el9", "fixed"),
    ]
    for vid, score, eco, pkg, fixed, status in rows:
        session.add(Vulnerability(id=vid, title=f"{vid} in {pkg}", published=datetime(2026, 11, 1),
                                  first_seen=datetime(2026, 11, 1)))
        session.add(VulnScore(vuln_id=vid, source="nvd", category="nvd", cvss_version="3.1", base_score=score))
        session.add(AffectedPackage(vuln_id=vid, source="test", ecosystem=eco, package=pkg, fixed=fixed,
                                    status=status))
    session.commit()
    policy.recompute(session)


ARCH_PACKAGES = [
    {"name": "openssl", "version": "3.4.0-1", "source": "openssl", "source_version": "3.4.0-1"},
    {"name": "lib32-openssl", "version": "1:3.4.0-1", "source": "lib32-openssl"},
    {"name": "xz", "version": "5.6.3-1", "source": "xz"},
    {"name": "vim", "version": "9.1-1"},
]


def test_enrol_report_and_match(dash, agent, session):
    seed_vulns(session)
    t = make_token(dash, label="Robb's laptop")
    assert t["token"].startswith("vwt_")
    assert "--pinnedpubkey 'sha256//" in t["install_command"] or "--pinnedpubkey sha256//" in t["install_command"]
    assert f"{SERVER}/agent/install.sh" in t["install_command"]

    r = enrol(agent, t["token"])
    assert r.status_code == 200, r.text
    creds = r.json()
    assert creds["interval_minutes"] == 360

    r = send_report(agent, creds, report_body(packages=ARCH_PACKAGES,
                                              last_full_upgrade="2026-12-01T09:30:12+0000"))
    assert r.status_code == 200, r.text
    assert r.json() == {"interval_minutes": 360, "findings": 2, "matched": True}

    listing = dash.get("/api/devices").json()
    d = listing["devices"][0]
    assert d["hostname"] == "laptop" and d["ecosystems"] == ["arch"]
    assert d["findings"]["total"] == 2 and d["findings"]["fixable"] == 1
    assert d["findings"]["by_severity"] == {"Critical": 1, "High": 1}

    detail = dash.get(f"/api/devices/{d['id']}").json()
    ids = [f["vuln_id"] for f in detail["findings"]]
    assert sorted(ids) == ["CVE-2026-0001", "CVE-2026-0003"]
    assert detail["fix_commands"] == [{"command": "sudo pacman -Syu", "packages": ["openssl"],
                                       "vulns": ["CVE-2026-0001"]}]
    assert detail["last_full_upgrade"].startswith("2026-12-01T09:30:12")

    # The vulnerability list can be narrowed to what is on my devices.
    on = dash.get("/api/vulns", params={"on_devices": "true"}).json()
    assert sorted(v["id"] for v in on["items"]) == ["CVE-2026-0001", "CVE-2026-0003"]
    v = dash.get("/api/vulns/CVE-2026-0001").json()
    assert v["devices"][0]["hostname"] == "laptop"

    # Upgrading clears the finding on the next report.
    upgraded = [dict(p, version="3.4.1-1", source_version="3.4.1-1") if p["name"] == "openssl" else p
                for p in ARCH_PACKAGES]
    assert send_report(agent, creds, report_body(packages=upgraded), gz=False).json()["findings"] == 1


def test_tokens_are_single_use_and_expire(dash, agent, session):
    t = make_token(dash)
    assert enrol(agent, t["token"]).status_code == 200
    assert enrol(agent, t["token"], machine_id="m2").status_code == 401
    assert dash.get("/api/enrolment-tokens").json() == []

    multi = make_token(dash, max_uses=2)
    assert enrol(agent, multi["token"], machine_id="a").status_code == 200
    assert enrol(agent, multi["token"], machine_id="b").status_code == 200
    assert enrol(agent, multi["token"], machine_id="c").status_code == 401

    old = make_token(dash)
    tok = session.get(EnrolmentToken, old["id"])
    tok.expires_at = utcnow() - timedelta(minutes=1)
    session.commit()
    assert enrol(agent, old["token"]).status_code == 401
    assert enrol(agent, "vwt_not-a-real-token").status_code == 401


def test_reenrolling_a_machine_keeps_one_device(dash, agent):
    first = enrol(agent, make_token(dash)["token"]).json()
    second = enrol(agent, make_token(dash)["token"]).json()
    assert first["device_id"] == second["device_id"]
    assert first["device_key"] != second["device_key"]
    # The old key stops working.
    assert send_report(agent, first, report_body()).status_code == 401
    assert send_report(agent, second, report_body()).status_code == 200
    assert len(dash.get("/api/devices").json()["devices"]) == 1


def test_bad_credentials_and_revocation(dash, agent):
    creds = enrol(agent, make_token(dash)["token"]).json()
    assert send_report(agent, {"device_id": creds["device_id"], "device_key": "wrong"}, report_body()).status_code == 401
    assert agent.post("/api/agent/report", json=report_body()).status_code == 401
    assert dash.post(f"/api/devices/{creds['device_id']}/revoke").status_code == 200
    r = send_report(agent, creds, report_body())
    assert r.status_code == 403 and "revoked" in r.json()["detail"]
    assert dash.delete(f"/api/devices/{creds['device_id']}").status_code == 204
    assert dash.get("/api/devices").json()["devices"] == []


def test_report_validation(dash, agent):
    creds = enrol(agent, make_token(dash)["token"]).json()
    assert send_report(agent, creds, report_body(fmt="brew")).status_code == 422
    assert send_report(agent, creds, {"nope": 1}).status_code == 422
    bad = agent.post("/api/agent/report", content=b"\x1f\x8bnot gzip",
                     headers={"Authorization": f"Bearer {creds['device_id']}.{creds['device_key']}",
                              "Content-Encoding": "gzip"})
    assert bad.status_code == 400


def test_dashboard_api_is_not_on_agent_port(agent):
    assert agent.get("/api/devices").status_code == 404
    assert agent.post("/api/enrolment-tokens", json={}).status_code == 404
    assert agent.get("/api/health").json()["status"] == "ok"


def test_install_script_and_downloads(agent, tmp_path, monkeypatch):
    script = agent.get("/agent/install.sh").text
    assert 'SERVER="https://vw.lan:8443"' in script
    assert 'PIN="' in script and "__PIN__" not in script
    assert agent.get("/agent/install.sh", headers={"host": "evil$(rm -rf /)"}).status_code == 400

    monkeypatch.setattr(agent_router.config, "agent_dist", str(tmp_path))
    assert agent.get("/agent/download/x86_64").status_code == 404
    (tmp_path / "vulnwarden-agent-x86_64").write_bytes(b"binary")
    assert agent.get("/agent/download/x86_64").content == b"binary"
    digest = agent.get("/agent/download/x86_64.sha256").text.split()[0]
    assert digest == hashlib.sha256(b"binary").hexdigest()
    assert agent.get("/agent/download/../../etc/passwd").status_code == 404
    assert agent.get("/agent/download/mips").status_code == 404


def test_agent_info_pin_matches_script(dash, agent):
    info = dash.get("/api/agent-info").json()
    assert info["port"] == 8443 and info["tls_source"] == "generated"
    assert f'PIN="{info["pin"].removeprefix("sha256//")}"' in agent.get("/agent/install.sh").text


def test_interval_setting(dash, agent):
    assert dash.put("/api/settings/agent_interval_minutes", json=2).status_code == 422
    assert dash.put("/api/settings/agent_interval_minutes", json=60).status_code == 200
    creds = enrol(agent, make_token(dash)["token"]).json()
    assert send_report(agent, creds, report_body()).json()["interval_minutes"] == 60


@pytest.mark.parametrize("os_,fmt,pro,want", [
    ({"id": "arch"}, "pacman", None, ["arch"]),
    ({"id": "endeavouros", "id_like": ["arch"]}, "pacman", None, ["arch"]),
    ({"id": "debian", "version_id": "13", "version_codename": "trixie"}, "dpkg", None, ["debian:trixie"]),
    ({"id": "debian", "version_id": "12"}, "dpkg", None, ["debian:bookworm"]),
    ({"id": "raspbian", "id_like": ["debian"], "version_codename": "bookworm"}, "dpkg", None, ["debian:bookworm"]),
    ({"id": "ubuntu", "version_id": "24.04", "id_like": ["debian"]}, "dpkg", False, ["ubuntu:24.04"]),
    ({"id": "ubuntu", "version_id": "22.04"}, "dpkg", True, ["ubuntu:22.04", "ubuntu:pro:22.04"]),
    ({"id": "linuxmint", "id_like": ["ubuntu", "debian"], "version_id": "22", "ubuntu_codename": "noble"},
     "dpkg", False, ["ubuntu:24.04"]),
    ({"id": "alpine", "version_id": "3.20.3"}, "apk", None, ["alpine:v3.20"]),
    ({"id": "rhel", "version_id": "9.4", "id_like": ["fedora"]}, "rpm", None,
     ["redhat:enterprise_linux:9", "redhat:enterprise_linux:9::*"]),
    ({"id": "rocky", "version_id": "9.4", "id_like": ["rhel", "centos", "fedora"]}, "rpm", None,
     ["redhat:enterprise_linux:9", "rockylinux:9", "redhat:enterprise_linux:9::*"]),
    ({"id": "fedora", "version_id": "41"}, "rpm", None, []),
])
def test_ecosystem_mapping(os_, fmt, pro, want):
    e = devices.ecosystems_for(os_.get("id"), os_.get("id_like", []), os_.get("version_id"),
                               os_.get("version_codename"), os_.get("ubuntu_codename"), fmt, pro)
    assert e.as_list() == want


def test_debian_matches_source_packages_and_rhel_repos(dash, agent, session):
    seed_vulns(session)
    creds = enrol(agent, make_token(dash)["token"]).json()
    deb = report_body(os={"id": "debian", "version_id": "13", "version_codename": "trixie"}, fmt="dpkg", packages=[
        {"name": "libssl3t64", "version": "3.5.0-2+b1", "source": "openssl", "source_version": "3.5.0-2"},
        {"name": "openssl", "version": "3.5.0-2+b1", "source": "openssl", "source_version": "3.5.0-2"},
    ])
    assert send_report(agent, creds, deb).json()["findings"] == 2
    detail = dash.get(f"/api/devices/{creds['device_id']}").json()
    assert {f["package"] for f in detail["findings"]} == {"libssl3t64", "openssl"}
    assert detail["fix_commands"][0]["command"] == (
        "sudo apt update && sudo apt install --only-upgrade libssl3t64 openssl")

    rhel = report_body(os={"id": "rocky", "version_id": "9.4", "id_like": ["rhel"]}, fmt="rpm", packages=[
        {"name": "openssl", "version": "1:3.0.7-27.el9", "source": "openssl"},
        {"name": "openssl-libs", "version": "1:3.0.7-27.el9", "source": "openssl"},
    ])
    assert send_report(agent, creds, rhel).json()["findings"] == 2


def test_rematch_after_feed_update(dash, agent, session):
    creds = enrol(agent, make_token(dash)["token"]).json()
    assert send_report(agent, creds, report_body(packages=ARCH_PACKAGES)).json()["findings"] == 0
    seed_vulns(session)
    from app.db import SessionLocal
    assert devices.rematch_all(SessionLocal) == 2


def test_fix_command_quoting():
    cmds = devices.fix_commands("apk", [{"vuln_id": "X", "package": "a;b", "status": "fixed", "fixed": "1"}])
    assert cmds[0]["command"].endswith("'a;b'")
    assert devices.fix_commands("dpkg", [{"vuln_id": "X", "package": "a", "status": "open", "fixed": None}]) == []


def test_pacman_time():
    assert devices.parse_pacman_time("2026-12-01T09:30:12+0100") == datetime(2026, 12, 1, 8, 30, 12)
    assert devices.parse_pacman_time("2018-01-01 10:22") == datetime(2018, 1, 1, 10, 22)
    assert devices.parse_pacman_time("garbage") is None


def test_open_issue_with_last_affected(dash, agent, session):
    # Arch keeps old groups "vulnerable": openssl 1.1.1o in 2022, while 3.x is installed now.
    session.add(Vulnerability(id="CVE-2022-2068"))
    session.add(AffectedPackage(vuln_id="CVE-2022-2068", source="arch", ecosystem="arch", package="openssl",
                                status="open", last_affected="1.1.1.o-1"))
    session.add(Vulnerability(id="CVE-2026-0009"))
    session.add(AffectedPackage(vuln_id="CVE-2026-0009", source="arch", ecosystem="arch", package="openssl",
                                status="open", last_affected="3.4.0-1"))
    session.commit()
    creds = enrol(agent, make_token(dash)["token"]).json()
    send_report(agent, creds, report_body(packages=ARCH_PACKAGES))
    detail = dash.get(f"/api/devices/{creds['device_id']}").json()
    assert [f["vuln_id"] for f in detail["findings"]] == ["CVE-2026-0009"]


def test_add_missing_columns(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    from app.db import Base, add_missing_columns
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    Base.metadata.create_all(eng)
    with eng.begin() as c:
        c.execute(text("ALTER TABLE affected_packages DROP COLUMN last_affected"))
    assert add_missing_columns(eng) == ["affected_packages.last_affected"]
    assert "last_affected" in {c["name"] for c in inspect(eng).get_columns("affected_packages")}
    assert add_missing_columns(eng) == []
