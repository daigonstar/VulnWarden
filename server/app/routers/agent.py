"""Endpoints agents use, served only on the HTTPS agent port.

GET  /agent/install.sh            installer, pre-filled with this server's URL and key pin
GET  /agent/download/<arch>       agent binary (x86_64, aarch64) and <arch>.sha256
POST /api/agent/enrol             one-time token -> device id and key
POST /api/agent/report            inventory upload (Authorization: Bearer <id>.<key>)
"""
import gzip
import hashlib
import hmac
import io
import json
import re
import secrets
import uuid
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, insert, select, update

from .. import devices
from ..config import config
from ..db import SessionLocal
from ..defaults import DEFAULT_SETTINGS
from ..feeds.store import chunks, utcnow
from ..models import Device, DevicePackage, EnrolmentToken, Setting
from ..tls import load_or_create

router = APIRouter(tags=["agent"])

MAX_BODY = 16 * 1024 * 1024  # a big desktop has ~3,000 packages, well under 1 MB
ARCHES = ("x86_64", "aarch64")
INSTALL_SH = Path(__file__).resolve().parent.parent / "agent_files" / "install.sh"
HOST_RE = re.compile(r"^[A-Za-z0-9.\-]+(:\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](:\d{1,5})?$")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def server_pin(request: Request) -> str:
    tls = getattr(request.app.state, "tls", None)
    if tls is None:
        with SessionLocal() as session:
            tls = request.app.state.tls = load_or_create(session)
    return tls.pin


async def read_json(request: Request) -> dict:
    if int(request.headers.get("content-length") or 0) > MAX_BODY:
        raise HTTPException(413, "request too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "request too large")
    if request.headers.get("content-encoding", "").lower() == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(bytes(body))) as f:
                data = f.read(MAX_BODY * 4 + 1)
        except OSError:
            raise HTTPException(400, "bad gzip body")
        if len(data) > MAX_BODY * 4:
            raise HTTPException(413, "request too large")
    else:
        data = bytes(body)
    try:
        return json.loads(data)
    except ValueError:
        raise HTTPException(400, "body is not JSON")


# --- install and download --------------------------------------------------

@router.get("/agent/install.sh", response_class=PlainTextResponse)
def install_script(request: Request):
    host = request.headers.get("host", "")
    if not HOST_RE.match(host):
        raise HTTPException(400, "bad Host header")
    script = INSTALL_SH.read_text()
    script = script.replace("__SERVER__", f"https://{host}").replace("__PIN__", server_pin(request))
    return PlainTextResponse(script, media_type="text/x-shellscript")


def binary_path(arch: str) -> Path:
    return Path(config.agent_dist) / f"vulnwarden-agent-{arch}"


@lru_cache(maxsize=8)
def _digest(path: str, mtime: float) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def available_arches() -> list[str]:
    return [a for a in ARCHES if binary_path(a).is_file()]


@router.get("/agent/download/{name}")
def download(name: str):
    arch, _, ext = name.partition(".")
    if arch not in ARCHES or ext not in ("", "sha256"):
        raise HTTPException(404, "unknown agent build")
    path = binary_path(arch)
    if not path.is_file():
        raise HTTPException(404, f"no {arch} agent in this server image")
    if ext == "sha256":
        digest = _digest(str(path), path.stat().st_mtime)
        return PlainTextResponse(f"{digest}  vulnwarden-agent\n")
    return FileResponse(path, media_type="application/octet-stream", filename="vulnwarden-agent")


# --- enrolment -------------------------------------------------------------

class EnrolIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    hostname: str = Field(min_length=1, max_length=255)
    machine_id: str | None = Field(None, max_length=64)
    agent_version: str | None = Field(None, max_length=32)


def _enrol(data: EnrolIn, ip: str | None) -> dict:
    now = utcnow()
    with SessionLocal() as session:
        # Claim one use of the token atomically, so two machines racing for
        # the last use cannot both get in.
        claimed = session.execute(
            update(EnrolmentToken)
            .where(EnrolmentToken.token_hash == sha256_hex(data.token.strip()),
                   EnrolmentToken.expires_at > now,
                   EnrolmentToken.uses < EnrolmentToken.max_uses)
            .values(uses=EnrolmentToken.uses + 1))
        if claimed.rowcount != 1:
            session.rollback()
            raise HTTPException(401, "enrolment token is invalid, expired or used up")
        key = secrets.token_urlsafe(32)
        device = None
        if data.machine_id:
            # Re-installing on the same machine keeps its history.
            device = session.scalar(select(Device).where(Device.machine_id == data.machine_id)
                                    .order_by(Device.enrolled_at.desc()).limit(1))
        if device is None:
            device = Device(id=str(uuid.uuid4()), machine_id=data.machine_id, enrolled_at=now)
            session.add(device)
        device.key_hash = sha256_hex(key)
        device.hostname = data.hostname
        device.revoked_at = None
        device.agent_version = data.agent_version
        device.last_ip = ip
        session.commit()
        return {"device_id": device.id, "device_key": key, "interval_minutes": interval_minutes(session)}


@router.post("/api/agent/enrol")
async def enrol(request: Request):
    try:
        data = EnrolIn.model_validate(await read_json(request))
    except ValidationError as e:
        raise HTTPException(422, e.errors(include_url=False, include_context=False))
    return await run_in_threadpool(_enrol, data, request.client.host if request.client else None)


# --- reports ---------------------------------------------------------------

class OsIn(BaseModel):
    id: str = Field(max_length=64)
    id_like: list[str] = Field(default_factory=list, max_length=20)
    version_id: str | None = Field(None, max_length=64)
    version_codename: str | None = Field(None, max_length=64)
    ubuntu_codename: str | None = Field(None, max_length=64)
    pretty_name: str | None = Field(None, max_length=200)


class PackageIn(BaseModel):
    name: str = Field(max_length=200)
    version: str = Field(max_length=200)
    arch: str | None = Field(None, max_length=32)
    source: str | None = Field(None, max_length=200)
    source_version: str | None = Field(None, max_length=200)


class ReportIn(BaseModel):
    agent_version: str = Field(max_length=32)
    hostname: str = Field(max_length=255)
    machine_id: str | None = Field(None, max_length=64)
    os: OsIn
    kernel: str | None = Field(None, max_length=200)
    arch: str = Field(max_length=32)
    pkg_format: str = Field(pattern="^(pacman|dpkg|rpm|apk)$")
    ubuntu_pro: bool | None = None
    reboot_required: bool = False
    last_full_upgrade: str | None = Field(None, max_length=64)
    packages: list[PackageIn] = Field(max_length=100_000)


def interval_minutes(session) -> int:
    s = session.get(Setting, "agent_interval_minutes")
    return int(s.value if s else DEFAULT_SETTINGS["agent_interval_minutes"])


def authenticate(session, header: str | None) -> Device:
    scheme, _, cred = (header or "").partition(" ")
    device_id, _, key = cred.strip().partition(".")
    if scheme.lower() != "bearer" or not device_id or not key:
        raise HTTPException(401, "missing device credentials")
    device = session.get(Device, device_id)
    if device is None or not hmac.compare_digest(device.key_hash, sha256_hex(key)):
        raise HTTPException(401, "unknown device or wrong key")
    if device.revoked_at is not None:
        raise HTTPException(403, "this device has been revoked in the dashboard")
    return device


def _store_report(auth: str | None, report: ReportIn, ip: str | None) -> dict:
    with SessionLocal() as session:
        device = authenticate(session, auth)
        os_ = report.os
        eco = devices.ecosystems_for(os_.id, os_.id_like, os_.version_id, os_.version_codename,
                                     os_.ubuntu_codename, report.pkg_format, report.ubuntu_pro)
        device.hostname = report.hostname
        device.last_seen = utcnow()
        device.last_ip = ip
        device.agent_version = report.agent_version
        device.os_id, device.os_like = os_.id, os_.id_like
        device.os_version = os_.version_id
        device.os_codename = os_.version_codename or os_.ubuntu_codename
        device.os_name = os_.pretty_name
        device.kernel, device.arch, device.pkg_format = report.kernel, report.arch, report.pkg_format
        device.ubuntu_pro, device.reboot_required = report.ubuntu_pro, report.reboot_required
        device.last_full_upgrade = devices.parse_pacman_time(report.last_full_upgrade)
        device.package_count = len(report.packages)
        device.ecosystems = eco.as_list()
        session.execute(delete(DevicePackage).where(DevicePackage.device_id == device.id))
        rows = [p.model_dump() | {"device_id": device.id} for p in report.packages]
        for part in chunks(rows, 2000):
            session.execute(insert(DevicePackage), part)
        session.commit()
        findings = devices.match_device(session, device)
        return {"interval_minutes": interval_minutes(session), "findings": findings,
                "matched": bool(eco.exact or eco.prefixes)}


@router.post("/api/agent/report")
async def report(request: Request):
    auth = request.headers.get("authorization")
    # Check credentials before reading a possibly large body.
    await run_in_threadpool(_check_auth, auth)
    try:
        data = ReportIn.model_validate(await read_json(request))
    except ValidationError as e:
        raise HTTPException(422, e.errors(include_url=False, include_context=False)[:20])
    return await run_in_threadpool(_store_report, auth, data, request.client.host if request.client else None)


def _check_auth(auth: str | None) -> None:
    with SessionLocal() as session:
        authenticate(session, auth)
