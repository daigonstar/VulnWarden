"""Matching a device's installed packages against vulnerability data.

The agent reports raw facts (os-release, package manager, packages). This
module decides which vulnerability data applies, so supporting a new
distro or fixing a mapping is a server change, not an agent update.
"""
import logging
import re
import threading
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, insert, or_, select
from sqlalchemy.orm import Session

from .feeds.store import chunks, utcnow
from .models import AffectedPackage, Device, DeviceFinding, DevicePackage
from .versions import compare

log = logging.getLogger(__name__)

# Debian's tracker keys releases by codename; os-release on testing/sid
# sometimes lacks VERSION_CODENAME, so fall back on the major version.
DEBIAN_CODENAMES = {"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky",
                    "15": "duke"}
# For Ubuntu derivatives (Mint, Pop!_OS, ...), which report Ubuntu's codename.
UBUNTU_VERSIONS = {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
                   "noble": "24.04", "plucky": "25.04", "questing": "25.10", "resolute": "26.04"}
RHEL_LIKE = {"rhel", "rocky", "almalinux", "centos", "ol"}
# OSV ecosystem keys for RHEL rebuilds, when the osv_ecosystems setting imports them.
REBUILD_KEYS = {"rocky": "rockylinux", "almalinux": "almalinux"}


@dataclass
class Ecosystems:
    """Which affected_packages.ecosystem values apply to a device."""

    exact: list[str]
    prefixes: list[str]  # matched as "<prefix>%"

    def as_list(self) -> list[str]:
        return self.exact + [p + "*" for p in self.prefixes]

    def condition(self):
        conds = []
        if self.exact:
            conds.append(AffectedPackage.ecosystem.in_(self.exact))
        conds += [AffectedPackage.ecosystem.like(p.replace("_", r"\_") + "%", escape="\\")
                  for p in self.prefixes]
        return or_(*conds) if conds else None


def ecosystems_for(os_id: str, os_like: list[str], version_id: str | None, codename: str | None,
                   ubuntu_codename: str | None, pkg_format: str, ubuntu_pro: bool | None) -> Ecosystems:
    os_id = (os_id or "").lower()
    family = {os_id, *[x.lower() for x in os_like or []]}
    version_id = (version_id or "").strip()
    major = version_id.split(".")[0] if version_id else ""

    if pkg_format == "pacman" and "arch" in family:
        return Ecosystems(["arch"], [])
    if pkg_format == "apk" and os_id == "alpine" and version_id:
        return Ecosystems([f"alpine:v{'.'.join(version_id.split('.')[:2])}"], [])
    if pkg_format == "dpkg":
        if os_id == "ubuntu" or "ubuntu" in family:
            ver = version_id if os_id == "ubuntu" else UBUNTU_VERSIONS.get((ubuntu_codename or "").lower())
            if not ver:
                return Ecosystems([], [])
            keys = [f"ubuntu:{ver}"]
            if ubuntu_pro:
                keys.append(f"ubuntu:pro:{ver}")
            return Ecosystems(keys, [])
        if "debian" in family:
            name = (codename or "").lower() or DEBIAN_CODENAMES.get(major)
            return Ecosystems([f"debian:{name}"], []) if name else Ecosystems([], [])
    if pkg_format == "rpm" and family & RHEL_LIKE and major:
        # Red Hat's data is split by repository ("...:9::appstream", "...:9::baseos").
        exact = [f"redhat:enterprise_linux:{major}"]
        if os_id in REBUILD_KEYS:
            exact.append(f"{REBUILD_KEYS[os_id]}:{major}")
        return Ecosystems(exact, [f"redhat:enterprise_linux:{major}::"])
    return Ecosystems([], [])


def parse_pacman_time(ts: str | None) -> datetime | None:
    """pacman.log timestamps: "2026-12-01T09:30:12+0000" (pacman 5+) or "2018-01-01 10:22"."""
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(ts.strip(), fmt)
        except ValueError:
            continue
        if dt.tzinfo:  # stored as naive UTC, like every other timestamp
            dt = dt.astimezone(UTC).replace(tzinfo=None)
        return dt
    return None


def is_affected(fmt: str, installed: str, row: AffectedPackage) -> bool:
    try:
        if row.introduced and compare(fmt, installed, row.introduced) < 0:
            return False
        if row.status == "fixed":
            return bool(row.fixed) and compare(fmt, installed, row.fixed) < 0
        if row.last_affected and compare(fmt, installed, row.last_affected) > 0:
            return False  # newer than the last version known to be affected
        return True  # open or wontfix with no upper bound: every version is affected
    except (ValueError, KeyError):
        log.warning("cannot compare %r with %r (%s)", installed, row.fixed, fmt)
        return False


def match_device(session: Session, device: Device) -> int:
    """Rebuild a device's findings from its stored packages. Returns the count."""
    session.execute(delete(DeviceFinding).where(DeviceFinding.device_id == device.id))
    device.matched_at = utcnow()
    eco = Ecosystems([e for e in device.ecosystems or [] if not e.endswith("*")],
                     [e[:-1] for e in device.ecosystems or [] if e.endswith("*")])
    cond = eco.condition()
    fmt = device.pkg_format
    if cond is None or fmt not in ("dpkg", "rpm", "pacman", "apk"):
        session.commit()
        return 0

    # Index installed packages by binary name and by source name.
    by_name: dict[str, list[tuple[DevicePackage, str]]] = defaultdict(list)
    for p in session.scalars(select(DevicePackage).where(DevicePackage.device_id == device.id)):
        by_name[p.name].append((p, p.version))
        if p.source and p.source != p.name:
            by_name[p.source].append((p, p.source_version or p.version))

    found: dict[tuple[str, str], dict] = {}
    for part in chunks(sorted(by_name), 500):
        rows = session.scalars(select(AffectedPackage).where(cond, AffectedPackage.package.in_(part)))
        for row in rows:
            for pkg, version in by_name[row.package]:
                if not is_affected(fmt, version, row):
                    continue
                key = (row.vuln_id, pkg.name)
                prev = found.get(key)
                # Several sources may cover the same CVE; keep the one with a
                # fix, and the highest fixed version, so the advice is complete.
                if prev and not _better(fmt, row, prev):
                    continue
                found[key] = {
                    "device_id": device.id, "vuln_id": row.vuln_id, "package": pkg.name,
                    "installed": pkg.version, "affected_package": row.package, "ecosystem": row.ecosystem,
                    "fixed": row.fixed, "status": row.status, "advisory": row.advisory, "source": row.source,
                }
    for part in chunks(list(found.values()), 1000):
        session.execute(insert(DeviceFinding), part)
    session.commit()
    return len(found)


def _better(fmt: str, row: AffectedPackage, prev: dict) -> bool:
    if prev["status"] != "fixed":
        return row.status == "fixed"
    if row.status != "fixed" or not row.fixed:
        return False
    try:
        return compare(fmt, row.fixed, prev["fixed"]) > 0
    except Exception:
        return False


def rematch_all(session_factory) -> int:
    """Re-run matching for every active device, after vulnerability data changed."""
    with session_factory() as session:
        ids = list(session.scalars(select(Device.id).where(Device.revoked_at.is_(None))))
    total = 0
    for device_id in ids:
        with session_factory() as session:
            device = session.get(Device, device_id)
            if device is not None:
                total += match_device(session, device)
    if ids:
        log.info("re-matched %d devices: %d findings", len(ids), total)
    return total


_rematch_lock = threading.Lock()


def rematch_all_in_background(session_factory) -> None:
    def run():
        if not _rematch_lock.acquire(blocking=False):
            return
        try:
            rematch_all(session_factory)
        except Exception:
            log.exception("device re-match failed")
        finally:
            _rematch_lock.release()

    threading.Thread(target=run, name="vw-rematch", daemon=True).start()


def is_stale(device: Device, interval_minutes: int, now: datetime | None = None) -> bool:
    if device.last_seen is None:
        return True
    now = now or utcnow()
    return now - device.last_seen > timedelta(minutes=2 * interval_minutes + 30)


_SAFE = re.compile(r"^[A-Za-z0-9.+_:@-]+$")


def _q(name: str) -> str:
    return name if _SAFE.match(name) else "'" + name.replace("'", "'\\''") + "'"


def fix_commands(pkg_format: str, findings: list[dict]) -> list[dict]:
    """Group a device's fixable findings into the commands that fix them.

    Each entry: {"command": str, "packages": [...], "vulns": [...]}. Arch
    only supports full upgrades, so it always gets one `pacman -Syu`.
    """
    fixable = [f for f in findings if f["status"] == "fixed" and f["fixed"]]
    if not fixable:
        return []
    vulns = sorted({f["vuln_id"] for f in fixable})
    pkgs = sorted({f["package"] for f in fixable})
    if pkg_format == "pacman":
        return [{"command": "sudo pacman -Syu", "packages": pkgs, "vulns": vulns}]
    if pkg_format == "dpkg":
        return [{"command": "sudo apt update && sudo apt install --only-upgrade " + " ".join(map(_q, pkgs)),
                 "packages": pkgs, "vulns": vulns}]
    if pkg_format == "apk":
        return [{"command": "sudo apk update && sudo apk upgrade " + " ".join(map(_q, pkgs)),
                 "packages": pkgs, "vulns": vulns}]
    if pkg_format == "rpm":
        return [{"command": "sudo dnf upgrade --refresh " + " ".join(map(_q, pkgs)),
                 "packages": pkgs, "vulns": vulns}]
    return []
