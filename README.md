# VulnWarden

A self-hosted, open source vulnerability scanner. VulnWarden pulls published
vulnerabilities from free public sources, sorts them by severity and patch
deadline on a dashboard, and uses a small agent on each machine to find which
vulnerabilities actually affect your devices and how to fix them.

Linux first (Arch, Debian/Ubuntu, Fedora/RHEL, Alpine), with Windows to follow.

> Status: early development. The server, dashboard, vulnerability feeds and
> the Linux agent are in place. Windows support and user accounts come next.

## Quick start

```sh
cp .env.example .env      # then set VW_DB_PASSWORD
docker compose up -d
```

Open http://localhost:8080.

Two ports are published: the dashboard and API on 8080, and the agent port
on 8443 (HTTPS), which agents on your devices enrol and report through. The
database sits on an internal network that is not reachable from outside the
stack.

> The dashboard has no login yet (that comes in step 4), so anyone who can
> reach port 8080 can use it, including creating enrolment tokens. Keep it
> on a trusted network for now.

### Keeping your data

By default the database is stored in a Docker named volume
(`vulnwarden-data`), which survives restarts and upgrades. To keep it in a
folder on the host instead, set `VW_DATA_PATH` in `.env`:

```sh
VW_DATA_PATH=./data/postgres
```

## Adding devices

1. In the dashboard, open **Devices** and click **Add device**. Check the
   agent address (the name or IP your devices use to reach the server, port
   8443), then **Create token**.
2. Run the command it shows on the device. It looks like:

   ```sh
   curl -fsSL --insecure --pinnedpubkey 'sha256//<server key hash>' \
     https://vulnwarden.lan:8443/agent/install.sh | sudo sh -s -- --token vwt_...
   ```

3. The device appears within a minute, with its vulnerabilities and the
   command that fixes them.

Supported: Arch and derivatives (pacman), Debian, Ubuntu and derivatives
(dpkg), RHEL, Rocky, Alma and Fedora (rpm), Alpine (apk), on x86_64 and
aarch64. Fedora reports its packages but no free feed covers it yet.

**What the installer does.** It downloads the agent (a single static
binary, about 2 MB) from your server, checks its SHA-256, installs it to
`/usr/local/bin`, enrols the machine, and starts a systemd (or OpenRC)
service that runs as an unprivileged `vulnwarden` user under a read-only,
locked-down sandbox. The agent only reads the package database and
`/etc/os-release`. **It never installs, upgrades or changes anything.**
Remove it with `sudo vulnwarden-agent uninstall`, and **Revoke** the device
in the dashboard.

**How the connection is secured.** On first start the server makes its own
TLS key and certificate and keeps them in the database. The install command
carries a hash of the server's public key, and both curl and the agent
refuse any server whose key does not match. (`--insecure` only switches off
certificate-authority checks; the pin is a stricter check that stays on.)
The one-time token is swapped for a per-device key at enrolment; the server
stores only hashes of both. To use your own certificate instead, mount it
and set `VW_TLS_CERT` and `VW_TLS_KEY`.

**On Arch** you can also build a package from this repository:
`cd agent/packaging/arch && makepkg -si`, then run the "installed another
way" command shown under **Add device**.

**How often.** Agents report every 6 hours by default (Settings → *Agent
report interval*); devices pick up a change at their next check-in. Devices
are also re-checked whenever the feeds update, so a new advisory shows up
without waiting for the device.

**What is matched.** The server compares each installed package (and the
source package it was built from) with the affected and fixed versions in
the feeds for that exact release, using each package manager's own version
rules. Arch machines are also flagged when they have not run a full
`pacman -Syu` for a while (Settings → *stale upgrade days*), and any
machine that needs a reboot to finish an upgrade is marked.

## Configuration

Severity bands, patch deadlines and other policy settings are stored in the
database and edited from the dashboard's **Settings** page. Defaults:

| Severity | Score    | Patch within |
|----------|----------|--------------|
| Critical | 9.0–10.0 | 7 days       |
| High     | 7.0–8.9  | 30 days      |
| Medium   | 4.0–6.9  | 90 days      |
| Low      | 0.1–3.9  | 180 days     |

Known-exploited vulnerabilities (CISA KEV) get a 14 day deadline when that is
shorter than their band's.

## Vulnerability feeds

All sources are free and public. Each one is stored separately, with its own
score, so VulnWarden never depends on a single source being complete.

| Source | What it adds | How it updates |
|--------|--------------|----------------|
| [NIST NVD](https://nvd.nist.gov/) | CVE descriptions, NVD and CNA scores | changes since the last sync |
| [Arch Linux Security Tracker](https://security.archlinux.org/) | affected/fixed Arch packages, severity | full file (<1 MB) |
| [Debian Security Tracker](https://security-tracker.debian.org/tracker/) | affected/fixed packages per release, urgency | full file (~100 MB) when it changes |
| [Ubuntu CVE Tracker](https://ubuntu.com/security/cves) (via OSV) | packages per release incl. Ubuntu Pro, priority | changed records only after the first load |
| [Red Hat advisories](https://access.redhat.com/security/data) (via OSV) | RHSA fixed packages per product | changed records only after the first load |
| [OSV](https://osv.dev/) | any extra ecosystems you list, Alpine by default | changed records only after the first load |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known-exploited flag, CISA due date | full file |
| [FIRST EPSS](https://www.first.org/epss/) | probability of exploitation in the next 30 days | once a day |

Feeds refresh every 6 hours by default (Settings → *Feed refresh interval*),
and each can be turned off or synced on demand from the Settings page.

**First start takes a while.** NVD's public rate limit means the first full
download takes around 25 minutes; the first Ubuntu load fetches a ~1 GB
export once. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key)
in `VW_NVD_API_KEY` makes NVD about ten times faster. Progress is saved as
it goes, so a restart resumes rather than starting again.

### How a severity is chosen

Sources often disagree. VulnWarden keeps every source's score and picks one
using the *Score source priority* setting, `distro, cna, nvd, osv` by
default: your distro's own rating first, then the score from the CVE's
publisher (CNA), then NVD's. Within one kind of source a real CVSS score
beats a label, and the higher score wins. Sources that only give a label
(Debian's urgency, Arch's severity, Ubuntu's priority) are turned into a
score with the *label scores* setting.

This matters because NIST no longer scores every CVE in NVD: many new CVEs
only carry a CNA score. Nothing in VulnWarden assumes NVD is complete, and
a change in how a source tags or scores CVEs only touches that source's
adapter in `server/app/feeds/`.

The patch deadline is the publication date plus the band's patch window,
or the KEV deadline if that is sooner. Once the agent lands, deadlines will
also be tracked per device from when the problem is found there.

### Firewall allow-list

If the server's outbound traffic is filtered, allow:
`services.nvd.nist.gov`, `security.archlinux.org`,
`security-tracker.debian.org`, `osv-vulnerabilities.storage.googleapis.com`,
`www.cisa.gov` and `api.first.org`.

## Layout

```
server/   Python (FastAPI) API, feed ingestion and the dashboard
agent/    Rust agent installed on scanned devices
```

## Development

```sh
cd server
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
VW_DATABASE_URL=sqlite:///./dev.db uvicorn app.main:app --reload --port 8080
```

Set `VW_FEEDS_ENABLED=false` to run without downloading feeds. For a quick
local try-out SQLite works, but the full data set (hundreds of thousands of
CVEs and over a million package rows) wants PostgreSQL, as in the Compose
stack. `python -m app.serve` starts both ports (dashboard and agent HTTPS),
as the container does.

```sh
cd agent
cargo test
cargo run -- scan            # print what this machine would report, send nothing
```

The Docker image builds static agent binaries for x86_64 and aarch64 with
[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), so the
first `docker compose build` takes a few minutes longer.

## Roadmap

1. Foundations: server, dashboard shell, Compose stack
2. Vulnerability feeds: NVD, CISA KEV, EPSS, OSV, Arch Security Tracker,
   Debian, Ubuntu and Red Hat advisories, stored per source so no single
   source is relied on
3. Linux agent and device scanning with fix steps (done)
4. Windows support, user accounts and roles, scale testing

## Licence

AGPL-3.0-or-later. See [LICENSE](LICENSE).
