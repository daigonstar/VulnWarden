# VulnWarden

A self-hosted, open source vulnerability scanner. VulnWarden pulls published
vulnerabilities from free public sources, sorts them by severity and patch
deadline on a dashboard, and uses a small agent on each machine to find which
vulnerabilities actually affect your devices and how to fix them.

Linux first (Arch, Debian/Ubuntu, Fedora/RHEL, Alpine), with Windows to follow.

> Status: early development. The server, dashboard and vulnerability feeds
> are in place. The agent and device scanning come next.

## Quick start

```sh
cp .env.example .env      # then set VW_DB_PASSWORD
docker compose up -d
```

Open http://localhost:8080.

Only the dashboard/API port is published. The database sits on an internal
network that is not reachable from outside the stack.

### Keeping your data

By default the database is stored in a Docker named volume
(`vulnwarden-data`), which survives restarts and upgrades. To keep it in a
folder on the host instead, set `VW_DATA_PATH` in `.env`:

```sh
VW_DATA_PATH=./data/postgres
```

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
stack.

```sh
```

```sh
cd agent && cargo run
```

## Roadmap

1. Foundations: server, dashboard shell, Compose stack
2. Vulnerability feeds: NVD, CISA KEV, EPSS, OSV, Arch Security Tracker,
   Debian, Ubuntu and Red Hat advisories, stored per source so no single
   source is relied on
3. Linux agent and device scanning with fix steps
4. Windows support, user accounts and roles, scale testing

## Licence

AGPL-3.0-or-later. See [LICENSE](LICENSE).
