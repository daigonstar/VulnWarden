# VulnWarden

A self-hosted, open source vulnerability scanner. VulnWarden pulls published
vulnerabilities from free public sources, sorts them by severity and patch
deadline on a dashboard, and uses a small agent on each machine to find which
vulnerabilities actually affect your devices and how to fix them.

Linux first (Arch, Debian/Ubuntu, Fedora/RHEL, Alpine), with Windows to follow.

> Status: early development. Step 1 (server, dashboard shell, Compose stack)
> is in place. Feeds, the agent and device scanning come next.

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
