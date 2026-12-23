# CyberShield Pro backend

This optional Docker Compose stack adds a Node.js gateway, a Python FastAPI reputation service, a private PHP/MySQL data API, and MySQL storage. It is designed for a single personal workspace and explicit operator actions.

## Start locally

From this directory, copy `.env.example` to `.env`. Replace the database password, MySQL root password, internal token, and operator API token with four different random secrets. The operator and internal tokens must each contain at least 32 characters. Keep `.env` out of Git. Provider keys are optional.

```powershell
Copy-Item .env.example .env
docker compose up --build -d
```

Open `http://localhost:8080` and connect from **Settings → Backend connection** using the operator token. The gateway is bound to `127.0.0.1`; the database and internal APIs have no published host ports.

## Services and routes

- `gateway` serves only the three allowlisted frontend files and exposes the authenticated `/api/v1` routes.
- `analyzer` accepts URL, public IP, and SHA-256 indicators and queries only the enabled providers.
- `data-api` checks an internal service token and reads/writes workspace JSON with prepared SQL statements.
- `mysql` stores one workspace snapshot and counts of records in the sync audit table.

Gateway routes:

- `GET /api/v1/health` — checks analyzer and MySQL-backed API availability and lists configured provider names.
- `POST /api/v1/lookup` — submits one URL, public IP, or SHA-256 indicator.
- `GET /api/v1/workspace` — reads the saved snapshot.
- `PUT /api/v1/workspace` — replaces the snapshot. The browser only calls this after the operator clicks **Upload local workspace**.

The browser token stays in tab session storage. Workspace data stays in browser storage until **Upload local workspace** is clicked; **Restore server workspace** replaces the current browser state after confirmation. Back up important records first.

## Provider keys

Set any of these in `.env`, then restart the stack with `docker compose up -d`:

- `VIRUSTOTAL_API_KEY` — URL, public IP, and SHA-256 lookups.
- `GOOGLE_SAFE_BROWSING_API_KEY` — URL lookups.
- `ABUSEIPDB_API_KEY` — public IP lookups.

The submitted indicator, including a URL path and query string, is sent to configured providers. File bytes are never sent. Local/reserved URLs and non-public IP addresses are rejected. A provider match is a lead to investigate; a no-match is not proof of safety.

## Deployment and security limits

The Compose port binding is intentionally localhost-only and uses plain HTTP for local development. Do not publish this configuration directly to the internet. A public deployment needs an HTTPS reverse proxy, tightly scoped origin allowlisting, secret management, backups, monitoring, and additional authentication/rate controls appropriate for the host. Do not expose MySQL, the Python analyzer, or the PHP data API.

This backend currently uses one shared operator token and one `WORKSPACE_ID`; it has no real account system, role enforcement, tenant isolation, automated backups, or guaranteed conflict-free multi-user editing. Local password, MFA, session, and role settings in the frontend remain policy templates. It does not provide continuous endpoint or network monitoring.
