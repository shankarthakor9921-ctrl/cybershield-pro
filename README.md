# CyberShield Pro

CyberShield Pro is a browser-first security operations workspace. Its existing analysis, records, event triage, response notes, asset inventory, reports, and settings continue to run in the browser. An optional backend adds provider lookups and explicit server backup/restore.

## Technology

- **HTML, CSS, vanilla JavaScript:** responsive operator interface and local analysis tools.
- **Node.js:** same-origin web/API gateway, bearer-token checks, origin allowlist, request limits, and service routing.
- **Python / FastAPI:** optional URL, public IP, and SHA-256 reputation lookups through configured providers.
- **PHP:** private data API between the gateway and database.
- **MySQL:** manually synchronized workspace snapshots and aggregate sync audit counts.

The dashboard now shows readiness for all seven technologies. URL Security, IP Reputation, File Hash Analyzer, and Threat Intelligence expose provider lookup workflows that use the same Python analyzer through the Node.js gateway. PHP and MySQL status appears after an authenticated backend health check.

## Run the static site

Open `index.html` in a current browser, or use VS Code Live Server. The static site does not need Node, PHP, Python, MySQL, Docker, a build step, or package installation. Browser-local records stay in that browser until you explicitly upload a snapshot.

## Run the optional backend locally

Install Docker Desktop with Docker Compose, then open PowerShell in the `backend` folder:

```powershell
Copy-Item .env.example .env
```

Open `backend/.env` and replace all four `REPLACE_WITH_...` values with separate random values. A 64-character hexadecimal value works for these secrets. Set provider API keys only if you want the matching external lookups. For optional AI evidence review, create keys in [Google AI Studio](https://aistudio.google.com/app/apikey) and the [Anthropic Console](https://console.anthropic.com/settings/keys), then enter them directly in local `backend/.env` as `GEMINI_API_KEY` and `ANTHROPIC_API_KEY`. Do not paste keys into chat, browser JavaScript, or GitHub. Keep `.env` private; it is ignored by Git.

Start the services:

```powershell
docker compose up --build -d
```

Open `http://localhost:8080`. In **Settings → Backend connection**, enter that URL and the `CYBERSHIELD_API_TOKEN` value from `.env`, then connect. Provider API keys remain on the backend. Upload and restore are manual actions; connect alone does not sync workspace records.

For logs and shutdown, run these from `backend`:

```powershell
docker compose logs -f gateway analyzer data-api
docker compose down
```

The MySQL volume remains after `docker compose down`. This local Compose configuration binds the gateway to localhost only. For a public backend, use a server with HTTPS and a reverse proxy, allow only the required browser origins, and keep the database, Python analyzer, and PHP API private. GitHub Pages runs only the HTML/CSS/JavaScript frontend; it does not run Python, Node.js, PHP, or MySQL.

## Live provider checks

The Python service supports VirusTotal for URLs, public IPs, and SHA-256 values; Google Safe Browsing for URLs; and AbuseIPDB for public IPs. Add the relevant key to the backend `.env` and restart the stack. The complete submitted indicator is sent to the enabled provider. File bytes are not uploaded. Private IPs and local/reserved hostnames are rejected for external lookup. A provider match needs analyst review, and no match does not establish safety.

The Threat Detection page also has optional Gemini/Claude evidence review. It sends only the text the operator pastes after selecting a provider and confirming the data-sharing checkbox. It does not save evidence or results in workspace storage, but the selected provider processes the text under that account's terms and may bill API usage. Redact credentials and personal or confidential information first. GitHub Pages cannot run the backend; AI review requires a separately running or hosted backend with keys set server-side.

## Scope

This is a personal learning and triage workspace, not a managed SOC, antivirus engine, EDR agent, network sensor, or production identity system. Most existing tools analyze evidence supplied by the operator and store data in the browser. The backend does not monitor a device or network continuously, quarantine files, enforce the local user/role/password/MFA templates, or provide multi-user tenant isolation. Do not treat local heuristics or an external provider no-match as proof that an item is safe.

## Publish the frontend on GitHub Pages

1. Keep `index.html`, `styles.css`, and `script.js` at the repository root.
2. In GitHub, open **Settings → Pages**.
3. Choose **Deploy from a branch**, select the branch, and set the folder to `/(root)`.
4. Save and open the Pages URL.

The `backend/` folder is source code for a separately hosted Docker backend; GitHub Pages will not start those services. Configure the Pages origin in the backend `ALLOWED_ORIGINS` value before connecting the browser app to that backend.
