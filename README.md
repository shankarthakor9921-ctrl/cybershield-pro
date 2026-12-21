# CyberShield Pro — Security Operations Workspace

A static, local-first security analysis workspace built with plain HTML, CSS, and vanilla JavaScript. It runs without a build step or backend. Records and settings are stored in the current browser.

## Available workspace tools

- **Master Dashboard** — live browser-local totals for saved records, active and critical alerts, incidents, assets, and vulnerabilities, with shortcuts to each tool.
- **Security Events** — review, filter, add, and export local findings and activity.
- **Threat Detection** — inspect supplied authentication logs, event records, file indicators, and sensitive-data patterns.
- **Phishing Detection** — review supplied email text, website details, URLs, and data exposure indicators.
- **URL Security** — inspect a supplied URL and compare it with indicators saved in this workspace.
- **File Hash Analyzer** — calculate a local SHA-256 digest, inspect file metadata and signatures, and compare local indicators.
- **IP Reputation** — assess a supplied IPv4 or IPv6 address against local evidence and indicators.
- **Log Analyzer** — parse supplied log files or text for authentication failures, errors, and security patterns.
- **Alerts** — triage and update alerts saved by local analysis or entered by the operator.
- **Vulnerabilities** — review supplied scan evidence, estimate severity, track remediation, and export findings.
- **Incident Response** — record cases and document containment, removal, recovery, and prevention steps.
- **Asset Management** — maintain a manually supplied local inventory and its lifecycle/risk notes.
- **Threat Intelligence** — manage and compare locally supplied indicators and intelligence records.
- **Reports** — export reports from records stored in this browser.
- **Settings** — manage a browser-local profile and user register; configure scan limits, in-app notification thresholds, detection defaults, privacy masking, MFA/password/session policy templates, role permission templates, and a local API endpoint inventory; review or export the local audit history.

## Scope and limits

The analyzers run in the browser on evidence the operator supplies. They do not continuously monitor a computer or network, identify a person behind an IP address, execute or quarantine a file, verify a website with an external reputation service, or provide a malware verdict. A heuristic match is a review lead; no match does not establish safety. User, role, MFA, password, and session entries are local policy templates; this app has no identity provider and does not enforce login or access controls. API endpoints are inventory labels only and are never contacted. The audit log is browser-local, limited to recent workspace actions, and is not tamper-proof.

## Run locally

Open `index.html` in a current browser, or open this folder in VS Code and use a static preview extension such as Live Server. No package installation or build command is required. Keep `index.html`, `styles.css`, and `script.js` together in the same folder.

## Publish with GitHub Pages

1. Upload `index.html`, `styles.css`, and `script.js` to the repository root. `README.md` is optional for the site to run.
2. In GitHub, open **Settings → Pages**.
3. Choose **Deploy from a branch**, select the branch containing the files, and choose `/(root)`.
4. Save and open the published Pages address.

The site is static, so browser-local records stay in each visitor’s browser and do not sync between devices. Use the workspace backup control to download a JSON backup before clearing browser data.

## Use with Google Sites

Google Sites can link to or embed a publicly hosted static page. Upload the three site files to a static host first, then add the published address to Google Sites. The site does not require a server API.

