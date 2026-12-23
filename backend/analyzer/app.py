from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="CyberShield Provider Analyzer", docs_url=None, redoc_url=None)
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
GOOGLE_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()


class LookupRequest(BaseModel):
    type: Literal["url", "ip", "sha256"]
    value: str = Field(min_length=1, max_length=2048)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def configured_providers() -> list[dict[str, str]]:
    providers = []
    if VIRUSTOTAL_KEY:
        providers.append({"name": "VirusTotal", "type": "URL, IP, SHA-256"})
    if GOOGLE_KEY:
        providers.append({"name": "Google Safe Browsing", "type": "URL"})
    if ABUSEIPDB_KEY:
        providers.append({"name": "AbuseIPDB", "type": "Public IP"})
    return providers


def request_json(url: str, *, headers: dict[str, str] | None = None, body: dict | None = None) -> dict:
    request_headers = {"Accept": "application/json", "User-Agent": "CyberShield-Pro/1.0"}
    if headers:
        request_headers.update(headers)
    data = None
    method = "GET"
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
        method = "POST"
    request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    with urllib.request.urlopen(request, timeout=8) as response:
        raw = response.read(1_000_001)
        if len(raw) > 1_000_000:
            raise ValueError("Provider response exceeded the response-size limit.")
        return json.loads(raw.decode("utf-8"))


def provider_error(name: str, error: Exception) -> dict[str, str]:
    if isinstance(error, urllib.error.HTTPError):
        detail = "Provider returned HTTP " + str(error.code) + ". Check the server-side API key and plan."
    elif isinstance(error, (TimeoutError, urllib.error.URLError)):
        detail = "Provider did not respond before the timeout."
    else:
        detail = "Provider response could not be processed."
    return {"name": name, "status": "error", "detail": detail}


def lookup_virustotal(kind: str, value: str) -> dict[str, str]:
    if not VIRUSTOTAL_KEY:
        return {"name": "VirusTotal", "status": "unconfigured", "detail": "Server API key is not configured."}
    try:
        if kind == "url":
            encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            route = "urls/" + encoded
        elif kind == "ip":
            route = "ip_addresses/" + urllib.parse.quote(value, safe=":")
        else:
            route = "files/" + value
        payload = request_json(
            "https://www.virustotal.com/api/v3/" + route,
            headers={"x-apikey": VIRUSTOTAL_KEY},
        )
        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(int(stats.get(key, 0) or 0) for key in ("malicious", "suspicious", "harmless", "undetected", "timeout"))
        if malicious or suspicious:
            return {"name": "VirusTotal", "status": "match", "detail": str(malicious) + " malicious and " + str(suspicious) + " suspicious engine result(s), out of " + str(total) + "."}
        if total:
            return {"name": "VirusTotal", "status": "no_match", "detail": "No malicious or suspicious engine result was reported across " + str(total) + " result(s). This does not prove safety."}
        return {"name": "VirusTotal", "status": "inconclusive", "detail": "Provider has no analysis result for this indicator."}
    except Exception as error:
        return provider_error("VirusTotal", error)


def lookup_google_safe_browsing(value: str) -> dict[str, str]:
    if not GOOGLE_KEY:
        return {"name": "Google Safe Browsing", "status": "unconfigured", "detail": "Server API key is not configured."}
    try:
        query = urllib.parse.urlencode({"key": GOOGLE_KEY})
        payload = request_json(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find?" + query,
            body={
                "client": {"clientId": "cybershield-pro", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": value}],
                },
            },
        )
        matches = payload.get("matches") or []
        if matches:
            categories = sorted({str(item.get("threatType", "listed")) for item in matches if isinstance(item, dict)})
            return {"name": "Google Safe Browsing", "status": "match", "detail": str(len(matches)) + " threat-list match(es): " + ", ".join(categories[:5]) + "."}
        return {"name": "Google Safe Browsing", "status": "no_match", "detail": "No match was returned by the enabled Safe Browsing lists. This does not prove safety."}
    except Exception as error:
        return provider_error("Google Safe Browsing", error)


def lookup_abuseipdb(value: str) -> dict[str, str]:
    if not ABUSEIPDB_KEY:
        return {"name": "AbuseIPDB", "status": "unconfigured", "detail": "Server API key is not configured."}
    address = ipaddress.ip_address(value)
    if not address.is_global:
        return {"name": "AbuseIPDB", "status": "skipped", "detail": "Private, reserved, or non-global IP addresses are not sent to an external provider."}
    query = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": "90"})
    try:
        payload = request_json(
            "https://api.abuseipdb.com/api/v2/check?" + query,
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        )
        data = payload.get("data", {})
        score = int(data.get("abuseConfidenceScore", 0) or 0)
        reports = int(data.get("totalReports", 0) or 0)
        if score >= 50:
            return {"name": "AbuseIPDB", "status": "match", "detail": "Abuse confidence " + str(score) + "/100 with " + str(reports) + " provider-reported incident(s)."}
        return {"name": "AbuseIPDB", "status": "no_match", "detail": "Abuse confidence " + str(score) + "/100 with " + str(reports) + " provider-reported incident(s). No-match does not establish safety."}
    except Exception as error:
        return provider_error("AbuseIPDB", error)


def validate_lookup(kind: str, raw_value: str) -> str:
    value = raw_value.strip()
    if kind == "sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise HTTPException(status_code=422, detail="Enter exactly 64 hexadecimal characters for SHA-256.")
        return value.lower()
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise HTTPException(status_code=422, detail="Enter a valid IPv4 or IPv6 address.") from error
        if not address.is_global:
            raise HTTPException(status_code=422, detail="Only public IP addresses can be submitted to external reputation providers.")
        return str(address)
    try:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("URL must use HTTP or HTTPS and cannot contain embedded credentials.")
        if len(value) > 2048:
            raise ValueError("URL is too long.")
        hostname = parsed.hostname.rstrip(".").lower()
        if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example")):
            raise ValueError("Local and reserved hostnames are not sent to external providers.")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise ValueError("Private, reserved, and loopback IP addresses are not sent to external providers.")
        return value
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "python-analyzer", "providers": configured_providers(), "checked_at": utc_now()}


@app.post("/lookup")
def lookup(request: LookupRequest) -> dict:
    value = validate_lookup(request.type, request.value)
    jobs = []
    if request.type == "url":
        jobs.extend([
            ("VirusTotal", lambda: lookup_virustotal("url", value)),
            ("Google Safe Browsing", lambda: lookup_google_safe_browsing(value)),
        ])
    elif request.type == "ip":
        jobs.extend([
            ("VirusTotal", lambda: lookup_virustotal("ip", value)),
            ("AbuseIPDB", lambda: lookup_abuseipdb(value)),
        ])
    else:
        jobs.append(("VirusTotal", lambda: lookup_virustotal("sha256", value)))

    results = []
    with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as executor:
        futures = {executor.submit(function): name for name, function in jobs}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as error:
                results.append(provider_error(futures[future], error))
    results.sort(key=lambda item: item["name"])
    configured = [item for item in results if item["status"] not in ("unconfigured", "skipped")]
    matches = [item for item in results if item["status"] == "match"]
    if matches:
        verdict = "malicious"
        summary = "At least one enabled provider reported a match. Review the source details and investigate."
    elif configured and all(item["status"] == "no_match" for item in configured):
        verdict = "no_match"
        summary = "Enabled providers returned no match. This does not prove that the indicator or file is safe."
    else:
        verdict = "inconclusive"
        summary = "Provider coverage is incomplete or unavailable. Configure provider keys on the server and retry."
    return {
        "type": request.type,
        "verdict": verdict,
        "results": results,
        "checked_at": utc_now(),
        "summary": summary,
    }
