"""Live providers. Lookup-only by design: nothing is ever submitted to a third party.

Why: phishing URLs often embed the victim's email address, so submitting them to a public scanner would
leak personal data and tip off the attacker. These calls only read what the services already know.
Written against the public API documentation: validate with `check-keys` before relying on them.
"""
from __future__ import annotations

import base64
import ipaddress
import re

from ..models import IntelResult
from .base import Http, RateLimiter

# One or two engines flagging something is a common false positive (a live run showed bit.ly with 2 of 92),
# so only this many detections earn the label "malicious". Lower counts are labelled "suspicious".
MALICIOUS_MIN_ENGINES = 3

_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)


def _status_result(name: str, kind: str, indicator: str, status: int) -> IntelResult | None:
    """Common handling for non-success HTTP statuses (never includes request details)."""
    if status == 404:
        return IntelResult(name, kind, indicator, "not_found", detail="no record")
    if status in (400, 422):
        return IntelResult(name, kind, indicator, "invalid", detail="rejected as an invalid indicator by the provider")
    if status == 429:
        return IntelResult(name, kind, indicator, "rate_limited", detail="rate or quota limit reached")
    if status in (401, 403):
        return IntelResult(name, kind, indicator, "error", detail="authentication failed: check the API key")
    if status != 200:
        return IntelResult(name, kind, indicator, "error", detail=f"unexpected HTTP status {status}")
    return None


class VirusTotal:
    name, kinds = "virustotal", frozenset({"url", "file", "domain"})
    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str, http: Http, limiter: RateLimiter) -> None:
        self._key, self.http, self.limiter = api_key, http, limiter

    def lookup(self, kind: str, indicator: str) -> IntelResult:
        if kind == "url":
            path = "/urls/" + base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
        elif kind == "file":
            path = f"/files/{indicator}"
        elif kind == "domain":
            path = f"/domains/{indicator}"
        else:
            return IntelResult(self.name, kind, indicator, "error", detail="unsupported indicator type")
        self.limiter.wait()
        response = self.http.get(self.BASE + path, headers={"x-apikey": self._key})
        failure = _status_result(self.name, kind, indicator, response.status)
        if failure:
            return failure
        try:
            attrs = response.data["data"]["attributes"]  # type: ignore[index]
            stats = dict(attrs.get("last_analysis_stats") or {})
        except (KeyError, TypeError):
            return IntelResult(self.name, kind, indicator, "error", detail="unexpected response shape")
        malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
        level = ("malicious" if malicious >= MALICIOUS_MIN_ENGINES else "suspicious" if malicious or suspicious
                 else "clean" if total else "unknown")
        label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        if label:
            stats["threat_label"] = label
        return IntelResult(self.name, kind, indicator, "ok", level, stats,
                           f"{malicious} of {total} engines flag it malicious, {suspicious} suspicious")


class UrlScan:
    name, kinds = "urlscan", frozenset({"domain"})
    BASE = "https://urlscan.io/api/v1"

    def __init__(self, api_key: str, http: Http, limiter: RateLimiter, max_results: int = 3) -> None:
        self._key, self.http, self.limiter, self.max_results = api_key, http, limiter, max_results

    def lookup(self, kind: str, indicator: str) -> IntelResult:
        if kind != "domain" or not _HOST.match(indicator):
            return IntelResult(self.name, kind, indicator, "error", detail="not a valid hostname")
        headers = {"API-Key": self._key}
        self.limiter.wait()
        response = self.http.get(f"{self.BASE}/search/", headers=headers,
                                 params={"q": f'page.domain:"{indicator}"', "size": 10})
        failure = _status_result(self.name, kind, indicator, response.status)
        if failure:
            return failure
        results = (response.data or {}).get("results") or []
        if not results:
            return IntelResult(self.name, kind, indicator, "not_found", detail="no public scans on record")
        checked = malicious = 0
        for item in results[: self.max_results]:
            verdicts = item.get("verdicts") if isinstance(item.get("verdicts"), dict) else None
            overall = (verdicts or {}).get("overall")
            if overall is None and item.get("_id"):
                self.limiter.wait()
                detail = self.http.get(f"{self.BASE}/result/{item['_id']}/", headers=headers)
                if detail.status == 429:
                    return IntelResult(self.name, kind, indicator, "rate_limited", detail="rate or quota limit reached")
                if detail.status == 200:
                    overall = ((detail.data or {}).get("verdicts") or {}).get("overall")
            if isinstance(overall, dict):
                checked += 1
                malicious += bool(overall.get("malicious"))
        level = "malicious" if malicious else "clean" if checked else "unknown"
        return IntelResult(self.name, kind, indicator, "ok", level,
                           {"scans_on_record": len(results), "scans_checked": checked, "malicious": malicious},
                           f"{malicious} of {checked} recent scans judged malicious ({len(results)} on record)")


class AbuseIPDB:
    name, kinds = "abuseipdb", frozenset({"ip"})
    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str, http: Http, limiter: RateLimiter) -> None:
        self._key, self.http, self.limiter = api_key, http, limiter

    def lookup(self, kind: str, indicator: str) -> IntelResult:
        try:
            ipaddress.ip_address(indicator)
        except ValueError:
            return IntelResult(self.name, kind, indicator, "error", detail="not a valid IP address")
        self.limiter.wait()
        response = self.http.get(f"{self.BASE}/check", headers={"Key": self._key, "Accept": "application/json"},
                                 params={"ipAddress": indicator, "maxAgeInDays": 90})
        failure = _status_result(self.name, kind, indicator, response.status)
        if failure:
            return failure
        try:
            data = response.data["data"]  # type: ignore[index]
            confidence, reports = int(data["abuseConfidenceScore"]), int(data.get("totalReports", 0))
        except (KeyError, TypeError, ValueError):
            return IntelResult(self.name, kind, indicator, "error", detail="unexpected response shape")
        level = "malicious" if confidence >= 75 else "suspicious" if confidence >= 25 else "clean"
        stats = {"abuse_confidence": confidence, "total_reports": reports,
                 "country": data.get("countryCode"), "isp": data.get("isp")}
        return IntelResult(self.name, kind, indicator, "ok", level, stats,
                           f"abuse confidence {confidence}% from {reports} reports in 90 days")
