"""Explainable additive scoring: every point on the score traces back to a named signal."""
from __future__ import annotations

from datetime import datetime, timedelta

from .config import Settings
from .models import Assessment, IntelResult, Signal
from .util import defang

ACTIONS = {
    "malicious": [
        "Block the sender domain, URLs and IPs listed above at the mail gateway, proxy and DNS.",
        "Search every mailbox for the same sender, subject or URL and purge the matches.",
        "Check proxy and DNS logs to see whether any recipient clicked; if so, reset their credentials and revoke sessions.",
        "If an attachment was opened, isolate that endpoint and open an incident.",
        "Tell the reporter, and submit the sample to your email security vendor.",
    ],
    "suspicious": [
        "Review the reasons and indicators; if the sender claims to be someone known, confirm through a separate, known channel.",
        "Hold similar messages in quarantine while the review is open.",
        "Ask the reporter not to click, open or reply until the case is closed.",
    ],
    "likely-benign": [
        "Tell the reporter that no malicious indicators were found, and close the case.",
        "If this is a legitimate bulk sender that keeps being reported, tune the rules rather than allowlisting broadly.",
    ],
}
PRIORITY = {"malicious": "P1", "suspicious": "P2", "likely-benign": "P3"}


def intel_signals(results: list[IntelResult], settings: Settings) -> list[Signal]:
    """Turn lookup results into signals; only the highest tier per provider family counts."""
    t = settings.tiers
    candidates: list[tuple[str, str, str, bool]] = []  # family, rule, evidence, force
    for r in results:
        if r.status != "ok":
            continue
        note = f"{r.provider}: {r.detail} ({defang(r.indicator) if r.kind != 'file' else r.indicator[:12] + '…'})"
        mal, sus = int(r.stats.get("malicious", 0) or 0), int(r.stats.get("suspicious", 0) or 0)
        if r.provider == "virustotal" and r.kind == "url":
            if mal >= t["vt_url_high"]:
                candidates.append(("VT_URL", "INTEL_VT_URL_HIGH", note, False))
            elif mal >= 1:
                candidates.append(("VT_URL", "INTEL_VT_URL_LOW", note, False))
            elif sus >= 1:
                candidates.append(("VT_URL", "INTEL_VT_URL_SUSPICIOUS", note, False))
        elif r.provider == "virustotal" and r.kind == "file":
            if mal >= t["vt_file_high"]:
                candidates.append(("VT_FILE", "INTEL_VT_FILE_HIGH", note, mal >= t["vt_file_force"]))
            elif mal >= 1:
                candidates.append(("VT_FILE", "INTEL_VT_FILE_LOW", note, False))
        elif r.provider == "urlscan" and r.level == "malicious":
            candidates.append(("URLSCAN", "INTEL_URLSCAN_MALICIOUS", note, False))
        elif r.provider == "abuseipdb":
            confidence = int(r.stats.get("abuse_confidence", 0) or 0)
            if confidence >= t["abuse_high"]:
                candidates.append(("ABUSEIPDB", "INTEL_ABUSEIPDB_HIGH", note, False))
            elif confidence >= t["abuse_medium"]:
                candidates.append(("ABUSEIPDB", "INTEL_ABUSEIPDB_MEDIUM", note, False))

    signals: list[Signal] = []
    for family in dict.fromkeys(c[0] for c in candidates):
        mine = [c for c in candidates if c[0] == family]
        rule = max((c[1] for c in mine), key=settings.weight)
        top = [c for c in mine if c[1] == rule]
        signals.append(Signal(rule, family, settings.weight(rule), [c[2] for c in top], "intel", any(c[3] for c in top)))
    return signals


def _confidence(verdict, score, signals, isigs, forced, intel_used, th) -> str:
    """How sure we are of the verdict itself (not how likely the email is to be malicious)."""
    if verdict == "malicious":
        return "high" if forced or any(s.points >= 25 for s in isigs) or len(signals) >= 4 else "medium"
    if verdict == "suspicious":
        return "medium" if intel_used or len(signals) >= 3 else "low"
    if score == 0:
        return "high" if intel_used else "medium"
    return "low" if score >= th["suspicious"] - 10 else "medium"


def assess(email_signals: list[Signal], intel: list[IntelResult], settings: Settings, now: datetime) -> Assessment:
    isigs = intel_signals(intel, settings)
    signals = sorted(email_signals + isigs, key=lambda s: (-s.points, s.id))
    raw = sum(s.points for s in signals)
    score = min(100, raw)
    forced = any(s.force_malicious for s in signals)

    th = settings.thresholds
    verdict = "malicious" if score >= th["malicious"] or forced else "suspicious" if score >= th["suspicious"] else "likely-benign"
    if forced:
        score = max(score, th["malicious"])

    intel_used = any(r.status == "ok" for r in intel)
    confidence = _confidence(verdict, score, signals, isigs, forced, intel_used, th)

    priority = PRIORITY[verdict]
    hours = int(settings.sla_hours[priority])
    return Assessment(
        score=score, verdict=verdict, confidence=confidence, reasons=signals,
        intel_used=intel_used,
        intel_complete=bool(intel) and all(r.status in ("ok", "not_found", "invalid") for r in intel),
        priority=priority, due=(now + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        sla_hours=hours, actions=ACTIONS[verdict],
    )
