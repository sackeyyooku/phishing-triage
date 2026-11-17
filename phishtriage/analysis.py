"""Email-only signals: authentication, sender, links, language, attachments. No network."""
from __future__ import annotations

import base64
import re
from pathlib import PurePath
from urllib.parse import unquote

from .config import Settings
from .extract import is_ip, is_shortener, text_mismatch, unwrap, url_flags, url_host
from .models import Indicators, ParsedEmail, Signal
from .util import defang, domain_matches, levenshtein, normalise_label, registered_domain

URGENCY = ("urgent", "immediately", "within 24 hours", "within 48 hours", "account will be suspended",
           "account will be closed", "final notice", "action required", "expires today", "last warning", "act now")
CREDENTIAL = ("verify your account", "confirm your identity", "confirm your password", "password expires",
              "password will expire", "update your payment", "confirm your bank", "enter your credentials",
              "unusual sign-in", "validate your account")
PAYMENT = ("gift card", "wire transfer", "change of bank details", "new bank account", "urgent payment",
           "pay this invoice", "itunes card")

HTML_EXT = {".html", ".htm", ".shtml", ".xhtml", ".svg"}
EXEC_EXT = {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
            ".jar", ".msi", ".lnk", ".dll", ".cpl"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".gz", ".tar", ".cab"}
_DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt)\.(exe|scr|js|vbs|bat|cmd|lnk|html?|hta)$", re.I)


def _phrases(text: str, phrases: tuple[str, ...]) -> list[str]:
    return [p for p in phrases if p in text]


def _has_term(text: str, term: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text) is not None


def lookalike_of(host: str, brand) -> str | None:
    """Return the brand label a host imitates (typo, look-alike characters, brand-in-domain), else None."""
    if any(domain_matches(host, d) for d in brand.domains):
        return None
    label = registered_domain(host).split(".")[0]
    for legit in brand.labels:
        nl, nlegit = normalise_label(label), normalise_label(legit)
        if len(nlegit) < 5:
            continue
        near_miss = len(nlegit) >= 6 and 0 < levenshtein(nl, nlegit) <= (1 if len(nlegit) < 8 else 2)
        if label == legit or nl == nlegit or nlegit in nl or near_miss:
            return legit
    return None


def email_signals(parsed: ParsedEmail, indicators: Indicators, settings: Settings) -> list[Signal]:
    signals: list[Signal] = []

    def add(rule: str, evidence: list[str]) -> None:
        if evidence:
            signals.append(Signal(rule, rule, settings.weight(rule), evidence))

    # ---- authentication and sender
    auth = parsed.auth
    if auth.get("dmarc") == "fail":
        add("AUTH_DMARC_FAIL", ["dmarc=fail"])
    if auth.get("spf") == "fail":
        add("AUTH_SPF_FAIL", ["spf=fail"])
    if auth.get("spf") == "softfail":
        add("AUTH_SPF_SOFTFAIL", ["spf=softfail"])
    if auth.get("dkim") == "fail":
        add("AUTH_DKIM_FAIL", ["dkim=fail"])

    def other_domain(addr: str) -> bool:
        return bool(addr) and "@" in addr and parsed.from_domain != "" and \
            registered_domain(addr.rsplit("@", 1)[1]) != registered_domain(parsed.from_domain)

    if other_domain(parsed.reply_to):
        add("REPLYTO_MISMATCH", [f"From {defang(parsed.from_domain)} but Reply-To {defang(parsed.reply_to.rsplit('@', 1)[1])}"])
    if other_domain(parsed.return_path):
        add("RETURNPATH_MISMATCH", [f"From {defang(parsed.from_domain)} but Return-Path {defang(parsed.return_path.rsplit('@', 1)[1])}"])

    name_l, local = parsed.from_name.lower(), parsed.from_addr.split("@")[0].lower()
    impersonated = [b.name for b in settings.brands
                    if any(_has_term(name_l, t) or _has_term(local, t) for t in b.terms)
                    and not any(domain_matches(parsed.from_domain, d) for d in b.domains)]
    add("BRAND_IMPERSONATION", [f"claims to be {n} but sends from {defang(parsed.from_domain)}" for n in impersonated])

    lookalikes = []
    for host in [parsed.from_domain] + [url_host(u) for u in indicators.urls]:
        if not host or is_ip(host) or settings.allowlisted(host):
            continue
        for brand in settings.brands:
            hit = lookalike_of(host, brand)
            if hit:
                lookalikes.append(f"{defang(host)} imitates {brand.name} ({hit})")
    add("LOOKALIKE_DOMAIN", sorted(set(lookalikes)))

    # ---- links
    add("LINK_TEXT_MISMATCH", [f"text shows {defang(a)} but link goes to {defang(b)}"
                               for a, b in filter(None, (text_mismatch(l, settings) for l in parsed.links))])
    flagged: dict[str, list[str]] = {"shortener": [], "ip_host": [], "punycode": [], "userinfo": []}
    for url in indicators.urls:
        for flag in url_flags(url, settings):
            flagged[flag].append(defang(url))
    add("URL_SHORTENER", flagged["shortener"])
    add("URL_IP_HOST", flagged["ip_host"])
    add("URL_PUNYCODE", flagged["punycode"])
    add("URL_USERINFO", flagged["userinfo"])

    embedded = []
    for url in indicators.urls:
        haystack = unquote(url).lower()
        for rcpt in parsed.to:
            variants = {rcpt, base64.b64encode(rcpt.encode()).decode().rstrip("=").lower()}
            if any(v and v in haystack for v in variants):
                embedded.append(defang(url.split("?")[0]) + " (recipient address in link)")
                break
    add("URL_RECIPIENT_EMBEDDED", embedded)

    # ---- language
    text = f"{parsed.subject} {parsed.body_text}".lower()
    add("URGENCY_LANGUAGE", _phrases(text, URGENCY)[:3])
    add("CREDENTIAL_LANGUAGE", _phrases(text, CREDENTIAL)[:3])
    add("PAYMENT_LANGUAGE", _phrases(text, PAYMENT)[:3])

    # ---- attachments
    buckets: dict[str, list[str]] = {k: [] for k in ("html", "exec", "macro", "double", "archive")}
    for att in parsed.attachments:
        suffix, label = PurePath(att.filename.lower()).suffix, f"{att.filename} (sha256 {att.sha256[:12]}…)"
        if _DOUBLE_EXT.search(att.filename):
            buckets["double"].append(label)
        if suffix in HTML_EXT:
            buckets["html"].append(label)
        elif suffix in EXEC_EXT:
            buckets["exec"].append(label)
        elif suffix in MACRO_EXT:
            buckets["macro"].append(label)
        elif suffix in ARCHIVE_EXT:
            buckets["archive"].append(label)
    add("ATTACH_HTML", buckets["html"])
    add("ATTACH_EXECUTABLE", buckets["exec"])
    add("ATTACH_MACRO", buckets["macro"])
    add("ATTACH_DOUBLE_EXTENSION", buckets["double"])
    add("ATTACH_ARCHIVE", buckets["archive"])
    return signals


EMAIL_RULES = [
    "AUTH_DMARC_FAIL", "AUTH_SPF_FAIL", "AUTH_SPF_SOFTFAIL", "AUTH_DKIM_FAIL", "REPLYTO_MISMATCH",
    "RETURNPATH_MISMATCH", "BRAND_IMPERSONATION", "LOOKALIKE_DOMAIN", "LINK_TEXT_MISMATCH", "URL_SHORTENER",
    "URL_IP_HOST", "URL_PUNYCODE", "URL_USERINFO", "URL_RECIPIENT_EMBEDDED", "URGENCY_LANGUAGE",
    "CREDENTIAL_LANGUAGE", "PAYMENT_LANGUAGE", "ATTACH_HTML", "ATTACH_EXECUTABLE", "ATTACH_MACRO",
    "ATTACH_DOUBLE_EXTENSION", "ATTACH_ARCHIVE",
]
