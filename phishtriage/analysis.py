"""Email-only signals: authentication, sender, links, language, attachments. No network."""
from __future__ import annotations

import base64
import re
from pathlib import PurePath
from urllib.parse import unquote

from .config import Settings
from .extract import embeds_recipient, is_ip, is_shortener, text_mismatch, unwrap, url_flags, url_host
from .models import Indicators, ParsedEmail, Signal
from .util import defang, domain_matches, levenshtein, normalise_label, registered_domain

# Phrase lists by language. These are starter sets: extend them with what your users actually receive.
URGENCY = (
    "urgent", "immediately", "within 24 hours", "within 48 hours", "account will be suspended", "account will be closed",
    "final notice", "action required", "expires today", "last warning", "act now",                                   # en
    "urgente", "inmediatamente", "su cuenta será suspendida", "acción requerida", "último aviso", "dentro de 24 horas",  # es
    "imediatamente", "sua conta será suspensa", "sua conta será bloqueada", "ação necessária", "dentro de 24 horas",    # pt
    "immédiatement", "votre compte sera suspendu", "action requise", "dernier avertissement", "dans les 24 heures",    # fr
    "dringend", "sofort", "ihr konto wird gesperrt", "handlung erforderlich", "innerhalb von 24 stunden",              # de
    "immediatamente", "il tuo account sarà sospeso", "azione richiesta", "entro 24 ore",                               # it
)
CREDENTIAL = (
    "verify your account", "confirm your identity", "confirm your password", "password expires", "password will expire",
    "update your payment", "confirm your bank", "enter your credentials", "unusual sign-in", "validate your account",   # en
    "verifique su cuenta", "confirme su identidad", "actualice sus datos", "su contraseña expira",                     # es
    "verifique sua conta", "confirme sua identidade", "atualize seus dados", "sua senha expira",                       # pt
    "vérifiez votre compte", "confirmez votre identité", "mettez à jour vos informations", "votre mot de passe expire",  # fr
    "bestätigen sie ihre identität", "überprüfen sie ihr konto", "ihr passwort läuft ab", "aktualisieren sie ihre daten",  # de
    "verifica il tuo account", "conferma la tua identità", "la tua password scadrà",                                   # it
)
PAYMENT = (
    "gift card", "wire transfer", "change of bank details", "new bank account", "urgent payment", "pay this invoice", "itunes card",  # en
    "tarjeta de regalo", "transferencia bancaria", "cartão presente", "carte cadeau", "virement bancaire",
    "geschenkkarte", "überweisung", "carta regalo", "bonifico",
)
_EMAIL_IN_NAME = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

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

    def shared(host: str) -> bool:
        return any(domain_matches(host, d) for d in settings.shared_infrastructure)

    lookalikes = []
    for host in [parsed.from_domain] + [url_host(u) for u in indicators.urls]:
        if not host or is_ip(host) or settings.allowlisted(host) or shared(host):   # shared services are real domains, not look-alikes
            continue
        for brand in settings.brands:
            hit = lookalike_of(host, brand)
            if hit:
                lookalikes.append(f"{defang(host)} imitates {brand.name} ({hit})")
    add("LOOKALIKE_DOMAIN", sorted(set(lookalikes)))

    spoof = _EMAIL_IN_NAME.search(parsed.from_name)
    if spoof and parsed.from_domain and registered_domain(spoof.group(1)) != registered_domain(parsed.from_domain):
        add("DISPLAY_NAME_EMAIL_SPOOF", [f"display name shows an address at {defang(spoof.group(1))} but the sender is {defang(parsed.from_domain)}"])
    if parsed.from_domain and shared(parsed.from_domain):
        add("SENDER_SHARED_INFRASTRUCTURE", [f"sent from {defang(parsed.from_domain)}, a domain anyone can obtain or share"])

    # ---- links
    brand_domains = [d for b in settings.brands for d in b.domains]
    generic, branded = [], []
    for shown, target in filter(None, (text_mismatch(l, settings) for l in parsed.links)):
        line = f"text shows {defang(shown)} but link goes to {defang(target)}"
        (branded if any(domain_matches(shown, d) for d in brand_domains) else generic).append(line)
    add("LINK_TEXT_BRAND_MISMATCH", branded)
    add("LINK_TEXT_MISMATCH", generic)
    add("URL_SHARED_HOSTING", sorted({defang(u.split("?")[0]) for u in indicators.urls if shared(url_host(u))}))
    flagged: dict[str, list[str]] = {"shortener": [], "ip_host": [], "punycode": [], "userinfo": []}
    for url in indicators.urls:
        for flag in url_flags(url, settings):
            flagged[flag].append(defang(url))
    add("URL_SHORTENER", flagged["shortener"])
    add("URL_IP_HOST", flagged["ip_host"])
    add("URL_PUNYCODE", flagged["punycode"])
    add("URL_USERINFO", flagged["userinfo"])

    embedded = [defang(u.split("?")[0]) + " (recipient address in link)" for u in indicators.withheld_urls]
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
    add("ATTACH_HTML_CREDENTIAL_FORM", [f"{a.filename} contains a password field" for a in parsed.attachments if a.has_password_field])
    add("ATTACH_HTML_OBFUSCATION", [f"{a.filename}: {', '.join(a.obfuscation)}" for a in parsed.attachments if len(a.obfuscation) >= 2])
    add("ATTACH_EXECUTABLE", buckets["exec"])
    add("ATTACH_MACRO", buckets["macro"])
    add("ATTACH_DOUBLE_EXTENSION", buckets["double"])
    add("ATTACH_ARCHIVE", buckets["archive"])
    return signals


EMAIL_RULES = [
    "AUTH_DMARC_FAIL", "AUTH_SPF_FAIL", "AUTH_SPF_SOFTFAIL", "AUTH_DKIM_FAIL", "REPLYTO_MISMATCH",
    "RETURNPATH_MISMATCH", "BRAND_IMPERSONATION", "LOOKALIKE_DOMAIN", "DISPLAY_NAME_EMAIL_SPOOF",
    "SENDER_SHARED_INFRASTRUCTURE", "LINK_TEXT_MISMATCH", "LINK_TEXT_BRAND_MISMATCH", "URL_SHARED_HOSTING", "URL_SHORTENER",
    "URL_IP_HOST", "URL_PUNYCODE", "URL_USERINFO", "URL_RECIPIENT_EMBEDDED", "URGENCY_LANGUAGE",
    "CREDENTIAL_LANGUAGE", "PAYMENT_LANGUAGE", "ATTACH_HTML", "ATTACH_HTML_CREDENTIAL_FORM",
    "ATTACH_HTML_OBFUSCATION", "ATTACH_EXECUTABLE", "ATTACH_MACRO",
    "ATTACH_DOUBLE_EXTENSION", "ATTACH_ARCHIVE",
]
