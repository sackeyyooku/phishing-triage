"""Turn a parsed email into the indicators worth looking up, in priority order."""
from __future__ import annotations

import base64
import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlsplit

from .config import Settings
from .models import Indicators, Link, ParsedEmail
from .util import registered_domain

_TEXT_DOMAIN = re.compile(r"^(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#].*)?$", re.I)


def unwrap(url: str) -> str:
    """Undo Microsoft SafeLinks wrapping so we judge the real destination."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if (parts.hostname or "").lower().endswith("safelinks.protection.outlook.com"):
        target = parse_qs(parts.query).get("url")
        if target:
            return target[0]
    return url


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_shortener(host: str, settings: Settings) -> bool:
    return host in settings.shorteners or registered_domain(host) in settings.shorteners


def url_flags(url: str, settings: Settings) -> set[str]:
    host = url_host(url)
    flags = set()
    if is_ip(host):
        flags.add("ip_host")
    if "xn--" in host:
        flags.add("punycode")
    if is_shortener(host, settings):
        flags.add("shortener")
    try:
        if "@" in urlsplit(url).netloc:
            flags.add("userinfo")
    except ValueError:
        pass
    return flags


def text_mismatch(link: Link, settings: Settings) -> tuple[str, str] | None:
    """Anchor text that shows one domain while the href goes to another."""
    if link.source not in ("html-a", "attachment-a") or not link.text:
        return None
    shown = _TEXT_DOMAIN.match(link.text.strip())
    target_host = url_host(unwrap(link.url))
    if not shown or not target_host or settings.allowlisted(target_host):
        return None
    shown_host = shown.group(1).lower()
    if registered_domain(shown_host) != registered_domain(target_host):
        return shown_host, target_host
    return None


def embeds_recipient(url: str, recipients: list[str]) -> bool:
    """True if the URL carries a recipient's address, plain, percent-encoded or base64."""
    haystack = unquote(url).lower()
    for rcpt in recipients:
        variants = {rcpt, base64.b64encode(rcpt.encode()).decode().rstrip("=").lower()}
        if any(v and v in haystack for v in variants):
            return True
    return False


def build_indicators(parsed: ParsedEmail, settings: Settings) -> Indicators:
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    allowlisted: list[str] = []
    mismatch_urls = {unwrap(l.url) for l in parsed.links if text_mismatch(l, settings)}
    for link in parsed.links:
        url = unwrap(link.url)
        host = url_host(url)
        if not host or url in seen:
            continue
        seen.add(url)
        if settings.allowlisted(host):
            allowlisted.append(host)
            continue
        weight = 3 * (url in mismatch_urls) + 2 * len(url_flags(url, settings) - {"shortener"}) + 1 * is_shortener(host, settings)
        ranked.append((weight, url))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    urls = [u for _, u in ranked]

    domains: list[str] = []
    seen_reg: set[str] = set()
    hosts = [url_host(u) for u in urls]
    if parsed.from_domain and not settings.allowlisted(parsed.from_domain):
        hosts.append(parsed.from_domain)
    for host in hosts:
        if not host or is_ip(host) or registered_domain(host) in seen_reg:
            continue
        seen_reg.add(registered_domain(host))
        domains.append(host)

    ips = list(parsed.received_ips)
    for host in hosts:
        if is_ip(host) and host not in ips:
            ips.append(host)
    withheld = [u for u in urls if embeds_recipient(u, parsed.to)]
    return Indicators(urls=urls, domains=domains, ips=ips, files=list(parsed.attachments), allowlisted=allowlisted, withheld_urls=withheld)
