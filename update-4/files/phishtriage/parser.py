"""Parse a saved .eml (or a message forwarded as an attachment) into a ParsedEmail.

The file is only ever read as bytes and parsed. Nothing is rendered, opened or executed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path

from .inspect_html import inspect_html, is_html_like
from .models import Attachment, Link, ParsedEmail

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"\[IPv6:([0-9a-fA-F:]+)\]")
_URL = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
_AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_NOT_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")]


def is_routable(ip: str) -> bool:
    """Public-looking address. Documentation ranges are allowed so synthetic samples work."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6:
        return not (addr.is_loopback or addr.is_link_local or addr.is_multicast
                    or addr.is_unspecified or addr.is_private and not str(addr).startswith("2001:db8"))
    return not any(addr in net for net in _NOT_ROUTABLE)


def find_urls(text: str) -> list[str]:
    return [m.group(0).rstrip(".,;:!?") for m in _URL.finditer(text or "")]


class _Collector(HTMLParser):
    """Collect visible text, anchor links (with their visible text) and form actions."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._href, self._buf = a["href"].strip(), []
        elif tag == "form" and a.get("action"):
            self.links.append(Link(a["action"].strip(), "", "html-form"))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.links.append(Link(self._href, " ".join("".join(self._buf).split()), "html-a"))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


def _text_of(part) -> str:
    try:
        return str(part.get_content())
    except Exception:  # unknown charset, broken encoding
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace")


def _received_ips(msg) -> list[str]:
    ips: list[str] = []
    for header in reversed(msg.get_all("Received", []) or []):  # bottom of the chain = earliest hop
        text = str(header)
        for candidate in _IPV4.findall(text) + _IPV6.findall(text):
            if is_routable(candidate) and candidate not in ips:
                ips.append(candidate)
    return ips


def _auth(msg) -> dict[str, str]:
    found: dict[str, str] = {}
    for header in msg.get_all("Authentication-Results", []) or []:
        for mech, result in _AUTH.findall(str(header)):
            found.setdefault(mech.lower(), result.lower())
    if "spf" not in found:
        spf = str(msg.get("Received-SPF", "")).strip().split(" ")[0].lower()
        if spf in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
            found["spf"] = spf
    return found


def parse_eml(path: Path) -> ParsedEmail:
    raw = Path(path).read_bytes()
    outer = BytesParser(policy=policy.default).parsebytes(raw)

    msg, reported_by = outer, ""
    for part in outer.walk():  # a reported email usually arrives as an attached message/rfc822
        if part.get_content_type() == "message/rfc822":
            inner = part.get_payload()
            if inner and hasattr(inner[0], "get"):
                msg, reported_by = inner[0], parseaddr(str(outer.get("From", "")))[1]
                break

    texts: list[str] = []
    links: list[Link] = []
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype, filename, disposition = part.get_content_type(), part.get_filename(), part.get_content_disposition()
        if filename or disposition == "attachment":
            if disposition == "inline" and ctype.startswith("image/"):
                continue
            data = part.get_payload(decode=True) or b""
            name = filename or "(unnamed)"
            info = inspect_html(data) if is_html_like(name, ctype) else None
            attachments.append(Attachment(
                name, ctype, len(data), hashlib.sha256(data).hexdigest(),
                has_password_field=bool(info and info.has_password_field),
                obfuscation=tuple(info.obfuscation) if info else (),
                link_count=len(info.links) if info else 0))
            if info:
                links.extend(info.links)
        elif ctype == "text/plain":
            body = _text_of(part)
            texts.append(body)
            links.extend(Link(u, "", "text") for u in find_urls(body))
        elif ctype == "text/html":
            collector = _Collector()
            collector.feed(_text_of(part))
            texts.append(" ".join("".join(collector.text).split()))
            links.extend(collector.links)

    try:
        date = parsedate_to_datetime(str(msg.get("Date", ""))) if msg.get("Date") else None
    except (TypeError, ValueError):
        date = None

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    return ParsedEmail(
        path=str(path), raw_sha256=hashlib.sha256(raw).hexdigest(),
        message_id=str(msg.get("Message-ID", "")).strip(), subject=str(msg.get("Subject", "")).strip(),
        date=date, from_name=from_name.strip(), from_addr=from_addr.strip().lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].strip().lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].strip().lower(),
        to=[a.lower() for _, a in getaddresses([str(h) for h in (msg.get_all("To", []) or [])]) if a],
        auth=_auth(msg), received_ips=_received_ips(msg), body_text="\n".join(texts),
        links=links, attachments=attachments, reported_by=reported_by.lower(),
    )
