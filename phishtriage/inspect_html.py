"""Statically inspect an HTML or SVG attachment. The file is parsed as text only: nothing is rendered or run.

Phishing kits often ship as an HTML attachment: a fake login form that posts to the attacker, a redirect to a
credential page, or JavaScript that rebuilds a payload in the victim's browser ("HTML smuggling").
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .models import Link

MAX_INSPECT_BYTES = 1_000_000
_REFRESH_URL = re.compile(r"url\s*=\s*['\"]?\s*([^'\" >]+)", re.I)
_JS_REDIRECT = re.compile(r"(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.replace\(|\.assign\()?\s*=?\s*\(?\s*['\"](https?://[^'\"]+)['\"]", re.I)
# (substring to look for in the lower-cased script, label shown in the report)
OBFUSCATION_MARKERS = [("atob(", "atob"), ("unescape(", "unescape"), ("eval(", "eval"), ("fromcharcode", "fromCharCode"),
                       ("document.write(", "document.write"), ("new blob(", "Blob"), ("mssaveblob", "msSaveBlob"),
                       ("createobjecturl", "createObjectURL")]


@dataclass
class HtmlInfo:
    links: list[Link] = field(default_factory=list)
    has_password_field: bool = False
    obfuscation: list[str] = field(default_factory=list)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.password = False
        self.scripts: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._in_script = False

    @staticmethod
    def _web(url: str | None) -> str | None:
        url = (url or "").strip()
        return url if url.lower().startswith(("http://", "https://")) else None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): v for k, v in attrs}
        if tag == "a" and self._web(a.get("href") or a.get("xlink:href")):
            self._href, self._buf = self._web(a.get("href") or a.get("xlink:href")), []
        elif tag == "form" and self._web(a.get("action")):
            self.links.append(Link(self._web(a["action"]), "", "attachment-form"))
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.password = True
        elif tag in ("iframe", "script", "embed") and self._web(a.get("src")):
            self.links.append(Link(self._web(a["src"]), "", "attachment-src"))
        elif tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh":
            match = _REFRESH_URL.search(a.get("content") or "")
            if match and self._web(match.group(1)):
                self.links.append(Link(self._web(match.group(1)), "", "attachment-redirect"))
        if tag == "script":
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append(Link(self._href, " ".join("".join(self._buf).split()), "attachment-a"))
            self._href = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)
        elif self._href is not None:
            self._buf.append(data)


def is_html_like(filename: str, content_type: str) -> bool:
    name, ctype = filename.lower(), content_type.lower()
    return name.endswith((".html", ".htm", ".shtml", ".xhtml", ".svg")) or ctype in (
        "text/html", "application/xhtml+xml", "image/svg+xml")


def inspect_html(data: bytes) -> HtmlInfo:
    text = data[:MAX_INSPECT_BYTES].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:  # deliberately malformed markup must never stop triage
        pass
    script = "\n".join(collector.scripts)
    links = list(collector.links)
    for match in _JS_REDIRECT.finditer(script):
        links.append(Link(match.group(1), "", "attachment-redirect"))
    lowered = script.lower()
    found = [label for marker, label in OBFUSCATION_MARKERS if marker in lowered]
    return HtmlInfo(links, collector.password, found)
