"""Small, dependency-free helpers: defanging, domains, edit distance, secret redaction."""
from __future__ import annotations

import re

# Public-suffix handling is deliberately tiny: enough for UK and common two-level suffixes.
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "co.in", "co.jp",
}

_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a"})


def defang(value: str) -> str:
    """Make a URL, domain, IP or address unclickable: hxxps://evil[.]test"""
    value = re.sub(r"(?i)^http(s?)://", r"hxxp\1://", value)
    return value.replace(".", "[.]")


def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def domain_matches(host: str, legit: str) -> bool:
    """True for the domain itself or a true subdomain of it (never a suffix look-alike)."""
    host, legit = host.lower().strip("."), legit.lower().strip(".")
    return host == legit or host.endswith("." + legit)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalise_label(label: str) -> str:
    """Fold common look-alike characters so micr0soft and microsoft compare equal."""
    return label.lower().translate(_CONFUSABLES).replace("rn", "m").replace("vv", "w")


def redact(text: str, secrets: list[str]) -> str:
    """Remove any known secret from text before it is printed or stored."""
    for secret in secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "***")
    return text


_MD_SPECIAL = re.compile(r"([\\`*_\[\]()<>|#!~])")


def clean_cell(text: str, limit: int = 120) -> str:
    """Make attacker-controlled text safe to print in a markdown report.

    It removes control characters, shortens, defangs any URL, and escapes markdown so a subject line such as
    "[click here](https://evil.test)" or "<img src=x>" cannot turn into a live link or tag in a preview.
    The defanged form "[.]" is kept readable.
    """
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text or "").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = re.sub(r"(?i)https?://\S+", lambda m: defang(m.group(0)), text)
    return _MD_SPECIAL.sub(r"\\\1", text.replace("[.]", "\x00")).replace("\x00", "[.]")
