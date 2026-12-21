from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    has_password_field: bool = False          # HTML attachment with a password input (offline phishing page)
    obfuscation: tuple[str, ...] = ()         # script techniques seen in an HTML attachment
    link_count: int = 0                       # links found inside an HTML attachment


@dataclass(frozen=True)
class Link:
    url: str
    text: str = ""
    source: str = "text"  # html-a | html-form | text


@dataclass
class ParsedEmail:
    path: str
    raw_sha256: str
    message_id: str
    subject: str
    date: datetime | None
    from_name: str
    from_addr: str
    reply_to: str
    return_path: str
    to: list[str]
    auth: dict[str, str]
    received_ips: list[str]
    body_text: str
    links: list[Link]
    attachments: list[Attachment]
    reported_by: str = ""

    @property
    def from_domain(self) -> str:
        return self.from_addr.rsplit("@", 1)[-1].lower() if "@" in self.from_addr else ""


@dataclass
class Indicators:
    urls: list[str] = field(default_factory=list)          # ordered by how suspicious they look
    domains: list[str] = field(default_factory=list)       # hostnames to look up
    ips: list[str] = field(default_factory=list)
    files: list[Attachment] = field(default_factory=list)
    allowlisted: list[str] = field(default_factory=list)   # URL hosts skipped by the allowlist
    withheld_urls: list[str] = field(default_factory=list)  # URLs that embed a recipient address: never sent to third parties

    @property
    def lookup_urls(self) -> list[str]:
        return [u for u in self.urls if u not in self.withheld_urls]


@dataclass
class Signal:
    id: str
    family: str
    points: int
    evidence: list[str]
    category: str = "email"   # email | intel
    force_malicious: bool = False


@dataclass
class IntelResult:
    provider: str
    kind: str          # url | domain | ip | file
    indicator: str
    status: str        # ok | not_found | error | rate_limited | disabled
    level: str = "unknown"   # malicious | suspicious | clean | unknown
    stats: dict = field(default_factory=dict)
    detail: str = ""


@dataclass
class Assessment:
    score: int
    verdict: str                  # malicious | suspicious | likely-benign
    confidence: str               # high | medium | low
    reasons: list[Signal]
    intel_used: bool
    intel_complete: bool
    priority: str                 # P1 | P2 | P3
    due: str                      # ISO 8601, UTC
    sla_hours: int
    actions: list[str]


@dataclass
class Case:
    case_id: str
    parsed: ParsedEmail
    indicators: Indicators
    intel: list[IntelResult]
    assessment: Assessment
    campaign: str | None = None
    attack: list[dict] = field(default_factory=list)
