"""Configuration: scoring weights, brands, allowlist (with owner and expiry), and API keys."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"


@dataclass(frozen=True)
class Brand:
    name: str
    terms: tuple[str, ...]
    domains: tuple[str, ...]
    labels: tuple[str, ...]


@dataclass(frozen=True)
class AllowEntry:
    domain: str
    owner: str
    reason: str
    expires: date


@dataclass
class Settings:
    thresholds: dict
    sla_hours: dict
    limits: dict
    tiers: dict
    weights: dict
    shorteners: set
    brands: list[Brand]
    allowlist: list[AllowEntry] = field(default_factory=list)
    allowlist_warnings: list[str] = field(default_factory=list)
    shared_infrastructure: tuple = ()
    attack_version: str = ""
    attack_techniques: dict = field(default_factory=dict)
    attack_rules: list = field(default_factory=list)

    def weight(self, rule_id: str) -> int:
        return int(self.weights[rule_id])

    def allowlisted(self, host: str) -> bool:
        host = host.lower().strip(".")
        return any(host == e.domain or host.endswith("." + e.domain) for e in self.allowlist)


def load_allowlist(path: Path, today: date) -> tuple[list[AllowEntry], list[str]]:
    """Reject unowned exceptions; ignore (and report) expired ones."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    active, warnings = [], []
    for raw in data.get("domains", []) or []:
        missing = [k for k in ("domain", "owner", "reason", "expires") if not raw.get(k)]
        if missing:
            raise ValueError(f"allowlist entry {raw.get('domain', '?')!r} is missing {missing}: "
                             "every exception needs an owner, a reason and an expiry date")
        expires = raw["expires"] if isinstance(raw["expires"], date) else date.fromisoformat(str(raw["expires"]))
        entry = AllowEntry(str(raw["domain"]).lower(), str(raw["owner"]), str(raw["reason"]), expires)
        if expires < today:
            warnings.append(f"allowlist entry for {entry.domain} expired on {expires} "
                            f"(owner: {entry.owner}); it no longer applies")
        else:
            active.append(entry)
    return active, warnings


def load_settings(today: date | None = None, config_dir: Path | None = None) -> Settings:
    config_dir = config_dir or CONFIG_DIR
    today = today or date.today()
    scoring = yaml.safe_load((config_dir / "scoring.yml").read_text(encoding="utf-8"))
    brands_raw = yaml.safe_load((config_dir / "brands.yml").read_text(encoding="utf-8"))["brands"]
    brands = [Brand(b["name"], tuple(t.lower() for t in b["terms"]), tuple(d.lower() for d in b["domains"]),
                    tuple(label.lower() for label in b["labels"])) for b in brands_raw]
    allow, warnings = load_allowlist(config_dir / "allowlist.yml", today)
    attack = yaml.safe_load((config_dir / "attack_mapping.yml").read_text(encoding="utf-8"))
    return Settings(
        thresholds=scoring["thresholds"], sla_hours=scoring["sla_hours"], limits=scoring["limits"],
        tiers=scoring["tiers"], weights=scoring["weights"],
        shorteners={s.lower() for s in scoring["shorteners"]}, brands=brands,
        allowlist=allow, allowlist_warnings=warnings,
        shared_infrastructure=tuple(d.lower() for d in scoring.get("shared_infrastructure", [])),
        attack_version=str(attack["attack_version"]), attack_techniques=attack["techniques"], attack_rules=attack["rules"],
    )


# --------------------------------------------------------------------------- secrets
def load_dotenv(path: Path | None = None) -> None:
    """Minimal .env reader. Real environment variables win over the file."""
    path = path or ROOT / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Secrets:
    virustotal: str = ""
    urlscan: str = ""
    abuseipdb: str = ""

    @classmethod
    def from_env(cls) -> "Secrets":
        return cls(os.environ.get("VT_API_KEY", ""), os.environ.get("URLSCAN_API_KEY", ""),
                   os.environ.get("ABUSEIPDB_API_KEY", ""))

    def values(self) -> list[str]:
        return [v for v in (self.virustotal, self.urlscan, self.abuseipdb) if v]
