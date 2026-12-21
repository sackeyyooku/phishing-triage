"""Enrichment plumbing: HTTP wrapper, rate limiting, caching, and the Enricher that plans lookups."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import NamedTuple, Protocol

from ..models import IntelResult, Indicators


class TransportError(Exception):
    """Network failure. The message never contains URLs, headers or keys."""


class HttpResponse(NamedTuple):
    status: int
    data: dict | None


class Http:
    """Thin requests wrapper that cannot leak secrets through exception text."""

    def __init__(self, timeout: int = 15, session=None) -> None:
        import requests

        self._requests = requests
        self.session = session or requests.Session()
        self.timeout = timeout

    def get(self, url: str, headers: dict | None = None, params: dict | None = None) -> HttpResponse:
        try:
            response = self.session.get(url, headers=headers, params=params, timeout=self.timeout)
        except self._requests.RequestException as exc:
            raise TransportError(type(exc).__name__) from None
        try:
            data = response.json()
        except ValueError:
            data = None
        return HttpResponse(response.status_code, data if isinstance(data, dict) else None)


class RateLimiter:
    """Spaces calls evenly: N per minute means one call every 60/N seconds."""

    def __init__(self, per_minute: float, clock=time.monotonic, sleep=time.sleep) -> None:
        self.interval = 60.0 / per_minute if per_minute > 0 else 0.0
        self.clock, self.sleep, self._next = clock, sleep, 0.0

    def wait(self) -> None:
        now = self.clock()
        start = max(now, self._next)
        if start > now:
            self.sleep(start - now)
        self._next = start + self.interval


class Cache:
    """Remembers lookups so repeated reports of the same indicator cost no quota."""

    def __init__(self, path: Path | None = None, ttl: int = 86400, clock=time.time) -> None:
        self.ttl, self.clock = ttl, clock
        self._mem: dict[str, tuple[float, str]] = {}
        self._db = None
        if path is not None:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(path))
            self._db.execute("CREATE TABLE IF NOT EXISTS intel (key TEXT PRIMARY KEY, ts REAL, value TEXT)")

    def get(self, key: str) -> dict | None:
        if self._db is not None:
            row = self._db.execute("SELECT ts, value FROM intel WHERE key = ?", (key,)).fetchone()
        else:
            row = self._mem.get(key)
        if not row or self.clock() - row[0] > self.ttl:
            return None
        return json.loads(row[1])

    def set(self, key: str, value: dict) -> None:
        payload = json.dumps(value)
        if self._db is not None:
            self._db.execute("INSERT OR REPLACE INTO intel VALUES (?, ?, ?)", (key, self.clock(), payload))
            self._db.commit()
        else:
            self._mem[key] = (self.clock(), payload)


class Provider(Protocol):
    name: str
    kinds: frozenset

    def lookup(self, kind: str, indicator: str) -> IntelResult: ...


class FixtureProvider:
    """Serves recorded (synthetic) results so the whole pipeline runs offline and reproducibly."""

    def __init__(self, name: str, kinds: set[str], entries: list[dict]) -> None:
        self.name, self.kinds = name, frozenset(kinds)
        self._by_key = {(e["kind"], e["indicator"]): e for e in entries if e["provider"] == name}

    def lookup(self, kind: str, indicator: str) -> IntelResult:
        entry = self._by_key.get((kind, indicator))
        if not entry:
            return IntelResult(self.name, kind, indicator, "not_found", detail="no record")
        return IntelResult(self.name, kind, indicator, "ok", entry["level"], entry.get("stats", {}), entry.get("detail", ""))


class Enricher:
    """Plans a bounded set of lookups per email, uses the cache, and stops using a provider once it rate-limits."""

    def __init__(self, providers: list, limits: dict, cache: Cache | None = None) -> None:
        self.providers, self.limits = providers, limits
        self.cache = cache or Cache(None)
        self.disabled: set[str] = set()

    def plan(self, ind: Indicators) -> list[tuple[str, str]]:
        lim = self.limits
        return (
            [("url", u) for u in ind.lookup_urls[: lim["max_urls"]]]
            + [("domain", d) for d in ind.domains[: lim["max_domains"]]]
            + [("file", f.sha256) for f in ind.files[: lim["max_files"]]]
            + [("ip", ip) for ip in ind.ips[: lim["max_ips"]]]
        )

    def enrich(self, ind: Indicators) -> list[IntelResult]:
        results: list[IntelResult] = []
        for kind, indicator in self.plan(ind):
            for provider in self.providers:
                if kind in provider.kinds:
                    results.append(self._lookup(provider, kind, indicator))
        return results

    def _lookup(self, provider, kind: str, indicator: str) -> IntelResult:
        if provider.name in self.disabled:
            return IntelResult(provider.name, kind, indicator, "disabled", detail="provider rate-limited earlier in this run")
        key = f"{provider.name}|{kind}|{hashlib.sha256(indicator.encode()).hexdigest()}"
        cached = self.cache.get(key)
        if cached:
            return IntelResult(provider.name, kind, indicator, **cached)
        try:
            result = provider.lookup(kind, indicator)
        except TransportError as exc:
            return IntelResult(provider.name, kind, indicator, "error", detail=f"network error ({exc})")
        except Exception as exc:  # a provider bug must not abort triage; never echo the message (it could hold secrets)
            return IntelResult(provider.name, kind, indicator, "error", detail=f"provider failure ({type(exc).__name__})")
        if result.status == "rate_limited":
            self.disabled.add(provider.name)
        if result.status in ("ok", "not_found", "invalid"):
            self.cache.set(key, {"status": result.status, "level": result.level, "stats": result.stats, "detail": result.detail})
        return result
