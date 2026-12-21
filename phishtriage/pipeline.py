"""Orchestrates one triage run: parse, extract, analyse, enrich, assess, group, write."""
from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from .analysis import email_signals
from .attack import layer_json, map_techniques
from .config import Settings
from .enrich.base import Enricher
from .extract import build_indicators, is_shortener, url_host
from .models import Case
from .parser import parse_eml
from .report import render_case_json, render_case_md, render_queue_md
from .scoring import assess
from .util import registered_domain

MAX_FILE_BYTES = 25 * 1024 * 1024     # larger files are refused, not parsed


class TriageResult(NamedTuple):
    cases: list
    duplicates: list
    campaigns: list
    failures: list   # (path, reason) for files that could not be analysed


FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com",
            "proton.me", "protonmail.com", "freemail.test"}


def collect_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        path = Path(path)
        files += sorted(path.rglob("*.eml")) if path.is_dir() else [path]
    return files


def case_id(message_id: str, raw_sha256: str) -> str:
    """Stable per message: the same email reported twice (or by two people) maps to one case."""
    return "PT-" + hashlib.sha256((message_id or raw_sha256).encode()).hexdigest()[:10].upper()


def triage(files: list[Path], settings: Settings, enricher: Enricher, now: datetime) -> TriageResult:
    cases: list[Case] = []
    duplicates: list[tuple[str, str]] = []
    failures: list[tuple[str, str]] = []
    seen: set[str] = set()
    for file in files:
        try:
            if Path(file).stat().st_size > MAX_FILE_BYTES:
                failures.append((str(file), f"refused: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB"))
                continue
            parsed = parse_eml(file)
        except Exception as exc:  # one hostile or broken file must not stop the batch or hide the others
            failures.append((str(file), f"could not be parsed ({type(exc).__name__})"))
            continue
        cid = case_id(parsed.message_id, parsed.raw_sha256)
        if cid in seen:
            duplicates.append((cid, str(file)))
            continue
        seen.add(cid)
        indicators = build_indicators(parsed, settings)
        signals = email_signals(parsed, indicators, settings)
        intel = enricher.enrich(indicators)
        assessment = assess(signals, intel, settings, now)
        techniques = map_techniques({s.id for s in assessment.reasons}, bool(indicators.urls), assessment.verdict, settings)
        cases.append(Case(cid, parsed, indicators, intel, assessment, attack=techniques))
    return TriageResult(cases, duplicates, detect_campaigns(cases, settings), failures)


def _keys(case: Case, settings: Settings) -> set[str]:
    if case.assessment.verdict == "likely-benign":
        return set()
    keys = set()
    sender = registered_domain(case.parsed.from_domain) if case.parsed.from_domain else ""
    if sender and sender not in FREEMAIL:
        keys.add(sender)
    for url in case.indicators.urls:
        host = url_host(url)
        if host and not is_shortener(host, settings):
            keys.add(registered_domain(host))
    return keys


def detect_campaigns(cases: list[Case], settings: Settings) -> list[dict]:
    """Group non-benign cases that share a sender or link domain: one campaign, one action."""
    parent = list(range(len(cases)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    keys = [_keys(c, settings) for c in cases]
    for i in range(len(cases)):
        for j in range(i + 1, len(cases)):
            if keys[i] & keys[j]:
                parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(len(cases)):
        groups.setdefault(find(i), []).append(i)
    campaigns = []
    for members in sorted((m for m in groups.values() if len(m) > 1), key=lambda m: m[0]):
        shared = sorted(set.intersection(*[keys[i] for i in members])) or sorted(set.union(*[keys[i] for i in members]))
        cid = f"CAMPAIGN-{len(campaigns) + 1}"
        for i in members:
            cases[i].campaign = cid
        campaigns.append({"id": cid, "cases": [cases[i].case_id for i in members], "keys": shared})
    return campaigns


def write_outputs(cases, duplicates, campaigns, settings: Settings, out: Path, formats: tuple[str, ...], now: datetime,
                  failures: list | None = None) -> None:
    (out / "cases").mkdir(parents=True, exist_ok=True)
    for case in cases:
        if "md" in formats:
            (out / "cases" / f"{case.case_id}.md").write_text(render_case_md(case), encoding="utf-8")
        if "json" in formats:
            (out / "cases" / f"{case.case_id}.json").write_text(render_case_json(case), encoding="utf-8")
    queue = render_queue_md(cases, campaigns, duplicates, settings.allowlist_warnings,
                            now.strftime("%Y-%m-%d %H:%M UTC"), failures or [])
    (out / "queue.md").write_text(queue, encoding="utf-8")
    if any(c.attack for c in cases):
        (out / "attack-layer.json").write_text(layer_json(cases, settings), encoding="utf-8")
