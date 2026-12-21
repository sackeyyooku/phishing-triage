"""Command line: triage a folder of .eml files, or check that your API keys work."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .config import ROOT, Secrets, load_dotenv, load_settings
from .enrich.base import Cache, Enricher, FixtureProvider, Http, RateLimiter
from .enrich.providers import AbuseIPDB, UrlScan, VirusTotal
from .pipeline import collect_files, triage, write_outputs
from .util import redact

DEMO_INTEL = ROOT / "samples" / "demo_intel.json"


def parse_now(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc).replace(microsecond=0)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def build_live_providers(secrets: Secrets, vt_rate: float, http: Http | None = None):
    http = http or Http()
    providers, missing = [], []
    if secrets.virustotal:
        providers.append(VirusTotal(secrets.virustotal, http, RateLimiter(vt_rate)))
    else:
        missing.append("VT_API_KEY")
    if secrets.urlscan:
        providers.append(UrlScan(secrets.urlscan, http, RateLimiter(30)))
    else:
        missing.append("URLSCAN_API_KEY")
    if secrets.abuseipdb:
        providers.append(AbuseIPDB(secrets.abuseipdb, http, RateLimiter(30)))
    else:
        missing.append("ABUSEIPDB_API_KEY")
    return providers, missing


def build_demo_providers():
    entries = json.loads(DEMO_INTEL.read_text(encoding="utf-8"))
    return [FixtureProvider("virustotal", {"url", "file"}, entries),
            FixtureProvider("urlscan", {"domain"}, entries),
            FixtureProvider("abuseipdb", {"ip"}, entries)]


def cmd_check_keys(args) -> int:
    load_dotenv()
    secrets = Secrets.from_env()
    import os
    providers, missing = build_live_providers(secrets, float(os.environ.get("VT_RATE_PER_MIN", "4")))
    probes = {"virustotal": ("domain", "example.com"), "urlscan": ("domain", "example.com"), "abuseipdb": ("ip", "8.8.8.8")}
    for name in ("virustotal", "urlscan", "abuseipdb"):
        provider = next((p for p in providers if p.name == name), None)
        if provider is None:
            print(f"{name:10s} MISSING  (set {dict(virustotal='VT_API_KEY', urlscan='URLSCAN_API_KEY', abuseipdb='ABUSEIPDB_API_KEY')[name]} in .env)")
            continue
        try:
            result = provider.lookup(*probes[name])
        except Exception as exc:
            print(f"{name:10s} FAILED   ({type(exc).__name__})")
            continue
        if result.status in ("ok", "not_found"):
            print(f"{name:10s} OK")
        elif result.status == "rate_limited":
            print(f"{name:10s} OK       (key accepted, but the rate or quota limit is reached right now)")
        else:
            print(f"{name:10s} FAILED   ({redact(result.detail, secrets.values())})")
    return 0 if not missing else 1


def cmd_triage(args) -> int:
    import os

    load_dotenv()
    now = parse_now(args.now)
    settings = load_settings(now.date())
    secrets = Secrets.from_env()

    if args.mode == "demo":
        providers, cache = build_demo_providers(), Cache(None)
    elif args.mode == "none":
        providers, cache = [], Cache(None)
    else:
        providers, missing = build_live_providers(secrets, float(os.environ.get("VT_RATE_PER_MIN", "4")))
        if not providers:
            print("No API keys found. Copy .env.example to .env and add your keys, or use --mode demo.", file=sys.stderr)
            return 2
        for name in missing:
            print(f"warning: {name} not set; that provider is skipped", file=sys.stderr)
        cache = Cache(ROOT / ".cache" / "enrichment.sqlite")

    files = collect_files([Path(p) for p in args.paths])
    if not files:
        print("No .eml files found.", file=sys.stderr)
        return 2
    enricher = Enricher(providers, settings.limits, cache)
    cases, duplicates, campaigns, failures = triage(files, settings, enricher, now)
    out = Path(args.out)
    write_outputs(cases, duplicates, campaigns, settings, out, tuple(args.formats.split(",")), now, failures)

    order = sorted(cases, key=lambda c: (c.assessment.priority, -c.assessment.score, c.assessment.due, c.case_id))
    print(f"{'PRI':3s} {'CASE':14s} {'VERDICT':14s} {'SCORE':>5s}  SUBJECT")
    for c in order:
        a = c.assessment
        print(f"{a.priority:3s} {c.case_id:14s} {a.verdict:14s} {a.score:5d}  {c.parsed.subject[:60]}")
    print(f"\n{len(cases)} cases, {len(campaigns)} campaigns, {len(duplicates)} duplicates skipped -> {out}/queue.md")
    for path, reason in failures:
        print(f"could not analyse {path}: {reason}", file=sys.stderr)
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishtriage", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    t = sub.add_parser("triage", help="triage .eml files into cases and a queue")
    t.add_argument("paths", nargs="*", default=["inbox"], help=".eml files or folders (default: inbox)")
    t.add_argument("--mode", choices=["demo", "none", "live"], default="demo",
                   help="demo: recorded synthetic intel; none: email signals only; live: real API lookups")
    t.add_argument("--out", default="cases", help="output folder (default: cases)")
    t.add_argument("--formats", default="md,json", help="comma list of md,json")
    t.add_argument("--now", help="fixed ISO timestamp for reproducible output, e.g. 2026-11-13T09:00:00Z")
    t.set_defaults(func=cmd_triage)
    k = sub.add_parser("check-keys", help="verify your API keys with one harmless lookup each")
    k.set_defaults(func=cmd_check_keys)
    args = parser.parse_args(argv)
    return args.func(args)
