from __future__ import annotations

import json
import re
import shutil
from datetime import timedelta

import pytest

from phishtriage import cli
from phishtriage.config import ROOT
from phishtriage.enrich.base import Cache, Enricher, FixtureProvider
from phishtriage.extract import build_indicators
from phishtriage.models import IntelResult, Signal
from phishtriage.parser import parse_eml
from phishtriage.pipeline import collect_files, triage, write_outputs
from phishtriage.scoring import assess, intel_signals
from tests.conftest import NOW


def sig(points, id="X", force=False):
    return Signal(id, id, points, ["e"], force_malicious=force)


def vt(kind, malicious, suspicious=0, indicator="x"):
    return IntelResult("virustotal", kind, indicator, "ok", "malicious" if malicious else "clean",
                       {"malicious": malicious, "suspicious": suspicious}, f"{malicious} engines")


# ------------------------------------------------------------------ scoring
@pytest.mark.parametrize("points,verdict,priority,hours", [
    (0, "likely-benign", "P3", 72), (19, "likely-benign", "P3", 72), (20, "suspicious", "P2", 24),
    (69, "suspicious", "P2", 24), (70, "malicious", "P1", 4), (400, "malicious", "P1", 4)])
def test_thresholds_priority_and_sla(points, verdict, priority, hours, settings):
    a = assess([sig(points)] if points else [], [], settings, NOW)
    assert (a.verdict, a.priority, a.sla_hours) == (verdict, priority, hours)
    assert a.score == min(points, 100)
    assert a.due == (NOW + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_only_the_highest_tier_per_provider_counts(settings):
    signals = intel_signals([vt("url", 14, indicator="a"), vt("url", 1, indicator="b"), vt("url", 0, 2, indicator="c")], settings)
    assert [(s.id, s.points) for s in signals] == [("INTEL_VT_URL_HIGH", 40)]
    assert len(signals[0].evidence) == 1


def test_strong_file_detection_forces_malicious_even_with_a_low_score(settings):
    a = assess([], [vt("file", 12)], settings, NOW)
    assert a.verdict == "malicious" and a.confidence == "high" and a.score >= 70
    weaker = assess([], [vt("file", 7)], settings, NOW)   # 50 points: suspicious, not forced
    assert weaker.verdict == "suspicious"


def test_only_successful_lookups_score(settings):
    failed = IntelResult("virustotal", "url", "x", "rate_limited", "malicious", {"malicious": 50})
    assert intel_signals([failed], settings) == []


def test_intel_completeness_flags(settings):
    ok = IntelResult("virustotal", "url", "x", "not_found")
    limited = IntelResult("virustotal", "url", "y", "rate_limited")
    assert assess([], [ok], settings, NOW).intel_complete
    assert not assess([], [ok, limited], settings, NOW).intel_complete
    assert not assess([], [], settings, NOW).intel_complete


# ------------------------------------------------------------------ pipeline over the samples
def run_samples(settings, mode, samples):
    providers = [] if mode == "none" else cli.build_demo_providers()
    return tuple(triage(collect_files([samples]), settings, Enricher(providers, settings.limits, Cache(None)), NOW)[:3])


def verdicts(cases):
    return {c.parsed.subject: (c.assessment.verdict, c.assessment.score) for c in cases}


def test_email_signals_alone_triage_the_samples(settings, samples):
    cases, duplicates, campaigns = run_samples(settings, "none", samples)
    v = verdicts(cases)
    assert v["Our autumn range is here"][0] == "likely-benign"
    assert v["New sign-in to your Microsoft account"][0] == "likely-benign"
    assert v["Action required: your password expires in 24 hours"] == ("malicious", 100)
    assert v["You are due a tax refund"] == ("suspicious", 53)
    assert v["Invoice 8841"] == ("suspicious", 60)
    assert v["Your statement"] == ("suspicious", 35)
    assert v["Quick favour"] == ("suspicious", 38)
    assert duplicates == [] and len(cases) == 10


def test_threat_intel_changes_the_outcome_for_attachments(settings, samples):
    cases, _, _ = run_samples(settings, "demo", samples)
    v = verdicts(cases)
    assert v["Invoice 8841"] == ("malicious", 100)              # forced by a 12-engine file detection (raw 113, capped)
    assert v["Updated contract for signature"] == ("malicious", 88)
    assert v["Quick favour"] == ("suspicious", 38)              # nothing to look up: unchanged


def test_campaigns_group_reports_that_share_infrastructure(settings, samples):
    cases, _, campaigns = run_samples(settings, "demo", samples)
    assert len(campaigns) == 1 and campaigns[0]["keys"] == ["micros0ft-support.test"]
    grouped = {c.parsed.subject for c in cases if c.campaign}
    assert grouped == {"Action required: your password expires in 24 hours", "Final notice: confirm your identity"}


def test_exact_and_same_message_id_duplicates_are_skipped(settings, samples, tmp_path):
    shutil.copy(samples / "02_credential_phish_microsoft.eml", tmp_path / "a.eml")
    shutil.copy(samples / "02_credential_phish_microsoft.eml", tmp_path / "b.eml")
    forwarded = (samples / "02_credential_phish_microsoft.eml").read_text().replace("alice@example-corp.test", "zed@example-corp.test")
    (tmp_path / "c.eml").write_text(forwarded)   # different bytes, same Message-ID
    cases, duplicates, *_ = triage(collect_files([tmp_path]), settings, Enricher([], settings.limits), NOW)
    assert len(cases) == 1 and len(duplicates) == 2


def test_reports_defang_every_indicator(settings, samples, tmp_path):
    cases, duplicates, campaigns = run_samples(settings, "demo", samples)
    write_outputs(cases, duplicates, campaigns, settings, tmp_path, ("md", "json"), NOW)
    for path in [*tmp_path.glob("cases/*.md"), tmp_path / "queue.md"]:
        text = path.read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^\s)>`]+", text)
        assert all(u.startswith("https://attack.mitre.org/techniques/") for u in urls), (path, urls)   # docs links only
        assert not re.search(r"[A-Za-z0-9-]\.test\b", text), path
        assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text), path


def test_outputs_are_deterministic_and_machine_readable(settings, samples, tmp_path):
    cases, duplicates, campaigns = run_samples(settings, "demo", samples)
    for name in ("one", "two"):
        write_outputs(cases, duplicates, campaigns, settings, tmp_path / name, ("md", "json"), NOW)
    one, two = tmp_path / "one", tmp_path / "two"
    assert (one / "queue.md").read_bytes() == (two / "queue.md").read_bytes()
    first = next((one / "cases").glob("*.json"))
    data = json.loads(first.read_text())
    assert {"case_id", "verdict", "score", "priority", "due", "signals", "indicators", "intel", "actions"} <= set(data)
    queue = (one / "queue.md").read_text()
    assert queue.index("| P1 |") < queue.index("| P2 |") < queue.index("| P3 |")


def test_demo_fixtures_match_what_the_samples_actually_contain(settings, samples):
    seen = {"url": set(), "domain": set(), "ip": set(), "file": set()}
    for path in collect_files([samples]):
        ind = build_indicators(parse_eml(path), settings)
        seen["url"].update(ind.urls)
        seen["domain"].update(ind.domains)
        seen["ip"].update(ind.ips)
        seen["file"].update(f.sha256 for f in ind.files)
    for entry in json.loads((samples / "demo_intel.json").read_text()):
        assert entry["indicator"] in seen[entry["kind"]], entry


# ------------------------------------------------------------------ CLI
def test_cli_demo_run_writes_the_queue(samples, tmp_path, capsys):
    code = cli.main(["triage", str(samples), "--mode", "demo", "--out", str(tmp_path), "--now", "2026-11-13T09:00:00Z"])
    out = capsys.readouterr().out
    assert code == 0 and (tmp_path / "queue.md").exists() and "10 cases, 1 campaigns" in out


def test_cli_live_mode_without_keys_fails_safely(samples, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_dotenv", lambda *a, **k: None)
    for name in ("VT_API_KEY", "URLSCAN_API_KEY", "ABUSEIPDB_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    assert cli.main(["triage", str(samples), "--mode", "live", "--out", str(tmp_path)]) == 2
    assert "No API keys found" in capsys.readouterr().err


def test_check_keys_reports_status_without_ever_printing_a_key(monkeypatch, capsys):
    secret = "SUPERSECRETKEY1234567890"
    monkeypatch.setattr(cli, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setenv("VT_API_KEY", secret)
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", secret)

    class Fake:
        def __init__(self, name, status, detail):
            self.name, self.kinds, self.status, self.detail = name, frozenset(), status, detail

        def lookup(self, kind, indicator):
            return IntelResult(self.name, kind, indicator, self.status, detail=self.detail)

    monkeypatch.setattr(cli, "build_live_providers", lambda *a, **k: (
        [Fake("virustotal", "ok", ""), Fake("abuseipdb", "error", f"authentication failed {secret}")], ["URLSCAN_API_KEY"]))
    assert cli.main(["check-keys"]) == 1
    out = capsys.readouterr().out
    assert secret not in out
    assert "virustotal" in out and "OK" in out and "MISSING" in out and "FAILED" in out
