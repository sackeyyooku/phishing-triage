"""Regression tests for problems the first live run exposed."""
from __future__ import annotations

from phishtriage.enrich.base import Cache, Enricher
from phishtriage.enrich.providers import MALICIOUS_MIN_ENGINES, VirusTotal
from phishtriage.models import Indicators, IntelResult, Signal
from phishtriage.pipeline import collect_files, triage
from phishtriage.report import render_case_md
from phishtriage.scoring import assess, intel_signals
from tests.conftest import NOW
from tests.test_enrichment import FakeHttp, FakeLimiter, HttpResponse, vt_body


def vt_lookup(body_status, body=None, kind="url"):
    return VirusTotal("KEY-0123456789", FakeHttp(HttpResponse(body_status, body)), FakeLimiter()).lookup(kind, "x")


def test_a_rejected_indicator_is_invalid_not_a_failure(settings):
    result = vt_lookup(400, None, "domain")            # live run: VirusTotal returned 400 for a .test hostname
    assert result.status == "invalid" and "invalid indicator" in result.detail
    assert assess([], [result], settings, NOW).intel_complete


def test_one_or_two_engine_hits_are_suspicious_not_malicious(settings):
    for hits, level in [(1, "suspicious"), (2, "suspicious"), (MALICIOUS_MIN_ENGINES, "malicious")]:
        assert vt_lookup(200, vt_body(malicious=hits)).level == level
    two = vt_lookup(200, vt_body(malicious=2))
    assert [s.id for s in intel_signals([two], settings)] == ["INTEL_VT_URL_LOW"]   # still scored, at the low tier


def test_invalid_answers_are_cached():
    class Provider:
        name, kinds, calls = "virustotal", frozenset({"domain"}), 0

        def lookup(self, kind, indicator):
            Provider.calls += 1
            return IntelResult("virustotal", kind, indicator, "invalid", detail="x")

    enricher = Enricher([Provider()], {"max_urls": 0, "max_domains": 3, "max_files": 0, "max_ips": 0}, Cache(None))
    ind = Indicators(domains=["a.test"])
    enricher.enrich(ind)
    enricher.enrich(ind)
    assert Provider.calls == 1


def sig(points, n=1):
    return [Signal(f"R{i}", f"R{i}", points // n, ["e"]) for i in range(n)]


def test_confidence_describes_certainty_of_the_verdict(settings):
    clean = IntelResult("virustotal", "url", "u", "ok", "clean", {"malicious": 0}, "0 of 90")
    assert assess([], [clean], settings, NOW).confidence == "high"          # no signals, clean intel
    assert assess([], [], settings, NOW).confidence == "medium"             # no signals, nothing looked up
    assert assess(sig(40, 2), [], settings, NOW).confidence == "low"        # suspicious on two weak signals alone
    assert assess(sig(40, 3), [], settings, NOW).confidence == "medium"
    assert assess(sig(90, 5), [], settings, NOW).confidence == "high"


def test_report_mentions_the_cap_only_when_it_applied(settings, samples):
    cases, _, _ = triage(collect_files([samples]), settings, Enricher([], settings.limits), NOW)
    by_subject = {c.parsed.subject: render_case_md(c) for c in cases}
    assert "capped at 100" in by_subject["Action required: your password expires in 24 hours"]
    assert "Total 53 points." in by_subject["You are due a tax refund"]
    assert "capped" not in by_subject["You are due a tax refund"]
