from __future__ import annotations

import base64

import pytest
import requests

from phishtriage.enrich.base import Cache, Enricher, FixtureProvider, Http, HttpResponse, RateLimiter, TransportError
from phishtriage.enrich.providers import AbuseIPDB, UrlScan, VirusTotal
from phishtriage.models import Attachment, Indicators, IntelResult

KEY = "SECRET-KEY-0123456789"


class FakeHttp:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, headers=None, params=None):
        self.calls.append((url, headers, params))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeLimiter:
    def __init__(self):
        self.waits = 0

    def wait(self):
        self.waits += 1


def vt_body(malicious=0, suspicious=0, harmless=60, label=None):
    attrs = {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": 5}}
    if label:
        attrs["popular_threat_classification"] = {"suggested_threat_label": label}
    return {"data": {"attributes": attrs}}


# ------------------------------------------------------------------ VirusTotal
def test_virustotal_url_lookup_uses_url_id_and_key_header():
    http, limiter = FakeHttp(HttpResponse(200, vt_body(malicious=14))), FakeLimiter()
    result = VirusTotal(KEY, http, limiter).lookup("url", "https://evil.test/a?b=c")
    url, headers, _ = http.calls[0]
    expected_id = base64.urlsafe_b64encode(b"https://evil.test/a?b=c").decode().rstrip("=")
    assert url.endswith(f"/urls/{expected_id}") and "=" not in expected_id
    assert headers == {"x-apikey": KEY} and limiter.waits == 1
    assert (result.status, result.level, result.stats["malicious"]) == ("ok", "malicious", 14)


def test_virustotal_file_threat_label_and_clean_level():
    r = VirusTotal(KEY, FakeHttp(HttpResponse(200, vt_body(malicious=7, label="trojan.x"))), FakeLimiter()).lookup("file", "ab" * 32)
    assert r.stats["threat_label"] == "trojan.x"
    clean = VirusTotal(KEY, FakeHttp(HttpResponse(200, vt_body())), FakeLimiter()).lookup("domain", "example.com")
    assert clean.level == "clean"


@pytest.mark.parametrize("status,expected", [(404, "not_found"), (429, "rate_limited"), (401, "error"),
                                             (403, "error"), (500, "error")])
def test_virustotal_status_handling(status, expected):
    result = VirusTotal(KEY, FakeHttp(HttpResponse(status, None)), FakeLimiter()).lookup("url", "https://a.test")
    assert result.status == expected


def test_virustotal_unexpected_shape_is_an_error_not_a_crash():
    result = VirusTotal(KEY, FakeHttp(HttpResponse(200, {"oops": 1})), FakeLimiter()).lookup("url", "https://a.test")
    assert result.status == "error"


# ------------------------------------------------------------------ urlscan
def test_urlscan_reads_inline_verdicts_without_extra_calls():
    body = {"results": [{"_id": "1", "verdicts": {"overall": {"malicious": True}}},
                        {"_id": "2", "verdicts": {"overall": {"malicious": False}}}]}
    http = FakeHttp(HttpResponse(200, body))
    result = UrlScan(KEY, http, FakeLimiter()).lookup("domain", "evil.test")
    assert len(http.calls) == 1 and http.calls[0][1] == {"API-Key": KEY}
    assert http.calls[0][2]["q"] == 'page.domain:"evil.test"'
    assert (result.level, result.stats["malicious"], result.stats["scans_checked"]) == ("malicious", 1, 2)


def test_urlscan_fetches_result_when_search_has_no_verdicts():
    http = FakeHttp(HttpResponse(200, {"results": [{"_id": "abc"}]}),
                    HttpResponse(200, {"verdicts": {"overall": {"malicious": True}}}))
    result = UrlScan(KEY, http, FakeLimiter()).lookup("domain", "evil.test")
    assert http.calls[1][0].endswith("/result/abc/") and result.level == "malicious"


def test_urlscan_rate_limit_during_detail_fetch_and_empty_results():
    limited = UrlScan(KEY, FakeHttp(HttpResponse(200, {"results": [{"_id": "a"}]}), HttpResponse(429, None)), FakeLimiter())
    assert limited.lookup("domain", "evil.test").status == "rate_limited"
    empty = UrlScan(KEY, FakeHttp(HttpResponse(200, {"results": []})), FakeLimiter())
    assert empty.lookup("domain", "evil.test").status == "not_found"


def test_urlscan_refuses_to_build_a_query_from_a_malformed_hostname():
    http = FakeHttp()
    result = UrlScan(KEY, http, FakeLimiter()).lookup("domain", 'evil.test" OR page.domain:"bank.com')
    assert result.status == "error" and http.calls == []


# ------------------------------------------------------------------ AbuseIPDB
def test_abuseipdb_parses_confidence_and_sends_key_as_header():
    http = FakeHttp(HttpResponse(200, {"data": {"abuseConfidenceScore": 87, "totalReports": 143, "countryCode": "NL"}}))
    result = AbuseIPDB(KEY, http, FakeLimiter()).lookup("ip", "203.0.113.45")
    assert http.calls[0][1]["Key"] == KEY and http.calls[0][2]["ipAddress"] == "203.0.113.45"
    assert (result.level, result.stats["abuse_confidence"]) == ("malicious", 87)


def test_abuseipdb_rejects_invalid_ip_without_a_request():
    http = FakeHttp()
    assert AbuseIPDB(KEY, http, FakeLimiter()).lookup("ip", "300.1.1.1").status == "error" and http.calls == []


# ------------------------------------------------------------------ HTTP wrapper and secrets
def test_transport_errors_never_carry_request_details():
    class Session:
        def get(self, *a, **k):
            raise requests.ConnectionError(f"failed for header x-apikey: {KEY}")

    with pytest.raises(TransportError) as info:
        Http(session=Session()).get("https://example.test", headers={"x-apikey": KEY})
    assert KEY not in str(info.value) and str(info.value) == "ConnectionError"


def test_non_json_response_becomes_none():
    class Resp:
        status_code = 502

        def json(self):
            raise ValueError

    class Session:
        def get(self, *a, **k):
            return Resp()

    assert Http(session=Session()).get("https://example.test") == HttpResponse(502, None)


def test_no_result_ever_contains_the_key():
    cases = [HttpResponse(401, None), HttpResponse(429, None), HttpResponse(500, None), HttpResponse(200, {"x": 1})]
    for response in cases:
        for provider, kind, ind in ((VirusTotal, "url", "https://a.test"), (UrlScan, "domain", "a.test"), (AbuseIPDB, "ip", "8.8.8.8")):
            result = provider(KEY, FakeHttp(response), FakeLimiter()).lookup(kind, ind)
            assert KEY not in repr(result)


# ------------------------------------------------------------------ limiter, cache, enricher
def test_rate_limiter_spaces_calls_evenly():
    clock = {"t": 100.0}
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        clock["t"] += seconds

    limiter = RateLimiter(4, clock=lambda: clock["t"], sleep=sleep)  # 4 per minute = 15 s apart
    for _ in range(3):
        limiter.wait()
    assert sleeps == [15.0, 15.0]


def test_cache_expires_and_persists(tmp_path):
    now = {"t": 1000.0}
    path = tmp_path / "c.sqlite"
    cache = Cache(path, ttl=60, clock=lambda: now["t"])
    cache.set("k", {"status": "ok"})
    assert cache.get("k") == {"status": "ok"}
    assert Cache(path, ttl=60, clock=lambda: now["t"]).get("k") == {"status": "ok"}  # survives a restart
    now["t"] += 61
    assert cache.get("k") is None


class CountingProvider:
    kinds = frozenset({"url", "file", "domain", "ip"})

    def __init__(self, name="virustotal", status="ok"):
        self.name, self.status, self.calls = name, status, 0

    def lookup(self, kind, indicator):
        self.calls += 1
        return IntelResult(self.name, kind, indicator, self.status, "clean", {}, "x")


def indicators(n_urls=5):
    return Indicators(urls=[f"https://u{i}.test/" for i in range(n_urls)], domains=["a.test", "b.test", "c.test", "d.test"],
                      ips=["203.0.113.1", "203.0.113.2", "203.0.113.3"],
                      files=[Attachment(f"f{i}", "x", 1, f"{i:064x}") for i in range(5)])


def test_enricher_respects_per_email_limits():
    provider = CountingProvider()
    Enricher([provider], {"max_urls": 3, "max_domains": 2, "max_files": 1, "max_ips": 1}).enrich(indicators())
    assert provider.calls == 3 + 2 + 1 + 1


def test_enricher_uses_cache_for_repeat_indicators():
    provider, enricher = CountingProvider(), Enricher([CountingProvider()], {"max_urls": 3, "max_domains": 0, "max_files": 0, "max_ips": 0})
    enricher.providers = [provider]
    enricher.enrich(indicators())
    enricher.enrich(indicators())
    assert provider.calls == 3


def test_rate_limited_provider_is_disabled_for_the_rest_of_the_run():
    provider = CountingProvider(status="rate_limited")
    results = Enricher([provider], {"max_urls": 3, "max_domains": 0, "max_files": 0, "max_ips": 0}).enrich(indicators())
    assert provider.calls == 1
    assert [r.status for r in results] == ["rate_limited", "disabled", "disabled"]


def test_provider_exceptions_are_contained_and_never_echoed():
    class Broken(CountingProvider):
        def lookup(self, kind, indicator):
            raise RuntimeError(f"boom with {KEY}")

    results = Enricher([Broken()], {"max_urls": 1, "max_domains": 0, "max_files": 0, "max_ips": 0}).enrich(indicators())
    assert results[0].status == "error" and KEY not in repr(results) and "RuntimeError" in results[0].detail


def test_fixture_provider_returns_not_found_for_unknown_indicators():
    entries = [{"provider": "virustotal", "kind": "url", "indicator": "https://a.test", "level": "malicious",
                "stats": {"malicious": 3}, "detail": "d"}]
    provider = FixtureProvider("virustotal", {"url"}, entries)
    assert provider.lookup("url", "https://a.test").level == "malicious"
    assert provider.lookup("url", "https://b.test").status == "not_found"
