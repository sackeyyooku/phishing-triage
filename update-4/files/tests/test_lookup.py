from __future__ import annotations

import pytest

from phishtriage import lookup
from phishtriage.models import IntelResult

SECRET = "SUPERSECRETKEY1234567890"


class Fake:
    def __init__(self, name, kinds, result=None, boom=False):
        self.name, self.kinds, self._result, self._boom = name, frozenset(kinds), result, boom

    def lookup(self, kind, indicator):
        if self._boom:
            raise RuntimeError(f"failed with {SECRET}")
        return self._result or IntelResult(self.name, kind, indicator, "ok", "malicious",
                                           {"malicious": 60}, f"60 engines (key {SECRET})")


@pytest.fixture(autouse=True)
def _no_dotenv(monkeypatch):
    monkeypatch.setattr(lookup, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setenv("VT_API_KEY", SECRET)


def test_lookup_prints_each_capable_provider_and_never_a_key(monkeypatch, capsys):
    monkeypatch.setattr(lookup, "build_live_providers", lambda *a, **k: (
        [Fake("virustotal", {"file", "url"}), Fake("abuseipdb", {"ip"})], []))
    assert lookup.main(["file", "ab" * 32]) == 0
    out = capsys.readouterr().out
    assert "virustotal" in out and "abuseipdb" not in out and "malicious" in out and SECRET not in out


def test_lookup_defangs_urls_it_prints(monkeypatch, capsys):
    monkeypatch.setattr(lookup, "build_live_providers", lambda *a, **k: ([Fake("virustotal", {"url"})], []))
    lookup.main(["url", "https://evil.test/x"])
    assert "hxxps://evil[.]test/x" in capsys.readouterr().out


def test_provider_crash_is_reported_without_the_secret(monkeypatch, capsys):
    monkeypatch.setattr(lookup, "build_live_providers", lambda *a, **k: ([Fake("virustotal", {"file"}, boom=True)], []))
    assert lookup.main(["file", "ab" * 32]) == 1
    out = capsys.readouterr().out
    assert "RuntimeError" in out and SECRET not in out


def test_no_capable_provider_exits_cleanly(monkeypatch, capsys):
    monkeypatch.setattr(lookup, "build_live_providers", lambda *a, **k: ([], ["VT_API_KEY"]))
    assert lookup.main(["ip", "8.8.8.8"]) == 2
    assert "No configured provider" in capsys.readouterr().err
