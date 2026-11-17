from __future__ import annotations

import os
from datetime import date

import pytest

from phishtriage.analysis import EMAIL_RULES
from phishtriage.config import load_allowlist, load_dotenv, load_settings
from phishtriage.util import clean_cell, defang, domain_matches, levenshtein, normalise_label, redact, registered_domain

INTEL_RULES = ["INTEL_VT_URL_HIGH", "INTEL_VT_URL_LOW", "INTEL_VT_URL_SUSPICIOUS", "INTEL_VT_FILE_HIGH",
               "INTEL_VT_FILE_LOW", "INTEL_URLSCAN_MALICIOUS", "INTEL_ABUSEIPDB_HIGH", "INTEL_ABUSEIPDB_MEDIUM"]


def test_defang_makes_indicators_unclickable():
    assert defang("https://evil.test/login?a=b.c") == "hxxps://evil[.]test/login?a=b[.]c"
    assert defang("203.0.113.5") == "203[.]0[.]113[.]5"
    assert defang("HTTP://X.test") == "hxxp://X[.]test"


@pytest.mark.parametrize("host,expected", [
    ("login.micros0ft-support.test", "micros0ft-support.test"), ("a.b.hmrc.gov.uk", "hmrc.gov.uk"),
    ("example.com", "example.com"), ("www.example.co.uk", "example.co.uk"), ("localhost", "localhost")])
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


def test_domain_matches_never_accepts_suffix_lookalikes():
    assert domain_matches("a.microsoft.com", "microsoft.com")
    assert domain_matches("microsoft.com", "microsoft.com")
    assert not domain_matches("notmicrosoft.com", "microsoft.com")
    assert not domain_matches("microsoft.com.evil.test", "microsoft.com")


def test_levenshtein_and_confusables():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("same", "same") == 0
    assert normalise_label("micr0soft") == normalise_label("microsoft")
    assert normalise_label("paypa1") == "paypal"


def test_redact_and_clean_cell():
    assert redact("key=abcdef123456 done", ["abcdef123456"]) == "key=*** done"
    assert redact("short", ["abc"]) == "short"  # too short to be a real secret; avoids mangling text
    assert clean_cell("a|b\nc\x00d") == "a\\|b c d"
    assert len(clean_cell("x" * 500, 50)) == 50


def test_every_rule_has_exactly_one_weight(settings):
    assert set(settings.weights) == set(EMAIL_RULES) | set(INTEL_RULES)


def test_allowlist_requires_owner_reason_and_expiry(tmp_path):
    path = tmp_path / "allow.yml"
    path.write_text("domains:\n  - domain: ok.test\n    reason: because\n    expires: 2027-01-01\n")
    with pytest.raises(ValueError, match="owner"):
        load_allowlist(path, date(2026, 11, 13))


def test_expired_allowlist_entries_stop_applying_and_are_reported(tmp_path):
    path = tmp_path / "allow.yml"
    path.write_text("domains:\n"
                    "  - {domain: old.test, owner: a@x.test, reason: r, expires: 2026-01-01}\n"
                    "  - {domain: new.test, owner: a@x.test, reason: r, expires: 2027-01-01}\n")
    active, warnings = load_allowlist(path, date(2026, 11, 13))
    assert [e.domain for e in active] == ["new.test"]
    assert len(warnings) == 1 and "old.test" in warnings[0] and "a@x.test" in warnings[0]


def test_allowlist_matches_subdomains_but_not_lookalikes(settings):
    assert settings.allowlisted("example-corp.test")
    assert settings.allowlisted("mail.example-corp.test")
    assert not settings.allowlisted("example-corp.test.evil.test")
    assert not settings.allowlisted("notexample-corp.test")


def test_allowlist_expires_with_the_calendar():
    assert load_settings(date(2028, 1, 1)).allowlist == []
    assert load_settings(date(2028, 1, 1)).allowlist_warnings


def test_dotenv_never_overrides_real_environment(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\nPT_TEST_A=from_file\nPT_TEST_B='quoted'\n\nBROKEN LINE\n")
    monkeypatch.setenv("PT_TEST_A", "from_environment")
    monkeypatch.delenv("PT_TEST_B", raising=False)
    load_dotenv(env)
    assert os.environ["PT_TEST_A"] == "from_environment"
    assert os.environ["PT_TEST_B"] == "quoted"
    monkeypatch.delenv("PT_TEST_B", raising=False)
