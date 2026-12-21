"""Regression tests for problems the evaluation on real phishing and legitimate mail exposed."""
from __future__ import annotations

import pytest

from phishtriage.analysis import email_signals
from phishtriage.extract import build_indicators
from phishtriage.models import Link
from tests.conftest import make_email


def ids(settings, **fields):
    p = make_email(**fields)
    return {s.id for s in email_signals(p, build_indicators(p, settings), settings)}


def test_microsoft_tenant_domains_are_not_lookalikes_but_are_shared_infrastructure(settings):
    found = ids(settings, from_name="Payroll", from_addr="hr@gamerclan04.onmicrosoft.com")
    assert "LOOKALIKE_DOMAIN" not in found and "SENDER_SHARED_INFRASTRUCTURE" in found


def test_google_cloud_storage_link_is_shared_hosting_not_a_lookalike(settings):
    found = ids(settings, links=[Link("https://storage.googleapis.com/bucket-9/doc.html", "", "text")])
    assert "LOOKALIKE_DOMAIN" not in found and "URL_SHARED_HOSTING" in found


def test_tenant_sender_pretending_to_be_microsoft_is_still_impersonation(settings):
    found = ids(settings, from_name="Microsoft 365 Support", from_addr="no-reply@abc123.onmicrosoft.com")
    assert {"BRAND_IMPERSONATION", "SENDER_SHARED_INFRASTRUCTURE"} <= found


def test_display_name_that_contains_a_different_address_is_flagged(settings):
    assert "DISPLAY_NAME_EMAIL_SPOOF" in ids(settings, from_name="support@paypal.com", from_addr="x@mailer.test")
    assert "DISPLAY_NAME_EMAIL_SPOOF" not in ids(settings, from_name="sales@sender.test", from_addr="sales@sender.test")


def test_link_text_mismatch_is_weak_unless_a_brand_domain_is_shown(settings):
    plain = ids(settings, links=[Link("https://track.mailer.test/x", "https://www.shop.test/offer", "html-a")])
    brand = ids(settings, links=[Link("https://evil.test/x", "https://www.paypal.com/signin", "html-a")])
    assert plain == {"LINK_TEXT_MISMATCH"} and "LINK_TEXT_BRAND_MISMATCH" in brand and "LINK_TEXT_MISMATCH" not in brand
    assert settings.weight("LINK_TEXT_MISMATCH") < settings.weight("LINK_TEXT_BRAND_MISMATCH")


def test_weak_rules_that_fire_often_on_legitimate_mail_stay_weak(settings):
    assert settings.weight("RETURNPATH_MISMATCH") <= 2 and settings.weight("URL_RECIPIENT_EMBEDDED") <= 2


@pytest.mark.parametrize("body,rule", [
    ("Su cuenta será suspendida dentro de 24 horas. Verifique su cuenta ahora.", "URGENCY_LANGUAGE"),
    ("Verifique sua conta: sua senha expira hoje.", "CREDENTIAL_LANGUAGE"),
    ("Dernier avertissement: vérifiez votre compte immédiatement.", "URGENCY_LANGUAGE"),
    ("Bestätigen Sie Ihre Identität. Handlung erforderlich.", "CREDENTIAL_LANGUAGE"),
    ("Il tuo account sarà sospeso: verifica il tuo account.", "CREDENTIAL_LANGUAGE"),
    ("Bitte kaufen Sie eine Geschenkkarte für den Kunden.", "PAYMENT_LANGUAGE"),
])
def test_language_rules_work_beyond_english(settings, body, rule):
    assert rule in ids(settings, body_text=body)


def test_ordinary_english_prose_does_not_trigger_language_rules(settings):
    assert not ids(settings, body_text="Thanks for your order. Your parcel ships tomorrow and we will email a tracking link.")
