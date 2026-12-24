from __future__ import annotations

import json
import re

from phishtriage.analysis import EMAIL_RULES
from phishtriage.attack import build_layer, layer_json, map_techniques, technique_url
from phishtriage.enrich.base import Enricher
from phishtriage.pipeline import collect_files, triage, write_outputs
from phishtriage.report import render_case_md
from tests.conftest import NOW


def cases_for(settings, samples):
    return triage(collect_files([samples]), settings, Enricher([], settings.limits), NOW)[0]


def by_subject(cases):
    return {c.parsed.subject: c for c in cases}


def ids(case):
    return {t["id"] for t in case.attack}


def test_mapping_file_is_internally_consistent(settings):
    known = set(settings.attack_techniques)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in known)
    for rule in settings.attack_rules:
        assert rule["technique"] in known, rule
        assert set(rule.get("signals_any", [])) <= set(EMAIL_RULES), f"unknown signal in {rule}"
    assert settings.attack_version == "20"


def test_benign_mail_is_never_mapped(settings, samples):
    cases = by_subject(cases_for(settings, samples))
    assert cases["Our autumn range is here"].attack == [] and cases["New sign-in to your Microsoft account"].attack == []


def test_credential_phish_maps_to_link_impersonation_and_infrastructure(settings, samples):
    case = by_subject(cases_for(settings, samples))["Action required: your password expires in 24 hours"]
    assert ids(case) == {"T1566.002", "T1204.001", "T1598.003", "T1684.001", "T1684.002", "T1583.001"}


def test_html_attachment_with_a_password_form_maps_to_attachment_techniques(settings, samples):
    case = by_subject(cases_for(settings, samples))["Invoice 8841"]
    assert {"T1566.001", "T1204.002", "T1598.002"} <= ids(case)


def test_html_smuggling_is_mapped_from_script_obfuscation(settings, samples):
    assert "T1027.006" in ids(by_subject(cases_for(settings, samples))["Your statement"])


def test_link_free_business_email_compromise_maps_only_to_impersonation(settings, samples):
    assert ids(by_subject(cases_for(settings, samples))["Quick favour"]) == {"T1684.001"}


def test_every_mapped_technique_says_why(settings, samples):
    for case in cases_for(settings, samples):
        assert all(t["because"] and t["name"] for t in case.attack)


def test_requires_url_is_enforced(settings):
    assert map_techniques({"CREDENTIAL_LANGUAGE"}, False, "suspicious", settings) == []
    assert {t["id"] for t in map_techniques({"CREDENTIAL_LANGUAGE"}, True, "suspicious", settings)} >= {"T1598.003"}


def test_report_and_json_carry_the_mapping(settings, samples, tmp_path):
    cases = cases_for(settings, samples)
    phish = by_subject(cases)["Action required: your password expires in 24 hours"]
    md = render_case_md(phish)
    assert "## MITRE ATT&CK (indicative)" in md and technique_url("T1566.002") in md
    write_outputs(cases, [], [], settings, tmp_path, ("md", "json"), NOW)
    data = json.loads((tmp_path / "cases" / f"{phish.case_id}.json").read_text())
    assert {t["id"] for t in data["attack"]} == ids(phish)


def test_navigator_layer_counts_cases_per_technique(settings, samples):
    cases = cases_for(settings, samples)
    layer = build_layer(cases, settings)
    assert layer["versions"]["attack"] == "20" and layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1566.002"]["score"] >= 2 and by_id["T1566.002"]["color"] == "#1f77d0"
    assert layer_json(cases, settings) == layer_json(cases, settings)         # deterministic


# IDs that ATT&CK v19 revoked. Each was once correct, and each silently stops highlighting in Navigator.
REVOKED_IN_V19 = {"T1656": "T1684.001", "T1672": "T1684.002", "T1070.001": "T1685.005", "T1562.001": "T1685"}


def test_no_revoked_technique_ids_are_mapped(settings):
    used = set(settings.attack_techniques)
    assert not used & set(REVOKED_IN_V19), {t: REVOKED_IN_V19[t] for t in used & set(REVOKED_IN_V19)}


def test_email_spoofing_follows_failed_sender_authentication(settings):
    assert {t["id"] for t in map_techniques({"AUTH_DMARC_FAIL"}, False, "suspicious", settings)} == {"T1684.002"}
