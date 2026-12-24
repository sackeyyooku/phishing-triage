"""Map a triaged case to the MITRE ATT&CK techniques it is consistent with, and build a Navigator layer."""
from __future__ import annotations

import json
from collections import defaultdict

from .config import Settings
from .models import Case

LIGHT, DARK = "#8ec5ff", "#1f77d0"


def map_techniques(signal_ids: set[str], has_url: bool, verdict: str, settings: Settings) -> list[dict]:
    if verdict == "likely-benign":
        return []
    found = []
    for rule in settings.attack_rules:
        wanted = rule.get("signals_any") or []
        hits = [s for s in wanted if s in signal_ids]
        if (wanted and not hits) or (rule.get("requires_url") and not has_url):
            continue
        because = hits + (["a link in the message"] if rule.get("requires_url") else [])
        found.append({"id": rule["technique"], "name": settings.attack_techniques[rule["technique"]], "because": because})
    return found


def technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def build_layer(cases: list[Case], settings: Settings) -> dict:
    cases_by_technique: dict[str, list[str]] = defaultdict(list)
    for case in cases:
        for tech in case.attack:
            cases_by_technique[tech["id"]].append(case.case_id)
    return {
        "name": "phishing-triage cases",
        "versions": {"attack": settings.attack_version, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques the triaged emails are consistent with. Score = number of cases.",
        "layout": {"layout": "side", "showName": True, "showID": False, "expandedSubtechniques": "annotated"},
        "legendItems": [{"label": "1 case", "color": LIGHT}, {"label": "2 or more cases", "color": DARK}],
        "techniques": [
            {"techniqueID": tid, "score": len(ids), "color": DARK if len(ids) >= 2 else LIGHT, "comment": ", ".join(ids)}
            for tid, ids in sorted(cases_by_technique.items())
        ],
    }


def layer_json(cases: list[Case], settings: Settings) -> str:
    return json.dumps(build_layer(cases, settings), indent=2) + "\n"
