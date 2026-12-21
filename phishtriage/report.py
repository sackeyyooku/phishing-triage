"""Render a case as markdown (for people) and JSON (for machines). Indicators are always defanged in markdown."""
from __future__ import annotations

import json
from dataclasses import asdict

from .models import Case
from .attack import technique_url
from .util import clean_cell, defang

BADGE = {"malicious": "🔴 MALICIOUS", "suspicious": "🟠 SUSPICIOUS", "likely-benign": "🟢 LIKELY BENIGN"}


def _addr(name: str, addr: str) -> str:
    if not addr:
        return "(none)"
    shown = addr.split("@")[0] + "@" + defang(addr.split("@", 1)[1]) if "@" in addr else addr
    return f"{clean_cell(name)} <{shown}>" if name else shown


def _auth(auth: dict[str, str]) -> str:
    return " · ".join(f"{m.upper()} {auth.get(m, 'none')}" for m in ("spf", "dkim", "dmarc"))


def render_case_md(case: Case) -> str:
    p, a = case.parsed, case.assessment
    due = a.due.replace("T", " ").replace("Z", " UTC")
    lines = [
        f"# {case.case_id}: {clean_cell(p.subject, 100)}",
        "",
        f"**Verdict:** {BADGE[a.verdict]} · **Score:** {a.score}/100 · **Confidence:** {a.confidence}  ",
        f"**Priority:** {a.priority} · **Due:** {due} ({a.sla_hours} h SLA)"
        + (f" · **Campaign:** {case.campaign}" if case.campaign else ""),
        "",
        "| Field | Value |", "|---|---|",
        f"| From | {_addr(p.from_name, p.from_addr)} |",
        f"| Reply-To | {_addr('', p.reply_to)} |",
        f"| Return-Path | {_addr('', p.return_path)} |",
        f"| To | {', '.join(_addr('', t) for t in p.to) or '(none)'} |",
        f"| Date | {p.date.isoformat() if p.date else '(none)'} |",
        f"| Reported by | {_addr('', p.reported_by) if p.reported_by else '(reported directly)'} |",
        f"| Authentication | {_auth(p.auth)} |",
        f"| Source file | `{p.path}` |",
        "",
        "## Why this verdict",
        "",
    ]
    if a.reasons:
        lines += ["| Points | Signal | Evidence |", "|---:|---|---|"]
        for s in a.reasons:
            lines.append(f"| +{s.points} | `{s.id}` | {clean_cell('; '.join(s.evidence), 400)} |")
        raw = sum(s.points for s in a.reasons)
        lines += ["", f"Total {raw} points" + (", capped at 100." if raw > 100 else ".")
                  + (" A strong threat-intelligence hit forced the verdict." if any(s.force_malicious for s in a.reasons) else "")]
    else:
        lines.append("No risk signals fired.")
    if not case.intel:
        lines += ["", "> ⚠️ No threat-intelligence lookups were performed. This verdict rests on email signals alone."]
    elif not a.intel_used:
        lines += ["", "> ℹ️ Lookups ran but no provider had a record for these indicators. The verdict rests on email signals."]
    elif not a.intel_complete:
        lines += ["", "> ⚠️ Some lookups did not complete (rate limit, error or disabled); see the table below."]

    if case.attack:
        lines += ["", "## MITRE ATT&CK (indicative)", "",
                  "Techniques this email is consistent with. This is context for the analyst, not proof.", "",
                  "| Technique | Name | Because |", "|---|---|---|"]
        lines += [f"| [{t['id']}]({technique_url(t['id'])}) | {t['name']} | {', '.join(f'`{b}`' if b.isupper() else b for b in t['because'])} |"
                  for t in case.attack]

    lines += ["", "## Indicators", ""]
    ind = case.indicators
    lines += ["| Type | Indicator |", "|---|---|"]
    lines += [f"| URL | `{defang(u.split('?')[0] + '?…' if u in ind.withheld_urls else u)}`"
              + (" (not sent to any third party: it embeds the recipient's address)" if u in ind.withheld_urls else "") + " |" for u in ind.urls]
    lines += [f"| Domain | `{defang(d)}` |" for d in ind.domains]
    lines += [f"| IP | `{defang(i)}` |" for i in ind.ips]
    lines += [f"| Attachment | {clean_cell(f.filename)} · {f.content_type} · {f.size} bytes · sha256 `{f.sha256}` |" for f in ind.files]
    if ind.allowlisted:
        lines += [f"| Allowlisted host (skipped) | `{defang(h)}` |" for h in ind.allowlisted]
    if len(lines) and lines[-1] == "|---|---|":
        lines.append("| (none) | |")

    lines += ["", "## Threat intelligence", ""]
    if case.intel:
        lines += ["| Provider | Type | Indicator | Result |", "|---|---|---|---|"]
        for r in case.intel:
            shown = r.indicator[:16] + "…" if r.kind == "file" else defang(r.indicator)
            result = f"{r.level}: {r.detail}" if r.status == "ok" else f"{r.status}: {r.detail}"
            lines.append(f"| {r.provider} | {r.kind} | `{clean_cell(shown, 80)}` | {clean_cell(result, 160)} |")
    else:
        lines.append("No lookups were performed.")

    lines += ["", "## Recommended actions", ""] + [f"- {x}" for x in a.actions]
    lines += ["", "## Analyst notes", "",
              "- [ ] Verdict confirmed or overridden (record why)", "- [ ] Blocks and purges done",
              "- [ ] Reporter informed", "- [ ] Case closed", ""]
    return "\n".join(lines)


def case_to_dict(case: Case) -> dict:
    p, a = case.parsed, case.assessment
    return {
        "case_id": case.case_id, "campaign": case.campaign, "verdict": a.verdict, "score": a.score,
        "confidence": a.confidence, "priority": a.priority, "due": a.due, "sla_hours": a.sla_hours,
        "intel_used": a.intel_used, "intel_complete": a.intel_complete,
        "email": {"subject": p.subject, "from": p.from_addr, "from_name": p.from_name, "reply_to": p.reply_to,
                  "return_path": p.return_path, "to": p.to, "message_id": p.message_id,
                  "reported_by": p.reported_by, "auth": p.auth, "source_file": p.path},
        "signals": [{"id": s.id, "points": s.points, "evidence": s.evidence, "category": s.category,
                     "forced": s.force_malicious} for s in a.reasons],
        "indicators": {"urls": case.indicators.urls, "withheld_urls": case.indicators.withheld_urls, "domains": case.indicators.domains, "ips": case.indicators.ips,
                       "files": [asdict(f) for f in case.indicators.files]},
        "intel": [asdict(r) for r in case.intel],
        "actions": a.actions, "attack": case.attack,
    }


def render_case_json(case: Case) -> str:
    return json.dumps(case_to_dict(case), indent=2, sort_keys=True) + "\n"


def render_queue_md(cases: list[Case], campaigns: list[dict], duplicates: list[tuple[str, str]],
                    warnings: list[str], generated: str, failures: list[tuple[str, str]] | None = None) -> str:
    order = sorted(cases, key=lambda c: (c.assessment.priority, -c.assessment.score, c.assessment.due, c.case_id))
    counts = {v: sum(c.assessment.verdict == v for c in cases) for v in BADGE}
    lines = [
        "# Triage queue", "",
        f"_Generated {generated}. Highest priority first, then strongest evidence._", "",
        f"**{len(cases)} cases** · {counts['malicious']} malicious · {counts['suspicious']} suspicious · "
        f"{counts['likely-benign']} likely benign · {len(duplicates)} duplicate reports skipped", "",
        "| Priority | Case | Verdict | Score | Due (UTC) | From | Subject |", "|---|---|---|---:|---|---|---|",
    ]
    for c in order:
        p, a = c.parsed, c.assessment
        lines.append(f"| {a.priority} | [{c.case_id}](cases/{c.case_id}.md) | {a.verdict} | {a.score} | "
                     f"{a.due.replace('T', ' ').replace('Z', '')} | {clean_cell(_addr('', p.from_addr), 60)} | "
                     f"{clean_cell(p.subject, 60)} |")
    lines += ["", "## Campaigns", ""]
    if campaigns:
        lines += ["| Campaign | Cases | Shared indicators |", "|---|---|---|"]
        for camp in campaigns:
            lines.append(f"| {camp['id']} | {', '.join(camp['cases'])} | {', '.join(f'`{defang(k)}`' for k in camp['keys'])} |")
    else:
        lines.append("No campaigns: no two non-benign cases share a sender or link domain.")
    if duplicates:
        lines += ["", "## Duplicate reports (skipped)", ""] + [f"- `{path}` duplicates {cid}" for cid, path in duplicates]
    if failures:
        lines += ["", "## Files that could not be analysed", "",
                  "These were skipped. They are listed so a hostile or broken file cannot make a report vanish quietly.", ""]
        lines += [f"- `{clean_cell(path, 200)}`: {reason}" for path, reason in failures]
    if warnings:
        lines += ["", "## Configuration warnings", ""] + [f"- {w}" for w in warnings]
    return "\n".join(lines) + "\n"
