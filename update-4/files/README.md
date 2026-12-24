# phishing-triage

Turns a pile of reported emails into a **prioritised, explainable queue**: each report is parsed, its links, sender infrastructure and
attachments are inspected and looked up with threat intelligence, scored with transparent rules, mapped to MITRE ATT&CK and written up as a case
with a verdict, a priority and a due date.

![ci](https://github.com/sackeyyooku/phishing-triage/actions/workflows/ci.yml/badge.svg)

## The problem

Every reported phishing email costs an analyst the same manual steps: read the headers, copy the links into VirusTotal, look up the sender IP,
decide, write a ticket. Most reports are duplicates, newsletters or the same campaign again. That repetition is alert fatigue. This tool does the
repeatable part in seconds and shows its reasoning, so the analyst spends time on judgement, not copy-paste.

## What it does

```mermaid
flowchart LR
    A[Reported .eml<br/>incl. forwarded-as-attachment] --> B[Parse<br/>headers, auth results, links,<br/>attachments, HTML inside attachments]
    B --> C[Signals<br/>look-alike domains, brand abuse,<br/>link mismatch, risky attachments]
    B --> D[Enrich<br/>VirusTotal, urlscan.io, AbuseIPDB<br/>lookup only]
    C --> E[Score<br/>transparent, additive]
    D --> E
    E --> F[Case + queue<br/>verdict, priority, due date,<br/>ATT&CK techniques, campaigns]
```

**Demo run on the 10 synthetic samples** ([queue](docs/demo/queue.md), [example case](docs/demo/cases/PT-FA6F63B0C1.md)):

| Priority | Verdict | Cases |
|---|---|---|
| P1 (4 h) | malicious | 5, including two reports of one campaign, grouped |
| P2 (24 h) | suspicious | 3 |
| P3 (72 h) | likely benign | 2 (a newsletter and a genuine Microsoft notice: the false-positive guards) |

Every point of every score traces to a named signal with its evidence, for example `+25 LOOKALIKE_DOMAIN: micros0ft-support[.]test imitates Microsoft`.
Each non-benign case also lists the [MITRE ATT&CK](https://attack.mitre.org/) techniques it is consistent with, and the run writes a Navigator layer.

## Quick start (VS Code, no typing needed)

1. Open the folder in VS Code and install the recommended extensions.
2. **Cmd+Shift+P, then Tasks: Run Task**, and run in order: `1. Setup`, `2. Run the tests`, `3. Demo: triage the sample emails`, then open `cases-demo/queue.md`.
3. For real lookups copy `.env.example` to `.env`, paste your three API keys, run `4. Check my API keys`, drop `.eml` files into `inbox/` and run `5. Triage my inbox folder`.
4. `7. Look up one indicator` checks a single file hash, URL, IP or domain against the live services.

Terminal equivalents: `make setup`, `make test`, `make demo`, `make keys`, `make live`.

## Evaluated on 1,200 real emails

600 real phishing emails ([phishing_pot](https://github.com/rf-peixoto/phishing_pot), honeypot-collected) and 600 legitimate ones (the SpamAssassin public corpus), split into a **dev half used for tuning** and a
**held-out test half run once** at the end. Full method, tables and caveats: [docs/evaluation.md](docs/evaluation.md).

| Email signals only, held-out test half | Result |
|---|---|
| Phishing flagged (score 20 or more) | 47.9% (137 of 286) |
| Legitimate mail flagged | 1.3% (4 of 300) |
| Ranking quality (AUC) | 0.828 |
| **Same, with the authentication rules removed** | **10.5% recall, 1.3% false positives, AUC 0.784** |
| Crashes on real mail | 0 of 1,200 |

The second block matters most. Every phishing sample carries SPF/DKIM/DMARC results and the 2002-era legitimate corpus carries none, so the authentication rules look better than they are.
Email signals alone are a modest classifier; the strength of the tool is the combination with threat intelligence, and its ranking, not its flag threshold.
The first run also exposed a rule that fired on `*.onmicrosoft.com` (Microsoft's own tenant domains) as "look-alikes", which inflated recall until it was fixed. Details in the report.

## Verified against the live services

| Indicator | Result |
|---|---|
| EICAR antivirus test file (SHA-256) | VirusTotal: malicious, 60 of 74 engines, label `virus.eicar/test` |
| Antivirus test URL (looked up, never opened) | VirusTotal: malicious, 18 of 93 engines |
| `example.com` | VirusTotal and urlscan.io: clean |
| `8.8.8.8` | AbuseIPDB: clean (confidence 0% despite 198 reports) |

Evidence and the four problems the live run exposed: [docs/live-verification.md](docs/live-verification.md).

## Design decisions

- **Lookups only, never public submissions.** A URL that carries the recipient's address is **never sent to any third party**; only its domain is checked. Other indicators are still
  disclosed to the provider as lookup keys (see the threat model).
- **Allowlists need an owner, a reason and an expiry.** Entries without them are rejected, expired ones stop applying and are reported, and matching is exact-domain, never a suffix.
- **Secrets never reach output.** Keys live in a git-ignored `.env`, travel only in request headers, and every error path is built so it cannot echo one. Tests assert this.
- **Explainable scoring, not a model.** Weights live in `config/scoring.yml`; each rule counts once; only the highest intelligence tier per provider counts; a file flagged by 10 or more engines forces the verdict.
- **Untrusted text is neutralised.** Indicators are defanged and attacker-controlled text is markdown-escaped, so a hostile subject line cannot become a live link in a report.
- **A bad file cannot hide the others.** Failures are isolated, listed in the queue, and make the exit code non-zero.
- **Alert-fatigue controls:** duplicates collapse into one case, reports sharing a sender or link domain are grouped into a campaign, and the queue is ordered by priority then strength of evidence.

More: [design decisions](docs/design-decisions.md). Security: [threat model](docs/threat-model.md) and [SECURITY.md](SECURITY.md).

## Handling real phishing safely

Treat every email as hostile. The tool only parses bytes and queries APIs: it never opens links, renders HTML or runs attachments. Save reports as `.eml` and open them **in a text editor only**.
`inbox/` and `cases/` are git-ignored because real reports contain personal data.

## Limitations (read these)

- Email-only detection is modest on public data (see above); weights, phrase lists and the brand list are starter values, not tuned on your traffic. Tune on your own labelled reports.
- The evaluation corpora are old or honeypot-skewed; false-positive behaviour on modern legitimate mail with authentication headers is **not measured**.
- Live lookups were verified on a small scale, not at volume or against free-tier quota exhaustion.
- No per-file CPU, time or memory limit and no sandbox; there is no redirect following or attachment detonation; link-free business email compromise is weakly detected.
- ATT&CK techniques are indicative context, not proof; re-verify the mapping when a new ATT&CK release lands.
- Mailbox (IMAP) ingestion and ticketing integrations are not built; input is saved `.eml` files and output is files.

## Roadmap

- [x] Parsing incl. forwarded-as-attachment reports, SafeLinks unwrapping, authentication results
- [x] Look-alike, brand and link-mismatch detection; attachment risk classes; HTML attachment inspection
- [x] VirusTotal, urlscan.io and AbuseIPDB lookups with rate limiting, caching and a circuit breaker
- [x] Explainable scoring with priority and SLA due date; duplicate and campaign grouping
- [x] MITRE ATT&CK mapping and Navigator layer, verified against ATT&CK v20
- [x] Evaluation on real emails with a held-out test set; verified live lookups
- [x] Threat model and security policy
- [ ] Parse each email in a sub-process with a timeout and memory limit; fuzz the parser
- [ ] Secret scanning, `pip-audit` and commit-pinned CI actions
- [ ] Evaluate on an organisation's own labelled reports
- [ ] IMAP mailbox ingestion; ticket output (GitHub Issues, TheHive, Jira)
- [ ] Redirect expansion and attachment detonation in a sandbox

## Credits and licence

Synthetic samples only in this repository; no real victims or hosts. The evaluation downloads public data at run time and never redistributes it:
[phishing_pot](https://github.com/rf-peixoto/phishing_pot) (CC BY-NC 4.0) and the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/).
Built with Python, `requests` and `PyYAML`. MIT licence.
