# phishing-triage

Turns a pile of reported emails into a **prioritised, explainable queue**: each report is parsed, its links, sender
infrastructure and attachments are enriched with threat intelligence, scored with transparent rules, and written up as a case
with a verdict, a priority and a due date.

![ci](https://github.com/sackeyyooku/phishing-triage/actions/workflows/ci.yml/badge.svg)

## The problem

Every reported phishing email costs an analyst the same manual steps: read the headers, copy the links into VirusTotal, look
up the sender IP, decide, write a ticket. Most reports are duplicates, newsletters or the same campaign again. That repetition
is alert fatigue. This tool does the repeatable part in seconds and shows its reasoning, so the analyst spends time on
judgement, not copy-paste.

## What it does

```mermaid
flowchart LR
    A[Reported .eml<br/>incl. forwarded-as-attachment] --> B[Parse<br/>headers, auth results,<br/>links, attachment hashes]
    B --> C[Signals<br/>look-alike domains, brand abuse,<br/>link mismatch, risky attachments]
    B --> D[Enrich<br/>VirusTotal, urlscan.io,<br/>AbuseIPDB: lookup only]
    C --> E[Score<br/>transparent, additive]
    D --> E
    E --> F[Case + queue<br/>verdict, priority, due date,<br/>campaigns, actions]
```

**Demo run on the 9 synthetic samples** ([full queue](docs/demo/queue.md), [example case](docs/demo/cases/PT-FA6F63B0C1.md)):

| Priority | Verdict | Cases |
|---|---|---|
| P1 (4 h) | malicious | 5 (including 2 reports of one campaign, grouped) |
| P2 (24 h) | suspicious | 2 |
| P3 (72 h) | likely benign | 2 (a newsletter and a genuine Microsoft notice: the false-positive guards) |

Every point of every score traces to a named signal with its evidence, for example `+25 LOOKALIKE_DOMAIN: micros0ft-support[.]test imitates Microsoft`.

## Quick start (VS Code, no typing needed)

1. Open the folder in VS Code and install the recommended extensions.
2. **Cmd+Shift+P → Tasks: Run Task** and run, in order:
   - `1. Setup`
   - `2. Run the tests`
   - `3. Demo: triage the sample emails`, then open `cases-demo/queue.md`
3. For real lookups, copy `.env.example` to `.env`, paste your three API keys, run `4. Check my API keys`, drop `.eml` files
   into `inbox/` and run `5. Triage my inbox folder`.

Terminal equivalents: `make setup`, `make test`, `make demo`, `make keys`, `make live`.

## Verified against the live services

| Indicator | Result |
|---|---|
| EICAR antivirus test file (SHA-256) | VirusTotal: malicious, 60 of 74 engines, label `virus.eicar/test` |
| Antivirus test URL (looked up, never opened) | VirusTotal: malicious, 18 of 93 engines |
| `example.com` | VirusTotal and urlscan.io: clean |
| `8.8.8.8` | AbuseIPDB: clean (confidence 0% despite 198 reports) |

The first live run also exposed four issues (a provider rejecting an indicator was reported as a failure, one or two engine
hits were labelled "malicious", confidence wording on clean mail, a misleading score-cap note), all fixed with regression tests.

## Design decisions

- **Lookups only, never submissions.** Phishing links often embed the victim's email address. Submitting them to a public
  scanner would leak personal data and tip off the attacker, so the tool only reads what the services already know.
- **Allowlists need an owner, a reason and an expiry.** Entries without them are rejected, expired ones stop applying and are
  reported in the queue, and matching is exact-domain (plus subdomains), never a suffix. An unowned exception becomes a blind
  spot; I learned that the hard way in [detection-as-code](https://github.com/sackeyyooku/detection-as-code).
- **Secrets never reach output.** Keys live in a git-ignored `.env`, travel only in request headers, and every error path
  is built so it cannot echo a key. Tests assert this.
- **Explainable scoring, not a model.** Weights live in `config/scoring.yml`; each rule counts once; only the highest
  threat-intelligence tier per provider counts; a strong file detection forces the verdict. An analyst can argue with any line.
- **Indicators are defanged** (`hxxps://evil[.]test`) in every report so nobody clicks one by accident.
- **Alert-fatigue controls:** the same message reported twice is one case; reports sharing a sender or link domain are grouped
  into a campaign.
- **Free-tier friendly:** per-email lookup limits, per-provider rate limiting, a persistent cache, and a circuit breaker that
  stops using a provider for the rest of a run once it rate-limits.
- **Honest degradation:** if lookups fail or are skipped, the case says so instead of implying a clean result.

More detail and the testing approach: [docs/design-decisions.md](docs/design-decisions.md).

## Handling real phishing safely

Treat every email as hostile. The tool only parses bytes and queries APIs: it never opens links, renders HTML or runs
attachments. Save reports as `.eml` and open them **in a text editor only**, never in a mail client. `inbox/` and `cases/`
are git-ignored because real reports contain personal data.

## Limitations (read these)

- **Live lookups are verified on a small scale only.** VirusTotal (URLs, files, domains), urlscan.io and AbuseIPDB were run
  live and parsed correctly, including real detections ([evidence](docs/live-verification.md)). Not yet exercised: long
  runs that exhaust free-tier quotas (that path is tested with fake responses) and a real phishing campaign.
- Scoring weights are starting points, not tuned on real data. The brand list and language phrases are small starter sets.
- It does not follow redirects, expand short links, open attachments or analyse their content, and business-email-compromise
  messages with no links or attachments are only weakly detected.
- Public-suffix handling is a short built-in list, so exotic domains may be grouped imperfectly.
- Mailbox (IMAP) ingestion and ticketing integrations are not built; input is saved `.eml` files and output is files.

## Roadmap

- [x] Parsing incl. forwarded-as-attachment reports, SafeLinks unwrapping, authentication results
- [x] Look-alike, brand and link-mismatch detection; attachment risk classes
- [x] VirusTotal, urlscan.io and AbuseIPDB lookups with rate limiting, caching and a circuit breaker
- [x] Explainable scoring with priority and SLA due date; duplicate and campaign grouping
- [x] Offline demo mode with recorded synthetic intelligence; 103 tests, no network needed
- [x] Verified live run against all three providers ([evidence](docs/live-verification.md))
- [ ] IMAP mailbox ingestion
- [ ] Ticket output to GitHub Issues, TheHive or Jira
- [ ] Redirect expansion and attachment detonation in a sandbox
- [ ] Map each case to MITRE ATT&CK techniques

## Credits and licence

Synthetic samples only; no real victims or hosts. Built with Python, `requests` and `PyYAML`. MIT licence.
