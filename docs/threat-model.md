# Threat model

This tool reads hostile input (emails written by attackers), handles secrets (API keys), talks to third parties (threat-intelligence
services) and writes reports that humans open. Each of those is an attack surface. This page lists what could go wrong, what the code does about it
(with the test that proves it), and what is **still open**.

## Scope and assumptions

- **Trusted:** the analyst's machine, the Python environment, the files in `config/`, and the threat-intelligence providers' TLS endpoints
  (certificate checking is on by default in `requests`).
- **Untrusted:** every email and attachment, all text inside them, and any URL.
- **Not in scope:** a compromised analyst machine, a malicious local user, or a compromised provider account.
- The tool **never fetches a URL from an email, renders HTML, opens an attachment or executes anything** it reads. It parses bytes and queries three fixed API hosts.

```mermaid
flowchart LR
    E[Hostile .eml<br/>untrusted] -->|parse only| P[Parser and analysis]
    P --> R[Reports and JSON<br/>contain personal data]
    P -->|indicators| Q[VirusTotal, urlscan.io, AbuseIPDB<br/>third parties]
    K[.env keys<br/>secret] -.->|request headers only| Q
    R -->|read by| A[Analyst, tickets, screenshots]
```

## Threats, defences and what remains

| # | Threat | What the code does (and the proof) | Still open |
|---|---|---|---|
| 1 | **Malformed, huge or hostile email** crashes or stalls the tool, or one bad file hides others | Per-file failure isolation; files over 25 MB are refused; failures are listed in the queue and set a non-zero exit code (`tests/test_hardening.py`). The evaluation ran 1,200 real emails with **0 crashes** (slowest 842 ms). | **No CPU, time or memory limit per file** and no process sandbox. A pathological structure under 25 MB could still be slow. Next step: parse each file in a sub-process with a timeout. |
| 2 | **Active content** in a message or attachment executes or phones home | Nothing is rendered, opened or executed. Attachments are hashed. HTML and SVG attachments are parsed as text only and capped at 1 MB (`tests/test_inspect_html.py`). The tool never requests a URL it finds. | A bug in Python's own email or HTML parsers would be inherited. |
| 3 | **Report injection:** attacker text becomes a live link or tag in a markdown report | Untrusted text is defanged and markdown-escaped before it is written (`test_clean_cell_neutralises_markdown_and_html`, `test_reports_do_not_render_attacker_links`). Indicators are defanged everywhere in markdown. | Only markdown previews were considered. JSON keeps raw values, so a consumer must treat it as data. The `Source file` path is shown as code and is not escaped. |
| 4 | **API keys leak** through logs, errors, reports or git | Keys live in a git-ignored `.env`, travel only in request headers, are never printed (`check-keys` and `lookup` print status only), and error paths never echo provider messages (`test_no_result_ever_contains_the_key`, `test_transport_errors_never_carry_request_details`, `test_provider_exceptions_are_contained_and_never_echoed`). | The key sits in plaintext in `.env`. There is no secret scanning in CI yet, so removing the `.gitignore` entry and committing would not be caught. |
| 5 | **Victim data leaves the organisation** through enrichment | Lookups only: nothing is ever submitted for public scanning. A URL that carries a recipient's address (plain, percent-encoded or base64) is **never sent to any third party**; only its domain is checked (`test_recipient_bearing_urls_are_withheld_but_their_domain_is_still_checked`). | Every other URL, domain, IP and file hash is still disclosed to the provider as a lookup key, and an attacker watching a provider could learn that a defender looked. A URL with a unique campaign token but no recipient address is still sent. |
| 6 | **A provider lies or is wrong** | Intelligence adds bounded points and only the strongest hit per provider counts. The one automatic override is a file flagged by 10 or more engines. Nothing is blocked or deleted automatically; the analyst decides. | A compromised provider could push many cases to malicious and waste analyst time. |
| 7 | **Quota exhaustion:** an attacker floods reports to burn free-tier API quota | Per-email lookup limits, per-provider rate limiting, a cache and a circuit breaker; degraded results are labelled "lookups did not complete". | No per-reporter throttling, so enrichment can be starved. |
| 8 | **Evasion:** the attacker reads the public weights and avoids the rules | Layered signals, threat-intelligence lookups and transparent scoring that an analyst can override. | Real. Email-only recall on public data is modest (see `docs/evaluation.md`), and in production the weights should be tuned privately. |
| 9 | **Allowlist abuse** suppresses signals | Entries need an owner, a reason and an expiry date, match exact domains (and their subdomains) only, and expired entries stop applying (`tests/test_util_config.py`). | A genuinely compromised allowlisted domain would suppress URL signals (sender-authentication signals still apply). |
| 10 | **Supply chain:** a poisoned dependency or CI action | Dependencies are pinned to exact versions. | No hash pinning, no `pip-audit` and CI actions are pinned to version tags, not commit hashes. |
| 11 | **Personal data at rest:** cases contain addresses and subjects | `inbox/`, `cases/` and the cache are git-ignored. The cache stores hashed indicators and results, not raw URLs. | No retention policy and no encryption at rest; protect the output folder like any mailbox export. |
| 12 | **Tampered evaluation data** | Corpora are fetched at pinned commits and every file is verified against its git blob hash (`test_download_verifies_the_git_hash`). | Trust in the upstream repositories at those commits. |

The email-handling path contains no `eval`, `exec`, `pickle`, shell invocation or network listener, and configuration is loaded with `yaml.safe_load`. The only sub-process in the code is the optional evaluation harness, which runs `git` without a shell and with fixed arguments to fetch public test data. Nothing the tool reads is ever run.

## How this page was produced

Writing it found three weaknesses in the tool as first built; all three were fixed and are now covered by tests:

1. One unparseable file aborted the whole batch (threat 1).
2. A subject line such as `[click here](https://evil.test)` was copied into the markdown report unescaped (threat 3).
3. A URL containing the recipient's address was still sent to VirusTotal as a lookup key, which contradicted the "lookups only" privacy claim (threat 5).

## Next steps, in priority order

1. Parse each email in a sub-process with a timeout and memory limit (threat 1).
2. Fuzz the parsing and analysis path (threats 1 and 2).
3. Add secret scanning, `pip-audit` and commit-pinned CI actions (threats 4 and 10).
4. Evaluate on an organisation's own labelled reports before trusting any weight (threat 8).
