# Live verification

Run on 18 Nov 2026 with real API keys on the free tiers. Keys never appear in any output.

## One indicator at a time (`python -m phishtriage.lookup`)

| Indicator | Provider | Result |
|---|---|---|
| SHA-256 of the EICAR test file (`275a021b…fd0f`) | VirusTotal | malicious: 60 of 74 engines flag it, threat label `virus.eicar/test` |
| `hxxp://malware[.]wicar[.]org/data/eicar[.]com` (antivirus test URL, looked up and never opened) | VirusTotal | malicious: 18 of 93 engines, 1 suspicious |
| `example[.]com` | VirusTotal | clean: 0 of 92 engines |
| `example[.]com` | urlscan.io | clean: 0 of 3 recent scans malicious, 10 on record |
| `8[.]8[.]8[.]8` | AbuseIPDB | clean: abuse confidence 0% from 198 reports in 90 days |

The last row is why scoring uses AbuseIPDB's confidence value and never the raw report count.

## Two synthetic emails triaged with live lookups

| Case | Verdict | What the live lookups said |
|---|---|---|
| HMRC refund lure (shortener link) | suspicious, 53 | VirusTotal: no record for the URL; `bit[.]ly` 2 of 92 engines (not scored); urlscan.io: clean for `bit[.]ly`; the fake `.test` sender domain was rejected by VirusTotal as invalid; AbuseIPDB: clean |
| Genuine Microsoft sign-in notice | likely benign, 0 | VirusTotal: URL and domain clean (0 of 93, 0 of 92); urlscan.io: clean; AbuseIPDB: clean |

## What the live run found, and the fix

| Finding | Fix | Regression test |
|---|---|---|
| VirusTotal returned HTTP 400 for a `.test` hostname and the case warned that lookups failed | new status `invalid`, counted as completed | `test_a_rejected_indicator_is_invalid_not_a_failure` |
| `bit.ly` was labelled "malicious" on 2 of 92 engines | label "malicious" needs 3 or more engines | `test_one_or_two_engine_hits_are_suspicious_not_malicious` |
| A clean email showed "confidence: low" | confidence now describes the verdict | `test_confidence_describes_certainty_of_the_verdict` |
| A 53-point score said "capped at 100" | cap is mentioned only when it applied | `test_report_mentions_the_cap_only_when_it_applied` |

## Not verified

- Long runs that exhaust a free-tier quota. The rate-limit and circuit-breaker paths are tested with fake responses only.
- A real phishing campaign. Everything above used synthetic emails and public antivirus test indicators.
- Scoring weights are starting values, not tuned on real traffic.
