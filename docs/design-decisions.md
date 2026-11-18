# Design decisions

## Principles carried over from detection-as-code

- **Test against something real, and say what is not tested.** The offline suite covers parsing, signals, scoring, caching,
  rate limiting and reporting. The live API calls are the unverified part, and the README says so.
- **Exceptions are decisions.** The allowlist rejects entries without an owner, reason and expiry, ignores expired ones, and
  never matches by suffix. Tests cover each rule, including `example-corp.test.evil.test` not matching `example-corp.test`.
- **Output is a leak surface.** Reports go to terminals, tickets and screenshots, so secrets are never printed and indicators
  are defanged.

## Choices

**Additive, explainable scoring.** A black-box model cannot be defended to an analyst or tuned after one bad call. Each rule has
a named weight in `config/scoring.yml`, appears with its evidence in the case, and counts at most once. Intel signals take the
highest tier per provider, so five look-ups hitting the same malicious URL do not stack. A file flagged by 10 or more engines
forces `malicious` regardless of the sum.

**Lookups, not submissions.** VirusTotal URL and file lookups use the identifier of the indicator; urlscan.io is queried through
its search API; AbuseIPDB is a read-only check. Nothing is submitted, because phishing URLs often contain the recipient's address.

**Bounded, polite enrichment.** At most three URLs, three domains, three files and two IPs per email (configurable), ordered by
how suspicious they look so the quota goes to the right indicators. A token-style limiter spaces VirusTotal calls (default
four per minute), a SQLite cache avoids repeat lookups, and one rate-limit response disables that provider for the rest of the run.

**Reports travel, so they are defanged.** URLs, domains and IPs appear as `hxxps://evil[.]test` in markdown. JSON keeps raw values
for machines.

**Reported emails arrive as attachments.** Users usually forward a suspect message as `message/rfc822`; the parser analyses the
inner message and records who reported it, instead of scoring the wrapper.

**Campaigns and duplicates.** The case ID derives from the Message-ID (or the file hash), so the same message reported twice is
one case. Non-benign cases sharing a sender or link domain are grouped into a campaign, so one action can cover many reports.

## Findings from the live runs

Running against the real services, not just fakes, changed the design in four places:

- **A provider rejecting an indicator is not a failure.** VirusTotal answers HTTP 400 for a reserved `.test` hostname. That is
  now the status `invalid`, counted as a completed lookup, so the report no longer warns that "lookups did not complete".
- **Single-engine hits are noise.** `bit.ly` showed 2 of 92 engines flagging it. Only 3 or more engines now earn the label
  "malicious"; 1 or 2 are "suspicious" and still score at the low tier. Domain reputation is shown but never scored, because
  shorteners and large platforms always collect a few detections.
- **Use confidence, not report counts.** `8.8.8.8` has 198 abuse reports yet 0% confidence. Scoring reads AbuseIPDB's
  confidence value, never the raw count.
- **Confidence describes the verdict, not the threat.** A clean email with clean intelligence is now "high" confidence benign.

## Testing approach

- Unit tests for every module; provider tests use API-shaped responses and a fake HTTP client.
- Scenario tests over nine synthetic emails, including two false-positive guards (a genuine newsletter, a genuine Microsoft notice).
- A consistency test proves the recorded demo intelligence matches indicators the samples actually contain.
- Mutation checks: six deliberate bugs were introduced (suffix allowlist matching, missing brand-in-domain detection, dropped
  forced-malicious flag, expired allowlist entries still applying, a provider error echoing its message, indicators not defanged)
  and each one made tests fail.

## Known weaknesses

- Live providers are verified on a small scale only, not at volume (see `live-verification.md`).
- Weights, phrase lists and the brand list are starter values, not tuned on real traffic.
- No redirect following, no attachment content analysis, weak coverage of link-free business email compromise.
- The tiny public-suffix list can mis-group unusual domains.
