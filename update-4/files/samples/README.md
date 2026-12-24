# Sample data

Everything here is **synthetic**. Domains use the reserved `.test` TLD, IP addresses come from the documentation ranges,
attachments are harmless placeholders, and `demo_intel.json` is invented, not real threat intelligence.
Regenerate with `python scripts/generate_samples.py`.

| File | Scenario | Expected verdict |
|---|---|---|
| 01 | Legitimate newsletter that passes SPF, DKIM and DMARC | likely benign |
| 02 | Microsoft 365 credential phish: look-alike domain, mismatched link text | malicious |
| 03 | HMRC refund lure using a link shortener | suspicious |
| 04 | Invoice with an HTML attachment (demo intel flags the file) | suspicious without intel, malicious with |
| 05 | Macro-enabled contract (demo intel flags the file) | suspicious without intel, malicious with |
| 06 | CEO gift-card request (business email compromise) | suspicious |
| 07 | Second report of the Microsoft campaign | malicious, grouped with 02 |
| 08 | Genuine Microsoft sign-in notice (false-positive guard) | likely benign |
| 09 | DocuSign phish forwarded to the SOC as an attached message | malicious |
| 10 | HTML attachment whose script rebuilds a file in the browser (HTML smuggling) | suspicious |
