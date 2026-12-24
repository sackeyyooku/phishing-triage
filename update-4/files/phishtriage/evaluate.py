"""Evaluate the email-only rules on public real-world corpora.

  python -m phishtriage.evaluate fetch              download the pinned samples into .cache/corpora (needs git)
  python -m phishtriage.evaluate run --split dev    numbers on the development half (used while tuning)
  python -m phishtriage.evaluate run --split test --write   held-out half; writes docs/evaluation.md

Corpora (never copied into this repository; fetched at pinned commits):
  phishing: rf-peixoto/phishing_pot, real phishing collected by honeypots, licence CC BY-NC 4.0
  legitimate: the Apache SpamAssassin public corpus (easy_ham, easy_ham_2, hard_ham), via a GitHub mirror
Only aggregate statistics are ever printed or written, never message content or addresses.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import os
import random
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .analysis import email_signals
from .config import ROOT, load_settings
from .extract import build_indicators
from .parser import parse_eml
from .scoring import assess

PHISH_URL, PHISH_SHA = "https://github.com/rf-peixoto/phishing_pot.git", "9bd4695f987b79e67d72c3b274aa91458b041b52"
HAM_URL, HAM_SHA = "https://github.com/dmitrynogin/SpamAssassin.git", "e9ce73fe5ab4834eaa2abe2fed0a6198b3e9d9dc"
PHISH_RAW = f"https://raw.githubusercontent.com/rf-peixoto/phishing_pot/{PHISH_SHA}/"
HAM_RAW = f"https://raw.githubusercontent.com/dmitrynogin/SpamAssassin/{HAM_SHA}/"
SEED = 20261216
RECENT_WINDOW, N_PHISH, N_EASY_HAM = 3000, 600, 350
CORPORA = Path(os.environ.get("PHISHTRIAGE_CORPORA", ROOT / ".cache" / "corpora"))
NOW = datetime(2026, 12, 16, 9, 0, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Item:
    path: Path
    label: str      # phish | ham
    group: str      # phishing_pot | easy_ham | easy_ham_2 | hard_ham
    split: str      # dev | test


# ------------------------------------------------------------------ selection and fetching
def split_of(key: str) -> str:
    """Stable dev/test assignment from the file name alone: no peeking, no randomness."""
    return "dev" if int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % 2 == 0 else "test"


def _git(*args: str, cwd: Path | None = None) -> str:
    try:
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout
    except FileNotFoundError:
        sys.exit("git is not installed. Install it (on a Mac, run `xcode-select --install`) and try again.")
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"git {args[0]} failed: {(exc.stderr or '').strip().splitlines()[-1:] or 'no details'}") from None


def _tree(repo: Path, sha: str, prefix: str) -> list[tuple[str, str]]:
    """(path, git blob id) for every file under prefix at the pinned commit, from a metadata-only copy of the repo."""
    entries = []
    for line in _git("ls-tree", "-r", sha, prefix, cwd=repo).splitlines():
        meta, path = line.split("\t", 1)
        entries.append((path, meta.split()[2]))
    return entries


def _sample_number(path: str) -> int:
    return int(path.rsplit("sample-", 1)[1].split(".")[0])


def select_paths(phish_tree: list[str], ham_trees: dict[str, list[str]]) -> tuple[list[str], dict[str, list[str]]]:
    rng = random.Random(SEED)
    recent = sorted(phish_tree, key=_sample_number)[-RECENT_WINDOW:]
    phish = sorted(rng.sample(recent, N_PHISH))
    easy = sorted(p for g in ("easy_ham", "easy_ham_2") for p in ham_trees[g])
    easy_pick = set(rng.sample(easy, N_EASY_HAM))
    ham = {"hard_ham": sorted(ham_trees["hard_ham"])}
    for group in ("easy_ham", "easy_ham_2"):
        ham[group] = sorted(p for p in ham_trees[group] if p in easy_pick)
    return phish, ham


def _prepare(name: str, url: str, sha: str) -> Path:
    """A file list for exactly one commit, without downloading any file contents (a second or two)."""
    target = CORPORA / name
    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        _git("init", "--quiet", cwd=target)
        _git("remote", "add", "origin", url, cwd=target)
        _git("config", "remote.origin.promisor", "true", cwd=target)
        _git("config", "remote.origin.partialclonefilter", "blob:none", cwd=target)
    _git("fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", sha, cwd=target)
    return target


def _blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _download(raw_base: str, dest_root: Path, path: str, blob: str) -> None:
    """Fetch one file from GitHub's raw endpoint and verify it against its git blob id (tamper-evident, resumable)."""
    dest = dest_root / path
    if dest.exists() and _blob_id(dest.read_bytes()) == blob:
        return
    url = raw_base + urllib.parse.quote(path)
    for attempt in range(1, 5):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            if _blob_id(data) != blob:
                raise ValueError("hash mismatch")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            return
        except (OSError, ValueError):
            if attempt == 4:
                raise RuntimeError(f"could not download {path}") from None
            time.sleep(2 * attempt)


def _download_all(raw_base: str, dest_root: Path, entries: list[tuple[str, str]]) -> None:
    done = 0
    with ThreadPoolExecutor(max_workers=8) as pool:
        for _ in pool.map(lambda e: _download(raw_base, dest_root, *e), entries):
            done += 1
            if done % 100 == 0 or done == len(entries):
                print(f"  {done}/{len(entries)}")


def _plan() -> tuple[dict[str, str], dict[str, str], list[str], dict[str, list[str]]]:
    phish_repo, ham_repo = CORPORA / "phishing_pot", CORPORA / "spamassassin"
    phish_entries = dict(_tree(phish_repo, PHISH_SHA, "email/"))
    ham_entries = {g: dict(_tree(ham_repo, HAM_SHA, f"{g}/")) for g in ("easy_ham", "easy_ham_2", "hard_ham")}
    phish, ham = select_paths(list(phish_entries), {g: list(e) for g, e in ham_entries.items()})
    ham_blobs = {p: b for g in ham_entries.values() for p, b in g.items()}
    return phish_entries, ham_blobs, phish, ham


def fetch() -> None:
    CORPORA.mkdir(parents=True, exist_ok=True)
    print("reading the pinned file lists ...")
    _prepare("phishing_pot", PHISH_URL, PHISH_SHA)
    _prepare("spamassassin", HAM_URL, HAM_SHA)
    phish_blobs, ham_blobs, phish, ham = _plan()
    ham_paths = [p for g in ham.values() for p in g]
    print(f"downloading {len(phish)} phishing and {len(ham_paths)} legitimate emails, each verified against its git hash ...")
    _download_all(PHISH_RAW, CORPORA / "files" / "phishing_pot", [(p, phish_blobs[p]) for p in phish])
    _download_all(HAM_RAW, CORPORA / "files" / "spamassassin", [(p, ham_blobs[p]) for p in ham_paths])
    print("done:", CORPORA / "files")


def load_items() -> list[Item]:
    if not (CORPORA / "phishing_pot" / ".git").exists() or not (CORPORA / "spamassassin" / ".git").exists():
        sys.exit("Corpora not found. Run: python -m phishtriage.evaluate fetch")
    _, _, phish, ham = _plan()
    phish_root, ham_root = CORPORA / "files" / "phishing_pot", CORPORA / "files" / "spamassassin"
    items = [Item(phish_root / p, "phish", "phishing_pot", split_of(p)) for p in phish]
    items += [Item(ham_root / p, "ham", group, split_of(p)) for group, paths in ham.items() for p in paths]
    missing = [i for i in items if not i.path.exists()]
    if missing:
        sys.exit(f"{len(missing)} sample files are missing; run the fetch step again.")
    return items


# ------------------------------------------------------------------ running
def evaluate_items(items: list[Item], settings) -> list[dict]:
    results = []
    for item in items:
        start = time.perf_counter()
        row = {"label": item.label, "group": item.group, "split": item.split, "error": None, "signals": [],
               "verdict": None, "score": None, "has_url": False, "has_attachment": False, "has_auth": False}
        try:
            parsed = parse_eml(item.path)
            indicators = build_indicators(parsed, settings)
            signals = email_signals(parsed, indicators, settings)
            assessment = assess(signals, [], settings, NOW)
            row.update(signals=[s.id for s in signals], verdict=assessment.verdict, score=assessment.score,
                       has_url=bool(indicators.urls), has_attachment=bool(parsed.attachments), has_auth=bool(parsed.auth))
        except Exception as exc:  # a crash on real mail is a finding, not something to hide
            row["error"] = type(exc).__name__
        row["ms"] = (time.perf_counter() - start) * 1000
        results.append(row)
    return results


# ------------------------------------------------------------------ statistics
def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% (95% CI {100 * lo:.1f} to {100 * hi:.1f}%)" if n else "n/a"


def summarise(rows: list[dict]) -> dict:
    ok = [r for r in rows if r["error"] is None]
    phish, ham = [r for r in ok if r["label"] == "phish"], [r for r in ok if r["label"] == "ham"]
    flagged = lambda rs: sum(r["verdict"] != "likely-benign" for r in rs)
    malicious = lambda rs: sum(r["verdict"] == "malicious" for r in rs)
    return {
        "n_phish": len(phish), "n_ham": len(ham), "errors": Counter(r["error"] for r in rows if r["error"]),
        "phish_flagged": flagged(phish), "phish_malicious": malicious(phish),
        "ham_flagged": flagged(ham), "ham_malicious": malicious(ham),
        "by_group": {g: (len([r for r in ham if r["group"] == g]), flagged([r for r in ham if r["group"] == g]))
                     for g in ("easy_ham", "easy_ham_2", "hard_ham")},
    }


def rule_table(rows: list[dict]) -> list[tuple[str, int, int, int, int]]:
    ok = [r for r in rows if r["error"] is None]
    phish, ham = [r for r in ok if r["label"] == "phish"], [r for r in ok if r["label"] == "ham"]
    names = sorted({s for r in ok for s in r["signals"]})
    table = [(n, sum(n in r["signals"] for r in phish), len(phish), sum(n in r["signals"] for r in ham), len(ham)) for n in names]
    return sorted(table, key=lambda t: -(t[1] / max(t[2], 1)))


def auc(rows: list[dict]) -> float:
    """Probability that a random phishing email scores higher than a random legitimate one (ties count half)."""
    ph = [r["score"] for r in rows if r["error"] is None and r["label"] == "phish"]
    hm = [r["score"] for r in rows if r["error"] is None and r["label"] == "ham"]
    return sum((p > h) + 0.5 * (p == h) for p in ph for h in hm) / (len(ph) * len(hm)) if ph and hm else float("nan")


def roc_row(rows: list[dict], threshold: int) -> tuple[float, float]:
    ph = [r["score"] for r in rows if r["error"] is None and r["label"] == "phish"]
    hm = [r["score"] for r in rows if r["error"] is None and r["label"] == "ham"]
    return sum(s >= threshold for s in ph) / len(ph), sum(s >= threshold for s in hm) / len(hm)


def without_rules(rows: list[dict], settings, prefix: str) -> list[dict]:
    """Re-score every email as if rules starting with `prefix` did not exist (an ablation)."""
    out = []
    for r in rows:
        if r["error"] is not None:
            out.append(r)
            continue
        kept = [s for s in r["signals"] if not s.startswith(prefix)]
        out.append({**r, "signals": kept, "score": min(100, sum(settings.weight(s) for s in kept))})
    return out


def share(rows: list[dict], label: str, key: str) -> float:
    pool = [r for r in rows if r["error"] is None and r["label"] == label]
    return 100 * sum(bool(r[key]) for r in pool) / len(pool) if pool else 0.0


def buckets(rows: list[dict], label: str, low: int = 20) -> list[int]:
    scores = [r["score"] for r in rows if r["error"] is None and r["label"] == label]
    return [sum(s == 0 for s in scores), sum(0 < s < low for s in scores), sum(low <= s < 70 for s in scores), sum(s >= 70 for s in scores)]


def missed_breakdown(rows: list[dict]) -> Counter:
    missed = [r for r in rows if r["error"] is None and r["label"] == "phish" and r["verdict"] == "likely-benign"]
    c = Counter()
    for r in missed:
        c["no link and no attachment" if not r["has_url"] and not r["has_attachment"] else
          "has a link, but no rule fired" if r["has_url"] and not r["signals"] else
          "some signals, below the threshold"] += 1
        c["of the missed phishing, how many carried no authentication results"] += not r["has_auth"]
    return c


def false_positive_causes(rows: list[dict]) -> Counter:
    c = Counter()
    for r in rows:
        if r["error"] is None and r["label"] == "ham" and r["verdict"] != "likely-benign":
            c.update(r["signals"])
    return c


# ------------------------------------------------------------------ report
def render_report(dev: list[dict], test: list[dict], settings) -> str:
    d, t = summarise(dev), summarise(test)
    perf = [r["ms"] for r in dev + test]
    lines = [
        "# Evaluation on real emails", "",
        "_Generated by `python -m phishtriage.evaluate`. Email-only signals: no threat-intelligence lookups were possible offline._", "",
        "## Method", "",
        f"- **Real phishing:** {N_PHISH} emails sampled at random (seed {SEED}) from the most recent {RECENT_WINDOW} of "
        f"[rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) at commit `{PHISH_SHA[:10]}` "
        "(honeypot-collected, licence CC BY-NC 4.0, fetched at run time and never redistributed here).",
        f"- **Legitimate mail:** all 250 `hard_ham` plus {N_EASY_HAM} sampled from `easy_ham` and `easy_ham_2` of the Apache "
        f"SpamAssassin public corpus (GitHub mirror at commit `{HAM_SHA[:10]}`).",
        "- **Dev/test split:** each file is assigned by a hash of its name. Rules and weights were tuned on the **dev** half only. "
        "The **test** half was run once at the end, so its numbers were not used to tune anything.",
        f"- **Flagged** means a verdict of suspicious or malicious (score {settings.thresholds['suspicious']} or more). **Malicious-level** means 70 or more.",
        "", "## What the first run found, and what changed (dev half)", "",
        "| Step | Phishing flagged | Legitimate flagged | What happened |", "|---|---:|---:|---|",
        "| First run, threshold 35 | 39.8% | 0.3% | Looked good, but the numbers were inflated: the look-alike rule fired on 43% of phishing, mostly on "
        "`*.onmicrosoft.com` and `storage.googleapis.com`, which are Microsoft's and Google's own domains that attackers abuse. Right outcome, wrong reason. |",
        "| After fixing the rules, threshold 35 | 1.6% | 0.0% | Shared services are no longer called look-alikes (and are scored as weak shared-infrastructure signals instead). "
        "Weak rules that fire more often on legitimate mail were demoted. Display-name spoofing, brand-domain link mismatch and non-English phrases were added. "
        "Honest email-only recall at a threshold of 35 is tiny. |",
        "| Threshold 20 (shipped) | 46.8% | 2.0% | Chosen from the dev ROC as the lowest threshold with a false-positive rate of 2% or less. |", "",
        "## Results", "",
        "| | Dev (tuning) | Test (held out) |", "|---|---|---|",
        f"| Phishing flagged (recall) | {rate(d['phish_flagged'], d['n_phish'])} | {rate(t['phish_flagged'], t['n_phish'])} |",
        f"| Phishing at malicious level | {rate(d['phish_malicious'], d['n_phish'])} | {rate(t['phish_malicious'], t['n_phish'])} |",
        f"| Legitimate flagged (false positives) | {rate(d['ham_flagged'], d['n_ham'])} | {rate(t['ham_flagged'], t['n_ham'])} |",
        f"| Legitimate at malicious level | {rate(d['ham_malicious'], d['n_ham'])} | {rate(t['ham_malicious'], t['n_ham'])} |", "",
        "False positives by legitimate-mail group (test): " + "; ".join(f"{g}: {k}/{n}" for g, (n, k) in t["by_group"].items()) + ".", "",
        f"**Ranking quality (AUC, threshold-free):** dev {auc(dev):.3f}, test {auc(test):.3f}. This is the chance that a random phishing "
        "email scores higher than a random legitimate one (0.5 is a coin flip, 1.0 is perfect).", "",
        "### Is the result inflated by a quirk of the data?", "",
        f"Yes, partly. Authentication results are present in {share(dev + test, 'phish', 'has_auth'):.0f}% of the phishing but "
        f"{share(dev + test, 'ham', 'has_auth'):.0f}% of the legitimate mail, so the authentication rules (SPF, DKIM, DMARC) separate the classes through a property of "
        "the corpora, not of the rules. Removing those rules gives the more honest figure:", "",
        "| At the shipped threshold | Dev | Test |", "|---|---|---|",
        f"| All rules: recall / false positives | {100 * roc_row(dev, settings.thresholds['suspicious'])[0]:.1f}% / {100 * roc_row(dev, settings.thresholds['suspicious'])[1]:.1f}% | "
        f"{100 * roc_row(test, settings.thresholds['suspicious'])[0]:.1f}% / {100 * roc_row(test, settings.thresholds['suspicious'])[1]:.1f}% |",
        f"| Without authentication rules: recall / false positives | {100 * roc_row(without_rules(dev, settings, 'AUTH_'), settings.thresholds['suspicious'])[0]:.1f}% / "
        f"{100 * roc_row(without_rules(dev, settings, 'AUTH_'), settings.thresholds['suspicious'])[1]:.1f}% | "
        f"{100 * roc_row(without_rules(test, settings, 'AUTH_'), settings.thresholds['suspicious'])[0]:.1f}% / "
        f"{100 * roc_row(without_rules(test, settings, 'AUTH_'), settings.thresholds['suspicious'])[1]:.1f}% |",
        f"| Without authentication rules: AUC | {auc(without_rules(dev, settings, 'AUTH_')):.3f} | {auc(without_rules(test, settings, 'AUTH_')):.3f} |", "",
        "**In plain terms:** the first row is what the tool does on this data; the second is the safer thing to quote, because it does not lean on the "
        "authentication artifact. The tool never reaches the malicious level on email evidence alone, by design: that level needs a strong "
        "threat-intelligence hit (see the live verification). Ranking quality is what makes the queue order useful even where the flag threshold is not.", "",
        "### Choosing the threshold", "",
        "The dev half set the \"suspicious\" threshold at the lowest value with a false-positive rate of 2% or less. The test column then shows "
        "whether that choice held up on mail the choice never saw.", "",
        "| Threshold | Dev recall | Dev false positives | Test recall | Test false positives |", "|---:|---:|---:|---:|---:|"]
    for th in (10, 15, 20, 25, 30, 35):
        (dr, df), (tr, tf) = roc_row(dev, th), roc_row(test, th)
        mark = " (shipped)" if th == settings.thresholds["suspicious"] else ""
        lines.append(f"| {th}{mark} | {100 * dr:.1f}% | {100 * df:.1f}% | {100 * tr:.1f}% | {100 * tf:.1f}% |")
    lines += ["",
        "### Score distribution (test half)", "",
        "| Class | score 0 | 1 to 19 | 20 to 69 | 70 and above |", "|---|---:|---:|---:|---:|",
        "| Phishing | " + " | ".join(map(str, buckets(test, "phish"))) + " |",
        "| Legitimate | " + " | ".join(map(str, buckets(test, "ham"))) + " |", "",
        "### What each rule does (dev half)", "",
        "| Rule | Fires on phishing | Fires on legitimate mail |", "|---|---:|---:|",
    ]
    for name, kp, n_p, kh, n_h in rule_table(dev):
        lines.append(f"| `{name}` | {100 * kp / n_p:.1f}% ({kp}) | {100 * kh / n_h:.1f}% ({kh}) |")
    lines += ["", "### Where it still fails (test half)", "", "Missed phishing, by what the email contained:", ""]
    for reason, count in missed_breakdown(test).most_common():
        lines.append(f"- {reason}: {count}")
    causes = false_positive_causes(test)
    lines += ["", "Rules behind the legitimate mail that was flagged: " + (", ".join(f"`{k}` ({v})" for k, v in causes.most_common()) or "none") + ".", "",
              "## Robustness", "",
              f"- Parse or analysis crashes on {len(dev) + len(test)} real emails: **{sum(d['errors'].values()) + sum(t['errors'].values())}**"
              + (f" ({dict(d['errors'] + t['errors'])})" if d["errors"] or t["errors"] else "."),
              f"- Time per email: median {statistics.median(perf):.1f} ms, 99th percentile {sorted(perf)[int(0.99 * len(perf)) - 1]:.0f} ms, "
              f"slowest {max(perf):.0f} ms.", "",
              "## Read this before quoting the numbers", "",
              "- **Not production performance.** The phishing is honeypot mail, heavy on mass campaigns and many languages. The legitimate mail is "
              "2002 to 2003 mailing-list and newsletter traffic: no modern authentication headers, no modern marketing HTML. A public corpus of modern "
              "legitimate mail with full headers does not exist because real inboxes are private.",
              f"- **Authentication coverage differs by class.** SPF, DKIM or DMARC results are present in {share(dev + test, 'phish', 'has_auth'):.0f}% of the "
              f"phishing but {share(dev + test, 'ham', 'has_auth'):.0f}% of the legitimate mail (2002 to 2003 predates them), so the authentication rules can "
              "fire on phishing and never on this legitimate set. Their false-positive behaviour on modern mail is not measured here.",
              "- **Email-only.** Threat-intelligence lookups were not part of this run, and they are where much of the real signal comes from.",
              "- **Language coverage is shallow.** The phrase lists cover English plus starter sets for Spanish, Portuguese, French, German and Italian, and "
              "the brand list is mostly English and UK. Phishing in other languages relies on the non-language signals.",
              "- Labels come from the corpora and contain some noise (spam-like mail in the phishing set).",
              "- Prevalence is 50% by construction. At a realistic base rate (most reported mail is not phishing) the false positive rate matters far more "
              "than recall.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishtriage.evaluate", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("fetch", help="download the pinned samples")
    run = sub.add_parser("run", help="evaluate")
    run.add_argument("--split", choices=["dev", "test"], default="dev")
    run.add_argument("--write", action="store_true", help="write docs/evaluation.md (needs --split test; runs both halves)")
    args = parser.parse_args(argv)
    if args.command == "fetch":
        fetch()
        return 0
    settings = load_settings(NOW.date())
    items = load_items()
    if args.write:
        if args.split != "test":
            sys.exit("--write needs --split test: the report always includes the held-out half")
        dev = evaluate_items([i for i in items if i.split == "dev"], settings)
        test = evaluate_items([i for i in items if i.split == "test"], settings)
        out = ROOT / "docs" / "evaluation.md"
        out.write_text(render_report(dev, test, settings), encoding="utf-8")
        print("wrote", out)
        return 0
    rows = evaluate_items([i for i in items if i.split == args.split], settings)
    s = summarise(rows)
    print(f"[{args.split}] phishing {rate(s['phish_flagged'], s['n_phish'])} flagged, {rate(s['phish_malicious'], s['n_phish'])} malicious-level")
    print(f"[{args.split}] legitimate {rate(s['ham_flagged'], s['n_ham'])} flagged, {rate(s['ham_malicious'], s['n_ham'])} malicious-level")
    print("by group:", {g: f"{k}/{n}" for g, (n, k) in s["by_group"].items()})
    print("crashes:", dict(s["errors"]) or "none")
    print("rules (phish% / ham%):", ", ".join(f"{n} {100*kp/n_p:.0f}/{100*kh/n_h:.0f}" for n, kp, n_p, kh, n_h in rule_table(rows)))
    print("missed phishing:", dict(missed_breakdown(rows)))
    print("false-positive causes:", dict(false_positive_causes(rows)))
    print("score buckets phish:", buckets(rows, "phish"), "ham:", buckets(rows, "ham"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
