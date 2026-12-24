"""Tests for the evaluation harness itself. They use synthetic data: no corpus download is needed."""
from __future__ import annotations

import math

import pytest

from phishtriage import evaluate as ev


def row(label, score, signals=(), error=None, **extra):
    base = {"label": label, "group": "g", "split": "dev", "error": error, "signals": list(signals), "verdict": None,
            "score": score, "has_url": True, "has_attachment": False, "has_auth": True, "ms": 5.0}
    if score is not None:
        base["verdict"] = "malicious" if score >= 70 else "suspicious" if score >= 20 else "likely-benign"
    return {**base, **extra}


def test_wilson_interval_behaves():
    assert ev.wilson(0, 0) == (0.0, 0.0)
    lo, hi = ev.wilson(5, 10)
    assert 0.23 < lo < 0.24 and 0.76 < hi < 0.77
    assert ev.wilson(0, 50)[0] == 0.0 and ev.wilson(50, 50)[1] == 1.0
    assert ev.wilson(10, 100)[0] < 0.10 < ev.wilson(10, 100)[1]


def test_dev_test_split_is_stable_and_balanced():
    names = [f"email/sample-{i}.eml" for i in range(10_000)]
    splits = [ev.split_of(n) for n in names]
    assert splits == [ev.split_of(n) for n in names]
    assert 0.47 < splits.count("dev") / len(splits) < 0.53


def trees():
    phish = [f"email/sample-{i}.eml" for i in range(1, 5001)]
    ham = {"easy_ham": [f"easy_ham/{i:05d}.a" for i in range(2500)],
           "easy_ham_2": [f"easy_ham_2/{i:05d}.b" for i in range(1400)],
           "hard_ham": [f"hard_ham/{i:05d}.c" for i in range(250)]}
    return phish, ham


def test_selection_is_deterministic_and_has_the_documented_shape():
    phish, ham = trees()
    a, b = ev.select_paths(phish, ham), ev.select_paths(phish, ham)
    assert a == b
    picked_phish, picked_ham = a
    assert len(picked_phish) == ev.N_PHISH and len(set(picked_phish)) == ev.N_PHISH
    assert min(ev._sample_number(p) for p in picked_phish) > 5000 - ev.RECENT_WINDOW      # only recent samples
    assert len(picked_ham["hard_ham"]) == 250
    assert len(picked_ham["easy_ham"]) + len(picked_ham["easy_ham_2"]) == ev.N_EASY_HAM


def test_auc_perfect_random_and_ties():
    perfect = [row("phish", 50)] * 3 + [row("ham", 0)] * 3
    assert ev.auc(perfect) == 1.0
    assert ev.auc([row("phish", 10)] * 2 + [row("ham", 10)] * 2) == 0.5
    assert math.isnan(ev.auc([row("phish", 10)]))


def test_roc_rows_and_buckets():
    rows = [row("phish", 0), row("phish", 10), row("phish", 30), row("phish", 80),
            row("ham", 0), row("ham", 5), row("ham", 25), row("ham", 0)]
    assert ev.roc_row(rows, 20) == (0.5, 0.25)
    assert ev.buckets(rows, "phish") == [1, 1, 1, 1] and ev.buckets(rows, "ham") == [2, 1, 1, 0]


def test_crashed_emails_are_excluded_from_metrics_but_counted(settings):
    rows = [row("phish", 40), row("ham", 0), row("phish", None, error="ValueError")]
    s = ev.summarise(rows)
    assert (s["n_phish"], s["n_ham"], s["errors"]["ValueError"]) == (1, 1, 1)


def test_ablation_removes_a_rule_family_and_rescores(settings):
    rows = [row("phish", settings.weight("AUTH_SPF_FAIL") + settings.weight("URGENCY_LANGUAGE"), ["AUTH_SPF_FAIL", "URGENCY_LANGUAGE"])]
    (rescored,) = ev.without_rules(rows, settings, "AUTH_")
    assert rescored["signals"] == ["URGENCY_LANGUAGE"] and rescored["score"] == settings.weight("URGENCY_LANGUAGE")
    assert rows[0]["signals"] == ["AUTH_SPF_FAIL", "URGENCY_LANGUAGE"]          # the input is not mutated


def test_report_renders_every_section_from_synthetic_rows(settings):
    dev = [row("phish", 40, ["AUTH_SPF_FAIL"]), row("phish", 5, ["URGENCY_LANGUAGE"]), row("ham", 0), row("ham", 25, ["REPLYTO_MISMATCH"], group="hard_ham")]
    test = [row("phish", 45, ["AUTH_SPF_FAIL"]), row("phish", 0, has_url=False), row("ham", 0), row("ham", 3)]
    text = ev.render_report(dev, test, settings)
    for heading in ("## Method", "## Results", "### Is the result inflated by a quirk of the data?", "### Choosing the threshold",
                    "### What each rule does", "### Where it still fails", "## Robustness", "## Read this before quoting the numbers"):
        assert heading in text
    assert "(shipped)" in text and "Without authentication rules" in text


def test_blob_id_matches_git():
    assert ev._blob_id(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"      # `git hash-object` of "hello\n"


def test_download_verifies_the_git_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(ev.time, "sleep", lambda s: None)
    source = tmp_path / "remote"
    (source / "email").mkdir(parents=True)
    (source / "email" / "a.eml").write_bytes(b"hello\n")
    base = source.as_uri() + "/"
    dest = tmp_path / "files"
    ev._download(base, dest, "email/a.eml", "ce013625030ba8dba906f756967f9e9ca394464a")
    assert (dest / "email" / "a.eml").read_bytes() == b"hello\n"
    ev._download(base, dest, "email/a.eml", "ce013625030ba8dba906f756967f9e9ca394464a")      # already present: no re-download
    with pytest.raises(RuntimeError):
        ev._download(base, tmp_path / "other", "email/a.eml", "0" * 40)                      # tampered or wrong content
    assert not (tmp_path / "other" / "email" / "a.eml").exists()
