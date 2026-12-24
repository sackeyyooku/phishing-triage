"""Tests for weaknesses found while writing the threat model: each one is a regression test."""
from __future__ import annotations

import base64
import json
import re

from phishtriage import cli, pipeline
from phishtriage.enrich.base import Enricher
from phishtriage.extract import build_indicators, embeds_recipient
from phishtriage.parser import parse_eml
from phishtriage.pipeline import collect_files, triage, write_outputs
from phishtriage.report import render_case_md
from phishtriage.util import clean_cell
from tests.conftest import NOW

GOOD = """From: Someone <a@sender.test>
To: alice@example-corp.test
Subject: hello
Message-ID: <good-1@sender.test>

Plain body with no links.
"""


def mail(tmp_path, name, subject="hello", from_name="Someone", body="Plain body.", extra_headers="", mid=None):
    text = (f"From: {from_name} <a@sender.test>\nTo: alice@example-corp.test\nSubject: {subject}\n"
            f"Message-ID: <{mid or name}@sender.test>\n{extra_headers}\n{body}\n")
    path = tmp_path / name
    path.write_text(text)
    return path


# ------------------------------------------------------------------ one bad file must not hide the others
def test_a_file_that_crashes_the_parser_is_listed_and_the_batch_continues(tmp_path, settings, monkeypatch):
    (tmp_path / "good.eml").write_text(GOOD)
    (tmp_path / "bad.eml").write_text(GOOD.replace("good-1", "bad-1"))
    real = pipeline.parse_eml
    monkeypatch.setattr(pipeline, "parse_eml", lambda p: (_ for _ in ()).throw(ValueError("boom")) if p.name == "bad.eml" else real(p))
    cases, _, _, failures = triage(collect_files([tmp_path]), settings, Enricher([], settings.limits), NOW)
    assert len(cases) == 1 and failures == [(str(tmp_path / "bad.eml"), "could not be parsed (ValueError)")]


def test_oversized_files_are_refused_before_parsing(tmp_path, settings, monkeypatch):
    (tmp_path / "big.eml").write_text(GOOD)
    monkeypatch.setattr(pipeline, "MAX_FILE_BYTES", 10)
    cases, _, _, failures = triage(collect_files([tmp_path]), settings, Enricher([], settings.limits), NOW)
    assert cases == [] and "refused" in failures[0][1]


def test_failures_appear_in_the_queue_and_the_exit_code(tmp_path, settings, monkeypatch, capsys):
    (tmp_path / "bad.eml").write_text(GOOD)
    monkeypatch.setattr(pipeline, "MAX_FILE_BYTES", 10)
    out = tmp_path / "out"
    code = cli.main(["triage", str(tmp_path), "--mode", "none", "--out", str(out), "--now", "2026-11-13T09:00:00Z"])
    assert code == 1 and "could not analyse" in capsys.readouterr().err
    assert "Files that could not be analysed" in (out / "queue.md").read_text()


def test_binary_garbage_does_not_crash_triage(tmp_path, settings):
    (tmp_path / "junk.eml").write_bytes(bytes(range(256)) * 50)
    result = triage(collect_files([tmp_path]), settings, Enricher([], settings.limits), NOW)
    assert len(result.cases) + len(result.failures) == 1


# ------------------------------------------------------------------ attacker text must not become live markup
def test_clean_cell_neutralises_markdown_and_html():
    nasty = "[click](https://evil.test/x) <img src=x onerror=1> `code` *b* _i_ | #h"
    out = clean_cell(nasty, 300)
    assert not re.search(r"(?<!\\)[<>\[\]()`*_#|]", out.replace("[.]", ""))      # every markup character is backslash-escaped
    assert "https://" not in out
    assert "hxxps://evil[.]test/x" in out.replace("\\", "") and "\\|" in out
    assert clean_cell("a [.] b") == "a [.] b"           # defanged markers stay readable


def test_reports_do_not_render_attacker_links(tmp_path, settings):
    path = mail(tmp_path, "inj.eml", subject="[Invoice](https://evil.test/pay) <script>x</script>",
                from_name="[Bank](https://evil.test/login)")
    cases, *_ = triage([path], settings, Enricher([], settings.limits), NOW)
    md = render_case_md(cases[0])
    for text in (md,):
        assert "](https://" not in text and "](http" not in text and "<script>" not in text
        assert "https://evil.test" not in text


# ------------------------------------------------------------------ privacy: recipient-bearing URLs are not sent anywhere
class Counting:
    name, kinds = "virustotal", frozenset({"url", "domain"})

    def __init__(self):
        self.seen = []

    def lookup(self, kind, indicator):
        from phishtriage.models import IntelResult
        self.seen.append((kind, indicator))
        return IntelResult(self.name, kind, indicator, "not_found")


def test_embeds_recipient_detects_plain_encoded_and_base64():
    rcpt = ["alice@example-corp.test"]
    b64 = base64.b64encode(b"alice@example-corp.test").decode().rstrip("=")
    assert embeds_recipient("https://x.test/?u=alice%40example-corp.test", rcpt)
    assert embeds_recipient("https://x.test/?u=alice@example-corp.test", rcpt)
    assert embeds_recipient(f"https://x.test/?t={b64}", rcpt)
    assert not embeds_recipient("https://x.test/?u=someone-else", rcpt)


def test_recipient_bearing_urls_are_withheld_but_their_domain_is_still_checked(tmp_path, settings):
    body = "see https://phish.test/login?u=alice%40example-corp.test and https://other.test/page"
    path = mail(tmp_path, "w.eml", body=body)
    provider = Counting()
    cases, *_ = triage([path], settings, Enricher([provider], settings.limits), NOW)
    looked_up_urls = {i for k, i in provider.seen if k == "url"}
    assert looked_up_urls == {"https://other.test/page"}                       # the personalised URL was not sent
    assert ("domain", "phish.test") in provider.seen                           # but its host still is
    case = cases[0]
    assert case.indicators.withheld_urls == ["https://phish.test/login?u=alice%40example-corp.test"]
    assert "URL_RECIPIENT_EMBEDDED" in {s.id for s in case.assessment.reasons}
    assert "not sent to any third party" in render_case_md(case)


def test_withheld_urls_are_recorded_in_json(tmp_path, settings):
    path = mail(tmp_path, "j.eml", body="https://phish.test/?e=alice@example-corp.test")
    cases, *_ = triage([path], settings, Enricher([], settings.limits), NOW)
    write_outputs(cases, [], [], settings, tmp_path / "o", ("json",), NOW)
    data = json.loads(next((tmp_path / "o" / "cases").glob("*.json")).read_text())
    assert data["indicators"]["withheld_urls"]
