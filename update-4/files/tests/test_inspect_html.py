from __future__ import annotations

from phishtriage.extract import build_indicators, text_mismatch
from phishtriage.inspect_html import MAX_INSPECT_BYTES, inspect_html, is_html_like
from phishtriage.parser import parse_eml


def info(html: str):
    return inspect_html(html.encode())


def test_form_action_and_password_field_are_found():
    result = info('<form action="https://collect.test/post"><input type="password" name="pw"></form>')
    assert result.has_password_field
    assert [(l.url, l.source) for l in result.links] == [("https://collect.test/post", "attachment-form")]


def test_a_text_input_is_not_a_password_field():
    assert not info('<form action="https://x.test"><input type="text" name="q"></form>').has_password_field


def test_meta_refresh_iframe_script_and_js_redirects_are_links():
    html = ('<meta http-equiv="refresh" content="0; url=https://redirect.test/a">'
            '<iframe src="https://frame.test/b"></iframe><script src="https://cdn.test/kit.js"></script>'
            '<script>window.location.href = "https://js.test/c";</script>')
    urls = {l.url for l in info(html).links}
    assert urls == {"https://redirect.test/a", "https://frame.test/b", "https://cdn.test/kit.js", "https://js.test/c"}


def test_non_web_links_are_ignored():
    assert info('<a href="mailto:a@b.test">m</a><a href="javascript:void(0)">j</a><a href="#top">t</a>').links == []


def test_anchor_text_is_kept_for_mismatch_detection(settings):
    result = info('<a href="https://evil.test/x">https://login.microsoftonline.com</a>')
    (link,) = result.links
    assert link.source == "attachment-a" and text_mismatch(link, settings) == ("login.microsoftonline.com", "evil.test")


def test_svg_anchor_with_xlink_href():
    assert [l.url for l in info('<svg><a xlink:href="https://svg.test/y"><text>Open</text></a></svg>').links] == ["https://svg.test/y"]


def test_obfuscation_markers_are_reported_by_name():
    result = info('<script>var d=atob("QQ==");var b=new Blob([d]);navigator.msSaveBlob(b,"x");</script>')
    assert result.obfuscation == ["atob", "Blob", "msSaveBlob"]


def test_markers_outside_scripts_are_ignored():
    assert info("<p>we use eval( and atob( in prose</p>").obfuscation == []


def test_malformed_html_never_raises():
    for junk in ["<<<<>>>", "<a href=", "<script>", "\x00\x01<a", "<meta http-equiv=refresh content=>"]:
        info(junk)


def test_large_files_are_only_inspected_up_to_the_cap():
    padding = "<!-- " + "x" * MAX_INSPECT_BYTES + " -->"
    assert info(padding + '<input type="password">').has_password_field is False   # beyond the cap, not read


def test_html_like_detection():
    assert is_html_like("a.HTML", "application/octet-stream") and is_html_like("x", "image/svg+xml")
    assert not is_html_like("a.pdf", "application/pdf")


def test_samples_expose_attachment_content_to_the_pipeline(samples, settings):
    invoice = parse_eml(samples / "04_invoice_html_attachment.eml")
    (att,) = invoice.attachments
    assert att.has_password_field and att.link_count == 1
    assert "https://collect.example.test/post" in build_indicators(invoice, settings).urls   # now looked up like any URL
    smuggling = parse_eml(samples / "10_html_smuggling_attachment.eml")
    assert set(smuggling.attachments[0].obfuscation) == {"atob", "Blob", "msSaveBlob"}
