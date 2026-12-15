"""Emails built to blow up the report, the PDF or the analysis time."""

import json
import time

import pytest

from albireo.analysis import fit_report
from albireo.core.intake import Evidence, sha256_hex
from albireo.domains import normalize_domain
from albireo.errors import ReportTooLarge
from albireo.render_html import render_html
from albireo.render_pdf import render_pdf
from albireo.render_text import render

FF = b"\xff"
BASE = (
    b"From: a@b.example\r\nTo: c@d.example\r\nSubject: s\r\n"
    b"Date: Mon, 08 Jun 2026 10:00:00 +0000\r\n"
)


def _analyze(options, headers=b"", body=b"hi"):
    from albireo.analysis import analyze_bytes

    raw = headers + BASE + b"\r\n" + body
    return analyze_bytes(raw, Evidence(sha256_hex(raw), len(raw), "x.eml", "", None), options)


def _size(report):
    return len(json.dumps(report, ensure_ascii=True))


def test_huge_received_headers_stay_small(options):
    hop = (
        b"Received: from "
        + FF * 32000
        + b" by "
        + FF * 32000
        + b"; Mon, 8 Jun 2026 10:00:00 +0000\r\n"
    )
    report = _analyze(options, hop * 100)
    assert _size(report) < 3_000_000  # was 79 MB before the hop fields were clipped
    assert "more characters" in report["route"]["hops"][0]["raw"]


def test_many_authentication_results(options):
    header = (
        b"Authentication-Results: mx.example; "
        + b"; ".join(b"spf=pass smtp.mailfrom=" + FF * 1200 for _ in range(50))
        + b"\r\n"
    )
    report = _analyze(options, header * 100)
    auth = report["authentication"]
    assert auth["headers_count"] == 100 and len(auth["headers"]) == 20
    assert _size(report) < 3_000_000


def test_many_recipients_and_reply_to(options):
    to = b"To: " + b", ".join(b"u%d@x%d.example" % (i, i) for i in range(1500)) + b"\r\n"
    reply = b"Reply-To: " + b", ".join(b"r%d@y%d.example" % (i, i) for i in range(500)) + b"\r\n"
    report = _analyze(options, to * 20 + reply * 10)
    msg = report["message"]
    assert len(msg["to"]) == 100 and msg["address_counts"]["to"] == 30001
    assert len(msg["reply_to"]) == 100 and msg["address_counts"]["reply_to"] == 5000
    mismatch = [s for s in report["signals"] if s["id"] == "header.reply_to.domain_mismatch"]
    assert len(mismatch) == 1 and mismatch[0]["evidence"]["count"] == 100
    assert _size(report) < 1_000_000
    for rule in report["verdict"]["matched_rules"]:
        assert len(rule["signals"]) == len(set(rule["signals"]))


def test_huge_link_hosts_are_quick(options):
    body = b"".join(b"https://" + b"a" * 20000 + b"%d.example/ " % i for i in range(300))
    start = time.monotonic()
    _analyze(options, body=body)
    assert time.monotonic() - start < 10  # IDNA on huge labels used to take minutes


def test_overlong_domains_are_not_idna_encoded():
    long_name = "\u0430" * 300 + ".example"
    assert normalize_domain(long_name) == long_name  # left as is: not a real host
    assert normalize_domain("B\u00fccher.Example") == "xn--bcher-kva.example"


def test_fit_report_clips_then_gives_up():
    report = {
        "evidence": {"sha256": "x" * 64},
        "verdict": {"verdict": "malicious"},
        "links": ["a" * 100_000 for _ in range(10)],
        "limits_hit": [],
    }
    fitted = fit_report(report, max_bytes=200_000)
    assert _size(fitted) <= 200_000
    assert fitted["evidence"] == report["evidence"]
    assert any("shortened" in item for item in fitted["limits_hit"])
    with pytest.raises(ReportTooLarge):
        fit_report({**report, "links": ["a"] * 100_000}, max_bytes=50_000)


def test_pdf_survives_many_addresses_and_wide_characters(options):
    many_from = b"From: " + b", ".join(b"u%d@x.example" % i for i in range(4000)) + b"\r\n"
    report = _analyze(options, many_from)
    cyrillic = "\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440 " * 60
    report["attachments"] = [
        {"name": "q.png", "size": 1, "detected_type": "png", "qr_codes": [cyrillic] * 3}
    ]
    report["signals"].append(
        {"id": "x.test", "message": "m", "evidence": {"text": "\u4e2d" * 5000}}
    )
    assert render_pdf(report).startswith(b"%PDF-")
    assert "more" in render_html(report)


def test_content_type_is_escaped(options):
    body = (
        b"--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        b"--b\r\nContent-Type: application/\xe2\x80\xaefdp.exe\r\n\r\nx\r\n--b--\r\n"
    )
    headers = b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n'
    report = _analyze(options, headers, body)
    for output in (render_html(report), render(report)):
        assert "\u202e" not in output


def test_memory_errors_are_not_swallowed(options, monkeypatch):
    from albireo import analysis

    def out_of_memory(*args):
        raise MemoryError

    monkeypatch.setattr(analysis, "analyze_attachments", out_of_memory)
    with pytest.raises(MemoryError):
        _analyze(options)


def test_padded_lookalike_host_is_still_caught(options):
    padded = b"a" * 64 + b"." + b"b" * 200
    report = _analyze(options, b"Reply-To: x@" + padded + b".paypa1.com\r\n")
    ids = {s["id"] for s in report["signals"]}
    assert "domain.lookalike" in ids


def test_text_report_says_when_lists_were_cut(options):
    reply = b"Reply-To: " + b", ".join(b"r%d@y%d.example" % (i, i) for i in range(150)) + b"\r\n"
    auth = b"Authentication-Results: mx.example; spf=pass smtp.mailfrom=b.example\r\n" * 30
    text = render(_analyze(options, reply + auth))
    assert "... and 130 more" in text
    assert "30 Authentication-Results headers; the first 20" in text


def test_clipped_values_are_not_exported_as_iocs(options):
    long_local = b"x" * 400
    report = _analyze(options, b"Reply-To: " + long_local + b"@evil.example\r\n")
    assert not any("more characters]" in i["value"] for i in report["iocs"])


def test_pdf_cut_never_splits_an_escape():
    import re

    from albireo.render_pdf import pdf_text

    for n in range(2490, 2510):  # every position of the cut relative to an escape
        kept = pdf_text("a" * n + "\u0436" * 200, 2500).rsplit("\u2026", 1)[0]
        assert not re.search(r"\\u[0-9a-f]{0,3}$", kept)
