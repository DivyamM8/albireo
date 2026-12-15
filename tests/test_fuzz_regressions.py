from pathlib import Path

import pytest

from albireo import analysis
from albireo.analysis import analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from albireo.render_html import render_html
from albireo.render_pdf import render_pdf
from tests.corpus.generate import SAMPLES_DIR

FIXTURES = sorted((Path(__file__).parent / "fixtures" / "fuzz").glob("*.eml"))


def _analyze(data, options):
    return analyze_bytes(data, Evidence(sha256_hex(data), len(data), "f.eml", "", None), options)


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_former_crashes_are_analysed_completely(path, options):
    report = _analyze(path.read_bytes(), options)
    assert "analysis.check_failed" not in {s["id"] for s in report["signals"]}
    render_html(report)
    render_pdf(report)


def test_there_are_fixtures():
    assert len(FIXTURES) >= 5


def test_a_failing_check_does_not_cost_the_verdict(options, monkeypatch):
    def broken(*args):
        raise KeyError("bug")

    monkeypatch.setattr(analysis, "analyze_attachments", broken)
    report = _analyze((SAMPLES_DIR / "display_name_spoof.eml").read_bytes(), options)
    failed = [s for s in report["signals"] if s["id"] == "analysis.check_failed"]
    assert failed and failed[0]["evidence"]["checks"] == ["attachments (KeyError)"]
    assert report["verdict"]["verdict"] == "malicious"  # the header findings still count
    assert "PARSE-002" in {r["id"] for r in report["verdict"]["matched_rules"]}


def test_deep_nesting_in_addresses(options):
    raw = (
        b"From: " + b"(" * 5000 + b"x" + b")" * 5000 + b" <a@b.example>\r\n"
        b"Reply-To: " + b"(" * 5000 + b"<r@c.example>\r\n"
        b"Return-Path: " + b"(" * 5000 + b"\r\n"
        b"Subject: s\r\n\r\nhi"
    )
    report = _analyze(raw, options)
    assert "analysis.check_failed" not in {s["id"] for s in report["signals"]}
