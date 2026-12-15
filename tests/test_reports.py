import base64
import hashlib
import io
import re

import pytest
from pypdf import PdfReader

from albireo.analysis import analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from albireo.render_html import render_html, stylesheet
from albireo.render_pdf import pdf_text, render_pdf
from tests.corpus.generate import SAMPLES_DIR, all_samples

HOSTILE = (
    b"From: \"<b>Boss</b> <img src='/etc/passwd'/>\" <boss@evil.example>\r\n"
    b"To: you@corp.example\r\n"
    b"Subject: <script>alert(1)</script> \xd1\x80\xd0\xb0ypal &amp; <a href=x>\r\n"
    b"Date: Mon, 08 Jun 2026 10:00:00 +0000\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n\r\n"
    b'<a href="javascript:alert(1)">x</a> <a href="https://evil.example/</style><script>">y</a>'
)


def _analyze(raw, options, name="hostile.eml"):
    return analyze_bytes(raw, Evidence(sha256_hex(raw), len(raw), name, "", None), options)


@pytest.mark.parametrize("sample", all_samples(), ids=lambda s: s.name)
def test_every_sample_renders(sample, options):
    report = _analyze((SAMPLES_DIR / f"{sample.name}.eml").read_bytes(), options, sample.name)
    html = render_html(report)
    assert "<script" not in html.lower()
    assert "href=" not in html.lower() and "src=" not in html.lower()
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF-") and pdf == render_pdf(report)  # deterministic


def test_html_escapes_hostile_values(options):
    html = render_html(_analyze(HOSTILE, options))
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert "&lt;script&gt;" in html
    assert "<b>Boss" not in html
    # Only Albireo's own stylesheet may load, by hash.
    css = stylesheet()
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in html
    assert f"<style>{css}</style>" in html
    assert re.search(r"default-src 'none'", html)


def test_pdf_shows_hostile_values_as_text(options):
    pdf = render_pdf(_analyze(HOSTILE, options))
    text = "".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)
    assert "<script>alert(1)</script>" in text
    assert "\\u0440\\u0430ypal" in text  # lookalike letters made visible
    assert "/etc/passwd" in text  # shown as text, never read


def test_pdf_text_escaping():
    assert pdf_text("<img src=x/> & \u0430\n") == "&lt;img src=x/&gt; &amp; \\u0430<br/>"
