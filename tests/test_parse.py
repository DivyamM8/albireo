from albireo.core.parse import parse_email
from albireo.limits import DEFAULT_LIMITS, Limits


def _mail(content_type: str, body: bytes, extra: str = "") -> bytes:
    return f"Content-Type: {content_type}\r\n{extra}\r\n".encode() + body


def test_body_charset_and_bad_charsets():
    parsed = parse_email(_mail('text/plain; charset="iso-8859-1"', b"caf\xe9"), DEFAULT_LIMITS)
    assert parsed.bodies[0].text == "café"
    for charset in ("rot13", "base64", "no-such-charset"):
        parsed = parse_email(_mail(f"text/plain; charset={charset}", b"hello"), DEFAULT_LIMITS)
        assert parsed.bodies[0].text == "hello"


def test_attachments_are_not_bodies():
    parsed = parse_email(
        _mail("text/html", b"<p>x</p>", 'Content-Disposition: attachment; filename="a.html"\r\n'),
        DEFAULT_LIMITS,
    )
    assert parsed.bodies == []
    assert parsed.parts[0].filename == "a.html"


def test_body_truncation():
    parsed = parse_email(_mail("text/plain", b"x" * 100), Limits(max_body_chars=10))
    assert parsed.bodies[0].truncated and len(parsed.bodies[0].text) == 10
    assert "max_body_chars" in parsed.limits_hit
