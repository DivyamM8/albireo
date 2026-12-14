import base64
from urllib.parse import quote

import pytest

from albireo.core.urls import (
    Link,
    clean_href,
    inspect_link,
    ip_host,
    text_host,
    unwrap,
    urls_in_text,
)


def _flags(url, text=None, source="html:a"):
    link = Link(url, text, source, "1")
    inspect_link(link)
    return link


def test_urls_in_text_strips_trailing_punctuation():
    assert urls_in_text("Go to https://a.example/x). Or www.b.example, now.") == [
        "https://a.example/x",
        "www.b.example",
    ]


def test_clean_href_removes_tabs_and_newlines():
    assert clean_href(" jav\tascr\nipt:alert(1) ") == "javascript:alert(1)"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("203.0.113.5", ("203.0.113.5", False)),
        ("[2001:db8::1]", ("2001:db8::1", False)),
        ("3405803926", ("203.0.113.150", True)),
        ("0xcb.0.0x71.0x96", ("203.0.113.150", True)),
        ("0313.0.0161.0226", ("203.0.113.150", True)),
        ("example.com", None),
    ],
)
def test_ip_host(host, expected):
    assert ip_host(host) == expected


def test_unwrap_safelinks():
    inner = "https://evil.example/a?b=1&c=2"
    url = f"https://nam02.safelinks.protection.outlook.com/?url={quote(inner, safe='')}&data=x"
    assert unwrap(url) == (inner, ["microsoft-safelinks"])


def test_unwrap_proofpoint_v1_and_v2():
    inner = "https://evil-site.example/a_b?x=1"
    v1 = f"https://urldefense.proofpoint.com/v1/url?u={quote(inner, safe='')}&k=abc"
    assert unwrap(v1) == (inner, ["proofpoint-v1"])
    encoded = (
        quote(inner, safe="/")
        .replace("-", "%2D")
        .replace("_", "%5F")
        .replace("%", "-")
        .replace("/", "_")
    )
    v2 = f"https://urldefense.proofpoint.com/v2/url?u={encoded}&d=DwMF"
    assert unwrap(v2) == (inner, ["proofpoint-v2"])


def test_unwrap_proofpoint_v3():
    # Characters Proofpoint removes become "*"; the removed ones travel base64-encoded.
    removed = base64.urlsafe_b64encode(b"?=").decode().rstrip("=")
    url = f"https://urldefense.com/v3/__https://evil.example/p*q*1__;{removed}!!AbC!dEf$"
    assert unwrap(url) == ("https://evil.example/p?q=1", ["proofpoint-v3"])


def test_unwrap_nested_and_google():
    inner = "https://evil.example/"
    google = f"https://www.google.com/url?q={quote(inner, safe='')}&sa=D"
    outer = f"https://eur01.safelinks.protection.outlook.com/?url={quote(google, safe='')}"
    assert unwrap(outer) == (inner, ["microsoft-safelinks", "google-redirect"])


def test_unwrap_leaves_other_urls():
    assert unwrap("https://example.com/?url=https://x.example") == (
        "https://example.com/?url=https://x.example",
        [],
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://www.paypal.com/signin", "www.paypal.com"),
        ("paypal.com", "paypal.com"),
        ("www.example.co.uk/x", "www.example.co.uk"),
        ("Click here", None),
        ("report.pdf", None),
        ("see paypal.com now", None),
    ],
)
def test_text_host(text, expected):
    assert text_host(text) == expected


def test_text_mismatch_only_when_domains_differ():
    assert "text_mismatch" in _flags("https://evil.example/", "https://www.paypal.com/").flags
    assert "text_mismatch" not in _flags("https://www.paypal.com/x", "paypal.com").flags
    assert "text_mismatch" not in _flags("https://evil.example/", "Sign in").flags


def test_link_flags():
    assert _flags("https://user@evil.example:8080/").flags == ["userinfo", "unusual_port"]
    assert _flags("file:///etc/passwd").flags == ["unusual_scheme"]
    assert _flags("VBScript:x").flags == ["script_uri"]
    assert _flags("mailto:a@b.example").flags == []
    assert _flags("https://xn--pple-43d.com/").flags == ["idn_host"]
    assert _flags("https://bit.ly/x").flags == ["shortener"]


def test_malformed_urls_do_not_crash():
    for url in ["http://[::1", "http://exa mple.com", "http://a.example:99999/", "http://"]:
        _flags(url)
