from albireo.core.auth import _strip_comments, analyze_auth, parse_authentication_results
from albireo.core.parse import parse_email
from albireo.limits import DEFAULT_LIMITS


def _ids(signals):
    return {s.id for s in signals}


def test_parses_results_with_comments_and_quotes():
    h = parse_authentication_results(
        "mx.example.com (Postfix 3.8); spf=pass (sender ok; really) smtp.mailfrom=a@b.example; "
        'dkim=fail reason="bad; signature" header.d=b.example header.s=s1; dmarc=pass',
        0,
        50,
    )
    assert h.authserv_id == "mx.example.com"
    assert [(r.method, r.result) for r in h.results] == [
        ("spf", "pass"),
        ("dkim", "fail"),
        ("dmarc", "pass"),
    ]
    assert h.results[0].properties == {"smtp.mailfrom": "a@b.example"}
    assert h.results[1].reason == "bad; signature"
    assert h.results[1].properties["header.d"] == "b.example"


def test_none_and_unknown_results():
    h = parse_authentication_results("mx.example.com; none", 0, 50)
    assert h.results == []
    h = parse_authentication_results("mx.example.com; spf=weird", 0, 50)
    assert h.results[0].result == "other"


def test_nested_comments():
    assert "x" not in _strip_comments("a (b (x) c) d")


def test_result_cap():
    value = "mx; " + "; ".join("spf=pass" for _ in range(100))
    assert len(parse_authentication_results(value, 0, 5).results) == 5


def _msg(*headers: str) -> bytes:
    return ("\r\n".join(headers) + "\r\n\r\nbody\r\n").encode()


def test_unaligned_dkim_and_spf():
    parsed = parse_email(
        _msg(
            "Authentication-Results: mx.r.example; spf=pass smtp.mailfrom=esp.example; "
            "dkim=pass header.d=esp.example; dmarc=fail header.from=brand.example",
            "From: a@brand.example",
        ),
        DEFAULT_LIMITS,
    )
    summary, signals = analyze_auth(parsed, "brand.example", (), DEFAULT_LIMITS)
    assert {"auth.spf.unaligned", "auth.dkim.unaligned", "auth.dmarc.fail"} <= _ids(signals)
    assert summary["dkim"][0]["aligned"] is False


def test_trusted_authserv_id_ignores_others():
    parsed = parse_email(
        _msg(
            "Authentication-Results: fake.example; spf=pass; dkim=pass; dmarc=pass",
            "Authentication-Results: mx.mine.example; spf=fail; dkim=none; dmarc=fail",
        ),
        DEFAULT_LIMITS,
    )
    summary, signals = analyze_auth(parsed, None, ("MX.mine.example",), DEFAULT_LIMITS)
    assert summary["trusted_authserv_ids"] == ["mx.mine.example"]
    assert {"auth.spf.fail", "auth.dmarc.fail", "auth.results.conflicting"} <= _ids(signals)


def test_trusted_id_not_present():
    parsed = parse_email(_msg("Authentication-Results: other.example; spf=pass"), DEFAULT_LIMITS)
    _, signals = analyze_auth(parsed, None, ("mx.mine.example",), DEFAULT_LIMITS)
    assert "auth.results.untrusted_only" in _ids(signals)


def test_received_spf_fallback():
    parsed = parse_email(_msg("Received-SPF: Softfail (domain does not designate)"), DEFAULT_LIMITS)
    summary, signals = analyze_auth(parsed, None, (), DEFAULT_LIMITS)
    assert summary["spf"]["source"] == "received-spf"
    assert "auth.spf.softfail" in _ids(signals)
