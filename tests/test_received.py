from datetime import UTC, datetime

from albireo.core.parse import parse_email
from albireo.core.received import analyze_route, is_internal, parse_received
from albireo.limits import DEFAULT_LIMITS, Limits

NOW = datetime(2026, 6, 10, tzinfo=UTC)


def test_parse_typical_header():
    hop = parse_received(
        "from mail-sor-f41.google.com (mail-sor-f41.google.com [203.0.113.41])\r\n"
        "\tby mx.recipient.example (Postfix) with ESMTPS id 4Xk2\r\n"
        "\tfor <a@recipient.example>; Tue, 02 Jun 2026 09:15:04 +0200"
    )
    assert hop.from_host == "mail-sor-f41.google.com"
    assert hop.from_ips == ["203.0.113.41"]
    assert hop.by_host == "mx.recipient.example"
    assert hop.protocol == "ESMTPS"
    assert hop.smtp_id == "4Xk2"
    assert hop.for_address == "a@recipient.example"
    assert hop.timestamp == datetime(2026, 6, 2, 7, 15, 4, tzinfo=UTC)


def test_ipv6_and_invalid_ips():
    hop = parse_received("from h ([IPv6:2001:db8::5] 999.1.1.1) by x; bad date")
    assert hop.from_ips == ["2001:db8::5"]
    assert hop.timestamp is None


def test_internal_ranges():
    assert is_internal("10.2.3.4") and is_internal("::ffff:192.168.1.1") and is_internal("fe80::1")
    assert not is_internal("203.0.113.5") and not is_internal("8.8.8.8")


def _msg(*received: str) -> bytes:
    lines = [f"Received: {r}" for r in received] + ["Date: Tue, 02 Jun 2026 08:59:00 +0000"]
    return ("\r\n".join(lines) + "\r\n\r\nx\r\n").encode()


def test_orders_oldest_first_and_finds_origin():
    data = _msg(
        "from b.example ([198.51.100.2]) by c.example; Tue, 02 Jun 2026 09:00:10 +0000",
        "from a.local ([192.168.0.5]) by b.example; Tue, 02 Jun 2026 09:00:00 +0000",
    )
    summary, signals = analyze_route(parse_email(data, DEFAULT_LIMITS), NOW, DEFAULT_LIMITS)
    assert [h["by_host"] for h in summary["hops"]] == ["b.example", "c.example"]
    assert summary["hops"][1]["delay_seconds"] == 10
    assert summary["origin_ip"] == "198.51.100.2"
    assert summary["total_transit_seconds"] == 10
    assert signals == []


def test_hop_limit():
    data = _msg(*[f"from h{i} by h{i + 1}; Tue, 02 Jun 2026 09:00:00 +0000" for i in range(5)])
    limits = Limits(max_received_hops=3)
    parsed = parse_email(data, limits)
    summary, _ = analyze_route(parsed, NOW, limits)
    assert len(summary["hops"]) == 3
    assert "max_received_hops" in parsed.limits_hit
