"""Server path: parse Received headers into a timeline (oldest hop first).

Received headers are added on top by each server, so the bottom ones were
written first. They can also be forged by the sender, because anything below
your own servers' headers was already in the message when it arrived.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from albireo.core.parse import ParsedEmail
from albireo.limits import Limits
from albireo.model import Signal
from albireo.text import clip, unfold

# Thresholds. In milestone M4 the rule files decide how much these signals count.
CLOCK_SKEW = timedelta(minutes=5)
LONG_HOP_DELAY = timedelta(hours=1)
FUTURE_TOLERANCE = timedelta(hours=1)

_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "::/128",
        "fc00::/7",
        "fe80::/10",
    )
)

_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6 = re.compile(r"[\[(](?:IPv6:)?([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})[\])]")
_FROM = re.compile(r"^\s*from\s+([^\s;()]+)", re.IGNORECASE)
_BY_SPLIT = re.compile(r"\sby\s", re.IGNORECASE)
_HOST_TOKEN = re.compile(r"\s*([^\s;()]+)")
_WITH = re.compile(r"\bwith\s+([A-Za-z0-9_-]+)", re.IGNORECASE)
_ID = re.compile(r"\bid\s+<?([^\s;<>()]+)", re.IGNORECASE)
_FOR = re.compile(r"\bfor\s+<?([^\s;<>()]+@[^\s;<>()]+)", re.IGNORECASE)


def is_internal(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in _INTERNAL_NETWORKS if net.version == addr.version)


def parse_date(text: str) -> datetime | None:
    text = text.strip()
    if not text:
        return None
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def _ips(text: str) -> list[str]:
    found: dict[str, None] = {}
    for pattern in (_IPV4, _IPV6):
        for m in pattern.finditer(text):
            try:
                found[str(ipaddress.ip_address(m.group(1)))] = None
            except ValueError:
                continue
    return list(found)


MAX_HOST_CHARS = 255
MAX_HOP_IPS = 10
MAX_RAW_HOP_CHARS = 2000


@dataclass(slots=True)
class Hop:
    raw: str
    from_host: str | None = None
    from_ips: list[str] = field(default_factory=list)
    by_host: str | None = None
    protocol: str | None = None
    smtp_id: str | None = None
    for_address: str | None = None
    timestamp: datetime | None = None
    index: int = 0
    delay_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        # Clipped so a crafted header cannot blow up the report: a host name is at most
        # 253 characters, and the raw header is kept only as context.
        return {
            "index": self.index,
            "from_host": clip(self.from_host, MAX_HOST_CHARS),
            "from_ips": [
                {"ip": ip, "internal": is_internal(ip)} for ip in self.from_ips[:MAX_HOP_IPS]
            ],
            "by_host": clip(self.by_host, MAX_HOST_CHARS),
            "protocol": clip(self.protocol, MAX_HOST_CHARS),
            "smtp_id": clip(self.smtp_id, MAX_HOST_CHARS),
            "for": clip(self.for_address, MAX_HOST_CHARS),
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "delay_seconds": self.delay_seconds,
            "raw": clip(self.raw, MAX_RAW_HOP_CHARS),
        }


def parse_received(value: str) -> Hop:
    text = unfold(value)
    body, sep, date_text = text.rpartition(";")
    if not sep:
        body, date_text = text, ""
    hop = Hop(raw=text, timestamp=parse_date(date_text))
    pieces = _BY_SPLIT.split(body, maxsplit=1)
    if m := _FROM.match(body):
        hop.from_host = m.group(1)
        hop.from_ips = _ips(pieces[0])
    if len(pieces) > 1 and (m := _HOST_TOKEN.match(pieces[1])):
        hop.by_host = m.group(1)
    rest = pieces[1] if len(pieces) > 1 else body
    if m := _WITH.search(rest):
        hop.protocol = m.group(1)
    if m := _ID.search(rest):
        hop.smtp_id = m.group(1)
    if m := _FOR.search(rest):
        hop.for_address = m.group(1)
    return hop


def analyze_route(
    parsed: ParsedEmail, now: datetime, limits: Limits
) -> tuple[dict[str, Any], list[Signal]]:
    signals: list[Signal] = []
    values = parsed.raw_values("Received")
    if len(values) > limits.max_received_hops:
        values = values[: limits.max_received_hops]
        if "max_received_hops" not in parsed.limits_hit:
            parsed.limits_hit.append("max_received_hops")

    hops = [parse_received(v) for v in reversed(values)]  # oldest first
    previous: datetime | None = None
    for i, hop in enumerate(hops, 1):
        hop.index = i
        if hop.timestamp and previous:
            hop.delay_seconds = (hop.timestamp - previous).total_seconds()
        if hop.timestamp:
            previous = hop.timestamp

    if not hops:
        signals.append(Signal("received.missing", "The message has no Received headers."))

    unparseable = [h.index for h in hops if h.timestamp is None]
    if unparseable:
        signals.append(
            Signal(
                "received.timestamp_unparseable",
                "Some Received headers have no readable timestamp.",
                {"hops": unparseable},
            )
        )
    for hop in hops:
        if hop.delay_seconds is None:
            continue
        if hop.delay_seconds < -CLOCK_SKEW.total_seconds():
            signals.append(
                Signal(
                    "received.time_backwards",
                    "A server says it received the message before the previous server sent it. "
                    "This suggests forged Received headers or a badly wrong clock.",
                    {"hop": hop.index, "delay_seconds": hop.delay_seconds},
                )
            )
        elif hop.delay_seconds > LONG_HOP_DELAY.total_seconds():
            signals.append(
                Signal(
                    "received.long_delay",
                    "The message waited more than an hour at one hop.",
                    {"hop": hop.index, "delay_seconds": hop.delay_seconds},
                )
            )
    for hop in hops:
        if hop.timestamp and hop.timestamp > now + FUTURE_TOLERANCE:
            signals.append(
                Signal(
                    "received.timestamp_future",
                    "A Received timestamp is in the future.",
                    {"hop": hop.index, "timestamp": hop.timestamp.isoformat()},
                )
            )

    origin_ip = next(
        (ip for hop in hops for ip in hop.from_ips if not is_internal(ip)),
        None,
    )
    stamped = [h.timestamp for h in hops if h.timestamp]
    delivered_at = stamped[-1] if stamped else None

    date_raw = parsed.first("Date")
    date = parse_date(date_raw) if date_raw else None
    if date_raw is None:
        signals.append(Signal("header.date.missing", "The message has no Date header."))
    elif date is None:
        signals.append(
            Signal(
                "header.date.unparseable", "The Date header is not a valid date.", {"raw": date_raw}
            )
        )
    elif date > (delivered_at or now) + FUTURE_TOLERANCE:
        signals.append(
            Signal(
                "header.date.future",
                "The Date header is later than the delivery time.",
                {
                    "date": date.isoformat(),
                    "delivered_at": delivered_at.isoformat() if delivered_at else None,
                },
            )
        )

    summary = {
        "hops": [h.to_dict() for h in hops],
        "origin_ip": origin_ip,
        "date": date.isoformat() if date else None,
        "delivered_at": delivered_at.isoformat() if delivered_at else None,
        "total_transit_seconds": (stamped[-1] - stamped[0]).total_seconds()
        if len(stamped) > 1
        else None,
    }
    return summary, signals
