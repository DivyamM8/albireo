"""Sender identity checks: From, Reply-To, Return-Path, display names, Message-ID, Date."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass
from email.utils import getaddresses, parseaddr
from functools import cache
from typing import Any

from albireo.core.parse import ParsedEmail
from albireo.data import load_json
from albireo.domains import is_freemail, normalize_domain, org_domain
from albireo.limits import DEFAULT_LIMITS
from albireo.model import Signal, SignalGroup
from albireo.text import clip, decode_header_value

# Report limits: a crafted header can hold thousands of addresses.
MAX_ADDRESSES = 100
MAX_ADDRESS_CHARS = 320  # longer than any valid address
MAX_NAME_CHARS = 300
MAX_SIGNAL_EXAMPLES = DEFAULT_LIMITS.max_examples_per_signal

_EMBEDDED_ADDRESS = re.compile(r"[\w.%+-]+@((?:[\w-]+\.)+[\w-]+)")
_MESSAGE_ID_DOMAIN = re.compile(r"@([^>\s]+)>?\s*$")


@dataclass(frozen=True, slots=True)
class Address:
    display_name: str
    address: str
    domain: str
    org_domain: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["display_name"] = clip(self.display_name, MAX_NAME_CHARS)
        data["address"] = clip(self.address, MAX_ADDRESS_CHARS)
        data["domain"] = clip(self.domain, MAX_ADDRESS_CHARS)
        data["org_domain"] = clip(self.org_domain, MAX_ADDRESS_CHARS)
        return data


def _addresses(parsed: ParsedEmail, name: str) -> tuple[list[Address], int]:
    """The first MAX_ADDRESSES addresses of every ``name`` header, and the full count."""
    found = [a for v in parsed.raw_values(name) for a in parse_address_list(v)]
    return found[:MAX_ADDRESSES], len(found)


def parse_address_list(raw_value: str) -> list[Address]:
    """Parse addresses from the raw value, then decode each display name.

    Parsing before decoding matters: an encoded word must not be able to inject
    extra commas or angle brackets into the address list.
    """
    out = []
    try:
        pairs = getaddresses([raw_value])
    except RecursionError:  # deeply nested comments overflow the stdlib parser
        return []
    for name, addr in pairs:
        if "@" not in addr:
            continue
        domain = normalize_domain(addr.rpartition("@")[2])
        out.append(Address(decode_header_value(name).strip(), addr, domain, org_domain(domain)))
    return out


def parse_return_path(raw_value: str) -> Address | None:
    try:
        _, addr = parseaddr(raw_value)
    except RecursionError:
        return None
    if "@" not in addr:
        return None  # "<>" is the null sender used by bounces
    domain = normalize_domain(addr.rpartition("@")[2])
    return Address("", addr, domain, org_domain(domain))


@dataclass(frozen=True, slots=True)
class Brand:
    name: str
    keywords: tuple[re.Pattern[str], ...]
    domains: frozenset[str]
    generic_labels: frozenset[str] = frozenset()


@cache
def brands() -> tuple[Brand, ...]:
    out = []
    for entry in load_json("brands.json")["brands"]:
        patterns = tuple(
            re.compile(rf"(?<![^\W_]){re.escape(_fold(k))}(?![^\W_])") for k in entry["keywords"]
        )
        out.append(
            Brand(
                entry["name"],
                patterns,
                frozenset(entry["domains"]),
                frozenset(entry.get("generic_labels", [])),
            )
        )
    return tuple(out)


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def analyze_headers(parsed: ParsedEmail) -> tuple[dict[str, Any], list[Signal]]:
    signals: list[Signal] = []

    from_values = parsed.raw_values("From")
    from_addrs: list[Address] = []
    if not from_values:
        signals.append(Signal("header.from.missing", "The message has no From header."))
    else:
        if len(from_values) > 1:
            signals.append(
                Signal(
                    "header.from.duplicate",
                    "The message has more than one From header; mail clients may show either.",
                    {"count": len(from_values)},
                )
            )
        from_addrs = parse_address_list(from_values[0])
        if not from_addrs:
            signals.append(
                Signal(
                    "header.from.unparseable",
                    "The From header does not contain a valid address.",
                    {"raw": from_values[0]},
                )
            )
        elif len(from_addrs) > 1:
            signals.append(
                Signal(
                    "header.from.multiple",
                    "The From header lists several addresses.",
                    {
                        "count": len(from_addrs),
                        "addresses": [clip(a.address, MAX_ADDRESS_CHARS) for a in from_addrs[:10]],
                    },
                )
            )
    sender = from_addrs[0] if from_addrs else None

    reply_to, reply_to_count = _addresses(parsed, "Reply-To")
    rp_values = parsed.raw_values("Return-Path")
    return_path = parse_return_path(rp_values[0]) if rp_values else None

    if sender:
        signals.extend(_display_name_signals(sender))
        if is_freemail(sender.domain):
            signals.append(
                Signal(
                    "header.from.freemail",
                    "The sender uses a free consumer mailbox provider.",
                    {"domain": sender.domain},
                )
            )
        group = SignalGroup(MAX_SIGNAL_EXAMPLES)
        for addr in reply_to:
            if addr.org_domain != sender.org_domain:
                group.add(
                    "header.reply_to.domain_mismatch",
                    "Replies go to a different domain than the sender's.",
                    {"from_domain": sender.domain, "reply_to": addr.address},
                )
                if is_freemail(addr.domain) and not is_freemail(sender.domain):
                    group.add(
                        "header.reply_to.freemail",
                        "Replies go to a free mailbox although the sender is an "
                        "organisation domain.",
                        {"reply_to": addr.address},
                    )
        signals.extend(group.signals())
        if return_path and return_path.org_domain != sender.org_domain:
            signals.append(
                Signal(
                    "header.return_path.domain_mismatch",
                    "The bounce address (Return-Path) is on a different domain than the sender. "
                    "Common with mailing services, so weak on its own.",
                    {"from_domain": sender.domain, "return_path": return_path.address},
                )
            )
        signals.extend(_message_id_signals(parsed, sender))

    to, to_count = _addresses(parsed, "To")
    cc, cc_count = _addresses(parsed, "Cc")
    summary = {
        "from": [a.to_dict() for a in from_addrs[:MAX_ADDRESSES]],
        "reply_to": [a.to_dict() for a in reply_to],
        "return_path": return_path.to_dict() if return_path else None,
        "to": [a.to_dict() for a in to],
        "cc": [a.to_dict() for a in cc],
        "address_counts": {
            "from": len(from_addrs),
            "reply_to": reply_to_count,
            "to": to_count,
            "cc": cc_count,
        },
    }
    return summary, signals


def _display_name_signals(sender: Address) -> list[Signal]:
    signals = []
    name = sender.display_name
    if not name:
        return signals
    for match in _EMBEDDED_ADDRESS.finditer(unicodedata.normalize("NFKC", name)):
        shown_domain = normalize_domain(match.group(1))
        if org_domain(shown_domain) != sender.org_domain:
            signals.append(
                Signal(
                    "header.display_name.embedded_address",
                    "The display name shows an email address on a different domain "
                    "than the real sender.",
                    {
                        "display_name": name,
                        "shown_address": match.group(0),
                        "real_address": sender.address,
                    },
                )
            )
            break
    folded = _fold(name)
    for brand in brands():
        if any(p.search(folded) for p in brand.keywords) and sender.org_domain not in brand.domains:
            signals.append(
                Signal(
                    "header.display_name.brand_mismatch",
                    "The display name mentions a known brand, but the address is not on "
                    "that brand's domains.",
                    {"display_name": name, "brand": brand.name, "real_address": sender.address},
                )
            )
    return signals


def _message_id_signals(parsed: ParsedEmail, sender: Address) -> list[Signal]:
    mid = parsed.first("Message-ID")
    if not mid:
        return [Signal("header.message_id.missing", "The message has no Message-ID header.")]
    match = _MESSAGE_ID_DOMAIN.search(mid)
    if match and org_domain(match.group(1)) != sender.org_domain:
        return [
            Signal(
                "header.message_id.domain_mismatch",
                "The Message-ID was generated on a different domain than the sender's. "
                "Common with mailing services, so weak on its own.",
                {"message_id": mid, "from_domain": sender.domain},
            )
        ]
    return []
