"""Text helpers for hostile input: header decoding, safe display and defanging."""

from __future__ import annotations

import re
import unicodedata
from email.errors import MessageError
from email.header import decode_header, make_header
from typing import Any

_FOLD = re.compile(r"\r?\n[ \t]*")
# Categories shown as escapes: controls, format characters (bidi overrides,
# zero-width joiners), surrogates, private use, unassigned, line/paragraph separators.
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def unfold(value: str) -> str:
    """Join folded header lines into one line."""
    return _FOLD.sub(" ", value).strip()


def fix_surrogates(value: str) -> str:
    """Turn raw non-ASCII header bytes (kept by the parser as surrogates) into text."""
    try:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:
        return value.encode("utf-8", "replace").decode("utf-8")


def clean_raw(value: str) -> str:
    """Raw header value, unfolded, with encoded words left as they are."""
    return fix_surrogates(unfold(value))


def decode_header_value(raw: str) -> str:
    """Decode RFC 2047 encoded words; on any decoding problem keep the raw text."""
    text = clean_raw(raw)
    try:
        decoded = str(make_header(decode_header(text)))
    except (MessageError, LookupError, UnicodeError, ValueError):  # MessageError: CharsetError
        return text
    return unfold(decoded)


def clip(value: str | None, limit: int) -> str | None:
    """Shorten an over-long value for the report, saying how much was left out."""
    if value is None or len(value) <= limit:
        return value
    return value[:limit] + f"...[{len(value) - limit} more characters]"


def safe_display(value: str, max_len: int = 500) -> str:
    """Make untrusted text safe to print in a terminal or a plain-text report.

    Control and invisible characters become visible escapes such as ``\\u202e``,
    so terminal escape sequences cannot run and right-to-left overrides cannot
    disguise text.
    """
    out = []
    for ch in value:
        if ch != " " and unicodedata.category(ch) in _ESCAPED_CATEGORIES:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    text = "".join(out)
    if len(text) > max_len:
        text = text[:max_len] + "…"
    return text


_SCHEME = re.compile(r"(?i)\bhttp(s?)://")
_EMAIL = re.compile(r"(?<![\w.+-])([\w.+-]+)@((?:[\w-]+\.)+[\w-]+)")
_HOST = re.compile(r"(?<![\w-])((?:[\w-]+\.)+(?:[^\W\d_][\w-]*|\d{1,3}))(?![\w-])")


def defang_text(text: str) -> str:
    """Defang URLs, email addresses, host names and IPv4 addresses inside free text."""
    text = _SCHEME.sub(lambda m: f"hxxp{m.group(1)}://", text)
    text = _EMAIL.sub(lambda m: f"{m.group(1)}[@]{m.group(2)}", text)
    return _HOST.sub(lambda m: m.group(1).replace(".", "[.]"), text)


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]").replace(":", "[:]")


def show(value: object) -> str:
    """Untrusted value → escaped and defanged text for human output."""
    return defang_text(safe_display(str(value)))


# Report fields written by Albireo itself (not taken from the email): never defanged.
_OWN_KEYS = frozenset(
    {
        "tool",
        "version",
        "schema_version",
        "defanged",
        "analyzed_at",
        "sha256",
        "size",
        "received_at",
        "stored_path",
        "source_name",
        "id",
        "basis",
        "method",
        "result",
        "content_type",
        "disposition",
        "timestamp",
        "delivered_at",
        "index",
        "position",
        "delay_seconds",
        "total_transit_seconds",
        "internal",
        "aligned",
        "trusted",
        "path",
        "limits_hit",
        "parser_defects",
        "verdict",
        "config",
        "source",
        "scheme",
        "flags",
        "wrapped_by",
        "part",
        "kind",
        "where",
        "owner",
        "count",
        "has_password",
        "remote_images",
        "hidden_text_blocks",
        "scripts",
        "iframes",
        "embedded_objects",
        "detected_type",
        "extension",
        "sha1",
        "md5",
        "categories",
        "inline",
        "compressed_size",
        "member_count",
        "encrypted",
        "truncated",
        "vba_macros",
        "xlm_macros",
        "pages",
        "obfuscated_names",
        "smuggling_indicators",
        "obfuscation_indicators",
        "svg_active_content",
        "type",
    }
)
_IP_KEYS = frozenset({"ip", "origin_ip"})


def defang_report(value: Any, key: str | None = None) -> Any:
    """Copy of a report with every value taken from the email defanged."""
    if isinstance(value, dict):
        if value.get("type") == "ip" and isinstance(value.get("value"), str):
            value = {**value, "value": defang_ip(value["value"])}
            return {
                k: v if k in _OWN_KEYS or k == "value" else defang_report(v, k)
                for k, v in value.items()
            }
        return {k: v if k in _OWN_KEYS else defang_report(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [defang_report(v, key) for v in value]
    if isinstance(value, str):
        return defang_ip(value) if key in _IP_KEYS else defang_text(value)
    return value
