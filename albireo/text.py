"""Text helpers for hostile input: header decoding, safe display and defanging."""

from __future__ import annotations

import re
import unicodedata
from email.errors import HeaderParseError
from email.header import decode_header, make_header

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
    except (HeaderParseError, LookupError, UnicodeError, ValueError):
        return text
    return unfold(decoded)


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
    text = _SCHEME.sub(lambda m: f"hxxp{m.group(1)}[://]", text)
    text = _EMAIL.sub(lambda m: f"{m.group(1)}[@]{m.group(2)}", text)
    return _HOST.sub(lambda m: m.group(1).replace(".", "[.]"), text)


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]").replace(":", "[:]")


def show(value: object) -> str:
    """Untrusted value → escaped and defanged text for human output."""
    return defang_text(safe_display(str(value)))
