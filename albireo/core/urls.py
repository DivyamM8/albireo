"""Links: extraction from text, unwrapping of security-gateway rewrites, per-link checks.

Nothing is fetched. Unwrapping only decodes the destination that the rewritten
link already contains.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from functools import cache
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from albireo.data import load_json
from albireo.domains import has_known_suffix, normalize_domain, org_domain

MAX_UNWRAP_DEPTH = 5
SAFE_SCHEMES = frozenset({"http", "https", "mailto", "tel", "cid", "ftp", "sms"})
SCRIPT_SCHEMES = frozenset({"javascript", "vbscript"})

_TEXT_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+")
_TRAILING = ".,;:!?)]}'\""
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_INVISIBLE_IN_URL = re.compile(r"[\t\r\n\x00]")
_TEXT_HOST = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://)?([^\s/:?#@\\]+\.[^\W\d_][\w-]*)\.?(?:[/:?#]|$)", re.IGNORECASE
)
_OBFUSCATED_IPV4 = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$", re.I)
_PP_V3 = re.compile(r"^https?://urldefense\.com/v3/__(.+?)__;([^!]*)!", re.IGNORECASE | re.DOTALL)
_PP_V3_RUNS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


@cache
def shorteners() -> frozenset[str]:
    return frozenset(load_json("shorteners.json")["domains"])


@dataclass(slots=True)
class Link:
    url: str
    text: str | None
    source: str
    part: str
    final_url: str = ""
    wrapped_by: list[str] = field(default_factory=list)
    scheme: str | None = None
    host: str | None = None
    org_domain: str | None = None
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "wrapped_by": self.wrapped_by,
            "text": self.text,
            "source": self.source,
            "part": self.part,
            "scheme": self.scheme,
            "host": self.host,
            "org_domain": self.org_domain,
            "flags": self.flags,
        }


def urls_in_text(text: str) -> list[str]:
    return [m.group(0).rstrip(_TRAILING) for m in _TEXT_URL.finditer(text)]


def clean_href(href: str) -> str:
    """Browsers ignore tabs and newlines inside URLs (``jav\\tascript:``); so do we."""
    return _INVISIBLE_IN_URL.sub("", href).strip()


def scheme_of(url: str) -> str | None:
    m = _SCHEME.match(url)
    return m.group(1).lower() if m else None


def host_of(url: str) -> tuple[str | None, int | None, bool]:
    """(host, port, has_userinfo). A port of -1 means the port was malformed."""
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None, None, False
    try:
        port = parts.port
    except ValueError:
        port = -1
    return (normalize_domain(host) if host else None), port, "@" in parts.netloc


def ip_host(host: str) -> tuple[str, bool] | None:
    """(normalised IP, obfuscated?) if the host is an IP address, else None."""
    try:
        return str(ipaddress.ip_address(host.strip("[]"))), False
    except ValueError:
        pass
    if _OBFUSCATED_IPV4.match(host):
        try:
            # Accepts decimal, octal and hex forms (http://3232235777/); parsing only, no network.
            return socket.inet_ntoa(socket.inet_aton(host)), True
        except OSError:
            return None
    return None


def _query_param(url: str, *names: str) -> str | None:
    try:
        query = parse_qs(urlsplit(url).query)
    except ValueError:
        return None
    for name in names:
        if values := query.get(name):
            return values[0]
    return None


def _proofpoint_v3(url: str) -> str | None:
    m = _PP_V3.match(url)
    if not m:
        return None
    template, encoded = m.group(1), m.group(2)
    try:
        chars = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    out: list[str] = []
    pos = i = 0
    while i < len(template):
        if template.startswith("**", i) and i + 2 < len(template):
            run = _PP_V3_RUNS.find(template[i + 2]) + 2
            if run < 2:
                return None
            out.append(chars[pos : pos + run])
            pos += run
            i += 3
        elif template[i] == "*":
            out.append(chars[pos : pos + 1])
            pos += 1
            i += 1
        else:
            out.append(template[i])
            i += 1
    return "".join(out)


def unwrap_once(url: str) -> tuple[str, str] | None:
    """(inner URL, wrapper name) if ``url`` is a known rewriting wrapper."""
    host, _, _ = host_of(url)
    if not host:
        return None
    path = urlsplit(url).path
    if host.endswith(".safelinks.protection.outlook.com"):
        inner = _query_param(url, "url")
        return (inner, "microsoft-safelinks") if inner else None
    if host == "urldefense.proofpoint.com":
        if path.startswith("/v1/"):
            inner = _query_param(url, "u")
            return (inner, "proofpoint-v1") if inner else None
        if path.startswith("/v2/"):
            raw = _query_param(url, "u")
            if raw:
                return unquote(raw.replace("-", "%").replace("_", "/")), "proofpoint-v2"
    if host == "urldefense.com" and path.startswith("/v3/"):
        inner = _proofpoint_v3(url)
        return (inner, "proofpoint-v3") if inner else None
    if host in {"google.com", "www.google.com"} and path == "/url":
        inner = _query_param(url, "q", "url")
        return (inner, "google-redirect") if inner else None
    return None


def unwrap(url: str) -> tuple[str, list[str]]:
    chain: list[str] = []
    for _ in range(MAX_UNWRAP_DEPTH):
        step = unwrap_once(url)
        if not step:
            break
        url, wrapper = clean_href(step[0]), step[1]
        chain.append(wrapper)
    return url, chain


def text_host(text: str | None) -> str | None:
    """The domain a link's visible text shows, if it looks like a URL or a domain."""
    if not text:
        return None
    candidate = text.strip()
    if " " in candidate or len(candidate) > 2048:
        return None
    m = _TEXT_HOST.match(candidate)
    if not m or not has_known_suffix(m.group(1)):
        return None  # "report.pdf" is a file name, not a domain
    return normalize_domain(m.group(1))


def inspect_link(link: Link) -> None:
    """Fill in the final URL, host and flags of ``link`` (each flag becomes a url.* signal)."""
    link.final_url, link.wrapped_by = unwrap(clean_href(link.url))
    if link.wrapped_by:
        link.flags.append("wrapped")
    url = link.final_url
    scheme = scheme_of(url) or ("http" if url.lower().startswith("www.") else None)
    link.scheme = scheme
    if scheme == "data":
        link.flags.append("data_uri")
    elif scheme in SCRIPT_SCHEMES:
        link.flags.append("script_uri")
    elif scheme and scheme not in SAFE_SCHEMES:
        link.flags.append("unusual_scheme")

    if scheme in {"http", "https", "ftp"}:
        host, port, userinfo = host_of(url)
        link.host = host
        if host:
            if ip := ip_host(host):
                link.flags.append("ip_host")
                link.host = ip[0]
                if ip[1]:
                    link.flags.append("obfuscated_ip")
            else:
                link.org_domain = org_domain(host)
                if link.org_domain in shorteners():
                    link.flags.append("shortener")
                if any(label.startswith("xn--") for label in host.split(".")):
                    link.flags.append("idn_host")
        if userinfo:
            link.flags.append("userinfo")
        if port is not None and port not in {80, 443}:
            link.flags.append("unusual_port")

    shown = text_host(link.text)
    if shown and link.source != "text":
        shown_org = org_domain(shown)
        if shown_org != link.org_domain and shown_org != (link.host or ""):
            link.flags.append("text_mismatch")
