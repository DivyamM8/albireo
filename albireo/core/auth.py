"""Sender authentication: SPF, DKIM and DMARC results recorded by the receiving server.

Only headers added by your own receiving server can be trusted. Anything below
them in the message was already there when the email arrived, and the sender
may have written it. By default Albireo trusts the topmost
Authentication-Results block. Pass ``trusted_authserv_ids`` to trust only your
servers' identifiers instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from albireo.core.parse import ParsedEmail
from albireo.domains import normalize_domain, org_domain
from albireo.limits import Limits
from albireo.model import Signal
from albireo.text import clip

# Report limits: a crafted email can repeat these headers hundreds of times.
MAX_REPORTED_HEADERS = 20
MAX_PROPERTIES = 20
MAX_VALUE_CHARS = 255

KNOWN_RESULTS = frozenset(
    {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}
)
_EQ_SPACES = re.compile(r"\s*=\s*")
_FIRST_WORD = re.compile(r"[A-Za-z]+")


@dataclass(slots=True)
class AuthResult:
    method: str
    result: str
    reason: str | None = None
    properties: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": clip(self.method, MAX_VALUE_CHARS),
            "result": self.result,
            "reason": clip(self.reason, MAX_VALUE_CHARS),
            "properties": {
                clip(k, MAX_VALUE_CHARS): clip(v, MAX_VALUE_CHARS)
                for k, v in list(self.properties.items())[:MAX_PROPERTIES]
            },
        }


@dataclass(slots=True)
class AuthResultsHeader:
    position: int  # 0 = topmost Authentication-Results header
    authserv_id: str
    results: list[AuthResult]
    trusted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "authserv_id": clip(self.authserv_id, MAX_VALUE_CHARS),
            "trusted": self.trusted,
            "results": [r.to_dict() for r in self.results],
        }


def _strip_comments(value: str) -> str:
    """Remove RFC 5322 comments (possibly nested), leaving quoted strings alone."""
    out: list[str] = []
    depth = 0
    in_quote = escape = False
    for ch in value:
        if escape:
            if not depth:
                out.append(ch)
            escape = False
        elif ch == "\\":
            escape = True
            if not depth:
                out.append(ch)
        elif in_quote:
            out.append(ch)
            if ch == '"':
                in_quote = False
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
            if not depth:
                out.append(" ")
        elif depth:
            continue
        else:
            out.append(ch)
            if ch == '"':
                in_quote = True
    return "".join(out)


def _split_outside_quotes(value: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quote = escape = False
    for ch in value:
        if escape:
            buf.append(ch)
            escape = False
        elif ch == "\\":
            buf.append(ch)
            escape = True
        elif ch == '"':
            buf.append(ch)
            in_quote = not in_quote
        elif ch == sep and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value


def _normalize_result(value: str) -> str:
    value = value.lower()
    return value if value in KNOWN_RESULTS else "other"


def parse_authentication_results(value: str, position: int, max_results: int) -> AuthResultsHeader:
    segments = _split_outside_quotes(" ".join(_strip_comments(value).split()), ";")
    authserv_id = ""
    if segments and "=" not in segments[0].split()[0]:
        authserv_id = segments.pop(0).split()[0].lower()
    results: list[AuthResult] = []
    for segment in segments[:max_results]:
        tokens = _split_outside_quotes(_EQ_SPACES.sub("=", segment), " ")
        if not tokens or "=" not in tokens[0]:
            continue  # "none" or garbage
        method, _, result = tokens[0].partition("=")
        entry = AuthResult(
            method=method.split("/")[0].lower(), result=_normalize_result(_unquote(result))
        )
        for token in tokens[1:]:
            key, eq, val = token.partition("=")
            if not eq:
                continue
            key = key.lower()
            if key == "reason":
                entry.reason = _unquote(val)
            elif "." in key:
                entry.properties[key] = _unquote(val)
        results.append(entry)
    return AuthResultsHeader(position, authserv_id, results)


def _domain_of(value: str | None) -> str | None:
    """``user@example.com`` or ``example.com`` → ``example.com``."""
    if not value:
        return None
    return normalize_domain(value.rpartition("@")[2]) or None


def analyze_auth(
    parsed: ParsedEmail,
    from_org_domain: str | None,
    trusted_authserv_ids: tuple[str, ...],
    limits: Limits,
) -> tuple[dict[str, Any], list[Signal]]:
    signals: list[Signal] = []
    headers = [
        parse_authentication_results(v, i, limits.max_auth_results_per_header)
        for i, v in enumerate(parsed.raw_values("Authentication-Results"))
    ]

    trusted_ids = {t.lower() for t in trusted_authserv_ids}
    if trusted_ids:
        basis = "trusted-authserv-id"
        for h in headers:
            h.trusted = h.authserv_id in trusted_ids
    else:
        basis = "topmost"
        # The topmost block from one server: the receiving server's own verdicts.
        for h in headers:
            if h.authserv_id != headers[0].authserv_id:
                break
            h.trusted = True
    trusted = [h for h in headers if h.trusted]

    if not headers:
        signals.append(
            Signal(
                "auth.results.missing",
                "No Authentication-Results header: the receiving server recorded no "
                "SPF/DKIM/DMARC results.",
            )
        )
    elif not trusted:
        signals.append(
            Signal(
                "auth.results.untrusted_only",
                "Authentication-Results headers exist, but none comes from a trusted server.",
                {"authserv_ids": sorted({h.authserv_id for h in headers})},
            )
        )

    def results_for(method: str) -> list[AuthResult]:
        return [r for h in trusted for r in h.results if r.method == method]

    # SPF
    spf_results = results_for("spf")
    spf: dict[str, Any] | None = None
    if spf_results:
        r = spf_results[0]
        domain = _domain_of(r.properties.get("smtp.mailfrom") or r.properties.get("smtp.helo"))
        spf = {"result": r.result, "domain": domain, "source": "authentication-results"}
    elif not headers and (rs := parsed.raw_values("Received-SPF")):
        word = _FIRST_WORD.match(rs[0].strip())
        spf = {
            "result": _normalize_result(word.group(0)) if word else "other",
            "domain": None,
            "source": "received-spf",
        }
    if spf:
        spf["aligned"] = (
            org_domain(spf["domain"]) == from_org_domain
            if spf["domain"] and from_org_domain
            else None
        )
        signals.append(
            Signal(f"auth.spf.{spf['result']}", f"SPF result: {spf['result']}.", {"spf": spf})
        )
        if spf["result"] == "pass" and spf["aligned"] is False:
            signals.append(
                Signal(
                    "auth.spf.unaligned",
                    "SPF passed for a different domain than the one in From.",
                    {"spf_domain": spf["domain"], "from_org_domain": from_org_domain},
                )
            )
    elif trusted:
        signals.append(Signal("auth.spf.absent", "No SPF result was recorded."))

    # DKIM: a message can carry several signatures.
    dkim = []
    for r in results_for("dkim"):
        domain = _domain_of(r.properties.get("header.d") or r.properties.get("header.i"))
        dkim.append(
            {
                "result": r.result,
                "domain": clip(domain, MAX_VALUE_CHARS),
                "selector": clip(r.properties.get("header.s"), MAX_VALUE_CHARS),
                "aligned": (org_domain(domain) == from_org_domain)
                if domain and from_org_domain
                else None,
            }
        )
    if dkim:
        passing = [d for d in dkim if d["result"] == "pass"]
        shown = dkim[:MAX_REPORTED_HEADERS]
        if passing:
            signals.append(
                Signal(
                    "auth.dkim.pass",
                    "A DKIM signature verified.",
                    {"dkim": shown, "count": len(dkim)},
                )
            )
            if not any(d["aligned"] for d in passing):
                signals.append(
                    Signal(
                        "auth.dkim.unaligned",
                        "DKIM passed only for a domain different from the one in From.",
                        {
                            "signing_domains": [d["domain"] for d in passing][
                                :MAX_REPORTED_HEADERS
                            ],
                            "from_org_domain": from_org_domain,
                        },
                    )
                )
        else:
            first = dkim[0]["result"]
            signals.append(
                Signal(
                    f"auth.dkim.{first}",
                    f"DKIM result: {first}.",
                    {"dkim": shown, "count": len(dkim)},
                )
            )
    elif trusted:
        signals.append(Signal("auth.dkim.absent", "No DKIM result was recorded."))

    # DMARC
    dmarc_results = results_for("dmarc")
    dmarc: dict[str, Any] | None = None
    if dmarc_results:
        r = dmarc_results[0]
        dmarc = {
            "result": r.result,
            "domain": _domain_of(r.properties.get("header.from")),
            "policy": r.properties.get("policy.dmarc")
            or r.properties.get("policy.published-policy"),
        }
        signals.append(
            Signal(f"auth.dmarc.{r.result}", f"DMARC result: {r.result}.", {"dmarc": dmarc})
        )
    elif trusted:
        signals.append(Signal("auth.dmarc.absent", "No DMARC result was recorded."))

    signals.extend(_conflicts(trusted, [h for h in headers if not h.trusted]))

    summary = {
        "basis": basis,
        "trusted_authserv_ids": sorted({h.authserv_id for h in trusted})[:MAX_REPORTED_HEADERS],
        "spf": spf,
        "dkim": dkim[:MAX_REPORTED_HEADERS],
        "dkim_count": len(dkim),
        "dmarc": dmarc,
        # The first headers only: a crafted email can carry hundreds of them.
        "headers": [h.to_dict() for h in headers[:MAX_REPORTED_HEADERS]],
        "headers_count": len(headers),
    }
    return summary, signals


def _conflicts(trusted: list[AuthResultsHeader], others: list[AuthResultsHeader]) -> list[Signal]:
    """An untrusted header claiming "pass" where the trusted server did not: likely forged."""
    trusted_by_method: dict[str, set[str]] = {}
    for h in trusted:
        for r in h.results:
            trusted_by_method.setdefault(r.method, set()).add(r.result)
    signals = []
    for h in others:
        for r in h.results:
            seen = trusted_by_method.get(r.method)
            if r.result == "pass" and seen and "pass" not in seen:
                signals.append(
                    Signal(
                        "auth.results.conflicting",
                        "A lower Authentication-Results header claims a pass that the "
                        "receiving server did not record; it may have been added by the sender.",
                        {
                            "method": r.method,
                            "claimed_by": h.authserv_id,
                            "claimed_result": r.result,
                            "trusted_results": sorted(seen),
                        },
                    )
                )
    return signals
