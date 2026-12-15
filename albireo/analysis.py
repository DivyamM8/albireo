"""Run every offline check on one email and assemble the report."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from albireo import __version__
from albireo.core.attachments import analyze_attachments
from albireo.core.auth import analyze_auth
from albireo.core.content import analyze_content
from albireo.core.headers import analyze_headers
from albireo.core.intake import Evidence, take_in
from albireo.core.parse import parse_email
from albireo.core.received import analyze_route
from albireo.errors import AlbireoError, InputError, ReportTooLarge
from albireo.iocs import extract_iocs
from albireo.limits import DEFAULT_LIMITS, MIB, Limits
from albireo.model import Signal
from albireo.scoring import RuleSet, load_rules, score
from albireo.text import clip

REPORT_SCHEMA_VERSION = 1

# What a check contributes when it fails: empty, so the other checks still give a verdict.
_EMPTY_IDENTITY: dict[str, Any] = {
    "from": [],
    "reply_to": [],
    "return_path": None,
    "to": [],
    "cc": [],
    "address_counts": {"from": 0, "reply_to": 0, "to": 0, "cc": 0},
}
_EMPTY_AUTH: dict[str, Any] = {
    "basis": "not analysed",
    "trusted_authserv_ids": [],
    "spf": None,
    "dkim": [],
    "dkim_count": 0,
    "dmarc": None,
    "headers": [],
    "headers_count": 0,
}
_EMPTY_ROUTE: dict[str, Any] = {
    "hops": [],
    "origin_ip": None,
    "date": None,
    "delivered_at": None,
    "total_transit_seconds": None,
}
_EMPTY_CONTENT: dict[str, Any] = {"links": [], "html": [], "language": {}}


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    limits: Limits = DEFAULT_LIMITS
    trusted_authserv_ids: tuple[str, ...] = ()
    org_domains: tuple[str, ...] = ()
    config_source: str | None = None
    rules: RuleSet | None = None  # None: the built-in rules
    now: datetime | None = None  # fixed clock for tests


def analyze_bytes(data: bytes, evidence: Evidence, options: AnalysisOptions) -> dict[str, Any]:
    now = options.now or datetime.now(UTC)
    try:
        parsed = parse_email(data, options.limits)
    except RecursionError:
        raise InputError("the email's structure is nested too deeply to parse") from None
    except MemoryError:
        raise
    except Exception as exc:  # a bug in the standard library's parser on crafted input
        raise InputError(f"the email cannot be parsed ({type(exc).__name__})") from None
    failures: list[str] = []

    def guarded(name: str, fallback: Any, fn: Any, *args: Any) -> Any:
        """Run one check; if it fails unexpectedly, keep going with the others."""
        try:
            return fn(*args)
        except (AlbireoError, MemoryError):
            raise  # MemoryError: the sandbox reports it as a memory failure
        except Exception as exc:  # RecursionError included
            failures.append(f"{name} ({type(exc).__name__})")
            return fallback

    identity, header_signals = guarded("headers", (_EMPTY_IDENTITY, []), analyze_headers, parsed)
    from_org = identity["from"][0]["org_domain"] if identity["from"] else None
    auth, auth_signals = guarded(
        "authentication",
        (_EMPTY_AUTH, []),
        analyze_auth,
        parsed,
        from_org,
        options.trusted_authserv_ids,
        options.limits,
    )
    route, route_signals = guarded(
        "server path", (_EMPTY_ROUTE, []), analyze_route, parsed, now, options.limits
    )

    header_domains = {
        "from": [a["domain"] for a in identity["from"]],
        "reply_to": [a["domain"] for a in identity["reply_to"]],
        "return_path": [identity["return_path"]["domain"]] if identity["return_path"] else [],
    }
    attachments, attachment_signals, attachment_links = guarded(
        "attachments", ([], [], []), analyze_attachments, parsed, options.limits
    )
    content, content_signals = guarded(
        "content",
        (_EMPTY_CONTENT, []),
        analyze_content,
        parsed,
        header_domains,
        options.org_domains,
        options.limits,
        attachment_links,
    )

    signals = header_signals + auth_signals + route_signals + attachment_signals + content_signals
    if failures:
        signals.append(
            Signal(
                "analysis.check_failed",
                "A check could not finish on this email, so its findings are missing. "
                "Malformed mail that breaks parsers is a known evasion technique.",
                {"checks": failures},
            )
        )
    if parsed.limits_hit:
        signals.append(
            Signal(
                "parser.limit_reached",
                "The email exceeded a safety limit, so part of it was not analysed.",
                {"limits": list(parsed.limits_hit)},
            )
        )

    signal_dicts = [s.to_dict() for s in signals]
    verdict = score(signal_dicts, options.rules or load_rules())

    report = {
        "tool": "albireo",
        "version": __version__,
        "schema_version": REPORT_SCHEMA_VERSION,
        "analyzed_at": now.isoformat(timespec="seconds"),
        "settings": {
            "config": options.config_source,
            "org_domains": list(options.org_domains),
            "trusted_authserv_ids": list(options.trusted_authserv_ids),
        },
        "evidence": evidence.to_dict(),
        "message": {
            "subject": parsed.first("Subject"),
            "date": parsed.first("Date"),
            "message_id": parsed.first("Message-ID"),
            **identity,
        },
        "authentication": auth,
        "route": route,
        "parts": [p.to_dict() for p in parsed.parts],
        "attachments": attachments,
        "links": content["links"],
        "html": content["html"],
        "language": content["language"],
        "parser_defects": parsed.defects,
        "limits_hit": parsed.limits_hit,
        "signals": signal_dicts,
        "verdict": verdict,
    }
    report["iocs"] = extract_iocs(report, options.org_domains)
    return fit_report(report)


MAX_REPORT_BYTES = 32 * MIB  # as JSON; the sandbox accepts up to 64 MiB
_CLIP_STEPS = (8192, 2048, 512, 128)
_NEVER_CLIPPED = frozenset({"evidence", "verdict", "settings", "tool", "version"})


def _clip_strings(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        return clip(value, limit)
    if isinstance(value, list):
        return [_clip_strings(v, limit) for v in value]
    if isinstance(value, dict):
        return {k: _clip_strings(v, limit) for k, v in value.items()}
    return value


def _json_size(report: dict[str, Any]) -> int:
    return len(json.dumps(report, ensure_ascii=True))


def fit_report(report: dict[str, Any], max_bytes: int = MAX_REPORT_BYTES) -> dict[str, Any]:
    """Last line of defence: if the report is still too large, shorten long strings.

    The checks keep their own output small; this only fires for emails built to blow up
    the report. Albireo's own fields (evidence, verdict) are never changed.
    """
    if _json_size(report) <= max_bytes:
        return report
    for limit in _CLIP_STEPS:
        clipped = {
            k: v if k in _NEVER_CLIPPED else _clip_strings(v, limit) for k, v in report.items()
        }
        # A shortened indicator matches nothing: drop it instead of exporting it.
        clipped["iocs"] = [
            i
            for i in report.get("iocs", [])
            if len(i["value"]) <= limit and len(i["context"]) <= limit
        ]
        clipped["limits_hit"] = [
            *clipped["limits_hit"],
            f"report size: values longer than {limit} characters were shortened",
        ]
        if _json_size(clipped) <= max_bytes:
            return clipped
    raise ReportTooLarge(
        f"the report would be larger than {max_bytes // MIB} MiB even with every value "
        "shortened; the email looks built to exhaust the analyser"
    )


def analyze_file(
    path: Path,
    *,
    evidence_dir: Path | None,
    options: AnalysisOptions | None = None,
) -> dict[str, Any]:
    options = options or AnalysisOptions()
    data, evidence = take_in(
        path,
        max_bytes=options.limits.max_file_bytes,
        evidence_dir=evidence_dir,
        now=options.now,
    )
    return analyze_bytes(data, evidence, options)
