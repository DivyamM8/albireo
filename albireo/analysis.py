"""Run every offline check on one email and assemble the report."""

from __future__ import annotations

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
from albireo.iocs import extract_iocs
from albireo.limits import DEFAULT_LIMITS, Limits
from albireo.model import Signal
from albireo.scoring import RuleSet, load_rules, score

REPORT_SCHEMA_VERSION = 1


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
    parsed = parse_email(data, options.limits)

    identity, header_signals = analyze_headers(parsed)
    from_org = identity["from"][0]["org_domain"] if identity["from"] else None
    auth, auth_signals = analyze_auth(
        parsed, from_org, options.trusted_authserv_ids, options.limits
    )
    route, route_signals = analyze_route(parsed, now, options.limits)

    header_domains = {
        "from": [a["domain"] for a in identity["from"]],
        "reply_to": [a["domain"] for a in identity["reply_to"]],
        "return_path": [identity["return_path"]["domain"]] if identity["return_path"] else [],
    }
    attachments, attachment_signals, attachment_links = analyze_attachments(parsed, options.limits)
    content, content_signals = analyze_content(
        parsed, header_domains, options.org_domains, options.limits, attachment_links
    )

    signals = header_signals + auth_signals + route_signals + attachment_signals + content_signals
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
    return report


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
