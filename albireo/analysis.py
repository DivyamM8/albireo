"""Run every offline check on one email and assemble the report."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from albireo import __version__
from albireo.core.auth import analyze_auth
from albireo.core.headers import analyze_headers
from albireo.core.intake import Evidence, take_in
from albireo.core.parse import parse_email
from albireo.core.received import analyze_route
from albireo.limits import DEFAULT_LIMITS, Limits
from albireo.model import Signal

REPORT_SCHEMA_VERSION = 1


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    limits: Limits = DEFAULT_LIMITS
    trusted_authserv_ids: tuple[str, ...] = ()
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

    signals = header_signals + auth_signals + route_signals
    if parsed.limits_hit:
        signals.append(
            Signal(
                "parser.limit_reached",
                "The email exceeded a safety limit, so part of it was not analysed.",
                {"limits": list(parsed.limits_hit)},
            )
        )

    return {
        "tool": "albireo",
        "version": __version__,
        "schema_version": REPORT_SCHEMA_VERSION,
        "analyzed_at": now.isoformat(timespec="seconds"),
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
        "parser_defects": parsed.defects,
        "limits_hit": parsed.limits_hit,
        "signals": [s.to_dict() for s in signals],
        "verdict": None,  # scoring arrives in milestone M4
    }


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
