"""Command line: ``albireo analyze mail.eml``, ``albireo web``, ``albireo rules``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from albireo import __version__
from albireo.analysis import AnalysisOptions
from albireo.config import load_config, parse_org_domain
from albireo.core.intake import default_data_dir, take_in
from albireo.errors import AlbireoError, InputError
from albireo.iocs import defang_iocs, to_csv, to_json
from albireo.limits import MIB, Limits
from albireo.render_text import render
from albireo.sandbox import DEFAULT_MEMORY_MB, DEFAULT_TIMEOUT_SECONDS, SandboxLimits, run_analysis
from albireo.scoring import load_rules
from albireo.text import defang_report

# Exit codes: the verdict, so scripts can act on it. 2 stays "error" (argparse uses it too).
EXIT_CODES = {"clean": 0, "suspicious": 1, "malicious": 3}
EXIT_ERROR = 2
DEFAULT_PORT = 8765


def _positive_int(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return n


def _port(value: str) -> int:
    n = int(value)
    if not 1024 <= n <= 65535:
        raise argparse.ArgumentTypeError("must be from 1024 to 65535")
    return n


def _add_analysis_options(p: argparse.ArgumentParser) -> None:
    """Options shared by ``analyze`` and ``web``."""
    p.add_argument(
        "--no-store",
        action="store_true",
        help="do not keep a read-only evidence copy of the email",
    )
    p.add_argument(
        "--evidence-dir",
        type=Path,
        help="where evidence copies go (default: $ALBIREO_DATA_DIR/evidence, "
        "else ~/.local/share/albireo/evidence)",
    )
    p.add_argument(
        "--trusted-authserv-id",
        action="append",
        default=[],
        metavar="ID",
        help="your receiving server's Authentication-Results identifier, for example "
        "mx.google.com; repeatable. Without it the topmost header is trusted.",
    )
    p.add_argument(
        "--org-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="one of your organisation's domains, checked for lookalikes; repeatable. "
        "Added to the domains in the config file.",
    )
    p.add_argument(
        "--config",
        type=Path,
        help="config file (default: $ALBIREO_CONFIG, else ~/.config/albireo/config.toml)",
    )
    p.add_argument(
        "--rules-dir",
        type=Path,
        action="append",
        default=[],
        metavar="DIR",
        help="extra rule folder; a rule with the same id replaces the built-in one, "
        "'enabled: false' turns one off. Repeatable.",
    )
    p.add_argument(
        "--max-size-mb", type=_positive_int, default=25, help="largest file accepted (default 25)"
    )
    p.add_argument(
        "--timeout",
        type=_positive_int,
        default=DEFAULT_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help=f"stop an analysis that runs longer (default {DEFAULT_TIMEOUT_SECONDS})",
    )
    p.add_argument(
        "--max-memory-mb",
        type=_positive_int,
        default=DEFAULT_MEMORY_MB,
        metavar="MB",
        help=f"memory cap for the analysis process (default {DEFAULT_MEMORY_MB})",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="albireo",
        description="Local, explainable phishing email analyser.",
        epilog="Exit codes of 'analyze': 0 clean, 1 suspicious, 3 malicious, 2 error.",
    )
    parser.add_argument("--version", action="version", version=f"albireo {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyse one .eml file")
    a.add_argument("path", type=Path, help="the .eml file to analyse")
    a.add_argument("--json", action="store_true", help="print the full report as JSON (defanged)")
    a.add_argument(
        "--raw",
        action="store_true",
        help="with --json or --iocs: keep original values instead of defanging them, for "
        "tools that need them. Never paste raw output where links become clickable.",
    )
    a.add_argument(
        "--iocs",
        type=Path,
        metavar="FILE",
        help="also write the indicators (IOCs) to FILE: .csv or .json, defanged unless --raw",
    )
    a.add_argument("--html", type=Path, metavar="FILE", help="also write an HTML report")
    a.add_argument("--pdf", type=Path, metavar="FILE", help="also write a PDF report")
    _add_analysis_options(a)

    w = sub.add_parser("web", help="start the local web UI on 127.0.0.1")
    w.add_argument(
        "--port", type=_port, default=DEFAULT_PORT, help=f"port (default {DEFAULT_PORT})"
    )
    _add_analysis_options(w)

    r = sub.add_parser("rules", help="list the rules in use (and check extra rule folders)")
    r.add_argument("--rules-dir", type=Path, action="append", default=[], metavar="DIR")
    r.add_argument("--config", type=Path, help="config file")
    return parser


def _rule_dirs(config_dir: Path | None, cli_dirs: list[Path]) -> tuple[Path, ...]:
    return tuple([config_dir] if config_dir else []) + tuple(cli_dirs)


def _options(args: argparse.Namespace) -> AnalysisOptions:
    config = load_config(args.config)
    org_domains = config.org_domains + tuple(parse_org_domain(d) for d in args.org_domain)
    trusted = config.trusted_authserv_ids + tuple(args.trusted_authserv_id)
    return AnalysisOptions(
        limits=Limits(max_file_bytes=args.max_size_mb * MIB),
        trusted_authserv_ids=tuple(dict.fromkeys(t.lower() for t in trusted)),
        org_domains=tuple(dict.fromkeys(org_domains)),
        config_source=config.source,
        rules=load_rules(_rule_dirs(config.rules_dir, args.rules_dir)),
    )


def _evidence_dir(args: argparse.Namespace) -> Path | None:
    return None if args.no_store else (args.evidence_dir or default_data_dir() / "evidence")


def _sandbox(args: argparse.Namespace) -> SandboxLimits:
    return SandboxLimits(timeout_seconds=args.timeout, memory_mb=args.max_memory_mb)


def _write(path: Path, content: str | bytes) -> None:
    try:
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write {path}: {exc.strerror}") from None


def _analyze(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.raw and not args.json and not args.iocs:
        parser.error("--raw applies to --json and --iocs; the other reports are always defanged")
    if args.iocs and args.iocs.suffix.lower() not in {".csv", ".json"}:
        parser.error("--iocs must end in .csv or .json")
    options = _options(args)
    data, evidence = take_in(
        args.path, max_bytes=options.limits.max_file_bytes, evidence_dir=_evidence_dir(args)
    )
    report: dict[str, Any] = run_analysis(data, evidence, options, _sandbox(args))

    if args.iocs:
        iocs = report["iocs"] if args.raw else defang_iocs(report["iocs"])
        csv_out = args.iocs.suffix.lower() == ".csv"
        _write(args.iocs, to_csv(iocs) if csv_out else to_json(iocs, report, not args.raw))
    if args.html:
        from albireo.render_html import render_html

        _write(args.html, render_html(report))
    if args.pdf:
        from albireo.render_pdf import render_pdf

        _write(args.pdf, render_pdf(report))
    if args.json:
        # ensure_ascii keeps control characters from the email out of the terminal.
        out = (
            {**report, "defanged": False}
            if args.raw
            else {**defang_report(report), "defanged": True}
        )
        print(json.dumps(out, indent=2, ensure_ascii=True))
    else:
        sys.stdout.write(render(report))
    return EXIT_CODES[report["verdict"]["verdict"]]


def _web(args: argparse.Namespace) -> int:
    from albireo.web import WebSettings, serve

    serve(
        WebSettings(
            options=_options(args),
            evidence_dir=_evidence_dir(args),
            sandbox=_sandbox(args),
            port=args.port,
        )
    )
    return 0


def _rules(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    ruleset = load_rules(_rule_dirs(config.rules_dir, args.rules_dir))
    print(
        f"{len(ruleset.rules)} rules; suspicious at {ruleset.suspicious_at}, "
        f"malicious at {ruleset.malicious_at}"
    )
    for rule in ruleset.rules:
        flag = "decisive" if rule.decisive else ""
        print(f"{rule.id:<10} {rule.score:>4}  {rule.severity:<8} {flag:<8} {rule.title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            return _analyze(args, parser)
        if args.command == "web":
            return _web(args)
        return _rules(args)
    except AlbireoError as exc:
        print(f"albireo: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # exit 1 means "suspicious": a crash must never look like it
        print(f"albireo: error: internal error ({type(exc).__name__})", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
