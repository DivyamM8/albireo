"""Command line: ``albireo analyze mail.eml [--json]``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from albireo import __version__
from albireo.analysis import AnalysisOptions, analyze_file
from albireo.config import load_config, parse_org_domain
from albireo.core.intake import default_data_dir
from albireo.errors import AlbireoError
from albireo.limits import MIB, Limits
from albireo.render_text import render
from albireo.text import defang_report


def _positive_int(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return n


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="albireo", description="Local, explainable phishing email analyser."
    )
    parser.add_argument("--version", action="version", version=f"albireo {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyse one .eml file")
    a.add_argument("path", type=Path, help="the .eml file to analyse")
    a.add_argument("--json", action="store_true", help="print the full report as JSON (defanged)")
    a.add_argument(
        "--raw",
        action="store_true",
        help="with --json: keep original values instead of defanging them, for tools that "
        "need them. Never paste raw output where links become clickable.",
    )
    a.add_argument(
        "--no-store",
        action="store_true",
        help="do not keep a read-only evidence copy of the email",
    )
    a.add_argument(
        "--evidence-dir",
        type=Path,
        help="where evidence copies go (default: $ALBIREO_DATA_DIR/evidence, "
        "else ~/.local/share/albireo/evidence)",
    )
    a.add_argument(
        "--trusted-authserv-id",
        action="append",
        default=[],
        metavar="ID",
        help="your receiving server's Authentication-Results identifier, for example "
        "mx.google.com; repeatable. Without it the topmost header is trusted.",
    )
    a.add_argument(
        "--org-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="one of your organisation's domains, checked for lookalikes; repeatable. "
        "Added to the domains in the config file.",
    )
    a.add_argument(
        "--config",
        type=Path,
        help="config file (default: $ALBIREO_CONFIG, else ~/.config/albireo/config.toml)",
    )
    a.add_argument(
        "--max-size-mb", type=_positive_int, default=25, help="largest file accepted (default 25)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        if args.raw and not args.json:
            parser.error("--raw only applies to --json; the text report is always defanged")
        evidence_dir = (
            None if args.no_store else (args.evidence_dir or default_data_dir() / "evidence")
        )
        try:
            config = load_config(args.config)
            org_domains = config.org_domains + tuple(parse_org_domain(d) for d in args.org_domain)
            trusted = config.trusted_authserv_ids + tuple(args.trusted_authserv_id)
            options = AnalysisOptions(
                limits=Limits(max_file_bytes=args.max_size_mb * MIB),
                trusted_authserv_ids=tuple(dict.fromkeys(t.lower() for t in trusted)),
                org_domains=tuple(dict.fromkeys(org_domains)),
                config_source=config.source,
            )
            report = analyze_file(args.path, evidence_dir=evidence_dir, options=options)
        except AlbireoError as exc:
            print(f"albireo: error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            # ensure_ascii keeps control characters from the email out of the terminal.
            out = (
                {**report, "defanged": False}
                if args.raw
                else {
                    **defang_report(report),
                    "defanged": True,
                }
            )
            print(json.dumps(out, indent=2, ensure_ascii=True))
        else:
            sys.stdout.write(render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
