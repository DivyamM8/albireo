"""Command line: ``albireo analyze mail.eml [--json]``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from albireo import __version__
from albireo.analysis import AnalysisOptions, analyze_file
from albireo.core.intake import default_data_dir
from albireo.errors import AlbireoError
from albireo.limits import MIB, Limits
from albireo.render_text import render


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
    a.add_argument("--json", action="store_true", help="print the full report as JSON")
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
        "--max-size-mb", type=_positive_int, default=25, help="largest file accepted (default 25)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "analyze":
        evidence_dir = (
            None if args.no_store else (args.evidence_dir or default_data_dir() / "evidence")
        )
        options = AnalysisOptions(
            limits=Limits(max_file_bytes=args.max_size_mb * MIB),
            trusted_authserv_ids=tuple(args.trusted_authserv_id),
        )
        try:
            report = analyze_file(args.path, evidence_dir=evidence_dir, options=options)
        except AlbireoError as exc:
            print(f"albireo: error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            # ensure_ascii keeps control characters from the email out of the terminal.
            print(json.dumps(report, indent=2, ensure_ascii=True))
        else:
            sys.stdout.write(render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
