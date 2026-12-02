"""Command-line entry point for mHealth APK analysis."""

import argparse
import json
import logging
import sys
import zipfile
from pathlib import Path
from typing import List, Optional

from loguru import logger as loguru_logger

from .analyzer import DEFAULT_MAX_APK_SIZE, analyze_archives, write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze Android health-app APK manifests without installing or running apps."
    )
    parser.add_argument(
        "archives",
        nargs="+",
        type=Path,
        help="ZIP archive(s) containing APK files",
    )
    parser.add_argument("--json-out", required=True, type=Path, help="JSON report path")
    parser.add_argument("--csv-out", required=True, type=Path, help="CSV report path")
    parser.add_argument(
        "--max-apk-size-mb",
        type=int,
        default=DEFAULT_MAX_APK_SIZE // (1024 * 1024),
        help="Maximum uncompressed APK size to analyze (default: 512 MiB)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_apk_size_mb <= 0:
        parser.error("--max-apk-size-mb must be greater than zero")
    missing = [str(path) for path in args.archives if not path.is_file()]
    if missing:
        parser.error("archive file(s) not found: " + ", ".join(missing))

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    loguru_logger.remove()
    loguru_logger.add(sys.stderr, level="ERROR")

    try:
        report = analyze_archives(
            args.archives,
            max_apk_size=args.max_apk_size_mb * 1024 * 1024,
        )
        write_reports(report, args.json_out, args.csv_out)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        parser.error(str(exc))

    print(json.dumps(report["summary"], indent=2))
    print(f"JSON report: {args.json_out}")
    print(f"CSV report:  {args.csv_out}")
    return 1 if report["summary"]["failed"] or report["summary"]["skipped"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
