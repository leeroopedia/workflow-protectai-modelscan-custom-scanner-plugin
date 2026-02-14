#!/usr/bin/env python3
"""
Scan an ONNX model file for unsafe operators using the custom scanner plugin.

Usage:
    python scripts/scan_onnx_model.py --path model.onnx
    python scripts/scan_onnx_model.py --path ./models/ --report json
    python scripts/scan_onnx_model.py --help
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from modelscan import ModelScan

from src.custom_scanner.settings import get_custom_settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--path",
        "-p",
        type=str,
        required=True,
        help="Path to an ONNX model file or directory containing model files.",
    )
    parser.add_argument(
        "--report",
        "-r",
        choices=["console", "json"],
        default="console",
        help="Report format: 'console' (default) or 'json'.",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default=None,
        help="Output file path for JSON reports (optional).",
    )
    parser.add_argument(
        "--allowed-domains",
        nargs="*",
        default=None,
        help="List of trusted ONNX opset domain strings.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug-level logging.",
    )
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    model_path = Path(args.path).resolve()
    if not model_path.exists():
        logger.error("Path does not exist: %s", model_path)
        sys.exit(1)

    logger.info("Building custom settings with ONNX scanner enabled...")
    settings = get_custom_settings(allowed_domains=args.allowed_domains)

    # Configure report format
    if args.report == "json":
        settings["reporting"] = {
            "module": "modelscan.reports.JSONReport",
            "settings": {},
        }
        if args.output:
            settings["reporting"]["settings"]["output_file"] = args.output

    logger.info("Scanning: %s", model_path)
    scanner = ModelScan(settings=settings)
    results = scanner.scan(model_path)

    # Display results
    scanner.generate_report()

    # Summary
    total_issues = len(results.get("issues", []))
    total_errors = len(results.get("errors", []))
    logger.info(
        "Scan complete. Found %d issue(s) and %d error(s).", total_issues, total_errors
    )

    if args.report == "json" and args.output:
        output_path = Path(args.output)
        output_path.write_text(json.dumps(results, indent=2))
        logger.info("JSON report written to: %s", output_path)

    # Exit with non-zero status if issues were found
    if total_issues > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
