#!/usr/bin/env python3
"""
Demonstrate how to programmatically register and use the custom ONNX scanner.

This script shows the step-by-step process of:
1. Building custom settings that include the ONNX scanner
2. Initializing ModelScan with those settings
3. Running a scan and inspecting results

Usage:
    python scripts/register_scanner.py --path model.onnx
    python scripts/register_scanner.py --help
"""

import argparse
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
        help="Path to an ONNX model file to scan.",
    )
    args = parser.parse_args()

    model_path = Path(args.path).resolve()
    if not model_path.exists():
        logger.error("Path does not exist: %s", model_path)
        sys.exit(1)

    # Step 1: Build custom settings
    logger.info("Step 1: Building settings with ONNX scanner registered...")
    settings = get_custom_settings(
        unsafe_ops={
            "If": "MEDIUM",
            "Loop": "MEDIUM",
            "Scan": "LOW",
        },
        allowed_domains=["", "ai.onnx", "ai.onnx.ml"],
    )

    # Show which scanners are registered
    logger.info("Registered scanners:")
    for scanner_path, scanner_config in settings["scanners"].items():
        status = "enabled" if scanner_config.get("enabled") else "disabled"
        extensions = scanner_config.get("supported_extensions", [])
        logger.info("  %s [%s] -> %s", scanner_path, status, extensions)

    # Step 2: Initialize ModelScan with custom settings
    logger.info("Step 2: Initializing ModelScan with custom settings...")
    scanner = ModelScan(settings=settings)

    # Step 3: Run scan
    logger.info("Step 3: Scanning %s...", model_path)
    results = scanner.scan(model_path)

    # Step 4: Inspect results
    logger.info("Step 4: Inspecting results...")

    issues = scanner.issues.all_issues
    if issues:
        logger.info("Found %d issue(s):", len(issues))
        grouped = scanner.issues.group_by_severity()
        for severity_name, severity_issues in grouped.items():
            logger.info("  [%s] %d issue(s)", severity_name, len(severity_issues))
            for issue in severity_issues:
                details = issue.details.output_json()
                logger.info(
                    "    - %s (operator: %s, module: %s)",
                    details.get("description", ""),
                    details.get("operator", ""),
                    details.get("module", ""),
                )
    else:
        logger.info("No issues found. Model appears safe.")

    # Step 5: Generate report
    logger.info("Step 5: Generating console report...")
    scanner.generate_report()

    logger.info("Done.")


if __name__ == "__main__":
    main()
