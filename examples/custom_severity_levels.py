#!/usr/bin/env python3
"""
Advanced example: Customize the unsafe operator list and severity levels.

This example shows how to override the default unsafe operators and severity
levels for the ONNX scanner, and how to add custom allowed domains.
"""

from modelscan import ModelScan

from src.custom_scanner.settings import get_custom_settings


def main() -> None:
    # Define a stricter set of unsafe operators with higher severity
    strict_unsafe_ops = {
        "If": "HIGH",
        "Loop": "HIGH",
        "Scan": "MEDIUM",
        "SequenceConstruct": "LOW",
    }

    # Only trust the default ONNX domain - flag all others
    strict_allowed_domains = ["", "ai.onnx"]

    settings = get_custom_settings(
        unsafe_ops=strict_unsafe_ops,
        allowed_domains=strict_allowed_domains,
    )

    scanner = ModelScan(settings=settings)
    results = scanner.scan("path/to/your/model.onnx")

    # Group findings by severity
    grouped = scanner.issues.group_by_severity()
    for severity_name, issues in sorted(grouped.items()):
        print(f"\n{severity_name} ({len(issues)} issue(s)):")
        for issue in issues:
            details = issue.details.output_json()
            print(f"  - {details['operator']} in {details['module']}")


if __name__ == "__main__":
    main()
