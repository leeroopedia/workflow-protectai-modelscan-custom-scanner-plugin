#!/usr/bin/env python3
"""
Basic usage example: Scan an ONNX model with the custom scanner plugin.

This example demonstrates the minimal code needed to integrate the custom
ONNX scanner with ModelScan and run a scan.
"""

from modelscan import ModelScan

from src.custom_scanner.settings import get_custom_settings


def main() -> None:
    # Build settings that include the ONNX scanner alongside built-in scanners
    settings = get_custom_settings()

    # Initialize ModelScan with the extended settings
    scanner = ModelScan(settings=settings)

    # Scan a model file (replace with an actual path)
    model_path = "path/to/your/model.onnx"
    results = scanner.scan(model_path)

    # Check results
    issues = scanner.issues.all_issues
    if issues:
        print(f"Found {len(issues)} issue(s):")
        for issue in issues:
            print(f"  [{issue.severity.name}] {issue.details.output_json()['description']}")
    else:
        print("No issues found. Model appears safe.")

    # Generate a formatted report
    scanner.generate_report()


if __name__ == "__main__":
    main()
