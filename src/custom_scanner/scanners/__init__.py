"""Scanner implementations for the custom scanner plugin."""

from src.custom_scanner.scanners.onnx_scan import OnnxUnsafeOpScan

__all__ = ["OnnxUnsafeOpScan"]
