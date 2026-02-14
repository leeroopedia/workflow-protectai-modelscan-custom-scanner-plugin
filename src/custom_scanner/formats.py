"""
Custom model format definitions for the scanner plugin.

Extends ModelScan's ``SupportedModelFormats`` with additional format identifiers
needed by custom scanners (e.g., ONNX).
"""

from modelscan.settings import Property


class SupportedCustomFormats:
    """Format identifiers for model types handled by the custom scanner plugin."""

    ONNX = Property("ONNX", "onnx")
