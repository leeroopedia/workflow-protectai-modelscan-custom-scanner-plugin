"""
Settings utilities for the custom scanner plugin.

Provides helper functions to build a ModelScan settings dictionary that includes
the custom ONNX scanner and its associated middleware/format registrations.
"""

import copy
from typing import Any, Dict

from modelscan.settings import DEFAULT_SETTINGS

from src.custom_scanner.formats import SupportedCustomFormats


def get_custom_settings(
    unsafe_ops: Dict[str, str] | None = None,
    allowed_domains: list[str] | None = None,
) -> Dict[str, Any]:
    """
    Build a ModelScan settings dict with the custom ONNX scanner registered.

    This merges the default ModelScan settings with:
    - The ONNX scanner entry under ``scanners``
    - The ONNX extension mapping under the format middleware

    Args:
        unsafe_ops: Optional mapping of ONNX operator names to severity strings.
            Defaults to a set of known risky operators.
        allowed_domains: Optional list of trusted ONNX opset domain strings.
            Defaults to the standard ONNX domains.

    Returns:
        A complete settings dictionary ready for ``ModelScan(settings=...)``.

    Example::

        from modelscan import ModelScan
        from src.custom_scanner.settings import get_custom_settings

        settings = get_custom_settings()
        scanner = ModelScan(settings=settings)
        results = scanner.scan("model.onnx")
    """
    if unsafe_ops is None:
        unsafe_ops = _default_unsafe_ops()

    if allowed_domains is None:
        allowed_domains = ["", "ai.onnx", "ai.onnx.ml"]

    settings = copy.deepcopy(DEFAULT_SETTINGS)

    # Register the custom ONNX scanner
    settings["scanners"]["src.custom_scanner.scanners.OnnxUnsafeOpScan"] = {
        "enabled": True,
        "supported_extensions": [".onnx"],
        "unsafe_ops": unsafe_ops,
        "allowed_domains": allowed_domains,
    }

    # Register ONNX extension in the format middleware
    middleware_key = "modelscan.middlewares.FormatViaExtensionMiddleware"
    if middleware_key in settings.get("middlewares", {}):
        settings["middlewares"][middleware_key]["formats"][
            SupportedCustomFormats.ONNX
        ] = [".onnx"]

    return settings


def _default_unsafe_ops() -> Dict[str, str]:
    """
    Return the default set of ONNX operators considered unsafe.

    These operators can interact with the filesystem, execute code, or
    load arbitrary external resources.
    """
    return {
        "If": "MEDIUM",
        "Loop": "MEDIUM",
        "Scan": "LOW",
    }
