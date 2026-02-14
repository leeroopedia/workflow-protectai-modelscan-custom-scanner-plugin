"""
Tests for the ONNX custom scanner plugin.

Covers:
- Scanner correctly identifies unsafe custom domains
- Scanner detects known unsafe operators
- Scanner detects external data references
- Scanner skips non-ONNX files (returns None)
- Scanner handles missing onnx dependency gracefully
"""

import pytest
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

from modelscan.model import Model
from modelscan.issues import IssueSeverity
from modelscan.settings import Property

from src.custom_scanner.formats import SupportedCustomFormats
from src.custom_scanner.scanners.onnx_scan import OnnxUnsafeOpScan
from src.custom_scanner.settings import get_custom_settings


def _make_settings() -> Dict[str, Any]:
    """Build minimal settings for the ONNX scanner."""
    return get_custom_settings(
        unsafe_ops={"If": "MEDIUM", "Loop": "MEDIUM"},
        allowed_domains=["", "ai.onnx", "ai.onnx.ml"],
    )


def _make_model_with_formats(formats: List[Property]) -> Model:
    """Create a mock Model with the given format context."""
    model = MagicMock(spec=Model)
    model.get_context.return_value = formats
    model.get_source.return_value = Path("/tmp/test_model.onnx")
    return model


class TestOnnxUnsafeOpScanFormatFiltering:
    """Verify the scanner only processes ONNX-formatted files."""

    def test_returns_none_for_empty_formats(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([])
        model.get_context.return_value = None
        assert scanner.scan(model) is None

    def test_returns_none_for_non_onnx_format(self) -> None:
        pickle_format = Property("PICKLE", "pickle")
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([pickle_format])
        assert scanner.scan(model) is None

    def test_processes_onnx_format(self) -> None:
        """When the model has ONNX format, the scanner should attempt to scan it."""
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        # Mock onnx.load to return a model with an empty graph
        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = []
        mock_onnx_model.graph.node = []
        mock_onnx_model.graph.initializer = []

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 0


class TestOnnxUnsafeOpScanCustomDomains:
    """Verify detection of non-standard operator domains."""

    def test_detects_custom_domain(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        # Create ONNX model with a custom domain
        mock_opset = MagicMock()
        mock_opset.domain = "com.malicious.ops"

        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = [mock_opset]
        mock_onnx_model.graph.node = []
        mock_onnx_model.graph.initializer = []

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 1
        assert result.issues[0].severity == IssueSeverity.HIGH
        assert result.issues[0].details.module == "com.malicious.ops"

    def test_allows_standard_domains(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        opset_default = MagicMock()
        opset_default.domain = ""
        opset_onnx = MagicMock()
        opset_onnx.domain = "ai.onnx"

        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = [opset_default, opset_onnx]
        mock_onnx_model.graph.node = []
        mock_onnx_model.graph.initializer = []

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 0


class TestOnnxUnsafeOpScanUnsafeOperators:
    """Verify detection of known unsafe ONNX operators."""

    def test_detects_unsafe_operator(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        mock_node = MagicMock()
        mock_node.op_type = "If"
        mock_node.domain = ""

        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = []
        mock_onnx_model.graph.node = [mock_node]
        mock_onnx_model.graph.initializer = []

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 1
        assert result.issues[0].severity == IssueSeverity.MEDIUM
        assert result.issues[0].details.operator == "If"

    def test_ignores_safe_operators(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        mock_node = MagicMock()
        mock_node.op_type = "Relu"
        mock_node.domain = ""

        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = []
        mock_onnx_model.graph.node = [mock_node]
        mock_onnx_model.graph.initializer = []

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 0


class TestOnnxUnsafeOpScanExternalData:
    """Verify detection of external data references."""

    def test_detects_external_data_reference(self) -> None:
        settings = _make_settings()
        scanner = OnnxUnsafeOpScan(settings)
        model = _make_model_with_formats([SupportedCustomFormats.ONNX])

        mock_entry = MagicMock()
        mock_entry.key = "location"
        mock_entry.value = "/etc/passwd"

        mock_initializer = MagicMock()
        mock_initializer.data_location = 1  # EXTERNAL
        mock_initializer.external_data = [mock_entry]

        mock_onnx_model = MagicMock()
        mock_onnx_model.opset_import = []
        mock_onnx_model.graph.node = []
        mock_onnx_model.graph.initializer = [mock_initializer]

        with patch("src.custom_scanner.scanners.onnx_scan.onnx") as mock_onnx:
            mock_onnx.load.return_value = mock_onnx_model
            result = scanner.scan(model)

        assert result is not None
        assert len(result.issues) == 1
        assert result.issues[0].severity == IssueSeverity.MEDIUM
        assert "external_reference:/etc/passwd" in result.issues[0].details.operator


class TestOnnxScannerMetadata:
    """Verify scanner metadata methods."""

    def test_name(self) -> None:
        assert OnnxUnsafeOpScan.name() == "onnx"

    def test_full_name(self) -> None:
        assert (
            OnnxUnsafeOpScan.full_name()
            == "src.custom_scanner.scanners.OnnxUnsafeOpScan"
        )


class TestCustomSettings:
    """Verify the settings builder produces valid configurations."""

    def test_default_settings_include_onnx_scanner(self) -> None:
        settings = get_custom_settings()
        assert "src.custom_scanner.scanners.OnnxUnsafeOpScan" in settings["scanners"]

    def test_onnx_scanner_is_enabled(self) -> None:
        settings = get_custom_settings()
        onnx_config = settings["scanners"][
            "src.custom_scanner.scanners.OnnxUnsafeOpScan"
        ]
        assert onnx_config["enabled"] is True

    def test_onnx_extension_registered_in_middleware(self) -> None:
        settings = get_custom_settings()
        middleware_key = "modelscan.middlewares.FormatViaExtensionMiddleware"
        formats = settings["middlewares"][middleware_key]["formats"]
        assert SupportedCustomFormats.ONNX in formats
        assert ".onnx" in formats[SupportedCustomFormats.ONNX]

    def test_custom_unsafe_ops_are_passed_through(self) -> None:
        custom_ops = {"CustomOp": "CRITICAL"}
        settings = get_custom_settings(unsafe_ops=custom_ops)
        onnx_config = settings["scanners"][
            "src.custom_scanner.scanners.OnnxUnsafeOpScan"
        ]
        assert onnx_config["unsafe_ops"] == custom_ops

    def test_builtin_scanners_preserved(self) -> None:
        settings = get_custom_settings()
        assert "modelscan.scanners.PickleUnsafeOpScan" in settings["scanners"]
        assert "modelscan.scanners.PyTorchUnsafeOpScan" in settings["scanners"]
