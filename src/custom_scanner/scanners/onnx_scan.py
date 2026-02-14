"""
ONNX Unsafe Operator Scanner for ModelScan.

This scanner detects potentially unsafe custom operations in ONNX model files.
ONNX models can contain custom operator references that, when loaded by runtimes
like ONNX Runtime, may execute arbitrary shared libraries or trigger unsafe behavior.

This serves as a reference implementation for building custom ModelScan scanner plugins.
"""

import logging
from typing import Dict, Any, List, Optional, Set

from modelscan.scanners.scan import ScanBase, ScanResults
from modelscan.model import Model
from modelscan.issues import Issue, IssueCode, IssueSeverity, OperatorIssueDetails
from modelscan.error import DependencyError
from modelscan.skip import ModelScanSkipped, SkipCategories

from src.custom_scanner.formats import SupportedCustomFormats

logger = logging.getLogger("modelscan")

try:
    import onnx

    onnx_installed = True
except ImportError:
    onnx_installed = False


class OnnxUnsafeOpScan(ScanBase):
    """
    Scanner that detects unsafe operators in ONNX model files.

    ONNX models can embed references to custom operator domains and functions.
    Certain custom operators or external function references can be used to
    execute arbitrary code when the model is loaded by a runtime. This scanner
    inspects the ONNX graph for:

    - Custom operator domains (non-standard domains that may load shared libraries)
    - External data references (paths to external files loaded at runtime)
    - Potentially dangerous standard operators (e.g., those that access the filesystem)

    Configuration is driven by the settings dictionary. The scanner reads its
    operator allowlist/denylist from:
        ``self._settings["scanners"][self.full_name()]``
    """

    def scan(self, model: Model) -> Optional[ScanResults]:
        """
        Scan an ONNX model for unsafe operators.

        Args:
            model: A Model object wrapping the file path and byte stream.

        Returns:
            ScanResults containing any issues found, or None if this scanner
            does not handle the given file format.
        """
        formats = model.get_context("formats")
        if not formats:
            return None

        if SupportedCustomFormats.ONNX.value not in [
            fmt.value for fmt in formats
        ]:
            return None

        dep_error = self.handle_binary_dependencies()
        if dep_error:
            return ScanResults(
                [],
                [
                    DependencyError(
                        self.name(),
                        f"To use {self.full_name()}, please install the 'onnx' "
                        f"package: pip install onnx",
                        model,
                    )
                ],
                [],
            )

        try:
            return self._scan_onnx_model(model)
        except Exception as e:
            logger.error("Error scanning ONNX model %s: %s", model.get_source(), e)
            return ScanResults(
                [],
                [],
                [
                    ModelScanSkipped(
                        self.name(),
                        SkipCategories.SCAN_NOT_SUPPORTED,
                        f"Error reading ONNX model: {e}",
                        str(model.get_source()),
                    )
                ],
            )

    def _scan_onnx_model(self, model: Model) -> ScanResults:
        """
        Parse and inspect an ONNX model for unsafe operations.

        Args:
            model: A Model object with an open byte stream.

        Returns:
            ScanResults with issues for any unsafe operators found.
        """
        onnx_model = onnx.load(model.get_stream())

        issues: List[Issue] = []
        scanner_settings = self._settings.get("scanners", {}).get(
            self.full_name(), {}
        )
        unsafe_ops = scanner_settings.get("unsafe_ops", {})
        allowed_domains = scanner_settings.get(
            "allowed_domains", ["", "ai.onnx", "ai.onnx.ml"]
        )

        # Check for custom operator domains in the graph
        issues.extend(
            self._check_custom_domains(onnx_model, model, allowed_domains)
        )

        # Check for known unsafe operators
        issues.extend(
            self._check_unsafe_operators(onnx_model, model, unsafe_ops)
        )

        # Check for external data references
        issues.extend(self._check_external_data(onnx_model, model))

        results = ScanResults(issues=issues, errors=[], skipped=[])
        return self.label_results(results)

    def _check_custom_domains(
        self,
        onnx_model: Any,
        model: Model,
        allowed_domains: List[str],
    ) -> List[Issue]:
        """
        Check for non-standard operator domains that may load external libraries.

        Args:
            onnx_model: Parsed ONNX protobuf model.
            model: The Model object for source path reporting.
            allowed_domains: List of trusted operator domain strings.

        Returns:
            List of Issue objects for any untrusted domains found.
        """
        issues: List[Issue] = []

        # Collect opset imports
        imported_domains: Set[str] = set()
        for opset in onnx_model.opset_import:
            imported_domains.add(opset.domain)

        for domain in imported_domains:
            if domain not in allowed_domains:
                issues.append(
                    Issue(
                        code=IssueCode.UNSAFE_OPERATOR,
                        severity=IssueSeverity.HIGH,
                        details=OperatorIssueDetails(
                            module=domain,
                            operator="custom_domain_import",
                            severity=IssueSeverity.HIGH,
                            source=model.get_source(),
                        ),
                    )
                )

        return issues

    def _check_unsafe_operators(
        self,
        onnx_model: Any,
        model: Model,
        unsafe_ops: Dict[str, str],
    ) -> List[Issue]:
        """
        Check graph nodes for known unsafe operator types.

        Args:
            onnx_model: Parsed ONNX protobuf model.
            model: The Model object for source path reporting.
            unsafe_ops: Mapping of operator name to severity level string.

        Returns:
            List of Issue objects for any unsafe operators found in the graph.
        """
        issues: List[Issue] = []

        if not onnx_model.graph:
            return issues

        for node in onnx_model.graph.node:
            op_type = node.op_type
            if op_type in unsafe_ops:
                severity_name = unsafe_ops[op_type]
                severity = IssueSeverity[severity_name]
                domain = node.domain if node.domain else "ai.onnx"
                issues.append(
                    Issue(
                        code=IssueCode.UNSAFE_OPERATOR,
                        severity=severity,
                        details=OperatorIssueDetails(
                            module=domain,
                            operator=op_type,
                            severity=severity,
                            source=model.get_source(),
                        ),
                    )
                )

        return issues

    def _check_external_data(
        self,
        onnx_model: Any,
        model: Model,
    ) -> List[Issue]:
        """
        Check for tensors that reference external data files.

        External data references can point to arbitrary filesystem paths,
        potentially loading malicious payloads when the model is consumed.

        Args:
            onnx_model: Parsed ONNX protobuf model.
            model: The Model object for source path reporting.

        Returns:
            List of Issue objects for any external data references found.
        """
        issues: List[Issue] = []

        if not onnx_model.graph:
            return issues

        for initializer in onnx_model.graph.initializer:
            if initializer.data_location == 1:  # EXTERNAL
                external_path = ""
                for entry in initializer.external_data:
                    if entry.key == "location":
                        external_path = entry.value
                        break

                issues.append(
                    Issue(
                        code=IssueCode.UNSAFE_OPERATOR,
                        severity=IssueSeverity.MEDIUM,
                        details=OperatorIssueDetails(
                            module="onnx.external_data",
                            operator=f"external_reference:{external_path}",
                            severity=IssueSeverity.MEDIUM,
                            source=model.get_source(),
                        ),
                    )
                )

        return issues

    def handle_binary_dependencies(
        self, settings: Optional[Dict[str, Any]] = None
    ) -> Optional[str]:
        """Check that the ``onnx`` package is installed."""
        if not onnx_installed:
            return DependencyError.name()
        return None

    @staticmethod
    def name() -> str:
        """Short identifier for this scanner."""
        return "onnx"

    @staticmethod
    def full_name() -> str:
        """Fully-qualified class path used as the settings key."""
        return "src.custom_scanner.scanners.OnnxUnsafeOpScan"
