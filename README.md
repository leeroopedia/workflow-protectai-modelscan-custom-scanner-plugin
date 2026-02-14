# ModelScan Custom Scanner Plugin

> Extend ProtectAI's ModelScan with custom scanner plugins to detect unsafe operations in new model formats.

## Overview

### What is this?

This repository provides a working reference implementation for building a custom scanner plugin for [ModelScan](https://github.com/protectai/modelscan), ProtectAI's open-source tool for detecting unsafe operations in serialized ML models. The example implements an ONNX model scanner that identifies potentially dangerous custom operator domains, known unsafe operators, and external data references.

### Why use this?

ModelScan ships with built-in scanners for Pickle, PyTorch, TensorFlow SavedModel, Keras, and NumPy formats. If your organization uses model formats not covered by these scanners (ONNX, GGUF, proprietary formats), or if you need additional detection rules beyond the default unsafe globals list, you need to write a custom scanner plugin. This repository shows exactly how to do that, following ModelScan's plugin architecture patterns.

### When to use this?

Use this workflow when you need to:

- Scan model formats not supported by ModelScan's built-in scanners
- Add organization-specific security rules for model artifacts
- Integrate custom detection logic into your MLOps pipeline
- Understand ModelScan's plugin architecture for contribution purposes

**Example use cases:**
- Scanning ONNX models for malicious custom operator domains before deploying to ONNX Runtime
- Adding stricter unsafe operator detection for models in a regulated environment
- Building scanners for proprietary internal model formats

---

## Quick Start

### Prerequisites

- Python 3.10+
- `pip` package manager

### Installation

```bash
git clone https://github.com/leeroopedia/workflow-protectai-modelscan-custom-scanner-plugin.git
cd workflow-protectai-modelscan-custom-scanner-plugin
pip install -r requirements.txt
```

### Basic Usage

```bash
# Scan an ONNX model file
python scripts/scan_onnx_model.py --path model.onnx

# Scan with JSON output
python scripts/scan_onnx_model.py --path model.onnx --report json --output report.json

# See all options
python scripts/scan_onnx_model.py --help
```

### Programmatic Usage

```python
from modelscan import ModelScan
from src.custom_scanner.settings import get_custom_settings

settings = get_custom_settings()
scanner = ModelScan(settings=settings)
results = scanner.scan("model.onnx")

for issue in scanner.issues.all_issues:
    print(f"[{issue.severity.name}] {issue.details.output_json()['description']}")
```

---

## Project Structure

```
workflow-protectai-modelscan-custom-scanner-plugin/
├── README.md
├── requirements.txt
├── .gitignore
├── config/
│   └── default_settings.yaml      # Configuration reference
├── src/
│   ├── __init__.py
│   └── custom_scanner/
│       ├── __init__.py
│       ├── formats.py             # Custom format definitions (ONNX)
│       ├── settings.py            # Settings builder for registration
│       ├── scanners/
│       │   ├── __init__.py
│       │   └── onnx_scan.py       # ONNX scanner implementation
│       └── middlewares/
│           └── __init__.py
├── scripts/
│   ├── scan_onnx_model.py         # CLI entry point for scanning
│   └── register_scanner.py        # Step-by-step registration demo
├── examples/
│   ├── basic_usage.py             # Minimal usage example
│   └── custom_severity_levels.py  # Custom configuration example
└── tests/
    ├── __init__.py
    └── test_onnx_scanner.py       # Scanner unit tests
```

**Why this structure?** The layout mirrors ModelScan's own internal organization (`scanners/`, `middlewares/`, `settings.py`) so that the concepts map directly to the source framework. The `scripts/` directory provides ready-to-run entry points, while `examples/` contains shorter snippets for embedding in your own code.

---

## Configuration

The scanner's behavior is controlled through the ModelScan settings dictionary. The `src/custom_scanner/settings.py` module provides a `get_custom_settings()` helper that builds a properly configured settings dict.

### Key Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `unsafe_ops` | Dict mapping ONNX operator names to severity strings | `{"If": "MEDIUM", "Loop": "MEDIUM", "Scan": "LOW"}` |
| `allowed_domains` | List of trusted ONNX opset domain strings | `["", "ai.onnx", "ai.onnx.ml"]` |
| `supported_extensions` | File extensions the scanner handles | `[".onnx"]` |
| `enabled` | Whether the scanner is active | `True` |

### Custom Configuration Example

```python
from src.custom_scanner.settings import get_custom_settings

settings = get_custom_settings(
    unsafe_ops={
        "If": "HIGH",
        "Loop": "HIGH",
        "Scan": "MEDIUM",
    },
    allowed_domains=["", "ai.onnx"],  # flag ai.onnx.ml as untrusted
)
```

---

## Detailed Usage

### Step-by-Step: Building a Custom Scanner Plugin

This repository follows the five-step workflow for extending ModelScan:

#### Step 1: Understand the Scanner Architecture

All scanners extend `ScanBase` from `modelscan.scanners.scan`. The key contract:

- `name()` - returns a short identifier (e.g., `"onnx"`)
- `full_name()` - returns the fully-qualified class path used as the settings key
- `scan(model: Model) -> Optional[ScanResults]` - the main scanning logic. Returns `None` if the scanner doesn't handle the given file format
- `handle_binary_dependencies()` - checks that required libraries are installed
- `label_results(results)` - stamps the scanner name on each issue

See `modelscan/scanners/scan.py` in the [ModelScan source](https://github.com/protectai/modelscan).

#### Step 2: Implement the Scanner Class

The example ONNX scanner (`src/custom_scanner/scanners/onnx_scan.py`) demonstrates:

1. **Format filtering** - checking `model.get_context("formats")` to skip non-ONNX files
2. **Dependency checking** - returning a `DependencyError` if the `onnx` package is missing
3. **Content analysis** - parsing the ONNX protobuf to inspect operator domains, node types, and external data references
4. **Issue creation** - constructing `Issue` objects with appropriate severity levels and `OperatorIssueDetails`

#### Step 3: Register the Scanner in Settings

The scanner is registered by adding an entry to the settings dictionary:

```python
settings["scanners"]["src.custom_scanner.scanners.OnnxUnsafeOpScan"] = {
    "enabled": True,
    "supported_extensions": [".onnx"],
    "unsafe_ops": {"If": "MEDIUM", "Loop": "MEDIUM"},
    "allowed_domains": ["", "ai.onnx", "ai.onnx.ml"],
}
```

The key must be the exact importable class path. ModelScan uses `importlib` to dynamically load it.

#### Step 4: Register Format Middleware

Since ONNX is a new format not in ModelScan's defaults, we register it in the `FormatViaExtensionMiddleware` config:

```python
from src.custom_scanner.formats import SupportedCustomFormats

settings["middlewares"]["modelscan.middlewares.FormatViaExtensionMiddleware"]["formats"][
    SupportedCustomFormats.ONNX
] = [".onnx"]
```

This ensures `.onnx` files are tagged with the ONNX format before reaching the scanner.

#### Step 5: Test the Scanner

Run the test suite:

```bash
pytest tests/ -v
```

The tests cover format filtering, domain detection, unsafe operator detection, external data references, and settings construction.

### Advanced Options

```bash
# Scan with verbose logging
python scripts/scan_onnx_model.py --path model.onnx --verbose

# Restrict allowed domains via CLI
python scripts/scan_onnx_model.py --path model.onnx --allowed-domains "" "ai.onnx"

# Run the step-by-step registration demo
python scripts/register_scanner.py --path model.onnx
```

---

## Development

### Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

### Adding a New Scanner

To add another custom scanner (e.g., for GGUF format):

1. Create a new format in `src/custom_scanner/formats.py`
2. Implement a scanner class in `src/custom_scanner/scanners/`
3. Register it in `src/custom_scanner/settings.py`
4. Add tests in `tests/`

---

## References

- [ModelScan GitHub Repository](https://github.com/protectai/modelscan) - The source framework this plugin extends
- [ModelScan Contributing Guide](https://github.com/protectai/modelscan/blob/main/CONTRIBUTING.md) - Contribution guidelines for the upstream project
- [ONNX Specification](https://onnx.ai/onnx/intro/) - ONNX model format documentation

---

## License

MIT
