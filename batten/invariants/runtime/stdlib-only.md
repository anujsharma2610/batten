---
id: runtime.stdlib-only
status: active
applies_to: ["src/batten/*.py", "pyproject.toml"]
verify:
  - tests/test_batten.py::test_cli_init_run_status_and_standalone_bundle
---

# Zero Third-Party Runtime Dependencies

## Contract
All modules under `src/batten/` and `dist/batten` MUST use only the Python 3.10+ standard library with zero third-party packages in `pyproject.toml`.

## Why
Zero-dependency execution allows `uvx batten`, `dist/batten`, and CI checks to run identically across polyglot repos in under a second without virtualenv or supply-chain overhead.
