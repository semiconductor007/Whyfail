# Changelog

## 0.3.0

- Package Whyfail as `whyfail-dev` on PyPI while preserving the `whyfail` command and import.

- Capture trusted commands with `whyfail --` and route failures to focused checks. Successful commands skip diagnostics.
- Recheck the private last failure with `whyfail verify`. Separate the environment diff from the authorized replay result.
- Trace Git proxy origins, TLS trust paths and Python module locations across interpreters with `env --module`.
- Add terminal repair cards, command evidence for agents and guidance on raw argument storage.

## 0.2.1

- Verify proxy removal, distinguish regressions and detect working directory changes.
- Harden redaction, capture subprocess error clues and distinguish pip-free uv environments, CUDA architecture warnings and MPS errors.
- Bound network probes, recognize quota responses and support CIDR bypass rules.
- Add compact baselines, risk metadata and shared CLI/MCP snapshots with inspection and comparison by ID.

## 0.2.0

- Added evidence-based report comparisons and an optional local MCP server with diagnostic snapshots and verification.
- Fixed reporting when Windows cannot locate a home directory.

## 0.1.0

- Added network, Python and accelerator checks with separate runtime and target interpreters.
- Added terminal, full JSON and compact AI reports with evidence links and conditional next steps.
- Added offline tests and a macOS, Linux and Windows CI matrix.
