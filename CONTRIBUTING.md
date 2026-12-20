# Contributing

Use Python 3.10+ and run the commands in the README development section. Run tests without a real network, GPU or Torch installation. Mock the external boundary and supply synthetic output, including missing commands and timeouts.

To extend Whyfail, add a function taking DiagnosticContext and returning a list of CheckResult objects. Register it in core/registry.py under net or env. Keep identifiers unique, stable and free of user data. Add cross-check rules under diagnosis and conditional commands under remediation. Write tests for failure, successful fallback, redaction and JSON evidence links. See [architecture](docs/architecture.md).

For a bug, include the original failing command, OS, version, expected behavior and a reviewed minimal report. Remove tokens, internal addresses and identifying paths. Do not submit raw environment dumps.

## Release setup

Configure a PyPI Trusted Publisher for `whyfail-dev` using this repository, workflow `release.yml` and the protected GitHub environment `pypi`. Require review of the release environment. A pushed `v*` tag triggers a build and tests. The initial PyPI release uses `pypi-v0.3.0` to preserve the existing GitHub release tag. The tag must match the package version before the OIDC publishing job can run. Check the full CI matrix on that commit first. No PyPI token belongs in the repository.
