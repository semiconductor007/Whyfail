# Contributing

Use Python 3.10+ and run the commands in the README development section. Run tests without a real network, GPU or Torch installation. Mock the external boundary and supply synthetic output, including missing commands and timeouts.

To extend Whyfail, add a function taking DiagnosticContext and returning a list of CheckResult objects. Register it in core/registry.py under net or env. Keep identifiers unique, stable and free of user data. Add cross-check rules under diagnosis and conditional commands under remediation. Write tests for failure, successful fallback, redaction and JSON evidence links. See [architecture](docs/architecture.md).

For a bug, include the original failing command, OS, version, expected behavior and a reviewed minimal report. Remove tokens, internal addresses and identifying paths. Do not submit raw environment dumps.
