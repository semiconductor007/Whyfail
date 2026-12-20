# Architecture

1. cli builds a DiagnosticContext from the current shell. Interpreter selection preserves symlink entry points.
2. core.registry maps stable group-prefixed IDs to functions conforming to checks.base.Check. Proxy discovery precedes endpoint testing. Worker pools only read the resulting configuration.
3. probes contains subprocess, DNS and transport primitives. Checks produce CheckResult records. The runner catches exceptions per check group and records only the exception class.
4. diagnosis joins evidence by ID. A closed proxy can explain several failed requests. DNS differences alone are inconclusive.
5. remediation maps findings to conditional commands for the requested shell. The runner builds counts, priority and exit status.
6. renderers format a human terminal or JSON. Compact JSON follows evidence links with a visited set. Credentials should be excluded at collection time as well as during serialization.

Use Python subprocesses to isolate target imports. A subprocess is not a security sandbox. There is no plugin discovery, model call, telemetry service or automatic remediation.
