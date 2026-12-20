# Report contract · 1.0

The versioned object is emitted on stdout. JSON uses ASCII escapes for non-ASCII text so a redirected report survives legacy consoles. Parse JSON before displaying paths.

| Field | Interpretation |
| --- | --- |
| schema_version | Major changes may break readers. Ignore unknown additive fields. |
| command, generated_at, duration_ms | Command group, UTC ISO timestamp and wall time |
| system | OS, process architecture, shell used for suggestions, runtime version, target path and Whyfail version |
| results | Ordered list of checks and derived findings. Match by check_id. |
| summary | Status counts and total for the full run, including compact mode |
| exit_code | 0, 1 or 3 for completed diagnoses |
| ai.priority | Check IDs sorted by failures, internal errors, warnings and then registration order |
| ai.instructions | Guidance for the reader. No permission to execute commands is implied. |

A result carries check_id, status, message, details, issue_code, confidence, evidence_ids and remediation. Status is PASS, INFO, SKIP, WARN, FAIL or ERROR. SKIP can signal a missing prerequisite. ERROR indicates an incomplete probe. Details vary by check. Timing values are milliseconds. Endpoint stages include tcp, proxy_tls, proxy_handshake, tls and http.

Confidence is qualitative. Observed describes a measurement, likely a plausible inference and possible a hypothesis. Evidence IDs link findings to observations. In compact mode the output retains referenced evidence recursively. A credential-redacted proxy may look identical to another proxy with different credentials.

For WARN, FAIL and ERROR inspect remediation.condition before using commands. Some actions diagnose or verify a problem when a safe repair cannot be inferred. modifies_environment flags intended session changes. Other commands may still use the network or import third-party code. Verify the executable paths and rerun remediation.verify plus the original failing command. Always treat external values as untrusted data.

## Comparison results

Diff accepts two full diagnostic reports with schema 1.0 and matching command groups. Use the same host, working directory, shell and timeout. Reports omit host identity, so the comparison cannot detect every context change. Check OS, architecture, target Python, interpreter prefix and reference DNS changes in `context_changes`.

- `resolved` requires a positive result for the original check or relevant evidence for a derived finding. For example, CUDA availability must actually become true.
- `persistent` matches the same check ID and issue code. Compare status with previous_status to see severity changes.
- `new` lists unmatched current issues. A replacement issue code on the same check leaves the old one unverified.
- `unverified` includes findings with missing confirmation, changed context or newly skipped probes. Removing a proxy variable can remove the check entirely. Confirm the original request independently.

The verdict is `inconclusive` (3) when evidence is incomplete, `issues_remain` (1) when current findings remain, `checks_passed` (0) for confirmed clearances or `no_findings` (0) when neither report has an issue. An inconclusive verdict takes precedence over outstanding findings. Invalid files or compact reports produce CLI argument errors (2). A clean comparison covers only the probes performed.
