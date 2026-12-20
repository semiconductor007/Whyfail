from dataclasses import dataclass, field
from typing import Literal

Status = Literal["PASS", "INFO", "WARN", "FAIL", "SKIP", "ERROR"]


@dataclass
class Remediation:
    condition: str
    commands: list[str]
    verify: str
    modifies_environment: bool = False
    risk_level: Literal[
        "read_only", "session_only", "project_local", "user_global", "system_wide"
    ] = "read_only"
    scope: Literal["command", "shell", "project", "user", "system"] = "command"
    requires_approval: bool = False
    rollback: list[str] = field(default_factory=list)


@dataclass
class CheckResult:
    check_id: str
    status: Status
    message: str
    details: dict = field(default_factory=dict)
    issue_code: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    confidence: str = "observed"
    remediation: Remediation | None = None


@dataclass
class DiagnosticReport:
    command: str
    system: dict
    results: list[CheckResult]
    summary: dict
    exit_code: int
    duration_ms: float
    generated_at: str
    ai: dict
    schema_version: str = "1.0"
