"""Compare complete reports without treating missing evidence as a repair."""

from typing import get_args

from .models import Status

ACTIONABLE = {"WARN", "FAIL", "ERROR"}


def index(report: dict) -> dict:
    if not isinstance(report, dict) or report.get("schema_version") != "1.0":
        raise ValueError("Expected a Whyfail 1.0 diagnostic report")
    if report.get("command") not in ("env", "net", "doctor") or not isinstance(
        report.get("system"), dict
    ):
        raise ValueError("Invalid command or system metadata")
    rows = report.get("results")
    summary = report.get("summary")
    ai = report.get("ai", {})
    if (
        not isinstance(rows, list)
        or not rows
        or not isinstance(summary, dict)
        or summary.get("total") != len(rows)
        or not isinstance(ai, dict)
        or "scope" in ai
    ):
        raise ValueError("Use a complete, non-empty --json report, not --ai")
    items = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid check result")
        key = row.get("check_id")
        code = row.get("issue_code")
        if (
            not isinstance(key, str)
            or not key
            or key in items
            or row.get("status") not in get_args(Status)
            or not isinstance(row.get("details"), dict)
            or (row["status"] in ACTIONABLE and (not isinstance(code, str) or not code))
        ):
            raise ValueError("Malformed or duplicate check")
        items[key] = row
    return items


def confirmed(old, items):
    """Derived findings disappear on success, so require positive probe evidence."""
    key = old["check_id"]
    current = items.get(key, {})
    if old["status"] == "ERROR":
        return False
    if current.get("status") == "PASS":
        return True
    if current.get("status") == "INFO":
        return key in ("env.virtual", "env.apple", "env.torch")
    if current or not key.startswith("diagnosis."):
        return False
    code = old["issue_code"]
    if code.startswith("GPU_"):
        torch = items.get("env.torch", {})
        backend = "mps_available" if code.startswith("GPU_MPS") else "available"
        return (
            torch.get("status") in ("PASS", "INFO")
            and torch["details"].get(backend) is True
        )
    host = key.removeprefix("diagnosis.")
    endpoint = items.get("net.endpoint." + host, {})
    if endpoint.get("status") != "PASS":
        return False
    if code.startswith("NET_DNS"):
        result = items.get("net.dns." + host, {})
        if result.get("status") not in ("PASS", "INFO"):
            return False
        for name in ("system", "public"):
            record = result["details"].get(name)
            if not isinstance(record, dict) or not record.get("addresses"):
                return False
    return True


def compare(before: dict, after: dict) -> dict:
    left, right = index(before), index(after)
    if before["command"] != after["command"]:
        raise ValueError("Compare reports from the same command")
    keys = ["os", "architecture"]
    if before["command"] != "net":
        keys.append("target_python")
    changed = [k for k in keys if before["system"].get(k) != after["system"].get(k)]
    if before["command"] != "net":

        def prefix(rows):
            details = rows.get("env.python", {}).get("details", {})
            interpreter = details.get("interpreter")
            return interpreter.get("prefix") if isinstance(interpreter, dict) else None

        if prefix(left) and prefix(right) and prefix(left) != prefix(right):
            changed.append("interpreter.prefix")
    if before["command"] != "env":
        for key, old in left.items():
            if (
                key.startswith("net.dns.")
                and key in right
                and old["details"].get("server") != right[key]["details"].get("server")
            ):
                changed.append("dns_server")
                break
    groups = {k: [] for k in ("resolved", "new", "persistent", "unverified")}

    def issue(row):
        return {
            "check_id": row["check_id"],
            "issue_code": row["issue_code"],
            "status": row["status"],
        }

    for key, old in left.items():
        new = right.get(key, {})
        if old["status"] not in ACTIONABLE:
            if new.get("status") == "SKIP" and old["status"] != "SKIP":
                groups["unverified"].append({**issue(old), "reason": "now skipped"})
            continue
        if new.get("status") in ACTIONABLE and old["issue_code"] == new["issue_code"]:
            continue
        if not changed and confirmed(old, right):
            groups["resolved"].append(issue(old))
        else:
            groups["unverified"].append(
                {
                    **issue(old),
                    "reason": "context changed" if changed else "no positive recheck",
                }
            )
    for key, new in right.items():
        if new["status"] not in ACTIONABLE:
            continue
        old = left.get(key, {})
        same = (
            old.get("status") in ACTIONABLE
            and old.get("issue_code") == new["issue_code"]
        )
        groups["persistent" if same else "new"].append(
            {**issue(new), "previous_status": old.get("status")}
        )
    incomplete = (
        changed
        or groups["unverified"]
        or any(r["status"] == "ERROR" for r in right.values())
    )
    pending = groups["persistent"] or groups["new"]
    verdict = (
        "inconclusive"
        if incomplete
        else "issues_remain"
        if pending
        else "checks_passed"
        if groups["resolved"]
        else "no_findings"
    )
    return {
        "schema_version": "1.0",
        "command": before["command"],
        "verdict": verdict,
        "context_changes": changed,
        **groups,
        "exit_code": 3 if incomplete else 1 if pending else 0,
        "next_step": "Restore comparable context and rerun skipped or missing probes."
        if incomplete
        else "Inspect current findings and their evidence before another repair."
        if pending
        else "Rerun the original failing workload before declaring success.",
    }
