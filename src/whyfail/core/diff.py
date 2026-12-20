"""Compare complete reports without treating missing evidence as a repair."""

import ipaddress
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
    if key == "env.broken" and not current:
        py = items.get("env.python", {})
        virtual = items.get("env.virtual", {})
        return (
            py.get("status") == "PASS"
            and virtual.get("status") == "INFO"
            and virtual["details"].get("venv") is True
        )
    if current.get("status") == "PASS":
        return True
    if current.get("status") == "INFO":
        if key == "env.pip":
            return (
                current["details"].get("uv_venv")
                and current["details"].get("uv_available")
                and current["details"].get("target_has_pip") is False
            )
        return key in ("env.virtual", "env.apple", "env.torch")
    if not current and key.startswith("net.proxy."):
        base = key.removesuffix(".conflict")
        if base != key and base in items:
            return items[base]["status"] == "PASS"
        if base == "net.proxy.git":
            return (
                items.get(
                    "net.endpoint." + old["details"].get("host", "github.com"), {}
                ).get("status")
                == "PASS"
                and items.get(
                    "diagnosis." + old["details"].get("host", "github.com"), {}
                ).get("status")
                not in ACTIONABLE
            )
        if base != key or base in (
            "net.proxy.https",
            "net.proxy.http",
            "net.proxy.all",
        ):
            endpoints = [v for k, v in items.items() if k.startswith("net.endpoint.")]
            return (
                bool(endpoints)
                and all(v["status"] == "PASS" for v in endpoints)
                and not any(
                    v["status"] in ACTIONABLE
                    for k, v in items.items()
                    if k.startswith("diagnosis.")
                )
            )
    if current or not key.startswith("diagnosis."):
        return False
    code = old["issue_code"]
    if code.startswith("GPU_"):
        torch = items.get("env.torch", {})
        if code == "GPU_CUDA_ARCH_UNSUPPORTED":
            from whyfail.diagnosis.environment import supports

            info = torch.get("details", {})
            caps = info.get("device_capabilities")
            arches = info.get("arch_list")
            if not caps or not arches or len(caps) != info.get("devices", len(caps)):
                return False
            if not all(supports(cap, arches) for cap in caps):
                return False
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
        if code in ("NET_DNS_FAKE_IP_ROUTING", "NET_DNS_SUSPICIOUS_IP"):
            direct = endpoint["details"].get("direct")
            if not isinstance(direct, dict) or direct.get("ok") is not True:
                return False
            for value in result["details"]["system"]["addresses"]:
                try:
                    ip = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if (
                    ip.is_global
                    and not ip.is_multicast
                    and ip not in ipaddress.ip_network("198.18.0.0/15")
                ):
                    return True
            return False
    return True


def compare(before: dict, after: dict) -> dict:
    left, right = index(before), index(after)
    if before["command"] != after["command"]:
        raise ValueError("Compare reports from the same command")
    keys = ["os", "architecture"]
    if before["command"] != "net":
        previous = left.get("env.python", {})
        installed = (
            before["system"].get("target_python") is None
            and previous.get("issue_code") == "ENV_PYTHON_NOT_FOUND"
            and previous["status"] == "FAIL"
            and right.get("env.python", {}).get("status") == "PASS"
        )
        if not installed:
            keys.append("target_python")
    changed = [k for k in keys if before["system"].get(k) != after["system"].get(k)]
    a, b = before["system"].get("cwd_hash"), after["system"].get("cwd_hash")
    if a and b and a != b:
        changed.append("cwd")
    if before["command"] != "net":
        if (
            "env.module" in left
            and "env.module" in right
            and left["env.module"]["details"].get("module")
            != right["env.module"]["details"].get("module")
        ):
            changed.append("module")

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
            "issue_code": row.get("issue_code"),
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
        severity = {"WARN": 1, "FAIL": 2, "ERROR": 3}
        change = "new"
        if same:
            diff = severity[new["status"]] - severity[old["status"]]
            change = "degraded" if diff > 0 else "improved" if diff < 0 else "unchanged"
        elif old.get("status") in ACTIONABLE:
            change = "shifted"
        groups["persistent" if same else "new"].append(
            {**issue(new), "previous_status": old.get("status"), "change": change}
        )
    regression = any(i["status"] in ("FAIL", "ERROR") for i in groups["new"]) or any(
        i["change"] == "degraded" for i in groups["persistent"]
    )
    incomplete = (
        changed
        or groups["unverified"]
        or any(r["status"] == "ERROR" for r in right.values())
    )
    pending = groups["persistent"] or groups["new"]
    verdict = (
        "regression"
        if regression
        else "inconclusive"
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
        "exit_code": 1 if regression else 3 if incomplete else 1 if pending else 0,
        "next_step": "Investigate new or worsened failures before further repairs."
        if regression
        else "Restore comparable context and rerun skipped or missing probes."
        if incomplete
        else "Inspect current findings and their evidence before another repair."
        if pending
        else "Rerun the original failing workload before declaring success.",
    }
