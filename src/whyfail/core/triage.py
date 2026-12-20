"""Command-driven diagnostics. Never execute remediation text."""

import json
import math
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from whyfail.checks.environment.modules import NAME
from whyfail.probes.process import run_result
from whyfail.renderers.json import compact_view, serialize
from whyfail.utils.redaction import clean

from .context import DiagnosticContext, context
from .diff import compare, index
from .runner import run

NETWORK = re.compile(
    r"connection refused|proxyerror|could not resolve host|timed out|\bconnect\b|\b407\b|ssl|certificate_verify_failed",
    re.I,
)
GPU = re.compile(r"cuda|nvidia|nccl|no kernel image|\bmps\b|torch", re.I)
CERT = re.compile(
    "SSLCertVerificationError|CERTIFICATE_VERIFY_FAILED|certificate verify failed|SSL certificate problem",
    re.I,
)
DEFAULTS = {
    "git": "github.com",
    "gh": "github.com",
    "pip": "pypi.org",
    "uv": "pypi.org",
    "docker": "registry-1.docker.io",
    "npm": "registry.npmjs.org",
    "curl": "github.com",
}


def executable(argv):
    name = argv[0].replace("\\", "/").split("/")[-1].lower().removesuffix(".exe")
    return re.sub(r"^(python|pip)\d+(\.\d+)?$", r"\1", name)


def route(argv, error):
    name = executable(argv)
    match = re.search(r"""No module named\s+['"]?([\w.]+)""", error, re.I)
    module = match[1] if match and NAME.fullmatch(match[1]) else ""
    net = name in DEFAULTS or bool(NETWORK.search(error))
    gpu = bool(GPU.search(error))
    py = (
        name in ("python", "pytest", "pip", "uv")
        or bool(
            re.search("ImportError|ModuleNotFoundError|No module named", error, re.I)
        )
        or gpu
    )
    hosts = []
    if net:
        host = DEFAULTS.get(name, "pypi.org" if py else "github.com")
        urls = argv[1:]
        if name == "git" and not any(
            x.startswith(("https://", "http://", "ssh://", "git@")) for x in urls
        ):
            remote = run_result(
                "git",
                "remote",
                "get-url",
                *(["--push"] if "push" in argv else []),
                "origin",
            )
            if not remote.returncode:
                urls = [remote.stdout]
        for arg in urls:
            if arg.startswith(("https://", "http://", "ssh://", "git@")):
                try:
                    candidate = urlsplit(arg.replace("git@", "ssh://git@", 1)).hostname
                except ValueError:
                    continue
                if candidate and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", candidate):
                    host = candidate
                    break
        hosts = [host]
    selected = ["net.proxy", "net.dns", "net.endpoints"] if net else []
    if py or not net:
        selected.append("env.python")
    if gpu:
        selected.extend(["env.nvidia", "env.torch"])
    return dict(
        selected=selected,
        hosts=hosts,
        module=module,
        tls=bool(CERT.search(error)),
        git=name == "git",
    )


def diagnose(argv, plan):
    name = executable(argv)
    ctx = context(argv[0] if name == "python" else "", 5, "1.1.1.1")
    ctx.hosts = tuple(plan["hosts"])
    ctx.module = plan["module"]
    ctx.git = plan["git"]
    ctx.tls = plan["tls"]
    group = (
        "doctor"
        if ctx.hosts and "env.python" in plan["selected"]
        else "net"
        if ctx.hosts
        else "env"
    )
    return json.loads(serialize(run(group, ctx, plan["selected"])))


def capture(argv, timeout):
    result = run_result(*argv, timeout=timeout)
    display_args = list(argv)
    for i, a in enumerate(argv[:-1]):
        if a.lower() in (
            "--password",
            "--token",
            "--secret",
            "--api-key",
            "--user",
            "--proxy-user",
            "-u",
        ):
            display_args[i + 1] = "***"
    display = re.sub(
        r"(?i)(--?(?:password|token|secret|api-key|user|proxy-user|u)\s+)\S+",
        r"\1***",
        " ".join(display_args),
    )
    return clean(
        dict(
            command=display,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )
    )


def state_path():
    root = os.getenv("WHYFAIL_STATE_DIR")
    return (
        Path(root) if root else Path.home() / ".cache" / "whyfail"
    ) / "last_run.json"


def save(state):
    path = state_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    f = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(f.name)
    try:
        with f:
            f.write(json.dumps(state, allow_nan=False).encode("utf-8"))
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def load():
    path = state_path()
    if path.is_symlink() or not path.is_file():
        raise ValueError("No saved failure. Run whyfail -- <command> first.")
    stat = path.stat()
    if os.name != "nt" and (stat.st_uid != os.getuid() or stat.st_mode & 0o077):
        raise ValueError("Expected a private owner-only last_run.json")
    state = json.loads(path.read_bytes())
    baseline = state["baseline"]
    index(baseline)
    if (
        state["cwd_hash"] != DiagnosticContext(None).system()["cwd_hash"]
        or state["cwd_hash"] != baseline["system"]["cwd_hash"]
    ):
        raise ValueError(
            "Working directory changed. Return to the original directory before verify."
        )
    plan = state["plan"]
    if (
        not isinstance(plan["hosts"], list)
        or len(plan["hosts"]) > 1
        or any(
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host)
            for host in plan["hosts"]
        )
    ):
        raise ValueError("Invalid saved destination")
    argv = state["argv"]
    timeout = state["timeout"]
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(a, str) for a in argv)
        or not math.isfinite(timeout)
        or not 0.1 <= timeout <= 86400
    ):
        raise ValueError("Invalid command state")
    return state


def summarize(report, result, plan, compact):
    rows = {r["check_id"]: r for r in report["results"]}
    order = ["env.module", "net.trust"]
    if plan["git"]:
        order.extend(["net.proxy.git", "net.tunnel.git"])
    order.extend(
        k
        for k, r in rows.items()
        if r["issue_code"]
        in (
            "NET_PROXY_SCHEME_MISMATCH",
            "NET_PROXY_AUTH_REQUIRED",
            "NET_TLS_CERTIFICATE",
            "ENV_TORCH_IMPORT_FAILED",
        )
        or (r["issue_code"] or "").startswith("GPU_")
    )
    order += report["ai"]["priority"]
    issue = next((rows[k] for k in order if k in rows and rows[k]["issue_code"]), None)
    evidence = []
    for key, row in rows.items():
        d = row["details"]
        if key == "env.module":
            active = d["active"]
            if active:
                evidence.append(
                    [
                        active["found"],
                        f"Active Python: {active['python']} ({active['version']})",
                    ]
                )
                evidence.extend([False, p] for p in active["shadow"])
            for found in d["found_in"]:
                evidence.append(
                    [
                        True,
                        f"Found '{d['module']}' in: {found['python']} ({found['package_version'] or 'unknown version'})",
                    ]
                )
        if key == "net.trust":
            for k, paths in d["overrides"].items():
                evidence.extend([p["exists"], k + "=" + p["path"]] for p in paths)
            if d.get("defaults"):
                evidence.append(
                    [
                        None,
                        f"certifi: {d.get('certifi')} | default: {d['defaults'].get('cafile')}",
                    ]
                )
        if key.startswith(("net.proxy.", "net.endpoint.", "net.tunnel.")) and row[
            "status"
        ] in ("PASS", "FAIL", "WARN"):
            evidence.append(
                [
                    row["status"] == "PASS",
                    key
                    + " "
                    + str(d.get("origin", ""))
                    + " "
                    + str(d.get("sources", {}) or ""),
                ]
            )
        if (
            row["status"] in ("FAIL", "WARN")
            and key in ("env.nvidia", "env.torch")
            and (d.get("import_message") or d.get("stderr"))
        ):
            evidence.append(
                [False, key + " · " + (d.get("import_message") or d["stderr"])]
            )
    cause = (
        issue["message"] if issue else "No confirmed cause. Inspect the original error."
    )
    fix = issue["remediation"] if issue else None
    if (
        result
        and CERT.search(result["stderr"])
        and (not issue or issue["issue_code"] != "NET_TLS_CERTIFICATE")
    ):
        cause = "TLS verification failed. " + rows.get("net.trust", {}).get(
            "message", "Check the trust chain."
        )
        fix = rows.get("net.trust", {}).get("remediation") or dict(
            condition="Check HTTPS inspection and approved enterprise roots in certifi. Keep TLS verification enabled.",
            commands=["whyfail net"],
            scope="command",
            risk_level="read_only",
        )
    if (
        result
        and result["returncode"] in (124, 126, 127)
        and result["stderr"] in ("Timed out", "Command not found")
    ):
        cause = (
            "Command exceeded --cmd-timeout."
            if result["returncode"] == 124
            else "Executable not found on PATH."
        )
        fix = None
    if issue:
        report["ai"]["priority"].sort(key=lambda key: key != issue["check_id"])
    if compact:
        compact_view(report)
        for key in ("net.trust", "env.module"):
            if key in rows and rows[key] not in report["results"]:
                report["results"].append(rows[key])
    report.update(
        command_result=result,
        root_cause=cause,
        evidence=evidence,
        fix=fix,
        verify="whyfail verify",
    )
    return report


def triage(argv, timeout, compact):
    result = capture(argv, timeout)
    if not result["returncode"]:
        return dict(
            command_result=result,
            exit_code=0,
            root_cause=None,
            evidence=[],
            fix=None,
            verify=None,
        )
    plan = route(
        argv,
        ""
        if result["returncode"] == 124 and result["stderr"] == "Timed out"
        else result["stderr"],
    )
    report = diagnose(argv, plan)
    if any(r["check_id"] == "net.trust" for r in report["results"]):
        plan["tls"] = True
    try:
        save(
            dict(
                argv=argv,
                plan=plan,
                timeout=timeout,
                baseline=report,
                cwd_hash=report["system"]["cwd_hash"],
                command_result=result,
            )
        )
    except (OSError, RuntimeError):
        report["cache_error"] = (
            "Could not save this failure. Do not verify an older command."
        )
    payload = summarize(report, result, plan, compact)
    payload["exit_code"] = 1
    return payload


def verify(no_rerun, approve, compact):
    state = load()
    argv = state["argv"]
    original = clean(state["command_result"])
    plan = state["plan"]
    current = diagnose(argv, plan)
    delta = compare(state["baseline"], current)
    payload = summarize(current, None, plan, compact)
    payload.update(
        diff=delta,
        original_command=original["command"],
        exit_code=delta["exit_code"] or (0 if no_rerun else 3),
    )
    # Restrict unattended retries to non-mutating interpreter version queries.
    automatic = delta["verdict"] == "checks_passed" and argv in (
        ["python", "--version"],
        ["python3", "--version"],
    )
    if not no_rerun and (automatic or approve(original["command"])):
        result = capture(argv, state["timeout"])
        payload.update(
            command_result=result,
            exit_code=int(bool(result["returncode"])) or delta["exit_code"],
        )
    return payload
