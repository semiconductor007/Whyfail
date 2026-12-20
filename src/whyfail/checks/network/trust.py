"""Inspect CA overrides and the target interpreter's trust sources."""

import json
import os
from pathlib import Path

from whyfail.checks.environment.python import PREFIX, PRELUDE
from whyfail.core.models import CheckResult
from whyfail.probes.process import run_result

KEYS = (
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "NODE_EXTRA_CA_CERTS",
)
SCRIPT = (
    PRELUDE
    + """import ssl,json
try:
    import certifi
    bundle=certifi.where()
except Exception:
    bundle=None
paths=ssl.get_default_verify_paths()
print('__WHYFAIL_JSON__:'+json.dumps(dict(certifi=bundle,defaults=paths._asdict(),different_from_default=(os.path.realpath(bundle)!=os.path.realpath(paths.cafile)) if bundle and paths.cafile else None)))"""
)


def check(ctx):
    overrides = {}
    for key in KEYS:
        if key in ctx.env:
            value = ctx.env[key]
            paths = value.split(os.pathsep) if key == "SSL_CERT_DIR" else [value]
            overrides[key] = [
                dict(
                    path=p,
                    exists=bool(p)
                    and (
                        Path(p).is_dir()
                        if key == "SSL_CERT_DIR"
                        else Path(p).exists()
                        if key in ("REQUESTS_CA_BUNDLE", "PIP_CERT")
                        else Path(p).is_file()
                    ),
                )
                for p in paths
            ]
    info = {"overrides": overrides}
    if ctx.python:
        result = run_result(ctx.python, "-c", SCRIPT)
        try:
            info.update(
                json.loads(
                    next(
                        line[len(PREFIX) :]
                        for line in result.stdout.splitlines()
                        if line.startswith(PREFIX)
                    )
                )
            )
        except (ValueError, StopIteration, TypeError):
            info["probe_error"] = result.stderr or "No trust data"
    missing = [k for k, v in overrides.items() if any(not x["exists"] for x in v)]
    return [
        CheckResult(
            "net.trust",
            "WARN" if missing else "PASS" if "defaults" in info else "INFO",
            "Missing CA path: " + ", ".join(missing)
            if missing
            else "Check corporate HTTPS interception and custom roots missing from Python certifi",
            info,
            "NET_CA_PATH_MISSING" if missing else None,
        )
    ]
