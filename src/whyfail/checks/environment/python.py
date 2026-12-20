import json
import os
import platform
import re
import shutil
from pathlib import Path

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import ProcessResult, run, run_result

PREFIX = "__WHYFAIL_JSON__:"
PRELUDE = """import sys,os
sys.path[:]=[p for p in sys.path if p not in ('','.') and os.path.normcase(os.path.abspath(p))!=os.path.normcase(os.getcwd())]
"""
SCRIPT = (
    PRELUDE
    + """import platform,json,importlib.util
pip=importlib.util.find_spec('pip')
print('__WHYFAIL_JSON__:'+json.dumps(dict(executable=sys.executable,prefix=sys.prefix,base=sys.base_prefix,arch=platform.machine(),version=platform.python_version(),pip=pip.origin if pip else None)))"""
)


def pip_identity(text):
    match = re.search(r" from (.+) \(python ([^)]+)\)", text)
    if match:
        return Path(match[1]).resolve(), match[2]
    return os.path.normcase(text)


def check(ctx):
    py = ctx.python
    pip = shutil.which("pip", path=ctx.env.get("PATH")) or shutil.which(
        "pip3", path=ctx.env.get("PATH")
    )
    data = {
        "python": shutil.which("python", path=ctx.env.get("PATH")),
        "python3": shutil.which("python3", path=ctx.env.get("PATH")),
        "pip": pip,
        "target": py,
    }
    rows = []
    if ctx.broken_venvs:
        rows.append(
            R(
                "env.broken",
                "WARN",
                "Broken virtual environment",
                {"environments": ctx.broken_venvs},
                "ENV_VENV_BROKEN",
            )
        )
    result = run_result(py, "-c", SCRIPT) if py else ProcessResult(127, "")
    try:
        payload = next(
            line[len(PREFIX) :]
            for line in reversed(result.stdout.splitlines())
            if line.startswith(PREFIX)
        )
        info = json.loads(payload)
        if (
            result.returncode
            or not isinstance(info, dict)
            or not {"prefix", "base", "version", "arch", "pip"} <= info.keys()
        ):
            raise ValueError
    except (ValueError, StopIteration):
        return [
            *rows,
            R(
                "env.python",
                "FAIL",
                "Target Python unavailable or invalid probe output",
                dict(data, returncode=result.returncode, stderr=result.stderr[:300]),
                "ENV_PYTHON_NOT_FOUND",
            ),
        ]
    rows.append(R("env.python", "PASS", info["version"], dict(data, interpreter=info)))
    prefix = Path(info["prefix"])
    active = {
        k: ctx.env[k]
        for k in ("VIRTUAL_ENV", "CONDA_PREFIX", "UV_PROJECT_ENVIRONMENT")
        if ctx.env.get(k)
    }
    project = Path(".venv").is_dir()
    if project:
        active["project"] = str(Path(".venv").absolute())
    conflict = any(Path(p).resolve() != prefix.resolve() for p in active.values())
    uv_project = bool(Path("uv.lock").exists() or ctx.env.get("UV_PROJECT_ENVIRONMENT"))
    cfg = prefix / "pyvenv.cfg"
    uv_venv = cfg.is_file() and bool(
        re.search(r"(?m)^uv\s*=", cfg.read_text(errors="replace"))
    )
    uv = uv_project or uv_venv
    uv_available = bool(shutil.which("uv", path=ctx.env.get("PATH")))
    rows.append(
        R(
            "env.virtual",
            "WARN" if conflict else "INFO",
            "Environment paths disagree" if conflict else "Environment indicators",
            dict(
                active,
                venv=info["prefix"] != info["base"],
                conda=(prefix / "conda-meta").exists(),
                uv=uv,
                uv_project=uv_project,
                uv_venv=uv_venv,
            ),
            "ENV_VENV_MISMATCH" if conflict else None,
            ["env.python"],
        )
    )
    pc, ver = run(pip, "--version") if pip else (127, "")
    tc, tver = run(py, "-m", "pip", "--version") if info["pip"] else (127, "")
    mismatch = not pc and (tc or pip_identity(ver) != pip_identity(tver))
    status, issue, msg = "PASS", None, "pip matches target"
    if uv_venv and not info["pip"] and uv_available:
        status, msg = "INFO", "uv-managed pip-free venv (use uv instead of PATH pip)"
    elif mismatch:
        status, issue, msg = (
            "WARN",
            "ENV_PIP_MISMATCH",
            "PATH pip differs from target pip",
        )
    elif tc or pc:
        status, issue, msg = "INFO", None, "pip unavailable on PATH or in target"
    rows.append(
        R(
            "env.pip",
            status,
            msg,
            {
                "path_pip": ver,
                "target_pip": tver,
                "target_has_pip": tc == 0,
                "uv": uv,
                "uv_available": uv_available,
                "uv_venv": uv_venv,
                "uv_project": uv_project,
            },
            issue,
            ["env.python"],
        )
    )
    if ctx.os_name == "Darwin":
        arm = (
            run("sysctl", "-n", "hw.optional.arm64")[1] == "1"
            or platform.machine() == "arm64"
        )
        translated = arm and info["arch"] == "x86_64"
        rows.append(
            R(
                "env.apple",
                "WARN" if translated else "INFO",
                "Target Python runs under Rosetta"
                if translated
                else "Apple architecture",
                {"apple_silicon": arm, "python_arch": info["arch"]},
                "GPU_APPLE_ROSETTA" if translated else None,
                ["env.python"],
            )
        )
    return rows
