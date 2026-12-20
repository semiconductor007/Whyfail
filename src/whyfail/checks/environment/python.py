import json
import os
import platform
import shutil
from pathlib import Path

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run

SCRIPT = """import sys,platform,json,importlib.util
pip=importlib.util.find_spec('pip')
print(json.dumps(dict(executable=sys.executable,prefix=sys.prefix,base=sys.base_prefix,arch=platform.machine(),version=platform.python_version(),pip=pip.origin if pip else None)))"""


def check(ctx):
    py = ctx.python
    pip = shutil.which("pip") or shutil.which("pip3")
    data = {
        "python": shutil.which("python"),
        "python3": shutil.which("python3"),
        "pip": pip,
        "target": py,
    }
    code, out = run(py, "-c", SCRIPT) if py else (127, "")
    if code:
        return [
            R(
                "env.python",
                "FAIL",
                "Target Python unavailable",
                dict(data, returncode=code),
                "ENV_PYTHON_NOT_FOUND",
            )
        ]
    info = json.loads(out.splitlines()[-1])
    rows = [R("env.python", "PASS", info["version"], dict(data, interpreter=info))]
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
    uv = bool(Path("uv.lock").exists() or ctx.env.get("UV_PROJECT_ENVIRONMENT"))
    cfg = prefix / "pyvenv.cfg"
    if cfg.is_file():
        uv |= "uv =" in cfg.read_text(errors="replace")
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
            ),
            "ENV_VENV_MISMATCH" if conflict else None,
            ["env.python"],
        )
    )
    pc, ver = run(pip, "--version") if pip else (127, "")
    tc, tver = run(py, "-m", "pip", "--version") if info["pip"] else (127, "")
    mismatch = not pc and (tc or os.path.normcase(ver) != os.path.normcase(tver))
    status, issue, msg = "PASS", None, "pip matches target"
    if mismatch:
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
                "uv_available": bool(shutil.which("uv")),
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
