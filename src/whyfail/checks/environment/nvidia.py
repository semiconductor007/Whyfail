import re
import shutil
from pathlib import Path

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run, run_result


def version(pattern, s):
    m = re.search(pattern + r"\s*([\d.]+)", s)
    return m[1] if m else None


def check(ctx):
    driver = run_result("nvidia-smi")
    code, out = driver.returncode, driver.stdout
    compiler = shutil.which("nvcc", path=ctx.env.get("PATH"))
    if not compiler:
        for key in ("CUDA_HOME", "CUDA_PATH"):
            if ctx.env.get(key):
                candidate = (
                    Path(ctx.env[key])
                    / "bin"
                    / ("nvcc.exe" if ctx.os_name == "Windows" else "nvcc")
                )
                if candidate.is_file():
                    compiler = str(candidate)
                    break
    _, nv = run(compiler or "nvcc", "--version")
    info = {
        "returncode": code,
        "toolkit": version("release", nv),
        "driver": version("Driver Version:", out),
        "cuda_max": version("CUDA Version:", out),
    }
    if not code:
        query = run_result("nvidia-smi", "--query-gpu=name", "--format=csv,noheader")
        info["devices"] = (
            [
                line.strip()
                for line in query.stdout.splitlines()
                if line.strip()
                and not line.lower().startswith(
                    ("no devices", "failed", "error", "unable")
                )
            ]
            if query.returncode == 0
            else []
        )
        if query.returncode:
            info.update(query_returncode=query.returncode, stderr=query.stderr[:300])
    else:
        info["stderr"] = driver.stderr[:300]
    if code == 127:
        return [R("env.nvidia", "SKIP", "nvidia-smi not found", info)]
    return [
        R(
            "env.nvidia",
            "FAIL" if code else "PASS",
            "nvidia-smi failed" if code else "NVIDIA driver",
            info,
            "GPU_DRIVER_UNAVAILABLE" if code else None,
        )
    ]
