import re

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run


def version(pattern, s):
    m = re.search(pattern + r"\s*([\d.]+)", s)
    return m[1] if m else None


def check(ctx):
    code, out = run("nvidia-smi")
    _, nv = run("nvcc", "--version")
    info = {
        "returncode": code,
        "toolkit": version("release", nv),
        "driver": version("Driver Version:", out),
        "cuda_max": version("CUDA Version:", out),
    }
    if not code:
        info["devices"] = run(
            "nvidia-smi", "--query-gpu=name", "--format=csv,noheader"
        )[1].splitlines()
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
