import json

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run

SCRIPT = """import importlib.util,json,sys
if not importlib.util.find_spec('torch'):sys.exit(42)
import torch
m=getattr(torch.backends,'mps',None)
print(json.dumps(dict(version=str(torch.__version__),cuda=torch.version.cuda,hip=getattr(torch.version,'hip',None),available=torch.cuda.is_available(),devices=torch.cuda.device_count(),mps_built=bool(m and m.is_built()),mps_available=bool(m and m.is_available()))))"""


def check(ctx):
    if not ctx.python:
        return []
    code, out = run(ctx.python, "-c", SCRIPT, timeout=20)
    if code in (42, 127):
        return [R("env.torch", "SKIP", "PyTorch or interpreter absent")]
    if code:
        return [
            R(
                "env.torch",
                "WARN",
                "PyTorch probe failed",
                {"returncode": code},
                "ENV_TORCH_IMPORT_FAILED",
            )
        ]
    info = json.loads(out.splitlines()[-1])
    info["hidden"] = ctx.env.get("CUDA_VISIBLE_DEVICES") in ("", "-1")
    return [
        R("env.torch", "INFO", "PyTorch backends", info, evidence_ids=["env.python"])
    ]
