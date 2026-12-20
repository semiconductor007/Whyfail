import json

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run_result
from whyfail.utils.redaction import clean

from .python import PREFIX, PRELUDE

SCRIPT = (
    PRELUDE
    + """import importlib.util,json,platform
if not importlib.util.find_spec('torch'):sys.exit(42)
try:
    import torch
except Exception as e:
    print('__WHYFAIL_JSON__:'+json.dumps(dict(import_error=type(e).__name__,import_message=str(e)[:300])))
    sys.exit(1)
m=getattr(torch.backends,'mps',None)
cuda=torch.cuda
available=cuda.is_available()
devices=cuda.device_count()
try:
    arches=cuda.get_arch_list()
except Exception:
    arches=[]
caps=[]
if available:
    for i in range(devices):
        try:
            major,minor=cuda.get_device_capability(i)
            caps.append(f'{major}.{minor}')
        except Exception:
            continue
print('__WHYFAIL_JSON__:'+json.dumps(dict(version=str(torch.__version__),cuda=torch.version.cuda,
    hip=getattr(torch.version,'hip',None),available=available,devices=devices,
    arch_list=arches,device_capabilities=caps,mac_ver=platform.mac_ver()[0] if sys.platform=='darwin' else None,
    mps_built=bool(m and m.is_built()),mps_available=bool(m and m.is_available()))))"""
)


def check(ctx):
    if not ctx.python:
        return [R("env.torch", "SKIP", "Target interpreter absent")]
    p = run_result(ctx.python, "-c", SCRIPT, timeout=20)
    if p.returncode in (42, 127):
        return [R("env.torch", "SKIP", "PyTorch or interpreter absent")]
    try:
        info = clean(
            json.loads(
                next(
                    line[len(PREFIX) :]
                    for line in reversed(p.stdout.splitlines())
                    if line.startswith(PREFIX)
                )
            )
        )
        if not isinstance(info, dict):
            info = {}
    except (ValueError, StopIteration):
        info = {}
    if p.returncode or "available" not in info:
        info.update(returncode=p.returncode, stderr=clean(p.stderr)[:300])
        return [
            R(
                "env.torch",
                "WARN",
                "PyTorch probe failed",
                info,
                "ENV_TORCH_IMPORT_FAILED",
                ["env.python"],
            )
        ]
    info["hidden_by"] = [
        key
        for key, values in (
            ("CUDA_VISIBLE_DEVICES", ("", "-1", "none", "nodevfiles")),
            ("NVIDIA_VISIBLE_DEVICES", ("", "void", "none")),
        )
        if key in ctx.env and ctx.env[key].strip().lower() in values
    ]
    info["hidden"] = bool(info["hidden_by"])
    return [
        R("env.torch", "INFO", "PyTorch backends", info, evidence_ids=["env.python"])
    ]
