from whyfail.core.models import CheckResult as R


def analyze(rows):
    data = {r.check_id: r.details for r in rows}
    t = data.get("env.torch", {})
    if "available" not in t:
        return []
    n = data.get("env.nvidia", {})
    issues = []

    def add(code, msg, source="env.nvidia"):
        issues.append(
            R(
                "diagnosis." + code,
                "WARN",
                msg,
                {},
                code,
                ["env.torch", source],
                "likely",
            )
        )

    if data.get("env.apple", {}).get("apple_silicon") and not t["mps_available"]:
        add(
            "GPU_MPS_UNAVAILABLE",
            "MPS unavailable" if t["mps_built"] else "Torch lacks MPS support",
            "env.apple",
        )
    if not t["available"] and n.get("devices") and not t.get("hip"):
        if not t["cuda"]:
            add("GPU_TORCH_CPU_ONLY", "NVIDIA detected but Torch has no CUDA build")
        elif t["hidden"]:
            add("GPU_CUDA_DEVICE_HIDDEN", "CUDA_VISIBLE_DEVICES hides GPUs")
        elif n["cuda_max"] and int(t["cuda"].split(".")[0]) > int(
            n["cuda_max"].split(".")[0]
        ):
            add(
                "GPU_CUDA_DRIVER_INCOMPATIBLE",
                "Torch CUDA major exceeds reported driver support and CUDA is unavailable",
            )
        else:
            add("GPU_CUDA_UNAVAILABLE", "Driver responds but Torch cannot access CUDA")
    if t["cuda"] and n.get("toolkit") and t["cuda"] != n["toolkit"]:
        issues.append(
            R(
                "env.cuda.build",
                "INFO",
                "Toolkit differs from Torch CUDA. Check compatibility when compiling extensions.",
                {},
                None,
                ["env.nvidia", "env.torch"],
            )
        )
    return issues
