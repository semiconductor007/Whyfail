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

    if t.get("available") and t.get("arch_list"):
        caps = t.get("device_capabilities") or [t.get("device_capability")]
        for cap in caps:
            if cap and not supports(cap, t["arch_list"]):
                add(
                    "GPU_CUDA_ARCH_UNSUPPORTED",
                    f"No compatible CUDA architecture advertised for {cap}",
                )
                break
    if data.get("env.apple", {}).get("apple_silicon") and not t["mps_available"]:
        add(
            "GPU_MPS_RUNTIME_UNAVAILABLE" if t["mps_built"] else "GPU_MPS_NOT_BUILT",
            "MPS unavailable" if t["mps_built"] else "Torch lacks MPS support",
            "env.apple",
        )
        issues[-1].details["mac_ver"] = t.get("mac_ver")
        if not t["mps_built"] and any(
            r.issue_code == "GPU_APPLE_ROSETTA" for r in rows
        ):
            issues[-1].evidence_ids = ["env.apple", "env.torch"]
            issues[-1].details["caused_by"] = ["env.apple"]
            issues[-1].message += " (Rosetta may have selected an Intel build)"
    if not t["available"] and not t.get("hip") and t.get("cuda") and t.get("hidden"):
        add(
            "GPU_CUDA_DEVICE_HIDDEN",
            ", ".join(t.get("hidden_by") or ["CUDA_VISIBLE_DEVICES"]) + " hides GPUs",
        )
    elif not t["available"] and n.get("devices") and not t.get("hip"):
        if not t["cuda"]:
            add("GPU_TORCH_CPU_ONLY", "NVIDIA detected but Torch has no CUDA build")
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


def supports(cap, arches):
    device = int(cap.replace(".", ""))
    for arch in arches:
        kind, _, number = arch.partition("_")
        if (
            number.isdigit()
            and int(number) <= device
            and (
                kind == "compute"
                or (kind == "sm" and int(number) // 10 == device // 10)
            )
        ):
            return True
    return False
