import json
from dataclasses import asdict

from whyfail.utils.redaction import clean


def baseline(data, index):
    def details(key):
        return index.get(key, {}).get("details", {})

    summary = {}
    if data["command"] != "net":
        py = details("env.python").get("interpreter", {})
        v = details("env.virtual")
        pip = details("env.pip")
        summary["python"] = dict(
            version=py.get("version"),
            arch=py.get("arch"),
            kind="conda"
            if v.get("conda")
            else "venv"
            if v.get("venv")
            else "system"
            if v
            else None,
            uv_managed=v.get("uv_venv", v.get("uv")),
            target_has_pip=pip.get("target_has_pip"),
            pip_status=index.get("env.pip", {}).get("status"),
        )
        t = details("env.torch")
        summary["accelerator"] = dict(
            apple_silicon=details("env.apple").get("apple_silicon"),
            rosetta=index.get("env.apple", {}).get("issue_code") == "GPU_APPLE_ROSETTA",
            driver=details("env.nvidia").get("driver"),
            torch=t.get("version"),
            cuda=t.get("available"),
            mps=t.get("mps_available"),
        )
    if data["command"] != "env":
        endpoints = {
            k.removeprefix("net.endpoint."): v["details"]
            for k, v in index.items()
            if k.startswith("net.endpoint.")
        }
        routes = {
            h: (
                "proxy:" + str(d.get("proxy_key"))
                if d["route"] == "proxy"
                else "direct"
            )
            for h, d in endpoints.items()
        }
        summary["network"] = {
            "effective_route": next(iter(routes.values()))
            if len(set(routes.values())) == 1
            else routes,
            **{
                route + "_reachable": [
                    h for h, d in endpoints.items() if d.get(route, {}).get("ok")
                ]
                for route in ("direct", "proxy")
            },
        }
    return summary


def compact_view(data):
    index = {r["check_id"]: r for r in data["results"]}
    data["baseline"] = baseline(data, index)
    ai = data["ai"]
    groups = {}
    for key in ai["priority"]:
        row = index[key]
        host = row["details"].get("host")
        if not host or row["issue_code"] not in (
            "NET_PROXY_AUTH_REQUIRED",
            "NET_PROXY_SCHEME_MISMATCH",
        ):
            continue
        # A single representative command suffices for shared proxy failures.
        endpoint = index["net.endpoint." + host]["details"]
        signature = (
            row["issue_code"],
            endpoint.get("proxy_key"),
            json.dumps(row["remediation"]).replace(host, "<host>"),
        )
        groups.setdefault(signature, []).append(key)
    grouped = {keys[0]: keys for keys in groups.values() if len(keys) > 1}
    ai["grouped_findings"] = grouped
    duplicates = {key for keys in grouped.values() for key in keys[1:]}
    ai["priority"] = [k for k in ai["priority"] if k not in duplicates]
    keep = set(ai["priority"])
    pending = list(keep)
    while pending:
        for key in index[pending.pop()]["evidence_ids"]:
            if key not in keep:
                pending.append(key)
                keep.add(key)
    data["results"] = [
        r
        for k, r in index.items()
        if k in keep
        or (
            r["status"] == "SKIP"
            and not (k == "env.nvidia" and data["system"]["os"] == "Darwin")
        )
    ]
    ai["scope"] = (
        "Representative issues, evidence and relevant skips. Summary covers full run."
    )


def serialize(report, compact=False):
    data = clean(asdict(report))
    if compact:
        compact_view(data)
    return json.dumps(
        data,
        separators=(",", ":") if compact else None,
        ensure_ascii=True,
        allow_nan=False,
        indent=None if compact else 2,
    )
