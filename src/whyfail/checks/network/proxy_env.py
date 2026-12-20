import urllib.request

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run
from whyfail.probes.transport import parse, port, probe


def system_proxies(ctx):
    if ctx.os_name == "Darwin":
        # Read macOS preferences via the stdlib SystemConfiguration bridge.
        import _scproxy

        return _scproxy._get_proxies()
    if ctx.os_name == "Windows":
        return urllib.request.getproxies_registry()
    return {}


def check(ctx):
    rows = []
    try:
        system = system_proxies(ctx)
    except (ImportError, AttributeError, OSError, ValueError):
        system = {}
    code, git = run(
        "git", "config", "--get-urlmatch", "http.proxy", "https://github.com/"
    )
    for key in ("no", "https", "http", "all", "git"):
        name = key + "_proxy"
        vals = {k: v for k, v in ctx.env.items() if k.lower() == name and key != "git"}
        if key == "git":
            if code or not git:
                continue
            vals = {"git:github.com": git}
        system_value = system.get(key)
        if system_value:
            vals["system"] = system_value
        if not vals:
            continue
        raw = vals.get(name, vals.get(name.upper(), next(iter(vals.values()))))
        cid = "net.proxy." + key
        conflict = len(set(vals.values())) > 1 and any("@" in v for v in vals.values())
        if key == "no":
            ctx.bypass = raw
            rows.append(R(cid, "INFO", "Bypass rules", vals))
        else:
            for source, value in vals.items():
                try:
                    p = parse(value)
                    if value == raw:
                        ctx.proxies[key] = p
                    vals[source] = f"{p.scheme}://{p.hostname}:{port(p)}"
                except ValueError:
                    vals[source] = "invalid"
            if key not in ctx.proxies:
                rows.append(
                    R(
                        cid,
                        "FAIL",
                        "Invalid or unsupported proxy",
                        vals,
                        "NET_PROXY_INVALID",
                    )
                )
                continue
            p = ctx.proxies[key]
            d = probe(None, p, ctx.timeout)
            rows.append(
                R(
                    cid,
                    "PASS" if d["ok"] else "FAIL",
                    "Proxy port reachable" if d["ok"] else "Proxy connection failed",
                    dict(sources=vals, **d),
                    None if d["ok"] else "NET_PROXY_CONNECTION",
                )
            )
        if conflict or len(set(vals.values())) > 1:
            rows.append(
                R(
                    cid + ".conflict",
                    "WARN",
                    "Proxy sources disagree",
                    vals,
                    "NET_PROXY_CONFLICT",
                    [cid],
                    "likely",
                )
            )
    primary = ctx.proxies.get("https") or ctx.proxies.get("all")
    tested = {primary}
    for key, p in ctx.proxies.items():
        if p in tested or any(
            r.check_id == "net.proxy." + key and r.status == "FAIL" for r in rows
        ):
            continue
        tested.add(p)
        d = probe("github.com", p, ctx.timeout)
        failed = not d["ok"] and d["stage"] != "http"
        rows.append(
            R(
                "net.tunnel." + key,
                "WARN" if failed else "PASS",
                "GitHub HTTPS via " + key + " proxy",
                d,
                "NET_PROXY_HANDSHAKE_FAILED" if failed else None,
                ["net.proxy." + key],
            )
        )
    return rows or [R("net.proxy", "INFO", "No explicit proxy detected")]
