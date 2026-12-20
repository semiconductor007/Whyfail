import ipaddress
from concurrent.futures import ThreadPoolExecutor, wait

from whyfail.config import ENDPOINTS
from whyfail.core.models import CheckResult as R
from whyfail.probes.transport import probe


def check(ctx):
    proxy_key = next((k for k in ("https", "all") if k in ctx.proxies), None)
    proxy = ctx.proxies.get(proxy_key)
    pool = ThreadPoolExecutor(10)
    try:
        jobs = {
            (h, k): pool.submit(probe, h, p, ctx.timeout)
            for h in (ctx.hosts or ENDPOINTS)
            for k, p in (("direct", None), ("proxy", proxy))
            if k == "direct" or p
        }
        done, _ = wait(jobs.values(), timeout=ctx.timeout + 2)
        fallback = {
            "stage": "timeout",
            "ok": False,
            "error": "TimeoutError",
            "ms": (ctx.timeout + 2) * 1000,
            "addresses": [],
            "errors": ["TimeoutError"],
        }
        rows = []
        for h in ctx.hosts or ENDPOINTS:
            route = "proxy" if proxy and not should_bypass(h, ctx.bypass) else "direct"
            data = {
                k: jobs[h, k].result() if jobs[h, k] in done else fallback
                for k in ("direct", "proxy")
                if (h, k) in jobs
            }
            data.update(route=route, proxy_key=proxy_key)
            rows.append(
                R("net.endpoint." + h, "PASS" if data[route]["ok"] else "INFO", h, data)
            )
        return rows

    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def should_bypass(host: str, no_proxy: str, port: int = 443) -> bool:
    name = host.lower().rstrip(".").strip("[]")
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        address = None
    for rule in no_proxy.lower().split(","):
        rule = rule.strip()
        if rule == "*":
            return True
        if rule.count(":") == 1 or "]:" in rule:
            rule, _, p = rule.rpartition(":")
            if p != str(port):
                continue
        rule = rule.strip("[]").strip(".")
        if not rule:
            continue
        if address:
            try:
                if address in ipaddress.ip_network(rule, strict=False):
                    return True
            except ValueError:
                continue
        elif name == rule or name.endswith("." + rule):
            return True
    return False
