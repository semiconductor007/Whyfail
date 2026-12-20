from concurrent.futures import ThreadPoolExecutor
from urllib.request import proxy_bypass_environment

from whyfail.config import ENDPOINTS
from whyfail.core.models import CheckResult as R
from whyfail.probes.transport import probe


def check(ctx):
    proxy = ctx.proxies.get("https") or ctx.proxies.get("all")
    with ThreadPoolExecutor(10) as pool:
        jobs = {
            (h, k): pool.submit(probe, h, p, ctx.timeout)
            for h in ENDPOINTS
            for k, p in (("direct", None), ("proxy", proxy))
            if k == "direct" or p
        }
        rows = []
        for h in ENDPOINTS:
            route = (
                "proxy"
                if proxy and not proxy_bypass_environment(h, {"no": ctx.bypass})
                else "direct"
            )
            data = {
                k: jobs[h, k].result() for k in ("direct", "proxy") if (h, k) in jobs
            }
            data["route"] = route
            rows.append(
                R("net.endpoint." + h, "PASS" if data[route]["ok"] else "INFO", h, data)
            )
        return rows
