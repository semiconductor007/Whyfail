from concurrent.futures import ThreadPoolExecutor

from whyfail.config import ENDPOINTS
from whyfail.core.models import CheckResult as R
from whyfail.probes.dns import resolve


def check(ctx):
    with ThreadPoolExecutor(10) as pool:
        jobs = {
            (h, k): pool.submit(resolve, h, s, ctx.timeout)
            for h in ENDPOINTS
            for k, s in (("system", None), ("public", ctx.dns))
        }
        return [
            R(
                "net.dns." + h,
                "INFO",
                h,
                {
                    "server": ctx.dns,
                    **{k: jobs[h, k].result() for k in ("system", "public")},
                },
            )
            for h in ENDPOINTS
        ]
