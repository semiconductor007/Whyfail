from concurrent.futures import ThreadPoolExecutor, wait

from whyfail.config import ENDPOINTS
from whyfail.core.models import CheckResult as R
from whyfail.probes.dns import resolve


def check(ctx):
    pool = ThreadPoolExecutor(10)
    try:
        jobs = {
            (h, k): pool.submit(resolve, h, s, ctx.timeout)
            for h in (ctx.hosts or ENDPOINTS)
            for k, s in (("system", None), ("public", ctx.dns))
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
        return [
            R(
                "net.dns." + h,
                "INFO",
                h,
                {
                    "server": ctx.dns,
                    **{
                        k: jobs[h, k].result() if jobs[h, k] in done else fallback
                        for k in ("system", "public")
                    },
                },
            )
            for h in (ctx.hosts or ENDPOINTS)
        ]

    finally:
        pool.shutdown(wait=False, cancel_futures=True)
