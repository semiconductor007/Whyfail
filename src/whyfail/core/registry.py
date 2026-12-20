from whyfail.checks.base import Check
from whyfail.checks.environment import nvidia, python, torch
from whyfail.checks.network import dns, endpoints, proxy_env

REGISTRY: dict[str, Check] = {
    "net.proxy": proxy_env.check,
    "net.dns": dns.check,
    "net.endpoints": endpoints.check,
    "env.python": python.check,
    "env.nvidia": nvidia.check,
    "env.torch": torch.check,
}
