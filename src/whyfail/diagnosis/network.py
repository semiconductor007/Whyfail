import ipaddress

from whyfail.config import ENDPOINTS
from whyfail.core.models import CheckResult as R


def analyze(rows):
    items = {r.check_id: r for r in rows}
    issues = []
    git = items.get("net.proxy.git")
    if git and git.status == "FAIL":
        git.evidence_ids.extend(
            k
            for k in ("net.endpoint.github.com", "net.proxy.https", "net.proxy.all")
            if k in items
        )
        github = items.get("net.endpoint.github.com")
        if github and github.status == "PASS":
            git.message = "Git-specific proxy failed while the standard HTTPS route reached GitHub"
    for host in ENDPOINTS:
        dns = items.get("net.dns." + host)
        endpoint = items.get("net.endpoint." + host)
        if not endpoint:
            continue
        d = endpoint.details
        route = d["route"]
        path = d[route]
        refs = [endpoint.check_id]
        code = None
        if dns:
            refs.append(dns.check_id)
            a = dns.details["system"]["addresses"]
            b = dns.details["public"]["addresses"]
            fake = any(
                ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15")
                for ip in a
            )
            if fake:
                dns.message += " · possible Fake-IP"
                if not d["direct"]["ok"] and not path["ok"]:
                    code = "NET_DNS_FAKE_IP_ROUTING"
            elif not a and b:
                code = "NET_DNS_SYSTEM_FAILED"
            elif (
                a
                and b
                and all(not ipaddress.ip_address(ip).is_global for ip in a)
                and not d["direct"]["ok"]
            ):
                code = "NET_DNS_SUSPICIOUS_IP"
            elif a and b and set(a) != set(b):
                dns.message += " · answers differ (CDN possible)"
        if route == "proxy":
            refs.extend(k for k in ("net.proxy.https", "net.proxy.all") if k in items)
        if not path["ok"]:
            if route == "proxy":
                key = (
                    "net.proxy.https" if "net.proxy.https" in items else "net.proxy.all"
                )
                if key in items and items[key].status == "FAIL":
                    items[key].evidence_ids.append(endpoint.check_id)
                    continue
                if path["stage"] == "proxy_handshake":
                    code = (
                        "NET_PROXY_AUTH_REQUIRED"
                        if path.get("error") == "PermissionError"
                        else "NET_PROXY_HANDSHAKE_FAILED"
                    )
            if path.get("error") == "SSLCertVerificationError":
                code = "NET_TLS_CERTIFICATE"
            if (
                route == "direct"
                and d.get("proxy", {}).get("ok")
                and "net.proxy.no" in items
            ):
                code = "NET_PROXY_BYPASS"
                refs.append("net.proxy.no")
            code = code or (
                "NET_HTTP_STATUS"
                if path.get("http_status")
                else "NET_ENDPOINT_UNREACHABLE"
            )
        if code:
            issues.append(
                R(
                    "diagnosis." + host,
                    "WARN" if path["ok"] or path.get("http_status") else "FAIL",
                    host
                    + " via "
                    + route
                    + " · "
                    + {
                        "NET_PROXY_BYPASS": "Direct request failed while proxy worked. Check NO_PROXY.",
                        "NET_DNS_SYSTEM_FAILED": "System DNS failed while reference DNS answered.",
                        "NET_DNS_FAKE_IP_ROUTING": "Fake-IP returned and connection failed. Check TUN routes.",
                        "NET_DNS_SUSPICIOUS_IP": "Only non-public addresses returned and direct connection failed.",
                        "NET_HTTP_STATUS": f"Server reachable but returned HTTP {path.get('http_status')}",
                    }.get(
                        code,
                        f"{path.get('stage')} failed ({path.get('error', 'no response')})",
                    ),
                    {"host": host},
                    code,
                    refs,
                    "possible" if "DNS" in code else "observed",
                )
            )
    return issues
