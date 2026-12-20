import ipaddress

from whyfail.core.models import CheckResult as R


def analyze(rows):
    items = {r.check_id: r for r in rows}
    issues = []
    hosts = [
        k.removeprefix("net.endpoint.") for k in items if k.startswith("net.endpoint.")
    ]
    git = items.get("net.proxy.git")
    target = hosts[0] if hosts else "github.com"
    if git and git.status == "FAIL":
        git.evidence_ids.extend(
            k
            for k in ("net.endpoint." + target, "net.proxy.https", "net.proxy.all")
            if k in items
        )
        github = items.get("net.endpoint." + target)
        if github and github.status == "PASS":
            git.message = (
                "Git-specific proxy failed while the standard HTTPS route reached "
                + target
            )
    for host in hosts:
        dns = items.get("net.dns." + host)
        endpoint = items.get("net.endpoint." + host)
        if not endpoint:
            continue
        d = endpoint.details
        route = d["route"]
        path = d[route]
        http = path.get("http_status") or 0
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
        key = "net.proxy." + str(d.get("proxy_key"))
        if route == "proxy" and key in items:
            refs.append(key)
        if not path["ok"]:
            if route == "proxy":
                if key in items and items[key].status == "FAIL":
                    items[key].evidence_ids.append(endpoint.check_id)
                    continue
                if path["stage"] == "proxy_tls" and (
                    path.get("ssl_reason") == "WRONG_VERSION_NUMBER"
                    or path.get("error") == "SSLError"
                ):
                    code = "NET_PROXY_SCHEME_MISMATCH"
                if path["stage"] == "proxy_handshake":
                    code = (
                        "NET_PROXY_AUTH_REQUIRED"
                        if path.get("error") == "PermissionError"
                        or path.get("proxy_status") == 407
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
            if http == 429 or (http == 403 and path.get("ratelimit_remaining") == 0):
                code = "NET_HTTP_RATE_LIMITED"
            elif 500 <= http <= 599:
                code = "NET_HTTP_SERVER_ERROR"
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
                        "NET_PROXY_SCHEME_MISMATCH": "Proxy TLS failed. Check whether the listener expects http://.",
                        "NET_HTTP_RATE_LIMITED": "Service rate limit reached.",
                        "NET_HTTP_SERVER_ERROR": f"Remote service returned HTTP {http}",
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
                    "likely"
                    if code == "NET_PROXY_SCHEME_MISMATCH"
                    else "possible"
                    if "DNS" in code
                    else "observed",
                )
            )
    refs = [k for k in items if k.startswith("net.dns.")]
    if refs and all(
        k in items
        and not items[k].details["public"]["addresses"]
        and items[k].details["public"].get("errors")
        for k in refs
    ):
        issues.append(
            R(
                "net.dns.reference_unreachable",
                "INFO",
                "Reference DNS failed for every endpoint. Check port 53 or choose another resolver.",
                evidence_ids=refs,
            )
        )
    return issues
