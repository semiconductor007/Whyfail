import re
import urllib.request
from pathlib import Path

from whyfail.core.models import CheckResult as R
from whyfail.probes.process import run
from whyfail.probes.transport import parse, port, probe


def system_proxies(ctx):
    if ctx.os_name == "Darwin":
        # Read macOS preferences via the stdlib SystemConfiguration bridge.
        import _scproxy

        values = _scproxy._get_proxies()
        if "socks" in values:
            values.setdefault(
                "all", values["socks"].replace("socks://", "socks5://", 1)
            )
        exceptions = _scproxy._get_proxy_settings().get("exceptions")
        if exceptions:
            values["no"] = ",".join(exceptions)
        return values
    if ctx.os_name == "Windows":
        values = urllib.request.getproxies_registry()
        # CPython may expose the proxy map without the separate bypass registry value.
        if "override" not in values:
            try:
                import winreg

                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                ) as key:
                    values["override"] = winreg.QueryValueEx(key, "ProxyOverride")[0]
            except (ImportError, OSError):
                pass
        if values.get("override"):
            values["no"] = values["override"].replace(";", ",")
        return values
    return {}


def format_proxy(p):
    host = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
    return f"{p.scheme}://{host}:{port(p)}"


def git_proxy(target):
    url = f"https://{target}/"
    code, output = run(
        "git", "config", "--show-origin", "--get-urlmatch", "http.proxy", url
    )
    origin, _, value = output.rpartition("\t")
    if code:
        # Git 2.50 rejects --show-origin with --get-urlmatch.
        code, value = run("git", "config", "--get-urlmatch", "http.proxy", url)
        if code or not value:
            return "", ""
        _, listing = run(
            "git", "config", "--show-origin", "--get-regexp", r"^http(\..*)?\.proxy$"
        )
        matches = []
        for line in listing.splitlines():
            source, _, entry = line.partition("\t")
            key, _, proxy = entry.partition(" ")
            if proxy == value and key in (
                "http.proxy",
                f"http.https://{target}.proxy",
                f"http.https://{target}/.proxy",
            ):
                matches.append((key != "http.proxy", source))
        if matches:
            matches.sort(key=lambda item: item[0])
            origin = matches[-1][1]
    if origin.startswith("file:"):
        path = Path(origin[5:])
        try:
            if path.is_file() and path.stat().st_size < 1024 * 1024:
                lines = path.read_text(errors="replace").splitlines()
                hits = [
                    i
                    for i, s in enumerate(lines, 1)
                    if re.match(r"(?i)^\s*proxy\s*=", s)
                    and s.partition("=")[2].strip().strip('"') == value
                ]
                if len(hits) == 1:
                    origin += ":" + str(hits[0])
        except OSError:
            pass
    return origin, value


def check(ctx):
    ctx.proxies.clear()
    ctx.bypass = ""
    rows = []
    try:
        system = system_proxies(ctx)
    except (ImportError, AttributeError, OSError, ValueError):
        system = {}
    target = ctx.hosts[0] if ctx.hosts else "github.com"
    origin, git = git_proxy(target) if ctx.git else ("", "")
    for key in ("no", "https", "http", "all", "git"):
        name = key + "_proxy"
        vals = {k: v for k, v in ctx.env.items() if k.lower() == name and key != "git"}
        if key == "git":
            if not git:
                continue
            vals = {"git:" + target: git}
        cid = "net.proxy." + key
        if (
            key in ("http", "https", "all")
            and vals
            and not any(v.strip() for v in vals.values())
        ):
            rows.append(
                R(
                    cid,
                    "INFO",
                    "Proxy disabled by empty environment variable",
                    {"sources": vals},
                )
            )
            continue
        system_value = system.get(key)
        if system_value:
            vals["system"] = system_value
        if not vals:
            continue
        raw = vals.get(name, vals.get(name.upper(), next(iter(vals.values()))))
        identities = set()
        if key == "no":
            identities.update(v for k, v in vals.items() if k != "system")
            ctx.bypass = raw
            rows.append(R(cid, "INFO", "Bypass rules", vals))
        else:
            for source, value in vals.items():
                try:
                    p = parse(value)
                    if value == raw:
                        ctx.proxies[key] = p
                    vals[source] = format_proxy(p)
                    if source != "system":
                        identities.add((vals[source], p.username, p.password))
                except ValueError:
                    vals[source] = "invalid"
                    if source != "system":
                        identities.add("invalid")
            if key not in ctx.proxies:
                rows.append(
                    R(
                        cid,
                        "FAIL",
                        "Invalid or unsupported proxy",
                        dict(vals, origin=origin, host=target)
                        if key == "git"
                        else vals,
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
                    dict(
                        sources=vals,
                        **d,
                        **({"origin": origin, "host": target} if key == "git" else {}),
                    ),
                    None if d["ok"] else "NET_PROXY_CONNECTION",
                )
            )
        if len(identities) > 1:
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
        d = probe(target, p, ctx.timeout)
        failed = not d["ok"] and d["stage"] != "http"
        rows.append(
            R(
                "net.tunnel." + key,
                "WARN" if failed else "PASS",
                target + " HTTPS via " + key + " proxy",
                dict(d, host=target, origin=origin) if key == "git" else d,
                (
                    "NET_PROXY_AUTH_REQUIRED"
                    if d.get("error") == "PermissionError"
                    or d.get("proxy_status") == 407
                    else "NET_PROXY_HANDSHAKE_FAILED"
                )
                if failed
                else None,
                ["net.proxy." + key],
            )
        )
    return rows or [R("net.proxy", "INFO", "No explicit proxy detected")]
