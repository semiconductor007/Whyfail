import sys
from dataclasses import asdict

from rich.console import Console
from rich.table import Table

from whyfail.utils.redaction import clean


def cell(d):
    if not d:
        return "SKIP"
    return f"{d.get('http_status') or d.get('error', d['stage'])} · {d['ms']}ms"


def dns_cell(d, verbose):
    ips = d["addresses"]
    label = ", ".join(ips if verbose else ips[:1])
    if len(ips) > 1 and not verbose:
        label += f" +{len(ips) - 1}"
    if d["errors"]:
        label += " " + ", ".join(dict.fromkeys(d["errors"]))
    return f"{label or 'No answer'} · {d['ms']}ms"


def fields(data, indent="       "):
    for k, v in data.items():
        if isinstance(v, dict):
            yield from fields(v, indent)
        elif v is not None:
            yield f"{indent}{k}  {v}"


def render(report, verbose, no_color):
    if hasattr(sys.stdout, "reconfigure") and not sys.stdout.isatty():
        sys.stdout.reconfigure(errors="replace")
    c = Console(no_color=no_color, highlight=False, markup=False)
    c.print(
        f"Whyfail {report.system['whyfail_version']} · {report.command}  |  {report.system['os']} · {report.system['shell']}",
        style="bold cyan",
    )
    styles = {"WARN": "yellow", "FAIL": "bold red", "PASS": "green", "ERROR": "magenta"}
    table = Table("Endpoint", "Direct", "Proxy", "Route")
    dns = Table("DNS", "System", "Reference")
    for row in report.results:
        r = clean(asdict(row))
        d = r["details"]
        if row.check_id.startswith("net.endpoint."):
            table.add_row(
                r["message"], cell(d["direct"]), cell(d.get("proxy")), d["route"]
            )
            if not verbose:
                continue
        if row.check_id.startswith("net.dns.") and "system" in d:
            dns.title = "DNS comparison · " + d["server"]
            dns.add_row(
                r["message"],
                dns_cell(d["system"], verbose),
                dns_cell(d["public"], verbose),
            )
            continue
        c.print(
            f"{row.status:5}  {row.check_id}  {r['message']}",
            style=styles.get(row.status, "cyan"),
        )
        for line in fields(d):
            c.print(line, style="dim")
    for t in (dns, table):
        if t.row_count:
            c.print(t)
    for r in report.results:
        if r.remediation:
            fix = r.remediation
            c.print(r.issue_code + " · " + r.check_id, style="bold")
            c.print(fix.condition)
            for cmd in dict.fromkeys([*fix.commands, fix.verify]):
                c.print("  " + cmd, style="green", soft_wrap=True)
    c.print(
        "  ".join(f"{n} {k}" for k, n in report.summary.items() if n)
        + f"  {report.duration_ms}ms"
    )
