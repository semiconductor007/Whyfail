import ipaddress
import json as jsonlib
import math
from importlib.metadata import version
from pathlib import Path

import typer

from .core.context import context
from .core.diff import compare
from .core.runner import run
from .renderers.json import serialize
from .renderers.terminal import render

app = typer.Typer(
    add_completion=False,
    help="Diagnose network, Python and GPU failures. Defaults to doctor.",
)


def execute(command, json, timeout, dns, python, verbose, no_color, shell, ai=False):
    try:
        if "%" in dns:
            raise ValueError
        ipaddress.ip_address(dns)
    except ValueError:
        raise typer.BadParameter("Expected DNS server IP") from None
    if not math.isfinite(timeout):
        raise typer.BadParameter("Expected finite timeout")
    ctx = context(python, timeout, dns)
    if shell:
        if shell not in ("posix", "fish", "powershell", "cmd"):
            raise typer.BadParameter("Unsupported shell")
        ctx.shell = shell
    report = run(command, ctx)
    if json or ai:
        typer.echo(serialize(report, compact=ai))
    else:
        render(report, verbose, no_color)
    raise typer.Exit(report.exit_code)


def entry(command):
    def diagnose(
        json: bool = typer.Option(False, "--json"),
        timeout: float = typer.Option(5.0, min=0.1, max=60),
        dns: str = "1.1.1.1",
        python: str = "",
        verbose: bool = typer.Option(False, "--verbose", "-v"),
        no_color: bool = typer.Option(False, "--no-color"),
        shell: str = "",
        ai: bool = typer.Option(
            False,
            "--ai",
            help="Compact evidence and remediation JSON for AI assistants",
        ),
    ):
        execute(command, json, timeout, dns, python, verbose, no_color, shell, ai)

    return diagnose


for name in ("net", "env", "doctor"):
    app.command(
        name,
        help={
            "net": "Test proxies, DNS and developer endpoints.",
            "env": "Inspect Python, pip, CUDA and MPS.",
            "doctor": "Run every check.",
        }[name],
    )(entry(name))


@app.callback(invoke_without_command=True)
def root(
    ctx: typer.Context,
    ai: bool = typer.Option(
        False, "--ai", help="Compact doctor JSON for AI assistants"
    ),
    show_version: bool = typer.Option(False, "--version"),
    json: bool = typer.Option(False, "--json"),
):
    if show_version:
        typer.echo(version("whyfail"))
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        execute("doctor", json, 5, "1.1.1.1", "", False, False, "", ai)
    elif json or ai:
        raise typer.BadParameter("Place output flags after the subcommand")


def main():
    app()


@app.command("diff")
def diff_reports(
    before: Path, after: Path, json: bool = typer.Option(False, "--json", "--ai")
):
    """Compare two full JSON reports and verify repairs."""
    try:
        delta = compare(*(jsonlib.loads(p.read_bytes()) for p in (before, after)))
    except (ValueError, OSError, RecursionError) as exc:
        raise typer.BadParameter(str(exc)) from None
    if json:
        typer.echo(jsonlib.dumps(delta, ensure_ascii=True))
    else:
        typer.echo("Whyfail diff · " + delta["verdict"])
        if delta["context_changes"]:
            typer.echo("Changed context: " + ", ".join(delta["context_changes"]))
        for group in ("resolved", "new", "persistent", "unverified"):
            typer.echo(f"{group} ({len(delta[group])})")
            for item in delta[group]:
                change = item.get("previous_status")
                status = f"{change} -> {item['status']}" if change else item["status"]
                line = f"{item['check_id']}  {item['issue_code'] or '-'}  {status}  {item.get('reason', '')}"
                typer.echo("  " + line.strip().encode("unicode_escape").decode("ascii"))
        typer.echo(delta["next_step"])
    raise typer.Exit(delta["exit_code"])


@app.command("mcp")
def mcp_stdio(
    python: str = typer.Option(
        "", help="Trusted target interpreter, fixed at server startup."
    ),
):
    """Serve diagnostic tools over local MCP stdio (requires the mcp extra)."""
    from .mcp_server import create_server

    try:
        server = create_server(python)
    except ModuleNotFoundError as exc:
        if exc.name != "mcp":
            raise
        raise typer.BadParameter(
            "Install Whyfail with the mcp extra, e.g. uv sync --extra mcp"
        ) from None
    server.run(transport="stdio")
