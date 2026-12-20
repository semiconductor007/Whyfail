import ipaddress
import math
from importlib.metadata import version

import typer

from .core.context import context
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
