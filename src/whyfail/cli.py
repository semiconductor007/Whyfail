import json as jsonlib
import math
import sys
from importlib.metadata import version
from pathlib import Path

import typer
from typer.core import TyperGroup

from .checks.environment.modules import NAME
from .core import triage
from .core.context import context, validate_options
from .core.diff import compare
from .core.runner import run
from .core.snapshots import SnapshotStore
from .renderers.json import serialize
from .renderers.terminal import card, render


class CommandGroup(TyperGroup):
    def parse_args(self, ctx, args):
        if "--" in args:
            split = args.index("--")
            options = args[:split]
            if not any(
                x in ("env", "net", "doctor", "diff", "verify", "mcp", "_capture")
                for x in options
            ):
                child = args[split + 1 :]
                if (
                    len(child) > 1
                    and child[-1] in ("--ai", "--json")
                    and not set(options).intersection(("--ai", "--json"))
                ):
                    options.append(child.pop())
                args = ["_capture", *options, "--", *child]
        return super().parse_args(ctx, args)


app = typer.Typer(
    cls=CommandGroup,
    add_completion=False,
    help="Diagnose network, Python and GPU failures. Defaults to doctor. Use whyfail [--ai] [--cmd-timeout 30] -- COMMAND ... to execute and diagnose a trusted command.",
)


def execute(
    command,
    json,
    timeout,
    dns,
    python,
    verbose,
    no_color,
    shell,
    ai=False,
    save=False,
    module="",
):
    try:
        validate_options(dns, timeout)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None
    ctx = context(python, timeout, dns)
    if shell:
        if shell not in ("posix", "fish", "powershell", "cmd"):
            raise typer.BadParameter("Unsupported shell")
        ctx.shell = shell
    if module and (command != "env" or not NAME.fullmatch(module)):
        raise typer.BadParameter("Use env --module with a Python module name")
    ctx.module = module
    report = run(command, ctx)
    meta = {}
    if save:
        key, storage = SnapshotStore().save(jsonlib.loads(serialize(report)))
        meta = dict(snapshot_id=key, snapshot_storage=storage)
        if storage == "memory":
            typer.echo(
                "Warning: snapshot storage unavailable. This CLI snapshot expires at exit.",
                err=True,
            )
    if json or ai:
        payload = serialize(report, compact=ai)
        typer.echo(
            jsonlib.dumps({**jsonlib.loads(payload), **meta}, separators=(",", ":"))
            if save
            else payload
        )
    else:
        render(report, verbose, no_color)
        if save:
            typer.echo("Snapshot " + key + " (" + storage + ")")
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
        module: str = typer.Option("", hidden=command != "env"),
        save: bool = typer.Option(False, "--save"),
        ai: bool = typer.Option(
            False,
            "--ai",
            help="Compact evidence and remediation JSON for AI assistants",
        ),
    ):
        execute(
            command,
            json,
            timeout,
            dns,
            python,
            verbose,
            no_color,
            shell,
            ai,
            save,
            module,
        )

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
        typer.echo(version("whyfail-dev"))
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


def output(data, structured, no_color):
    if structured:
        typer.echo(jsonlib.dumps(data, ensure_ascii=True))
    else:
        card(data, no_color)
    raise typer.Exit(data["exit_code"])


@app.command("_capture", hidden=True)
def capture_command(
    argv: list[str] = typer.Argument(...),
    cmd_timeout: float = typer.Option(30.0, min=0.1, max=86400),
    ai: bool = typer.Option(False, "--ai"),
    json: bool = typer.Option(False, "--json"),
    no_color: bool = typer.Option(False, "--no-color"),
):
    if not math.isfinite(cmd_timeout):
        raise typer.BadParameter("Invalid timeout")
    output(triage.triage(argv, cmd_timeout, ai), ai or json, no_color)


@app.command("verify")
def verify_command(
    no_rerun: bool = typer.Option(
        False, "--no-rerun", help="Only recheck environment evidence."
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        help="Authorize replay of the saved command, including any side effects.",
    ),
    ai: bool = typer.Option(False, "--ai"),
    json: bool = typer.Option(False, "--json"),
    no_color: bool = typer.Option(False, "--no-color"),
):
    """Check the last failure in this directory. Replay may have side effects."""
    structured = ai or json

    def approve(command):
        return yes or (
            not structured
            and sys.stdin.isatty()
            and typer.confirm(
                "Rerun " + command + "? This can repeat side effects", default=False
            )
        )

    try:
        data = triage.verify(no_rerun, approve, ai)
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
    ) as exc:
        message = (
            str(exc)
            if type(exc) is ValueError
            else "Invalid or unreadable last_run.json"
        )
        typer.echo(
            jsonlib.dumps(dict(error=message, exit_code=3)) if structured else message
        )
        raise typer.Exit(3) from None
    output(data, structured, no_color)
