"""Exercise real MCP stdio and a reversible repair inside a disposable project."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def smoke(root):
    stale = root / ".venv"
    stale.mkdir()
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "whyfail", "mcp", "--python", sys.executable],
        cwd=root,
        env={
            "WHYFAIL_SNAPSHOT_DIR": str(root / "snapshots"),
            "PATH": str(Path(sys.executable).parent),
            "VIRTUAL_ENV": sys.prefix,
            "CONDA_PREFIX": "",
            "UV_PROJECT_ENVIRONMENT": "",
        },
    )
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write) as client,
    ):
        await client.initialize()
        tools = await client.list_tools()
        assert {tool.name for tool in tools.tools} == {
            "whyfail_diagnose",
            "whyfail_verify",
            "whyfail_diff",
            "whyfail_inspect_snapshot",
            "whyfail_diff_snapshots",
        }

        async def call(name, **args):
            result = await client.call_tool(name, args)
            assert not result.isError, result.content
            return result.structuredContent

        baseline = await call("whyfail_diagnose", command="env")
        assert "env.virtual" in baseline["report"]["ai"]["priority"]
        stale.rmdir()
        current = await call("whyfail_verify", snapshot_id=baseline["snapshot_id"])
        assert current["delta"]["verdict"] == "checks_passed", current["delta"]
        assert current["delta"]["resolved"][0]["issue_code"] == "ENV_VENV_MISMATCH"
        cli = subprocess.run(
            [
                sys.executable,
                "-m",
                "whyfail",
                "env",
                "--python",
                sys.executable,
                "--ai",
                "--save",
            ],
            cwd=root,
            env={**os.environ, **params.env},
            capture_output=True,
            check=True,
            timeout=20,
        )
        key = json.loads(cli.stdout)["snapshot_id"]
        inspected = await call(
            "whyfail_inspect_snapshot", snapshot_id=key, check_ids=["env.python"]
        )
        assert (
            inspected["system"]["env_source"] == "cli_process"
            and len(inspected["results"]) == 1
        )
        comparison = await call(
            "whyfail_diff_snapshots",
            before_snapshot_id=baseline["snapshot_id"],
            after_snapshot_id=key,
        )
        assert comparison["verdict"] == "checks_passed"
        resource = await client.read_resource(f"whyfail://snapshots/{key}")
        assert json.loads(resource.contents[0].text)["command"] == "env"
        report = dict(
            schema_version="1.0",
            command="env",
            system={},
            summary={"total": 1},
            results=[dict(check_id="env.virtual", status="INFO", details={})],
        )
        delta = await call("whyfail_diff", before=report, after=report)
        assert delta["verdict"] == "no_findings"
        bad = await client.call_tool("whyfail_verify", {"snapshot_id": "expired"})
        assert bad.isError
        print(
            "MCP stdio: tools, baseline, repair, verification, diff and error handling passed"
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        asyncio.run(smoke(Path(root)))
