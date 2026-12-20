"""Exercise real MCP stdio and a reversible repair inside a disposable project."""

import asyncio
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
