import asyncio
import json
import os
import time
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from whyfail.cli import app
from whyfail.core.models import CheckResult as R
from whyfail.core.runner import REGISTRY
from whyfail.core.snapshots import SnapshotStore
from whyfail.mcp_server import Session, create_server


@pytest.fixture(scope="module")
def event_loop_local():
    # The Windows proactor checks socket.socket at runtime. The offline
    # fixture replaces that type, which can prevent worker wakeups.
    loop = asyncio.SelectorEventLoop()
    yield loop
    loop.close()


def test_tools(event_loop_local):
    pytest.importorskip("mcp")

    async def check():
        server = create_server()
        tools = await server.list_tools()
        assert len(tools) == 5
        for tool in tools:
            a = tool.annotations
            assert a.readOnlyHint and not a.destructiveHint
            assert a.openWorldHint == (
                tool.name in ("whyfail_diagnose", "whyfail_verify")
            )

        async def call(name, **kwargs):
            result = await server.call_tool("whyfail_" + name, kwargs)
            return result[1]

        a = await call("diagnose", dns="8.8.8.8", timeout=2)
        assert (
            a["env_source"] == "mcp_server_process"
            and "--save" in a["env_staleness_note"]
        )
        key = a["snapshot_id"]
        b = await call("verify", snapshot_id=key)
        assert (
            b["report"]["system"]["dns"] == "8.8.8.8"
            and b["report"]["system"]["timeout"] == 2
        )
        d = await call(
            "diff_snapshots", before_snapshot_id=key, after_snapshot_id=b["snapshot_id"]
        )
        assert d["exit_code"] == 0
        full = await call("inspect_snapshot", snapshot_id=key)
        assert (await call("diff", before=full, after=full))["exit_code"] == 0
        assert (
            len(
                (await call("inspect_snapshot", snapshot_id=key, check_ids=[]))[
                    "results"
                ]
            )
            == 0
        )
        assert await server.read_resource("whyfail://snapshots/" + key)

    with patch.dict(
        REGISTRY, {"env.python": lambda c: [R("env.python", "PASS", "ok")]}, clear=True
    ):
        event_loop_local.run_until_complete(asyncio.wait_for(check(), timeout=45))


def test_cli_mcp(monkeypatch):
    def sample(c):
        rows = [
            R(
                "net.endpoint.github.com",
                "PASS",
                "github.com",
                dict(route="direct", direct={"ok": True}),
            )
        ]
        if c.env.get("HTTPS_PROXY"):
            rows.append(
                R("net.proxy.https", "FAIL", "offline", {}, "NET_PROXY_CONNECTION")
            )
        return rows

    with patch.dict(REGISTRY, {"net.sample": sample}, clear=True):
        monkeypatch.setenv("HTTPS_PROXY", "http://localhost:19999")
        session = Session("")
        a = session.diagnose("net")
        monkeypatch.delenv("HTTPS_PROXY")
        b = json.loads(CliRunner().invoke(app, ["net", "--save", "--ai"]).stdout)
    assert (
        Session("").diff(a["snapshot_id"], b["snapshot_id"])["verdict"]
        == "checks_passed"
    )


def test_cache():
    store = SnapshotStore()
    for bad in ("../etc/passwd", "A" * 24, "a" * 24 + "\n"):
        with pytest.raises(ValueError):
            store.get(bad)
    report = {
        "schema_version": "1.0",
        "system": {},
        "summary": {"total": 1},
        "command": "env",
        "results": [dict(check_id="x", status="PASS", details={"s": "secret=demo"})],
    }
    for _ in range(51):
        key, _ = store.save(report)
    assert len(list(store.root.glob("*.json"))) == 50
    path = store.root / f"whyfail-{key}.json"
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    assert "demo" not in path.read_text()
    with (
        patch("time.time", return_value=time.time() + 90000),
        pytest.raises(ValueError),
    ):
        store.get(key)
    assert not path.exists()


@pytest.mark.parametrize(
    "dns,timeout", [("bad", 2), ("::1%x", 1), ("::1", float("nan")), ("::1", 61)]
)
def test_limits(dns, timeout):
    with pytest.raises(ValueError):
        Session("").diagnose("env", dns, timeout)
