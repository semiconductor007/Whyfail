import json
import os
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from whyfail.cli import app
from whyfail.core.models import CheckResult as R
from whyfail.core.runner import REGISTRY, run
from whyfail.renderers.json import serialize
from whyfail.utils.redaction import clean


@pytest.mark.parametrize(
    "args", [["--version"], ["--help"], ["env", "--help"], ["net", "--help"]]
)
def test_help(args):
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0


@pytest.mark.parametrize(
    "args",
    [
        ["--json"],
        ["doctor", "--ai"],
        ["env", "--json"],
        ["net", "--json"],
        ["env", "--ai"],
    ],
)
def test_cli(args):
    def fail(ctx):
        return [R("env.python", "FAIL", "missing", {}, "ENV_PYTHON_NOT_FOUND")]

    with patch.dict(REGISTRY, {"env.python": fail}, clear=True):
        result = CliRunner().invoke(app, args)
    report = json.loads(result.stdout)
    assert result.exit_code == report["exit_code"] == int("net" not in args)
    assert report["summary"]["ERROR"] == 0
    for row in report["results"]:
        if row["status"] in ("WARN", "FAIL"):
            assert row["remediation"]["commands"] and row["remediation"]["verify"]
            assert row["check_id"] in report["ai"]["priority"]


def test_error_isolation(ctx):
    with patch.dict(
        REGISTRY,
        {
            "env.bad": lambda ctx: 1 / 0,
            "env.other": lambda ctx: [R("env.good", "PASS", "ok")],
        },
        clear=True,
    ):
        report = run("doctor", ctx)
    assert report.exit_code == 3 and report.results[1].status == "PASS"


def test_offline_matrix(ctx):
    with (
        patch.dict(
            os.environ,
            {"HTTPS_PROXY": "socks5://user:secret@localhost:8080"},
            clear=True,
        ),
        patch("socket.socket", side_effect=TimeoutError()),
        patch("socket.create_connection", side_effect=ConnectionRefusedError()),
    ):
        ctx.env = dict(os.environ)
        report = run("doctor", ctx)
    assert report.summary["ERROR"] == 0
    data = serialize(report, True)
    assert "secret" not in data
    rows = json.loads(data)["results"]
    assert all(r["remediation"]["commands"] for r in rows if r["issue_code"])
    assert {i for r in rows for i in r["evidence_ids"]} <= {r["check_id"] for r in rows}


def test_private():
    assert "secret" not in clean("https://bob:secret@example.org/?token=secret")


@pytest.mark.parametrize("dns", ["bad", "8.8.8.8;echo", "fe80::1%zone"])
def test_invalid_dns(dns):
    assert CliRunner().invoke(app, ["net", "--dns", dns]).exit_code == 2


def test_terminal():
    with (
        patch.dict(
            os.environ, {"HTTP_PROXY": "http://a:pw@localhost:8080"}, clear=True
        ),
        patch("socket.socket", side_effect=TimeoutError()),
        patch("socket.create_connection", side_effect=TimeoutError()),
    ):
        result = CliRunner().invoke(app, ["net", "--no-color"])
    assert result.exit_code == 1
    assert "NET_PROXY_CONNECTION" in result.stdout
    assert "pw@" not in result.stdout
    assert "Endpoint" in result.stdout


@pytest.mark.parametrize("shell", ["posix", "fish", "powershell", "cmd"])
def test_fixes(ctx, shell):
    from whyfail.remediation.catalog import resolve

    ctx.shell = shell
    ctx.env = {"HTTPS_PROXY": "a"}
    for code in (
        "NET_PROXY_CONNECTION",
        "NET_DNS_SYSTEM_FAILED",
        "NET_TLS_CERTIFICATE",
        "ENV_VENV_MISMATCH",
        "GPU_DRIVER_UNAVAILABLE",
        "GPU_APPLE_ROSETTA",
        "GPU_CUDA_DEVICE_HIDDEN",
    ):
        row = R(
            "net.proxy.https" if code == "NET_PROXY_CONNECTION" else "example",
            "FAIL",
            "example",
            {"project": "test"},
            code,
        )
        fix = resolve(row, ctx)
        assert fix.commands and fix.verify


def test_git_positive_evidence(ctx):
    rows = [
        R("net.proxy.git", "FAIL", "TCP refused", {}, "NET_PROXY_CONNECTION"),
        R(
            "net.endpoint.github.com",
            "PASS",
            "GitHub",
            {"direct": {"ok": True}, "route": "direct"},
        ),
        R("net.unrelated", "INFO", "Other"),
    ]
    with patch.dict(REGISTRY, {"net.sample": lambda ctx: rows}, clear=True):
        data = json.loads(serialize(run("net", ctx), True))
    assert [r["check_id"] for r in data["results"]] == [
        "net.proxy.git",
        "net.endpoint.github.com",
    ]


def test_cycle(ctx):
    rows = [
        R("env.a", "WARN", "one", {}, "ENV_PIP_MISMATCH", ["env.b"]),
        R("env.b", "INFO", "two", {}, None, ["env.c"]),
        R("env.c", "PASS", "three", {}, None, ["env.a"]),
    ]
    with patch.dict(REGISTRY, {"env.sample": lambda ctx: rows}, clear=True):
        data = json.loads(serialize(run("env", ctx), True))
    assert len(data["results"]) == 3


def test_no_home_directory(ctx):
    from whyfail.remediation.catalog import resolve

    with patch("pathlib.Path.home", side_effect=RuntimeError):
        assert clean(r"C:\Users\Alice\project") == r"~\project"
        assert resolve(R("env.pip", "WARN", "", {}, "ENV_PIP_MISMATCH"), ctx).commands
