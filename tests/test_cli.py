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


@pytest.mark.parametrize(
    "home,path",
    [
        (r"C:\Users\Alice", r"c:\users\alice\proj"),
        (r"C:\Users\Alice", "C:/users/alice/proj"),
        ("/Users/Alice", "/users/alice/proj"),
    ],
)
def test_home_boundary(home, path):
    with patch("whyfail.utils.redaction.home_directory", return_value=home):
        assert clean(path) == "~" + path[-5:]
        assert clean(home + "X") == home + "X"


def test_controls_and_credentials():
    assert clean("/tmp/my token app/python") == "/tmp/my token app/python"
    for s in [
        "ghp_hidden",
        "Bearer hidden",
        "secret=hidden",
        "git+ssh://me:hidden@repo",
        "Authorization: Basic hidden",
        "github_pat_hidden",
        "hf_hidden",
        "sk-hidden",
    ]:
        assert "hidden" not in clean(s)
    assert clean("\u202e\x90" + "X" * 5000) == "  " + "X" * 4094 + "... [truncated]"


def test_terminal_fix_clean(ctx, capsys):
    from whyfail.renderers.terminal import render

    with patch.dict(
        REGISTRY,
        {"env.a": lambda c: [R("env.a", "WARN", "x", {}, "ENV_PIP_MISMATCH")]},
        clear=True,
    ):
        report = run("env", ctx)
    report.results[0].remediation.commands = [
        '"$HOME" %USERPROFILE% \u202e token=hidden'
    ]
    render(report, False, True)
    output = capsys.readouterr().out
    assert (
        "hidden" not in output and "\u202e" not in output and "%USERPROFILE%" in output
    )


def test_error_message(ctx):
    def fail(ctx):
        raise ValueError("secret=test " + "a" * 300)

    with patch.dict(REGISTRY, {"env.bad": fail}, clear=True):
        d = run("env", ctx).results[0].details
    assert (
        d["error_type"] == "ValueError"
        and "test" not in d["error_message"]
        and len(d["error_message"]) == 200
    )


def test_baseline(ctx):
    ctx.os_name = "Darwin"
    rows = [
        R(
            "env.python",
            "PASS",
            "",
            {"interpreter": {"version": "3.12", "arch": "arm64"}},
        ),
        R("env.virtual", "INFO", "", {"venv": True, "uv_venv": True}),
        R("env.pip", "PASS", "", {"target_has_pip": True}),
        R("env.apple", "INFO", "", {"apple_silicon": True}),
        R("env.nvidia", "SKIP", ""),
        R("env.torch", "SKIP", ""),
    ]
    with patch.dict(REGISTRY, {"env.python": lambda c: rows}, clear=True):
        data = json.loads(serialize(run("env", ctx), True))
    b = data["baseline"]
    assert (
        b["python"]["version"] == "3.12"
        and b["python"]["kind"] == "venv"
        and b["python"]["target_has_pip"]
        and b["accelerator"]["apple_silicon"]
    )
    assert [r["check_id"] for r in data["results"]] == ["env.torch"]


def test_cluster(ctx):
    from whyfail.config import ENDPOINTS

    rows = [
        R(
            "net.endpoint." + h,
            "INFO",
            h,
            dict(
                route="proxy",
                proxy_key="https",
                direct={"ok": True},
                proxy=dict(ok=False, stage="proxy_handshake", error="PermissionError"),
            ),
        )
        for h in ENDPOINTS
    ]
    with patch.dict(REGISTRY, {"net.endpoint": lambda c: rows}, clear=True):
        report = run("net", ctx)
    plain = json.dumps(json.loads(serialize(report)), separators=(",", ":"))
    compact = serialize(report, True)
    data = json.loads(compact)
    assert (
        len(data["ai"]["priority"]) == 1
        and len(next(iter(data["ai"]["grouped_findings"].values()))) == 5
    )
    assert (
        len(compact) < len(plain) * 0.65
        and len(data["baseline"]["network"]["direct_reachable"]) == 5
    )


@pytest.mark.parametrize("shell", ["posix", "fish", "powershell", "cmd"])
def test_all_fixes(shell, ctx):
    import re
    import shlex
    from pathlib import Path

    from whyfail.remediation.catalog import resolve

    ctx.shell = shell
    ctx.dns = "9.9.9.9"
    ctx.python = (
        "C:/开发 项目/python.exe"
        if shell in ("cmd", "powershell")
        else "/开发 项目/python"
    )
    ctx.env = {"HTTPS_PROXY": "localhost:123"}
    codes = set()
    for path in Path(resolve.__code__.co_filename).parents[1].rglob("*.py"):
        codes.update(
            re.findall(
                r'"((?:NET|GPU|ENV|CHECK)_[A-Z_]+)"', path.read_text(encoding="utf8")
            )
        )
    assert "GPU_CUDA_ARCH_UNSUPPORTED" in codes
    for code in codes:
        for key in ("net.proxy.git", "net.proxy.https"):
            fix = resolve(R(key, "FAIL", "", {}, code), ctx)
            assert fix.commands and fix.rollback and shell in fix.verify
            assert fix.requires_approval == fix.modifies_environment
            if code.startswith("NET"):
                assert ctx.dns in fix.verify
            for cmd in [*fix.commands, fix.verify]:
                assert all(
                    x not in cmd
                    for x in (
                        "semiconductor007/Whyfail",
                        "--insecure",
                        " -k ",
                        "sslVerify false",
                    )
                )
                if shell == "posix":
                    assert shlex.split(cmd)
                if shell == "powershell":
                    assert '--noproxy ""' not in cmd


def test_long_path_and_bidi():
    text = (
        "/Users/a/my token app/venv/bin/python ghp_1234567890abcdef\u202e" + "x" * 10000
    )
    result = clean(text)
    assert (
        "my token app" in result
        and "ghp_" not in result
        and "\u202e" not in result
        and result.endswith("[truncated]")
    )
