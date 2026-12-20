import json
import os
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from whyfail.checks.environment import modules
from whyfail.checks.network import proxy_env, trust
from whyfail.cli import app
from whyfail.core import triage as t
from whyfail.core.models import CheckResult as R
from whyfail.core.runner import REGISTRY
from whyfail.probes.process import ProcessResult as P


@pytest.fixture(autouse=True)
def private(monkeypatch, tmp_path):
    monkeypatch.setenv("WHYFAIL_STATE_DIR", str(tmp_path / "state"))


def cli(*args):
    result = CliRunner().invoke(app, list(args))
    assert not result.exception or isinstance(result.exception, SystemExit), (
        result.exception
    )
    return result


@pytest.mark.parametrize(
    "cmd,error,expected",
    [
        ("git", "", ["net.proxy", "net.dns", "net.endpoints"]),
        ("python3.11", "CUDA error", ["env.python", "env.nvidia", "env.torch"]),
        ("pytest", "ImportError", ["env.python"]),
        ("uv", "", ["net.proxy", "net.dns", "net.endpoints", "env.python"]),
        ("other", "No module named 'some.pkg'", ["env.python"]),
        ("tool", "407", ["net.proxy", "net.dns", "net.endpoints"]),
    ],
)
def test_routes(cmd, error, expected):
    assert t.route([cmd], error)["selected"] == expected


def test_success():
    with patch("whyfail.core.triage.run_result", return_value=P(0, "")) as run:
        assert "passed" in cli("--cmd-timeout", "4", "--", "tool", "--help", ";").stdout
        run.assert_called_once_with("tool", "--help", ";", timeout=4)
        assert (
            json.loads(cli("--json", "--", "tool", "--json").stdout)["exit_code"] == 0
        )
        assert run.call_args.args == ("tool", "--json")
    assert not t.state_path().exists()


def spec(path, found, shadow=None):
    return P(
        0,
        "__WHYFAIL_JSON__:"
        + json.dumps(
            dict(
                found=found,
                python=path,
                version="3.11",
                shadow=shadow or [],
                package_version="5.0",
                distribution="demo-dist",
                venv=True,
            )
        ),
    )


def test_capture_verify(monkeypatch, tmp_path):
    err = P(1, "token=secret", "ModuleNotFoundError: No module named 'demo'")
    argv = ["python", "-c", "import demo"]
    with (
        patch.object(t, "run_result", side_effect=[err, P(0, "ok")]) as run,
        patch.dict(
            REGISTRY,
            {"env.python": lambda ctx: [R("env.python", "PASS", "ok")]},
            clear=True,
        ),
        patch.object(
            modules, "candidates", lambda ctx: [ctx.python, ctx.python, "other"]
        ),
        patch.object(
            modules,
            "run_result",
            side_effect=[spec("active", False), spec("other", True)]
            + [spec("active", True), spec("other", True)] * 3,
        ),
    ):
        out = cli("--", *argv, "--ai")
        data = json.loads(out.stdout)
        assert out.exit_code == 1 and "secret" not in out.stdout
        assert "another interpreter" in data["root_cause"]
        assert "pip install demo-dist" in data["fix"]["commands"][0]
        assert "other" in str(data["evidence"])
        path = t.state_path()
        assert json.loads(path.read_text())["argv"] == argv
        if os.name != "nt":
            assert path.stat().st_mode & 0o777 == 0o600
        with monkeypatch.context() as m:
            m.chdir(tmp_path.parent)
            assert "original directory" in cli("verify", "--yes").stdout
        check = cli("verify", "--no-rerun")
        assert "checks_passed" in check.stdout and "not rerun" in check.stdout
        assert json.loads(cli("verify", "--ai").stdout)["command_result"] is None
        assert run.call_count == 1
        replay = cli("verify", "--yes", "--json")
        assert (
            replay.exit_code == 0
            and json.loads(replay.stdout)["command_result"]["returncode"] == 0
        )
        assert list(run.call_args.args) == argv


def test_missing_state():
    assert cli("verify", "--json").exit_code == 3
    t.state_path().parent.mkdir()
    t.state_path().write_text("{}")
    assert cli("verify").exit_code == 3


def test_module(ctx):
    ctx.module = "demo"
    assert cli("env", "--module", "x;rm").exit_code == 2
    with patch.object(modules, "candidates", lambda ctx: [ctx.python]):
        for found, shadow, code in [
            (False, [], "ENV_MODULE_MISSING"),
            (True, ["demo.py"], "ENV_MODULE_SHADOW"),
        ]:
            with patch.object(
                modules, "run_result", return_value=spec(ctx.python, found, shadow)
            ):
                assert modules.check(ctx)[0].issue_code == code
    assert modules.check(ctx)[0].issue_code == "ENV_MODULE_UNKNOWN"
    assert "ENV_MODULE_UNKNOWN" in cli("env", "--module", "demo", "--json").stdout


def test_terminal_and_cache_failure():
    with (
        patch.object(t, "run_result", return_value=P(1, "", "No module named 'demo'")),
        patch.object(t, "save", side_effect=OSError),
    ):
        out = cli("--no-color", "--", "python", "test.py")
        assert all(k in out.stdout for k in ("Root cause", "Fix", "Could not save"))


def test_git_origin(tmp_path):
    path = tmp_path / "config"
    path.write_text("[http]\n proxy = http://localhost:1\n")
    with patch.object(
        proxy_env,
        "run",
        side_effect=[
            (129, ""),
            (0, "http://localhost:1"),
            (0, f"file:{path}\thttp.proxy http://localhost:1"),
        ],
    ):
        assert proxy_env.git_proxy("github.com") == (
            "file:" + str(path) + ":2",
            "http://localhost:1",
        )


def test_git_route(ctx):
    ctx.hosts = ("git.example.org",)
    with (
        patch.object(
            proxy_env, "run", return_value=(0, "file:.git/config\thttp://localhost:1")
        ),
        patch.object(proxy_env, "probe", return_value={"ok": False}),
        patch.object(t, "run_result", return_value=P(1, "", "connection refused")),
        patch.object(t, "context", return_value=ctx),
        patch.dict(
            REGISTRY,
            {
                "net.proxy": proxy_env.check,
                "net.endpoints": lambda c: [
                    R(
                        "net.endpoint." + c.hosts[0],
                        "PASS",
                        "ok",
                        dict(route="direct", direct=dict(ok=True)),
                    )
                ],
            },
            clear=True,
        ),
    ):
        out = cli("--", "git", "clone", "https://git.example.org/repo")
        assert "file:.git/config" in out.stdout and "git.example.org" in out.stdout


def test_trust(ctx):
    ctx.env = {k: "missing" for k in trust.KEYS}
    with (
        patch.object(t, "context", return_value=ctx),
        patch.object(
            t, "run_result", return_value=P(1, "", "CERTIFICATE_VERIFY_FAILED")
        ),
        patch.dict(
            REGISTRY,
            {
                "net.endpoints": lambda c: [
                    R(
                        "net.endpoint.github.com",
                        "INFO",
                        "",
                        dict(
                            route="direct",
                            direct={
                                "ok": False,
                                "error": "SSLCertVerificationError",
                                "stage": "tls",
                            },
                        ),
                    )
                ]
            },
            clear=True,
        ),
        patch.object(
            trust,
            "run_result",
            return_value=P(
                0,
                '__WHYFAIL_JSON__:{"certifi":"bundle","defaults":{"cafile":"system"}}',
            ),
        ),
    ):
        data = json.loads(cli("--ai", "--", "curl", "https://github.com").stdout)
        assert "TLS verification" in data["root_cause"]
        assert "bundle" in str(data["evidence"])
        assert all(k in str(data["evidence"]) for k in trust.KEYS)
        assert "net.trust" in data["results"][1]["evidence_ids"]
    assert trust.check(ctx)[0].details["probe_error"]


def test_timeout_and_long_error():
    import subprocess

    with patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(["tool"], 1, output=b"partial"),
    ):
        result = t.capture(["tool", "--token", "secret with spaces"], 1)
        assert result["stdout"] == "partial" and result["returncode"] == 124
        assert "secret" not in result["command"]
    with patch(
        "subprocess.run", return_value=P(1, "", "x" * 9000 + " No module named 'last'")
    ):
        error = t.capture(["python"], 1)["stderr"]
        assert len(error) < 4096 and t.route(["python"], error)["module"] == "last"


def test_realistic_gpu_card(ctx):
    from whyfail.checks.environment import torch

    with (
        patch.object(t, "context", return_value=ctx),
        patch.object(t, "run_result", return_value=P(1, "", "CUDA failed")),
        patch.object(
            torch, "run_result", return_value=P(1, "", "OSError: libcudart.so.12")
        ),
        patch.dict(
            REGISTRY,
            {
                "env.torch": torch.check,
                "env.nvidia": lambda ctx: [
                    R("env.nvidia", "SKIP", "absent", {"stderr": "Command not found"})
                ],
            },
            clear=True,
        ),
    ):
        out = cli("--", "python", "train.py")
        assert "Command not found" not in out.stdout
        assert "PyTorch probe failed" in out.stdout and "libcudart.so.12" in out.stdout


def test_scheme_fix(ctx):
    from whyfail.probes.transport import parse
    from whyfail.remediation.catalog import resolve

    ctx.proxies = {"https": parse("https://bob:pw@localhost:7890")}
    fix = resolve(
        R("diagnosis.github.com", "FAIL", "", {}, "NET_PROXY_SCHEME_MISMATCH"), ctx
    )
    assert (
        "--proxy http://localhost:7890" in fix.commands[0]
        and "pw" not in fix.commands[0]
    )
