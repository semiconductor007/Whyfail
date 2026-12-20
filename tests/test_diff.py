import json
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from whyfail.cli import app
from whyfail.core.diff import compare
from whyfail.core.models import CheckResult
from whyfail.core.runner import REGISTRY
from whyfail.mcp_server import Session


def row(key="env.pip", status="PASS", code=None, **details):
    return dict(check_id=key, status=status, issue_code=code, details=details)


def report(*rows):
    return dict(
        schema_version="1.0",
        results=list(rows),
        summary={"total": len(rows)},
        system={"target_python": "python"},
        command="doctor",
    )


def test_changes():
    a = report(row(status="WARN", code="pip"), row("env.nvidia", "FAIL", "driver"))
    b = report(
        row(), row("env.nvidia", "WARN", "driver"), row("env.virtual", "WARN", "venv")
    )
    d = compare(a, b)
    assert d["resolved"][0]["issue_code"] == "pip"
    assert d["persistent"][0]["previous_status"] == "FAIL"
    assert d["new"][0]["issue_code"] == "venv"
    assert d["exit_code"] == 1


@pytest.mark.parametrize(
    "case", ["skip", "missing", "error", "context", "different code"]
)
def test_no_false_green(case):
    a = report(row(status="WARN", code="pip"))
    b = report(row())
    if case == "skip":
        b = report(row(status="SKIP"))
    if case == "missing":
        b = report(row("env.other"))
    if case == "error":
        b = report(row(status="ERROR", code="CHECK_ERROR"))
    if case == "context":
        b["system"]["target_python"] = "another"
    if case == "different code":
        b = report(row(status="FAIL", code="other"))
    d = compare(a, b)
    assert (
        d["exit_code"] == (1 if case in ("error", "different code") else 3)
        and d["unverified"]
        and not d["resolved"]
    )


@pytest.mark.parametrize(
    "code,flag",
    [("GPU_MPS_UNAVAILABLE", "mps_available"), ("GPU_CUDA_UNAVAILABLE", "available")],
)
def test_gpu(code, flag):
    a = report(row("diagnosis." + code, "WARN", code))
    for value in (True, False):
        b = report(row("env.torch", "INFO", **{flag: value}))
        assert bool(compare(a, b)["resolved"]) == value


def test_dns():
    a = report(row("diagnosis.github.com", "FAIL", "NET_DNS_SYSTEM_FAILED"))
    endpoint = row("net.endpoint.github.com")
    assert compare(a, report(endpoint))["exit_code"] == 3
    info = {"addresses": ["1.2.3.4"]}
    assert (
        compare(
            a,
            report(
                endpoint, row("net.dns.github.com", "INFO", system=info, public=info)
            ),
        )["exit_code"]
        == 0
    )


@pytest.mark.parametrize(
    "bad",
    [
        {},
        None,
        report(),
        report(row(), row()),
        report(row(status="FAIL")),
        dict(report(row()), command="net"),
        dict(report(row()), ai={"scope": "partial"}),
    ],
)
def test_invalid(bad):
    with pytest.raises(ValueError):
        compare(report(row()), bad)


def test_cli(tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_bytes(json.dumps(report(row(status="WARN", code="pip"))).encode("utf-16"))
    b.write_text(json.dumps(report(row())))
    cli = CliRunner()
    args = ["diff", str(a), str(b)]
    assert "resolved (1)" in cli.invoke(app, args).stdout
    assert (
        json.loads(cli.invoke(app, [*args, "--json"]).stdout)["verdict"]
        == "checks_passed"
    )
    b.write_text("broken")
    assert cli.invoke(app, args).exit_code == 2


def test_session():
    s = Session("python")
    checks = [
        [CheckResult("env.pip", "WARN", "pip", {}, "ENV_PIP_MISMATCH")],
        [CheckResult("env.pip", "PASS", "ok")],
    ]
    with patch.dict(REGISTRY, {"env.pip": lambda ctx: checks.pop(0)}, clear=True):
        baseline = s.diagnose()
        result = s.verify(baseline["snapshot_id"])
    assert result["delta"]["resolved"][0]["issue_code"] == "ENV_PIP_MISMATCH"
    assert result["snapshot_id"] != baseline["snapshot_id"]
    with pytest.raises(ValueError):
        s.verify("unknown")
    with pytest.raises(ValueError):
        s.diagnose("shell")


def test_prefix_changed():
    def sample(prefix):
        return report(row("env.python", interpreter={"prefix": prefix}))

    assert compare(sample("a"), sample("b"))["context_changes"] == [
        "interpreter.prefix"
    ]


def test_resolver_changed():
    assert (
        compare(
            report(row("net.dns.github.com", server="1.1.1.1")),
            report(row("net.dns.github.com", server="8.8.8.8")),
        )["exit_code"]
        == 3
    )


def test_eviction(tmp_path, monkeypatch):
    monkeypatch.setenv("WHYFAIL_SNAPSHOT_DIR", str(tmp_path / "file"))
    (tmp_path / "file").touch()
    session = Session("python")
    with patch.dict(
        REGISTRY,
        {"env.python": lambda ctx: [CheckResult("env.python", "PASS", "ok")]},
        clear=True,
    ):
        first = session.diagnose()
        for _ in range(16):
            session.diagnose()
    with pytest.raises(ValueError):
        session.verify(first["snapshot_id"])


def test_context_hash(tmp_path):
    from whyfail.core.context import context

    c = context("python", 5, "1.1.1.1")
    a = c.system()
    assert len(a["cwd_hash"]) == 12 and a == c.system()
    c.cwd = str(tmp_path / "private_name")
    assert a["cwd_hash"] != c.system()["cwd_hash"] and "private_name" not in json.dumps(
        c.system()
    )
    assert a["target_source"] == "explicit" and a["env_source"] == "cli_process"


@pytest.mark.parametrize("key", ["git", "https", "all", "http"])
def test_proxy_removal(key):
    from whyfail.config import ENDPOINTS

    a = report(row("net.proxy." + key, "FAIL", "NET_PROXY_CONNECTION"))
    endpoints = [row("net.endpoint." + h) for h in ENDPOINTS]
    d = compare(a, report(row("net.proxy", "INFO"), *endpoints))
    assert d["verdict"] == "checks_passed" and d["exit_code"] == 0
    bad = compare(
        a,
        report(
            row("net.endpoint.github.com", "INFO"),
            row("diagnosis.github.com", "FAIL", "NET_ENDPOINT_UNREACHABLE"),
        ),
    )
    assert bad["exit_code"] == 1 and bad["unverified"] and "new" in bad["next_step"]
    assert compare(a, report(row("net.proxy", "INFO")))["exit_code"] == 3


def test_conflict():
    p = row("net.proxy.https")
    assert (
        compare(
            report(p, row("net.proxy.https.conflict", "WARN", "NET_PROXY_CONFLICT")),
            report(p),
        )["verdict"]
        == "checks_passed"
    )


def test_cwd(ctx, tmp_path):
    a = report(row("env.virtual", "WARN", "ENV_VENV_MISMATCH"))
    b = report(row("env.virtual", "INFO"))
    a["system"] = ctx.system()
    ctx.cwd = str(tmp_path / "projB")
    b["system"] = ctx.system()
    assert (
        compare(a, b)["context_changes"] == ["cwd"] and compare(a, b)["exit_code"] == 3
    )


@pytest.mark.parametrize(
    "ip,direct,expected",
    [
        ("198.18.0.2", False, 3),
        ("198.18.0.2", True, 3),
        ("1.2.3.4", False, 3),
        ("1.2.3.4", True, 0),
    ],
)
def test_dns_bypass(ip, direct, expected):
    a = report(row("diagnosis.github.com", "FAIL", "NET_DNS_FAKE_IP_ROUTING"))
    b = report(
        row("net.endpoint.github.com", direct={"ok": direct}),
        row(
            "net.dns.github.com",
            "INFO",
            system={"addresses": [ip]},
            public={"addresses": ["1.2.3.4"]},
        ),
    )
    assert compare(a, b)["exit_code"] == expected


def test_install_and_severity():
    a = report(row("env.python", "FAIL", "ENV_PYTHON_NOT_FOUND"))
    a["system"]["target_python"] = None
    assert compare(a, report(row("env.python")))["exit_code"] == 0
    b = report(row("env.python", "WARN", "ENV_PYTHON_NOT_FOUND"))
    b["system"] = a["system"]
    assert compare(a, b)["persistent"][0]["change"] == "improved"
    d = compare(b, a)
    assert d["verdict"] == "regression" and d["persistent"][0]["change"] == "degraded"
    assert (
        compare(a, report(row("env.python", "WARN", "other")))["new"][0]["change"]
        == "shifted"
    )


def test_real_project_change(tmp_path, monkeypatch):
    import sys

    from whyfail.checks.environment import python
    from whyfail.core.context import context
    from whyfail.core.runner import run
    from whyfail.probes.process import ProcessResult
    from whyfail.renderers.json import serialize

    def capture(directory):
        directory.mkdir()
        monkeypatch.chdir(directory)
        ctx = context(sys.executable, 5, "1.1.1.1")
        ctx.env = {}
        return json.loads(serialize(run("env", ctx)))

    result = ProcessResult(
        0,
        python.PREFIX
        + json.dumps(
            dict(
                prefix=sys.prefix,
                base=sys.base_prefix,
                version=sys.version,
                arch="arm64",
                pip=None,
            )
        ),
    )
    with (
        patch.dict(REGISTRY, {"env.python": python.check}, clear=True),
        patch.object(python, "run_result", return_value=result),
        patch.object(python.shutil, "which", return_value=None),
    ):
        a = tmp_path / "a"
        a.mkdir()
        (a / ".venv").mkdir()
        monkeypatch.chdir(a)
        ctx = context(sys.executable, 5, "1.1.1.1")
        ctx.env = {}
        before = json.loads(serialize(run("env", ctx)))
        after = capture(tmp_path / "b")
    assert "env.virtual" in before["ai"]["priority"]
    assert compare(before, after)["verdict"] == "inconclusive"


def test_arch_validation_requires_arch_evidence():
    a = report(
        row("diagnosis.GPU_CUDA_ARCH_UNSUPPORTED", "WARN", "GPU_CUDA_ARCH_UNSUPPORTED")
    )
    for arches, code in [([], 3), (["sm_80"], 3), (["sm_120"], 0)]:
        b = report(
            row(
                "env.torch",
                "INFO",
                available=True,
                device_capabilities=["12.0"],
                arch_list=arches,
            )
        )
        assert compare(a, b)["exit_code"] == code


def test_target_scope_changes():
    a = report(row("env.module", "FAIL", "ENV_MODULE_MISSING", module="demo"))
    b = report(row("env.module", module="other"))
    assert compare(a, b)["context_changes"] == ["module"]
    a = report(row("net.proxy.git", "FAIL", "NET_PROXY_CONNECTION"))
    b = report(row("net.endpoint.github.com"))
    a["command"] = b["command"] = "net"
    a["system"]["cwd_hash"] = "aaa"
    b["system"]["cwd_hash"] = "bbb"
    assert compare(a, b)["verdict"] == "inconclusive"
