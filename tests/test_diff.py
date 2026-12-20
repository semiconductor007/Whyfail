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
    assert d["exit_code"] == 3 and d["unverified"] and not d["resolved"]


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


def test_eviction():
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
