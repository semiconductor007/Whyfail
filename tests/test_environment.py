import json
import subprocess
from unittest.mock import patch

import pytest

from whyfail.checks.environment import nvidia, python, torch
from whyfail.core.context import target
from whyfail.core.models import CheckResult as R
from whyfail.diagnosis.environment import analyze
from whyfail.probes.process import run
from whyfail.remediation.catalog import resolve


def test_driver_without_toolkit(ctx):
    with patch(
        "subprocess.run",
        side_effect=[
            subprocess.CompletedProcess(
                [], 0, "Driver Version: 550.54   CUDA Version: 12.4"
            ),
            FileNotFoundError(),
            subprocess.CompletedProcess([], 0, "GPU A\nGPU B"),
        ],
    ):
        row = nvidia.check(ctx)[0]
    assert row.status == "PASS"
    assert row.details == dict(
        driver="550.54",
        cuda_max="12.4",
        toolkit=None,
        returncode=0,
        devices=["GPU A", "GPU B"],
    )


@pytest.mark.parametrize(
    "cuda,available,hidden,expected",
    [
        (None, False, False, "GPU_TORCH_CPU_ONLY"),
        ("12.1", False, True, "GPU_CUDA_DEVICE_HIDDEN"),
        ("13.0", False, False, "GPU_CUDA_DRIVER_INCOMPATIBLE"),
        ("12.6", True, False, None),
        ("12.1", False, False, "GPU_CUDA_UNAVAILABLE"),
    ],
)
def test_torch(ctx, cuda, available, hidden, expected):
    if hidden:
        ctx.env["CUDA_VISIBLE_DEVICES"] = "-1"
    with patch.object(
        torch,
        "run",
        return_value=(0, "noise\n" + json.dumps(dict(cuda=cuda, available=available))),
    ):
        rows = torch.check(ctx)
    rows.append(
        R("env.nvidia", "PASS", "", dict(devices=["A"], cuda_max="12.4", toolkit=None))
    )
    findings = analyze(rows)
    assert (findings[0].issue_code if findings else None) == expected
    for r in findings:
        assert resolve(r, ctx).commands


@pytest.mark.parametrize(
    "code,status", [(42, "SKIP"), (124, "WARN"), (1, "WARN"), (-9, "WARN")]
)
def test_bad_torch(ctx, code, status):
    with patch.object(torch, "run", return_value=(code, "")):
        assert torch.check(ctx)[0].status == status


def test_rosetta(ctx, tmp_path):
    ctx.os_name = "Darwin"
    info = dict(
        arch="x86_64", prefix=str(tmp_path), base="/foo", version="3.11", pip="pip"
    )
    with (
        patch.object(python.shutil, "which", return_value="pip"),
        patch.object(
            python,
            "run",
            side_effect=[
                (0, json.dumps(info)),
                (0, "pip 3.10"),
                (0, "pip 3.11"),
                (0, "1"),
            ],
        ),
    ):
        rows = python.check(ctx)
    assert {r.issue_code for r in rows} >= {"ENV_PIP_MISMATCH", "GPU_APPLE_ROSETTA"}
    rows.append(
        R(
            "env.torch",
            "INFO",
            "",
            dict(cuda=None, available=False, mps_built=True, mps_available=False),
        )
    )
    assert analyze(rows)[0].issue_code == "GPU_MPS_UNAVAILABLE"


def test_project(tmp_path):
    path = tmp_path / "中文 环境" / "bin" / "python"
    path.parent.mkdir(parents=True)
    path.touch()
    assert target({"VIRTUAL_ENV": str(path.parents[1])}, None) == str(path)
    assert target({}, str(path)) == str(path)


@pytest.mark.parametrize(
    "error,code",
    [
        (FileNotFoundError, 127),
        (PermissionError, 126),
        (subprocess.TimeoutExpired("x", 2), 124),
    ],
)
def test_external_error(error, code):
    with patch("subprocess.run", side_effect=error):
        assert run("tool")[0] == code


def test_windows_decode(ctx):
    ctx.os_name = "Windows"
    ctx.shell = "powershell"
    ctx.python = r"C:\用户\张 三\python.exe"
    with patch(
        "subprocess.run", return_value=subprocess.CompletedProcess([], 0, "路径�")
    ) as sub:
        assert run(ctx.python) == (0, "路径�")
        assert sub.call_args.kwargs["shell"] is False
    fix = resolve(R("env.pip", "WARN", "", {}, "ENV_PIP_MISMATCH"), ctx)
    assert fix.commands[0].startswith("& '" + ctx.python + "'")


@pytest.mark.parametrize(
    "payload", [b"\xff", "驱动版本".encode("gbk"), "驱动版本".encode()]
)
def test_windows_actual_bytes(payload):
    with (
        patch("locale.getpreferredencoding", return_value="gbk"),
        patch(
            "subprocess.run", return_value=subprocess.CompletedProcess([], 0, payload)
        ),
    ):
        assert run("nvcc")[1] == ("�" if payload == b"\xff" else "驱动版本")


def test_pip_free_uv_project(ctx, tmp_path):
    (tmp_path / "uv.lock").touch()
    info = dict(
        arch="arm64", prefix=str(tmp_path), base="/base", version="3.12", pip=None
    )
    with (
        patch.object(python.shutil, "which", return_value="pip"),
        patch.object(
            python, "run", side_effect=[(0, json.dumps(info)), (0, "pip 3.9")]
        ),
    ):
        row = python.check(ctx)[-1]
    assert row.issue_code == "ENV_PIP_MISMATCH"
    assert resolve(row, ctx).commands == [
        "uv pip check --python python",
        "uv pip list --python python",
    ]


def test_uv_without_any_pip(ctx, tmp_path):
    (tmp_path / "uv.lock").touch()
    info = dict(
        arch="arm64", prefix=str(tmp_path), base="/base", version="3.12", pip=None
    )
    with (
        patch.object(python.shutil, "which", return_value=None),
        patch.object(python, "run", return_value=(0, json.dumps(info))),
    ):
        assert python.check(ctx)[-1].status == "INFO"


def test_no_uv_binary(ctx):
    row = R(
        "env.pip",
        "WARN",
        "",
        {"uv": True, "uv_available": False, "target_has_pip": False},
        "ENV_PIP_MISMATCH",
    )
    assert all(
        c.startswith("python ") and " -m pip" not in c
        for c in resolve(row, ctx).commands
    )
