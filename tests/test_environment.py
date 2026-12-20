import json
import subprocess
from unittest.mock import patch

import pytest

from whyfail.checks.environment import nvidia, python, torch
from whyfail.core.context import target
from whyfail.core.models import CheckResult as R
from whyfail.diagnosis.environment import analyze
from whyfail.probes.process import ProcessResult, run, run_result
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
        "run_result",
        return_value=ProcessResult(
            0, torch.PREFIX + json.dumps(dict(cuda=cuda, available=available))
        ),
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
    with patch.object(torch, "run_result", return_value=ProcessResult(code, "")):
        assert torch.check(ctx)[0].status == status


def test_rosetta(ctx, tmp_path):
    ctx.os_name = "Darwin"
    info = dict(
        arch="x86_64", prefix=str(tmp_path), base="/foo", version="3.11", pip="pip"
    )
    with (
        patch.object(
            python,
            "run_result",
            return_value=ProcessResult(0, python.PREFIX + json.dumps(info)),
        ),
        patch.object(python.shutil, "which", return_value="pip"),
        patch.object(
            python,
            "run",
            side_effect=[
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
    assert analyze(rows)[0].issue_code == "GPU_MPS_RUNTIME_UNAVAILABLE"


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
        assert run_result("tool").returncode == code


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
        patch.object(
            python,
            "run_result",
            return_value=ProcessResult(0, python.PREFIX + json.dumps(info)),
        ),
        patch.object(python.shutil, "which", return_value="pip"),
        patch.object(python, "run", side_effect=[(0, "pip 3.9")]),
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
        patch.object(
            python,
            "run_result",
            return_value=ProcessResult(0, python.PREFIX + json.dumps(info)),
        ),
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


@pytest.mark.parametrize("encoding", ["utf8", "gbk", None])
def test_stderr(encoding):
    data = "错误 token=demo".encode(encoding) if encoding else b"\xff"
    with (
        patch("locale.getpreferredencoding", return_value="gbk"),
        patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, b"stdout", data),
        ),
    ):
        r = run_result("tool")
    assert r.stdout == "stdout" and r.stderr == ("错误 token=***" if encoding else "�")


def test_shadow(ctx, tmp_path):
    import sys
    from subprocess import Popen

    for name in ("json", "platform", "importlib"):
        (tmp_path / (name + ".py")).write_text("raise RuntimeError")
    ctx.python = sys.executable
    with Popen([ctx.python, "-c", python.SCRIPT], stdout=subprocess.PIPE) as proc:
        output = proc.communicate(timeout=4)[0].decode()
    with patch.object(
        python,
        "run_result",
        return_value=ProcessResult(proc.returncode, output + "noise"),
    ):
        assert python.check(ctx)[0].status == "PASS"


def test_sources(tmp_path, ctx):
    from whyfail.core.context import resolve_target

    path = tmp_path / "bin/python"
    path.parent.mkdir()
    path.touch()
    env = {"UV_PROJECT_ENVIRONMENT": str(tmp_path), "PATH": ""}
    assert resolve_target(env, None)[:2] == (str(path), "UV_PROJECT_ENVIRONMENT")
    (tmp_path / "pyvenv.cfg").write_text("home = deleted")
    with patch("shutil.which", return_value=None) as which:
        _, _, broken = resolve_target(env, None)
        assert which.call_args.kwargs["path"] == ""
    assert broken[0]["reason"].startswith("missing base")
    path.unlink()
    try:
        path.symlink_to(tmp_path / "deleted")
    except OSError:
        pass
    ctx.broken_venvs = resolve_target({"VIRTUAL_ENV": str(tmp_path), "PATH": ""}, None)[
        2
    ]
    assert python.check(ctx)[0].issue_code == "ENV_VENV_BROKEN"


def test_alias():
    with (
        patch("os.name", "nt"),
        patch("shutil.which", side_effect=[r"C:\WindowsApps\python.exe", None, "py"]),
        patch("whyfail.core.context.run", return_value=(0, "python-real")),
    ):
        assert target({"PATH": ""}, None) == "python-real"


def test_invalid_probe(ctx):
    with patch.object(
        python, "run_result", return_value=ProcessResult(0, "random", "bad")
    ):
        assert python.check(ctx)[0].details["stderr"] == "bad"
    assert python.pip_identity("pip from a/../b (python 3.10)") == python.pip_identity(
        "pip from b (python 3.10)"
    )


def test_empty_gpu_and_stderr(ctx):
    with patch(
        "subprocess.run",
        side_effect=[
            subprocess.CompletedProcess([], 0, ""),
            FileNotFoundError(),
            subprocess.CompletedProcess([], 6, "No devices were found"),
            subprocess.CompletedProcess(
                [], 1, "", "ImportError: libcudart.so.12 password=test"
            ),
        ],
    ):
        gpu = nvidia.check(ctx)[0]
        err = torch.check(ctx)[0]
    assert gpu.details["devices"] == [] and not analyze(
        [gpu, R("env.torch", "INFO", "", dict(cuda=None, available=False))]
    )
    assert err.details["stderr"] == "ImportError: libcudart.so.12 password=***"
    ctx.python = None
    assert torch.check(ctx)[0].status == "SKIP"


@pytest.mark.parametrize(
    "arches,warning", [(["sm_90"], True), (["compute_80"], False), (["sm_120"], False)]
)
def test_arch(arches, warning):
    t = R(
        "env.torch",
        "INFO",
        "",
        dict(available=True, cuda="12", arch_list=arches, device_capabilities=["12.0"]),
    )
    assert [r.issue_code for r in analyze([t])] == (
        ["GPU_CUDA_ARCH_UNSUPPORTED"] if warning else []
    )


def test_rosetta_cause():
    rows = [
        R("env.apple", "WARN", "", {"apple_silicon": True}, "GPU_APPLE_ROSETTA"),
        R(
            "env.torch",
            "INFO",
            "",
            dict(
                available=False,
                cuda=None,
                mps_built=False,
                mps_available=False,
                mac_ver="13.5",
            ),
        ),
    ]
    r = analyze(rows)[0]
    assert r.issue_code == "GPU_MPS_NOT_BUILT" and r.details["caused_by"] == [
        "env.apple"
    ]
    rows[1].details["mps_built"] = True
    assert analyze(rows)[0].details["mac_ver"] == "13.5"


@pytest.mark.parametrize(
    "name,value",
    [
        ("NVIDIA_VISIBLE_DEVICES", "void"),
        ("NVIDIA_VISIBLE_DEVICES", "none"),
        ("CUDA_VISIBLE_DEVICES", " "),
    ],
)
def test_container(ctx, name, value):
    ctx.env[name] = value
    with patch.object(
        torch,
        "run_result",
        return_value=ProcessResult(
            0, torch.PREFIX + json.dumps(dict(cuda="12", available=False))
        ),
    ):
        rows = torch.check(ctx)
    assert (
        analyze([*rows, R("env.nvidia", "PASS", "", {"devices": ["gpu"]})])[
            0
        ].issue_code
        == "GPU_CUDA_DEVICE_HIDDEN"
    )


@pytest.mark.parametrize("uv,status", [(True, "INFO"), (False, "WARN")])
def test_uv_managed(ctx, tmp_path, uv, status):
    from whyfail.core.runner import REGISTRY
    from whyfail.core.runner import run as diagnose

    root = tmp_path / ".venv"
    root.mkdir()
    (root / "pyvenv.cfg").write_text("uv = 0.5.0")
    info = dict(arch="arm64", prefix=str(root), base="x", version="3.12", pip=None)
    with (
        patch.object(
            python,
            "run_result",
            return_value=ProcessResult(0, python.PREFIX + json.dumps(info)),
        ),
        patch.object(
            python.shutil,
            "which",
            side_effect=lambda n, path: n if n != "uv" or uv else None,
        ),
        patch.object(python, "run", return_value=(0, "pip 3.9")),
        patch.dict(REGISTRY, {"env.python": python.check}, clear=True),
    ):
        report = diagnose("env", ctx)
    r = report.results[-1]
    assert (
        r.details["uv_venv"]
        and r.details["path_pip"] == "pip 3.9"
        and r.status == status
    )
    assert report.summary["WARN"] == int(not uv) and report.exit_code == 0


def test_project_broken_on_path(tmp_path):
    from whyfail.core.context import resolve_target

    (tmp_path / ".venv").mkdir()
    with patch("shutil.which", return_value="base-python"):
        exe, source, broken = resolve_target({"PATH": "bin"}, None)
    assert (exe, source) == ("base-python", "PATH") and broken[0][
        "source"
    ] == "project_venv"


def test_hidden_without_driver_query():
    t = R(
        "env.torch",
        "INFO",
        "",
        dict(
            cuda="12",
            available=False,
            hidden=True,
            hidden_by=["NVIDIA_VISIBLE_DEVICES"],
        ),
    )
    assert "NVIDIA_VISIBLE_DEVICES" in analyze([t])[0].message
