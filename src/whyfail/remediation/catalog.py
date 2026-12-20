import shlex

from whyfail.core.models import Remediation
from whyfail.utils.redaction import home_directory


def quote(value, shell):
    if shell == "powershell":
        return "'" + value.replace("'", "''") + "'"
    if shell == "cmd":
        return '"' + value + '"'
    if shell == "fish":
        return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"
    return shlex.quote(value)


def clear(names, shell):
    if shell == "powershell":
        return [
            "Remove-Item Env:" + n + " -ErrorAction SilentlyContinue" for n in names
        ]
    if shell == "cmd":
        return ["set " + n + "=" for n in names]
    if shell == "fish":
        return ["set -e " + n for n in names]
    return ["unset " + " ".join(names)]


def resolve(r, ctx):
    shell = ctx.shell
    win = ctx.os_name == "Windows"
    code = r.issue_code or ""
    host = r.details.get("host", "github.com")
    if code.startswith("NET"):
        verify = "whyfail net --dns " + ctx.dns
        curl = "curl.exe" if win else "curl"
        test = f"{curl} -I --max-time 10 https://{host}/"
        if code == "NET_PROXY_BYPASS":
            return Remediation(
                "If bypassing this host was unintended, remove its NO_PROXY entry. Test once with bypass disabled.",
                [test.replace(" -I", ' --noproxy "" -I')],
                verify,
            )
        if code == "NET_HTTP_STATUS":
            return Remediation(
                "Inspect response headers for rate limits or authentication requirements.",
                [test],
                verify,
            )
        if "DNS" in code:
            return Remediation(
                "Compare resolver answers. Check TUN routing and hosts overrides before changing DNS.",
                [f"nslookup {host}", f"nslookup {host} {ctx.dns}", test],
                verify,
            )
        if r.check_id.startswith("net.proxy."):
            key = r.check_id.split(".")[2]
            if key == "git":
                return Remediation(
                    "If direct GitHub access is permitted, bypass the Git-specific proxy for one request. Otherwise restart the configured proxy.",
                    [
                        "git -c http.https://github.com.proxy= ls-remote https://github.com/semiconductor007/Whyfail.git HEAD"
                    ],
                    verify,
                )
            if key != "no" and key in ("all", "http", "https"):
                name = key + "_proxy"
                names = [k for k in ctx.env if k.lower() == name]
                if names:
                    return Remediation(
                        "Only if this proxy is unintended, clear these variables in the current shell. Otherwise restart or correct the proxy.",
                        clear(names, shell),
                        verify,
                        True,
                    )
        if code == "NET_TLS_CERTIFICATE":
            return Remediation(
                "Check system time and trusted CA configuration. Keep certificate verification enabled.",
                [
                    "Get-Date"
                    if shell == "powershell"
                    else "date /T"
                    if shell == "cmd"
                    else "date",
                    test,
                ],
                verify,
            )
        return Remediation(
            "Compare the application route with a direct request if allowed. Check proxy credentials and protocol for handshake errors.",
            [test, test.replace(" -I", ' --noproxy "*" -I')],
            verify,
        )
    if code.startswith(("ENV", "GPU")):
        target = ctx.python or "python"
        if shell == "cmd" and any(c in target for c in ('"', "%", "!", "\n", "\r")):
            return Remediation(
                "Select the target in PowerShell to avoid CMD path expansion.",
                ["where.exe python"],
                "whyfail env --shell powershell",
            )
        home = home_directory()
        arg = quote(target, shell)
        if home and target.startswith((home + "/", home + chr(92))):
            tail = target[len(home) :]
            if shell == "posix":
                arg = '"$HOME"' + quote(tail, shell)
            if shell == "fish":
                arg = '"$HOME"' + quote(tail, shell)
            if shell == "powershell":
                arg = "($HOME + " + quote(tail, shell) + ")"
            if shell == "cmd":
                arg = '"%USERPROFILE%' + tail + '"'
        py = ("& " if shell == "powershell" else "") + arg
        verify = "whyfail env --python " + arg
        if code == "ENV_PYTHON_NOT_FOUND":
            return Remediation(
                "Select an installed interpreter with --python.",
                ["where.exe python" if win else "which python3"],
                "whyfail env",
            )
        if code == "ENV_PIP_MISMATCH":
            if r.details.get("target_has_pip") is False:
                if r.details.get("uv") and not r.details.get("uv_available"):
                    return Remediation(
                        "PATH pip belongs to another environment. Inspect the target directly and use uv from a shell where it is installed.",
                        [
                            py + " -m site",
                            py
                            + ' -c "import importlib.metadata as m; print(sorted(d.name for d in m.distributions()))"',
                        ],
                        verify,
                    )
                if r.details.get("uv"):
                    return Remediation(
                        "The target is pip-free. Use uv with this interpreter to avoid operating on PATH pip.",
                        ["uv pip check --python " + arg, "uv pip list --python " + arg],
                        verify,
                    )
                return Remediation(
                    "Inspect the target package directory. If this is a writable virtual environment that needs pip, bootstrap pip there.",
                    [py + " -m site", py + " -m ensurepip --upgrade"],
                    verify,
                    True,
                )
            return Remediation(
                "Use the target interpreter for package operations. If pip is absent in a uv project, use uv sync.",
                [py + " -m pip --version", py + " -m pip check"],
                verify,
            )
        if code == "ENV_VENV_MISMATCH":
            if "project" in r.details:
                verify = "whyfail env --python " + (
                    ".venv\\Scripts\\python.exe" if win else ".venv/bin/python"
                )
            return Remediation(
                "If the local project environment is intended, select it explicitly.",
                [
                    "whyfail env --python "
                    + (".venv\\Scripts\\python.exe" if win else ".venv/bin/python")
                ]
                if "project" in r.details
                else [verify],
                verify,
            )
        if code == "GPU_TORCH_CPU_ONLY":
            return Remediation(
                "If CUDA is required, select a driver-compatible CUDA build at https://pytorch.org/get-started/locally/ and use this interpreter. Check the installed build first.",
                [
                    py
                    + ' -c "import torch; print(torch.__version__, torch.version.cuda)"'
                ],
                verify,
            )
        if code == "GPU_MPS_UNAVAILABLE":
            return Remediation(
                "Verify a native Python and an MPS-enabled Torch build before changing packages.",
                [
                    py
                    + ' -c "import platform, torch; print(platform.machine(), torch.backends.mps.is_built(), torch.backends.mps.is_available())"'
                ],
                verify,
            )
        if code == "ENV_TORCH_IMPORT_FAILED":
            return Remediation(
                "Reproduce the import in the target and inspect the first missing library or dependency.",
                [
                    py + ' -c "import torch; print(torch.__version__)"',
                    py + " -m pip check",
                ],
                verify,
            )
        if code == "GPU_CUDA_DEVICE_HIDDEN":
            return Remediation(
                "Only if device isolation was unintended, clear the session override.",
                clear(["CUDA_VISIBLE_DEVICES"], shell),
                verify,
                True,
            )
        if code == "GPU_APPLE_ROSETTA":
            return Remediation(
                "With a universal or native Python, verify arm64 before recreating the environment.",
                ["arch -arm64 python3 -c 'import platform; print(platform.machine())'"],
                verify,
            )
        if code == "GPU_DRIVER_UNAVAILABLE":
            return Remediation(
                "Check driver availability and device permissions before reinstalling the driver.",
                ["nvidia-smi -L"],
                verify,
            )
        return Remediation(
            "Inspect the target build and runtime. For a replacement build use https://pytorch.org/get-started/locally/ with the detected platform.",
            [py + " -m pip show torch", py + " -m torch.utils.collect_env"],
            verify,
        )
    return Remediation(
        "Retry the affected check group and inspect the error type.",
        ["whyfail doctor -v"],
        "whyfail doctor",
    )
