import re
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
    fix = _suggest(r, ctx)
    if fix.modifies_environment and fix.risk_level == "read_only":
        fix.risk_level = "session_only"
        fix.scope = "shell"
        fix.rollback = ["Restore saved variables or reopen the original shell."]
    fix.requires_approval = fix.modifies_environment or fix.risk_level != "read_only"
    if not fix.rollback:
        fix.rollback = ["No persistent changes from these checks."]
    if "--shell" not in fix.verify:
        fix.verify += " --shell " + ctx.shell
    return fix


def _suggest(r, ctx):
    shell = ctx.shell
    win = ctx.os_name == "Windows"
    code = r.issue_code or ""
    host = r.details.get("host", "github.com")
    if code.startswith("NET"):
        verify = "whyfail net --dns " + ctx.dns
        curl = "curl.exe" if win else "curl"
        test = f"{curl} -I --max-time 10 https://{host}/"
        checks = {
            "NET_HTTP_RATE_LIMITED": "Wait for Retry-After or the quota reset, then retry once with appropriate authentication.",
            "NET_HTTP_SERVER_ERROR": "Check service status and retry later before changing local settings.",
            "NET_PROXY_SCHEME_MISMATCH": "Confirm the listener protocol. For a trusted plaintext CONNECT listener change only the proxy scheme to http://, keeping the port and destination HTTPS.",
            "NET_PROXY_AUTH_REQUIRED": "Refresh proxy credentials in the client, then retry. Do not share passwords.",
        }
        if code == "NET_PROXY_SCHEME_MISMATCH":
            proxy = ctx.proxies.get("https") or ctx.proxies.get("all")
            if (
                proxy
                and proxy.scheme == "https"
                and re.fullmatch(r"[a-zA-Z0-9.:_-]+", proxy.hostname)
            ):
                from whyfail.checks.network.proxy_env import format_proxy

                url = format_proxy(proxy).replace("https://", "http://", 1)
                return Remediation(checks[code], [test + " --proxy " + url], verify)
        if code in checks and r.check_id != "net.tunnel.git":
            return Remediation(checks[code], [test], verify)
        if code == "NET_PROXY_BYPASS":
            flag = (
                " --noproxy '" + chr(34) * 2 + "' -I"
                if shell == "powershell"
                else ' --noproxy "" -I'
            )
            return Remediation(
                "Remove the host from NO_PROXY if unintended. Test with bypass disabled.",
                [test.replace(" -I", flag)],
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
        if r.check_id.startswith(("net.proxy.", "net.tunnel.git")):
            key = r.check_id.split(".")[2]
            if key == "git":
                return Remediation(
                    f"Inspect the origin privately. Back it up first. Only for a confirmed stale global URL key, run git config --global --unset http.https://{host}.proxy. For a global generic key use git config --global --unset http.proxy.",
                    [
                        f"git config --get-urlmatch http.proxy https://{host}/",
                        r"git config --show-origin --get-regexp '^http(\..*)?\.proxy$'",
                        "git ls-remote origin HEAD",
                    ],
                    verify,
                    modifies_environment=True,
                    risk_level="user_global",
                    scope="user",
                    rollback=[
                        "Restore any removed global setting from the private backup."
                    ],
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
        if code in ("NET_TLS_CERTIFICATE", "NET_CA_PATH_MISSING"):
            return Remediation(
                "Check CA paths and system time. If a corporate proxy intercepts HTTPS, use an approved CA bundle trusted by the client. Check certifi separately. Keep certificate verification enabled.",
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
        if code.startswith("ENV_MODULE") and r.details.get("module"):
            name = r.details["module"]
            verify += " --module " + name
            if code in ("ENV_MODULE_SHADOW", "ENV_MODULE_UNKNOWN"):
                return Remediation(
                    "Inspect the local path before renaming a conflicting file. Check interpreter search paths.",
                    [py + " -m site"],
                    verify,
                )
            found = r.details["found_in"]
            dist = (found[0].get("distribution") if found else None) or name.split(".")[
                0
            ]

            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", dist):
                return Remediation(
                    "Confirm the distribution name in your lockfile.",
                    [py + " -m site"],
                    verify,
                )
            local = r.details["active"]["venv"]
            return Remediation(
                ("Switch to the listed interpreter or " if found else "First ")
                + "confirm the distribution in your lockfile. Import names can differ.",
                [
                    (
                        "uv pip install --python " + arg + " "
                        if r.details["active"].get("pip_free_uv")
                        else py + " -m pip install "
                    )
                    + dist
                ],
                verify,
                True,
                "project_local" if local else "system_wide",
                "project" if local else "system",
                True,
                ["Restore the prior environment from its lockfile or backup."],
            )
        if code == "ENV_VENV_BROKEN":
            new = ".venv-recovery" + ("/Scripts/python.exe" if win else "/bin/python")
            return Remediation(
                "Confirm this base interpreter works and .venv-recovery does not exist. Create a separate venv and restore locked dependencies.",
                [py + " -m venv .venv-recovery", "whyfail env --python " + new],
                verify,
                True,
                "project_local",
                "project",
                True,
                [
                    "Switch back to the original environment. Remove only the new recovery directory after review."
                ],
            )
        if code == "GPU_CUDA_ARCH_UNSUPPORTED":
            return Remediation(
                "Compare wheel targets with device capability. Select a compatible build at https://pytorch.org/get-started/locally/ in a separate venv.",
                [
                    py
                    + ' -c "import torch; print(torch.cuda.get_arch_list(), torch.cuda.get_device_capability())"'
                ],
                verify,
            )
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
                    "project_local",
                    "project",
                    True,
                    ["Restore the virtual environment from its previous backup."],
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
        if code in (
            "GPU_MPS_UNAVAILABLE",
            "GPU_MPS_NOT_BUILT",
            "GPU_MPS_RUNTIME_UNAVAILABLE",
        ):
            return Remediation(
                "Check the build flags and install an MPS-enabled Torch build in a native arm64 environment."
                if code == "GPU_MPS_NOT_BUILT"
                else "Verify macOS and hardware support for this MPS runtime and inspect the native interpreter.",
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
                clear(
                    [
                        k
                        for k in ("CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES")
                        if k in ctx.env
                    ]
                    or ["CUDA_VISIBLE_DEVICES"],
                    shell,
                ),
                verify,
                True,
            )
        if code == "GPU_APPLE_ROSETTA":
            return Remediation(
                "With a universal or native Python, verify arm64 before recreating the environment.",
                [
                    "arch -arm64 "
                    + arg
                    + " -c 'import platform; print(platform.machine())'"
                ],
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
