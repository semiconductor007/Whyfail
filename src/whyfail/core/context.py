import hashlib
import ipaddress
import math
import os
import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from whyfail.probes.process import run


def resolve_target(env, explicit):
    broken = []
    search = env.get("PATH")
    if explicit:
        return (
            shutil.which(explicit, path=search) or os.path.abspath(explicit),
            "explicit",
            broken,
        )

    def candidate(root, source):
        root = Path(root)
        paths = [root / n for n in ("bin/python", "Scripts/python.exe", "python.exe")]
        path = next((p for p in paths if p.is_file()), None)
        reason = None
        if path is None:
            reason = (
                "dangling link"
                if any(p.is_symlink() for p in paths)
                else "missing interpreter"
            )
        cfg = root / "pyvenv.cfg"
        if cfg.is_file():
            for line in cfg.read_text(errors="replace").splitlines():
                k, _, v = line.partition("=")
                if k.strip() == "home" and not Path(v.strip()).is_dir():
                    reason = "missing base interpreter directory"
        if reason or path is None:
            broken.append(dict(source=source, path=str(root), reason=reason))
            return None
        return str(path.absolute())

    for key in ("VIRTUAL_ENV", "CONDA_PREFIX", "UV_PROJECT_ENVIRONMENT"):
        if env.get(key) and (path := candidate(env[key], key)):
            return path, key, broken
    project = None
    if os.path.isdir(".venv"):
        project = candidate(".venv", "project_venv")
    for name in ("python", "python3"):
        path = shutil.which(name, path=search)
        if path and not (
            os.name == "nt" and "/windowsapps/" in path.lower().replace(chr(92), "/")
        ):
            return path, "PATH", broken
    if os.name == "nt":
        launcher = shutil.which("py", path=search)
        if launcher:
            code, path = run(launcher, "-3", "-c", "import sys;print(sys.executable)")
            if not code and path:
                return path, "py_launcher", broken
    if project:
        return project, "project_venv", broken
    return None, None, broken


def target(env, explicit):
    return resolve_target(env, explicit)[0]


@dataclass
class DiagnosticContext:
    python: str | None
    timeout: float = 5
    dns: str = "1.1.1.1"
    env: dict = field(default_factory=lambda: dict(os.environ), repr=False)
    os_name: str = field(default_factory=platform.system)
    shell: str = "posix"
    proxies: dict = field(default_factory=dict, repr=False)
    bypass: str = ""

    hosts: tuple[str, ...] = ()
    module: str = ""
    git: bool = True
    tls: bool = False
    cwd: str = field(default_factory=os.getcwd, repr=False)
    target_source: str | None = None
    broken_venvs: list[dict] = field(default_factory=list)
    env_source: str = "cli_process"

    def system(self):
        canonical = os.path.normcase(os.path.realpath(self.cwd))
        return dict(
            cwd_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12],
            target_source=self.target_source,
            env_source=self.env_source,
            dns=self.dns,
            timeout=self.timeout,
            os=self.os_name,
            architecture=platform.machine(),
            shell=self.shell,
            runtime_python=sys.version.split()[0],
            target_python=self.python,
        )


def context(explicit, timeout, dns):
    shell = (
        "powershell"
        if os.name == "nt"
        else "fish"
        if os.getenv("SHELL", "").endswith("/fish")
        else "posix"
    )
    path, source, broken = resolve_target(os.environ, explicit)
    return DiagnosticContext(
        path, timeout, dns, shell=shell, target_source=source, broken_venvs=broken
    )


def validate_options(dns, timeout):
    if "%" in dns:
        raise ValueError("Expected DNS IP without zone identifier")
    ipaddress.ip_address(dns)
    if not math.isfinite(timeout) or not 0.1 <= timeout <= 60:
        raise ValueError("Timeout must be 0.1 to 60 seconds")
