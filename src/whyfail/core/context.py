import os
import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from whyfail.probes.process import run


def target(env, explicit):
    if explicit:
        return shutil.which(explicit) or os.path.abspath(explicit)
    for key in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if env.get(key):
            for name in ("bin/python", "Scripts/python.exe", "python.exe"):
                p = Path(env[key]) / name
                if p.is_file():
                    return str(p.absolute())
    path = shutil.which("python") or shutil.which("python3")
    if path:
        return path
    if os.name == "nt":
        code, path = run("py", "-3", "-c", "import sys;print(sys.executable)")
        if not code:
            return path
    for name in (".venv/bin/python", ".venv/Scripts/python.exe"):
        if Path(name).is_file():
            return str(Path(name).absolute())
    return None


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

    def system(self):
        return dict(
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
    return DiagnosticContext(target(os.environ, explicit), timeout, dns, shell=shell)
