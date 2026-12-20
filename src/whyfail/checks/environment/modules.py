"""Look up specs without importing the requested package or resolving venv symlinks."""

import json
import os
import re
import shutil
from pathlib import Path

from whyfail.core.models import CheckResult
from whyfail.probes.process import run_result

from .python import PREFIX, PRELUDE

NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", re.ASCII)
SCRIPT = (
    PRELUDE
    + """import json,importlib.util,importlib.metadata as md
from importlib.machinery import PathFinder
from pathlib import Path
name=sys.argv[1]
root,*parts=name.split('.')
shadow=[str(p.absolute()) for p in (Path(root+'.py'),Path(root)) if p.exists()]
spec=importlib.util.find_spec(root)
for part in parts:
    spec=PathFinder.find_spec(spec.name+'.'+part,spec.submodule_search_locations) if spec and spec.submodule_search_locations else None
dist=None
version=None
if spec:
    try:
        dist=(md.packages_distributions().get(root) or [root])[0]
        version=md.version(dist)
    except Exception:
        pass
print('__WHYFAIL_JSON__:'+json.dumps(dict(python=sys.executable,version=sys.version.split()[0],shadow=shadow,found=bool(spec),origin=spec.origin if spec else None,distribution=dist,package_version=version,has_pip=bool(importlib.util.find_spec("pip")),venv=sys.prefix!=sys.base_prefix)))
"""
)


def candidates(ctx):
    yield ctx.python
    for root in [
        ".venv",
        *(
            ctx.env.get(k)
            for k in ("VIRTUAL_ENV", "CONDA_PREFIX", "UV_PROJECT_ENVIRONMENT")
        ),
    ]:
        if root:
            for rel in ("bin/python", "Scripts/python.exe", "python.exe"):
                path = Path(root, rel)
                if path.is_file():
                    yield str(path.absolute())
                    break
    search = ctx.env.get("PATH", os.defpath)
    for directory in search.split(os.pathsep):
        for name in ("python", "python3"):
            yield shutil.which(name, path=directory)
    for name in ("pip", "pip3"):
        pip = shutil.which(name, path=search)
        if pip:
            result = run_result(pip, "debug", "--disable-pip-version-check")
            match = re.search(r"(?m)^sys\.executable: (.+)$", result.stdout)
            if match and Path(match[1].strip()).is_file():
                yield match[1].strip()


def check(ctx):
    name = ctx.module
    if not NAME.fullmatch(name):
        raise ValueError("Expected a dotted Python identifier")
    seen = set()
    details = {
        "module": name,
        "active": None,
        "found_in": [],
        "unavailable": [],
        "checked": [],
    }
    for path in candidates(ctx):
        if not path or "/windowsapps/" in path.lower().replace("\\", "/"):
            continue
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        result = run_result(path, "-B", "-c", SCRIPT, name)
        try:
            item = json.loads(
                next(
                    line[len(PREFIX) :]
                    for line in reversed(result.stdout.splitlines())
                    if line.startswith(PREFIX)
                )
            )
            if result.returncode or not isinstance(item.get("found"), bool):
                raise ValueError
        except (ValueError, StopIteration, AttributeError):
            details["unavailable"].append(path)
            continue
        details["checked"].append(path)
        if path == ctx.python:
            item["pip_free_uv"] = item.get("has_pip") is False and bool(
                shutil.which("uv", path=ctx.env.get("PATH"))
            )
            details["active"] = item
        elif item["found"]:
            details["found_in"].append(item)
    active = details["active"]
    code = None
    message = f"Located {name} outside the project directory"
    if not active:
        code, message = "ENV_MODULE_UNKNOWN", "Cannot inspect the active interpreter"
    elif active["shadow"]:
        code, message = "ENV_MODULE_SHADOW", f"Local path may shadow {name}"
    elif not active["found"]:
        code, message = (
            ("ENV_MODULE_ELSEWHERE", f"{name} found in another interpreter")
            if details["found_in"]
            else (
                "ENV_MODULE_MISSING",
                f"{name} not found on active Python's search path outside cwd",
            )
        )
    return [
        CheckResult(
            "env.module",
            "WARN"
            if code in ("ENV_MODULE_UNKNOWN", "ENV_MODULE_SHADOW")
            else "FAIL"
            if code
            else "PASS",
            message,
            details,
            code,
            ["env.python"],
            "possible" if code == "ENV_MODULE_SHADOW" else "observed",
        )
    ]
