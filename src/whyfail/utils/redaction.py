import re
from pathlib import Path


def home_directory() -> str | None:
    try:
        return str(Path.home())
    except (RuntimeError, OSError):
        return None


def clean(value):
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    if not isinstance(value, str):
        return value
    value = re.sub(r"(?i)([a-z0-9]+://)[^/\s]*@", r"\1***@", value)
    value = re.sub(
        r"(?i)(token|password|api_key|authorization)([=: ]+)[^\n]+", r"\1\2***", value
    )
    value = re.sub(r"[\x00-\x1f\x7f]", " ", value)
    home = home_directory()
    if home:
        return value.replace(home, "~")
    return re.sub(r"(?i)[a-z]:[\\/]users[\\/][^\\/]+", "~", value)
