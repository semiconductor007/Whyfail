import re
from pathlib import Path


def home_directory() -> str | None:
    try:
        return str(Path.home())
    except (RuntimeError, OSError):
        return None


def clean(value, *, keep_tail=False):
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    if not isinstance(value, str):
        return value
    value = re.sub(
        r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f]", " ", value
    )
    value = re.sub(r"(?i)\b([a-z0-9+.-]+://)[^/\s]*@", r"\1***@", value)
    value = re.sub(r"(?i)\bBearer\s+\S+", "Bearer ***", value)
    value = re.sub(
        r"(?i)((?:token|password|passwd|secret|api_?key|access_?key|authorization)\s*[=:]\s*)(?:(?:Basic|Bearer)\s+)?\S+",
        r"\1***",
        value,
    )
    value = re.sub(
        r"\b(?:ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|hf_[A-Za-z0-9]+|sk-[A-Za-z0-9_-]+)",
        "***",
        value,
    )
    home = home_directory()
    if home:
        pattern = r"[\\/]".join(map(re.escape, re.split(r"[\\/]", home)))
        value = re.sub(
            r"(?<![\w./\\])" + pattern + r"""(?=$|[\\/\s'"])""", "~", value, flags=re.I
        )
    else:
        value = re.sub(r"(?i)[a-z]:[\\/]users[\\/][^\\/\s]+", "~", value)
    if keep_tail and len(value) > 4096:
        return value[:1024] + " ... [truncated] ... " + value[-3000:]
    return value[:4096] + "... [truncated]" if len(value) > 4096 else value
