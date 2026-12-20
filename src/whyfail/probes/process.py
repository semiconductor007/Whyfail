import locale
import subprocess
from dataclasses import dataclass

from whyfail.utils.redaction import clean


def decode(data):
    if isinstance(data, str):
        return data
    for encoding in ("utf-8-sig", locale.getpreferredencoding(False), "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str = ""


def run_result(*args, timeout=5, env=None) -> ProcessResult:
    try:
        p = subprocess.run(
            list(args),
            capture_output=True,
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=env,
        )
        return ProcessResult(
            p.returncode,
            decode(p.stdout or b"").strip(),
            clean(decode(p.stderr or b"").strip(), keep_tail=True),
        )
    except FileNotFoundError:
        return ProcessResult(127, "", "Command not found")
    except subprocess.TimeoutExpired as exc:
        return ProcessResult(
            124,
            decode(exc.stdout or b"").strip(),
            clean(decode(exc.stderr or b"").strip(), keep_tail=True) or "Timed out",
        )
    except (OSError, ValueError) as exc:
        return ProcessResult(126, "", clean(str(exc)))


def run(*args, timeout=5):
    p = run_result(*args, timeout=timeout)
    return p.returncode, p.stdout
