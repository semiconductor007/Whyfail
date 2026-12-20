import locale
import subprocess


def decode(data):
    if isinstance(data, str):
        return data
    for encoding in ("utf-8-sig", locale.getpreferredencoding(False), "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def run(*args, timeout=5):
    try:
        p = subprocess.run(
            list(args),
            capture_output=True,
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
        return p.returncode, decode(p.stdout).strip()
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except (OSError, ValueError):
        return 126, ""
