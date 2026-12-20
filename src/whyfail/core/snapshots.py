"""Private, bounded local cache. IDs never contain caller-selected paths."""

import json
import os
import re
import tempfile
import time
from collections import OrderedDict
from pathlib import Path
from secrets import token_hex
from threading import RLock

from whyfail.utils.redaction import clean, home_directory

from .diff import index

ID = re.compile("[0-9a-f]{24}")
TTL = 86400
LIMIT = 50


class SnapshotStore:
    def __init__(self):
        path = os.getenv("WHYFAIL_SNAPSHOT_DIR")
        home = home_directory()
        self.root = (
            Path(path)
            if path
            else Path(home) / ".cache/whyfail/snapshots"
            if home
            else None
        )
        self.memory = OrderedDict()
        self.lock = RLock()

    def _prune(self):
        if self.root is None:
            return
        now = time.time()
        entries = []
        for path in self.root.glob("whyfail-*.json"):
            if (
                not ID.fullmatch(path.stem.removeprefix("whyfail-"))
                or path.is_symlink()
                or not path.is_file()
            ):
                continue
            try:
                entries.append((path.stat().st_mtime_ns, path))
            except FileNotFoundError:
                continue
        for i, (stamp, path) in enumerate(sorted(entries, reverse=True)):
            if i >= LIMIT or now - stamp / 1e9 > TTL:
                path.unlink(missing_ok=True)

    def save(self, report):
        index(report)
        key = token_hex(12)
        data = clean(report)
        with self.lock:
            if self.root:
                try:
                    self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as f:
                        tmp = Path(f.name)
                        f.write(json.dumps(data, allow_nan=False).encode())
                    try:
                        tmp.replace(self.root / f"whyfail-{key}.json")
                    finally:
                        tmp.unlink(missing_ok=True)
                    self._prune()
                    return key, "disk"
                except OSError:
                    pass
            self.memory[key] = (time.time(), data)
            while len(self.memory) > 16:
                self.memory.popitem(last=False)
            return key, "memory"

    def get(self, key):
        if not isinstance(key, str) or not ID.fullmatch(key):
            raise ValueError("Invalid snapshot ID")
        with self.lock:
            if key in self.memory:
                stamp, data = self.memory[key]
                if time.time() - stamp <= TTL:
                    return data
                del self.memory[key]
            if self.root:
                try:
                    self._prune()
                    path = self.root / f"whyfail-{key}.json"
                    if not path.is_symlink() and path.is_file():
                        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        with os.fdopen(fd, "rb") as f:
                            data = json.load(f)
                        index(data)
                        return data
                except (OSError, ValueError):
                    pass
        raise ValueError("Unknown or expired snapshot. Capture a new baseline.")
