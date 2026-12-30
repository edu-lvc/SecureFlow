"""Small cross-process lock based on exclusive file creation."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any


class LockError(OSError):
    pass


class FileLock:
    """Serializes writers of ``target``. A leftover lock is reported, never stolen."""

    def __init__(self, target: Path, timeout: float = 10.0) -> None:
        self.path = target.with_name(target.name + ".lock")
        self.timeout = timeout

    def __enter__(self) -> "FileLock":
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                os.close(os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return self
            except (FileExistsError, PermissionError) as exc:
                if time.monotonic() > deadline:
                    raise LockError(
                        "Could not lock %s. Remove it if no other SecureFlow process is running." % self.path
                    ) from exc
                time.sleep(0.02)

    def __exit__(self, *_exc: Any) -> None:
        self.path.unlink()
