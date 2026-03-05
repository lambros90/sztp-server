"""Utility helpers for sZTP server."""

from __future__ import annotations

import os
import subprocess
from contextlib import suppress
from typing import Any

from .exceptions import ExecError


def remove_files(paths: list[str]) -> None:
    """Silently remove a list of file paths."""
    for p in paths:
        with suppress(FileNotFoundError):
            os.remove(p)


def run_command(
    cmd: list[str] | str,
    *,
    shell: bool = False,
    timeout: int = 30,
) -> str:
    """Run a command and return its stdout.

    Raises ExecError on non-zero exit or timeout.
    """
    try:
        result = subprocess.run(
            cmd,
            shell=shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        label = cmd if isinstance(cmd, str) else " ".join(cmd)
        raise ExecError(label, f"timed out after {timeout}s") from exc

    stdout = result.stdout.decode().strip() if result.stdout else ""
    stderr = result.stderr.decode().strip() if result.stderr else ""

    if result.returncode != 0:
        label = cmd if isinstance(cmd, str) else " ".join(cmd)
        raise ExecError(label, stderr or f"exit code {result.returncode}")

    return stdout


class AttrDict(dict[str, Any]):
    """Dictionary subclass that allows attribute-style access."""

    def __setattr__(self, attr: str, value: Any) -> None:
        self[attr] = value

    def __getattr__(self, attr: str) -> Any:
        try:
            return self[attr]
        except KeyError:
            raise AttributeError(attr) from None

    def __delattr__(self, attr: str) -> None:
        try:
            del self[attr]
        except KeyError:
            raise AttributeError(attr) from None
