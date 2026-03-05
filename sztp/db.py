"""In-memory state for sZTP server (hit counter and progress reports)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


class Database:
    """Simple in-memory store for redirect hit counting and device reports.

    The redirect hit counter tracks how many times a device has contacted
    the server, allowing the server to send Redirect Information (RI)
    for the first N requests before switching to Onboarding Information (OI).
    """

    def __init__(self) -> None:
        self._hits: int = 0
        self._reports: list[dict[str, Any]] = []

    def increment_hits(self) -> int:
        """Increment and return the hit counter."""
        self._hits += 1
        return self._hits

    def get_hits(self) -> int:
        return self._hits

    def reset_hits(self) -> None:
        self._hits = 0

    def save_report(self, progress: dict[str, Any]) -> None:
        """Store a device progress report with a timestamp."""
        progress["timestamp"] = datetime.now(timezone.utc).isoformat()
        self._reports.append(progress)

    def get_reports(self) -> list[dict[str, Any]]:
        return list(self._reports)

    def reset_reports(self) -> None:
        self._reports.clear()
