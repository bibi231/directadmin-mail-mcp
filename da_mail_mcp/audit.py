"""Action audit log and send rate limiting.

The audit log records *what was done* (action, account, folder, counts,
recipient addresses for sends, result) as JSON lines. It never records message
bodies, subjects, passwords or keys.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

_FORBIDDEN = {"password", "passwd", "login_key", "key", "secret", "token", "body", "text", "html", "subject", "content"}
_lock = threading.Lock()


class AuditLog:
    def __init__(self, path: Path):
        self.path = path

    def write(self, action: str, ok: bool = True, **fields) -> None:
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "action": action, "ok": ok}
        for k, v in fields.items():
            if k.lower() in _FORBIDDEN or v is None:
                continue
            if isinstance(v, (str, int, float, bool)):
                entry[k] = v if not isinstance(v, str) else v[:300]
            elif isinstance(v, (list, tuple)):
                entry[k] = [x if isinstance(x, (int, float, bool)) else str(x)[:200] for x in v][:100]
            else:
                entry[k] = str(v)[:300]
        line = json.dumps(entry, ensure_ascii=False)
        with _lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class RateLimitError(Exception):
    pass


class SendRateLimiter:
    """Sliding-window send limiter persisted to disk so restarts do not reset it."""

    def __init__(self, path: Path, per_minute: int, per_hour: int, per_day: int):
        self.path = path
        self.limits = [(60, per_minute, "minute"), (3600, per_hour, "hour"), (86400, per_day, "day")]

    def _load(self) -> list[float]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return [float(x) for x in data if isinstance(x, (int, float))]
        except (OSError, ValueError):
            return []

    def _save(self, stamps: list[float]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(stamps), encoding="utf-8")

    def check(self, now: float | None = None) -> None:
        now = now or time.time()
        with _lock:
            stamps = [t for t in self._load() if now - t < 86400]
        for window, limit, label in self.limits:
            recent = [t for t in stamps if now - t < window]
            if len(recent) >= limit:
                wait = int(window - (now - min(recent))) + 1
                raise RateLimitError(
                    f"send rate limit reached ({limit} per {label}); try again in about {wait}s"
                )

    def record(self, now: float | None = None) -> None:
        now = now or time.time()
        with _lock:
            stamps = [t for t in self._load() if now - t < 86400]
            stamps.append(now)
            self._save(stamps)
