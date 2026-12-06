"""Request limits."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional, Tuple

from keysteward.errors import BrokerError

TOTAL_PER_HOUR = 600
PER_SERVICE_PER_MINUTE = 12
# What an operator can raise the two key-read limits to. Fixed here and read from
# nowhere else, so no file or variable can lift them.
HOUR_CEILING = 1200
SERVICE_MINUTE_CEILING = 30
HOUR_KEY = "max_reads_per_hour"
SERVICE_MINUTE_KEY = "max_reads_per_service_per_minute"


def checked_limit(key: str, value: object, ceiling: int) -> int:
    """The value if it is a whole number from 1 to the ceiling, else a refusal.

    The message names the key and the bound and never the value, which may be
    text someone else wrote. A bool is refused before the integer test because
    it is an integer in Python.
    """
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= ceiling
    ):
        raise BrokerError(f"{key} must be a whole number from 1 to {ceiling}")
    return value


class RateLimiter:
    """A total an hour and a number a minute per service.

    The defaults are the constants. The limiter that guards key reads is built
    through `read_limiter`, which holds both numbers under their ceilings; the
    refusal, load and proxy limiters pass numbers of their own.
    """

    def __init__(
        self,
        now: Callable[[], float] = time.monotonic,
        total: int = TOTAL_PER_HOUR,
        per_service: int = PER_SERVICE_PER_MINUTE,
    ) -> None:
        self._now = now
        self._total = total
        self._per_service = per_service
        self._hour: Deque[float] = deque()
        self._minute: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    @property
    def total(self) -> int:
        return self._total

    @property
    def per_service(self) -> int:
        return self._per_service

    def _expire_hour(self, now: float) -> None:
        while self._hour and now - self._hour[0] >= 3600:
            self._hour.popleft()

    @staticmethod
    def _expire_minute(recent: Deque[float], now: float) -> None:
        while recent and now - recent[0] >= 60:
            recent.popleft()

    def admit_why(self, service: str) -> Optional[str]:
        """None when the request is admitted, else the bound that refused it.

        The reason is the return value of this one call, so a caller on another
        thread never reads a reason that belongs to someone else's call. A service
        that has used its own minute is named by that bound even when the hour is
        also full; the hour names every other refusal.
        """
        with self._lock:
            now = self._now()
            self._expire_hour(now)
            recent = self._minute.setdefault(service, deque())
            self._expire_minute(recent, now)
            if len(recent) >= self._per_service:
                return "service-minute"
            if len(self._hour) >= self._total:
                return "hour"
            self._hour.append(now)
            recent.append(now)
            return None

    def admit(self, service: str) -> bool:
        return self.admit_why(service) is None

    def usage(self) -> Tuple[int, Dict[str, int]]:
        """Requests admitted in the trailing hour, and per service in the trailing minute."""
        with self._lock:
            now = self._now()
            self._expire_hour(now)
            for recent in self._minute.values():
                self._expire_minute(recent, now)
            return len(self._hour), {
                name: len(recent) for name, recent in self._minute.items() if recent
            }


def read_limiter(
    total: object, per_service: object, now: Callable[[], float] = time.monotonic
) -> RateLimiter:
    """The only way the broker builds the limiter that guards key reads.

    Refuses a value that is not a whole number, is below 1 or is above its
    ceiling, so no caller can serve with a limit past what the code allows.
    """
    return RateLimiter(
        now,
        checked_limit(HOUR_KEY, total, HOUR_CEILING),
        checked_limit(SERVICE_MINUTE_KEY, per_service, SERVICE_MINUTE_CEILING),
    )
