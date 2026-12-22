"""How often somebody may ask. The counts are kept in memory, so every process counts for itself:
behind several of them the limit belongs in the gateway, or in a store they share."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable, Deque, Dict

MOST_KEYS = 10000


class Limiter:
    def __init__(self, count: int, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.count = count
        self.seconds = seconds
        self.clock = clock
        self.seen: Dict[str, Deque[float]] = {}
        self.lock = threading.Lock()

    def wait(self, key: str, take: bool = True) -> float:
        """Nothing when it is allowed, or the seconds until it is. Counts it unless told not to."""
        now = self.clock()
        with self.lock:
            times = self.seen.get(key)
            while times and times[0] <= now - self.seconds:
                times.popleft()
            if times and len(times) >= self.count:
                return times[0] + self.seconds - now
            if take:
                if times is None:
                    self._make_room(now)
                    times = self.seen[key] = deque()
                times.append(now)
            return 0

    def forget(self, key: str) -> None:
        with self.lock:
            self.seen.pop(key, None)

    def _make_room(self, now: float) -> None:
        # somebody with many addresses must not fill the memory with their counts
        if len(self.seen) < MOST_KEYS:
            return
        for key in [k for k, t in self.seen.items() if not t or t[-1] <= now - self.seconds]:
            del self.seen[key]
        while len(self.seen) >= MOST_KEYS:
            del self.seen[next(iter(self.seen))]
