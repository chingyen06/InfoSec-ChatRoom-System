import math
import time
from collections import deque
from collections.abc import Callable, Hashable


class RateLimiter:
    """記憶體內的滑動視窗限制；只能在 event loop 執行緒使用。"""

    SWEEP_THRESHOLD = 1024

    def __init__(self, limit: int, window_seconds: float = 60, clock: Callable[[], float] = time.monotonic):
        self._limit = limit
        self._window = window_seconds
        self._clock = clock
        self._hits: dict[Hashable, deque[float]] = {}

    def acquire(self, key: Hashable) -> int | None:
        """允許時回傳 None；超額時回傳建議的重試秒數。"""
        now = self._clock()
        if len(self._hits) >= self.SWEEP_THRESHOLD:
            self._sweep(now)
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self._window:
            hits.popleft()
        if len(hits) >= self._limit:
            return max(1, math.ceil(hits[0] + self._window - now))
        hits.append(now)
        return None

    def _sweep(self, now: float) -> None:
        self._hits = {key: hits for key, hits in self._hits.items() if hits and hits[-1] > now - self._window}


class FramePacer:
    """平均速率與瞬間上限；超額時回傳應等待的秒數，不丟棄。只能在 event loop 執行緒使用。"""

    SWEEP_THRESHOLD = 1024

    def __init__(self, per_second: float, burst: int, clock: Callable[[], float] = time.monotonic):
        self._interval = 1 / per_second
        self._tolerance = (burst - 1) * self._interval
        self._clock = clock
        self._next: dict[Hashable, float] = {}

    def reserve(self, key: Hashable) -> float:
        now = self._clock()
        if len(self._next) >= self.SWEEP_THRESHOLD:
            self._next = {k: due for k, due in self._next.items() if due > now}
        due = max(self._next.get(key, now), now)
        self._next[key] = due + self._interval
        return max(0.0, due - self._tolerance - now)
