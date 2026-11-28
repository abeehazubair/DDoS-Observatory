"""In-memory sliding-window rate limiter (single-process, fine for the local demo)."""
import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, max_requests: int, window_s: int = 60, enabled: bool = True):
        self.max, self.window, self.enabled = max_requests, window_s, enabled
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str):
        if not self.enabled:
            return True, 0
        t = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and t - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.max:
                return False, max(1, int(self.window - (t - q[0])) + 1)
            q.append(t)
            return True, 0
