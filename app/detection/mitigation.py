"""Mitigation simulation: allow / throttle / block (Member 2).

Nothing is actually dropped; the batch is replayed through simulated controls so the report
can show what the decision *would* have done:

* allow    - every request passes.
* throttle - per-source token bucket (`per_source_rps_limit` req/s each) AND a global token
             bucket capped at `rps_suspicious` req/s (bucket size = one second's worth, so
             short legitimate bursts are tolerated). Nobody is cut off completely.
* block    - as throttle, but sources whose own peak rate reached the per-source limit are
             blocked outright. The global cap still protects against distributed floods
             where every individual source looks polite.

Trusted sources: clients already active well before the flood began (first request earlier
than one window before the first threshold breach) skip the global cap, so known users keep
being served while the flood is squeezed. They still have their per-source limit.
"""
from collections import defaultdict

from .metrics import peak_window_rps


class TokenBucket:
    def __init__(self, rate: float, capacity: float):
        self.rate, self.capacity = rate, capacity
        self.tokens, self.last = capacity, 0

    def take(self, t_ms: int) -> bool:
        self.tokens = min(self.capacity, self.tokens + (t_ms - self.last) / 1000 * self.rate)
        self.last = t_ms
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def simulate(events: list[dict], action: str, params: dict, src_peaks: dict, return_passed: bool = False,
             trusted: frozenset = frozenset()) -> dict:
    limit = params["per_source_rps_limit"]
    blocked = set()
    if action == "block":
        blocked = {ip for ip, p in src_peaks.items() if p >= limit}
    buckets = defaultdict(lambda: TokenBucket(limit, limit))
    global_bucket = TokenBucket(params["rps_suspicious"], params["rps_suspicious"])

    passed, passed_events = [], []
    for e in sorted(events, key=lambda e: e["offset_ms"]):
        t, ip = e["offset_ms"], e["source_ip"]
        if action == "allow":
            ok = True
        elif ip in blocked:
            ok = False
        elif not buckets[ip].take(t):
            ok = False
        elif ip in trusted:
            ok = True
        else:
            ok = global_bucket.take(t)
        if ok:
            passed.append(t)
            if return_passed:
                passed_events.append(e)

    dropped = len(events) - len(passed)
    post_peak, _ = peak_window_rps(passed, params["window_seconds"])
    out = {
        "mitigation_requests_allowed": len(passed),
        "mitigation_requests_dropped": dropped,
        "mitigation_drop_pct": round(100 * dropped / len(events), 1) if events else 0.0,
        "mitigation_blocked_sources": len(blocked),
        "mitigation_trusted_sources": len(trusted),
        "post_mitigation_peak_rps": round(post_peak, 2),
    }
    if return_passed:
        out["passed_events"] = passed_events
    return out


def trusted_sources(events: list[dict], breach_ms, window_s: int) -> frozenset:
    """Sources first seen more than one window before the first threshold breach."""
    if breach_ms is None:
        return frozenset()
    cutoff = breach_ms - window_s * 1000
    first = {}
    for e in events:
        if e["source_ip"] not in first or e["offset_ms"] < first[e["source_ip"]]:
            first[e["source_ip"]] = e["offset_ms"]
    return frozenset(ip for ip, t in first.items() if t < cutoff)
