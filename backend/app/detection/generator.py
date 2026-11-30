"""Synthetic traffic generator (Member 2).

Produces events in exactly the backend's schema (private 10.x addresses, safe paths,
<= 5000 events) together with ground truth: the intended label and when the attack starts.
Used for model training, evaluation (T1-T5) and test fixtures. Nothing is ever sent over a
network by this module.

Labels (relative to the default thresholds: suspicious 50 rps, attack 150 rps,
per-source 30 rps):
  normal     - ordinary browsing, any rate comfortably below the suspicious threshold
  suspicious - elevated or concentrated traffic that should be throttled
  attack     - floods that should be blocked
"""
import random

MAX_EVENTS = 5000
PAGES = ["/", "/index", "/products", "/about", "/search", "/api/items", "/contact", "/cart"]
EXPENSIVE = ["/login", "/search", "/api/report", "/checkout"]


def _ip(i: int) -> str:
    return f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255 or 1}"


class _Batch:
    def __init__(self, rnd: random.Random):
        self.r, self.events = rnd, []

    def normal(self, rps, sources, start_ms, dur_ms, src_offset=1, err=None):
        err = self.r.uniform(0, 0.15) if err is None else err   # healthy or struggling server
        n = max(1, int(rps * dur_ms / 1000))
        for _ in range(n):
            self.events.append({
                "offset_ms": int(start_ms + self.r.random() * dur_ms),
                "source_ip": _ip(src_offset + self.r.randrange(sources)),
                "path": self.r.choice(PAGES),
                "method": "GET" if self.r.random() < 0.9 else "POST",
                "status": self.r.choice([500, 502, 503]) if self.r.random() < err else (404 if self.r.random() < 0.02 else 200),
            })

    def flood(self, rps, sources, start_ms, dur_ms, path=None, method=None, ramp=False,
              src_offset=5000, err=None):
        err = self.r.uniform(0, 0.4) if err is None else err   # attacks do not always break the server
        n = max(1, int(rps * dur_ms / 1000))
        for _ in range(n):
            u = self.r.random()
            t = (u ** 0.5 if ramp else u) * dur_ms  # sqrt => linearly rising rate
            self.events.append({
                "offset_ms": int(start_ms + t),
                "source_ip": _ip(src_offset + self.r.randrange(sources)),
                "path": path or self.r.choice(PAGES),
                "method": method or ("GET" if self.r.random() < 0.8 else "POST"),
                "status": 503 if self.r.random() < err else 200,
            })

    def done(self):
        self.events.sort(key=lambda e: e["offset_ms"])
        self.events = self.events[:MAX_EVENTS]
        return self.events


def _fit(rps: float, dur_s: int) -> int:
    """Shrink duration so the batch stays within MAX_EVENTS."""
    while rps * dur_s > MAX_EVENTS * 0.95 and dur_s > 2:
        dur_s -= 1
    return dur_s


# ---- scenarios: each returns (events, truth) ------------------------------------------
def normal(r, rps=None, sources=None, dur=None):
    rps = rps or (r.uniform(0.5, 30) if r.random() < 0.6 else r.uniform(30, 42))  # incl. busy-but-legit
    sources = sources or r.randint(10, 300)
    dur = _fit(rps, dur or r.randint(10, 60))
    b = _Batch(r)
    b.normal(rps, sources, 0, dur * 1000)
    return b.done(), {"label": "normal", "attack_start_ms": None, "scenario": "normal"}


def volumetric(r, rps=None, sources=None, dur=None):
    rps = rps or r.uniform(155, 600)
    sources = sources or r.randint(60, 400)
    dur = _fit(rps, dur or r.randint(5, 20))
    b = _Batch(r)
    b.flood(rps, sources, 0, dur * 1000)
    return b.done(), {"label": "attack", "attack_start_ms": 0, "scenario": "volumetric"}


def http_flood(r, rps=None, sources=None, dur=None):
    rps = rps or r.uniform(155, 450)
    sources = sources or r.randint(1, 8)
    dur = _fit(rps, dur or r.randint(5, 20))
    b = _Batch(r)
    b.flood(rps, sources, 0, dur * 1000, path=r.choice(EXPENSIVE), method="POST")
    return b.done(), {"label": "attack", "attack_start_ms": 0, "scenario": "http_flood"}


def ramp(r, rps=None, sources=None, dur=None):
    rps = rps or r.uniform(170, 400)   # average; peak is ~2x
    sources = sources or r.randint(20, 150)
    dur = _fit(rps, dur or r.randint(10, 25))
    b = _Batch(r)
    b.flood(rps, sources, 0, dur * 1000, ramp=True)
    # rate at time t is 2*rps*t/dur, so it crosses the attack threshold (150) at:
    start = int(min(1.0, 150 / (2 * rps)) * dur * 1000)
    return b.done(), {"label": "attack", "attack_start_ms": start, "scenario": "ramp"}


def mixed(r, rps=None, sources=None, dur=None):
    """Normal baseline, then a flood begins part-way through (used for detection delay)."""
    rps = rps or r.uniform(170, 450)
    sources = sources or r.randint(20, 200)
    base_rps = r.uniform(2, 15)
    dur = dur or r.randint(20, 40)
    attack_s = _fit(rps, max(4, int(dur * 0.4)))
    start = (dur - attack_s) * 1000
    b = _Batch(r)
    b.normal(base_rps, 40, 0, dur * 1000)
    b.flood(rps, sources, start, attack_s * 1000)
    return b.done(), {"label": "attack", "attack_start_ms": start, "scenario": "mixed"}


def elevated(r, rps=None, sources=None, dur=None):
    """Sustained load between the suspicious and attack thresholds."""
    rps = rps or r.uniform(55, 140)
    sources = sources or r.randint(30, 300)
    dur = _fit(rps, dur or r.randint(10, 30))
    b = _Batch(r)
    b.flood(rps, sources, 0, dur * 1000, )
    return b.done(), {"label": "suspicious", "attack_start_ms": 0, "scenario": "elevated"}


def single_source(r, rps=None, sources=None, dur=None):
    """One noisy client (scraper / brute force) hidden in normal traffic."""
    rps = rps or r.uniform(35, 45)
    dur = dur or r.randint(15, 40)
    b = _Batch(r)
    b.normal(r.uniform(2, 8), r.randint(10, 100), 0, dur * 1000)
    a_dur = _fit(rps, max(5, dur // 2))
    start = (dur - a_dur) * 1000
    b.flood(rps, 1, start, a_dur * 1000, path=r.choice(EXPENSIVE), method="POST", )
    return b.done(), {"label": "suspicious", "attack_start_ms": start, "scenario": "single_source"}


def burst(r, rps=None, sources=None, dur=None):
    """Short 1-2 s spike on a quiet baseline that the 5 s window averages out."""
    size = int(rps or r.uniform(90, 220))
    dur = dur or r.randint(20, 40)
    b = _Batch(r)
    b.normal(r.uniform(2, 6), r.randint(10, 60), 0, dur * 1000)
    start = r.randint(5, dur - 3) * 1000
    b.flood(size, sources or r.randint(5, 40), start, 1000, path=r.choice(EXPENSIVE), )
    return b.done(), {"label": "suspicious", "attack_start_ms": start, "scenario": "burst"}


def low_rate_app(r, rps=None, sources=None, dur=None):
    """Credential-stuffing style: a few clients steadily POST to one expensive endpoint.
    Every client stays under the per-source limit and the total stays near/under the
    suspicious threshold, so threshold rules miss it; the ML model learns the pattern."""
    rps = rps or r.uniform(20, 40)
    sources = sources or r.randint(3, 10)
    dur = dur or r.randint(15, 40)
    b = _Batch(r)
    b.normal(r.uniform(2, 6), r.randint(10, 60), 0, dur * 1000)
    b.flood(rps, sources, 0, dur * 1000, path=r.choice(EXPENSIVE), method="POST")
    return b.done(), {"label": "suspicious", "attack_start_ms": 0, "scenario": "low_rate_app"}


def flash_crowd(r, rps=None, sources=None, dur=None):
    """Legitimate popularity spike: many new users, varied pages, moderate rate.
    Hard case - looks like 'elevated' traffic. Kept OUT of training; used to discuss limits."""
    rps = rps or r.uniform(60, 120)
    sources = sources or r.randint(500, 2000)
    dur = _fit(rps, dur or r.randint(10, 30))
    b = _Batch(r)
    b.normal(rps, sources, 0, dur * 1000)
    return b.done(), {"label": "normal", "attack_start_ms": None, "scenario": "flash_crowd"}


SCENARIOS = {
    "normal": normal, "volumetric": volumetric, "http_flood": http_flood, "ramp": ramp,
    "mixed": mixed, "elevated": elevated, "single_source": single_source, "burst": burst,
    "low_rate_app": low_rate_app, "flash_crowd": flash_crowd,
}
TRAINING_SCENARIOS = [s for s in SCENARIOS if s != "flash_crowd"]


def generate(scenario: str, seed: int = 1, **kw):
    """Return (events, truth) for one batch. Same seed -> identical batch."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {sorted(SCENARIOS)}")
    return SCENARIOS[scenario](random.Random(seed), **kw)
