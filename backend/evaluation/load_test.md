# Localhost load test (T5) and API rate limiting (T4)

Run 2026-11-30 10:16 against http://127.0.0.1:8000 with 8 concurrent workers.

## Phase 1 - health endpoint

- Requests: 1000, wall time 3.96 s, throughput **253 req/s**
- Status codes: {200: 1000}
- Latency: median 27.2 ms, p95 42.1 ms, max 342.3 ms

## Phase 2 - submit + analyse (volumetric, ~4588 events per batch)

- Pairs attempted: 40, wall time 14.05 s
- Completed: **30**, end-to-end latency median 2943.3 ms, p95 7237.7 ms, max 8908.9 ms
- Engine verdicts: {'attack': 30}
- Rejected by API rate limiter (HTTP 429): **10**  (expected once the 30/min per-user limit is reached)
- Other failures: 0 []

The server stayed responsive throughout; rate-limited calls fail fast with 429 instead of queuing work, which is the intended safe-failure behaviour.
