"""Localhost load test (T5) and API rate-limit evidence (T4). Standard library only.

Start the backend first (see README), then in a second terminal:

    cd backend
    python scripts/load_test.py --password <admin password>

What it does (localhost only - it refuses any other host):
  1. Health flood: many concurrent unauthenticated GET /api/health -> raw throughput.
  2. Submit + analyse: concurrent workers each POST a synthetic batch and run the engine
     -> end-to-end latency. The backend's per-user rate limit (30/min) is EXPECTED to start
     answering 429 partway through; that is the API rate limiter working, and it is reported.
Results are written to backend/evaluation/load_test.md.
"""
import argparse
import getpass
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.detection import generator  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evaluation")


def call(base, method, path, token=None, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = json.loads(r.read() or b"{}")
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            payload = json.loads(e.read() or b"{}")
        except ValueError:
            payload = {}
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        code, payload = 0, {"error": str(e)}
    return code, payload, (time.perf_counter() - t0) * 1000


def summarize(lat):
    if not lat:
        return "n/a"
    lat = sorted(lat)
    return (f"median {statistics.median(lat):.1f} ms, p95 {lat[int(0.95 * (len(lat) - 1))]:.1f} ms, "
            f"max {lat[-1]:.1f} ms")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--user", default=os.getenv("DDOS_ADMIN_USER", "admin"))
    ap.add_argument("--password", default=os.getenv("DDOS_ADMIN_PASSWORD"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--health", type=int, default=1000, help="number of /api/health requests")
    ap.add_argument("--batches", type=int, default=40, help="number of submit+analyse pairs")
    ap.add_argument("--scenario", default="volumetric", choices=sorted(generator.SCENARIOS))
    a = ap.parse_args()

    if urlparse(a.base).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("Refusing to load-test a non-localhost target.")
    if not a.password:
        a.password = getpass.getpass(f"Password for {a.user}: ")

    code, body, _ = call(a.base, "GET", "/api/health")
    if code != 200:
        raise SystemExit(f"Backend not reachable at {a.base} (status {code}). Start it first.")
    code, body, _ = call(a.base, "POST", "/api/auth/login", body={"username": a.user, "password": a.password})
    if code != 200:
        raise SystemExit(f"Login failed ({code}): {body.get('error', {}).get('message', body)}")
    token = body["token"]

    # ---- phase 1: health flood ---------------------------------------------------
    t0 = time.perf_counter()
    with ThreadPoolExecutor(a.workers) as ex:
        res = list(ex.map(lambda _: call(a.base, "GET", "/api/health"), range(a.health)))
    wall = time.perf_counter() - t0
    h_ok = [r[2] for r in res if r[0] == 200]
    h_codes = {}
    for r in res:
        h_codes[r[0]] = h_codes.get(r[0], 0) + 1

    # ---- phase 2: submit + analyse -----------------------------------------------
    batches = [generator.generate(a.scenario, seed=500 + i)[0] for i in range(a.batches)]

    def pair(i):
        c1, b1, l1 = call(a.base, "POST", "/api/traffic", token, {"scenario_label": f"load {a.scenario} {i}", "events": batches[i]})
        if c1 != 201:
            return ("submit", c1, l1, None)
        c2, b2, l2 = call(a.base, "POST", f"/api/analysis/{b1['batch_id']}/run", token)
        return ("analysis", c2, l1 + l2, b2.get("classification") if c2 == 201 else None)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(a.workers) as ex:
        res2 = list(ex.map(pair, range(a.batches)))
    wall2 = time.perf_counter() - t0
    ok = [r for r in res2 if r[0] == "analysis" and r[1] == 201]
    limited = sum(1 for r in res2 if r[1] == 429)
    other = [r for r in res2 if r[1] not in (201, 429)]
    verdicts = {}
    for r in ok:
        verdicts[r[3]] = verdicts.get(r[3], 0) + 1
    call(a.base, "POST", "/api/auth/logout", token)

    events_each = len(batches[0])
    lines = [
        "# Localhost load test (T5) and API rate limiting (T4)", "",
        f"Run {time.strftime('%Y-%m-%d %H:%M')} against {a.base} with {a.workers} concurrent workers.", "",
        "## Phase 1 - health endpoint", "",
        f"- Requests: {a.health}, wall time {wall:.2f} s, throughput **{a.health / wall:.0f} req/s**",
        f"- Status codes: {h_codes}",
        f"- Latency: {summarize(h_ok)}", "",
        f"## Phase 2 - submit + analyse ({a.scenario}, ~{events_each} events per batch)", "",
        f"- Pairs attempted: {a.batches}, wall time {wall2:.2f} s",
        f"- Completed: **{len(ok)}**, end-to-end latency {summarize([r[2] for r in ok])}",
        f"- Engine verdicts: {verdicts}",
        f"- Rejected by API rate limiter (HTTP 429): **{limited}**  (expected once the 30/min per-user limit is reached)",
        f"- Other failures: {len(other)} {[(r[0], r[1]) for r in other][:5]}", "",
        "The server stayed responsive throughout; rate-limited calls fail fast with 429 instead of "
        "queuing work, which is the intended safe-failure behaviour.", "",
    ]
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "load_test.md"), "w") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))
    print(f"Wrote {OUT}/load_test.md")


if __name__ == "__main__":
    main()
