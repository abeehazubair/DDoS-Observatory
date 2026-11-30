"""Evaluation harness for T1-T5 (Member 2).

    cd backend
    python scripts/evaluate.py

Runs the detection engine directly on freshly generated synthetic batches (seeds disjoint
from the training seeds) and writes evidence to backend/evaluation/:
  results.md     - tables ready to paste into the report
  results.json   - raw numbers
  *.png          - charts (only if matplotlib is installed)
"""
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.detection import detector, generator, metrics, mitigation, model  # noqa: E402

P = {"window_seconds": 5, "rps_suspicious": 50, "rps_attack": 150, "per_source_rps_limit": 30, "min_events": 20}
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "evaluation")
EVAL_SEED = 9_000_000          # training uses seeds < 2_000_000
N = 40                         # batches per scenario


def analyze(events, ml=True):
    if ml:
        return detector.analyze(events, P)
    real = model.available
    model.available = lambda: False
    try:
        return detector.analyze(events, P)
    finally:
        model.available = real


def pct(x):
    return f"{100 * x:.1f}%"


def is_legit_ip(ip):
    """Generator gives normal clients indexes < 5000 and attackers >= 5000 (see generator.py)."""
    _, b, c, d = (int(x) for x in ip.split("."))
    return b * 65536 + c * 256 + d < 5000


def t1():
    rows = []
    for si, sc in enumerate(generator.SCENARIOS):
        res = {"hybrid": 0, "rules": 0}
        conf, sev, act, lat = [], {}, {}, []
        for k in range(N):
            events, truth = generator.generate(sc, seed=EVAL_SEED + si * 1000 + k)
            t0 = time.perf_counter()
            h = analyze(events)
            lat.append((time.perf_counter() - t0) * 1000)
            r = analyze(events, ml=False)
            res["hybrid"] += h["classification"] == truth["label"]
            res["rules"] += r["classification"] == truth["label"]
            conf.append(h["confidence"])
            sev[h["severity"]] = sev.get(h["severity"], 0) + 1
            act[h["recommended_action"]] = act.get(h["recommended_action"], 0) + 1
        rows.append({"scenario": sc, "expected": truth["label"], "batches": N,
                     "hybrid_accuracy": res["hybrid"] / N, "rules_only_accuracy": res["rules"] / N,
                     "mean_confidence": round(statistics.mean(conf), 2), "severities": sev, "actions": act,
                     "mean_latency_ms": round(statistics.mean(lat), 1),
                     "held_out_of_training": sc not in generator.TRAINING_SCENARIOS})
    return rows


def t2():
    """Detection delay: time from attack onset to the first sliding window over threshold."""
    out = {}
    for sc in ("mixed", "burst", "single_source"):
        delays, missed = [], 0
        for k in range(N):
            events, truth = generator.generate(sc, seed=EVAL_SEED + 50_000 + k)
            offs = sorted(e["offset_ms"] for e in events)
            if sc == "single_source":   # measured on the attacker's own traffic
                m = metrics.compute(events, P["window_seconds"])
                src = sorted(e["offset_ms"] for e in events if e["source_ip"] == m["top_source"])
                hit = metrics.first_breach_ms(src, P["window_seconds"], P["per_source_rps_limit"])
            elif sc == "burst":         # 1-second bucket breach
                hit = next((i * 1000 + 999 for i, c in enumerate(metrics.per_second_counts(offs))
                            if c >= P["rps_suspicious"] and i * 1000 >= truth["attack_start_ms"]), None)
            else:
                hit = metrics.first_breach_ms(offs, P["window_seconds"], P["rps_suspicious"])
            if hit is None:
                missed += 1
            else:
                delays.append(max(0, hit - truth["attack_start_ms"]))
        delays.sort()
        out[sc] = {"batches": N, "missed": missed, "min_ms": delays[0], "median_ms": statistics.median(delays),
                   "p95_ms": delays[int(0.95 * (len(delays) - 1))], "max_ms": delays[-1]}
    return out


def t3():
    """False alarms on normal traffic across low, medium and busy (near-threshold) rates."""
    bands = {"low (0.5-10 rps)": (0.5, 10), "medium (10-30 rps)": (10, 30), "busy (30-42 rps)": (30, 42)}
    out = {}
    for name, (lo, hi) in bands.items():
        fa_h = fa_r = 0
        n = 100
        for k in range(n):
            import random
            r = random.Random(EVAL_SEED + 70_000 + k)
            events, _ = generator.generate("normal", seed=EVAL_SEED + 80_000 + k + int(lo * 1000), rps=r.uniform(lo, hi))
            fa_h += analyze(events)["classification"] != "normal"
            fa_r += analyze(events, ml=False)["classification"] != "normal"
        out[name] = {"batches": n, "hybrid_false_alarms": fa_h, "rules_only_false_alarms": fa_r}
    fc = sum(analyze(generator.generate("flash_crowd", seed=EVAL_SEED + 90_000 + k)[0])["classification"] != "normal"
             for k in range(N))
    out["flash crowd (legit spike, 60-120 rps)"] = {"batches": N, "hybrid_false_alarms": fc, "rules_only_false_alarms": None}
    return out


def t4():
    """Mitigation effectiveness: peak rate before/after, attacker vs legitimate traffic dropped."""
    out = {}
    for sc in ("volumetric", "http_flood", "ramp", "mixed", "elevated", "single_source", "burst", "low_rate_app", "normal"):
        rows = []
        for k in range(20):
            events, _ = generator.generate(sc, seed=EVAL_SEED + 100_000 + k)
            res = analyze(events)
            m = metrics.compute(events, P["window_seconds"])
            breach = metrics.first_breach_ms(m["offsets"], P["window_seconds"], P["rps_suspicious"])
            trusted = mitigation.trusted_sources(events, breach, P["window_seconds"]) if res["recommended_action"] != "allow" else frozenset()
            sim = mitigation.simulate(events, res["recommended_action"], P, m["src_peaks"], return_passed=True, trusted=trusted)
            passed = sim["passed_events"]
            legit = [e for e in events if is_legit_ip(e["source_ip"])]
            bad = [e for e in events if not is_legit_ip(e["source_ip"])]
            legit_pass = sum(1 for e in passed if is_legit_ip(e["source_ip"]))
            bad_pass = len(passed) - legit_pass
            rows.append({
                "action": res["recommended_action"], "peak_before": m["peak_rps"], "peak_after": sim["post_mitigation_peak_rps"],
                "attack_dropped": (1 - bad_pass / len(bad)) if bad else None,
                "legit_dropped": (1 - legit_pass / len(legit)) if legit else None,
            })
        ad = [r["attack_dropped"] for r in rows if r["attack_dropped"] is not None]
        ld = [r["legit_dropped"] for r in rows if r["legit_dropped"] is not None]
        out[sc] = {"action": max(set(r["action"] for r in rows), key=[r["action"] for r in rows].count),
                   "mean_peak_before": round(statistics.mean(r["peak_before"] for r in rows), 1),
                   "mean_peak_after": round(statistics.mean(r["peak_after"] for r in rows), 1),
                   "attack_traffic_dropped": round(statistics.mean(ad), 3) if ad else None,
                   "legit_traffic_dropped": round(statistics.mean(ld), 3) if ld else None}
    return out


def t5_engine():
    """Engine-side throughput on the largest batches the API accepts (5000 events)."""
    sizes = {}
    for n_target, rps in ((500, 100), (2000, 400), (4700, 600)):
        events, _ = generator.generate("volumetric", seed=EVAL_SEED + 200_000, rps=rps, dur=max(2, n_target // rps))
        detector.analyze(events, P)
        ts = []
        for _ in range(10):
            t0 = time.perf_counter()
            detector.analyze(events, P)
            ts.append(time.perf_counter() - t0)
        med = statistics.median(ts)
        sizes[len(events)] = {"median_ms": round(med * 1000, 1), "events_per_second": int(len(events) / med)}
    return sizes


def write_md(r):
    L = ["# Detection engine evaluation (Member 2)", "",
         f"Generated by `scripts/evaluate.py` on {time.strftime('%Y-%m-%d %H:%M')}. Engine: hybrid rules + Random Forest + Isolation Forest. "
         f"Thresholds: suspicious {P['rps_suspicious']} rps, attack {P['rps_attack']} rps, per-source {P['per_source_rps_limit']} rps, "
         f"{P['window_seconds']} s window. All batches use seeds never seen in training.", "",
         "## T1 - Normal vs attack scenarios", "",
         "| Scenario | Expected | Batches | Hybrid accuracy | Rules-only accuracy | Mean confidence | Severities | Actions | Mean latency |",
         "|---|---|---|---|---|---|---|---|---|"]
    for x in r["t1"]:
        name = x["scenario"] + (" *(not in training)*" if x["held_out_of_training"] else "")
        L.append(f"| {name} | {x['expected']} | {x['batches']} | {pct(x['hybrid_accuracy'])} | {pct(x['rules_only_accuracy'])} | "
                 f"{x['mean_confidence']} | {x['severities']} | {x['actions']} | {x['mean_latency_ms']} ms |")
    L += ["", "## T2 - Detection delay (ms after attack onset, in traffic time)", "",
          "| Scenario | Batches | Missed | Min | Median | 95th pct | Max |", "|---|---|---|---|---|---|---|"]
    for k, v in r["t2"].items():
        L.append(f"| {k} | {v['batches']} | {v['missed']} | {v['min_ms']} | {v['median_ms']} | {v['p95_ms']} | {v['max_ms']} |")
    L += ["", "## T3 - False alarms on normal traffic", "",
          "| Traffic | Batches | Hybrid false alarms | Rules-only false alarms |", "|---|---|---|---|"]
    for k, v in r["t3"].items():
        ro = "-" if v["rules_only_false_alarms"] is None else v["rules_only_false_alarms"]
        L.append(f"| {k} | {v['batches']} | {v['hybrid_false_alarms']} | {ro} |")
    L += ["", "## T4 - Mitigation / rate-limit effectiveness (simulated)", "",
          "| Scenario | Action | Peak rps before | Peak rps after | Attack traffic dropped | Legitimate traffic dropped |",
          "|---|---|---|---|---|---|"]
    for k, v in r["t4"].items():
        f = lambda z: "-" if z is None else pct(z)
        L.append(f"| {k} | {v['action']} | {v['mean_peak_before']} | {v['mean_peak_after']} | {f(v['attack_traffic_dropped'])} | {f(v['legit_traffic_dropped'])} |")
    L += ["", "## T5 - Engine throughput (single process, this machine)", "",
          "| Events in batch | Median analysis time | Events / second |", "|---|---|---|"]
    for k, v in r["t5_engine"].items():
        L.append(f"| {k} | {v['median_ms']} ms | {v['events_per_second']:,} |")
    L += ["", "For end-to-end API load evidence run `scripts/load_test.py` against the running backend.", ""]
    return "\n".join(L)


def charts(r):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    files = []
    names = [x["scenario"] for x in r["t1"]]
    fig, ax = plt.subplots(figsize=(9, 3.6))
    xs = range(len(names))
    ax.bar([i - 0.2 for i in xs], [100 * x["rules_only_accuracy"] for x in r["t1"]], 0.4, label="Rules only", color="#9ca3af")
    ax.bar([i + 0.2 for i in xs], [100 * x["hybrid_accuracy"] for x in r["t1"]], 0.4, label="Hybrid (rules + ML)", color="#2563eb")
    ax.set_xticks(list(xs), names, rotation=30, ha="right")
    ax.set_ylabel("Correct verdicts (%)")
    ax.set_title("T1: accuracy per scenario", loc="left")
    ax.legend(frameon=False, ncol=2, loc="lower right", bbox_to_anchor=(1, 1.0))
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    p = os.path.join(OUT, "t1_accuracy.png")
    fig.savefig(p, dpi=150)
    files.append(p)
    t4 = {k: v for k, v in r["t4"].items() if k != "normal"}
    fig, ax = plt.subplots(figsize=(9, 3.6))
    xs = range(len(t4))
    ax.bar([i - 0.2 for i in xs], [v["mean_peak_before"] for v in t4.values()], 0.4, label="Before", color="#dc2626")
    ax.bar([i + 0.2 for i in xs], [v["mean_peak_after"] for v in t4.values()], 0.4, label="After mitigation", color="#16a34a")
    ax.axhline(P["rps_attack"], ls="--", color="#6b7280", lw=1)
    ax.text(len(t4) - 0.5, P["rps_attack"] + 8, "attack threshold", ha="right", fontsize=8, color="#6b7280")
    ax.set_xticks(list(xs), list(t4), rotation=30, ha="right")
    ax.set_ylabel("Peak req/s (5 s window)")
    ax.set_title("T4: peak rate before vs after simulated mitigation", loc="left")
    ax.legend(frameon=False, ncol=2, loc="lower right", bbox_to_anchor=(1, 1.0))
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    p = os.path.join(OUT, "t4_mitigation.png")
    fig.savefig(p, dpi=150)
    files.append(p)
    return files


def main():
    os.makedirs(OUT, exist_ok=True)
    if not model.available():
        print("WARNING: scikit-learn not installed; 'hybrid' columns will equal rules-only.")
    model.get()
    t0 = time.perf_counter()
    r = {"t1": t1(), "t2": t2(), "t3": t3(), "t4": t4(), "t5_engine": t5_engine()}
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(r, f, indent=1, default=str)
    md = write_md(r)
    with open(os.path.join(OUT, "results.md"), "w") as f:
        f.write(md)
    files = charts(r)
    print(md)
    print(f"\nWrote {OUT}/results.md, results.json {' '.join(os.path.basename(x) for x in files)} in {time.perf_counter() - t0:.0f}s")


if __name__ == "__main__":
    main()
