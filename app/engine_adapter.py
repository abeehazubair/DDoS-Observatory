"""
Detection-engine hook.

Member 2 owns the real engine. Replace the body of `analyze()` (keep the signature and the
returned keys) and the backend/API/DB keep working unchanged.

analyze(events, params) -> dict with keys:
  classification: "normal" | "suspicious" | "attack"
  severity:       "none" | "low" | "medium" | "high" | "critical"
  confidence:     float 0..1
  recommended_action: "allow" | "throttle" | "block"
  rules:   list[{"name","observed","threshold","triggered"(bool)}]
  reasons: list[str]            # human-readable, one per triggered rule
  metrics: dict                 # peak_rps, distinct_sources, ... (JSON-serializable)
"""
from collections import defaultdict

ENGINE_NAME = "placeholder-threshold"
ENGINE_VERSION = "0.1.0"


def _peak_rps(offsets, window_s):
    w = window_s * 1000
    best, lo = 0, 0
    for hi, t in enumerate(offsets):
        while t - offsets[lo] >= w:
            lo += 1
        best = max(best, hi - lo + 1)
    return best / window_s


def _first_breach_ms(offsets, window_s, rps):
    need, w, lo = rps * window_s, window_s * 1000, 0
    for hi, t in enumerate(offsets):
        while t - offsets[lo] >= w:
            lo += 1
        if hi - lo + 1 >= need:
            return t
    return None


def analyze(events: list[dict], params: dict) -> dict:
    w = params["window_seconds"]
    offsets = sorted(e["offset_ms"] for e in events)
    by_src = defaultdict(list)
    for e in events:
        by_src[e["source_ip"]].append(e["offset_ms"])
    peak = _peak_rps(offsets, w)
    top_src, top_offsets = max(by_src.items(), key=lambda kv: len(kv[1]))
    top_peak = _peak_rps(sorted(top_offsets), w)
    metrics = {
        "event_count": len(events), "distinct_sources": len(by_src), "peak_rps": round(peak, 2),
        "top_source": top_src, "top_source_peak_rps": round(top_peak, 2), "window_seconds": w,
        "detection_delay_ms": _first_breach_ms(offsets, w, params["rps_suspicious"]),
    }
    enough = len(events) >= params["min_events"]
    attack = enough and peak >= params["rps_attack"]
    susp = enough and peak >= params["rps_suspicious"] and not attack
    per_src = enough and top_peak >= params["per_source_rps_limit"]
    rules = [
        {"name": "global_rps_attack", "observed": round(peak, 2), "threshold": params["rps_attack"], "triggered": attack},
        {"name": "global_rps_suspicious", "observed": round(peak, 2), "threshold": params["rps_suspicious"], "triggered": susp},
        {"name": "per_source_rps_limit", "observed": round(top_peak, 2), "threshold": params["per_source_rps_limit"], "triggered": per_src},
    ]
    reasons = []
    if not enough:
        reasons.append(f"Only {len(events)} events; below min_events={params['min_events']}, no detection applied.")
    if attack:
        reasons.append(f"Peak {peak:.1f} req/s over a {w}s sliding window is at or above the attack threshold of {params['rps_attack']}.")
    if susp:
        reasons.append(f"Peak {peak:.1f} req/s over a {w}s sliding window is at or above the suspicious threshold of {params['rps_suspicious']}.")
    if per_src:
        reasons.append(f"Source {top_src} peaked at {top_peak:.1f} req/s, at or above the per-source limit of {params['per_source_rps_limit']}.")
    if attack:
        cls, sev, act = "attack", ("critical" if peak >= 2 * params["rps_attack"] else "high"), "block"
        ratio = peak / params["rps_attack"]
    elif susp or per_src:
        cls, sev, act = "suspicious", "medium", "throttle"
        ratio = peak / params["rps_suspicious"] if susp else top_peak / params["per_source_rps_limit"]
    else:
        cls, sev, act = "normal", "none", "allow"
        ratio = None
        reasons.append(f"Peak {peak:.1f} req/s is below the suspicious threshold of {params['rps_suspicious']}; no rule triggered.")
    conf = round(min(0.99, 0.6 + 0.2 * (ratio - 1)), 2) if ratio else round(max(0.5, min(0.99, 1 - peak / params["rps_suspicious"] * 0.5)), 2)
    return {"classification": cls, "severity": sev, "confidence": conf, "recommended_action": act,
            "rules": rules, "reasons": reasons, "metrics": metrics}
