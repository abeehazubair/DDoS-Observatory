"""Hybrid detector (Member 2): explainable rules + trained ML models.

Decision policy
---------------
1. Rules give a level: attack if the global attack threshold is crossed; suspicious if any
   other rule fires (global suspicious, per-source limit, app-layer concentration, burst).
2. The Random Forest gives a level when it is confident (p >= 0.60). On its own it can raise
   a verdict to "suspicious"; it can raise it to "attack" only with p >= 0.80.
3. The Isolation Forest can raise a verdict to suspicious/low ("monitor") when traffic
   is unlike any normal training traffic AND the rate is at least half the suspicious
   threshold (so very quiet traffic is never flagged).
4. Final verdict = the higher of the rule level and the ML level, so ML can catch what rules
   miss but can never hide a threshold breach.
"""
from . import features, metrics, mitigation, model

LEVELS = ["normal", "suspicious", "attack"]
ML_MIN_P = 0.60
ML_ATTACK_P = 0.80
BURST_Z = 6.0
PATH_SHARE = 0.6


def _attack_type(m, hit):
    global_hit = hit.get("global_rps_attack") or hit.get("global_rps_suspicious")
    if hit.get("per_source_rps_limit") and not global_hit:
        return "single_source_abuse"
    if hit.get("burst_spike") and not global_hit:
        return "short_burst"
    if m["top_path_share"] >= PATH_SHARE and (m["distinct_sources"] <= 10 or m["post_share"] >= 0.5):
        return "application_layer_flood"
    if m["top_source_share"] >= 0.5:
        return "single_source_abuse"
    if m["distinct_sources"] >= 20:
        return "distributed_volumetric"
    return "rate_anomaly"


def analyze(events: list[dict], params: dict) -> dict:
    w = params["window_seconds"]
    m = metrics.compute(events, w)
    s, a, lim = params["rps_suspicious"], params["rps_attack"], params["per_source_rps_limit"]
    enough = m["event_count"] >= params["min_events"]

    # ---- rules ---------------------------------------------------------------------
    hit = {
        "global_rps_attack": enough and m["peak_rps"] >= a,
        "per_source_rps_limit": enough and m["top_source_peak_rps"] >= lim,
        "app_layer_concentration": enough and m["top_path_share"] >= PATH_SHARE and m["top_path_peak_rps"] >= s,
        "burst_spike": enough and m["max_1s_requests"] >= s and m["burst_zscore"] >= BURST_Z,
    }
    hit["global_rps_suspicious"] = enough and m["peak_rps"] >= s and not hit["global_rps_attack"]
    rule_level = 2 if hit["global_rps_attack"] else 1 if any(hit.values()) else 0

    # ---- ML ------------------------------------------------------------------------
    ml = None
    ml_level, anomaly_flag = 0, False
    if enough and model.available():
        ml = model.predict(features.vector(m, params))
        p = ml["proba"][ml["label"]]
        if ml["label"] == "attack" and p >= ML_ATTACK_P:
            ml_level = 2
        elif ml["label"] != "normal" and p >= ML_MIN_P:
            ml_level = 1
        anomaly_flag = ml["is_outlier"] and m["peak_rps"] >= 0.5 * s
    level = max(rule_level, ml_level, 1 if anomaly_flag else 0)
    cls = LEVELS[level]

    # ---- severity / action / confidence --------------------------------------------
    if cls == "attack":
        sev = "critical" if m["peak_rps"] >= 2 * a else "high"
        act = "block"
    elif cls == "suspicious":
        strong = rule_level >= 1 or ml_level >= 1
        sev, act = ("medium", "throttle") if strong else ("low", "allow")
    else:
        sev, act = "none", "allow"

    if cls == "attack":
        rule_conf = min(0.99, 0.6 + 0.2 * (m["peak_rps"] / a - 1)) if hit["global_rps_attack"] else 0.6
    elif cls == "suspicious":
        rule_conf = 0.7 if rule_level else 0.55
    else:
        rule_conf = max(0.5, min(0.99, 1 - m["peak_rps"] / s * 0.5))
    conf = round((rule_conf + ml["proba"][cls]) / 2, 2) if ml else round(rule_conf, 2)

    # ---- explanations (most important first: reasons[0] becomes the alert text) ----
    reasons = []
    if not enough:
        reasons.append(f"Only {m['event_count']} events; below min_events={params['min_events']}, no detection applied.")
    if hit["global_rps_attack"]:
        reasons.append(f"Peak {m['peak_rps']:.1f} req/s over a {w}s sliding window is at or above the attack threshold of {a}.")
    if hit["global_rps_suspicious"]:
        reasons.append(f"Peak {m['peak_rps']:.1f} req/s over a {w}s sliding window is at or above the suspicious threshold of {s}.")
    if hit["per_source_rps_limit"]:
        reasons.append(f"Source {m['top_source']} peaked at {m['top_source_peak_rps']:.1f} req/s, at or above the per-source limit of {lim}.")
    if hit["app_layer_concentration"]:
        reasons.append(f"{m['top_path_share']:.0%} of requests targeted {m['top_path']} (peak {m['top_path_peak_rps']:.1f} req/s): application-layer flood pattern.")
    if hit["burst_spike"]:
        reasons.append(f"A single second carried {m['max_1s_requests']} requests versus a baseline of {m['baseline_1s_median']:.0f}/s (robust z = {m['burst_zscore']:.1f}).")
    if ml:
        p = ml["proba"][ml["label"]]
        drivers = ", ".join(ml["top_features"])
        if ml_level > rule_level:
            reasons.insert(0, f"Trained model classified this traffic as {ml['label']} (p={p:.2f}) although no threshold rule escalated it; main signals: {drivers}.")
        else:
            reasons.append(f"Trained model: {ml['label']} (p={p:.2f}); main signals: {drivers}.")
        if anomaly_flag:
            reasons.append(f"Anomaly detector: traffic is unlike normal training traffic (score {ml['anomaly_score']:.3f} < 0).")
    elif enough:
        reasons.append("ML model unavailable (scikit-learn not installed); decision made by rules only.")
    if cls == "normal" and enough:
        reasons.insert(0, f"Peak {m['peak_rps']:.1f} req/s is below the suspicious threshold of {s}; no rule triggered.")

    # ---- mitigation simulation -----------------------------------------------------
    breach = metrics.first_breach_ms(m["offsets"], w, s)
    trusted = mitigation.trusted_sources(events, breach, w) if act != "allow" else frozenset()
    mit = mitigation.simulate(events, act, params, m["src_peaks"], trusted=trusted)

    rules = [
        {"name": "global_rps_attack", "observed": m["peak_rps"], "threshold": a, "triggered": hit["global_rps_attack"]},
        {"name": "global_rps_suspicious", "observed": m["peak_rps"], "threshold": s, "triggered": hit["global_rps_suspicious"]},
        {"name": "per_source_rps_limit", "observed": m["top_source_peak_rps"], "threshold": lim, "triggered": hit["per_source_rps_limit"]},
        {"name": "app_layer_concentration", "observed": m["top_path_peak_rps"], "threshold": s, "triggered": hit["app_layer_concentration"]},
        {"name": "burst_spike", "observed": m["max_1s_requests"], "threshold": s, "triggered": hit["burst_spike"]},
    ]
    if ml:
        rules.append({"name": "ml_classifier", "observed": f"{ml['label']} p={ml['proba'][ml['label']]:.2f}",
                      "threshold": f"p>={ML_MIN_P}", "triggered": ml_level > 0})
        rules.append({"name": "ml_anomaly", "observed": ml["anomaly_score"], "threshold": 0, "triggered": anomaly_flag})

    out_metrics = {k: v for k, v in m.items() if k not in ("offsets", "src_peaks")}
    out_metrics.update({
        "window_seconds": w,
        "detection_delay_ms": breach,
        "attack_type": _attack_type(m, hit) if cls != "normal" else "none",
        "ml_prediction": ml["label"] if ml else "unavailable",
        "ml_p_attack": ml["proba"]["attack"] if ml else None,
        "ml_p_suspicious": ml["proba"]["suspicious"] if ml else None,
        "ml_anomaly_score": ml["anomaly_score"] if ml else None,
        **mit,
    })
    return {"classification": cls, "severity": sev, "confidence": conf, "recommended_action": act,
            "rules": rules, "reasons": reasons, "metrics": out_metrics}
