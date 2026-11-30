"""Detection engine tests (Member 2). Pure engine tests: no server or database needed."""
import ipaddress
import re
import time

import pytest

from app import engine_adapter
from app.detection import detector, generator, mitigation, model

P = {"window_seconds": 5, "rps_suspicious": 50, "rps_attack": 150, "per_source_rps_limit": 30, "min_events": 20}
PATH_RE = re.compile(r"^/[A-Za-z0-9\-._~%/]*$")
ALLOWED = {
    "classification": {"normal", "suspicious", "attack"},
    "severity": {"none", "low", "medium", "high", "critical"},
    "recommended_action": {"allow", "throttle", "block"},
}
EXPECTED = {  # scenario -> (classification, allowed actions)
    "normal": ("normal", {"allow"}),
    "volumetric": ("attack", {"block"}),
    "http_flood": ("attack", {"block"}),
    "ramp": ("attack", {"block"}),
    "mixed": ("attack", {"block"}),
    "elevated": ("suspicious", {"throttle"}),
    "single_source": ("suspicious", {"throttle"}),
    "burst": ("suspicious", {"throttle"}),
    "low_rate_app": ("suspicious", {"throttle"}),
}


def run(scenario, seed=7, params=P):
    events, truth = generator.generate(scenario, seed=seed)
    return engine_adapter.analyze(events, params), events, truth


# ---------- contract with the backend (Member 1) and dashboard (Member 3)
def test_output_contract():
    out, _, _ = run("http_flood")
    for key, allowed in ALLOWED.items():
        assert out[key] in allowed
    assert 0 <= out["confidence"] <= 1
    assert all(set(r) == {"name", "observed", "threshold", "triggered"} for r in out["rules"])
    assert out["reasons"] and all(isinstance(x, str) for x in out["reasons"])
    # dashboard prints metric values directly, so they must be flat scalars
    assert all(v is None or isinstance(v, (int, float, str)) for v in out["metrics"].values())
    for k in ("peak_rps", "detection_delay_ms", "top_source", "event_count"):
        assert k in out["metrics"]
    names = [r["name"] for r in out["rules"]]
    assert names[:3] == ["global_rps_attack", "global_rps_suspicious", "per_source_rps_limit"]


# ---------- T1: normal vs attack scenarios
@pytest.mark.parametrize("scenario", sorted(EXPECTED))
@pytest.mark.parametrize("seed", [11, 22, 33])
def test_scenarios_classified_correctly(scenario, seed):
    out, _, _ = run(scenario, seed)
    cls, actions = EXPECTED[scenario]
    assert out["classification"] == cls, out["reasons"]
    assert out["recommended_action"] in actions


def test_attack_severity_scales_with_rate():
    ev_hi, _ = generator.generate("volumetric", seed=1, rps=500)
    ev_lo, _ = generator.generate("volumetric", seed=1, rps=170)
    assert engine_adapter.analyze(ev_hi, P)["severity"] == "critical"
    assert engine_adapter.analyze(ev_lo, P)["severity"] == "high"


def test_reasons_explain_triggered_rules():
    out, _, _ = run("single_source")
    triggered = [r["name"] for r in out["rules"] if r["triggered"]]
    assert "per_source_rps_limit" in triggered
    assert any("per-source limit" in r for r in out["reasons"])
    assert out["metrics"]["attack_type"] == "single_source_abuse"


# ---------- T2: detection delay
def test_detection_delay_is_bounded_for_mixed_attack():
    for seed in range(5):
        out, _, truth = run("mixed", seed)
        delay = out["metrics"]["detection_delay_ms"] - truth["attack_start_ms"]
        assert 0 <= delay <= P["window_seconds"] * 1000


# ---------- T3: false alarms on normal traffic
def test_no_false_alarms_on_normal_traffic():
    alarms = sum(run("normal", s)[0]["classification"] != "normal" for s in range(100, 160))
    assert alarms == 0


def test_raised_thresholds_make_attack_normal():
    events, _ = generator.generate("volumetric", seed=3, rps=400)
    out = engine_adapter.analyze(events, {**P, "rps_suspicious": 90000, "rps_attack": 100000})
    assert out["classification"] == "normal"


def test_too_few_events_not_classified():
    events, _ = generator.generate("http_flood", seed=1)
    out = engine_adapter.analyze(events[:10], P)
    assert out["classification"] == "normal" and "min_events" in out["reasons"][0]


# ---------- T4: mitigation / rate-limit effectiveness
def test_block_brings_peak_below_attack_threshold():
    out, _, _ = run("volumetric", 5)
    m = out["metrics"]
    assert out["recommended_action"] == "block"
    assert m["peak_rps"] >= P["rps_attack"]
    assert m["post_mitigation_peak_rps"] <= P["rps_suspicious"] * 1.25
    assert m["mitigation_drop_pct"] > 50


def test_block_cuts_off_abusive_sources():
    out, _, _ = run("http_flood", 5)
    assert out["metrics"]["mitigation_blocked_sources"] >= 1


def test_throttle_limits_burst_without_blocking():
    out, _, _ = run("burst", 5)
    m = out["metrics"]
    assert out["recommended_action"] == "throttle" and m["mitigation_blocked_sources"] == 0
    assert m["mitigation_requests_dropped"] > 0


def test_allow_drops_nothing():
    events, _ = generator.generate("normal", seed=4)
    src = {e["source_ip"]: 1.0 for e in events}
    sim = mitigation.simulate(events, "allow", P, src)
    assert sim["mitigation_requests_dropped"] == 0


# ---------- T5 (engine side): performance on the largest allowed batch
def test_max_batch_analyzed_quickly():
    events, _ = generator.generate("volumetric", seed=2, rps=600, dur=8)
    assert len(events) >= 4000
    engine_adapter.analyze(events, P)  # warm-up (loads model)
    t0 = time.perf_counter()
    engine_adapter.analyze(events, P)
    assert time.perf_counter() - t0 < 1.0


# ---------- generator safety: output must pass the backend's own validation rules
@pytest.mark.parametrize("scenario", sorted(generator.SCENARIOS))
def test_generator_output_is_safe_and_valid(scenario):
    events, truth = generator.generate(scenario, seed=9)
    assert 1 <= len(events) <= 5000 and truth["label"] in ALLOWED["classification"]
    for e in events:
        assert ipaddress.ip_address(e["source_ip"]).is_private
        assert PATH_RE.match(e["path"]) and 0 <= e["offset_ms"] <= 3_600_000
        assert e["method"] in {"GET", "POST"} and 100 <= e["status"] <= 599


def test_generator_is_deterministic():
    assert generator.generate("ramp", seed=42) == generator.generate("ramp", seed=42)
    with pytest.raises(ValueError):
        generator.generate("nope")


# ---------- ML model behaviour and fallbacks
def test_model_outputs_probabilities():
    out, _, _ = run("http_flood")
    ml = [r for r in out["rules"] if r["name"] == "ml_classifier"]
    assert ml and ml[0]["triggered"]
    assert out["metrics"]["ml_prediction"] == "attack" and out["metrics"]["ml_p_attack"] >= 0.8


def test_rules_only_fallback_without_sklearn(monkeypatch):
    monkeypatch.setattr(model, "available", lambda: False)
    out, _, _ = run("volumetric")
    assert out["classification"] == "attack"
    assert any("rules only" in r for r in out["reasons"])
    assert out["metrics"]["ml_prediction"] == "unavailable"


def test_model_retrains_when_file_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(model, "MODEL_PATH", str(tmp_path / "m.joblib"))
    monkeypatch.setattr(model, "_bundle", None)
    assert model.get() is not None and (tmp_path / "m.joblib").exists()


def test_ml_cannot_hide_threshold_breach(monkeypatch):
    events, _ = generator.generate("volumetric", seed=1, rps=300)
    monkeypatch.setattr(model, "predict", lambda v: {"label": "normal", "proba": {"normal": 1.0, "suspicious": 0.0, "attack": 0.0},
                                                    "anomaly_score": 0.2, "is_outlier": False, "top_features": ["x"]})
    assert detector.analyze(events, P)["classification"] == "attack"


def test_model_catches_low_rate_attack_that_rules_miss(monkeypatch):
    events, _ = generator.generate("low_rate_app", seed=21, rps=25, sources=6)
    hybrid = detector.analyze(events, P)
    monkeypatch.setattr(model, "available", lambda: False)
    rules_only = detector.analyze(events, P)
    assert rules_only["classification"] == "normal"
    assert hybrid["classification"] == "suspicious"
    assert hybrid["reasons"][0].startswith("Trained model")


def test_block_spares_clients_active_before_the_flood():
    events, truth = generator.generate("mixed", seed=8)
    out = engine_adapter.analyze(events, P)
    assert out["recommended_action"] == "block" and out["metrics"]["mitigation_trusted_sources"] > 0
    from app.detection import metrics as mx
    m = mx.compute(events, P["window_seconds"])
    trusted = mitigation.trusted_sources(events, out["metrics"]["detection_delay_ms"], P["window_seconds"])
    sim = mitigation.simulate(events, "block", P, m["src_peaks"], return_passed=True, trusted=trusted)
    early = [e for e in events if e["offset_ms"] < truth["attack_start_ms"]]
    passed_ids = {id(e) for e in sim["passed_events"]}
    assert sum(id(e) in passed_ids for e in early) / len(early) > 0.95
