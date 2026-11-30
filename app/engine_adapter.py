"""
Detection-engine hook (contract owned by Member 1, engine by Member 2).

analyze(events, params) -> dict with keys:
  classification: "normal" | "suspicious" | "attack"
  severity:       "none" | "low" | "medium" | "high" | "critical"
  confidence:     float 0..1
  recommended_action: "allow" | "throttle" | "block"
  rules:   list[{"name","observed","threshold","triggered"(bool)}]
  reasons: list[str]            # human-readable; reasons[0] is used as the alert message
  metrics: dict                 # flat, JSON-serializable (peak_rps, detection_delay_ms, ...)

The real engine lives in app/detection/ (hybrid: threshold rules + trained Random Forest
classifier + Isolation Forest anomaly detector + mitigation simulation).
"""
from .detection import detector, model

ENGINE_NAME = "hybrid-rf-iforest" if model.available() else "hybrid-rules-only"
ENGINE_VERSION = "1.0.0"


def analyze(events: list[dict], params: dict) -> dict:
    return detector.analyze(events, params)
