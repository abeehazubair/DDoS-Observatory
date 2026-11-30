"""Trained models (Member 2): Random Forest classifier + Isolation Forest anomaly detector.

* RandomForestClassifier - supervised; learns normal / suspicious / attack from labelled
  synthetic batches. Its class probability is the confidence score.
* IsolationForest - unsupervised; trained on NORMAL batches only, so it flags traffic that
  does not resemble normal behaviour even if it matches no known attack scenario.

Training takes a few seconds on a laptop CPU (no GPU). The trained bundle is saved to
`model.joblib` next to this file. If the file is missing, unreadable, or was produced by a
different scikit-learn version, it is retrained automatically on first use. If scikit-learn
is not installed at all, `available()` is False and the engine runs on rules only.

Run `python -m app.detection.train` (from the backend folder) to retrain and print metrics.
"""
import os
import threading

from . import features, generator, metrics

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.joblib")
TRAIN_PARAMS = {"window_seconds": 5, "rps_suspicious": 50, "rps_attack": 150, "per_source_rps_limit": 30, "min_events": 20}
CLASSES = ["normal", "suspicious", "attack"]
MODEL_VERSION = "1"

try:
    import joblib
    import numpy as np
    import sklearn
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    _SKLEARN = True
except ImportError:  # pragma: no cover - exercised only on machines without scikit-learn
    _SKLEARN = False

_lock = threading.Lock()
_bundle = None


def available() -> bool:
    return _SKLEARN


def build_dataset(per_scenario: int = 150, seed: int = 0, scenarios=None):
    """Labelled feature matrix from synthetic batches. Seeds are disjoint per split."""
    X, y, info = [], [], []
    scenarios = scenarios or generator.TRAINING_SCENARIOS
    for si, name in enumerate(scenarios):
        for k in range(per_scenario * (3 if name == "normal" else 1)):
            s = seed * 1_000_000 + si * 10_000 + k
            events, truth = generator.generate(name, seed=s)
            m = metrics.compute(events, TRAIN_PARAMS["window_seconds"])
            X.append(features.vector(m, TRAIN_PARAMS))
            y.append(truth["label"])
            info.append(name)
    return X, y, info


def train(per_scenario: int = 150, seed: int = 0, save: bool = True) -> dict:
    X, y, _ = build_dataset(per_scenario, seed)
    X = np.asarray(X)
    clf = RandomForestClassifier(n_estimators=150, max_depth=10, min_samples_leaf=2,
                                 class_weight="balanced", random_state=42, n_jobs=1)
    clf.fit(X, y)
    normal_X = X[np.asarray(y) == "normal"]
    iso = IsolationForest(n_estimators=150, contamination=0.02, random_state=42)
    iso.fit(normal_X)
    bundle = {"clf": clf, "iso": iso, "features": features.FEATURES, "version": MODEL_VERSION,
              "sklearn": sklearn.__version__, "trained_on": len(y)}
    if save:
        try:
            joblib.dump(bundle, MODEL_PATH)
        except OSError:
            pass  # read-only install: keep the in-memory model
    return bundle


def _valid(b) -> bool:
    return (isinstance(b, dict) and b.get("version") == MODEL_VERSION
            and b.get("sklearn") == sklearn.__version__ and b.get("features") == features.FEATURES)


def get():
    """Load the model once (thread-safe); retrain if missing or incompatible."""
    global _bundle
    if not _SKLEARN:
        return None
    if _bundle is None:
        with _lock:
            if _bundle is None:
                b = None
                if os.path.exists(MODEL_PATH):
                    try:
                        b = joblib.load(MODEL_PATH)
                    except Exception:
                        b = None
                _bundle = b if _valid(b) else train()
    return _bundle


def predict(vec: list[float]) -> dict:
    """Class probabilities, anomaly verdict and the features that drove the decision."""
    b = get()
    x = np.asarray([vec])
    proba = {str(c): float(p) for c, p in zip(b["clf"].classes_, b["clf"].predict_proba(x)[0])}
    label = str(max(proba, key=proba.get))
    score = float(b["iso"].decision_function(x)[0])   # < 0 means outlier vs normal traffic
    # Explanation: global importance x how far this feature is from the normal median.
    imp = b["clf"].feature_importances_
    top = sorted(range(len(vec)), key=lambda i: -imp[i] * abs(vec[i]))[:3]
    return {
        "label": label,
        "proba": {c: round(float(proba.get(c, 0.0)), 3) for c in CLASSES},
        "anomaly_score": round(score, 3),
        "is_outlier": score < 0,
        "top_features": [features.FEATURES[i] for i in top],
    }
