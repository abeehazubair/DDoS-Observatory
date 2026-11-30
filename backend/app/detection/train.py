"""Train the models and report held-out accuracy.

    cd backend
    python -m app.detection.train            # trains, saves app/detection/model.joblib

Training and test batches use disjoint random seeds, so the test score measures
generalisation to traffic the model has never seen.
"""
import time

from . import model


def main():
    if not model.available():
        raise SystemExit("scikit-learn is not installed: pip install scikit-learn")
    from sklearn.metrics import classification_report, confusion_matrix

    t0 = time.perf_counter()
    bundle = model.train(per_scenario=150, seed=0, save=True)
    took = time.perf_counter() - t0
    print(f"Trained on {bundle['trained_on']} synthetic batches in {took:.1f}s (CPU) -> {model.MODEL_PATH}")

    X, y, _ = model.build_dataset(per_scenario=60, seed=1)   # unseen seeds
    pred = bundle["clf"].predict(X)
    print("\nHeld-out test set (Random Forest):")
    print(classification_report(y, pred, labels=model.CLASSES, digits=3))
    print("Confusion matrix (rows = truth, cols = predicted):", model.CLASSES)
    print(confusion_matrix(y, pred, labels=model.CLASSES))
    imp = sorted(zip(bundle["features"], bundle["clf"].feature_importances_), key=lambda kv: -kv[1])
    print("\nFeature importances:")
    for name, v in imp:
        print(f"  {name:28s} {v:.3f}")


if __name__ == "__main__":
    main()
