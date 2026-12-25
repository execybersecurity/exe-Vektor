"""Reproducible training pipeline for the triage classifier.

Generates a labeled dataset from historical finding features (synthetic generator
here; swap ``load_dataset`` for your real labeled corpus), trains a gradient-boosted
classifier, evaluates it, and writes a joblib artifact that ``TriageEngine`` loads.

Run:  vektor-train --samples 20000 --out backend/vektor/ai/artifacts/triage.joblib
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path

from vektor.ai.features import FEATURE_NAMES

_DEFAULT_OUT = Path(__file__).parent / "artifacts" / "triage.joblib"


def _label(features: list[float]) -> int:
    """Ground-truth exploit label from a weighted combination + noise."""
    cvss, sev, poc, cve, facing, keyword, patch = features
    score = (
        3.4 * cvss + 1.8 * sev + 2.1 * poc + 0.6 * cve + 1.0 * facing + 1.4 * keyword - 0.3 * patch
    )
    prob = 1.0 / (1.0 + pow(2.718281828, -(score - 3.0)))
    return 1 if random.random() < prob else 0


def generate_dataset(n: int, seed: int = 1337) -> tuple[list[list[float]], list[int]]:
    random.seed(seed)
    x: list[list[float]] = []
    y: list[int] = []
    for _ in range(n):
        features = [
            random.random(),  # cvss (normalized)
            random.choice([0, 0.25, 0.5, 0.75, 1.0]),  # severity_rank
            random.choice([0.0, 1.0]),  # poc
            random.choice([0.0, 1.0]),  # has_cve
            random.choice([0.0, 1.0]),  # internet_facing
            random.choice([0.0, 1.0]),  # keyword
            random.choice([0.0, 1.0]),  # patch
        ]
        x.append(features)
        y.append(_label(features))
    return x, y


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Vektor triage classifier.")
    parser.add_argument("--samples", type=int, default=20000)
    parser.add_argument("--out", type=Path, default=_DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=1337)
    args = parser.parse_args()

    try:
        import joblib
        from sklearn.ensemble import GradientBoostingClassifier
        from sklearn.metrics import classification_report, roc_auc_score
        from sklearn.model_selection import train_test_split
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Install ML extras first:  pip install -e '.[ml]'") from exc

    print(f"Generating {args.samples} samples over features: {', '.join(FEATURE_NAMES)}")
    x, y = generate_dataset(args.samples, args.seed)
    x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.2, random_state=args.seed)

    model = GradientBoostingClassifier(n_estimators=200, max_depth=3, learning_rate=0.08)
    model.fit(x_train, y_train)

    proba = model.predict_proba(x_test)[:, 1]
    auc = roc_auc_score(y_test, proba)
    print(f"\nROC-AUC: {auc:.4f}\n")
    print(classification_report(y_test, model.predict(x_test), digits=3))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, args.out)
    print(f"Saved model → {args.out}")


if __name__ == "__main__":  # pragma: no cover
    main()
