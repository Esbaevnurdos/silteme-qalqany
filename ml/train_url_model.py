"""Reproducible training and evaluation script for the URL phishing model.

Expected CSV format:
- Required columns: `url`, `label`
- Label values: 1 (phishing) or 0 (legitimate). String aliases like
  'phishing'/'bad'/'malicious' -> 1 and 'benign'/'safe'/'legitimate'/'good' -> 0
  are also accepted.

Leakage prevention:
- URLs are grouped by offline registrable domain (or hostname for IP addresses)
  BEFORE splitting into train / validation / test sets.
- StandardScaler and LogisticRegression are fit on training data ONLY.
- Decision threshold is tuned on validation data ONLY.
- Final metrics for both LogisticRegression and the rule-based baseline are
  computed on the exact same held-out test set.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.services.baselines import predict_url_baseline_from_features
from app.services.url_features import (
    FEATURE_NAMES,
    URLValidationError,
    feature_dict_to_vector,
    validate_and_parse_url,
)


def _normalize_label(val: Any) -> int:
    if isinstance(val, (int, np.integer)):
        return 1 if int(val) == 1 else 0
    s = str(val).strip().lower()
    if s in ("1", "true", "phishing", "bad", "malicious", "spam"):
        return 1
    if s in ("0", "false", "benign", "legitimate", "safe", "good", "ham"):
        return 0
    raise ValueError(f"Unsupported label value: {val!r}")


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def _tune_threshold_on_validation(y_val: np.ndarray, probs_val: np.ndarray) -> float:
    best_t = 0.50
    best_f1 = -1.0
    for t in np.linspace(0.25, 0.75, 51):
        preds = (probs_val >= t).astype(int)
        score = float(f1_score(y_val, preds, zero_division=0))
        if score > best_f1:
            best_f1 = score
            best_t = float(t)
    return round(best_t, 4)


def _grouped_train_val_test_split(
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=seed)
    train_val_idx, test_idx = next(gss_test.split(X, y, groups))

    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.1875, random_state=seed + 1)
    rel_train_idx, rel_val_idx = next(
        gss_val.split(X[train_val_idx], y[train_val_idx], groups[train_val_idx])
    )
    train_idx = train_val_idx[rel_train_idx]
    val_idx = train_val_idx[rel_val_idx]

    # Strict leakage check: zero registrable domain overlap across splits
    g_train = set(groups[train_idx])
    g_val = set(groups[val_idx])
    g_test = set(groups[test_idx])
    assert g_train.isdisjoint(g_val), "Domain leakage detected between train and val!"
    assert g_train.isdisjoint(g_test), "Domain leakage detected between train and test!"
    assert g_val.isdisjoint(g_test), "Domain leakage detected between val and test!"

    return train_idx, val_idx, test_idx


def train_url_model(
    csv_path: Path,
    model_output_path: Path,
    dataset_source: str,
    is_demo_data: bool,
    seed: int = 42,
) -> Dict[str, Any]:
    df = pd.read_csv(csv_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("URL CSV must contain 'url' and 'label' columns.")

    vectors: List[List[float]] = []
    feature_dicts: List[Dict[str, float]] = []
    labels: List[int] = []
    groups: List[str] = []
    skipped = 0

    for row in df.itertuples(index=False):
        raw_url = getattr(row, "url")
        raw_label = getattr(row, "label")
        try:
            parsed = validate_and_parse_url(str(raw_url))
            lbl = _normalize_label(raw_label)
        except (URLValidationError, ValueError):
            skipped += 1
            continue

        vectors.append(feature_dict_to_vector(parsed.features))
        feature_dicts.append(parsed.features)
        labels.append(lbl)
        groups.append(parsed.registrable_domain or parsed.hostname)

    if len(vectors) < 30:
        raise ValueError(f"Not enough valid URL samples to train (found {len(vectors)}).")

    X = np.array(vectors, dtype=np.float64)
    y = np.array(labels, dtype=np.int64)
    g = np.array(groups, dtype=object)

    train_idx, val_idx, test_idx = _grouped_train_val_test_split(X, y, g, seed=seed)

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    C=1.0,
                    random_state=seed,
                ),
            ),
        ]
    )
    # Fit preprocessing and classifier on training data ONLY
    pipeline.fit(X[train_idx], y[train_idx])

    # Tune decision threshold and 3-tier risk thresholds on validation data ONLY
    val_probs = pipeline.predict_proba(X[val_idx])[:, 1]
    tuned_threshold = _tune_threshold_on_validation(y[val_idx], val_probs)

    suspicious_threshold = round(max(0.52, tuned_threshold), 4)
    # Find lowest validation threshold reaching >= 85% precision for high-confidence phishing
    high_threshold = round(min(0.85, max(suspicious_threshold + 0.20, 0.72)), 4)
    for t in np.linspace(suspicious_threshold + 0.08, 0.88, 35):
        preds_t = (val_probs >= t).astype(int)
        if preds_t.sum() >= 20 and precision_score(y[val_idx], preds_t, zero_division=0) >= 0.85:
            high_threshold = round(float(t), 4)
            break

    # Held-out test evaluation (Model vs Rule-based Baseline on exact same test split)
    test_probs = pipeline.predict_proba(X[test_idx])[:, 1]
    model_test_preds = (test_probs >= tuned_threshold).astype(int)
    baseline_test_preds = np.array(
        [predict_url_baseline_from_features(feature_dicts[i]) for i in test_idx],
        dtype=np.int64,
    )

    model_metrics = _compute_metrics(y[test_idx], model_test_preds)
    baseline_metrics = _compute_metrics(y[test_idx], baseline_test_preds)

    metadata = {
        "model_type": "LogisticRegression + StandardScaler",
        "feature_names": FEATURE_NAMES,
        "dataset_source": dataset_source,
        "is_demo_data": bool(is_demo_data),
        "grouping_method": "Тіркелетін домен (registrable domain) бойынша топтау",
        "total_valid_samples": int(len(y)),
        "skipped_invalid_samples": int(skipped),
        "unique_domains": int(len(set(groups))),
        "train_size": int(len(train_idx)),
        "val_size": int(len(val_idx)),
        "test_size": int(len(test_idx)),
        "test_phishing_count": int(y[test_idx].sum()),
        "test_benign_count": int((y[test_idx] == 0).sum()),
        "tuned_threshold": tuned_threshold,
        "risk_thresholds": {
            "suspicious": suspicious_threshold,
            "high": high_threshold,
        },
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    bundle = {
        "pipeline": pipeline,
        "feature_names": FEATURE_NAMES,
        "tuned_threshold": tuned_threshold,
        "risk_thresholds": metadata["risk_thresholds"],
        "is_demo_data": bool(is_demo_data),
        "dataset_source": dataset_source,
        "metadata": metadata,
    }

    model_output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_output_path, compress=3)

    return {
        "metadata": metadata,
        "model_metrics": model_metrics,
        "baseline_metrics": baseline_metrics,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate URL phishing model.")
    parser.add_argument("--csv", required=True, type=Path, help="Path to labeled URL CSV")
    parser.add_argument(
        "--output",
        default=Path("artifacts/url_model.joblib"),
        type=Path,
        help="Path to save joblib model bundle",
    )
    parser.add_argument(
        "--report",
        default=Path("artifacts/url_evaluation.json"),
        type=Path,
        help="Path to save evaluation JSON",
    )
    parser.add_argument("--source", default="Custom URL CSV", help="Dataset source description")
    parser.add_argument("--demo", action="store_true", help="Mark model as demo/fixture-trained")
    args = parser.parse_args()

    result = train_url_model(
        csv_path=args.csv,
        model_output_path=args.output,
        dataset_source=args.source,
        is_demo_data=args.demo,
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
