"""Reproducible training and evaluation script for the Email text phishing model.

Expected CSV format:
- Required columns: `body`, `label`
- Optional columns: `subject`, `language`
- Label values: 1 (phishing) or 0 (legitimate).

Leakage prevention:
- Emails are grouped by SHA-256 hash of normalized text (lowercased, whitespace-collapsed)
  BEFORE splitting into train / validation / test sets so duplicates never leak across splits.
- TfidfVectorizer and LogisticRegression are fit on training data ONLY.
- Decision threshold is tuned on validation data ONLY.
- Final metrics for both TF-IDF + LogisticRegression and the rule-based baseline are
  computed on the exact same held-out test set.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from app.services.baselines import predict_email_baseline_text

_WHITESPACE_RE = re.compile(r"\s+")

LANGUAGE_LABELS_KK = {
    "en": "Ағылшын тілі (en)",
    "kk": "Қазақ тілі (kk)",
    "ru": "Орыс тілі (ru)",
}


def normalize_email_text(subject: str, body: str) -> str:
    combined = f"{subject or ''}\n{body or ''}".strip()
    return _WHITESPACE_RE.sub(" ", combined).strip()


def content_group_hash(text: str) -> str:
    normalized = _WHITESPACE_RE.sub(" ", (text or "").strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _normalize_label(val: Any) -> int:
    if isinstance(val, (int, np.integer)):
        return 1 if int(val) == 1 else 0
    s = str(val).strip().lower()
    if s in ("1", "true", "phishing", "phishing email", "spam", "malicious"):
        return 1
    if s in ("0", "false", "benign", "safe", "safe email", "legitimate", "ham"):
        return 0
    raise ValueError(f"Unsupported email label value: {val!r}")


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
    n_samples: int,
    y: np.ndarray,
    groups: np.ndarray,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    indices = np.arange(n_samples)
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=seed)
    train_val_idx, test_idx = next(gss_test.split(indices, y, groups))

    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.1875, random_state=seed + 1)
    rel_train_idx, rel_val_idx = next(
        gss_val.split(train_val_idx, y[train_val_idx], groups[train_val_idx])
    )
    train_idx = train_val_idx[rel_train_idx]
    val_idx = train_val_idx[rel_val_idx]

    # Strict leakage check: duplicate normalized emails must never cross splits
    g_train = set(groups[train_idx])
    g_val = set(groups[val_idx])
    g_test = set(groups[test_idx])
    assert g_train.isdisjoint(g_val), "Email content leakage between train and val!"
    assert g_train.isdisjoint(g_test), "Email content leakage between train and test!"
    assert g_val.isdisjoint(g_test), "Email content leakage between val and test!"

    return train_idx, val_idx, test_idx


def train_email_model(
    csv_path: Path,
    model_output_path: Path,
    dataset_source: str,
    is_demo_data: bool,
    seed: int = 42,
) -> Dict[str, Any]:
    df = pd.read_csv(csv_path)
    if "body" not in df.columns or "label" not in df.columns:
        raise ValueError("Email CSV must contain 'body' and 'label' columns.")

    has_subject = "subject" in df.columns
    has_language = "language" in df.columns

    texts: List[str] = []
    labels: List[int] = []
    groups: List[str] = []
    lang_set: set[str] = set()
    skipped = 0

    for idx, row in df.iterrows():
        subj = "" if not has_subject or pd.isna(row["subject"]) else str(row["subject"])
        body = "" if pd.isna(row["body"]) else str(row["body"])
        combined = normalize_email_text(subj, body)
        if len(combined) < 5:
            skipped += 1
            continue
        try:
            lbl = _normalize_label(row["label"])
        except ValueError:
            skipped += 1
            continue

        texts.append(combined)
        labels.append(lbl)
        groups.append(content_group_hash(combined))

        if has_language and not pd.isna(row["language"]):
            lang_code = str(row["language"]).strip().lower()
            if lang_code:
                lang_set.add(lang_code)

    if not lang_set:
        lang_set.add("en")

    if len(texts) < 30:
        raise ValueError(f"Not enough valid email samples to train (found {len(texts)}).")

    y = np.array(labels, dtype=np.int64)
    g = np.array(groups, dtype=object)

    train_idx, val_idx, test_idx = _grouped_train_val_test_split(len(texts), y, g, seed=seed)

    X_train = [texts[i] for i in train_idx]
    X_val = [texts[i] for i in val_idx]
    X_test = [texts[i] for i in test_idx]

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=12000,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=2,
                    max_df=0.95,
                    token_pattern=r"(?u)\b\w{2,}\b",
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    C=1.5,
                    random_state=seed,
                ),
            ),
        ]
    )
    # Fit TF-IDF and LogisticRegression on training data ONLY
    pipeline.fit(X_train, y[train_idx])

    # Tune decision threshold and 3-tier risk thresholds on validation data ONLY
    val_probs = pipeline.predict_proba(X_val)[:, 1]
    tuned_threshold = _tune_threshold_on_validation(y[val_idx], val_probs)

    suspicious_threshold = round(max(0.45, tuned_threshold - 0.05), 4)
    high_threshold = round(min(0.85, max(suspicious_threshold + 0.22, 0.72)), 4)
    for t in np.linspace(suspicious_threshold + 0.08, 0.88, 35):
        preds_t = (val_probs >= t).astype(int)
        if preds_t.sum() >= 20 and precision_score(y[val_idx], preds_t, zero_division=0) >= 0.95:
            high_threshold = round(float(t), 4)
            break

    # Held-out test evaluation (Model vs Rule-based Baseline on exact same test split)
    test_probs = pipeline.predict_proba(X_test)[:, 1]
    model_test_preds = (test_probs >= tuned_threshold).astype(int)
    baseline_test_preds = np.array(
        [predict_email_baseline_text(t) for t in X_test],
        dtype=np.int64,
    )

    model_metrics = _compute_metrics(y[test_idx], model_test_preds)
    baseline_metrics = _compute_metrics(y[test_idx], baseline_test_preds)

    languages_sorted = sorted(lang_set)
    languages_display = [LANGUAGE_LABELS_KK.get(code, code) for code in languages_sorted]

    metadata = {
        "model_type": "TF-IDF + LogisticRegression",
        "dataset_source": dataset_source,
        "languages": languages_sorted,
        "languages_display": languages_display,
        "is_demo_data": bool(is_demo_data),
        "grouping_method": "Қалыпқа келтірілген мәтін хэші (SHA-256) бойынша телнұсқаларды топтау",
        "total_valid_samples": int(len(y)),
        "skipped_invalid_samples": int(skipped),
        "unique_content_groups": int(len(set(groups))),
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
        "tuned_threshold": tuned_threshold,
        "risk_thresholds": metadata["risk_thresholds"],
        "is_demo_data": bool(is_demo_data),
        "dataset_source": dataset_source,
        "languages": languages_sorted,
        "languages_display": languages_display,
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
    parser = argparse.ArgumentParser(description="Train and evaluate Email phishing model.")
    parser.add_argument("--csv", required=True, type=Path, help="Path to labeled Email CSV")
    parser.add_argument(
        "--output",
        default=Path("artifacts/email_model.joblib"),
        type=Path,
        help="Path to save joblib model bundle",
    )
    parser.add_argument(
        "--report",
        default=Path("artifacts/email_evaluation.json"),
        type=Path,
        help="Path to save evaluation JSON",
    )
    parser.add_argument("--source", default="Custom Email CSV", help="Dataset source description")
    parser.add_argument("--demo", action="store_true", help="Mark model as demo/fixture-trained")
    args = parser.parse_args()

    result = train_email_model(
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
