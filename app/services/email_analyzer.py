"""Email text phishing analyzer using TF-IDF + Logistic Regression with exact term contributions."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import joblib

from app.config import ARTIFACTS_DIR
from app.security import RISK_LABELS_KK, classify_risk_level

_WS_RE = re.compile(r"\s+")

EMAIL_LOW_DISCLAIMER_KK = (
    "Мәтін бойынша төмен қауіп деңгейі хаттың толық қауіпсіз екеніне кепілдік бермейді. "
    "Жіберуші мекенжайы мен хаттағы сілтемелерді бөлек тексеріңіз."
)

EMAIL_SUSPICIOUS_ADVICE_KK = (
    "Хат мәтінінде әлеуметтік инженерияға немесе фишингке тән белгілер байқалды. "
    "Жеке деректерді жібермес бұрын жіберушіні ресми байланыс арқылы нақтылаңыз."
)

EMAIL_HIGH_ADVICE_KK = (
    "Хат мәтінінде фишингтік шабуылға тән айқын белгілер анықталды. "
    "Хатқа жауап бермеңіз, тіркемелерді ашпаңыз және сілтемелерге өтпеңіз."
)


class EmailAnalyzer:
    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or (ARTIFACTS_DIR / "email_model.joblib")
        self._bundle: Dict[str, Any] | None = None

    def load(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Email model artifact not found at {self.model_path}. "
                "Run `python -m ml.train_all` first."
            )
        self._bundle = joblib.load(self.model_path)

    @property
    def bundle(self) -> Dict[str, Any]:
        if self._bundle is None:
            self.load()
        assert self._bundle is not None
        return self._bundle

    @property
    def is_demo_data(self) -> bool:
        return bool(self.bundle.get("is_demo_data", False))

    def analyze_text(self, subject: str, body: str) -> Dict[str, Any]:
        b = self.bundle
        pipeline = b["pipeline"]
        tfidf = pipeline.named_steps["tfidf"]
        clf = pipeline.named_steps["clf"]

        combined = _WS_RE.sub(" ", f"{subject or ''} {body or ''}".strip()).strip()
        if not combined:
            raise ValueError("Талдау үшін хат тақырыбын немесе мәтінін енгізіңіз.")

        x_tfidf = tfidf.transform([combined])
        prob = float(pipeline.predict_proba([combined])[0, 1])

        thresholds = b.get("risk_thresholds", {"suspicious": 0.35, "high": 0.70})
        risk_level = classify_risk_level(
            prob,
            suspicious_threshold=float(thresholds["suspicious"]),
            high_threshold=float(thresholds["high"]),
        )

        # Compute exact linear log-odds contributions for active TF-IDF terms: w_j * tfidf_j
        feature_names = tfidf.get_feature_names_out()
        weights = clf.coef_[0]
        row = x_tfidf.tocoo()

        term_items: List[Dict[str, Any]] = []
        for col_idx, tfidf_val in zip(row.col, row.data):
            contrib = float(weights[col_idx] * tfidf_val)
            term = str(feature_names[col_idx])
            term_items.append(
                {
                    "term": term,
                    "contribution": round(contrib, 3),
                    "abs_contribution": abs(contrib),
                    "direction": "risk_up" if contrib > 0 else "risk_down",
                    "direction_label_kk": (
                        "Қауіпті арттырды" if contrib > 0 else "Қауіпті төмендетті"
                    ),
                }
            )

        if risk_level in ("high", "suspicious"):
            pos = sorted(
                [t for t in term_items if t["contribution"] > 0],
                key=lambda x: x["contribution"],
                reverse=True,
            )
            neg = sorted(
                [t for t in term_items if t["contribution"] <= 0],
                key=lambda x: x["abs_contribution"],
                reverse=True,
            )
            top_terms = (pos[:5] + neg[:2])[:6]
        else:
            top_terms = sorted(term_items, key=lambda x: x["abs_contribution"], reverse=True)[:6]

        for item in top_terms:
            item.pop("abs_contribution", None)

        if risk_level == "high":
            advice_kk = EMAIL_HIGH_ADVICE_KK
        elif risk_level == "suspicious":
            advice_kk = EMAIL_SUSPICIOUS_ADVICE_KK
        else:
            advice_kk = EMAIL_LOW_DISCLAIMER_KK

        return {
            "risk_level": risk_level,
            "risk_label_kk": RISK_LABELS_KK[risk_level],
            "risk_probability": round(prob, 4),
            "risk_percent": round(prob * 100.0, 1),
            "advice_kk": advice_kk,
            "low_risk_disclaimer_kk": EMAIL_LOW_DISCLAIMER_KK,
            "explanations": top_terms,
            "matched_vocab_terms": int(row.nnz),
            "languages_display": b.get("languages_display", []),
            "is_demo_data": self.is_demo_data,
            "dataset_source": b.get("dataset_source", ""),
        }


email_analyzer = EmailAnalyzer()
