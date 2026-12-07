"""Shared URL phishing analyzer powered by Logistic Regression with exact log-odds explanations."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np

from app.config import ARTIFACTS_DIR
from app.security import RISK_LABELS_KK, classify_risk_level
from app.services.url_features import (
    FEATURE_METADATA_KK,
    FEATURE_NAMES,
    ParsedURLInfo,
    feature_dict_to_vector,
    format_feature_value_kk,
    validate_and_parse_url,
)

LOW_RISK_DISCLAIMER_KK = (
    "Төмен қауіп деңгейі веб-сайттың толық қауіпсіз екеніне кепілдік бермейді. "
    "Құпия деректерді немесе құпиясөзді енгізбес бұрын домен атауын мұқият тексеріңіз."
)

SUSPICIOUS_ADVICE_KK = (
    "Сілтемеде күмәнді белгілер анықталды. Бұл мекенжайға өтпес бұрын жіберушінің "
    "шынайылығын ресми арна арқылы тексерген жөн."
)

HIGH_RISK_ADVICE_KK = (
    "Фишингке тән жоғары қауіп белгілері анықталды. Бұл сілтемені ашпаңыз және "
    "ешқандай жеке немесе банк деректерін енгізбеңіз."
)


class URLAnalyzer:
    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path or (ARTIFACTS_DIR / "url_model.joblib")
        self._bundle: Dict[str, Any] | None = None

    def load(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"URL model artifact not found at {self.model_path}. "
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

    def analyze(self, raw_url: str) -> Dict[str, Any]:
        parsed = validate_and_parse_url(raw_url)
        return self.analyze_parsed(parsed)

    def analyze_parsed(self, parsed: ParsedURLInfo) -> Dict[str, Any]:
        b = self.bundle
        pipeline = b["pipeline"]
        scaler = pipeline.named_steps["scaler"]
        clf = pipeline.named_steps["clf"]
        feature_names: List[str] = b.get("feature_names", FEATURE_NAMES)

        x_vec = np.array(feature_dict_to_vector(parsed.features), dtype=np.float64)
        x_2d = x_vec.reshape(1, -1)

        prob = float(pipeline.predict_proba(x_2d)[0, 1])

        # Exact linear log-odds contributions: w_i * ((x_i - mean_i) / scale_i)
        z_scores = (x_vec - scaler.mean_) / scaler.scale_
        weights = clf.coef_[0]
        raw_contribs = weights * z_scores

        thresholds = b.get("risk_thresholds", {"suspicious": 0.35, "high": 0.70})
        risk_level = classify_risk_level(
            prob,
            suspicious_threshold=float(thresholds["suspicious"]),
            high_threshold=float(thresholds["high"]),
        )

        contributions = self._build_explanations(
            feature_names=feature_names,
            x_vec=x_vec,
            raw_contribs=raw_contribs,
            risk_level=risk_level,
        )

        if risk_level == "high":
            advice_kk = HIGH_RISK_ADVICE_KK
        elif risk_level == "suspicious":
            advice_kk = SUSPICIOUS_ADVICE_KK
        else:
            advice_kk = LOW_RISK_DISCLAIMER_KK

        return {
            "submitted_url": parsed.raw_url,
            "normalized_url": parsed.normalized_url,
            "dedup_key": parsed.dedup_key,
            "scheme": parsed.scheme,
            "hostname": parsed.hostname,
            "registrable_domain": parsed.registrable_domain,
            "port": parsed.port,
            "is_ip_address": parsed.is_ip_address,
            "has_non_default_port": parsed.has_non_default_port,
            "risk_level": risk_level,
            "risk_label_kk": RISK_LABELS_KK[risk_level],
            "risk_probability": round(prob, 4),
            "risk_percent": round(prob * 100.0, 1),
            "advice_kk": advice_kk,
            "low_risk_disclaimer_kk": LOW_RISK_DISCLAIMER_KK,
            "explanations": contributions,
            "is_demo_data": self.is_demo_data,
            "dataset_source": b.get("dataset_source", ""),
        }

    @staticmethod
    def _build_explanations(
        *,
        feature_names: List[str],
        x_vec: np.ndarray,
        raw_contribs: np.ndarray,
        risk_level: str,
        top_k: int = 6,
    ) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        for idx, name in enumerate(feature_names):
            contrib = float(raw_contribs[idx])
            val = float(x_vec[idx])
            meta = FEATURE_METADATA_KK.get(name, {"label": name, "type": "float", "unit": ""})
            val_display = format_feature_value_kk(name, val)
            direction = "risk_up" if contrib > 0 else "risk_down"
            direction_kk = "Қауіпті арттырды" if contrib > 0 else "Қауіпті төмендетті"
            items.append(
                {
                    "feature": name,
                    "label_kk": meta["label"],
                    "value": round(val, 4),
                    "value_display": val_display,
                    "contribution": round(contrib, 3),
                    "abs_contribution": abs(contrib),
                    "direction": direction,
                    "direction_label_kk": direction_kk,
                }
            )

        # Prioritize features driving the predicted direction first, then strongest overall
        if risk_level in ("high", "suspicious"):
            positives = sorted(
                [i for i in items if i["contribution"] > 0.02],
                key=lambda x: x["contribution"],
                reverse=True,
            )
            negatives = sorted(
                [i for i in items if i["contribution"] <= 0.02],
                key=lambda x: x["abs_contribution"],
                reverse=True,
            )
            ordered = (positives[:4] + negatives[:2])[:top_k]
        else:
            ordered = sorted(items, key=lambda x: x["abs_contribution"], reverse=True)[:top_k]

        for entry in ordered:
            entry.pop("abs_contribution", None)
        return ordered


url_analyzer = URLAnalyzer()
