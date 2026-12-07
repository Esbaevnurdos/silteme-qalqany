"""Simple rule-based baselines for URL and Email phishing detection.

Used on the exact same held-out test split as the trained ML models for fair evaluation.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List

from app.services.url_features import validate_and_parse_url

EMAIL_BASELINE_KEYWORDS = (
    # English
    "urgent",
    "verify",
    "suspend",
    "suspended",
    "password",
    "account",
    "confirm",
    "click here",
    "immediately",
    "unauthorized",
    "expire",
    "limited",
    "invoice",
    "bank",
    "security alert",
    "reset",
    "locked",
    "wire transfer",
    "winner",
    "claim your",
    # Kazakh
    "шұғыл",
    "растау",
    "растаңыз",
    "бұғаттал",
    "құпиясөз",
    "тіркелгі",
    "дереу",
    "рұқсатсыз",
    "қауіпсіздік",
    "ұтыс",
    "сыйлық",
    "сілтемеге өтіңіз",
    # Russian
    "срочно",
    "подтвердите",
    "заблокирован",
    "пароль",
    "учетная запись",
    "немедленно",
    "безопасность",
    "перейдите по ссылке",
)

_URL_IN_TEXT_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def predict_url_baseline_from_features(features: Dict[str, float]) -> int:
    """Simple transparent rule-based baseline for URL phishing detection.

    Flags a URL as phishing (1) when it triggers high-risk structural indicators
    or accumulates at least 2 moderate heuristic points.
    """
    if features.get("is_ip_address", 0.0) >= 0.5:
        return 1
    if features.get("has_at_symbol", 0.0) >= 0.5:
        return 1
    if features.get("has_non_default_port", 0.0) >= 0.5:
        return 1

    score = 0
    if features.get("url_length", 0.0) >= 75:
        score += 1
    if features.get("subdomain_count", 0.0) >= 3:
        score += 1
    if features.get("is_http_insecure", 0.0) >= 0.5:
        score += 1
    if features.get("suspicious_keyword_count", 0.0) >= 2:
        score += 1
    if features.get("hyphen_count_host", 0.0) >= 2:
        score += 1
    if features.get("has_punycode", 0.0) >= 0.5:
        score += 1

    return 1 if score >= 2 else 0


def predict_url_baseline_batch(urls: Iterable[str]) -> List[int]:
    preds: List[int] = []
    for url in urls:
        parsed = validate_and_parse_url(url)
        preds.append(predict_url_baseline_from_features(parsed.features))
    return preds


def predict_email_baseline_text(text: str) -> int:
    """Simple rule-based baseline for email phishing detection.

    Flags an email as phishing (1) if it contains >= 3 urgency/phishing keywords,
    or >= 2 phishing keywords combined with a link or exclamation mark.
    """
    lower = (text or "").lower()
    hits = sum(1 for kw in EMAIL_BASELINE_KEYWORDS if kw in lower)
    has_link = bool(_URL_IN_TEXT_RE.search(lower))
    has_exclamation = "!" in lower

    if hits >= 3:
        return 1
    if hits >= 2 and (has_link or has_exclamation):
        return 1
    return 0


def predict_email_baseline_batch(texts: Iterable[str]) -> List[int]:
    return [predict_email_baseline_text(t) for t in texts]
