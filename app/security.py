"""Session isolation cookies, risk level helpers, and metadata sanitization."""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import Optional, Tuple

from fastapi import Request, Response

from app.config import COOKIE_SECURE, SESSION_COOKIE_NAME

RISK_LABELS_KK = {
    "low": "Төмен қауіп",
    "suspicious": "Күмәнді",
    "high": "Жоғары қауіп",
}

RISK_SEVERITY = {
    "low": 1,
    "suspicious": 2,
    "high": 3,
}

SOURCE_LABELS_KK = {
    "url": "Сілтеме",
    "email": "Электрондық пошта",
    "qr": "QR-код",
}

REPORT_TYPE_LABELS_KK = {
    "false_positive": "Жалған дабыл (қауіпсіз нысан қауіпті деп танылды)",
    "missed_phishing": "Өткізіп алған фишинг (қауіп анықталмады)",
}

_VALID_SID_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")
_SAFE_DOMAIN_RE = re.compile(r"^[a-z0-9.\-:\[\]]{1,253}$", re.IGNORECASE)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def resolve_session(request: Request) -> Tuple[str, str, bool]:
    """Return (raw_token, session_hash, needs_cookie_set)."""
    existing = request.cookies.get(SESSION_COOKIE_NAME, "")
    if existing and _VALID_SID_RE.match(existing):
        return existing, hash_session_token(existing), False
    fresh = secrets.token_urlsafe(32)
    return fresh, hash_session_token(fresh), True


def attach_session_cookie(request: Request, response: Response, token: str) -> None:
    if COOKIE_SECURE == "true":
        is_secure = True
    elif COOKIE_SECURE == "false":
        is_secure = False
    else:
        forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
        is_secure = request.url.scheme == "https" or forwarded_proto == "https"

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=60 * 60 * 24 * 30,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        path="/",
    )


def classify_risk_level(probability: float, suspicious_threshold: float, high_threshold: float) -> str:
    if probability >= high_threshold:
        return "high"
    if probability >= suspicious_threshold:
        return "suspicious"
    return "low"


def highest_risk_level(levels: list[str]) -> Optional[str]:
    valid = [lvl for lvl in levels if lvl in RISK_SEVERITY]
    if not valid:
        return None
    return max(valid, key=lambda x: RISK_SEVERITY[x])


def sanitize_domain_summary(domain: Optional[str]) -> Optional[str]:
    """Ensure only a clean hostname/domain (never a full URL or payload) enters the DB."""
    if not domain:
        return None
    cleaned = domain.strip().lower()[:253]
    if not _SAFE_DOMAIN_RE.match(cleaned):
        return None
    return cleaned
