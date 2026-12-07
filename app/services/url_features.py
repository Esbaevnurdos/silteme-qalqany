"""Pure-local URL validation, normalization, offline domain extraction, and feature extraction.

SECURITY GUARANTEE:
This module inspects URL strings strictly as local text. It NEVER opens network sockets,
NEVER performs DNS lookups, NEVER follows redirects, and NEVER fetches remote content.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import tldextract

from app.config import MAX_URL_LENGTH

# Strictly offline Public Suffix List extractor — never fetches remote PSL lists.
_OFFLINE_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_URL_KEYWORDS: Tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "confirm",
    "password",
    "passwd",
    "banking",
    "wallet",
    "support",
    "auth",
    "authenticate",
    "recover",
    "recovery",
    "unlock",
    "billing",
    "invoice",
    "urgent",
    "alert",
    "suspend",
    "suspended",
    "webscr",
    "token",
    "validate",
    "bonus",
    "prize",
    "gift",
    "rastau",
    "kiru",
    "qauipsiz",
)

FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "is_ip_address",
    "has_non_default_port",
    "is_http_insecure",
    "hyphen_count_host",
    "digit_count_host",
    "dot_count_url",
    "has_at_symbol",
    "has_double_slash_path",
    "special_char_count",
    "path_depth",
    "suspicious_keyword_count",
    "has_punycode",
    "hostname_entropy",
]

FEATURE_METADATA_KK: Dict[str, Dict[str, str]] = {
    "url_length": {
        "label": "Сілтеменің жалпы ұзындығы",
        "unit": "таңба",
        "type": "int",
    },
    "hostname_length": {
        "label": "Хост атауының ұзындығы",
        "unit": "таңба",
        "type": "int",
    },
    "path_length": {
        "label": "Жол (path) бөлігінің ұзындығы",
        "unit": "таңба",
        "type": "int",
    },
    "query_length": {
        "label": "Сұрау параметрлерінің (query) ұзындығы",
        "unit": "таңба",
        "type": "int",
    },
    "subdomain_count": {
        "label": "Қосалқы домендер саны",
        "unit": "деңгей",
        "type": "int",
    },
    "is_ip_address": {
        "label": "Хост ретінде IP-мекенжай қолданылуы",
        "unit": "",
        "type": "bool",
    },
    "has_non_default_port": {
        "label": "Стандартты емес порт нөмірі",
        "unit": "",
        "type": "bool",
    },
    "is_http_insecure": {
        "label": "Шифрланбаған HTTP хаттамасы",
        "unit": "",
        "type": "bool",
    },
    "hyphen_count_host": {
        "label": "Хост атауындағы дефистер («-») саны",
        "unit": "дана",
        "type": "int",
    },
    "digit_count_host": {
        "label": "Хост атауындағы цифрлар саны",
        "unit": "дана",
        "type": "int",
    },
    "dot_count_url": {
        "label": "Сілтемедегі нүктелер саны",
        "unit": "дана",
        "type": "int",
    },
    "has_at_symbol": {
        "label": "Сілтемеде «@» таңбасының болуы",
        "unit": "",
        "type": "bool",
    },
    "has_double_slash_path": {
        "label": "Жолда қайталанатын «//» белгісі",
        "unit": "",
        "type": "bool",
    },
    "special_char_count": {
        "label": "Арнайы таңбалар саны (?, =, &, %, _)",
        "unit": "дана",
        "type": "int",
    },
    "path_depth": {
        "label": "Жол сегменттерінің тереңдігі",
        "unit": "деңгей",
        "type": "int",
    },
    "suspicious_keyword_count": {
        "label": "Фишингке тән кілт сөздер саны",
        "unit": "сөз",
        "type": "int",
    },
    "has_punycode": {
        "label": "Punycode (xn--) кодтауының болуы",
        "unit": "",
        "type": "bool",
    },
    "hostname_entropy": {
        "label": "Хост атауының энтропиясы",
        "unit": "бит",
        "type": "float",
    },
}

_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


class URLValidationError(ValueError):
    """Raised when a submitted URL is malformed or uses an unsupported scheme."""


@dataclass(frozen=True)
class ParsedURLInfo:
    raw_url: str
    normalized_url: str
    dedup_key: str
    scheme: str
    hostname: str
    registrable_domain: Optional[str]
    subdomain: str
    port: Optional[int]
    is_ip_address: bool
    has_non_default_port: bool
    path: str
    query: str
    features: Dict[str, float]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_domain_hostname(hostname: str) -> str:
    """Validate and convert IDN hostname to ASCII punycode form."""
    if not hostname or len(hostname) > 253:
        raise URLValidationError("Жарамсыз хост атауы: домен тым ұзын немесе бос.")
    cleaned = hostname.rstrip(".")
    if not cleaned or ".." in cleaned:
        raise URLValidationError("Жарамсыз домен атауы: бос бөліктер немесе артық нүктелер бар.")
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("Жарамсыз домен атауы: IDN кодтауы дұрыс емес.") from exc

    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise URLValidationError(
            "Толық домен атауын енгізіңіз (мысалы, https://example.com)."
        )
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise URLValidationError(
                "Домен атауында рұқсат етілмеген таңбалар бар."
            )
    return ascii_host


def extract_registrable_domain_offline(hostname: str) -> Tuple[Optional[str], str]:
    """Return (registrable_domain, subdomain) using bundled PSL without network access."""
    if not hostname or _is_valid_ip(hostname):
        return None, ""
    ext = _OFFLINE_TLD_EXTRACT(hostname)
    reg_domain = ext.top_domain_under_public_suffix or None
    if not reg_domain and ext.domain and ext.suffix:
        reg_domain = f"{ext.domain}.{ext.suffix}"
    if not reg_domain:
        # Fallback for private/internal multi-label hosts without a known public suffix
        parts = hostname.split(".")
        if len(parts) >= 2:
            reg_domain = ".".join(parts[-2:])
            sub = ".".join(parts[:-2])
            return reg_domain, sub
        return None, ""
    return reg_domain.lower(), ext.subdomain.lower()


def validate_and_parse_url(raw_input: str) -> ParsedURLInfo:
    """Validate a complete HTTP/HTTPS URL and extract its local structural features."""
    if not isinstance(raw_input, str):
        raise URLValidationError("Сілтеме мәтін түрінде берілуі тиіс.")

    url = raw_input.strip()
    if not url:
        raise URLValidationError("Тексеру үшін толық HTTP немесе HTTPS сілтемесін енгізіңіз.")

    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"Сілтеме тым ұзын (ең көбі {MAX_URL_LENGTH} таңбаға рұқсат етіледі)."
        )

    if _CONTROL_OR_SPACE_RE.search(url):
        raise URLValidationError(
            "Сілтемеде бос орындар немесе рұқсат етілмеген басқару таңбалары болмауы тиіс."
        )

    if "://" not in url:
        raise URLValidationError(
            "Толық сілтемені хаттамасымен бірге енгізіңіз (мысалы, https://example.com)."
        )

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise URLValidationError("Сілтеменің құрылымы жарамсыз.") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise URLValidationError(
            f"«{scheme or 'белгісіз'}» хаттамасы қолдау көрсетілмейді. Тек http:// және https:// сілтемелері тексеріледі."
        )

    if not parsed.netloc:
        raise URLValidationError("Сілтемеде домен немесе IP-мекенжай көрсетілмеген.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("Сілтемедегі порт нөмірі жарамсыз (1–65535 аралығында болуы тиіс).") from exc

    raw_hostname = parsed.hostname
    if not raw_hostname:
        raise URLValidationError("Сілтемеде хост атауы табылмады.")

    is_ip = _is_valid_ip(raw_hostname)
    if is_ip:
        hostname = raw_hostname.lower()
        registrable_domain = None
        subdomain = ""
    else:
        hostname = _validate_domain_hostname(raw_hostname)
        registrable_domain, subdomain = extract_registrable_domain_offline(hostname)

    default_port = 80 if scheme == "http" else 443
    has_non_default_port = port is not None and port != default_port

    # Build canonical normalized URL (keeps non-default port, drops default port)
    host_for_url = f"[{hostname}]" if ":" in hostname else hostname
    port_part = f":{port}" if has_non_default_port else ""
    userinfo_part = ""
    if parsed.username is not None:
        userinfo_part = parsed.username
        if parsed.password is not None:
            userinfo_part += f":{parsed.password}"
        userinfo_part += "@"

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    normalized_url = f"{scheme}://{userinfo_part}{host_for_url}{port_part}{path}"
    if query:
        normalized_url += f"?{query}"
    if fragment:
        normalized_url += f"#{fragment}"

    # Dedup key ignores fragment and trailing slash differences on empty path
    dedup_path = path if path else "/"
    dedup_key = f"{scheme}://{userinfo_part}{host_for_url}{port_part}{dedup_path}"
    if query:
        dedup_key += f"?{query}"

    features = _compute_features(
        url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        subdomain=subdomain,
        is_ip=is_ip,
        has_non_default_port=has_non_default_port,
        path=path,
        query=query,
    )

    return ParsedURLInfo(
        raw_url=url,
        normalized_url=normalized_url,
        dedup_key=dedup_key,
        scheme=scheme,
        hostname=hostname,
        registrable_domain=registrable_domain,
        subdomain=subdomain,
        port=port,
        is_ip_address=is_ip,
        has_non_default_port=has_non_default_port,
        path=path,
        query=query,
        features=features,
    )


def _compute_features(
    *,
    url: str,
    scheme: str,
    hostname: str,
    subdomain: str,
    is_ip: bool,
    has_non_default_port: bool,
    path: str,
    query: str,
) -> Dict[str, float]:
    subdomain_labels = [lbl for lbl in subdomain.split(".") if lbl] if subdomain else []
    subdomain_count = 0 if is_ip else len(subdomain_labels)

    lower_url = url.lower()
    # Count distinct phishing keywords present in host + path + query
    searchable = f"{hostname}{path}?{query}".lower()
    keyword_hits = sum(1 for kw in SUSPICIOUS_URL_KEYWORDS if kw in searchable)

    path_segments = [seg for seg in path.split("/") if seg]
    special_chars = sum(url.count(ch) for ch in ("?", "=", "&", "%", "_", "~"))

    return {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "subdomain_count": float(subdomain_count),
        "is_ip_address": 1.0 if is_ip else 0.0,
        "has_non_default_port": 1.0 if has_non_default_port else 0.0,
        "is_http_insecure": 1.0 if scheme == "http" else 0.0,
        "hyphen_count_host": float(hostname.count("-")),
        "digit_count_host": float(sum(ch.isdigit() for ch in hostname)),
        "dot_count_url": float(url.count(".")),
        "has_at_symbol": 1.0 if "@" in url else 0.0,
        "has_double_slash_path": 1.0 if "//" in path else 0.0,
        "special_char_count": float(special_chars),
        "path_depth": float(len(path_segments)),
        "suspicious_keyword_count": float(keyword_hits),
        "has_punycode": 1.0 if "xn--" in hostname else 0.0,
        "hostname_entropy": _shannon_entropy(hostname),
    }


def feature_dict_to_vector(features: Dict[str, float]) -> List[float]:
    return [float(features[name]) for name in FEATURE_NAMES]


def format_feature_value_kk(name: str, value: float) -> str:
    meta = FEATURE_METADATA_KK.get(name, {"type": "float", "unit": ""})
    ftype = meta["type"]
    unit = meta["unit"]
    if ftype == "bool":
        return "Иә" if value >= 0.5 else "Жоқ"
    if ftype == "int":
        return f"{int(round(value))} {unit}".strip()
    return f"{value:.2f} {unit}".strip()
