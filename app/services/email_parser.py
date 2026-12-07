"""Safe email & .eml MIME parser, header analyzer, and HTML/text link extractor.

SECURITY GUARANTEE:
- HTML parts are parsed strictly as inert text/data using BeautifulSoup's html.parser.
- Uploaded HTML is NEVER rendered, scripts are stripped, remote images are NEVER loaded,
  and attachments are NEVER opened or executed.
- All submitted URLs are parsed locally without network or DNS calls.
"""

from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass, field
from email.utils import getaddresses
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from app.config import MAX_URLS_PER_BATCH
from app.services.url_features import (
    ParsedURLInfo,
    URLValidationError,
    extract_registrable_domain_offline,
    validate_and_parse_url,
)

_PLAIN_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]}]+", re.IGNORECASE)
_VISIBLE_DOMAIN_RE = re.compile(
    r"(?:https?://)?\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b",
    re.IGNORECASE,
)
_TRAILING_PUNCT = ".,;:!?)]}>\"'"


@dataclass
class ExtractedLink:
    raw_url: str
    parsed: ParsedURLInfo
    source_kind: str  # "html" or "text"
    visible_label: Optional[str] = None
    claimed_domain: Optional[str] = None
    claimed_registrable_domain: Optional[str] = None
    visible_domain_mismatch: bool = False
    is_generic_label: bool = False
    occurrences: int = 1


@dataclass
class ParsedEmail:
    subject: str
    body_text: str
    from_address: Optional[str]
    from_domain: Optional[str]
    from_registrable_domain: Optional[str]
    reply_to_address: Optional[str]
    reply_to_domain: Optional[str]
    reply_to_registrable_domain: Optional[str]
    reply_to_mismatch: bool
    links: List[ExtractedLink] = field(default_factory=list)
    invalid_link_count: int = 0
    attachment_names: List[str] = field(default_factory=list)
    input_mode: str = "paste"  # "paste" or "eml"


def _extract_email_domain(header_value: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not header_value:
        return None, None, None
    addrs = getaddresses([header_value])
    for _display, addr in addrs:
        addr = (addr or "").strip()
        if "@" in addr:
            local, domain = addr.rsplit("@", 1)
            domain = domain.strip().lower().rstrip(".")
            if local and domain and "." in domain:
                reg, _sub = extract_registrable_domain_offline(domain)
                return addr, domain, reg or domain
    return None, None, None


def _clean_plain_url(candidate: str) -> str:
    return candidate.strip().rstrip(_TRAILING_PUNCT)


def _inspect_visible_label(label: str, actual: ParsedURLInfo) -> Tuple[Optional[str], Optional[str], bool, bool]:
    """Analyze visible text of an HTML <a> tag against its actual href destination.

    Returns:
        (claimed_domain, claimed_registrable_domain, visible_domain_mismatch, is_generic_label)
    """
    cleaned = re.sub(r"\s+", " ", (label or "").strip())
    if not cleaned:
        return None, None, False, True

    claimed_host: Optional[str] = None

    # Check if visible text itself contains an explicit http(s) URL
    url_match = _PLAIN_URL_RE.search(cleaned)
    if url_match:
        try:
            vis_parsed = urlsplit(_clean_plain_url(url_match.group(0)))
            if vis_parsed.hostname:
                claimed_host = vis_parsed.hostname.lower().rstrip(".")
        except ValueError:
            claimed_host = None

    # Otherwise check if visible text names a domain like "secure.example.com"
    if not claimed_host:
        dom_match = _VISIBLE_DOMAIN_RE.search(cleaned)
        if dom_match:
            candidate = dom_match.group(1).lower().rstrip(".")
            # Avoid false positives on common file extensions like "report.pdf" or "image.png"
            ext = candidate.rsplit(".", 1)[-1]
            if ext not in ("pdf", "png", "jpg", "jpeg", "gif", "doc", "docx", "xls", "xlsx", "zip", "txt", "eml"):
                claimed_host = candidate

    if not claimed_host:
        # Visible label does not name any domain -> generic button / link text (e.g. "Verify account")
        return None, None, False, True

    claimed_reg, _ = extract_registrable_domain_offline(claimed_host)
    claimed_cmp = (claimed_reg or claimed_host).lower()
    actual_cmp = (actual.registrable_domain or actual.hostname).lower()

    mismatch = claimed_cmp != actual_cmp
    return claimed_host, claimed_reg or claimed_host, mismatch, False


def _extract_from_html(html_content: str) -> Tuple[str, str, List[Tuple[str, str]]]:
    """Safely extract inert visible text, non-anchor text, and (href, visible_label) tuples."""
    soup = BeautifulSoup(html_content, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    plain_text = soup.get_text("\n", strip=True)

    anchor_links: List[Tuple[str, str]] = []
    for a in soup.find_all("a", href=True):
        href = str(a.get("href", "")).strip()
        label = a.get_text(" ", strip=True)
        if href:
            anchor_links.append((href, label))
        a.decompose()

    non_anchor_text = soup.get_text("\n", strip=True)
    return plain_text, non_anchor_text, anchor_links


def _deduplicate_and_collect_links(
    html_anchors: List[Tuple[str, str]],
    plain_texts: List[str],
) -> Tuple[List[ExtractedLink], int]:
    """Validate and deduplicate HTTP/HTTPS links while preserving mismatch/generic signals."""
    by_key: Dict[str, ExtractedLink] = {}
    invalid_count = 0

    # 1. Process HTML <a> links first so visible labels and mismatch signals are captured
    for href, label in html_anchors:
        low = href.lower()
        if not (low.startswith("http://") or low.startswith("https://")):
            continue
        try:
            parsed = validate_and_parse_url(href)
        except URLValidationError:
            invalid_count += 1
            continue

        claimed_host, claimed_reg, mismatch, is_generic = _inspect_visible_label(label, parsed)

        existing = by_key.get(parsed.dedup_key)
        if existing:
            existing.occurrences += 1
            # Upgrade metadata if this occurrence reveals a mismatch or richer HTML label
            if mismatch and not existing.visible_domain_mismatch:
                existing.visible_domain_mismatch = True
                existing.claimed_domain = claimed_host
                existing.claimed_registrable_domain = claimed_reg
                existing.visible_label = label[:180] if label else existing.visible_label
                existing.is_generic_label = False
            elif not existing.visible_label and label:
                existing.visible_label = label[:180]
                existing.is_generic_label = is_generic
        else:
            if len(by_key) >= MAX_URLS_PER_BATCH:
                continue
            by_key[parsed.dedup_key] = ExtractedLink(
                raw_url=parsed.normalized_url,
                parsed=parsed,
                source_kind="html",
                visible_label=label[:180] if label else "(Мәтінсіз сілтеме)",
                claimed_domain=claimed_host,
                claimed_registrable_domain=claimed_reg,
                visible_domain_mismatch=mismatch,
                is_generic_label=is_generic,
                occurrences=1,
            )

    # 2. Extract plain-text HTTP/HTTPS URLs
    for text in plain_texts:
        for match in _PLAIN_URL_RE.finditer(text or ""):
            candidate = _clean_plain_url(match.group(0))
            try:
                parsed = validate_and_parse_url(candidate)
            except URLValidationError:
                invalid_count += 1
                continue

            existing = by_key.get(parsed.dedup_key)
            if existing:
                existing.occurrences += 1
            else:
                if len(by_key) >= MAX_URLS_PER_BATCH:
                    continue
                by_key[parsed.dedup_key] = ExtractedLink(
                    raw_url=parsed.normalized_url,
                    parsed=parsed,
                    source_kind="text",
                    visible_label=None,
                    claimed_domain=None,
                    claimed_registrable_domain=None,
                    visible_domain_mismatch=False,
                    is_generic_label=False,
                    occurrences=1,
                )

    return list(by_key.values()), invalid_count


def parse_pasted_email(
    *,
    subject: str = "",
    body: str = "",
    from_header: str = "",
    reply_to_header: str = "",
) -> ParsedEmail:
    clean_subject = (subject or "").strip()
    raw_body = (body or "").strip()

    from_addr, from_dom, from_reg = _extract_email_domain(from_header)
    reply_addr, reply_dom, reply_reg = _extract_email_domain(reply_to_header)
    reply_mismatch = bool(from_reg and reply_reg and from_reg != reply_reg)

    html_anchors: List[Tuple[str, str]] = []
    plain_parts: List[str] = []

    # If user pasted HTML snippet directly, extract data safely without rendering
    if "<a " in raw_body.lower() and "href=" in raw_body.lower():
        extracted_text, non_anchor_text, anchors = _extract_from_html(raw_body)
        html_anchors.extend(anchors)
        plain_parts.append(non_anchor_text)
        body_text = extracted_text
    else:
        plain_parts.append(raw_body)
        body_text = raw_body

    links, invalid_count = _deduplicate_and_collect_links(html_anchors, plain_parts)

    return ParsedEmail(
        subject=clean_subject,
        body_text=body_text,
        from_address=from_addr,
        from_domain=from_dom,
        from_registrable_domain=from_reg,
        reply_to_address=reply_addr,
        reply_to_domain=reply_dom,
        reply_to_registrable_domain=reply_reg,
        reply_to_mismatch=reply_mismatch,
        links=links,
        invalid_link_count=invalid_count,
        attachment_names=[],
        input_mode="paste",
    )


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Safely parse raw .eml MIME bytes without opening attachments or rendering HTML."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Жүктелген .eml файлы бос.")

    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    subject = str(msg.get("Subject", "") or "").strip()
    from_raw = str(msg.get("From", "") or "").strip()
    reply_to_raw = str(msg.get("Reply-To", "") or "").strip()

    from_addr, from_dom, from_reg = _extract_email_domain(from_raw)
    reply_addr, reply_dom, reply_reg = _extract_email_domain(reply_to_raw)
    reply_mismatch = bool(from_reg and reply_reg and from_reg != reply_reg)

    plain_texts: List[str] = []
    html_texts: List[str] = []
    html_non_anchor_texts: List[str] = []
    html_anchors: List[Tuple[str, str]] = []
    attachment_names: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if disposition == "attachment" or filename:
                # Record attachment filename strictly as text metadata; never open/execute
                attachment_names.append(str(filename or "белгісіз-тіркеме")[:160])
                continue

            ctype = (part.get_content_type() or "").lower()
            if ctype == "text/plain":
                text_val = _safe_part_text(part)
                if text_val:
                    plain_texts.append(text_val)
            elif ctype == "text/html":
                html_val = _safe_part_text(part)
                if html_val:
                    extracted_text, non_anchor_text, anchors = _extract_from_html(html_val)
                    html_anchors.extend(anchors)
                    if extracted_text:
                        html_texts.append(extracted_text)
                    if non_anchor_text:
                        html_non_anchor_texts.append(non_anchor_text)
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        content_val = _safe_part_text(msg)
        if ctype == "text/html":
            extracted_text, non_anchor_text, anchors = _extract_from_html(content_val)
            html_anchors.extend(anchors)
            if extracted_text:
                html_texts.append(extracted_text)
            if non_anchor_text:
                html_non_anchor_texts.append(non_anchor_text)
        else:
            if content_val:
                plain_texts.append(content_val)

    # Prefer plain text for body assessment; fall back to HTML-extracted text (or combine if plain is tiny)
    combined_plain = "\n\n".join(plain_texts).strip()
    combined_html_text = "\n\n".join(html_texts).strip()
    if combined_plain and len(combined_plain) >= 30:
        body_text = combined_plain
    elif combined_html_text:
        body_text = combined_html_text
    else:
        body_text = combined_plain

    links, invalid_count = _deduplicate_and_collect_links(
        html_anchors,
        plain_texts + html_non_anchor_texts,
    )

    if not subject and not body_text and not links:
        raise ValueError(
            "Жүктелген файлдан жарамды хат тақырыбы, мәтіні немесе сілтемелер табылмады."
        )

    return ParsedEmail(
        subject=subject,
        body_text=body_text,
        from_address=from_addr,
        from_domain=from_dom,
        from_registrable_domain=from_reg,
        reply_to_address=reply_addr,
        reply_to_domain=reply_dom,
        reply_to_registrable_domain=reply_reg,
        reply_to_mismatch=reply_mismatch,
        links=links,
        invalid_link_count=invalid_count,
        attachment_names=attachment_names,
        input_mode="eml",
    )


def _safe_part_text(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
    return ""
