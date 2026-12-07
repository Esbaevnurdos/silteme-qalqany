"""FastAPI application for «Сілтеме Қалқаны» (Link Shield)."""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from app.config import (
    APP_TITLE,
    ARTIFACTS_DIR,
    BASE_DIR,
    MAX_EML_UPLOAD_BYTES,
    MAX_URLS_PER_BATCH,
    THESIS_TITLE,
)
from app.database import FeedbackRecord, ScanRecord, get_db, init_db
from app.security import (
    REPORT_TYPE_LABELS_KK,
    RISK_LABELS_KK,
    RISK_SEVERITY,
    SOURCE_LABELS_KK,
    attach_session_cookie,
    highest_risk_level,
    resolve_session,
    sanitize_domain_summary,
)
from app.services.demos import (
    DEMO_IP_URL,
    DEMO_PASTE_EMAIL,
    DEMO_SAFE_URL,
    DEMO_SHARED_PHISHING_URL,
    build_demo_eml_bytes,
    build_demo_qr_png_bytes,
)
from app.services.email_analyzer import email_analyzer
from app.services.email_parser import ParsedEmail, parse_eml_bytes, parse_pasted_email
from app.services.url_analyzer import url_analyzer
from app.services.url_features import URLValidationError, validate_and_parse_url

# Configure metadata-only application logger (never logs user URLs, emails, or QR payloads)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("silteme_qalqany")


def load_evaluation_report() -> Dict[str, Any]:
    report_path = ARTIFACTS_DIR / "evaluation_report.json"
    if not report_path.exists():
        return {}
    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    url_analyzer.load()
    email_analyzer.load()
    logger.info(
        "Сілтеме Қалқаны initialized (url_demo=%s, email_demo=%s)",
        url_analyzer.is_demo_data,
        email_analyzer.is_demo_data,
    )
    yield


app = FastAPI(title=APP_TITLE, lifespan=lifespan)

TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'wasm-unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    return response


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class URLCheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)


class EmailPasteRequest(BaseModel):
    subject: str = Field(default="", max_length=1000)
    body: str = Field(default="", max_length=200_000)
    from_header: str = Field(default="", max_length=500)
    reply_to_header: str = Field(default="", max_length=500)


class QRCheckRequest(BaseModel):
    urls: List[str] = Field(default_factory=list, max_length=MAX_URLS_PER_BATCH)


class FeedbackCreateRequest(BaseModel):
    scan_id: int = Field(..., ge=1)
    target_component: str = Field(..., pattern="^(url|email)$")
    report_type: str = Field(..., pattern="^(false_positive|missed_phishing)$")
    domain_hint: Optional[str] = Field(default=None, max_length=255)


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------


def _evaluate_parsed_email(
    parsed: ParsedEmail,
    session_hash: str,
    db: Session,
) -> Dict[str, Any]:
    if not parsed.subject and not parsed.body_text:
        raise HTTPException(
            status_code=400,
            detail="Тексеру үшін хаттың тақырыбын немесе мәтінін енгізіңіз.",
        )

    email_result = email_analyzer.analyze_text(parsed.subject, parsed.body_text)

    link_results: List[Dict[str, Any]] = []
    highest_link_lvl: Optional[str] = None
    highest_link_score: Optional[float] = None
    highest_link_domain: Optional[str] = None
    any_domain_mismatch = False

    for item in parsed.links:
        analysis = url_analyzer.analyze_parsed(item.parsed)
        if item.visible_domain_mismatch:
            any_domain_mismatch = True

        link_entry = {
            **analysis,
            "source_kind": item.source_kind,
            "visible_label": item.visible_label,
            "claimed_domain": item.claimed_domain,
            "claimed_registrable_domain": item.claimed_registrable_domain,
            "visible_domain_mismatch": item.visible_domain_mismatch,
            "is_generic_label": item.is_generic_label,
            "occurrences": item.occurrences,
        }
        link_results.append(link_entry)

        lvl = analysis["risk_level"]
        prob = float(analysis["risk_probability"])
        if (
            highest_link_lvl is None
            or RISK_SEVERITY[lvl] > RISK_SEVERITY[highest_link_lvl]
            or (
                RISK_SEVERITY[lvl] == RISK_SEVERITY[highest_link_lvl]
                and (highest_link_score is None or prob > highest_link_score)
            )
        ):
            highest_link_lvl = lvl
            highest_link_score = prob
            highest_link_domain = analysis["registrable_domain"] or analysis["hostname"]

    record = ScanRecord(
        session_hash=session_hash,
        source_type="email",
        link_risk_level=highest_link_lvl,
        link_risk_score=highest_link_score,
        email_risk_level=email_result["risk_level"],
        email_risk_score=float(email_result["risk_probability"]),
        link_count=len(link_results),
        domain_summary=sanitize_domain_summary(highest_link_domain or parsed.from_registrable_domain),
        has_domain_mismatch=any_domain_mismatch,
        has_reply_to_mismatch=parsed.reply_to_mismatch,
        is_demo_model=bool(email_analyzer.is_demo_data or url_analyzer.is_demo_data),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "scan_id": record.id,
        "input_mode": parsed.input_mode,
        "subject_preview": parsed.subject[:200] if parsed.subject else "",
        "email_assessment": email_result,
        "header_signals": {
            "from_address": parsed.from_address,
            "from_domain": parsed.from_domain,
            "from_registrable_domain": parsed.from_registrable_domain,
            "reply_to_address": parsed.reply_to_address,
            "reply_to_domain": parsed.reply_to_domain,
            "reply_to_registrable_domain": parsed.reply_to_registrable_domain,
            "reply_to_mismatch": parsed.reply_to_mismatch,
            "reply_to_warning_kk": (
                f"From ({parsed.from_registrable_domain}) және Reply-To ({parsed.reply_to_registrable_domain}) "
                "домендері сәйкес келмейді. Жауап басқа доменге бағытталуы мүмкін — мұқият тексеріңіз."
                if parsed.reply_to_mismatch
                else None
            ),
        },
        "link_summary": {
            "link_count": len(link_results),
            "invalid_link_count": parsed.invalid_link_count,
            "highest_link_risk_level": highest_link_lvl,
            "highest_link_risk_label_kk": (
                RISK_LABELS_KK[highest_link_lvl] if highest_link_lvl else None
            ),
            "highest_link_risk_score": highest_link_score,
            "has_domain_mismatch": any_domain_mismatch,
        },
        "links": link_results,
        "attachment_names": parsed.attachment_names,
    }


def _serialize_scan_record(rec: ScanRecord) -> Dict[str, Any]:
    created_iso = rec.created_at.isoformat() if rec.created_at else ""
    return {
        "id": rec.id,
        "created_at": created_iso,
        "source_type": rec.source_type,
        "source_label_kk": SOURCE_LABELS_KK.get(rec.source_type, rec.source_type),
        "link_risk_level": rec.link_risk_level,
        "link_risk_label_kk": RISK_LABELS_KK.get(rec.link_risk_level) if rec.link_risk_level else None,
        "link_risk_percent": round(rec.link_risk_score * 100.0, 1) if rec.link_risk_score is not None else None,
        "email_risk_level": rec.email_risk_level,
        "email_risk_label_kk": RISK_LABELS_KK.get(rec.email_risk_level) if rec.email_risk_level else None,
        "email_risk_percent": round(rec.email_risk_score * 100.0, 1) if rec.email_risk_score is not None else None,
        "link_count": rec.link_count,
        "domain_summary": rec.domain_summary,
        "has_domain_mismatch": rec.has_domain_mismatch,
        "has_reply_to_mismatch": rec.has_reply_to_mismatch,
        "is_demo_model": rec.is_demo_model,
        "feedback": [
            {
                "id": fb.id,
                "target_component": fb.target_component,
                "report_type": fb.report_type,
                "report_label_kk": REPORT_TYPE_LABELS_KK.get(fb.report_type, fb.report_type),
                "created_at": fb.created_at.isoformat() if fb.created_at else "",
            }
            for fb in rec.feedback_items
        ],
    }


# ---------------------------------------------------------------------------
# HTML Pages
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def home_page(request: Request):
    token, _shash, needs_set = resolve_session(request)
    response = templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_title": APP_TITLE,
            "thesis_title": THESIS_TITLE,
            "active_nav": "check",
            "is_demo_url": url_analyzer.is_demo_data,
            "is_demo_email": email_analyzer.is_demo_data,
            "demo_safe_url": DEMO_SAFE_URL,
            "demo_phishing_url": DEMO_SHARED_PHISHING_URL,
            "demo_ip_url": DEMO_IP_URL,
        },
    )
    if needs_set:
        attach_session_cookie(request, response, token)
    return response


@app.get("/history", response_class=HTMLResponse)
async def history_page(request: Request):
    token, _shash, needs_set = resolve_session(request)
    response = templates.TemplateResponse(
        request=request,
        name="history.html",
        context={
            "app_title": APP_TITLE,
            "thesis_title": THESIS_TITLE,
            "active_nav": "history",
            "is_demo_url": url_analyzer.is_demo_data,
            "is_demo_email": email_analyzer.is_demo_data,
        },
    )
    if needs_set:
        attach_session_cookie(request, response, token)
    return response


@app.get("/evaluation", response_class=HTMLResponse)
async def evaluation_page(request: Request):
    token, _shash, needs_set = resolve_session(request)
    report = load_evaluation_report()
    response = templates.TemplateResponse(
        request=request,
        name="evaluation.html",
        context={
            "app_title": APP_TITLE,
            "thesis_title": THESIS_TITLE,
            "active_nav": "evaluation",
            "report": report,
            "url_eval": report.get("url_model"),
            "email_eval": report.get("email_model"),
        },
    )
    if needs_set:
        attach_session_cookie(request, response, token)
    return response


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "app": APP_TITLE,
        "url_model_demo": url_analyzer.is_demo_data,
        "email_model_demo": email_analyzer.is_demo_data,
    }


# ---------------------------------------------------------------------------
# Checker API Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/check/url")
async def api_check_url(
    payload: URLCheckRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)
    try:
        result = url_analyzer.analyze(payload.url)
    except URLValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = ScanRecord(
        session_hash=session_hash,
        source_type="url",
        link_risk_level=result["risk_level"],
        link_risk_score=float(result["risk_probability"]),
        email_risk_level=None,
        email_risk_score=None,
        link_count=1,
        domain_summary=sanitize_domain_summary(result["registrable_domain"] or result["hostname"]),
        is_demo_model=bool(result["is_demo_data"]),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    body = {"scan_id": record.id, "result": result}
    resp = JSONResponse(content=body)
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


@app.post("/api/check/email/paste")
async def api_check_email_paste(
    payload: EmailPasteRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)
    if not payload.subject.strip() and not payload.body.strip():
        raise HTTPException(
            status_code=400,
            detail="Талдау үшін хаттың тақырыбын немесе мәтінін енгізіңіз.",
        )

    parsed = parse_pasted_email(
        subject=payload.subject,
        body=payload.body,
        from_header=payload.from_header,
        reply_to_header=payload.reply_to_header,
    )
    data = _evaluate_parsed_email(parsed, session_hash, db)
    resp = JSONResponse(content=data)
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


@app.post("/api/check/email/upload")
async def api_check_email_upload(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)

    filename = (file.filename or "").lower()
    if not filename.endswith(".eml"):
        raise HTTPException(
            status_code=400,
            detail="Тек .eml пішіміндегі электрондық пошта файлдарына қолдау көрсетіледі.",
        )

    raw_bytes = await file.read(MAX_EML_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_EML_UPLOAD_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Файл өлшемі тым үлкен (ең көбі 2 МБ рұқсат етіледі).",
        )

    try:
        parsed = parse_eml_bytes(raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=".eml файлын оқу мүмкін болмады. Файл құрылымының дұрыстығын тексеріңіз.",
        ) from exc

    data = _evaluate_parsed_email(parsed, session_hash, db)
    resp = JSONResponse(content=data)
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


@app.post("/api/check/qr")
async def api_check_qr_urls(
    payload: QRCheckRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Receive ONLY decoded, validated HTTP/HTTPS URLs from the browser QR decoder.
    Original QR images and non-web payloads never leave the user's browser.
    """
    token, session_hash, needs_set = resolve_session(request)

    if not payload.urls:
        raise HTTPException(
            status_code=400,
            detail="Тексеру үшін QR-кодтан оқылған кемінде бір HTTP немесе HTTPS сілтемесі қажет.",
        )

    seen_keys: set[str] = set()
    results: List[Dict[str, Any]] = []
    invalid_count = 0

    for raw in payload.urls[:MAX_URLS_PER_BATCH]:
        try:
            parsed = validate_and_parse_url(raw)
        except URLValidationError:
            invalid_count += 1
            continue
        if parsed.dedup_key in seen_keys:
            continue
        seen_keys.add(parsed.dedup_key)
        results.append(url_analyzer.analyze_parsed(parsed))

    if not results:
        raise HTTPException(
            status_code=400,
            detail="QR-кодтан жарамды HTTP немесе HTTPS веб-сілтеме табылмады.",
        )

    highest_lvl = highest_risk_level([r["risk_level"] for r in results])
    top_entry = max(
        results,
        key=lambda r: (RISK_SEVERITY[r["risk_level"]], float(r["risk_probability"])),
    )

    record = ScanRecord(
        session_hash=session_hash,
        source_type="qr",
        link_risk_level=highest_lvl,
        link_risk_score=float(top_entry["risk_probability"]),
        email_risk_level=None,
        email_risk_score=None,
        link_count=len(results),
        domain_summary=sanitize_domain_summary(
            top_entry["registrable_domain"] or top_entry["hostname"]
        ),
        is_demo_model=bool(url_analyzer.is_demo_data),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    data = {
        "scan_id": record.id,
        "link_count": len(results),
        "invalid_count": invalid_count,
        "highest_link_risk_level": highest_lvl,
        "highest_link_risk_label_kk": RISK_LABELS_KK[highest_lvl] if highest_lvl else None,
        "highest_link_risk_percent": round(float(top_entry["risk_probability"]) * 100.0, 1),
        "results": results,
    }
    resp = JSONResponse(content=data)
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


# ---------------------------------------------------------------------------
# History & Feedback API Endpoints (strictly session-isolated)
# ---------------------------------------------------------------------------


@app.get("/api/history")
async def api_get_history(
    request: Request,
    source_type: str = Query(default="all", pattern="^(all|url|email|qr)$"),
    risk_level: str = Query(default="all", pattern="^(all|low|suspicious|high)$"),
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)

    stmt = select(ScanRecord).where(ScanRecord.session_hash == session_hash)
    if source_type != "all":
        stmt = stmt.where(ScanRecord.source_type == source_type)
    if risk_level != "all":
        stmt = stmt.where(
            or_(
                ScanRecord.link_risk_level == risk_level,
                ScanRecord.email_risk_level == risk_level,
            )
        )
    stmt = stmt.order_by(desc(ScanRecord.created_at), desc(ScanRecord.id)).limit(200)

    records = list(db.scalars(stmt).all())
    resp = JSONResponse(
        content={
            "items": [_serialize_scan_record(r) for r in records],
            "total": len(records),
        }
    )
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


@app.delete("/api/history")
async def api_clear_history(
    request: Request,
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)
    records = list(
        db.scalars(select(ScanRecord).where(ScanRecord.session_hash == session_hash)).all()
    )
    deleted = len(records)
    for rec in records:
        db.delete(rec)
    db.commit()

    resp = JSONResponse(
        content={
            "deleted": deleted,
            "message_kk": "Сіздің тексеру тарихыңыз сәтті тазартылды.",
        }
    )
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


@app.post("/api/feedback")
async def api_submit_feedback(
    payload: FeedbackCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    token, session_hash, needs_set = resolve_session(request)

    scan = db.scalar(
        select(ScanRecord).where(
            ScanRecord.id == payload.scan_id,
            ScanRecord.session_hash == session_hash,
        )
    )
    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Бұл сессияға тиесілі тексеру жазбасы табылмады.",
        )

    reported_lvl = (
        scan.email_risk_level if payload.target_component == "email" else scan.link_risk_level
    )
    fb = FeedbackRecord(
        scan_id=scan.id,
        session_hash=session_hash,
        target_component=payload.target_component,
        report_type=payload.report_type,
        reported_risk_level=reported_lvl,
        domain_hint=sanitize_domain_summary(payload.domain_hint or scan.domain_summary),
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)

    resp = JSONResponse(
        content={
            "id": fb.id,
            "scan_id": scan.id,
            "target_component": fb.target_component,
            "report_type": fb.report_type,
            "report_label_kk": REPORT_TYPE_LABELS_KK.get(fb.report_type, fb.report_type),
            "message_kk": "Кері байланыс сақталды. Жүйені жақсартуға үлес қосқаныңыз үшін рақмет!",
        }
    )
    if needs_set:
        attach_session_cookie(request, resp, token)
    return resp


# ---------------------------------------------------------------------------
# Demo Endpoints (strictly reserved example.* domains)
# ---------------------------------------------------------------------------


@app.get("/api/demo/email-paste")
async def api_demo_email_paste():
    return DEMO_PASTE_EMAIL


@app.get("/api/demo/email.eml")
async def api_demo_email_file():
    data = build_demo_eml_bytes()
    return Response(
        content=data,
        media_type="message/rfc822",
        headers={
            "Content-Disposition": 'attachment; filename="demo-phishing-example.eml"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/api/demo/qr.png")
async def api_demo_qr_file():
    data = build_demo_qr_png_bytes()
    return Response(
        content=data,
        media_type="image/png",
        headers={
            "Content-Disposition": 'attachment; filename="demo-qr-example.png"',
            "Cache-Control": "no-store",
        },
    )
