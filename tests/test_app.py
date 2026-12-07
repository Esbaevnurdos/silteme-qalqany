"""Comprehensive automated test suite for «Сілтеме Қалқаны» (Link Shield)."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.database import FeedbackRecord, ScanRecord, build_engine, get_db, init_db
from app.main import app
from app.services.demos import (
    DEMO_MISMATCH_ACTUAL_URL,
    DEMO_SAFE_URL,
    DEMO_SHARED_PHISHING_URL,
    build_demo_eml_bytes,
)
from app.services.email_analyzer import email_analyzer
from app.services.url_analyzer import url_analyzer


@pytest.fixture()
def test_db_path(tmp_path: Path) -> Path:
    return tmp_path / "test_silteme.db"


@pytest.fixture()
def client_factory(test_db_path: Path):
    """Creates independent TestClients (separate browser cookie jars) sharing one SQLite file."""
    url_analyzer.load()
    email_analyzer.load()

    eng = build_engine(f"sqlite:///{test_db_path.as_posix()}")
    init_db(eng)
    TestSession = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    def _override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    clients = []

    def _make_client() -> TestClient:
        c = TestClient(app)
        clients.append(c)
        return c

    yield _make_client, TestSession, eng

    for c in clients:
        c.close()
    app.dependency_overrides.clear()
    eng.dispose()


def test_url_checker_valid_and_malformed(client_factory, monkeypatch):
    make_client, _, _ = client_factory
    client = make_client()

    # Prove zero network/DNS activity during URL analysis
    def _forbid_network(*args, **kwargs):
        raise AssertionError("Server attempted outbound network or DNS resolution!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    # Valid safe URL
    r_safe = client.post("/api/check/url", json={"url": DEMO_SAFE_URL})
    assert r_safe.status_code == 200
    safe_res = r_safe.json()["result"]
    assert safe_res["hostname"] == "example.com"
    assert safe_res["registrable_domain"] == "example.com"
    assert safe_res["risk_label_kk"] in ("Төмен қауіп", "Күмәнді", "Жоғары қауіп")
    assert len(safe_res["explanations"]) >= 3
    assert "кепілдік бермейді" in safe_res["low_risk_disclaimer_kk"]

    # Valid suspicious URL with non-default port and subdomains
    r_phish = client.post("/api/check/url", json={"url": DEMO_SHARED_PHISHING_URL})
    assert r_phish.status_code == 200
    phish_res = r_phish.json()["result"]
    assert phish_res["hostname"] == "login-verify.secure-account.example.net"
    assert phish_res["registrable_domain"] == "example.net"
    assert phish_res["has_non_default_port"] is True
    assert phish_res["risk_level"] in ("suspicious", "high")

    # Malformed / unsupported URLs
    bad_inputs = [
        "javascript:alert(1)",
        "ftp://example.com/file.zip",
        "not-a-valid-url",
        "http://example.com:99999/test",
        "https://example .com/space",
        "   ",
    ]
    for bad in bad_inputs:
        resp = client.post("/api/check/url", json={"url": bad})
        assert resp.status_code in (400, 422), f"Expected error for {bad!r}, got {resp.status_code}"


def test_email_without_links_gets_assessment(client_factory, monkeypatch):
    make_client, _, _ = client_factory
    client = make_client()

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Outbound network forbidden!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    resp = client.post(
        "/api/check/email/paste",
        json={
            "subject": "URGENT: Confirm your password immediately",
            "body": (
                "Dear customer, your banking account has been suspended due to unauthorized activity. "
                "Please reply immediately with your account verification details to avoid permanent lock."
            ),
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["link_summary"]["link_count"] == 0
    assert data["link_summary"]["highest_link_risk_level"] is None
    assert data["email_assessment"]["risk_level"] in ("low", "suspicious", "high")
    assert data["email_assessment"]["risk_label_kk"] in ("Төмен қауіп", "Күмәнді", "Жоғары қауіп")


def test_demo_eml_reveals_generic_button_and_flags_domain_mismatch(client_factory, monkeypatch):
    make_client, _, _ = client_factory
    client = make_client()

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Outbound network forbidden!")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    eml_bytes = build_demo_eml_bytes()
    resp = client.post(
        "/api/check/email/upload",
        files={"file": ("demo-phishing-example.eml", eml_bytes, "message/rfc822")},
    )
    assert resp.status_code == 200
    data = resp.json()

    # From vs Reply-To domain difference flagged separately
    assert data["header_signals"]["reply_to_mismatch"] is True
    assert data["header_signals"]["from_registrable_domain"] == "example.com"
    assert data["header_signals"]["reply_to_registrable_domain"] == "example.org"

    # Separate email text assessment present
    assert data["email_assessment"]["risk_level"] in ("low", "suspicious", "high")

    # Deduplicated links: both generic button and visible-domain mismatch present
    links = data["links"]
    assert len(links) == 2

    generic_links = [l for l in links if l["is_generic_label"]]
    mismatch_links = [l for l in links if l["visible_domain_mismatch"]]

    assert len(generic_links) == 1
    assert generic_links[0]["visible_label"] == "Verify account"
    assert generic_links[0]["registrable_domain"] == "example.net"

    assert len(mismatch_links) == 1
    assert mismatch_links[0]["claimed_registrable_domain"] == "example.com"
    assert mismatch_links[0]["registrable_domain"] == "example.org"
    assert mismatch_links[0]["normalized_url"] == DEMO_MISMATCH_ACTUAL_URL


def test_same_url_identical_result_across_url_email_and_qr(client_factory):
    make_client, _, _ = client_factory
    client = make_client()

    # 1. Direct URL check
    r_url = client.post("/api/check/url", json={"url": DEMO_SHARED_PHISHING_URL})
    assert r_url.status_code == 200
    direct = r_url.json()["result"]

    # 2. Email extraction (.eml)
    r_eml = client.post(
        "/api/check/email/upload",
        files={"file": ("demo.eml", build_demo_eml_bytes(), "message/rfc822")},
    )
    assert r_eml.status_code == 200
    from_email = next(
        l for l in r_eml.json()["links"] if l["normalized_url"] == DEMO_SHARED_PHISHING_URL
    )

    # 3. QR decoded URL
    r_qr = client.post("/api/check/qr", json={"urls": [DEMO_SHARED_PHISHING_URL, DEMO_SHARED_PHISHING_URL]})
    assert r_qr.status_code == 200
    qr_data = r_qr.json()
    assert qr_data["link_count"] == 1  # Deduplicated
    from_qr = qr_data["results"][0]

    for key in ("risk_level", "risk_label_kk", "risk_probability", "hostname", "registrable_domain", "explanations"):
        assert direct[key] == from_email[key] == from_qr[key], f"Mismatch on {key}"


def test_privacy_session_isolation_filters_feedback_and_restart_persistence(client_factory, test_db_path):
    make_client, TestSession, _ = client_factory
    visitor_a = make_client()
    visitor_b = make_client()

    # Visitor A runs a URL scan and an email scan with secret query/body
    secret_url = "https://example.com/private/path?secret_token=SUPERSECRET999"
    secret_body = "Confidential body text DO_NOT_STORE_ME_777 with link https://example.org/x?p=9"

    r1 = visitor_a.post("/api/check/url", json={"url": secret_url})
    assert r1.status_code == 200
    scan_id_a = r1.json()["scan_id"]

    r2 = visitor_a.post(
        "/api/check/email/paste",
        json={"subject": "PRIVATE_SUBJ_888", "body": secret_body},
    )
    assert r2.status_code == 200

    # Verify DB stores ZERO raw URLs, paths, queries, or email contents
    raw_db_bytes = test_db_path.read_bytes()
    assert b"SUPERSECRET999" not in raw_db_bytes
    assert b"DO_NOT_STORE_ME_777" not in raw_db_bytes
    assert b"PRIVATE_SUBJ_888" not in raw_db_bytes
    assert b"/private/path" not in raw_db_bytes

    # Visitor A sees 2 scans; Visitor B sees 0 scans
    hist_a = visitor_a.get("/api/history").json()
    hist_b = visitor_b.get("/api/history").json()
    assert hist_a["total"] == 2
    assert hist_b["total"] == 0

    # Visitor B CANNOT submit feedback on Visitor A's scan
    fb_b = visitor_b.post(
        "/api/feedback",
        json={"scan_id": scan_id_a, "target_component": "url", "report_type": "false_positive"},
    )
    assert fb_b.status_code == 404

    # Visitor A CAN submit feedback on own scan
    fb_a = visitor_a.post(
        "/api/feedback",
        json={"scan_id": scan_id_a, "target_component": "url", "report_type": "false_positive"},
    )
    assert fb_a.status_code == 200

    # Filter by source_type
    hist_a_email = visitor_a.get("/api/history?source_type=email").json()
    assert hist_a_email["total"] == 1
    assert hist_a_email["items"][0]["source_type"] == "email"

    # Simulate app restart: create brand-new DB engine on the same SQLite file
    fresh_engine = build_engine(f"sqlite:///{test_db_path.as_posix()}")
    FreshSession = sessionmaker(bind=fresh_engine)
    with FreshSession() as s:
        persisted_scans = list(s.scalars(select(ScanRecord)).all())
        persisted_fb = list(s.scalars(select(FeedbackRecord)).all())
        assert len(persisted_scans) == 2
        assert len(persisted_fb) == 1
    fresh_engine.dispose()

    # Visitor B clearing history does NOT affect Visitor A
    visitor_b.delete("/api/history")
    assert visitor_a.get("/api/history").json()["total"] == 2

    # Visitor A clears own history
    del_a = visitor_a.delete("/api/history")
    assert del_a.status_code == 200
    assert del_a.json()["deleted"] == 2
    assert visitor_a.get("/api/history").json()["total"] == 0


def test_pages_and_demo_downloads(client_factory):
    make_client, _, _ = client_factory
    client = make_client()

    for path in ("/", "/history", "/evaluation", "/health"):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} failed with {resp.status_code}"

    eval_html = client.get("/evaluation").text
    assert "Precision" in eval_html
    assert "Recall" in eval_html
    assert "F1" in eval_html
    assert "Қателер матрицасы" in eval_html

    eml_dl = client.get("/api/demo/email.eml")
    assert eml_dl.status_code == 200
    assert b"Verify account" in eml_dl.content

    qr_dl = client.get("/api/demo/qr.png")
    assert qr_dl.status_code == 200
    assert qr_dl.content[:8] == b"\x89PNG\r\n\x1a\n"


def test_qr_multi_url_highest_risk_and_non_web_rejection(client_factory):
    make_client, _, _ = client_factory
    client = make_client()

    # Non-web payload only -> rejected cleanly with Kazakh error
    r_bad = client.post("/api/check/qr", json={"urls": ["WIFI:T:WPA;S:Guest;P:1234;;", "plain text"]})
    assert r_bad.status_code == 400

    # Mixed safe + phishing URLs -> returns both, highest risk reflects phishing URL
    r_multi = client.post(
        "/api/check/qr",
        json={"urls": [DEMO_SAFE_URL, DEMO_SHARED_PHISHING_URL, DEMO_SAFE_URL]},
    )
    assert r_multi.status_code == 200
    data = r_multi.json()
    assert data["link_count"] == 2
    assert data["highest_link_risk_level"] in ("suspicious", "high")


def test_eml_validation_and_script_stripping(client_factory):
    make_client, _, _ = client_factory
    client = make_client()

    # Reject non-.eml extension
    r_ext = client.post(
        "/api/check/email/upload",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert r_ext.status_code == 400

    # HTML with script & remote tracker img is parsed safely as data only
    raw_eml = (
        b"From: sender@example.com\r\n"
        b"Subject: Test HTML safety\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<html><body><script>alert('xss')</script>"
        b"<img src='http://tracker.example.net/pixel.png'>"
        b"<p>Please review your account notice.</p>"
        b"<a href='https://example.com/docs'>Read guide</a></body></html>"
    )
    r_ok = client.post(
        "/api/check/email/upload",
        files={"file": ("safe.eml", raw_eml, "message/rfc822")},
    )
    assert r_ok.status_code == 200
    data = r_ok.json()
    assert data["link_summary"]["link_count"] == 1
    assert data["links"][0]["hostname"] == "example.com"
    assert data["links"][0]["is_generic_label"] is True

