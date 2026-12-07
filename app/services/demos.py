"""Fictional demonstration inputs using strictly RFC 2606 reserved example domains."""

from __future__ import annotations

import io
from email.message import EmailMessage

import qrcode

# Shared suspicious example URL used across direct URL demo, demo .eml, and demo QR code
# so reviewers can immediately confirm identical risk scoring across all three workflows.
DEMO_SHARED_PHISHING_URL = (
    "http://login-verify.secure-account.example.net:8080/auth/confirm/password?session=482910&verify=1"
)

# Second link inside the demo .eml demonstrating a visible-domain mismatch:
# visible label says https://secure.example.com/account/status,
# while actual destination points to example.org.
DEMO_MISMATCH_VISIBLE_TEXT = "https://secure.example.com/account/status"
DEMO_MISMATCH_ACTUAL_URL = (
    "http://billing-update.check-session.example.org:8443/login/verify?id=9912"
)

DEMO_SAFE_URL = "https://example.com/about"
DEMO_IP_URL = "http://198.51.100.42:8080/login/verify/account?token=7731"

DEMO_PASTE_EMAIL = {
    "subject": "URGENT: Account Security Verification Required",
    "from_header": "Account Security <security@bank-portal.example.com>",
    "reply_to_header": "Verification Desk <support@alerts-desk.example.org>",
    "body": (
        "Dear Customer,\n\n"
        "We detected an unauthorized login attempt on your online account. "
        "Your access will be permanently suspended within 24 hours unless you confirm your "
        "password and billing details immediately.\n\n"
        f"Verify your account now: {DEMO_SHARED_PHISHING_URL}\n\n"
        "If you ignore this urgent security notice, your account will remain locked.\n"
        "Security Verification Team"
    ),
}


def build_demo_eml_bytes() -> bytes:
    """Build a safe fictional .eml demo file with:
    1. From vs Reply-To domain difference (example.com vs example.org)
    2. A generic button ("Verify account") hiding example.net
    3. A separate link with a visible-domain mismatch (claims example.com, goes to example.org)
    """
    msg = EmailMessage()
    msg["From"] = "Security Center <security@bank-portal.example.com>"
    msg["Reply-To"] = "Urgent Support <alerts@verify-desk.example.org>"
    msg["To"] = "student@example.edu"
    msg["Subject"] = "URGENT: Account Security Verification Required"
    msg["Date"] = "Mon, 07 Dec 2026 10:15:00 +0500"

    plain_body = (
        "Dear Customer,\n\n"
        "We detected an unusual sign-in attempt on your account. "
        "To avoid immediate account suspension, please verify your password and billing information "
        "within 24 hours.\n\n"
        f"Verify account: {DEMO_SHARED_PHISHING_URL}\n"
        f"Account status portal: {DEMO_MISMATCH_ACTUAL_URL}\n\n"
        "Security Notification Team"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<body>
  <p>Dear Customer,</p>
  <p><strong>URGENT SECURITY ALERT:</strong> We detected an unauthorized sign-in attempt on your account.
  Your account will be permanently suspended within 24 hours unless you confirm your password and billing details immediately.</p>
  <p>
    <a href="{DEMO_SHARED_PHISHING_URL}" style="background:#0f1e36;color:#fff;padding:10px 18px;text-decoration:none;">Verify account</a>
  </p>
  <p>You can also check your official account page here:
    <a href="{DEMO_MISMATCH_ACTUAL_URL}">{DEMO_MISMATCH_VISIBLE_TEXT}</a>
  </p>
  <p>Failure to confirm immediately will result in account lock.</p>
  <p>Security Notification Team</p>
</body>
</html>
"""
    msg.set_content(plain_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")
    return msg.as_bytes()


def build_demo_qr_png_bytes(payload: str = DEMO_SHARED_PHISHING_URL) -> bytes:
    """Generate a crisp PNG QR code image pointing to a reserved example domain."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
