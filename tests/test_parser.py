"""Unit tests for deterministic .eml parsing, IOC extraction, and hashing."""

from __future__ import annotations

import base64
import hashlib
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

from src.eml_parser import parse_eml_bytes
from src.mail_client import _is_automated_message, extract_target_eml

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_parse_safe_eml_headers_auth_and_urls() -> None:
    raw_bytes = (SAMPLES_DIR / "sample_safe.eml").read_bytes()
    parsed = parse_eml_bytes(raw_bytes, source_type="attached_eml")

    assert parsed.from_address == "notifications@github.com"
    assert parsed.from_display_name == "GitHub Notifications"
    assert parsed.return_path == "bounce+99421@github.com"
    assert parsed.reply_to == "noreply@github.com"
    assert parsed.originating_ip == "140.82.112.25"
    assert len(parsed.received_chain) == 2

    assert parsed.auth_checks.spf.status == "pass"
    assert parsed.auth_checks.dkim.status == "pass"
    assert parsed.auth_checks.dmarc.status == "pass"
    assert parsed.auth_checks.display_name_spoofing is False
    assert parsed.auth_checks.from_return_path_mismatch is False
    assert parsed.auth_checks.reply_to_mismatch is False

    assert "https://github.com/company-corp/security-tools/pull/42" in parsed.urls
    assert "https://github.com/settings/notifications" in parsed.urls
    assert parsed.domains == ["github.com"]
    assert parsed.attachments == []


def test_parse_phishing_eml_spoofing_iocs_and_in_memory_hash() -> None:
    raw_bytes = (SAMPLES_DIR / "sample_phishing.eml").read_bytes()
    parsed = parse_eml_bytes(raw_bytes, source_type="attached_eml")

    assert parsed.from_address == "alert-notice@micr0soft-verify-support.com"
    assert parsed.originating_ip == "185.220.101.42"
    assert parsed.auth_checks.spf.status == "fail"
    assert parsed.auth_checks.dkim.status == "none"
    assert parsed.auth_checks.dmarc.status == "fail"

    assert parsed.auth_checks.display_name_spoofing is True
    assert parsed.auth_checks.display_name_spoofing_reason is not None
    assert "microsoft.com" in parsed.auth_checks.display_name_spoofing_reason
    assert parsed.auth_checks.from_return_path_mismatch is True
    assert parsed.auth_checks.reply_to_mismatch is True

    assert "https://login-micr0soft-verify.com/auth/sso?session=9812" in parsed.urls
    assert "https://cdn-auth-portal.evil-phish-example.net/login" in parsed.urls
    assert "https://login-micr0soft-verify.com/harvest" in parsed.urls
    assert "login-micr0soft-verify.com" in parsed.domains
    assert "cdn-auth-portal.evil-phish-example.net" in parsed.domains
    assert any("Security_Verify_Form.html" in item for item in parsed.suspicious_attachments)

    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.filename == "Security_Verify_Form.html"
    assert att.content_type == "application/octet-stream"

    expected_payload = base64.b64decode(
        "PCFET0NUWVBFIGh0bWw+PGh0bWw+PGJvZHk+PGZvcm0gYWN0aW9uPSJodHRwczovL2xvZ2luLW1p"
        "Y3Iwc29mdC12ZXJpZnkuY29tL2hhcnZlc3QiPjxpbnB1dCB0eXBlPSJwYXNzd29yZCIgbmFtZT0i"
        "cHciPjwvZm9ybT48L2JvZHk+PC9odG1sPg=="
    )
    assert att.size_bytes == len(expected_payload)
    assert att.sha256 == hashlib.sha256(expected_payload).hexdigest()


def test_extract_target_eml_from_forwarded_attachment_and_fallback() -> None:
    phish_bytes = (SAMPLES_DIR / "sample_phishing.eml").read_bytes()
    phish_msg = BytesParser(policy=policy.default).parsebytes(phish_bytes)

    # Case 1: Standard "Forward as Attachment" (message/rfc822)
    wrapper_rfc822 = EmailMessage()
    wrapper_rfc822["From"] = "reporter@company-corp.com"
    wrapper_rfc822["To"] = "soc@company-corp.com"
    wrapper_rfc822["Subject"] = "Fwd: Suspicious email"
    wrapper_rfc822.set_content("Please inspect the attached email.")
    wrapper_rfc822.add_attachment(phish_msg, filename="suspicious.eml")

    extracted_bytes, source_type = extract_target_eml(wrapper_rfc822.as_bytes())
    assert source_type == "attached_eml"
    parsed = parse_eml_bytes(extracted_bytes, source_type=source_type)
    assert parsed.from_address == "alert-notice@micr0soft-verify-support.com"

    # Case 2: .eml attached as application/octet-stream
    wrapper_octet = EmailMessage()
    wrapper_octet["From"] = "reporter@company-corp.com"
    wrapper_octet["To"] = "soc@company-corp.com"
    wrapper_octet["Subject"] = "Fwd: Suspicious .eml file"
    wrapper_octet.set_content("Attached file.")
    wrapper_octet.add_attachment(
        phish_bytes,
        maintype="application",
        subtype="octet-stream",
        filename="phish.eml",
    )
    octet_bytes, octet_source = extract_target_eml(wrapper_octet.as_bytes())
    assert octet_source == "attached_eml"
    assert parse_eml_bytes(octet_bytes, source_type=octet_source).originating_ip == "185.220.101.42"

    # Case 3: Fallback when no .eml attachment exists
    plain_msg = EmailMessage()
    plain_msg["From"] = "user@company-corp.com"
    plain_msg["To"] = "soc@company-corp.com"
    plain_msg["Subject"] = "Direct report"
    plain_msg.set_content("Check https://example.org/test")

    fallback_bytes, fallback_source = extract_target_eml(plain_msg.as_bytes())
    assert fallback_source == "raw_fallback"
    parsed_fallback = parse_eml_bytes(fallback_bytes, source_type=fallback_source)
    assert parsed_fallback.urls == ["https://example.org/test"]


def test_advanced_phishing_indicators_boilerplate_filter_and_loop_guard() -> None:
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "user@company.com"
    msg["Subject"] = "Verify account"
    msg.add_alternative(
        """
        <html xmlns="http://www.w3.org/1999/xhtml">
          <body>
            <a href="https://xn--microsft-1qa.evil-site.xyz/login">https://login.microsoft.com/auth</a>
            <a href="http://185.220.101.42/payload">Download</a>
            <a href="https://bit.ly/3phish">Short link</a>
          </body>
        </html>
        """,
        subtype="html",
    )

    parsed = parse_eml_bytes(msg.as_bytes(), source_type="raw_fallback")
    assert all("w3.org" not in u for u in parsed.urls)
    assert len(parsed.link_mismatches) == 1
    assert "evil-site.xyz" in parsed.link_mismatches[0]
    assert any("Punycode" in item for item in parsed.suspicious_url_indicators)
    assert any("IP-literal" in item for item in parsed.suspicious_url_indicators)
    assert any("URL shortener" in item for item in parsed.suspicious_url_indicators)

    auto_msg = EmailMessage()
    auto_msg["Auto-Submitted"] = "auto-replied"
    assert _is_automated_message(auto_msg, "ooo@company.com", "soc@company.com") is True
    normal_msg = EmailMessage()
    assert _is_automated_message(normal_msg, "soc@company.com", "soc@company.com") is True
    assert _is_automated_message(normal_msg, "employee@company.com", "soc@company.com") is False
