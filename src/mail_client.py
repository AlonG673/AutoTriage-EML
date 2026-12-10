"""IMAP poller and SMTP auto-responder for suspected phishing reports."""

from __future__ import annotations

import html
import imaplib
import logging
import smtplib
import ssl
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from typing import TYPE_CHECKING, Literal, Optional

if TYPE_CHECKING:
    from src.config import Settings
from src.models import AIAnalysisVerdict, ParsedEmail, VerdictType

logger = logging.getLogger(__name__)

_VERDICT_DISPLAY: dict[VerdictType, tuple[str, str, str]] = {
    "SAFE": (
        "SAFE",
        "#15803d",
        "This email was analyzed and appears legitimate. You may proceed as normal, while remaining cautious of unexpected requests.",
    ),
    "SUSPICIOUS": (
        "SUSPICIOUS",
        "#b45309",
        "This email contains suspicious indicators. Do not click any links, download attachments, or reply to the sender until cleared by the Security Operations Center (SOC).",
    ),
    "MALICIOUS": (
        "MALICIOUS",
        "#b91c1c",
        "SECURITY ALERT: This email was classified as malicious/phishing. Delete it immediately, do not click any links, and do not enter credentials. If you already interacted with it, contact the Security team immediately.",
    ),
}


@dataclass(frozen=True)
class FetchedEmailReport:
    """Represents an unread report pulled from the security mailbox."""

    uid: str
    reporter_email: str
    reporter_subject: str
    reporter_message_id: Optional[str]
    target_eml_bytes: bytes
    source_type: Literal["attached_eml", "raw_fallback"]
    is_auto_submitted: bool = False


def _is_automated_message(wrapper: EmailMessage, reporter_email: str, security_email: str) -> bool:
    """Detect automated bounces, loops, or auto-replies to prevent SMTP mail loops."""
    if reporter_email and reporter_email.strip().lower() == security_email.strip().lower():
        return True
    local_part = reporter_email.split("@")[0].strip().lower() if "@" in reporter_email else ""
    if local_part in {"mailer-daemon", "postmaster"}:
        return True
    auto_submitted = str(wrapper.get("Auto-Submitted") or "").strip().lower()
    if auto_submitted and auto_submitted != "no":
        return True
    precedence = str(wrapper.get("Precedence") or "").strip().lower()
    if precedence in {"bulk", "junk", "list"}:
        return True
    return False


def extract_target_eml(raw_wrapper_bytes: bytes) -> tuple[bytes, Literal["attached_eml", "raw_fallback"]]:
    """Extract an attached .eml payload from a forwarded report, or fall back to raw bytes."""
    wrapper_msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(  # type: ignore[assignment]
        raw_wrapper_bytes
    )

    for part in wrapper_msg.walk():
        content_type = (part.get_content_type() or "").lower()
        filename = (part.get_filename() or "").lower()

        if content_type == "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list) and payload:
                inner = payload[0]
                if hasattr(inner, "as_bytes"):
                    return inner.as_bytes(), "attached_eml"
            decoded = part.get_payload(decode=True)
            if decoded:
                return decoded, "attached_eml"

        if part.is_multipart():
            continue

        if filename.endswith(".eml"):
            decoded = part.get_payload(decode=True)
            if decoded:
                return decoded, "attached_eml"

    return raw_wrapper_bytes, "raw_fallback"


class MailClient:
    """Handles IMAP SSL ingestion of reported phishing emails and SMTP SSL replies."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._ssl_context = ssl.create_default_context()

    def fetch_unread_reports(self) -> list[FetchedEmailReport]:
        """Connect to IMAP via SSL and fetch unread reports without marking them read yet."""
        reports: list[FetchedEmailReport] = []
        client = imaplib.IMAP4_SSL(
            self._settings.imap_server,
            self._settings.imap_port,
            ssl_context=self._ssl_context,
        )
        try:
            client.login(
                self._settings.security_email,
                self._settings.imap_password.get_secret_value(),
            )
            status, _ = client.select(self._settings.imap_folder)
            if status != "OK":
                raise RuntimeError(f"Failed to select IMAP folder '{self._settings.imap_folder}'.")

            search_status, uid_data = client.uid("search", None, "UNSEEN")
            if search_status != "OK" or not uid_data or not uid_data[0]:
                return reports

            uids = uid_data[0].decode("ascii", errors="ignore").split()
            for uid in uids:
                fetch_status, msg_data = client.uid("fetch", uid, "(BODY.PEEK[])")
                if fetch_status != "OK" or not msg_data:
                    logger.warning("Failed to fetch IMAP message UID %s", uid)
                    continue

                raw_bytes = self._extract_raw_bytes_from_fetch(msg_data)
                if not raw_bytes:
                    logger.warning("Empty message payload for IMAP UID %s", uid)
                    continue

                wrapper: EmailMessage = BytesParser(policy=policy.default).parsebytes(  # type: ignore[assignment]
                    raw_bytes
                )
                reply_to_or_from = str(wrapper.get("Reply-To") or wrapper.get("From") or "")
                _, reporter_addr = parseaddr(reply_to_or_from)
                reporter_email = reporter_addr.strip()
                reporter_subject = str(wrapper.get("Subject") or "Suspected Phishing Report").strip()
                reporter_message_id = str(wrapper.get("Message-ID") or "").strip() or None

                target_bytes, source_type = extract_target_eml(raw_bytes)
                is_auto = _is_automated_message(
                    wrapper, reporter_email, self._settings.security_email
                )
                reports.append(
                    FetchedEmailReport(
                        uid=uid,
                        reporter_email=reporter_email,
                        reporter_subject=reporter_subject,
                        reporter_message_id=reporter_message_id,
                        target_eml_bytes=target_bytes,
                        source_type=source_type,
                        is_auto_submitted=is_auto,
                    )
                )
        finally:
            try:
                client.logout()
            except Exception:
                pass

        return reports

    def mark_as_read(self, uid: str) -> None:
        """Mark a processed email UID as Seen in the IMAP mailbox."""
        client = imaplib.IMAP4_SSL(
            self._settings.imap_server,
            self._settings.imap_port,
            ssl_context=self._ssl_context,
        )
        try:
            client.login(
                self._settings.security_email,
                self._settings.imap_password.get_secret_value(),
            )
            client.select(self._settings.imap_folder)
            client.uid("store", uid, "+FLAGS", r"(\Seen)")
        finally:
            try:
                client.logout()
            except Exception:
                pass

    @staticmethod
    def _extract_raw_bytes_from_fetch(msg_data: list) -> bytes:
        """Extract raw RFC-822 bytes from an imaplib fetch response tuple list."""
        for item in msg_data:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                return bytes(item[1])
        return b""

    def send_triage_reply(
        self,
        report: FetchedEmailReport,
        parsed_email: ParsedEmail,
        verdict: AIAnalysisVerdict,
    ) -> None:
        """Send an HTML + plain-text English triage response via SMTP SSL."""
        if not report.reporter_email:
            logger.warning("Skipping SMTP reply for UID %s: missing reporter address.", report.uid)
            return
        if report.is_auto_submitted:
            logger.info(
                "Skipping SMTP reply for UID %s (%s): automated/self sender detected (loop guard).",
                report.uid,
                report.reporter_email,
            )
            return

        verdict_label, badge_color, action_guidance = _VERDICT_DISPLAY[verdict.verdict]
        subject_prefix = "" if report.reporter_subject.lower().startswith("re:") else "Re: "
        reply_subject = f"{subject_prefix}[SOC Triage: {verdict_label}] {report.reporter_subject}"

        msg = EmailMessage()
        msg["From"] = self._settings.security_email
        msg["To"] = report.reporter_email
        msg["Subject"] = reply_subject
        msg["Auto-Submitted"] = "auto-replied"
        if report.reporter_message_id:
            msg["In-Reply-To"] = report.reporter_message_id
            msg["References"] = report.reporter_message_id

        indicators_text = "\n".join(f"- {item}" for item in verdict.key_indicators) or "- None"
        mitre_text = ", ".join(verdict.mitre_techniques) or "N/A"

        plain_body = (
            f"SOC Triage Verdict: {verdict_label}\n"
            f"Confidence Score: {verdict.confidence_score}%\n\n"
            f"Analyzed Subject: {parsed_email.subject or '(No Subject)'}\n"
            f"Reported Sender: {parsed_email.from_header or 'Unknown'}\n\n"
            f"Recommended Action:\n{action_guidance}\n\n"
            f"Analysis Summary:\n{verdict.executive_summary}\n\n"
            f"Key Indicators:\n{indicators_text}\n\n"
            f"MITRE ATT&CK Techniques: {mitre_text}\n"
        )

        indicators_html = "".join(
            f"<li>{html.escape(item)}</li>" for item in verdict.key_indicators
        ) or "<li>No suspicious indicators observed</li>"
        mitre_html = html.escape(mitre_text)

        html_body = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head><meta charset="utf-8"></head>
<body style="font-family: Arial, sans-serif; background-color: #f8fafc; color: #0f172a; padding: 20px; direction: ltr; text-align: left;">
  <div style="max-width: 640px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden;">
    <div style="background-color: {badge_color}; color: #ffffff; padding: 16px 24px;">
      <h2 style="margin: 0; font-size: 20px;">Phishing Triage Verdict: {html.escape(verdict_label)}</h2>
      <p style="margin: 4px 0 0; font-size: 13px; opacity: 0.9;">Confidence Score: {verdict.confidence_score}%</p>
    </div>
    <div style="padding: 24px; line-height: 1.6;">
      <p style="margin-top: 0;"><strong>Recommended Action:</strong> {html.escape(action_guidance)}</p>
      <div style="background: #f1f5f9; border-radius: 6px; padding: 12px 16px; margin: 16px 0;">
        <div><strong>Analyzed Subject:</strong> {html.escape(parsed_email.subject or '(No Subject)')}</div>
        <div><strong>Sender:</strong> {html.escape(parsed_email.from_header or 'Unknown')}</div>
      </div>
      <h3 style="margin-bottom: 8px; font-size: 16px;">Analysis Summary</h3>
      <p style="margin-top: 0;">{html.escape(verdict.executive_summary)}</p>
      <h3 style="margin-bottom: 8px; font-size: 16px;">Key Indicators</h3>
      <ul style="margin-top: 0; padding-left: 20px;">{indicators_html}</ul>
      <p style="font-size: 12px; color: #475569; margin-bottom: 0;">
        <strong>MITRE ATT&amp;CK:</strong> {mitre_html}
      </p>
    </div>
  </div>
</body>
</html>"""

        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")

        with smtplib.SMTP_SSL(
            self._settings.smtp_server,
            self._settings.smtp_port,
            context=self._ssl_context,
            timeout=self._settings.http_timeout_seconds,
        ) as smtp:
            smtp.login(
                self._settings.resolved_smtp_username,
                self._settings.resolved_smtp_password,
            )
            smtp.send_message(msg)

        logger.info(
            "Sent triage verdict '%s' reply to %s for UID %s.",
            verdict.verdict,
            report.reporter_email,
            report.uid,
        )
