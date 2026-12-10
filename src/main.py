"""Main background worker loop for the Autonomous Phishing Triage Agent."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from datetime import datetime, timezone
from typing import Any

from src.ai_analyst import AISecurityAnalyst
from src.config import Settings, get_settings
from src.eml_parser import parse_eml_bytes
from src.mail_client import FetchedEmailReport, MailClient
from src.threat_intel import ThreatIntelClient

logger = logging.getLogger("phishing_triage_agent")


class _JsonLogFormatter(logging.Formatter):
    """Formats logs as single-line JSON compatible with GCP Cloud Logging."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(settings: Settings) -> None:
    """Configure structured JSON or human-readable console logging."""
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(getattr(logging, settings.log_level))

    handler = logging.StreamHandler(sys.stdout)
    if settings.log_format == "json":
        handler.setFormatter(_JsonLogFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
    root_logger.addHandler(handler)


class TriageWorker:
    """Coordinates IMAP ingestion, parsing, enrichment, AI verdict, and SMTP reply."""

    def __init__(
        self,
        settings: Settings,
        mail_client: MailClient | None = None,
        threat_intel: ThreatIntelClient | None = None,
        ai_analyst: AISecurityAnalyst | None = None,
    ) -> None:
        self._settings = settings
        self._mail_client = mail_client or MailClient(settings)
        self._threat_intel = threat_intel or ThreatIntelClient(settings)
        self._ai_analyst = ai_analyst or AISecurityAnalyst(settings)
        self._stop_event = threading.Event()

    def request_shutdown(self, signum: int | None = None, _frame: Any = None) -> None:
        """Signal the worker loop to stop cleanly after the current cycle."""
        sig_name = signal.Signals(signum).name if signum else "MANUAL"
        logger.info("Shutdown requested (%s). Finishing active work...", sig_name)
        self._stop_event.set()

    def process_report(self, report: FetchedEmailReport) -> None:
        """Run the full deterministic + enrichment + Gemini triage pipeline for one report."""
        logger.info(
            "Processing report UID=%s from reporter=%s source=%s",
            report.uid,
            report.reporter_email or "unknown",
            report.source_type,
        )

        parsed_email = parse_eml_bytes(
            report.target_eml_bytes,
            source_type=report.source_type,
        )
        threat_report = self._threat_intel.enrich(parsed_email)
        verdict = self._ai_analyst.analyze(parsed_email, threat_report)

        logger.info(
            "Triage complete UID=%s verdict=%s confidence=%d%% mal_hits=%d mitre=%s",
            report.uid,
            verdict.verdict,
            verdict.confidence_score,
            threat_report.total_malicious_hits,
            ",".join(verdict.mitre_techniques) or "none",
        )
        if verdict.verdict in {"SUSPICIOUS", "MALICIOUS"}:
            logger.info("SOC technical notes UID=%s: %s", report.uid, verdict.soc_technical_notes)
        else:
            logger.debug("SOC technical notes UID=%s: %s", report.uid, verdict.soc_technical_notes)

        if self._settings.reply_enabled:
            self._mail_client.send_triage_reply(report, parsed_email, verdict)

        self._mail_client.mark_as_read(report.uid)

    def run_once(self) -> int:
        """Poll the mailbox once and process all unread reports. Returns processed count."""
        reports = self._mail_client.fetch_unread_reports()
        if not reports:
            logger.debug("No unread phishing reports found.")
            return 0

        processed = 0
        for report in reports:
            if self._stop_event.is_set():
                break
            try:
                self.process_report(report)
                processed += 1
            except Exception:
                logger.exception("Failed to process report UID=%s; leaving unread for retry.", report.uid)
        return processed

    def run_forever(self) -> None:
        """Poll continuously until SIGINT or SIGTERM is received."""
        logger.info(
            "Autonomous Phishing Triage Agent started (mailbox=%s, poll_interval=%ds, model=%s).",
            self._settings.security_email,
            self._settings.poll_interval_seconds,
            self._settings.gemini_model,
        )
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("Unhandled error during mailbox polling cycle.")
            self._stop_event.wait(timeout=self._settings.poll_interval_seconds)

        logger.info("Autonomous Phishing Triage Agent stopped cleanly.")


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for the phishing triage worker."""
    parser = argparse.ArgumentParser(description="Autonomous Phishing Triage Agent")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single polling cycle and exit (useful for cron/Cloud Run jobs).",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings)

    worker = TriageWorker(settings)
    signal.signal(signal.SIGINT, worker.request_shutdown)
    signal.signal(signal.SIGTERM, worker.request_shutdown)

    if args.once:
        worker.run_once()
    else:
        worker.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
