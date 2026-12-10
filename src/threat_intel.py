"""Threat intelligence enrichment clients for VirusTotal v3 and AbuseIPDB v2."""

from __future__ import annotations

import base64
import logging
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Callable, Optional

import requests

if TYPE_CHECKING:
    from src.config import Settings
from src.models import (
    AbuseIPDBFinding,
    ParsedEmail,
    ThreatIntelReport,
    VirusTotalFinding,
    VTReputationStats,
)

logger = logging.getLogger(__name__)

_VT_BASE_URL = "https://www.virustotal.com/api/v3"
_ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter for external API calls."""

    def __init__(
        self,
        max_calls: int,
        period_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._max_calls = max(1, max_calls)
        self._period = max(0.1, period_seconds)
        self._clock = clock
        self._sleeper = sleeper
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until a request slot is available within the configured window."""
        while True:
            with self._lock:
                now = self._clock()
                cutoff = now - self._period
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()

                if len(self._timestamps) < self._max_calls:
                    self._timestamps.append(now)
                    return

                sleep_for = (self._timestamps[0] + self._period) - now

            if sleep_for > 0:
                logger.debug("Rate limit reached; sleeping %.2fs before next VT call.", sleep_for)
                self._sleeper(sleep_for)


class _InMemoryTTLCache:
    """Thread-safe in-memory TTL cache to avoid redundant threat-intel lookups."""

    def __init__(
        self,
        ttl_seconds: float = 3600.0,
        max_entries: int = 2048,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._store: dict[str, tuple[float, object]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> object | None:
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if self._clock() >= expires_at:
                self._store.pop(key, None)
                return None
            return value

    def set(self, key: str, value: object) -> None:
        with self._lock:
            if len(self._store) >= self._max_entries:
                # Evict oldest inserted key to keep memory bounded
                oldest_key = next(iter(self._store))
                self._store.pop(oldest_key, None)
            self._store[key] = (self._clock() + self._ttl, value)


class ThreatIntelClient:
    """Queries VirusTotal API v3 and AbuseIPDB API v2 with rate-limiting and error isolation."""

    def __init__(
        self,
        settings: Settings,
        session: Optional[requests.Session] = None,
        cache_ttl_seconds: float = 3600.0,
    ) -> None:
        self._settings = settings
        self._session = session or requests.Session()
        self._vt_limiter = SlidingWindowRateLimiter(
            max_calls=settings.vt_requests_per_minute,
            period_seconds=60.0,
        )
        self._cache = _InMemoryTTLCache(ttl_seconds=cache_ttl_seconds)

    @staticmethod
    def encode_vt_url_id(url: str) -> str:
        """Encode a URL into VirusTotal's unpadded URL-safe base64 identifier."""
        return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

    def _query_virustotal(
        self,
        endpoint: str,
        ioc: str,
        ioc_type: str,
    ) -> VirusTotalFinding:
        """Execute a single rate-limited GET request against VirusTotal v3."""
        cache_key = f"vt:{ioc_type}:{ioc}"
        cached = self._cache.get(cache_key)
        if isinstance(cached, VirusTotalFinding):
            logger.debug("Threat-intel cache hit for %s (%s).", ioc_type, ioc)
            return cached

        self._vt_limiter.acquire()
        url = f"{_VT_BASE_URL}/{endpoint}"
        headers = {
            "x-apikey": self._settings.virustotal_api_key.get_secret_value(),
            "Accept": "application/json",
        }

        try:
            response = self._session.get(
                url,
                headers=headers,
                timeout=self._settings.http_timeout_seconds,
            )
            if response.status_code == 404:
                finding = VirusTotalFinding(
                    ioc=ioc,
                    ioc_type=ioc_type,  # type: ignore[arg-type]
                    stats=VTReputationStats(),
                    error="Not found in VirusTotal database.",
                )
                self._cache.set(cache_key, finding)
                return finding
            if response.status_code == 429:
                return VirusTotalFinding(
                    ioc=ioc,
                    ioc_type=ioc_type,  # type: ignore[arg-type]
                    error="VirusTotal API rate limit exceeded (HTTP 429).",
                )
            response.raise_for_status()

            payload = response.json()
            attributes = payload.get("data", {}).get("attributes", {})
            raw_stats = attributes.get("last_analysis_stats", {})
            categories_dict = attributes.get("categories", {})
            categories = (
                list(dict.fromkeys(str(v) for v in categories_dict.values()))
                if isinstance(categories_dict, dict)
                else []
            )

            finding = VirusTotalFinding(
                ioc=ioc,
                ioc_type=ioc_type,  # type: ignore[arg-type]
                stats=VTReputationStats(
                    malicious=int(raw_stats.get("malicious", 0)),
                    suspicious=int(raw_stats.get("suspicious", 0)),
                    harmless=int(raw_stats.get("harmless", 0)),
                    undetected=int(raw_stats.get("undetected", 0)),
                    timeout=int(raw_stats.get("timeout", 0)),
                ),
                reputation=attributes.get("reputation"),
                categories=categories,
            )
            self._cache.set(cache_key, finding)
            return finding
        except requests.RequestException as exc:
            logger.warning("VirusTotal request failed for %s (%s): %s", ioc_type, ioc, exc)
            return VirusTotalFinding(
                ioc=ioc,
                ioc_type=ioc_type,  # type: ignore[arg-type]
                error=f"VirusTotal request error: {exc}",
            )
        except ValueError as exc:
            logger.warning("Invalid JSON from VirusTotal for %s: %s", ioc, exc)
            return VirusTotalFinding(
                ioc=ioc,
                ioc_type=ioc_type,  # type: ignore[arg-type]
                error=f"Invalid VirusTotal JSON response: {exc}",
            )

    def _query_abuseipdb(self, ip_address: str) -> AbuseIPDBFinding:
        """Query AbuseIPDB v2 for originating sender IP reputation."""
        if not self._settings.abuseipdb_api_key:
            return AbuseIPDBFinding(
                ip_address=ip_address,
                error="AbuseIPDB API key not configured; lookup skipped.",
            )

        headers = {
            "Key": self._settings.abuseipdb_api_key.get_secret_value(),
            "Accept": "application/json",
        }
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": "90",
        }

        try:
            response = self._session.get(
                _ABUSEIPDB_CHECK_URL,
                headers=headers,
                params=params,
                timeout=self._settings.http_timeout_seconds,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            return AbuseIPDBFinding(
                ip_address=ip_address,
                abuse_confidence_score=int(data.get("abuseConfidenceScore", 0)),
                total_reports=int(data.get("totalReports", 0)),
                country_code=data.get("countryCode"),
                isp=data.get("isp"),
                usage_type=data.get("usageType"),
                is_tor=bool(data.get("isTor", False)),
            )
        except requests.RequestException as exc:
            logger.warning("AbuseIPDB request failed for %s: %s", ip_address, exc)
            return AbuseIPDBFinding(
                ip_address=ip_address,
                error=f"AbuseIPDB request error: {exc}",
            )
        except ValueError as exc:
            logger.warning("Invalid JSON from AbuseIPDB for %s: %s", ip_address, exc)
            return AbuseIPDBFinding(
                ip_address=ip_address,
                error=f"Invalid AbuseIPDB JSON response: {exc}",
            )

    def enrich(self, parsed_email: ParsedEmail) -> ThreatIntelReport:
        """Enrich extracted IOCs (URLs, domains, originating IP, attachment hashes)."""
        vt_findings: list[VirusTotalFinding] = []
        summary_notes: list[str] = []
        cap = self._settings.max_iocs_per_type

        if parsed_email.originating_ip:
            vt_findings.append(
                self._query_virustotal(
                    endpoint=f"ip_addresses/{parsed_email.originating_ip}",
                    ioc=parsed_email.originating_ip,
                    ioc_type="ip",
                )
            )
        else:
            summary_notes.append("No public originating sender IP found in Received headers.")

        for attachment in parsed_email.attachments[:cap]:
            vt_findings.append(
                self._query_virustotal(
                    endpoint=f"files/{attachment.sha256}",
                    ioc=attachment.sha256,
                    ioc_type="file_hash",
                )
            )

        for domain in parsed_email.domains[:cap]:
            vt_findings.append(
                self._query_virustotal(
                    endpoint=f"domains/{domain}",
                    ioc=domain,
                    ioc_type="domain",
                )
            )

        for url in parsed_email.urls[:cap]:
            url_id = self.encode_vt_url_id(url)
            vt_findings.append(
                self._query_virustotal(
                    endpoint=f"urls/{url_id}",
                    ioc=url,
                    ioc_type="url",
                )
            )

        abuseipdb_finding: Optional[AbuseIPDBFinding] = None
        if parsed_email.originating_ip:
            if self._settings.abuseipdb_api_key:
                abuseipdb_finding = self._query_abuseipdb(parsed_email.originating_ip)
            else:
                summary_notes.append("AbuseIPDB lookup skipped (ABUSEIPDB_API_KEY not set).")

        total_malicious = sum(
            f.stats.malicious for f in vt_findings if f.stats is not None
        )
        total_suspicious = sum(
            f.stats.suspicious for f in vt_findings if f.stats is not None
        )

        if total_malicious > 0:
            summary_notes.append(
                f"VirusTotal reported {total_malicious} total malicious detections across IOCs."
            )
        if total_suspicious > 0:
            summary_notes.append(
                f"VirusTotal reported {total_suspicious} total suspicious detections across IOCs."
            )
        if abuseipdb_finding and abuseipdb_finding.abuse_confidence_score >= 25:
            summary_notes.append(
                f"AbuseIPDB confidence score for {abuseipdb_finding.ip_address} is "
                f"{abuseipdb_finding.abuse_confidence_score}%."
            )

        return ThreatIntelReport(
            virustotal_findings=vt_findings,
            abuseipdb_finding=abuseipdb_finding,
            total_malicious_hits=total_malicious,
            total_suspicious_hits=total_suspicious,
            summary_notes=summary_notes,
        )
