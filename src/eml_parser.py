"""Deterministic technical parser for .eml messages.

Uses Python's built-in email, re, hashlib, io, ipaddress, and html.parser modules
to extract headers, authentication outcomes, originating IP, IOCs, and
in-memory attachment SHA-256 digests without writing untrusted payloads to disk.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Iterable, Literal, Optional
from urllib.parse import urlparse

from src.models import (
    AttachmentInfo,
    AuthenticationChecks,
    AuthResult,
    AuthStatus,
    ParsedEmail,
    ReceivedHop,
)

# Regex patterns for IOC and header extraction
_URL_REGEX = re.compile(
    r"""(?i)\b(?:https?)://[^\s<>"'()\[\]{}]+""",
)
_EMAIL_IN_TEXT_REGEX = re.compile(
    r"""[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})""",
)
_DOMAIN_IN_TEXT_REGEX = re.compile(
    r"""(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)\b""",
)
_IPV4_REGEX = re.compile(
    r"""\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b"""
)
_IPV6_BRACKET_REGEX = re.compile(r"""\[(?:IPv6:)?([0-9a-fA-F:]+)\]""")
_RECEIVED_FROM_HOST_REGEX = re.compile(r"""(?i)\bfrom\s+([^\s;()]+)""")
_RECEIVED_BY_HOST_REGEX = re.compile(r"""(?i)\bby\s+([^\s;()]+)""")
_AUTH_MECHANISM_REGEX = re.compile(
    r"""(?i)\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b([^;]*)"""
)

_TRAILING_URL_PUNCT = ".,;:!?'\">)]}"
_VALID_AUTH_STATUSES: set[str] = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
}
_READ_CHUNK_SIZE = 65536

_BOILERPLATE_SCHEMA_DOMAINS: set[str] = {
    "w3.org",
    "www.w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "ns.adobe.com",
    "purl.org",
}
_URL_SHORTENER_DOMAINS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "lnkd.in",
    "rebrand.ly",
    "shorturl.at",
    "cutt.ly",
    "is.gd",
    "buff.ly",
}
_HIGH_RISK_EXTENSIONS: set[str] = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".pif",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".ps1",
    ".hta",
    ".lnk",
    ".iso",
    ".img",
    ".vhd",
    ".vhdx",
    ".html",
    ".htm",
    ".svg",
    ".docm",
    ".xlsm",
    ".pptm",
    ".zip",
    ".rar",
    ".7z",
}
_HTML_SCAN_EXTENSIONS: tuple[str, ...] = (".html", ".htm", ".svg", ".xhtml")


class _HTMLContentExtractor(HTMLParser):
    """Extracts prioritized URLs, anchor-text mismatches, and visible text from HTML."""

    _SKIP_TAGS = {"script", "style", "head"}
    _PRIORITY_URL_ATTRS = {
        "a": "href",
        "area": "href",
        "form": "action",
        "iframe": "src",
    }
    _ASSET_URL_ATTRS = {
        "img": "src",
        "link": "href",
        "script": "src",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.priority_urls: list[str] = []
        self.asset_urls: list[str] = []
        self.link_mismatches: list[str] = []
        self._text_chunks: list[str] = []
        self._skip_depth = 0
        self._active_anchor_href: Optional[str] = None
        self._active_anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in self._SKIP_TAGS:
            self._skip_depth += 1

        attrs_dict = {k.lower(): (v or "").strip() for k, v in attrs}

        priority_attr = self._PRIORITY_URL_ATTRS.get(tag_lower)
        if priority_attr:
            val = attrs_dict.get(priority_attr, "")
            if val.lower().startswith(("http://", "https://")):
                self.priority_urls.append(val)
                if tag_lower == "a":
                    self._active_anchor_href = val
                    self._active_anchor_text = []

        asset_attr = self._ASSET_URL_ATTRS.get(tag_lower)
        if asset_attr:
            val = attrs_dict.get(asset_attr, "")
            if val.lower().startswith(("http://", "https://")):
                self.asset_urls.append(val)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "a" and self._active_anchor_href:
            visible_link_text = " ".join(self._active_anchor_text).strip()
            self._check_anchor_mismatch(self._active_anchor_href, visible_link_text)
            self._active_anchor_href = None
            self._active_anchor_text = []

        if tag_lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            stripped = data.strip()
            if stripped:
                self._text_chunks.append(stripped)
            if self._active_anchor_href is not None:
                self._active_anchor_text.append(data)

    def _check_anchor_mismatch(self, href: str, visible_text: str) -> None:
        """Detect when visible <a> link text advertises a different domain than href."""
        if not visible_text:
            return
        href_host = (urlparse(href).hostname or "").lower()
        if not href_host:
            return

        advertised_domains: list[str] = []
        for embedded_url in _URL_REGEX.findall(visible_text):
            host = (urlparse(_clean_url(embedded_url)).hostname or "").lower()
            if host:
                advertised_domains.append(host)

        if not advertised_domains:
            for token in _DOMAIN_IN_TEXT_REGEX.findall(visible_text):
                if "." in token:
                    advertised_domains.append(token.lower())

        for adv_dom in advertised_domains:
            if not _domains_match(adv_dom, href_host):
                self.link_mismatches.append(
                    f"Anchor text '{visible_text[:80]}' points to mismatched domain '{href_host}'."
                )
                break

    @property
    def visible_text(self) -> str:
        return "\n".join(self._text_chunks)


def _extract_domain_from_address(address: Optional[str]) -> Optional[str]:
    """Return lowercase domain part of an email address, or None."""
    if not address or "@" not in address:
        return None
    _, _, domain = address.strip().rpartition("@")
    domain = domain.strip("<> ").lower()
    return domain or None


def _base_domain(domain: Optional[str]) -> Optional[str]:
    """Return an approximate organizational domain (last two labels) for comparison."""
    if not domain:
        return None
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes like co.uk / co.il / com.au
    second_level_tlds = {"co", "com", "org", "net", "gov", "edu", "ac"}
    if len(parts) >= 3 and parts[-2] in second_level_tlds and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _domains_match(domain_a: Optional[str], domain_b: Optional[str]) -> bool:
    """Check whether two domains match exactly or share the same organizational domain."""
    if not domain_a or not domain_b:
        return True
    a = domain_a.lower()
    b = domain_b.lower()
    if a == b:
        return True
    return _base_domain(a) == _base_domain(b)


def _is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a globally routable IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(ip_obj.is_global)


def _extract_ips_from_text(text: str) -> list[str]:
    """Extract candidate IPv4/IPv6 addresses from a Received header."""
    candidates: list[str] = []
    for match in _IPV4_REGEX.findall(text):
        candidates.append(match)
    for match in _IPV6_BRACKET_REGEX.findall(text):
        candidates.append(match)
    return candidates


def _parse_received_chain(msg: EmailMessage) -> tuple[list[ReceivedHop], Optional[str]]:
    """Parse Received headers and identify the earliest external originating IP."""
    raw_headers = msg.get_all("Received", [])
    hops: list[ReceivedHop] = []

    for idx, raw_value in enumerate(raw_headers):
        raw_str = " ".join(str(raw_value).split())
        ips = _extract_ips_from_text(raw_str)
        # Prefer first global IP in the hop, else first IP found
        hop_ip = next((ip for ip in ips if _is_public_ip(ip)), ips[0] if ips else None)

        from_match = _RECEIVED_FROM_HOST_REGEX.search(raw_str)
        by_match = _RECEIVED_BY_HOST_REGEX.search(raw_str)
        hops.append(
            ReceivedHop(
                index=idx,
                raw=raw_str,
                ip_address=hop_ip,
                from_host=from_match.group(1) if from_match else None,
                by_host=by_match.group(1) if by_match else None,
            )
        )

    # Received headers are ordered newest-first; scan bottom-up for earliest public IP
    originating_ip: Optional[str] = None
    for hop in reversed(hops):
        ips = _extract_ips_from_text(hop.raw)
        public_ip = next((ip for ip in ips if _is_public_ip(ip)), None)
        if public_ip:
            originating_ip = public_ip
            break

    return hops, originating_ip


def _parse_authentication_checks(
    msg: EmailMessage,
    from_display_name: Optional[str],
    from_address: Optional[str],
    return_path_address: Optional[str],
    reply_to_address: Optional[str],
) -> AuthenticationChecks:
    """Parse SPF/DKIM/DMARC headers and detect display-name or domain spoofing."""
    auth_results_map: dict[str, AuthResult] = {
        "spf": AuthResult(status="unknown"),
        "dkim": AuthResult(status="unknown"),
        "dmarc": AuthResult(status="unknown"),
    }

    auth_headers = msg.get_all("Authentication-Results", []) + msg.get_all(
        "ARC-Authentication-Results", []
    )
    for header in auth_headers:
        header_str = " ".join(str(header).split())
        for mech, raw_status, raw_detail in _AUTH_MECHANISM_REGEX.findall(header_str):
            mech_key = mech.lower()
            status_val = raw_status.lower()
            normalized_status: AuthStatus = (
                status_val if status_val in _VALID_AUTH_STATUSES else "unknown"  # type: ignore[assignment]
            )
            detail_clean = raw_detail.strip() or None
            # Keep explicit non-unknown result; prioritize failure over unknown,
            # and don't overwrite an already parsed primary Authentication-Results entry
            if auth_results_map[mech_key].status == "unknown":
                auth_results_map[mech_key] = AuthResult(
                    status=normalized_status,
                    details=detail_clean,
                )

    from_domain = _extract_domain_from_address(from_address)
    return_path_domain = _extract_domain_from_address(return_path_address)
    reply_to_domain = _extract_domain_from_address(reply_to_address)

    from_return_path_mismatch = bool(
        from_domain and return_path_domain and not _domains_match(from_domain, return_path_domain)
    )
    reply_to_mismatch = bool(
        from_domain and reply_to_domain and not _domains_match(from_domain, reply_to_domain)
    )

    display_name_spoofing = False
    spoof_reason: Optional[str] = None
    if from_display_name and from_domain:
        embedded_email_domains = _EMAIL_IN_TEXT_REGEX.findall(from_display_name)
        for embedded_dom in embedded_email_domains:
            if not _domains_match(embedded_dom, from_domain):
                display_name_spoofing = True
                spoof_reason = (
                    f"Display name contains email domain '{embedded_dom}' "
                    f"which differs from From domain '{from_domain}'."
                )
                break

        if not display_name_spoofing:
            domain_tokens = _DOMAIN_IN_TEXT_REGEX.findall(from_display_name)
            for dom_token in domain_tokens:
                # Ignore short abbreviations or punctuation artifacts; focus on FQDN-like tokens
                if "." in dom_token and not _domains_match(dom_token, from_domain):
                    display_name_spoofing = True
                    spoof_reason = (
                        f"Display name references domain '{dom_token}' "
                        f"which differs from From domain '{from_domain}'."
                    )
                    break

    return AuthenticationChecks(
        spf=auth_results_map["spf"],
        dkim=auth_results_map["dkim"],
        dmarc=auth_results_map["dmarc"],
        display_name_spoofing=display_name_spoofing,
        display_name_spoofing_reason=spoof_reason,
        from_return_path_mismatch=from_return_path_mismatch,
        reply_to_mismatch=reply_to_mismatch,
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        reply_to_domain=reply_to_domain,
    )


def _clean_url(url: str) -> str:
    """Strip trailing punctuation commonly attached to URLs in email prose."""
    return url.strip().rstrip(_TRAILING_URL_PUNCT)


def _is_boilerplate_schema_url(url: str) -> bool:
    """Return True if URL belongs to standard XML/HTML schema namespace boilerplate."""
    host = (urlparse(url).hostname or "").strip().lower()
    return host in _BOILERPLATE_SCHEMA_DOMAINS


def _extract_urls_from_text(text: str) -> list[str]:
    """Find non-boilerplate HTTP/HTTPS URLs in plain text."""
    urls: list[str] = []
    for raw in _URL_REGEX.findall(text):
        cleaned = _clean_url(raw)
        if cleaned and not _is_boilerplate_schema_url(cleaned):
            urls.append(cleaned)
    return urls


def _deduplicate_preserve_order(items: Iterable[str]) -> list[str]:
    """Return unique non-empty strings while preserving original order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _hash_bytes_in_memory(payload: bytes) -> str:
    """Compute SHA-256 digest of bytes via an in-memory BytesIO stream."""
    buffer = io.BytesIO(payload)
    digest = hashlib.sha256()
    while True:
        chunk = buffer.read(_READ_CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _analyze_attachment_risk(filename: str, content_type: str) -> Optional[str]:
    """Flag high-risk attachment extensions or double-extension masquerading."""
    lower_name = filename.strip().lower()
    if not lower_name:
        return None

    parts = [p for p in lower_name.split(".") if p]
    ext = f".{parts[-1]}" if len(parts) >= 2 else ""

    if len(parts) >= 3 and ext in _HIGH_RISK_EXTENSIONS:
        return f"Double extension / high-risk attachment: '{filename}' ({content_type})"
    if ext in _HIGH_RISK_EXTENSIONS:
        return f"High-risk attachment extension '{ext}': '{filename}' ({content_type})"
    if ext == ".pdf" and "html" in content_type:
        return f"MIME mismatch: filename '{filename}' has content-type '{content_type}'"
    return None


def _analyze_url_indicators(urls: Iterable[str]) -> list[str]:
    """Identify IP-literal URLs, Punycode IDN homographs, and URL shorteners."""
    indicators: list[str] = []
    for url in urls:
        host = (urlparse(url).hostname or "").strip().lower()
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            indicators.append(f"IP-literal URL host detected: {url}")
            continue
        except ValueError:
            pass
        if "xn--" in host:
            indicators.append(f"Punycode (IDN homograph risk) domain in URL: {url}")
        if host in _URL_SHORTENER_DOMAINS:
            indicators.append(f"URL shortener domain detected ({host}): {url}")
    return _deduplicate_preserve_order(indicators)


def _extract_urls_from_html_string(html_str: str) -> tuple[list[str], list[str], list[str], str]:
    """Parse HTML string into priority URLs, asset URLs, link mismatches, and visible text."""
    extractor = _HTMLContentExtractor()
    extractor.feed(html_str)
    extractor.close()

    priority = [
        _clean_url(u)
        for u in extractor.priority_urls
        if _clean_url(u) and not _is_boilerplate_schema_url(_clean_url(u))
    ]
    assets = [
        _clean_url(u)
        for u in extractor.asset_urls
        if _clean_url(u) and not _is_boilerplate_schema_url(_clean_url(u))
    ]
    # Also catch raw URLs in text/markup not inside standard attributes
    raw_inline = _extract_urls_from_text(html_str)
    asset_set = set(assets)
    for u in raw_inline:
        if u not in asset_set:
            priority.append(u)

    return priority, assets, extractor.link_mismatches, extractor.visible_text


def _extract_body_and_attachments(
    msg: EmailMessage,
) -> tuple[str, str, list[str], list[AttachmentInfo], list[str], list[str]]:
    """Walk MIME parts to extract text, prioritized URLs, attachment hashes, and risk cues."""
    plain_parts: list[str] = []
    html_text_parts: list[str] = []
    priority_urls: list[str] = []
    asset_urls: list[str] = []
    link_mismatches: list[str] = []
    attachments: list[AttachmentInfo] = []
    suspicious_attachments: list[str] = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        content_disposition = (part.get_content_disposition() or "").lower()
        content_type = (part.get_content_type() or "application/octet-stream").lower()
        filename = part.get_filename()

        # Treat explicitly attached files or non-text binary parts as attachments
        is_attachment = (
            content_disposition == "attachment"
            or filename is not None
            or content_type not in {"text/plain", "text/html"}
        )

        if is_attachment:
            payload_bytes = part.get_payload(decode=True)
            if payload_bytes is None:
                # Fallback for embedded message/rfc822 parts
                raw_payload = part.get_payload()
                if isinstance(raw_payload, list) and raw_payload:
                    first_item = raw_payload[0]
                    if hasattr(first_item, "as_bytes"):
                        payload_bytes = first_item.as_bytes()
                elif isinstance(raw_payload, str):
                    payload_bytes = raw_payload.encode("utf-8", errors="replace")

            if payload_bytes is None:
                payload_bytes = b""

            resolved_name = filename or f"unnamed_{len(attachments) + 1}"
            sha256_hex = _hash_bytes_in_memory(payload_bytes)
            attachments.append(
                AttachmentInfo(
                    filename=resolved_name,
                    content_type=content_type,
                    size_bytes=len(payload_bytes),
                    sha256=sha256_hex,
                )
            )
            risk_note = _analyze_attachment_risk(resolved_name, content_type)
            if risk_note:
                suspicious_attachments.append(risk_note)

            # Inspect HTML/SVG attachments in memory for HTML-smuggling phishing links
            lower_name = resolved_name.lower()
            if lower_name.endswith(_HTML_SCAN_EXTENSIONS) or content_type in {
                "text/html",
                "image/svg+xml",
            }:
                decoded_html = payload_bytes.decode("utf-8", errors="replace")
                att_prio, att_assets, att_mismatches, _ = _extract_urls_from_html_string(
                    decoded_html
                )
                priority_urls.extend(att_prio)
                asset_urls.extend(att_assets)
                link_mismatches.extend(att_mismatches)
            continue

        # Decode text/plain or text/html body parts
        try:
            content_str = part.get_content()
        except Exception:
            raw_bytes = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            content_str = raw_bytes.decode(charset, errors="replace")

        if not isinstance(content_str, str):
            content_str = str(content_str)

        if content_type == "text/plain":
            plain_parts.append(content_str)
            priority_urls.extend(_extract_urls_from_text(content_str))
        elif content_type == "text/html":
            prio, assets, mismatches, visible_text = _extract_urls_from_html_string(content_str)
            priority_urls.extend(prio)
            asset_urls.extend(assets)
            link_mismatches.extend(mismatches)
            if visible_text:
                html_text_parts.append(visible_text)

    # Order interactive link/form URLs before passive image/stylesheet asset URLs
    unique_urls = _deduplicate_preserve_order(priority_urls + asset_urls)
    return (
        "\n\n".join(plain_parts).strip(),
        "\n\n".join(html_text_parts).strip(),
        unique_urls,
        attachments,
        _deduplicate_preserve_order(link_mismatches),
        _deduplicate_preserve_order(suspicious_attachments),
    )


def _extract_domains_from_urls(urls: Iterable[str]) -> list[str]:
    """Extract unique lowercase hostnames from a collection of URLs."""
    domains: list[str] = []
    for url in urls:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").strip().lower()
        if hostname:
            domains.append(hostname)
    return _deduplicate_preserve_order(domains)


def parse_eml_bytes(
    raw_bytes: bytes,
    source_type: Literal["attached_eml", "raw_fallback"] = "attached_eml",
) -> ParsedEmail:
    """Parse raw RFC-822/.eml bytes into a deterministic ParsedEmail model.

    All parsing and attachment SHA-256 hashing is performed strictly in memory.
    """
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw_bytes)  # type: ignore[assignment]

    from_header = str(msg.get("From", "") or "").strip()
    from_display_raw, from_addr_raw = parseaddr(from_header)
    from_display_name = from_display_raw.strip() or None
    from_address = from_addr_raw.strip().lower() or None

    to_headers = msg.get_all("To", [])
    to_addresses = [
        addr.strip().lower()
        for _, addr in getaddresses([str(h) for h in to_headers])
        if addr.strip()
    ]

    return_path_raw = str(msg.get("Return-Path", "") or "").strip()
    _, return_path_addr = parseaddr(return_path_raw)
    return_path = return_path_addr.strip().lower() or (return_path_raw or None)

    reply_to_raw = str(msg.get("Reply-To", "") or "").strip()
    _, reply_to_addr = parseaddr(reply_to_raw)
    reply_to = reply_to_addr.strip().lower() or (reply_to_raw or None)

    received_chain, originating_ip = _parse_received_chain(msg)
    auth_checks = _parse_authentication_checks(
        msg=msg,
        from_display_name=from_display_name,
        from_address=from_address,
        return_path_address=return_path,
        reply_to_address=reply_to,
    )

    (
        body_text,
        body_html_text,
        urls,
        attachments,
        link_mismatches,
        suspicious_attachments,
    ) = _extract_body_and_attachments(msg)
    domains = _extract_domains_from_urls(urls)
    suspicious_url_indicators = _analyze_url_indicators(urls)

    return ParsedEmail(
        message_id=str(msg.get("Message-ID", "") or "").strip() or None,
        subject=str(msg.get("Subject", "") or "").strip(),
        from_header=from_header,
        from_display_name=from_display_name,
        from_address=from_address,
        to_addresses=to_addresses,
        date=str(msg.get("Date", "") or "").strip() or None,
        return_path=return_path,
        reply_to=reply_to,
        originating_ip=originating_ip,
        received_chain=received_chain,
        auth_checks=auth_checks,
        urls=urls,
        domains=domains,
        attachments=attachments,
        suspicious_url_indicators=suspicious_url_indicators,
        link_mismatches=link_mismatches,
        suspicious_attachments=suspicious_attachments,
        body_text=body_text,
        body_html_text=body_html_text,
        raw_eml_source=source_type,
    )
