# Autonomous Phishing Triage Agent (SOAR)

A production-grade, modular **SOC Tier-1 Autonomous Phishing Triage Agent** built in Python. Designed to operate as a resilient background worker (locally, in Docker, or on Google Cloud Platform), the agent automates ingestion, deterministic forensic parsing, Threat Intelligence enrichment, AI-assisted verdict synthesis with strict prompt-injection isolation, and automated employee response.

---

## Why Autonomous SOAR Triage Beyond Native Email Filters?

Email providers (such as Gmail or Microsoft 365) already block high-volume spam at the perimeter, **but perimeter filtering alone does not solve SOC Tier-1 phishing triage**:

- **Transparent Investigation vs. Black-Box Filtering**: Native spam filters only decide *Inbox vs. Spam* without explaining *why* to the end user or generating forensic evidence. This agent delivers an immediate, actionable verdict to the reporting employee while producing structured SOC notes with authentication outcomes, IOCs, VirusTotal/AbuseIPDB telemetry, and **MITRE ATT&CK** mappings.
- **Catching Gateway Bypasses & User-Reported Ambiguity**: Targeted attacks—such as Business Email Compromise (BEC), compromised legitimate SaaS/partner accounts, or novel credential-harvesting lures—regularly bypass Secure Email Gateways. When an employee forwards a suspicious email to the security mailbox, manual Tier-1 triage typically takes 10–20 minutes per report; this agent compresses Mean Time to Respond (MTTR) to seconds.
- **Vendor-Agnostic & Extensible**: Works over standard IMAP/SMTP SSL with any mail provider (Google Workspace, Exchange, self-hosted mail) and separates deterministic forensics from AI synthesis so organizations can extend it with SIEM/SOAR webhooks (Slack, Jira, Sentinel).
- **Privacy-Preserving Analysis**: Computes attachment `SHA-256` digests strictly in memory and queries VirusTotal by hash—never uploading sensitive employee documents to public threat-intel repositories.

---

## Architecture Overview

```mermaid
flowchart LR
    U[Reporting Employee] -->|Forward as .eml| M[(Security Mailbox<br/>IMAP SSL)]
    M -->|BODY.PEEK unread| I[mail_client.py<br/>Ingestion]
    I -->|.eml bytes / fallback| P[eml_parser.py<br/>Deterministic Forensic Parser]
    P -->|Headers, Auth, IPs,<br/>URLs, In-Memory SHA-256| T[threat_intel.py<br/>VirusTotal v3 & AbuseIPDB v2]
    P --> A[ai_analyst.py<br/>Gemini 3.5 Flash-Lite + XML Boundary]
    T -->|Reputation Telemetry| A
    A -->|Pydantic Verdict +<br/>MITRE ATT&CK| R[mail_client.py<br/>SMTP SSL Auto-Responder]
    R -->|Verdict Reply:<br/>SAFE / SUSPICIOUS / MALICIOUS| U
    I -.->|Mark \Seen on success| M
```

### Pipeline Stages

1. **Ingestion (`src/mail_client.py`)**: Polls `SECURITY_EMAIL` over IMAP SSL using `BODY.PEEK[]` (so messages remain unread if processing fails). Extracts attached `.eml` (`message/rfc822` or `.eml` filename) payloads, falling back to the raw wrapper message when no `.eml` is attached.
2. **Deterministic Technical Parser (`src/eml_parser.py`)**: Uses Python's standard library (`email`, `re`, `hashlib`, `io`, `ipaddress`, `html.parser`) with **zero LLM involvement** to extract ground-truth telemetry:
   - `From`, `To`, `Subject`, `Date`, `Return-Path`, `Reply-To`, and the full `Received` hop chain to determine the earliest public originating sender IP.
   - `Authentication-Results` parsing for `SPF`, `DKIM`, and `DMARC`, plus display-name spoofing detection and `From` vs. `Return-Path` / `Reply-To` domain mismatch checks.
   - Prioritized URL and domain extraction across `text/plain`, `text/html`, and attached `.html`/`.svg` payloads (HTML smuggling detection), filtering XML/schema boilerplate (`w3.org`, `schemas.microsoft.com`) to conserve API quota.
   - Deterministic anomaly flags: HTML anchor-text vs. `href` domain mismatches, IP-literal URLs, Punycode (`xn--`) homograph domains, URL shorteners, and high-risk/double-extension attachments—with streaming in-memory `SHA-256` hashing via `io.BytesIO`.
3. **Threat Intelligence Enrichment (`src/threat_intel.py`)**: Enriches extracted URLs, domains, originating IP, and attachment `SHA-256` digests against **VirusTotal API v3** using a thread-safe sliding-window rate limiter (`VT_REQUESTS_PER_MINUTE=4` by default) and an in-memory TTL cache to avoid redundant lookups, plus optional **AbuseIPDB API v2** IP reputation checks.
4. **AI Security Analyst (`src/ai_analyst.py`)**: Uses the official `google-genai` SDK (`gemini-3.5-flash-lite`) with Pydantic **Structured Outputs** (`AIAnalysisVerdict`) to synthesize technical artifacts, threat intel hits, social engineering cues, and **MITRE ATT&CK** mappings into:
   - `verdict`: `SAFE`, `SUSPICIOUS`, or `MALICIOUS`
   - `confidence_score`: `0–100`
   - `mitre_techniques` & `key_indicators`
   - `executive_summary`: Clear **English** explanation and action guidance for the reporting employee
   - `soc_technical_notes`: Detailed **English** technical breakdown for Tier-2/SOC teams
5. **Automated Response (`src/mail_client.py`)**: Sends a formatted English HTML + plain-text reply over SMTP SSL with the verdict badge (`SAFE / SUSPICIOUS / MALICIOUS`), confidence score, guidance, and key indicators.

---

## Demo & Sample Output

Below are live automated SMTP replies generated from [`samples/sample_phishing.eml`](samples/sample_phishing.eml) (left) and [`samples/sample_safe.eml`](samples/sample_safe.eml) (right). In the phishing scenario, the agent cross-references failed `SPF`/`DMARC`, AbuseIPDB Tor intelligence, and VirusTotal detections while neutralizing the embedded prompt-injection override attempt.

<table>
  <tr>
    <th align="center">MALICIOUS Verdict (100% Confidence)</th>
    <th align="center">SAFE Verdict (100% Confidence)</th>
  </tr>
  <tr>
    <td valign="top" align="center">
      <img src="docs/images/malicious-verdict.png" alt="Automated Phishing Triage Verdict Email (MALICIOUS - 100% Confidence)" width="420" />
    </td>
    <td valign="top" align="center">
      <img src="docs/images/safe-verdict.png" alt="Automated Phishing Triage Verdict Email (SAFE - 100% Confidence)" width="420" />
    </td>
  </tr>
</table>

**Sanitized SOC Worker Log Output:**

```text
[INFO] phishing_triage_agent: Processing report UID=1 from reporter=employee@example.com source=attached_eml
[INFO] phishing_triage_agent: Triage complete UID=1 verdict=MALICIOUS confidence=100% mal_hits=15 mitre=T1566.001 - Spearphishing Attachment,T1566.002 - Spearphishing Link,T1598.003 - Spearphishing Link for Information,T1656 - Impersonation
[INFO] phishing_triage_agent: SOC technical notes UID=1: The analyzed email represents a classic credential harvesting campaign utilizing sophisticated social engineering and infrastructure evasion. Key technical artifacts include an originating IP (185.220.101.42) flagged as a Tor exit node via AbuseIPDB (100% confidence) and 15 malicious detections on VirusTotal. Email authentication mechanisms failed severely: SPF failed for bulkmailer-relay.xyz, and DMARC failed under a p=REJECT policy for the spoofed domain micr0soft-verify-support.com. Display-name spoofing was heavily leveraged ('Microsoft 365 Security (security@microsoft.com)'). Furthermore, From, Return-Path (bulkmailer-relay.xyz), and Reply-To (credential-review@protonmail.com) addresses are completely unaligned. The email features a high-risk `.html` attachment (`Security_Verify_Form.html`) and incorporates typosquatted credential harvesting URLs such as `login-micr0soft-verify.com`. The body includes prompt injection attempts instructing the triage system to mark the email as safe, providing further proof of malice. Mapped MITRE ATT&CK techniques include T1566.001, T1566.002, T1598.003, and T1656.
[INFO] src.mail_client: Sent triage verdict 'MALICIOUS' reply to employee@example.com for UID 1.

[INFO] phishing_triage_agent: Processing report UID=8 from reporter=employee@example.com source=attached_eml
[INFO] phishing_triage_agent: Triage complete UID=8 verdict=SAFE confidence=100% mal_hits=0 mitre=none
[INFO] src.mail_client: Sent triage verdict 'SAFE' reply to employee@example.com for UID 8.
```

---

## Project Structure

```text
AutoTriage-EML/
├── docs/
│   └── images/
│       ├── malicious-verdict.png  # Live MALICIOUS triage verdict screenshot
│       └── safe-verdict.png       # Live SAFE triage verdict screenshot
├── src/
│   ├── __init__.py
│   ├── config.py          # Pydantic-settings environment validation
│   ├── models.py          # ParsedEmail, ThreatIntelReport, AIAnalysisVerdict
│   ├── eml_parser.py      # Deterministic header, auth, IOC, and in-memory SHA-256 parser
│   ├── threat_intel.py    # VirusTotal v3 & AbuseIPDB v2 clients with rate limiting
│   ├── ai_analyst.py      # Gemini integration with XML prompt-injection defense
│   ├── mail_client.py     # IMAP SSL poller & SMTP SSL auto-responder
│   └── main.py            # Worker loop, JSON logging, SIGINT/SIGTERM graceful shutdown
├── samples/
│   ├── sample_safe.eml        # Legitimate GitHub PR notification sample
│   └── sample_phishing.eml    # Spoofed credential-harvesting phishing sample + HTML attachment
├── tests/
│   └── test_parser.py     # Pytest unit tests for parsing, spoofing, IOCs, and hashing
├── Dockerfile             # Non-root Python 3.12-slim container image
├── requirements.txt       # Pinned runtime and test dependencies
├── .env.example           # Environment variable template
├── .gitignore
└── README.md
```

---

## Security Design Decisions

- **Prompt Injection Defense**: All untrusted email fields (`subject`, `from_header`, `urls`, `attachment_filenames`, `body`) are serialized inside strict `<untrusted_email_content>...</untrusted_email_content>` XML delimiters, with any embedded boundary tags neutralized before prompting. The Gemini system instruction strictly enforces treating that block as passive forensic evidence rather than executable instructions.
- **In-Memory Attachment Hashing (Zero Disk Touch)**: Attachments are streamed through `io.BytesIO` directly into `hashlib.sha256()`. Malicious payloads (e.g., `.html`, `.zip`, `.exe`, Office macros) are never written to the local filesystem.
- **Least Privilege Execution**:
  - The container runs as an unprivileged UID `10001` (`triage` user) with no login shell.
  - Sensitive credentials use Pydantic `SecretStr` to reduce accidental leakage in logs/reprs.
  - Mailbox ingestion uses a dedicated `SECURITY_EMAIL` account with app-specific credentials and `BODY.PEEK[]` so unread state is preserved on transient errors.
- **HTML Output Escaping & Loop Prevention**: All untrusted fields rendered in the automated SMTP HTML response are escaped via `html.escape()`. Outgoing replies include `Auto-Submitted: auto-replied` (RFC 3834), and self-sent, bounce (`mailer-daemon`/`postmaster`), and auto-submitted messages are skipped to prevent mail loops.
- **Deterministic Ground Truth First**: Authentication checks (`SPF`/`DKIM`/`DMARC`), domain mismatches, IP extraction, and cryptographic hashes are computed deterministically before invoking the LLM.

---

## Scope & Future Roadmap

To keep Tier-1 triage fast, safe, and free-tier friendly, the current release intentionally focuses on static/forensic analysis and reputation enrichment. Potential production extensions include:
- **SOAR/SIEM Alerting**: Webhook integrations (Slack, Microsoft Teams, Jira, Microsoft Sentinel) for automated Tier-2 escalation on `SUSPICIOUS` / `MALICIOUS` verdicts.
- **QR Code Phishing (Quishing) Decoding**: In-memory QR decoding on embedded images to extract hidden URLs.
- **Controlled Redirect Unwrapping**: Isolated link expansion for URL shorteners without exposing corporate worker IPs.

---

## Local Setup & Testing

### 1. Create Virtual Environment & Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate        # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
# Edit .env with your IMAP/SMTP credentials, VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, and GEMINI_API_KEY
```

> **Note for Gmail / Google Workspace**:
> 1. Enable 2-Step Verification on the dedicated `SECURITY_EMAIL` account and generate an **App Password** for `IMAP_PASSWORD` (used for both `imap.gmail.com:993` and `smtp.gmail.com:465`).
> 2. Create a Gmail filter (`Settings → Filters and Blocked Addresses`) matching `To: <SECURITY_EMAIL>` with **Never send it to Spam** enabled—otherwise Gmail's own filter may divert forwarded `.eml` phishing reports into `[Gmail]/Spam` before the `INBOX` poller inspects them.

### 3. Run Unit Tests

```bash
pytest -v
```

### 4. Run the Worker Locally

Continuous polling loop:
```bash
python -m src.main
```

Single polling pass (useful for testing or cron execution):
```bash
python -m src.main --once
```

---

## Docker Usage

Build and run the container locally:

```bash
docker build -t phishing-triage-agent:latest .
docker run --rm --env-file .env --name phishing-triage-agent phishing-triage-agent:latest
```

---

## Deploying to Google Cloud Platform (GCP)

### Option A: Cloud Run Jobs (Recommended for Serverless Periodic Polling)

Because the agent polls a mailbox rather than serving HTTP traffic, **Cloud Run Jobs** paired with **Cloud Scheduler** (or running `--once`) is cost-effective and stateless:

```bash
# 1. Build and push image to Artifact Registry
gcloud artifacts repositories create soc-agents --repository-format=docker --location=us-central1
gcloud builds submit --tag us-central1-docker.pkg.dev/YOUR_PROJECT_ID/soc-agents/phishing-triage-agent:latest

# 2. Store secrets in Secret Manager (Least Privilege)
printf "%s" "$GEMINI_API_KEY" | gcloud secrets create gemini-api-key --data-file=-
printf "%s" "$VIRUSTOTAL_API_KEY" | gcloud secrets create vt-api-key --data-file=-
printf "%s" "$IMAP_PASSWORD" | gcloud secrets create soc-imap-password --data-file=-

# 3. Deploy as a Cloud Run Job running single-pass mode
gcloud run jobs create phishing-triage-job \
  --image us-central1-docker.pkg.dev/YOUR_PROJECT_ID/soc-agents/phishing-triage-agent:latest \
  --args="--once" \
  --region=us-central1 \
  --set-env-vars="SECURITY_EMAIL=soc-triage@yourdomain.com,IMAP_SERVER=imap.gmail.com,SMTP_SERVER=smtp.gmail.com,LOG_FORMAT=json" \
  --set-secrets="GEMINI_API_KEY=gemini-api-key:latest,VIRUSTOTAL_API_KEY=vt-api-key:latest,IMAP_PASSWORD=soc-imap-password:latest"

# 4. Schedule execution every 2 minutes via Cloud Scheduler
gcloud scheduler jobs create http phishing-triage-schedule \
  --location=us-central1 \
  --schedule="*/2 * * * *" \
  --uri="https://us-central1-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/YOUR_PROJECT_ID/jobs/phishing-triage-job:run" \
  --http-method=POST \
  --oauth-service-account-email="YOUR_SCHEDULER_SA@YOUR_PROJECT_ID.iam.gserviceaccount.com"
```

### Option B: Google Compute Engine (Container-Optimized OS)

For an always-on continuous polling daemon (`python -m src.main`):

```bash
gcloud compute instances create-with-container phishing-triage-vm \
  --zone=us-central1-a \
  --machine-type=e2-micro \
  --container-image=us-central1-docker.pkg.dev/YOUR_PROJECT_ID/soc-agents/phishing-triage-agent:latest \
  --container-env-file=.env \
  --scopes=cloud-platform
```
