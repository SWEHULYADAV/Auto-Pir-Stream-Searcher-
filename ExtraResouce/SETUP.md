# AntiPiracy Evidence Collector — Setup & Usage Guide

## What This Tool Does

Collects court-admissible digital evidence of copyright infringement for:
- Indian court ISP blocking orders (Bombay HC / Delhi HC)
- DMCA / copyright takedown documentation
- Internal enforcement reporting

**Evidence collected per URL:**
- Full-page + viewport screenshots with UTC timestamps
- HTTP response headers (status code, content-type, server, CDN fingerprints)
- WHOIS domain registration data (registrar, country, creation date)
- IP address resolution
- Page title and visible text (for infringement detection heuristics)
- Chain-of-custody formatted PDF report

---

## Prerequisites

- Python 3.10 or higher
- pip
- Internet connection

---

## Step 1: Install Python Dependencies

```bash
cd antipiracy_evidence_tool
pip install -r requirements.txt
```

---

## Step 2: Install Playwright Browser

```bash
playwright install chromium
playwright install-deps chromium
```

---

## Step 3: Configure Environment

```bash
cp .env.example .env
```

Edit `.env` with your organization details:

```env
ORG_NAME=Your Organization Name
ORG_CONTACT=your@email.com

# Optional: route traffic through VPN/proxy
# PROXY_URL=http://user:pass@proxy-host:port

HEADLESS=true
```

---

## Step 4: Start the Server

```bash
uvicorn app:app --host 0.0.0.0 --port 8000 --reload
```

API docs available at: http://localhost:8000/docs

---

## API Usage Examples

### Collect evidence for a single URL

```bash
curl -X POST http://localhost:8000/evidence/collect \
  -H "Content-Type: application/json" \
  -d '{
    "suspected_url": "https://example-piracy-site.com/stream/ipl-live",
    "content_description": "IPL 2025 MI vs CSK unauthorized live stream",
    "rights_holder": "Star India Pvt Ltd",
    "enforcement_officer": "Officer Name"
  }'
```

Response includes: case_id, ip_address, page_title, whois data, http headers,
screenshot file paths, infringing_content_visible flag.

---

### Collect evidence for multiple URLs (batch)

```bash
curl -X POST http://localhost:8000/evidence/batch \
  -H "Content-Type: application/json" \
  -d '{
    "case_id": "IPL2025-001",
    "urls": [
      "https://site1.com/live-stream",
      "https://site2.net/watch/cricket",
      "https://site3.org/ipl-live"
    ],
    "content_description": "IPL 2025 Season unauthorized streams",
    "rights_holder": "Star India Pvt Ltd",
    "enforcement_officer": "Officer Name"
  }'
```

Returns: `{ "job_id": "...", "total_urls": 3, "status": "pending" }`

---

### Check batch job status

```bash
curl http://localhost:8000/jobs/{job_id}
```

---

### Real-time progress via SSE

```bash
curl -N http://localhost:8000/jobs/{job_id}/stream
```

---

### Download individual PDF evidence report

```bash
curl -o report.pdf "http://localhost:8000/reports/{case_id}/pdf"
```

---

### Download batch summary PDF (for ISP blocking petition)

```bash
curl -o batch_report.pdf "http://localhost:8000/reports/{case_id}/batch"
```

---

### Get all collected records for a case

```bash
curl http://localhost:8000/evidence/{case_id}
```

---

## PDF Report Contents

Each generated PDF includes:
1. Case information (case ID, date/time UTC, rights holder, officer)
2. Infringing URL details (submitted URL, final URL post-redirect, resolved IP)
3. HTTP response headers (status code, content-type, CDN indicators)
4. WHOIS domain registration data
5. Embedded screenshots (viewport + full-page)
6. Declaration and chain-of-custody block with signature fields

Batch summary PDF includes a table of all URLs with infringing status — formatted
for ISP blocking petition submission.

---

## Legal Framework

Reports reference:
- Indian Copyright Act 1957, Section 65A
- Information Technology Act 2000, Section 69A
- Bombay HC / Delhi HC ISP blocking order framework

---

## Production Deployment Notes

- Replace in-memory stores (`evidence_store`, `job_store`) with Redis
- Add API key authentication middleware
- Run behind nginx with SSL
- Use `gunicorn -k uvicorn.workers.UvicornWorker app:app` for multi-worker

---

## Directory Structure

```
antipiracy_evidence_tool/
├── main.py                         # FastAPI app + all endpoints
├── config.py                       # Settings (env-based)
├── models.py                       # Pydantic data models
├── requirements.txt
├── .env.example
├── modules/
│   ├── browser_collector.py        # Playwright screenshots + page metadata
│   ├── metadata_collector.py       # HTTP headers + WHOIS collection
│   ├── evidence_orchestrator.py    # Pipeline coordinator
│   ├── report_generator.py         # PDF report generation (reportlab)
│   └── notifier.py                 # WebSocket real-time updates
├── screenshots/                    # Auto-created: screenshot storage
└── reports/                        # Auto-created: PDF report output
```
