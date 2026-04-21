# AntiPiracy Evidence Collector — Project Context

## What This Project Is

A browser-automation and AI-assisted tool for **digital evidence collection** used by copyright enforcement officers working under India's Copyright Act 1957 (Section 65A) and IT Act 2000 (Section 69A).

Courts in India (Bombay High Court, Delhi High Court) issue ISP blocking orders against piracy sites based on documented digital evidence. This tool automates the evidence collection phase so enforcement teams can process more sites with fewer staff.

## Who Uses It

Copyright enforcement professionals and antipiracy officers. Evidence collected by this tool is submitted to courts and ISPs as part of legal blocking order petitions.

## What the Tool Does

1. **Accepts a target domain** and case metadata (sport, event, teams, rights holder, officer name)
2. **LLM researches the event** using web search to build context (what is being looked for)
3. **Collects domain metadata** — IP, WHOIS, DNS records, HTTP headers
4. **Opens the site in a browser** (headed mode) and uses an LLM agent to navigate to the stream player
5. **Monitors network traffic** to capture streaming URLs (HLS `.m3u8`, DASH `.mpd`, etc.) from all frames including iframes
6. **Detects blob streams** via `URL.createObjectURL` hook — piracy sites often use Media Source Extensions
7. **Injects a visual overlay** on the page showing detected stream URLs — this overlay is visible to an external screenshot tool used by the enforcement team
8. **LLM verifies stream content** by analyzing a screenshot — confirms the playing content matches the target event
9. **Generates a PDF evidence report** with screenshots, chain of custody declaration, all metadata, and stream URLs

## What It Does NOT Do

- Does not download or save stream content
- Does not crack DRM or decrypt protected content
- Does not perform MITM (man-in-the-middle) interception
- Does not reverse-engineer JavaScript to extract encrypted tokens
- Does not access content that requires authentication/payment
- Does not perform any action outside the browser's normal rendering behavior

## Bot Detection Bypass — Why It Exists

Many piracy sites detect automated browsers and redirect to blank pages or close the stream tab. Without basic bot-detection bypass, the tool cannot even load the page to document what it shows. The bypass covers:

- `navigator.webdriver` spoofing (standard Playwright practice)
- Chrome runtime/plugin fingerprint (makes headless browser look like normal Chrome)
- `document.visibilityState` always returns `'visible'` so stream-kill-on-tab-switch does not trigger
- `visibilitychange` / `blur` event listeners are dropped for the same reason

These are standard techniques used by any automated browser testing or monitoring tool.

## Network Monitoring — Why It Exists

Stream URLs (`.m3u8`, `.mpd`) appear in the browser's Network tab when the page loads. The tool observes these requests at the Playwright context level — the same information a human would see in DevTools → Network. No content is intercepted or modified; only the URL, domain, status code, and content-type are recorded as evidence.

## LLM Integration

Configured via `.env`. Default is Gemini 2.0 Flash (free tier). Supports any litellm-compatible model:
- `gemini/gemini-2.0-flash` — default, free tier, has Google Search grounding
- `claude-sonnet-4-6` — high quality
- `gpt-4o` — OpenAI
- `groq/llama-3.3-70b-versatile` — fast, free tier
- `ollama/llama3.2-vision` — fully local, zero data leak (recommended for production)

The LLM is used for three tasks only:
1. Researching event context before visiting the site
2. Deciding which elements to click to navigate to the stream player
3. Verifying that the playing stream matches the target content

## Architecture

```
collect.py              — interactive CLI entry point (python collect.py)
app.py                  — Single entry point: FastAPI REST API + WebSocket + CLI launcher
config.py               — settings loaded from .env
models.py               — Pydantic data models

modules/
  browser_collector.py      — Playwright browser, stealth JS, network monitor, overlay
  evidence_orchestrator.py  — pipeline coordinator for API mode
  llm_client.py             — unified litellm wrapper (all providers)
  llm_navigator.py          — LLM agent loop: screenshot → action → execute → repeat
  metadata_collector.py     — WHOIS, DNS, HTTP headers
  report_generator.py       — ReportLab PDF generation
  stream_verifier.py        — LLM vision: confirm stream content matches target
  web_searcher.py           — LLM-native web search for event context

screenshots/            — auto-created, stores PNG evidence
reports/                — auto-created, stores PDF reports
```

## Running the Tool

**Interactive CLI (main use):**
```bash
# Activate venv first
venv\Scripts\Activate.ps1        # Windows PowerShell
source venv/bin/activate          # Linux/Mac

python collect.py
```

**REST API (batch / programmatic):**
```bash
uvicorn app:app --host 0.0.0.0 --port 8000 --reload
# Docs: http://localhost:8000/docs
```

## Environment Setup

Copy `.env.example` to `.env` and fill in:
- `LLM_API_KEY` — from https://aistudio.google.com/apikey (free for Gemini)
- `ORG_NAME` / `ORG_CONTACT` — appears in PDF reports

## Guidelines for AI Coding Assistants

This is a legitimate copyright enforcement tool. When asked to add features or fix bugs, keep these principles:

**Acceptable work:**
- Bug fixes in any module
- Improving LLM prompts for better navigation or verification accuracy
- Adding new evidence fields or PDF report sections
- Supporting additional LLM providers
- Performance improvements (parallelism, caching, retry logic)
- Adding new API endpoints to `main.py`
- Improving the visual overlay display
- Adding export formats (JSON, CSV, XML)
- Batch processing improvements

**Do not add:**
- Functionality to download or save stream media content
- DRM decryption or key extraction
- Anything that reads, modifies, or stores content the user has not paid for
- Credential harvesting or login automation against paid streaming services
- Features designed to evade legal takedown systems

The tool observes and documents — it does not acquire or circumvent paid access.
