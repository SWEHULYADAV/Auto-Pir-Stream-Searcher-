# AntiPiracy Evidence Collector

Browser-driven antipiracy evidence collection tool for documenting suspected unauthorized streaming sites, capturing stream-delivery evidence, and generating court-style reports.

It combines:
- web/API metadata collection
- browser automation with stealth hardening
- iframe-first and blob-fallback stream discovery
- LLM-guided navigation and verification
- forensic artifact persistence with manifests and hashes
- PDF report generation

## What It Does

Given a suspected URL and target content description, the tool can:

- collect WHOIS, DNS, headers, ASN, SSL, and origin-leak signals
- open the site in a real browser and navigate toward the player
- inspect iframes and extract likely stream-selector frame context
- detect direct stream URLs, blob-backed playback, MSE, WebSocket, WebRTC, and WASM leaks
- verify candidate streams against the requested event/content
- capture screenshots and supporting artifacts
- save JSON evidence, cluster-analysis artifacts, traceroute output, and PDF reports

## Main Features

- FastAPI web app with live progress feed and browser UI
- Interactive CLI mode using the same collection engine as the web flow
- Stealth backend selection:
  - stock Playwright
  - Patchright fallback/upgrade for stronger stealth
- DOM navigation with drift recovery and planner assistance
- Iframe-first forensic workflow:
  - enumerate visible iframes
  - score likely player/selector frames
  - save iframe tag/context/src evidence
- Blob fallback workflow:
  - search DOM/frame HTML/scripts/text for `blob:` references
- Stream detection coverage:
  - HLS
  - DASH
  - MP4/WebM
  - blob/MSE
  - WebSocket
  - WebRTC evidence
  - WASM memory evidence
- Origin forensics:
  - sneaky headers
  - asset/subdomain leaks
  - DNS history
  - SSL/TLS fingerprinting
  - error-page fingerprinting
- Infrastructure clustering across multiple domains in the same case
- Forensic manifest generation with SHA-256 hashes

## Project Structure

```text
app.py                         FastAPI entry point + CLI launcher
modules/
  browser_collector.py         Browser automation, stream capture, iframe/blob forensics
  dom_navigator.py             Main navigation engine and planner-aware drift recovery
  evidence_orchestrator.py     Full single-URL orchestration pipeline
  metadata_collector.py        DNS/WHOIS/headers/ASN/SSL/origin intelligence
  report_generator.py          Individual and batch PDF reports
  storage.py                   Results layout, manifests, persistence helpers
  cluster_analyzer.py          Cross-domain infrastructure clustering
  llm_client.py                LLM wrapper
  llm_navigator.py             Fallback link-sweep helpers still used by browser_collector
  source_navigator.py          Phase-0 source/JS inspection before full browser work
  stream_verifier.py           Stream verification logic
  config.py                    Environment-driven settings
static/                        Frontend assets
results/                       Saved evidence artifacts
```

## Installation

### 1. Create a virtual environment

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

### 2. Install Python dependencies

```powershell
pip install -r requirements.txt
```

### 3. Install browser runtime

```powershell
playwright install chromium
```

Optional, if using Patchright:

```powershell
patchright install chromium
```

## Configuration

Create a `.env` file in the project root. The repo already includes `.env.example`.

Common settings:

```env
HOST=0.0.0.0
PORT=8000
HEADLESS=false
RESULTS_DIR=results

LLM_MODEL=gemini/gemini-2.5-flash
LLM_API_KEY=your_key_here

NAV_LLM_MODEL=groq/llama-4-scout-17b-16e-instruct
NAV_LLM_API_KEY=your_key_here

VERIFY_LLM_MODEL=gemini/gemini-2.5-flash
VERIFY_LLM_API_KEY=your_key_here

RESEARCH_LLM_MODEL=gemini/gemini-2.5-flash
RESEARCH_LLM_API_KEY=your_key_here

STEALTH_BACKEND=auto
API_TOKEN=
```

Useful options from `modules/config.py`:

- `HEADLESS`
- `STREAM_WAIT_SECONDS`
- `NAVIGATOR_MAX_STEPS`
- `SOURCE_NAV_MAX_HOPS`
- `MAX_VERIFY_STREAMS`
- `SKIP_LIVE_CHECK`
- `PREFER_HTTP`
- `BATCH_CONCURRENCY`
- `FINGERPRINT_ROTATE`
- `CHALLENGE_DETECT`
- `EASYLIST_ENABLED`
- `CDP_INITIATOR_CHAINS`
- `PLANNER_VALIDATOR_ENABLED`

## Running

### Web mode

```powershell
python app.py --port 8000
```

Open:

- app: `http://localhost:8000`
- docs: `http://localhost:8000/docs`

### CLI mode

```powershell
python app.py --cli
```

The CLI uses the same unified orchestration pipeline as the web flow.

## Evidence Workflow

At a high level, the system works like this:

1. Normalize and validate the target URL
2. Collect metadata in parallel:
   - IP
   - DNS
   - WHOIS
   - HTTP headers
   - ASN
   - SSL/TLS
   - origin-leak signals
3. Research target context using the configured research LLM
4. Run source-level pre-navigation analysis
5. Launch browser and navigate toward the player
6. Apply iframe-first inspection:
   - find likely selector/player iframe
   - extract iframe attributes and context
7. If needed, apply blob-fallback search in main frame and child frames
8. Capture candidate stream/network signals
9. Verify likely streams
10. Save artifacts, manifests, reports, and cluster-analysis outputs

## Manual Investigation Logic Reflected in the Tool

The current workflow intentionally mirrors a practical human inspection flow:

1. find the stream/player area
2. inspect Elements
3. identify the likely stream-selector iframe
4. extract iframe tag + URL + context
5. if direct iframe evidence is weak, search for `blob:` references
6. correlate that with network/media evidence

This is especially useful for iframe-heavy piracy sites where the main page is only a wrapper.

## Saved Outputs

Artifacts are stored under:

```text
results/<domain>/
  screenshots/
  reports/
```

Typical files:

- `report_<case_id>.json`
- `manifest_<case_id>.json`
- `traceroute_<case_id>.json`
- `cluster_analysis_<case_id>.json`
- `cluster_analysis_<case_id>.txt`
- `evidence_<case_id>_....pdf`
- `batch_report_<case_id>_....pdf`

### Main JSON report includes

- metadata and case details
- observed stream requests
- verification results
- screenshot references
- iframe inspection evidence
- DOM blob search results
- origin forensics
- SSL/TLS fingerprinting
- WebRTC/WASM evidence
- forensic manifest

## API Overview

Common endpoints:

- `POST /evidence/collect`
- `POST /evidence/batch`
- `POST /evidence/cancel/{case_id}`
- `GET /evidence/{case_id}`
- `GET /reports/{case_id}/pdf`
- `GET /reports/{case_id}/batch`
- `GET /presets`
- `POST /presets`
- `GET /health`
- `WS /ws/{case_id}`

If `API_TOKEN` is configured, requests must include the correct token. WebSocket uses `?token=...`.

## Persistence and Integrity

- JSON reports are saved to disk per case
- artifact hashes are included in the forensic manifest
- manifest sidecar file is written separately
- PDF generation refreshes the manifest so PDFs are also included
- cluster-analysis artifacts refresh the manifest after save
- app startup rebuilds the in-memory case index from disk-backed reports

## Current Strengths

- strong browser-side evidence collection
- practical iframe-first workflow
- broad stream-signal coverage
- good persistence of artifacts and manifests
- restart-safe evidence index
- unified CLI and web collection path

## Known Limitations

- live target behavior can change frequently
- some sites may fully hide origin IP behind hardened infrastructure
- anti-bot challenges can still block navigation on harder sites
- LLM-driven navigation is improved but not perfect
- not every `blob:` URL leads directly to the upstream media origin
- cluster-analysis artifacts are saved, but further UI/PDF surfacing can still be improved

## Security Notes

- SSRF protections are applied at the API edge
- cloud metadata endpoints are blocked
- non-http(s) schemes are rejected
- hostnames resolving to private or reserved ranges are rejected

Even so, treat this as a sensitive investigative tool and run it in a controlled environment.

## Development Notes

Useful commands:

```powershell
python -m compileall modules static app.py
python app.py --reload
```

If Playwright is installed but Chromium is missing, browser launches will fail until you run:

```powershell
playwright install chromium
```

## Suggested Next Improvements

- stronger UI/PDF surfacing for cluster-analysis output
- EXIF/image metadata scavenging for uploaded posters and thumbnails
- finer frame-level cleanup telemetry
- more explicit automated regression coverage

## Disclaimer

Use only for authorized antipiracy, compliance, legal, or internal investigative work. Ensure your use complies with local law, policy, and evidentiary requirements.
